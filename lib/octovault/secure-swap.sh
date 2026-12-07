#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Only root-owned state is used by the privileged worker and boot service.
OV_SWAP_STATE_DIR=/var/lib/octovault-secure-swap
OV_SWAP_RUNTIME_DIR=/run/octovault-secure-swap
OV_SWAP_UNIT_DIR=/etc/systemd/system
unset OV_SECURE_SWAP_FD OV_SECURE_SWAP_LOCK_MODE
OV_SWAP_ERROR=''

ov_secure_swap_lock() {
    local mode=$1 option
    case "$mode" in shared) option=-s ;; exclusive) option=-x ;; *) return 1 ;; esac
    if [[ -n ${OV_SECURE_SWAP_FD:-} ]]; then
        [[ $OV_SECURE_SWAP_LOCK_MODE == exclusive || $mode == shared ]]
        return
    fi
    install -d -o root -g root -m 0700 "$OV_SWAP_RUNTIME_DIR" || return 1
    exec {OV_SECURE_SWAP_FD}>"$OV_SWAP_RUNTIME_DIR/lock" || return 1
    if ! flock "$option" -w 30 "$OV_SECURE_SWAP_FD"; then
        exec {OV_SECURE_SWAP_FD}>&-
        unset OV_SECURE_SWAP_FD
        return 1
    fi
    OV_SECURE_SWAP_LOCK_MODE=$mode
}

ov_managed_swap_error() { OV_SWAP_ERROR=$1; return 1; }
ov_managed_swap_boot_id() { cat /proc/sys/kernel/random/boot_id; }

ov_managed_swap_store() {
    local json=$1 temp
    temp=$(mktemp "$OV_SWAP_STATE_DIR/.state.XXXXXXXX") || return 1
    if ! printf '%s\n' "$json" >"$temp" || ! sync -f "$temp" ||
        ! mv -fT -- "$temp" "$OV_SWAP_STATE_DIR/state.json"; then
        rm -f -- "$temp"
        return 1
    fi
    sync -f "$OV_SWAP_STATE_DIR"
}

ov_managed_swap_update() {
    local state
    state=$(jq -ce "$@" "$OV_SWAP_STATE_DIR/state.json") || return 1
    ov_managed_swap_store "$state"
}

ov_managed_swap_vaults_closed() {
    local node name
    [[ -d /sys/class/block && -r /sys/class/block ]] || return 1
    for node in /sys/class/block/dm-*/dm/name; do
        [[ -e $node ]] || continue
        IFS= read -r name <"$node" || return 1
        case "$name" in tomb.*|tomb-*) return 1 ;; esac
    done
    return 0
}

ov_managed_swap_unit() { systemd-escape --path --suffix=swap "$1"; }

# Record activation aliases before masking anything. systemd may generate a
# different swap unit for an fstab UUID than for the kernel's /dev/sdXN path.
ov_managed_swap_source_plan() {
    local entry=$1 fstab=$2 path unit row spec resolved persistent=false units='[]' fragment enabled configured
    local -a paths
    path=$(ov_swap_entry_path "$entry") || return 1
    paths=("$path")
    if [[ -b $path ]]; then
        local alias
        for alias in /dev/disk/by-*/*; do
            [[ -e $alias && $alias -ef $path ]] && paths+=("$alias")
        done
    fi
    while IFS= read -r row; do
        spec=$(jq -r '.source' <<<"$row") || return 1
        case "$spec" in
            UUID=*|PARTUUID=*|LABEL=*|PARTLABEL=*) resolved=$(findfs "$spec" 2>/dev/null) || continue ;;
            /*) resolved=$spec ;;
            *) continue ;;
        esac
        [[ $path -ef $resolved ]] || continue
        case "$spec" in
            UUID=*) configured="/dev/disk/by-uuid/${spec#UUID=}" ;;
            PARTUUID=*) configured="/dev/disk/by-partuuid/${spec#PARTUUID=}" ;;
            LABEL=*|PARTLABEL=*) configured=$(udevadm info --query=symlink --name="$resolved" |
                tr ' ' '\n' | awk -v dir="$( [[ $spec == LABEL=* ]] && echo by-label || echo by-partlabel )" '$0 ~ ("/" dir "/") {print "/dev/" $0; exit}') || return 1
                [[ -n $configured ]] || return 1 ;;
            *) configured=$spec ;;
        esac
        unit=$(ov_managed_swap_unit "$configured") || return 1
        units=$(jq -c --arg u "$unit" '. + [$u] | unique' <<<"$units") || return 1
        paths+=("$configured")
        if jq -e '(.options // "" | split(",") | index("noauto")) == null' <<<"$row" >/dev/null; then
            persistent=true
        fi
    done < <(jq -c '.filesystems[]? | select(.fstype=="swap")' <<<"$fstab")
    for path in "${paths[@]}"; do
        unit=$(ov_managed_swap_unit "$path") || return 1
        # Only mask aliases for which a real unit exists. A transient /dev/sdXN
        # name must not accidentally mask a different disk after renumbering.
        fragment=$(systemctl show -p FragmentPath --value "$unit") || {
            [[ $(systemctl show -p LoadState --value "$unit" 2>/dev/null) == not-found ]] || return 1
            continue
        }
        [[ -n $fragment ]] || continue
        units=$(jq -c --arg u "$unit" '. + [$u] | unique' <<<"$units") || return 1
        # Include native units enabled by an administrator or a generator.
        enabled=$(systemctl is-enabled "$unit" 2>/dev/null) || :
        case "$enabled" in
            enabled) persistent=true ;;
            generated)
                # A generated unit for a noauto fstab row also reports
                # "generated". Only restore it on another boot if pulled in.
                if systemctl show -p WantedBy -p RequiredBy --value "$unit" |
                    grep -qw 'swap.target'; then persistent=true; fi ;;
        esac
    done
    jq -c --argjson units "$units" --argjson persistent "$persistent" '. + {$units,$persistent}' <<<"$entry"
}

ov_managed_swap_plan() {
    local inventory=$1 boot=$2 entries='[]' entry planned fstab tag
    if ! fstab=$(findmnt --fstab --list --json -o SOURCE,FSTYPE,OPTIONS); then
        # An empty fstab is legitimate; distinguish that case from a parser failure.
        [[ -r /etc/fstab ]] && ! grep -Eq '^[[:space:]]*[^#[:space:]]' /etc/fstab || return 1
        fstab='{"filesystems":[]}'
    fi
    jq -e '(.filesystems | type) == "array"' <<<"$fstab" >/dev/null || return 1
    while IFS= read -r entry; do
        if ! jq -e '.security=="plain-partition" or .type=="file"' <<<"$entry" >/dev/null; then
            ov_managed_swap_error 'An active swap device has an unsupported backing layout. Its configuration was left intact.'
            return 1
        fi
        planned=$(ov_managed_swap_source_plan "$entry" "$fstab") || {
            ov_managed_swap_error 'A swap source or its systemd activation could not be identified reliably.'
            return 1
        }
        entries=$(jq -c --argjson entry "$planned" '. + [$entry]' <<<"$entries") || return 1
    done < <(jq -c '.[] | select(.security!="protected")' <<<"$inventory")
    tag=$(cat /proc/sys/kernel/random/uuid) || return 1
    jq -cn --arg boot "$boot" --arg tag "$tag" --argjson entries "$entries" \
        '{version:1,phase:"enabling",origin_boot:$boot,tag:$tag,entries:$entries,zram:null,
          units:([$entries[].units[]] + ["hibernate.target","hybrid-sleep.target","suspend-then-hibernate.target",
           "systemd-hibernate.service","systemd-hybrid-sleep.service","systemd-suspend-then-hibernate.service"] | unique)}'
}

# Hard-linked symlinks let undo distinguish our /dev/null masks from an
# administrator's masks, even after interruption between installation and fsync.
ov_managed_swap_masks() {
    local action=$1 unit anchor destination tag owned_id current_id drop template marker tmp expected mask_owner
    tag=$(jq -er '.tag | select(test("^[0-9a-f-]{36}$"))' "$OV_SWAP_STATE_DIR/state.json") || return 1
    anchor="$OV_SWAP_UNIT_DIR/.octovault-secure-swap-$tag"
    template="$anchor.conf"
    expected=$(printf '[Unit]\nConditionPathExists=!%s' "$anchor")
    if [[ $action == add ]]; then
        if [[ ! -e $anchor && ! -L $anchor ]]; then ln -s /dev/null "$anchor" || return 1; fi
        [[ -L $anchor && $(readlink -- "$anchor") == /dev/null ]] || return 1
        if [[ ! -e $template && ! -L $template ]]; then
            tmp=$(mktemp "$OV_SWAP_UNIT_DIR/.octovault-conf.XXXXXXXX") || return 1
            printf '%s\n' "$expected" >"$tmp" && chmod 0644 "$tmp" &&
                ln -- "$tmp" "$template" || { rm -f -- "$tmp"; return 1; }
            rm -- "$tmp" || return 1
        fi
        [[ -f $template && ! -L $template && $(cat -- "$template") == "$expected" ]] || return 1
    fi
    mask_owner=$(stat -c '%d:%i' -- "$anchor" 2>/dev/null) || mask_owner=''
    while IFS= read -r unit; do
        [[ $unit != */* && $unit != .* && ( $unit == *.swap || $unit == *.target || $unit == *.service ) ]] || return 1
        destination="$OV_SWAP_UNIT_DIR/$unit"
        if [[ $unit == *.swap ]]; then
            # Masking an fstab swap can make its required swap.target job fail.
            # A false condition skips activation cleanly, including on systems
            # whose /var is a separate filesystem unavailable in early boot.
            drop="$destination.d"
            marker="$drop/.octovault-created-$tag"
            destination="$drop/99-octovault-secure-swap-$tag.conf"
            if [[ $action == add ]]; then
                if [[ ! -e $drop ]]; then
                    mkdir -m 0755 -- "$drop" && ln -P -- "$anchor" "$marker" || return 1
                fi
                [[ -d $drop && ! -L $drop ]] || return 1
                if [[ -f $destination && $destination -ef $template && ! -L $destination ]]; then continue; fi
                ln -- "$template" "$destination" || return 1
            elif [[ -d $drop && ! -L $drop ]]; then
                if [[ -f $destination && ! -L $destination && $destination -ef $template ]]; then
                    rm -- "$destination" || return 1
                fi
                if [[ -L $marker && -n $mask_owner && $(stat -c '%d:%i' -- "$marker") == "$mask_owner" ]]; then
                    rm -- "$marker" && rmdir --ignore-fail-on-non-empty -- "$drop" || return 1
                fi
            fi
            continue
        fi
        owned_id=$mask_owner
        if [[ $action == add ]]; then
            if [[ -L $destination && $(readlink -f -- "$destination") == /dev/null ]]; then continue; fi
            if [[ -e $destination || -L $destination ]]; then
                ov_managed_swap_error 'A local systemd unit would have to be overwritten. OctoVault left it intact.'
                return 1
            fi
            ln -P -- "$anchor" "$destination" || return 1
        elif [[ -L $destination && -n $owned_id ]]; then
            current_id=$(stat -c '%d:%i' -- "$destination") || return 1
            if [[ $current_id == "$owned_id" ]]; then rm -- "$destination" || return 1; fi
        fi
    done < <(jq -er '.units[]' "$OV_SWAP_STATE_DIR/state.json")
    if [[ $action == remove ]]; then
        if [[ -f $template && ! -L $template && $(cat -- "$template") == "$expected" ]]; then
            rm -- "$template" || return 1
        fi
        if [[ -n $mask_owner ]]; then rm -- "$anchor" || return 1; fi
    fi
    sync -f "$OV_SWAP_UNIT_DIR" && systemctl daemon-reload
}

ov_managed_swap_active() {
    local path=$1 rows candidate
    rows=$(swapon --noheadings --raw --show=NAME) || return 2
    while IFS= read -r candidate; do
        [[ -n $candidate ]] || continue
        printf -v candidate '%b' "$candidate"
        [[ $candidate -ef $path ]] && return 0
    done <<<"$rows"
    return 1
}

ov_managed_swap_on() {
    local path=$1 priority=$2 rc=0
    ov_managed_swap_active "$path" || rc=$?
    case $rc in 0) return 0 ;; 1) ;; *) return 1 ;; esac
    if ((priority < 0)); then swapon -- "$path"; else swapon --priority "$priority" -- "$path"; fi
}

ov_managed_swap_off() {
    local path=$1 rc=0
    ov_managed_swap_active "$path" || rc=$?
    case $rc in 0) swapoff -- "$path" ;; 1) return 0 ;; *) return 1 ;; esac
}

# hot_add reserves a new device; it never repurposes an existing /dev/zramN.
# Record its per-boot kernel sequence first, before setting size or formatting.
ov_managed_swap_zram() {
    local action=$1 boot=$2 entry path id seq uuid current size diskseq backing
    entry=$(jq -c '.zram' "$OV_SWAP_STATE_DIR/state.json") || return 1
    if [[ $entry == null || $(jq -r .boot <<<"$entry") != "$boot" ]]; then
        [[ $action == add ]] || return 0
        modprobe zram || return 1
        IFS= read -r id </sys/class/zram-control/hot_add || return 1
        [[ $id =~ ^[0-9]+$ ]] || return 1
        path=/dev/zram$id
        udevadm settle --timeout=10 || return 1
        [[ -b $path ]] || return 1
        seq=$(cat "/sys/class/block/zram$id/diskseq") || return 1
        uuid=$(cat /proc/sys/kernel/random/uuid) || return 1
        ov_managed_swap_update --arg boot "$boot" --arg path "$path" --arg seq "$seq" --arg uuid "$uuid" \
            '.zram={$boot,$path,$seq,$uuid}' || return 1
    else
        path=$(jq -er .path <<<"$entry") || return 1
        seq=$(jq -er .seq <<<"$entry") || return 1
        uuid=$(jq -er .uuid <<<"$entry") || return 1
    fi
    [[ $path =~ ^/dev/zram([0-9]+)$ ]] || return 1
    id=${BASH_REMATCH[1]}
    if [[ ! -e /sys/class/block/zram$id ]]; then [[ $action == remove ]]; return; fi
    diskseq=$(cat "/sys/class/block/zram$id/diskseq") || return 1
    [[ $seq == "$diskseq" ]] || return 1
    backing="/sys/class/block/zram$id/backing_dev"
    # Some kernels omit backing_dev when writeback is compiled out. While the
    # verifier cannot prove that case, this release only accepts explicit none.
    if [[ $action == add ]]; then [[ -r $backing && $(cat "$backing") == none ]] || return 1; fi
    current=$(blkid -p -s UUID -o value "$path" 2>/dev/null) || current=''
    [[ -z $current || $current == "$uuid" ]] || return 1
    if [[ $action == remove ]]; then
        ov_managed_swap_off "$path" || return 1
        # hot_remove resets and removes this instance atomically inside the kernel.
        printf '%s\n' "$id" >/sys/class/zram-control/hot_remove
        return
    fi
    if [[ -z $current ]]; then
        size=$(cat "/sys/class/block/zram$id/disksize") || return 1
        if ((size == 0)); then
            size=$(awk '/^MemTotal:/{s=int($2/2); if(s>4194304)s=4194304; print s "K"}' /proc/meminfo) || return 1
            zramctl --size "$size" "$path" || return 1
        fi
        mkswap --uuid "$uuid" "$path" >/dev/null || return 1
    fi
    ov_managed_swap_on "$path" 32767
}

ov_managed_swap_apply() {
    local boot=$1 origin entry path mapper priority inventory
    origin=$(jq -er .origin_boot "$OV_SWAP_STATE_DIR/state.json") || return 1
    ov_managed_swap_masks add || return 1
    ov_managed_swap_zram add "$boot" || {
        ov_managed_swap_error 'Could not activate and verify RAM-only zram. Check that the running kernel provides the zram module.'
        return 1
    }
    while IFS= read -r entry; do
        if [[ $origin != "$boot" ]] && ! jq -e .persistent <<<"$entry" >/dev/null; then continue; fi
        path=$(ov_swap_entry_path "$entry") || {
            ov_managed_swap_error 'The original swap source identity changed or its device is unavailable.'
            return 1
        }
        ov_managed_swap_off "$path" || {
            ov_managed_swap_error 'There was insufficient capacity to deactivate a swap source, or the kernel refused the change.'
            return 1
        }
        if jq -e '.security=="plain-partition"' <<<"$entry" >/dev/null; then
            mapper=$(jq -er .mapper <<<"$entry") || return 1
            priority=$(jq -er .priority <<<"$entry") || return 1
            ov_swap_partition_open "$entry" && ov_managed_swap_on "/dev/mapper/$mapper" "$priority" || {
                ov_managed_swap_error 'Could not activate the encrypted mapping for a dedicated swap partition.'
                return 1
            }
        fi
    done < <(jq -c '.entries[]' "$OV_SWAP_STATE_DIR/state.json")
    inventory=$(ov_swap_inventory) && jq -e 'length>0 and all(.[]; .security=="protected")' <<<"$inventory" >/dev/null || {
        ov_managed_swap_error 'Another active swap area could not be verified. Secure swap is incomplete.'
        return 1
    }
    ov_managed_swap_update '.phase="active"'
}

ov_managed_swap_restore() {
    local boot=$1 origin entry path mapper priority
    origin=$(jq -er .origin_boot "$OV_SWAP_STATE_DIR/state.json") || return 1
    ov_managed_swap_update '.phase="undoing"' || return 1
    # Restore files before draining the encrypted partition or our RAM device.
    while IFS= read -r entry; do
        if [[ $origin != "$boot" ]] && ! jq -e .persistent <<<"$entry" >/dev/null; then continue; fi
        path=$(ov_swap_entry_path "$entry") || {
            ov_managed_swap_error 'The original swap source is missing or has been replaced. Its identity must match before restoration.'
            return 1
        }
        priority=$(jq -er .priority <<<"$entry") || return 1
        if jq -e '.security=="plain-partition"' <<<"$entry" >/dev/null; then
            mapper=$(jq -er .mapper <<<"$entry") || return 1
            if [[ -e /dev/mapper/$mapper ]]; then
                # The device adapter authenticates the mapper before it is drained.
                ov_swap_partition_owned "$entry" && ov_managed_swap_off "/dev/mapper/$mapper" &&
                    ov_swap_partition_close "$entry" || return 1
            fi
        fi
        ov_managed_swap_on "$path" "$priority" || return 1
    done < <(jq -c '.entries | sort_by(.security=="plain-partition")[]' "$OV_SWAP_STATE_DIR/state.json")
    ov_managed_swap_zram remove "$boot" || return 1
    ov_managed_swap_masks remove || return 1
    rm -- "$OV_SWAP_STATE_DIR/state.json" && sync -f "$OV_SWAP_STATE_DIR"
}

ov_managed_swap_authorize() {
    [[ ${OV_EXECUTION_SCOPE:-} == system ]] || ov_fail admin_required 'Secure swap changes require management authorization.'
    jq -e '.confirmed == true' <<<"$OV_PARAMS" >/dev/null || ov_fail confirmation_required 'Confirm the machine-wide swap and hibernation changes.'
    ov_secure_swap_lock exclusive || ov_fail busy 'Another vault or secure swap operation is in progress.'
    ov_managed_swap_vaults_closed || ov_fail vault_open 'Close all Tomb vaults on this computer before changing managed swap.'
}

ov_secure_swap_status() {
    local inventory packages managed=false phase=unmanaged originals='[]'
    ov_secure_swap_lock shared || ov_fail busy 'A secure swap change is in progress.'
    inventory=$(ov_swap_inventory) || ov_fail swap_status_failed 'Could not read the active swap configuration.'
    if [[ -f $OV_SWAP_STATE_DIR/state.json ]]; then
        managed=true
        originals=$(jq -ce '[.entries[]|{path,type,size,priority,security}]' "$OV_SWAP_STATE_DIR/state.json") ||
            ov_fail swap_status_failed 'Could not read the original swap configuration.'
        phase=$(jq -er .phase "$OV_SWAP_STATE_DIR/state.json") || ov_fail swap_status_failed 'Could not read the secure swap transaction.'
    fi
    packages=$(ov_secure_swap_needed_packages) || ov_fail swap_status_failed 'Could not determine required system packages.'
    ov_ok "$(jq -cn --argjson inventory "$inventory" --argjson managed "$managed" --arg phase "$phase" --argjson needed_packages "$packages" --argjson original_areas "$originals" \
        '{secure:($inventory|all(.[];.security=="protected")), $managed,$phase,$needed_packages,$original_areas,
          areas:[$inventory[] | {path,type,size,used,priority,security}]}')"
}

ov_secure_swap_enable() {
    local boot inventory plan error created=false
    ov_managed_swap_authorize
    ov_secure_swap_ensure_dependencies || ov_fail missing_dependency 'Could not install the required secure swap dependencies.'
    boot=$(ov_managed_swap_boot_id) || ov_fail swap_status_failed 'Could not identify the running kernel boot.'
    if [[ -f $OV_SWAP_STATE_DIR/state.json ]]; then
        if jq -e '.phase=="undoing"' "$OV_SWAP_STATE_DIR/state.json" >/dev/null; then
            ov_fail swap_undo_pending 'Finish undoing the interrupted setup before enabling secure swap again.'
        fi
    else
        inventory=$(ov_swap_inventory) || ov_fail swap_status_failed 'Could not identify the active swap sources.'
        plan=$(ov_managed_swap_plan "$inventory" "$boot") || ov_fail swap_setup_failed 'Cannot safely manage this swap layout or identify its boot configuration.'
        install -d -o root -g root -m 0700 "$OV_SWAP_STATE_DIR" &&
            ov_managed_swap_store "$plan" || ov_fail swap_setup_failed 'Could not save the original swap configuration.'
        created=true
    fi
    if ! ov_managed_swap_apply "$boot"; then
        error=${OV_SWAP_ERROR:-'The kernel or systemd refused part of the secure swap setup.'}
        if [[ $created == true ]] && ov_managed_swap_restore "$boot"; then
            ov_fail swap_setup_failed "$error The original configuration was restored."
        fi
        ov_fail swap_setup_failed "$error Recovery details are saved. Close vaults and use Undo secure swap to restore the original configuration."
    fi
    ov_secure_swap_status
}

ov_secure_swap_undo() {
    local boot
    ov_managed_swap_authorize
    if [[ -f $OV_SWAP_STATE_DIR/state.json ]]; then
        boot=$(ov_managed_swap_boot_id) && ov_managed_swap_restore "$boot" ||
            ov_fail swap_undo_failed "${OV_SWAP_ERROR:-'Could not restore all swap sources. Free memory, check that the original storage is available, and retry Undo secure swap.'}"
    fi
    ov_secure_swap_status
}
