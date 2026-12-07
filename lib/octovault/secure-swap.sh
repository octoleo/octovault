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

# Record activation aliases before suppressing anything. systemd may generate a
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
        # Only suppress aliases for which a real unit exists. A transient /dev/sdXN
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
    if [[ $persistent == true ]] && jq -e '.identity | startswith("boot:")' <<<"$entry" >/dev/null; then return 1; fi
    jq -c --argjson units "$units" --argjson persistent "$persistent" '. + {$units,$persistent}' <<<"$entry"
}

ov_managed_swap_fstab() {
    local fstab
    if ! fstab=$(findmnt --fstab --list --json -o SOURCE,FSTYPE,OPTIONS); then
        [[ -r /etc/fstab ]] && ! grep -Eq '^[[:space:]]*[^#[:space:]]' /etc/fstab || return 1
        fstab='{"filesystems":[]}'
    fi
    jq -ce 'select(.filesystems | type=="array")' <<<"$fstab"
}

ov_managed_swap_zram_bytes() {
    awk '/^MemTotal:/{k=int($2/2); if(k>4194304)k=4194304; printf "%.0f\n",k*1024; seen=1} END {exit !seen}' /proc/meminfo
}

# A user may have chosen "Disable swap" earlier in this boot. Account for
# automatic fstab devices *before* enrollment so the next boot stays secure.
ov_managed_swap_inactive() {
    local inventory=$1 fstab=$2 result='[]' row spec options path kind size id security mapper priority known seen entry
    while IFS= read -r row; do
        spec=$(jq -er .source <<<"$row") || return 1
        options=$(jq -r '.options // ""' <<<"$row") || return 1
        case ",$options," in *,noauto,*) continue ;; esac
        case "$spec" in
            UUID=*|PARTUUID=*|LABEL=*|PARTLABEL=*) path=$(findfs "$spec" 2>/dev/null) || path=$spec ;;
            /*) path=$spec ;;
            *) path=$spec ;;
        esac
        seen=false
        while IFS= read -r known; do
            if [[ $path == "$known" || $path -ef $known ]]; then seen=true; break; fi
        done < <(jq -r '.[].path' <<<"$inventory"; jq -r '.[].path' <<<"$result")
        [[ $seen == false ]] || continue
        priority=-1
        if [[ ",$options," =~ ,pri=([0-9]+), ]]; then priority=$((10#${BASH_REMATCH[1]})); fi
        kind=unknown; size=0; id=''; security=unverified; mapper=''
        if [[ -f $path ]]; then kind='file'; size=$(stat -Lc '%s' -- "$path") || return 1
        elif [[ -b $path ]]; then kind='partition'; size=$(blockdev --getsize64 "$path") || return 1
        fi
        if [[ $kind != unknown ]]; then
            id=$(ov_swap_identity "$path" "$kind") || id=''
            security=$(ov_swap_classify "$path" "$kind" "$id") || return 1
            if [[ $security == plain-partition ]]; then
                mapper="octovault-swap-${id##*:}-$(cat /proc/sys/kernel/random/uuid)" || return 1
            fi
        fi
        entry=$(jq -cn --arg path "$path" --arg type "$kind" --arg identity "$id" --arg security "$security" --arg mapper "$mapper" \
            --argjson priority "$priority" --argjson size "$size" \
            '{$path,$type,$identity,$security,$mapper,$priority,$size,used:0,was_active:false}') || return 1
        result=$(jq -c --argjson entry "$entry" '. + [$entry]' <<<"$result") || return 1
    done < <(jq -c '.filesystems[] | select(.fstype=="swap")' <<<"$fstab")
    printf '%s\n' "$result"
}

ov_managed_swap_plan() {
    local inventory=$1 boot=$2 entries='[]' entry planned fstab tag inactive
    fstab=$(ov_managed_swap_fstab) && inactive=$(ov_managed_swap_inactive "$inventory" "$fstab") || return 1
    inventory=$(jq -c --argjson inactive "$inactive" 'map(.was_active=true) + $inactive' <<<"$inventory") || return 1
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

# Count other disk swap only when all underlying block devices are disk-backed.
# RAM-only zram and layered devices with unknown backing consume memory from
# MemAvailable; counting their logical free space again could trigger OOM.
ov_managed_swap_disk_node() {
    local devno=$1 seen=${2:-} node slave children=0
    [[ $seen != *"|$devno|"* ]] || return 1
    node=$(ov_swap_sysnode "$devno") || return 1
    if [[ -r $node/partition ]]; then
        ov_managed_swap_disk_node "$(<"$node/../dev")" "${seen}|$devno|"
        return
    fi
    if [[ $node != */virtual/* && -e $node/device ]]; then return 0; fi
    [[ -d $node/dm || -d $node/md ]] || return 1
    for slave in "$node"/slaves/*; do
        [[ -r $slave/dev ]] && ov_managed_swap_disk_node "$(<"$slave/dev")" "${seen}|$devno|" || return 1
        ((++children))
    done
    ((children > 0))
}

ov_managed_swap_disk_area() {
    local path=$1 kind=$2 devno mount
    if [[ $kind == partition ]]; then
        devno=$(ov_swap_devno "$path") || return 1
    elif [[ $kind == file ]]; then
        mount=$(ov_swap_file_mount "$path") &&
            devno=$(jq -er 'select(.fstype|IN("ext2","ext3","ext4")) | ."maj:min"' <<<"$mount") || return 1
    else return 1
    fi
    ov_managed_swap_disk_node "$devno"
}

ov_managed_swap_available_ram_kib() {
    awk '$1=="MemAvailable:" && $2~/^[0-9]+$/ {print $2; seen=1} END {exit !seen}' /proc/meminfo
}

ov_managed_swap_can_drain() {
    local path=$1 raw encoded kind size used priority other source_used=0 available disk_free=0
    raw=$(ov_swap_rows) || return 1
    while read -r encoded kind size used priority; do
        [[ $encoded == /* ]] || continue
        printf -v other '%b' "$encoded"
        if [[ $other -ef $path ]]; then
            [[ $used =~ ^[0-9]+$ ]] || return 1
            source_used=$used
            break
        fi
    done <<<"$raw"
    ((source_used > 0)) || return 0
    available=$(ov_managed_swap_available_ram_kib) || available=0
    # Leave 64 MiB of the kernel's available RAM estimate for the desktop
    # and worker while swapoff faults pages back in. This is a preflight;
    # kernel failure after a concurrent allocation is still handled normally.
    if ((available > 65536)); then available=$((available - 65536)); else available=0; fi
    ((available < source_used)) || return 0
    while read -r encoded kind size used priority; do
        [[ $encoded == /* && $size =~ ^[0-9]+$ && $used =~ ^[0-9]+$ ]] || continue
        printf -v other '%b' "$encoded"
        if [[ ! $other -ef $path ]] && ((size > used)) && ov_managed_swap_disk_area "$other" "$kind"; then
            disk_free=$((disk_free + size - used))
        fi
    done <<<"$raw"
    if ((source_used > available + disk_free)); then
        ov_managed_swap_error "Draining this swap needs $(((source_used + 1023)/1024)) MiB. Only $(((available + disk_free)/1024)) MiB of usable RAM and other verified disk swap is available after reserving 64 MiB. Free memory and retry."
        return 1
    fi
}

ov_managed_swap_off() {
    local path=$1 rc=0
    ov_managed_swap_active "$path" || rc=$?
    case $rc in 0) ov_managed_swap_can_drain "$path" && swapoff -- "$path" ;; 1) return 0 ;; *) return 1 ;; esac
}

ov_managed_swap_hot_remove() {
    printf '%s\n' "$1" >/sys/class/zram-control/hot_remove
}

# swapoff can wake a udev worker that briefly holds the block device open.
# Each kernel removal attempt checks the same boot's journaled disk sequence,
# RAM backing and swap signature again. Udev's database is a metadata lookup
# through sysfs; fall back to a targeted read-only probe only if needed.
ov_managed_swap_remove_zram() {
    local node=$1 path=$2 id=$3 seq=$4 uuid=$5 attempt properties current size
    for ((attempt=1; attempt<=8; ++attempt)); do
        udevadm settle --timeout=1 >/dev/null 2>&1 || :
        [[ -e $node ]] || return 0
        [[ -r $node/diskseq && $(<"$node/diskseq") == "$seq" && -r $node/disksize ]] ||
            { ov_managed_swap_error 'The zram instance changed during removal. Its replacement was left intact.'; return 1; }
        size=$(<"$node/disksize")
        [[ $size =~ ^[0-9]+$ ]] || return 1
        if ! ov_swap_zram_memory_only "$node"; then
            # A failed setup can leave an uninitialised device on a kernel
            # whose writeback setting cannot be verified.
            [[ $size == 0 && ! -e $node/backing_dev && ! -L $node/backing_dev ]] ||
                { ov_managed_swap_error 'The zram backing changed during removal.'; return 1; }
        fi
        if [[ $size != 0 ]]; then
            properties=$(udevadm info --query=property --path="$node" 2>/dev/null) || properties=''
            current=$(awk -F= '$1=="ID_FS_UUID" {print $2}' <<<"$properties")
            if [[ -z $current ]]; then
                current=$(blkid -p -s UUID -o value "$path" 2>/dev/null) || current=''
            fi
            # A crash after setting disksize but before mkswap leaves an
            # entirely unwritten device; other unrecognised contents are kept.
            if [[ $current != "$uuid" ]]; then
                [[ -z $current && -r $node/mm_stat && $(awk '{print $1}' "$node/mm_stat") == 0 ]] ||
                    { ov_managed_swap_error 'The zram signature changed during removal. Its contents were left intact.'; return 1; }
            fi
        fi
        if ov_managed_swap_hot_remove "$id" 2>/dev/null; then return 0; fi
        if ((attempt < 8)); then sleep 0.25; fi
    done
    ov_managed_swap_error 'The managed zram device is still busy or unavailable. Its recovery journal is retained. Retry Undo secure swap after the device is released.'
}

# hot_add reserves a new device; it never repurposes an existing /dev/zramN.
# Record its per-boot kernel sequence first, before setting size or formatting.
ov_managed_swap_zram() {
    local action=$1 boot=$2 entry path id seq uuid current size diskseq node
    entry=$(jq -c '.zram' "$OV_SWAP_STATE_DIR/state.json") || return 1
    if [[ $entry == null || $(jq -r .boot <<<"$entry") != "$boot" ]]; then
        [[ $action == add ]] || return 0
        modprobe zram || return 1
        uuid=$(cat /proc/sys/kernel/random/uuid) || return 1
        IFS= read -r id </sys/class/zram-control/hot_add || return 1
        [[ $id =~ ^[0-9]+$ ]] || return 1
        path=/dev/zram$id
        seq=$(cat "/sys/class/block/zram$id/diskseq") || return 1
        # Journal before waiting for udev so a timeout leaves a recoverable ID.
        if ! ov_managed_swap_update --arg boot "$boot" --arg path "$path" --arg seq "$seq" --arg uuid "$uuid" \
            '.zram={$boot,$path,$seq,$uuid}'; then
            if [[ $(cat "/sys/class/block/zram$id/diskseq") == "$seq" && $(cat "/sys/class/block/zram$id/disksize") == 0 ]]; then
                ov_managed_swap_remove_zram "/sys/class/block/zram$id" "$path" "$id" "$seq" "$uuid" || :
            fi
            return 1
        fi
        udevadm settle --timeout=10 && [[ -b $path ]] || return 1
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
    node="/sys/class/block/zram$id"
    if ! ov_swap_zram_memory_only "$node"; then
        # hot_add can succeed before verification fails. Reclaim only a new,
        # still uninitialised instance without any signs of a backing device.
        [[ $action == remove && -r $node/disksize && $(<"$node/disksize") == 0 &&
            ! -e $node/backing_dev && ! -L $node/backing_dev ]] || return 1
    fi
    current=$(blkid -p -s UUID -o value "$path" 2>/dev/null) || current=''
    [[ -z $current || $current == "$uuid" ]] || return 1
    if [[ $action == remove ]]; then
        ov_managed_swap_off "$path" || return 1
        ov_managed_swap_remove_zram "$node" "$path" "$id" "$seq" "$uuid"
        return
    fi
    if [[ -z $current ]]; then
        size=$(cat "/sys/class/block/zram$id/disksize") || return 1
        if ((size == 0)); then
            size=$(ov_managed_swap_zram_bytes) || return 1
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
        if [[ $origin == "$boot" ]]; then
            if jq -e '.was_active == false' <<<"$entry" >/dev/null; then continue; fi
        elif ! jq -e .persistent <<<"$entry" >/dev/null; then continue; fi
        path=$(ov_swap_entry_path "$entry") || {
            ov_managed_swap_error 'The original swap source identity changed or its device is unavailable.'
            return 1
        }
        ov_managed_swap_off "$path" || {
            ov_managed_swap_error "${OV_SWAP_ERROR:-There was insufficient capacity to deactivate a swap source, or the kernel refused the change.}"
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
        if [[ $origin == "$boot" ]]; then
            if jq -e '.was_active == false' <<<"$entry" >/dev/null; then continue; fi
        elif ! jq -e .persistent <<<"$entry" >/dev/null; then continue; fi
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
    if jq -e 'has("plan_token")' <<<"$OV_PARAMS" >/dev/null; then
        local snapshot token
        snapshot=$(ov_managed_swap_snapshot) || ov_fail swap_status_failed 'Could not verify the proposed secure swap plan.'
        token=$(jq -er .plan_token <<<"$snapshot") || ov_fail swap_status_failed 'Could not verify the secure swap plan token.'
        jq -e --arg token "$token" '.plan_token==$token' <<<"$OV_PARAMS" >/dev/null ||
            ov_fail swap_plan_changed 'The swap setup has changed since it was reviewed. Review the current plan before confirming.'
    fi
}

ov_managed_swap_snapshot() {
    local inventory packages managed=false phase=unmanaged originals='[]' inactive='[]' fstab projected tag='' token boot
    fstab=$(ov_managed_swap_fstab) && boot=$(ov_managed_swap_boot_id) || return 1
    inventory=$(ov_swap_inventory) || return 1
    if [[ -f $OV_SWAP_STATE_DIR/state.json ]]; then
        managed=true
        originals=$(jq -ce .entries "$OV_SWAP_STATE_DIR/state.json") &&
            phase=$(jq -er .phase "$OV_SWAP_STATE_DIR/state.json") &&
            tag=$(jq -er .tag "$OV_SWAP_STATE_DIR/state.json") || return 1
    else
        inactive=$(ov_managed_swap_inactive "$inventory" "$fstab") || return 1
    fi
    projected=$(ov_managed_swap_zram_bytes) && packages=$(ov_secure_swap_needed_packages) || return 1
    # Used bytes naturally vary under load. Proposed random mapper names are
    # assigned on each probe. Neither changes the actions the user approved.
    token=$(jq -cnS --arg boot "$boot" --arg phase "$phase" --arg tag "$tag" --argjson fstab "$fstab" \
        --argjson inventory "$inventory" --argjson inactive "$inactive" --argjson originals "$originals" \
        --argjson projected "$projected" --argjson packages "$packages" \
        'def sources: map({path,type,size,priority,security,identity}) | sort_by(.path);
         [$boot,$phase,$tag,($inventory|sources),($inactive|sources),($originals|sort_by(.path)),
          $projected,($packages|sort),($fstab.filesystems|map(select(.fstype=="swap"))|sort_by(.source))]' |
        sha256sum) || return 1
    token=${token%% *}
    jq -cn --argjson inventory "$inventory" --argjson managed "$managed" --arg phase "$phase" --argjson needed_packages "$packages" \
        --argjson originals "$originals" --argjson inactive "$inactive" --argjson projected_zram_bytes "$projected" --arg plan_token "$token" \
        'def area: {path,type,size,used,priority,security};
         {inactive_areas:[$inactive[] | area],$projected_zram_bytes,secure:($inventory|all(.[];.security=="protected")),
          $managed,$phase,$needed_packages,original_areas:[$originals[]|{path,type,size,priority,security,was_active}],
          $plan_token,areas:[$inventory[]|area]}'
}

ov_secure_swap_status() {
    local snapshot
    ov_secure_swap_lock shared || ov_fail busy 'A secure swap change is in progress.'
    snapshot=$(ov_managed_swap_snapshot) || ov_fail swap_status_failed 'Could not verify the active or configured swap sources.'
    ov_ok "$snapshot"
}

ov_secure_swap_enable() {
    local boot inventory plan error created=false
    ov_managed_swap_authorize
    boot=$(ov_managed_swap_boot_id) || ov_fail swap_status_failed 'Could not identify the running kernel boot.'
    if [[ -f $OV_SWAP_STATE_DIR/state.json ]]; then
        if jq -e '.phase=="undoing"' "$OV_SWAP_STATE_DIR/state.json" >/dev/null; then
            ov_fail swap_undo_pending 'Finish undoing the interrupted setup before enabling secure swap again.'
        fi
    else
        inventory=$(ov_swap_inventory) || ov_fail swap_status_failed 'Could not identify the active swap sources.'
        plan=$(ov_managed_swap_plan "$inventory" "$boot") || ov_fail swap_setup_failed 'Cannot safely manage this swap layout or identify its boot configuration.'
        created=true
    fi
    ov_secure_swap_ensure_dependencies || ov_fail missing_dependency 'Could not install the required secure swap dependencies.'
    if [[ $created == true ]]; then
        install -d -o root -g root -m 0700 "$OV_SWAP_STATE_DIR" &&
            ov_managed_swap_store "$plan" || ov_fail swap_setup_failed 'Could not save the original swap configuration.'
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
