#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Kernel-facing secure swap probes. The privileged caller journals changes and
# serializes setup/undo. All command arguments originate here or in /proc/swaps.

# Walk from the trusted root downward. An unprivileged owner of a parent
# directory could exchange even a root-owned file between probe and swapon.
ov_swap_trusted_dirs() {
    local dir=$1 owner mode metadata
    [[ -n $dir ]] || dir=/
    if [[ $dir != / ]]; then
        ov_swap_trusted_dirs "${dir%/*}" || return 1
    fi
    [[ -d $dir && ! -L $dir ]] || return 1
    metadata=$(stat -Lc '%u %a' -- "$dir") || return 1
    read -r owner mode <<< "$metadata"
    [[ $owner == 0 ]] && (( (8#$mode & 022) == 0 ))
}

ov_swap_trusted_file() {
    local path=$1 metadata owner mode
    [[ $path == /* && $path != *//* && $path != */../* && $path != */./* ]] || return 1
    ov_swap_trusted_dirs "${path%/*}" || return 1
    [[ -f $path && ! -L $path ]] || return 1
    metadata=$(stat -Lc '%u %a' -- "$path") || return 1
    read -r owner mode <<< "$metadata"
    [[ $owner == 0 ]] && (( (8#$mode & 077) == 0 ))
}

ov_swap_trusted_block() {
    local path=$1 target
    [[ $path == /dev/* && $path != *//* && $path != */../* && $path != */./* ]] || return 1
    ov_swap_trusted_dirs "${path%/*}" || return 1
    target=$(realpath -e -- "$path") || return 1
    [[ $target == /dev/* && -b $target ]] && ov_swap_trusted_dirs "${target%/*}" &&
        [[ $(stat -Lc '%u' -- "$target") == 0 ]]
}

ov_swap_devno() {
    local numbers major minor
    ov_swap_trusted_block "$1" || return 1
    numbers=$(stat -Lc '%t %T' -- "$1") || return 1
    read -r major minor <<< "$numbers"
    printf '%d:%d\n' "0x$major" "0x$minor"
}

ov_swap_sysnode() {
    [[ $1 =~ ^[0-9]+:[0-9]+$ ]] || return 1
    realpath -e -- "/sys/dev/block/$1"
}

ov_swap_crypt_status() {
    local status
    status=$(LC_ALL=C cryptsetup status -- "$1" 2>/dev/null) || return 1
    # A crypto_null mapping is transparent; it must never qualify as encryption.
    awk '$1=="cipher:" && $2!="" && tolower($2) !~ /null/ {found=1} END {exit !found}' <<< "$status"
}

ov_swap_kernel_config() {
    local release config metadata owner mode
    # Prefer the kernel's own embedded config when the distribution exposes it.
    if [[ -e /proc/config.gz ]]; then
        gzip -dc -- /proc/config.gz
        return
    fi
    release=$(uname -r) || return 1
    [[ $release =~ ^[[:alnum:]][[:alnum:].+_-]*$ ]] || return 1
    config="/boot/config-$release"
    ov_swap_trusted_dirs /boot && [[ -f $config && -r $config && ! -L $config ]] || return 1
    metadata=$(stat -Lc '%u %a' -- "$config") || return 1
    read -r owner mode <<< "$metadata"
    [[ $owner == 0 ]] && (( (8#$mode & 022) == 0 )) || return 1
    cat -- "$config"
}

ov_swap_zram_memory_only() {
    local node=$1 backing=$1/backing_dev
    [[ ${node##*/} =~ ^zram[0-9]+$ && -d $node && -r $node && -x $node && -r $node/comp_algorithm ]] || return 1
    if [[ -e $backing || -L $backing ]]; then
        [[ -f $backing && -r $backing && ! -L $backing && $(<"$backing") == none ]]
        return
    fi
    # zram omits this sysfs attribute when disk writeback is compiled out.
    # Read through EOF so a partial/unreadable kernel config cannot pass.
    (set -o pipefail; ov_swap_kernel_config | awk '
        /^# CONFIG_ZRAM_WRITEBACK is not set$/ { disabled++ }
        /^CONFIG_ZRAM_WRITEBACK=/ { enabled++ }
        END { exit !(disabled == 1 && !enabled) }')
}

ov_swap_node_protected() {
    local devno=$1 visited=${2-} node name child parent count=0 table
    [[ $visited != *"|$devno|"* ]] || return 1
    node=$(ov_swap_sysnode "$devno") || return 1
    if [[ ${node##*/} =~ ^zram[0-9]+$ ]]; then
        ov_swap_zram_memory_only "$node"
        return
    fi
    if [[ -d $node/dm ]]; then
        name=$(<"$node/dm/name") || return 1
        table=$(LC_ALL=C dmsetup status --noflush -j "${devno%:*}" -m "${devno#*:}") || return 1
        if awk 'NF<3 || $3!="crypt" {bad=1} END {exit (NR!=1 || bad)}' <<< "$table"; then
            ov_swap_crypt_status "$name"
            return
        fi
        # Accept only known routing tables and only when every leg is protected.
        awk 'NF<3 || $3 !~ /^(linear|striped|mirror|raid|multipath)$/ {bad=1} END {exit (NR==0 || bad)}' <<< "$table" || return 1
    elif [[ -r $node/partition ]]; then
        parent=$(<"$node/../dev") || return 1
        ov_swap_node_protected "$parent" "${visited}|$devno|"
        return
    elif [[ ! -d $node/md ]]; then
        return 1
    fi
    for child in "$node"/slaves/*; do
        [[ -r $child/dev ]] || return 1
        ov_swap_node_protected "$(<"$child/dev")" "${visited}|$devno|" || return 1
        ((++count))
    done
    ((count > 0))
}

ov_swap_uuid_valid() {
    [[ $1 =~ ^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$ ]]
}

ov_swap_signature() {
    local signature uuid
    signature=$(blkid -p -o export -- "$1" 2>/dev/null) || return 1
    grep -Fxq 'TYPE=swap' <<< "$signature" || return 1
    uuid=$(awk -F= '$1=="UUID" {print $2}' <<< "$signature")
    ov_swap_uuid_valid "$uuid" || return 1
    printf '%s\n' "${uuid,,}"
}

# Only dedicated, physical Linux swap partitions are writable candidates. The
# original swap header, partition table and first MiB are never formatted.
ov_swap_partition_identity() {
    local path=$1 devno node type partuuid swapuuid bytes pagesize header version last bad
    devno=$(ov_swap_devno "$path") && node=$(ov_swap_sysnode "$devno") || return 1
    [[ -r $node/partition && -e $node/../device && $node != */virtual/* ]] || return 1
    type=$(lsblk -dnro PARTTYPE -- "$path") || return 1
    case ${type,,} in 0x82|0657fd6d-a4ab-43c4-84e5-0933c84b4f4f) ;; *) return 1 ;; esac
    partuuid=$(lsblk -dnro PARTUUID -- "$path") || return 1
    ov_swap_uuid_valid "$partuuid" || [[ $partuuid =~ ^[[:xdigit:]]{8}-[[:xdigit:]]{2}$ ]] || return 1
    swapuuid=$(ov_swap_signature "$path") || return 1
    # swap_header_v1: version, last_page and nr_badpages begin at byte 1024.
    # Never map a whole partition if only a prefix was initialized as swap,
    # or if the kernel is excluding known bad pages from its old layout.
    header=$(od -An -tu4 -j1024 -N12 -- "$path") && read -r version last bad <<< "$header" || return 1
    pagesize=$(getconf PAGESIZE) && bytes=$(blockdev --getsize64 "$path") || return 1
    [[ $version == 1 && $bad == 0 && $last =~ ^[0-9]+$ && $bytes =~ ^[0-9]+$ && $pagesize =~ ^[1-9][0-9]*$ ]] || return 1
    (( bytes >= 16777216 && last + 1 == bytes / pagesize )) || return 1
    printf 'part:%s:%s\n' "${partuuid,,}" "$swapuuid"
}

ov_swap_file_mount() {
    local mount
    mount=$(findmnt --json --target "$1" --output FSTYPE,MAJ:MIN,UUID) || return 1
    jq -ce '.filesystems | select(length == 1) | .[0]' <<< "$mount"
}

ov_swap_identity() {
    local path=$1 kind=$2 uuid filesystem inode boot node
    case $kind in
        file) ov_swap_trusted_file "$path" || return 1 ;;
        partition)
            ov_swap_trusted_block "$path" || return 1
            if ov_swap_partition_identity "$path"; then return; fi
            ;;
        *) return 1 ;;
    esac
    uuid=$(ov_swap_signature "$path") || return 1
    if [[ $kind == file ]]; then
        inode=$(stat -Lc '%i' -- "$path") || return 1
        filesystem=$(ov_swap_file_mount "$path" | jq -er '.uuid // empty') || filesystem=
        if ov_swap_uuid_valid "$filesystem"; then
            printf 'file:%s:%s:%s\n' "$uuid" "$filesystem" "$inode"
            return
        fi
        node=$(stat -Lc '%d:%i' -- "$path") || return 1
    elif [[ $kind == partition ]]; then
        node=$(ov_swap_devno "$path") || return 1
    else
        return 1
    fi
    # Devices without a stable filesystem or partition UUID can only be
    # restored in the same boot, with their actual kernel identity unchanged.
    boot=$(</proc/sys/kernel/random/boot_id) || return 1
    printf 'boot:%s:%s:%s\n' "$boot" "$node" "$uuid"
}

ov_swap_classify() {
    local path=$1 kind=$2 identity=$3 mount devno
    if [[ $kind == file ]]; then
        # XFS realtime volumes and multi-device filesystems can store data
        # on devices other than the one reported for the mount itself.
        if ov_swap_trusted_file "$path" && mount=$(ov_swap_file_mount "$path") &&
            jq -e '.fstype | IN("ext2","ext3","ext4")' <<< "$mount" >/dev/null &&
            devno=$(jq -er '."maj:min"' <<< "$mount") && ov_swap_node_protected "$devno"; then
            printf 'protected\n'; return
        fi
    elif [[ $kind == partition ]]; then
        if devno=$(ov_swap_devno "$path") && ov_swap_node_protected "$devno"; then
            printf 'protected\n'; return
        fi
        if [[ $identity == part:* ]]; then printf 'plain-partition\n'; return; fi
    fi
    printf 'unverified\n'
}

ov_swap_rows() {
    cat /proc/swaps
}

ov_swap_valid_rows() {
    local header=${1%%$'\n'*}
    [[ $header =~ ^Filename[[:space:]]+Type[[:space:]]+Size[[:space:]]+Used[[:space:]]+Priority[[:space:]]*$ ]]
}

ov_swap_inventory() {
    local raw encoded kind size used priority extra path identity security mapper token result='[]'
    raw=$(ov_swap_rows) || return 1
    ov_swap_valid_rows "$raw" || return 1
    while read -r encoded kind size used priority extra; do
        [[ -n $encoded ]] || continue
        [[ $encoded == /* && ( $kind == file || $kind == partition ) && -z $extra &&
            $size =~ ^[0-9]+$ && $used =~ ^[0-9]+$ && $priority =~ ^-?[0-9]+$ ]] || return 1
        printf -v path '%b' "$encoded"
        [[ ! $path =~ [[:cntrl:]] ]] || return 1
        identity=$(ov_swap_identity "$path" "$kind") || identity=
        security=$(ov_swap_classify "$path" "$kind" "$identity") || return 1
        mapper=
        if [[ $security == plain-partition ]]; then
            token=$(</proc/sys/kernel/random/uuid) || return 1
            ov_swap_uuid_valid "$token" || return 1
            mapper="octovault-swap-${identity##*:}-$token"
        fi
        result=$(jq -c --arg path "$path" --arg type "$kind" --arg security "$security" --arg identity "$identity" --arg mapper "$mapper" \
            --argjson size "$size" --argjson used "$used" --argjson priority "$priority" \
            '. + [{$path,$type,$security,$identity,$mapper,size:($size*1024),used:($used*1024),$priority}]' <<< "$result") || return 1
    done < <(tail -n +2 <<< "$raw")
    printf '%s\n' "$result"
}

ov_swap_entry_path() {
    local entry=$1 path kind identity partuuid unique
    path=$(jq -er '.path | select(startswith("/"))' <<< "$entry") &&
        kind=$(jq -er '.type' <<< "$entry") && identity=$(jq -er '.identity | select(length>0)' <<< "$entry") || return 1
    if [[ $kind == file ]]; then ov_swap_trusted_file "$path" || return 1; fi
    if [[ $identity == part:* ]]; then
        partuuid=${identity#part:}; partuuid=${partuuid%%:*}
        # Refuse a duplicated/cloned identifier rather than picking a disk.
        unique=$(lsblk -lno PARTUUID) || return 1
        [[ $(awk -v id="$partuuid" 'tolower($1)==id {n++} END {print n+0}' <<< "$unique") == 1 ]] || return 1
        path="/dev/disk/by-partuuid/$partuuid"
        path=$(realpath -e -- "$path") || return 1
    fi
    [[ $(ov_swap_identity "$path" "$kind") == "$identity" ]] || return 1
    printf '%s\n' "$path"
}

ov_swap_entry_matches() { ov_swap_entry_path "$1" >/dev/null; }

ov_swap_mapper_name() {
    local entry=$1 mapper identity uuid suffix
    mapper=$(jq -er .mapper <<< "$entry") && identity=$(jq -er .identity <<< "$entry") || return 1
    uuid=${identity##*:}
    suffix=${mapper#"octovault-swap-$uuid-"}
    [[ $identity == part:* && $mapper != "$suffix" ]] && ov_swap_uuid_valid "$uuid" && ov_swap_uuid_valid "$suffix" || return 1
    printf '%s\n' "$mapper"
}

# Match the kernel mapping against the private journal, including its
# random name, original disk, encryption and exact offset before formatting.
ov_swap_mapper_owned() {
    local path=$1 mapper=$2 devno node source status table
    local -a slaves
    devno=$(ov_swap_devno "/dev/mapper/$mapper") && node=$(ov_swap_sysnode "$devno") &&
        source=$(ov_swap_devno "$path") || return 1
    [[ -r $node/dm/uuid && $(<"$node/dm/uuid") == "CRYPT-PLAIN-$mapper" ]] || return 1
    slaves=("$node"/slaves/*)
    [[ ${#slaves[@]} == 1 && -r ${slaves[0]}/dev && $(<"${slaves[0]}/dev") == "$source" ]] || return 1
    table=$(LC_ALL=C dmsetup status --noflush -j "${devno%:*}" -m "${devno#*:}") || return 1
    awk 'NR!=1 || NF<3 || $1!=0 || $2<=0 || $3!="crypt" {bad=1} END {exit (NR!=1 || bad)}' <<< "$table" || return 1
    status=$(LC_ALL=C cryptsetup status -- "$mapper") || return 1
    awk '$1=="type:" && $2=="PLAIN" {p=1}
         $1=="cipher:" && $2=="aes-xts-plain64" {c=1}
         $1=="offset:" {
             offsets++
             $1=$1
             # cryptsetup 2.7 reports sectors; 2.8 also spells out the byte count.
             o=($0=="offset: 2048 sectors" || $0=="offset: 2048 [512-byte units] (1048576 [bytes])")
         }
         END {exit !(p && c && offsets==1 && o)}' <<< "$status"
}

ov_swap_partition_owned() {
    local entry=$1 path mapper
    path=$(ov_swap_entry_path "$entry") && mapper=$(ov_swap_mapper_name "$entry") || return 1
    ov_swap_mapper_owned "$path" "$mapper"
}

ov_swap_partition_open() {
    local entry=$1 path mapper node devno active encoded kind other other_devno holders signature rc
    local -a fields
    path=$(ov_swap_entry_path "$entry") && mapper=$(ov_swap_mapper_name "$entry") || return 1
    devno=$(ov_swap_devno "$path") && node=$(ov_swap_sysnode "$devno") || return 1
    if [[ ! -e /dev/mapper/$mapper && ! -L /dev/mapper/$mapper ]]; then
        holders=$(ls -A -- "$node/holders") || return 1
        [[ $(blockdev --getro "$path") == 0 && -z $holders ]] || return 1
        # Ensure the original has been taken offline and isn't mounted.
        awk -v id="$devno" '$3==id {found=1} END {exit found}' /proc/self/mountinfo || return 1
        active=$(ov_swap_rows) && ov_swap_valid_rows "$active" || return 1
        while read -ra fields; do
            encoded=${fields[0]-}; kind=${fields[1]-}
            [[ $kind == partition ]] || continue
            printf -v other '%b' "$encoded"
            other_devno=$(ov_swap_devno "$other") || return 1
            [[ $other_devno != "$devno" ]] || return 1
        done <<< "$active"
        cryptsetup open --batch-mode --type plain --cipher aes-xts-plain64 --key-size 512 \
            --key-file /dev/urandom --keyfile-size 64 --offset 2048 -- "$path" "$mapper" || return 1
    fi
    # The kernel now holds the backing disk. Reprobe its original header and
    # partition identity before the first write through the new mapping.
    [[ $(ov_swap_entry_path "$entry") == "$path" ]] && ov_swap_mapper_owned "$path" "$mapper" || return 1
    if signature=$(blkid -p -s TYPE -o value -- "/dev/mapper/$mapper"); then
        [[ $signature == swap ]] && ov_swap_signature "/dev/mapper/$mapper" >/dev/null
        return
    else
        rc=$?
        (( rc == 2 )) || return 1
    fi
    # A crash between open and formatting leaves our own unformatted map.
    # An ambiguous signature or an unexpected filesystem never reaches mkswap.
    mkswap -- "/dev/mapper/$mapper" >/dev/null
}

ov_swap_partition_close() {
    local mapper path
    mapper=$(ov_swap_mapper_name "$1") || return 1
    [[ -e /dev/mapper/$mapper || -L /dev/mapper/$mapper ]] || return 0
    path=$(ov_swap_entry_path "$1") && ov_swap_mapper_owned "$path" "$mapper" || return 1
    cryptsetup close -- "$mapper"
}
