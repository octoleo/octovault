#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Device topology probes against a synthetic sysfs, plus a real swap header
# in a private regular file. No block device or active swap is changed.
# shellcheck disable=SC1091,SC2317
set -Eeuo pipefail
cd "$(dirname "$0")/.."
source lib/octovault/secure-swap-devices.sh
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
nodes=$work/sys
mkdir -p "$nodes"/{zram0,dm-0/dm,dm-1/dm,md0/md,md0/slaves,sda/device,sda/sda1}
printf '254:0\n' > "$nodes/dm-0/dev"
printf '254:1\n' > "$nodes/dm-1/dev"
printf '8:0\n' > "$nodes/sda/dev"
printf '1\n' > "$nodes/sda/sda1/partition"
printf 'host-root\n' > "$nodes/dm-0/dm/name"
printf 'host-other\n' > "$nodes/dm-1/dm/name"
touch "$nodes/zram0/comp_algorithm"
ln -s "$nodes/dm-0" "$nodes/md0/slaves/a"
ln -s "$nodes/dm-1" "$nodes/md0/slaves/b"
ov_swap_sysnode() {
    local node
    case $1 in
        250:0) node=zram0 ;; 254:0) node=dm-0 ;; 254:1) node=dm-1 ;;
        9:0) node=md0 ;; 8:0) node=sda ;; 8:1) node=sda/sda1 ;; *) return 1 ;;
    esac
    printf '%s/%s\n' "$nodes" "$node"
}
cryptsetup() { [[ $1 == status ]]; printf '  cipher: %s\n' "$mock_cipher"; }
dmsetup() { [[ $1 == status ]]; printf '%s\n' "$mock_table"; }
mock_table='0 4096 crypt'
mock_cipher=aes-xts-plain64
ov_swap_node_protected 254:0
ov_swap_node_protected 9:0
mock_cipher=cipher_null-ecb
if ov_swap_node_protected 254:0; then exit 1; fi
mock_cipher=aes-xts-plain64
mock_table=$'0 4096 crypt\n4096 4096 linear'
if ov_swap_node_protected 254:0; then exit 1; fi
mock_table=$'0 4096 crypt\n4096 4096 crypt'
if ov_swap_node_protected 254:0; then exit 1; fi
mock_table='0 4096 crypt'
ln -sfn "$nodes/sda" "$nodes/md0/slaves/b"
if ov_swap_node_protected 9:0; then exit 1; fi
if ov_swap_node_protected 8:1; then exit 1; fi
if ov_swap_node_protected 250:0; then exit 1; fi
printf 'none\n' > "$nodes/zram0/backing_dev"
ov_swap_node_protected 250:0
printf '/dev/sda1\n' > "$nodes/zram0/backing_dev"
if ov_swap_node_protected 250:0; then exit 1; fi

truncate -s 32M "$work/swap"
chmod 0600 "$work/swap"
mkswap "$work/swap" >/dev/null 2>&1
uuid=$(ov_swap_signature "$work/swap")
ov_swap_uuid_valid "$uuid"
# An unprivileged owner can exchange paths in /tmp, including mode-0600 files.
if ov_swap_trusted_file "$work/swap"; then exit 1; fi
if ov_swap_identity "$work/swap" file; then exit 1; fi

(
    ov_swap_trusted_file() { :; }
    ov_swap_file_mount() { jq -n --arg type "$fstype" --arg dev "$backing" '{fstype:$type,"maj:min":$dev}'; }
    fstype=ext4 backing=254:0
    [[ $(ov_swap_classify '/swap name' file 'test') == protected ]]
    fstype=btrfs
    [[ $(ov_swap_classify '/swap name' file 'test') == unverified ]]
    fstype=ext4 backing=9:0
    [[ $(ov_swap_classify '/swap name' file 'test') == unverified ]]
)
(
    # Preserve both the original swap header and its advertised bounds.
    ov_swap_devno() { printf '8:1\n'; }
    lsblk() {
        case $2 in
            PARTTYPE) printf '0x82\n' ;;
            PARTUUID) printf '12345678-01\n' ;;
            *) return 1 ;;
        esac
    }
    blockdev() { [[ $1 == --getsize64 ]]; stat -c %s "$2"; }
    initial=$(ov_swap_partition_identity "$work/swap")
    [[ $initial == "part:12345678-01:$uuid" ]]
    truncate -s 48M "$work/swap"
    if ov_swap_partition_identity "$work/swap"; then exit 1; fi
)
(
    ov_swap_rows() { printf '%s\n' "$rows"; }
    ov_swap_identity() { printf 'boot:example\n'; }
    rows=$'Filename\tType\tSize\tUsed\tPriority\n/swap\\040file file 8192 64 -3'
    ov_swap_inventory | jq -e '. == [{path:"/swap file",type:"file",security:"unverified",identity:"boot:example",mapper:"",size:8388608,used:65536,priority:-3}]' >/dev/null
    rows=$'Filename\tType\tSize\tUsed\tPriority\n/swap file no-size 64 2'
    if ov_swap_inventory >/dev/null; then exit 1; fi
    rows=
    if ov_swap_inventory >/dev/null; then exit 1; fi
)
printf 'ok - mixed backing storage, RAM-only zram, trusted paths, swap file and physical partition probes\n'
