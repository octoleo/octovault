#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Capacity decisions only; never invoke swapoff on the test machine.
# shellcheck disable=SC1091,SC2317
set -Eeuo pipefail
cd "$(dirname "$0")/.."
source lib/octovault/secure-swap.sh
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
touch "$work/source" "$work/zram" "$work/disk"
ov_swap_rows() {
    printf 'Filename Type Size Used Priority\n%s file 400000 %s -2\n%s partition 400000 0 32767\n%s partition %s 0 9\n' \
        "$work/source" "$used_kib" "$work/zram" "$work/disk" "$disk_kib"
}
ov_managed_swap_available_ram_kib() { echo "$ram_kib"; }
ov_managed_swap_disk_area() { [[ $1 == "$work/disk" ]]; }
used_kib=0; disk_kib=0; ram_kib=1
ov_managed_swap_can_drain "$work/source"
used_kib=200000; ram_kib=100000
if ov_managed_swap_can_drain "$work/source"; then exit 1; fi
[[ $OV_SWAP_ERROR == *'64 MiB'* ]]
disk_kib=180000
ov_managed_swap_can_drain "$work/source"
disk_kib=0; ram_kib=300000
ov_managed_swap_can_drain "$work/source"
echo 'ok - swap drain headroom counts RAM once and uses other verified disk capacity'
