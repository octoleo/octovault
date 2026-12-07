#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Exercise kernel removal contention and ownership changes without a block device.
# shellcheck disable=SC1091,SC2317
set -Eeuo pipefail
cd "$(dirname "$0")/.."
source lib/octovault/secure-swap.sh
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
node=$work/zram7
mkdir "$node"

udevadm() {
    case "$1" in
        settle)
            [[ $2 == --timeout=1 ]] || return 1
            ((++settles))
            if ((settles == 2)); then
                case "$scenario" in
                    replaced) echo 84 >"$node/diskseq" ;;
                    writeback) echo /dev/disk >"$node/backing_dev" ;;
                    signature) echo foreign >"$node/signature" ;;
                    gone) rm -rf -- "$node" ;;
                esac
            fi ;;
        info)
            [[ $2 == --query=property && $3 == "--path=$node" ]] || return 1
            printf 'ID_FS_UUID=%s\n' "$(<"$node/signature")" ;;
        *) return 1 ;;
    esac
}
ov_swap_zram_memory_only() { [[ $(<"$1/backing_dev") == none ]]; }
blkid() { echo unexpected-probe >>"$work/probes"; return 1; }
sleep() { [[ $1 == 0.25 ]]; }
ov_managed_swap_hot_remove() {
    [[ $1 == 7 ]] || return 1
    ((++writes))
    if [[ $scenario == busy-once ]] && ((writes == 2)); then return 0; fi
    return 1
}
for scenario in busy-once busy replaced writeback signature gone; do
    mkdir -p "$node"
    echo 42 >"$node/diskseq"
    echo none >"$node/backing_dev"
    echo 4096 >"$node/disksize"
    echo ours >"$node/signature"
    echo '4096 300' >"$node/mm_stat"
    writes=0; settles=0; result=0
    ov_managed_swap_remove_zram "$node" /dev/zram7 7 42 ours || result=$?
    case "$scenario" in
        busy-once) [[ $writes == 2 && $settles == 2 && $result == 0 ]] ;;
        busy) [[ $writes == 8 && $settles == 8 && $result != 0 && $OV_SWAP_ERROR == *'journal is retained'* ]] ;;
        gone) [[ $writes == 1 && $result == 0 ]] ;;
        *) [[ $writes == 1 && $settles == 2 && $result != 0 ]] ;;
    esac
done
[[ ! -e $work/probes ]]
echo 'ok - transient zram contention retries the owned device and preserves busy or changed devices'
