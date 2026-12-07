#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run only under autopkgtest's isolated VM with the deliberately allocated disk.
set -Eeuo pipefail
disk=/dev/disk/by-id/virtio-octovault-ci-swap
part=${disk}-part1
[[ $EUID == 0 && -n ${AUTOPKGTEST_TMP:-} && -x /tmp/autopkgtest-reboot && -b $part ]]
[[ $(lsblk -dn -o SERIAL "$disk") == octovault-ci-swap ]]
[[ $(lsblk -dn -o PARTLABEL "$part") == octovault-ci ]]
partuuid=$(lsblk -dn -o PARTUUID "$part")
[[ -n $partuuid ]]
swap_path=$(readlink -f "$part")
state=/var/tmp/octovault-swap-integration
backend=/usr/libexec/octovault/backend
swap_op() {
    jq -cn --arg op "system.secure-swap-$1" --argjson confirmed "${2:-true}" \
        '{op:$op,params:{confirmed:$confirmed}}' | "$backend" 0 system
}
verify_managed() {
    swap_op status | jq -e '.ok and .data.secure'
    local name crypt=false ram=false
    while read -r name; do
        case "$name" in
            /dev/zram*)
                [[ $(cat "/sys/class/block/${name##*/}/backing_dev") == none ]]
                ram=true
                ;;
            *)
                [[ $(lsblk -dno TYPE "$name") == crypt ]]
                [[ $(lsblk -dno PKNAME "$name") == "${swap_path##*/}" ]]
                crypt=true
                ;;
        esac
    done < <(swapon --noheadings --raw --show=NAME)
    [[ $crypt == true && $ram == true ]]
    cmp "$state/fstab" /etc/fstab
    cmp "$state/header" <(head -c 4096 "$part")
    [[ $(systemctl is-enabled hibernate.target || true) == masked ]]
}
verify_restored() {
    cmp "$state/fstab" /etc/fstab
    cmp "$state/header" <(head -c 4096 "$part")
    diff -u "$state/swaps" <(swapon --raw --noheadings --show=NAME,PRIO | sort)
    diff -u "$state/hibernate" <(systemctl is-enabled hibernate.target || true)
}
case ${AUTOPKGTEST_REBOOT_MARK:-} in
    '')
        # Abort if this testbed contains any unaccounted active swap or the test
        # partition already carries a signature. Never disable an outside device.
        [[ -z $(swapon --noheadings --show=NAME) && -z $(wipefs --noheadings -o TYPE "$part") ]]
        mkdir -m 0700 "$state"
        mkswap "$part"
        printf 'PARTUUID=%s none swap sw,pri=17 0 0\n' "$partuuid" >> /etc/fstab
        systemctl daemon-reload
        swapon -p 17 "$part"
        cp /etc/fstab "$state/fstab"
        head -c 4096 "$part" > "$state/header"
        swapon --raw --noheadings --show=NAME,PRIO | sort > "$state/swaps"
        { systemctl is-enabled hibernate.target || true; } > "$state/hibernate"
        if swap_op enable false; then echo 'Missing confirmation was accepted' >&2; exit 1; fi
        verify_restored
        swap_op enable | jq -e '.ok'
        verify_managed
        swap_op enable | jq -e '.ok'
        verify_managed
        /tmp/autopkgtest-reboot secured
        ;;
    secured)
        verify_managed
        swap_op undo | jq -e '.ok'
        verify_restored
        /tmp/autopkgtest-reboot restored
        ;;
    restored)
        verify_restored
        printf 'Verified encrypted disk swap, RAM-only zram, and restored swap across two reboots.\n'
        ;;
    *) exit 2 ;;
esac
