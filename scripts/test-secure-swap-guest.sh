#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run only under autopkgtest's isolated VM with the deliberately allocated disk.
set -Eeuo pipefail
[[ ${OV_TEST_SWAP_PARTUUID:-} =~ ^[0-9a-f-]{36}$ && ${OV_TEST_SAFE_PARTUUID:-} =~ ^[0-9a-f-]{36}$ ]]
part=/dev/disk/by-partuuid/$OV_TEST_SWAP_PARTUUID
safe_part=/dev/disk/by-partuuid/$OV_TEST_SAFE_PARTUUID
[[ $EUID == 0 && -n ${AUTOPKGTEST_TMP:-} && -x /tmp/autopkgtest-reboot && -b $part && -b $safe_part ]]
case $(systemd-detect-virt --vm) in kvm|qemu) ;; *) exit 2 ;; esac
[[ $(lsblk -dn -o PARTLABEL "$part") == octovault-ci ]]
[[ $(lsblk -dn -o PARTLABEL "$safe_part") == octovault-ci-safe ]]
[[ $(lsblk -dn -o PKNAME "$part") == "$(lsblk -dn -o PKNAME "$safe_part")" ]]
partuuid=$(lsblk -dn -o PARTUUID "$part")
[[ -n $partuuid ]]
swap_path=$(readlink -f "$part")
state=/var/lib/octovault-swap-integration
backend=/usr/libexec/octovault/backend
external=/dev/mapper/ovcisafe
swap_op() {
    local request response rc=0
    request=$(jq -cn --arg op "system.secure-swap-$1" --argjson confirmed "${2:-true}" \
        '{op:$op,params:{confirmed:$confirmed}}')
    # Capture a trace only of the test VM's machine-wide swap operation. This
    # path never carries vault credentials. Print it for unexpected failures.
    response=$(bash -px "$backend" 0 system <<<"$request" 2>"$state/swap-operation.log") || rc=$?
    if ((rc != 0)); then
        printf '%s\n' "$response" >&2
        if ! jq -e '.error.code | IN("confirmation_required","vault_open")' <<<"$response" >/dev/null; then
            swapon --show >&2
            lsblk -o NAME,TYPE,FSTYPE,PARTTYPE,MOUNTPOINTS >&2
            tail -n 300 "$state/swap-operation.log" >&2
        fi
    fi
    printf '%s\n' "$response"
    return "$rc"
}
current_swaps() {
    local name priority
    while read -r name priority; do
        # Kernel-assigned dm numbers need not be the same after a reboot.
        if [[ $name -ef $external ]]; then name=$external; fi
        printf '%s %s\n' "$name" "$priority"
    done < <(swapon --raw --noheadings --show=NAME,PRIO) | sort
}
verify_common() {
    systemctl is-active --quiet swap.target
    current_swaps | grep -Fx "$external 11"
    cmp "$state/fstab" /etc/fstab
    cmp "$state/crypttab" /etc/crypttab
    cmp "$state/header" <(head -c 4096 "$part")
    cmp "$state/file-header" <(head -c 4096 "$state/ordinary.swap")
}
verify_managed() {
    swap_op status | jq -e '.ok and .data.secure'
    verify_common
    local name kname crypt=false ram=false
    while read -r name; do
        if [[ $name -ef $external ]]; then continue; fi
        case "$name" in
            /dev/zram*)
                local attr="/sys/class/block/${name##*/}/backing_dev"
                if [[ -e $attr || -L $attr ]]; then
                    [[ -f $attr && ! -L $attr && $(cat "$attr") == none ]]
                else
                    # The stock guest includes its installed kernel config.
                    grep -Fx '# CONFIG_ZRAM_WRITEBACK is not set' "/boot/config-$(uname -r)"
                fi
                ram=true
                ;;
            *)
                [[ $(lsblk -dno TYPE "$name") == crypt ]]
                kname=$(lsblk -dno KNAME -- "$name")
                [[ -e /sys/class/block/$kname/slaves/${swap_path##*/} ]]
                crypt=true
                ;;
        esac
    done < <(swapon --noheadings --raw --show=NAME)
    [[ $crypt == true && $ram == true ]]
    [[ $(systemctl is-enabled hibernate.target || true) == masked ]]
}
verify_restored() {
    verify_common
    diff -u "$state/swaps" <(current_swaps)
    diff -u "$state/hibernate" <(systemctl is-enabled hibernate.target || true)
}
check_vault() {
    local owner=ovswapuser uid id opened response
    useradd --create-home "$owner"
    uid=$(id -u "$owner")
    modprobe loop
    local home
    home=$(getent passwd "$owner" | cut -d: -f6)
    id=$(jq -cn --arg dir "$home" '{op:"vault.create",params:{name:"Secure swap.tomb",directory:$dir,
            size_gb:"0.05",swap_policy:"secure",password:"Disposable-VM-password"}}' |
        "$backend" "$uid" system | jq -er '.data.id')
    opened=$(jq -cn --arg id "$id" '{op:"vault.open",params:{$id,password:"Disposable-VM-password"}}' |
        "$backend" "$uid" system | jq -er '.data.mountpoint')
    mountpoint -q -- "$opened"
    if response=$(swap_op undo); then echo 'Undid secure swap with a vault mounted' >&2; return 1; fi
    jq -e '.error.code=="vault_open"' <<<"$response"
    verify_managed
    jq -cn --arg id "$id" '{op:"vault.close",params:{$id}}' | "$backend" "$uid" system | jq -e '.ok'
    if mountpoint -q -- "$opened"; then return 1; fi
}
case ${AUTOPKGTEST_REBOOT_MARK:-} in
    '')
        for target in "$part" "$safe_part"; do
            signatures=$(wipefs --noheadings --output TYPE -- "$target")
            [[ -z $signatures ]]
        done
        mkdir -m 0700 "$state"
        # New cloud images can supply a swapfile. Only disable the known image
        # defaults on this VM's root disk. Unknown sources abort the test.
        while read -r name kind; do
            [[ $kind == file && ( $name == /swap.img || $name == /swapfile ) && -f $name && ! -L $name ]]
            [[ $(stat -c %d "$name") == "$(stat -c %d /)" ]]
            printf 'Preparing disposable guest with cloud swap %s\n' "$name"
            swapoff -- "$name"
        done < <(swapon --raw --noheadings --show=NAME,TYPE)
        awk '!(($1 == "/swap.img" || $1 == "/swapfile") && $3 == "swap")' /etc/fstab > "$state/image-fstab"
        cat "$state/image-fstab" > /etc/fstab
        mkswap "$part"
        dd if=/dev/zero of="$state/ordinary.swap" bs=1M count=24 status=none
        chmod 0600 "$state/ordinary.swap"
        mkswap "$state/ordinary.swap"
        printf 'ovcisafe %s /dev/urandom plain,swap,cipher=aes-xts-plain64,size=256\n' "$safe_part" >> /etc/crypttab
        printf '%s none swap sw,pri=11 0 0\n' "$external" >> /etc/fstab
        printf '%s none swap sw,pri=7 0 0\n' "$state/ordinary.swap" >> /etc/fstab
        printf 'PARTUUID=%s none swap sw,pri=17 0 0\n' "$partuuid" >> /etc/fstab
        systemctl daemon-reload
        systemctl start systemd-cryptsetup@ovcisafe.service
        systemctl start "$(systemd-escape --path --suffix=swap "$external")"
        systemctl start "$(systemd-escape --path --suffix=swap "/dev/disk/by-partuuid/$partuuid")"
        systemctl start "$(systemd-escape --path --suffix=swap "$state/ordinary.swap")"
        cp /etc/fstab "$state/fstab"
        cp /etc/crypttab "$state/crypttab"
        head -c 4096 "$part" > "$state/header"
        head -c 4096 "$state/ordinary.swap" > "$state/file-header"
        current_swaps > "$state/swaps"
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
        # Wait for normal boot ordering without starting the service ourselves.
        timeout 180 systemctl is-system-running --wait || [[ $(systemctl is-system-running) == degraded ]]
        verify_managed
        check_vault
        swap_op undo | jq -e '.ok'
        verify_restored
        /tmp/autopkgtest-reboot restored
        ;;
    restored)
        timeout 180 systemctl is-system-running --wait || [[ $(systemctl is-system-running) == degraded ]]
        verify_restored
        printf 'Verified encrypted disk swap, RAM-only zram, and restored swap across two reboots.\n'
        ;;
    *) exit 2 ;;
esac
