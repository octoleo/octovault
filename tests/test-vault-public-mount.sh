#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Exercise the real util-linux bind onto a checked directory descriptor.
set -Eeuo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
if [[ ${1:-} != --isolated ]]; then
    if unshare --mount --propagation private true 2>/dev/null; then
        exec unshare --mount --propagation private bash tests/test-vault-public-mount.sh --isolated
    elif unshare --user --map-root-user --mount --propagation private true 2>/dev/null; then
        exec unshare --user --map-root-user --mount --propagation private bash tests/test-vault-public-mount.sh --isolated
    fi
    printf 'skip - private mount namespace unavailable; the real Tomb integration also exercises vault publication\n'
    exit 0
fi
# shellcheck source=../lib/octovault/vault.sh
source lib/octovault/vault.sh
work=$(mktemp -d)
cleanup() {
    if mountpoint -q "$work/public"; then umount "$work/public"; fi
    if mountpoint -q "$work/private"; then umount "$work/private"; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
mkdir "$work/private" "$work/public"
mount -t tmpfs -o nodev,nosuid tmpfs "$work/private"
printf 'vault payload\n' > "$work/private/data"
OV_UID=$(id -u)
export OV_UID
ov_vault_engine_mount() { printf '%s\n' "$work/private"; }
ov_vault_expose "$(jq -n --arg path "$work/public" '{mountpoint:$path}')"
cmp "$work/private/data" "$work/public/data"
ov_vault_mount_safe "$work/public"
umount "$work/public"
[[ ! -e $work/public/data ]]
printf 'ok - vault publication binds onto the checked directory and preserves nodev,nosuid\n'
