#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Exercise the administrator-confirmed dependency path without using the host package manager.
set -euo pipefail
cd "$(dirname "$0")/.."
source lib/octovault/secure-swap-support.sh
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
ov_fail() { printf '%s\n' "$1"; exit 1; }
ov_progress() { :; }
ov_secure_swap_module_package() { echo linux-modules-test; }
modprobe() { [[ -f $work/zram ]]; }
modinfo() { return 1; }
apt-cache() { echo '  Candidate: 1'; }
apt-get() {
    [[ $* == *'--no-remove'* && $* == *'--no-install-recommends install linux-modules-test' ]]
    printf '%s\n' "$*" >> "$work/packages"
    touch "$work/zram"
}
ov_secure_swap_ensure_dependencies
ov_secure_swap_ensure_dependencies
[[ $(wc -l <"$work/packages") == 1 ]]
rm "$work/zram"
apt-get() { return 1; }
if (ov_secure_swap_ensure_dependencies) >"$work/response"; then exit 1; fi
grep -qx dependency_failed "$work/response"
printf 'Verified scoped, repeatable kernel package installation and failure handling.\n'
