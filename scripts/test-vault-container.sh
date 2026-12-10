#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# This script installs dependencies only in an explicitly disposable CI image.
set -Eeuo pipefail
[[ ${OCTOVAULT_DISPOSABLE_TEST:-} == 1 && ${CI:-} == true && $EUID == 0 ]] || {
    printf 'Requires root in a disposable CI container.\n' >&2
    exit 2
}
[[ $(awk 'END {print NR}' /proc/swaps) -eq 1 ]] || {
    printf 'Disable swap on the disposable host before running the vault container.\n' >&2
    exit 2
}
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends \
    ca-certificates build-essential pkg-config libglib2.0-dev libxcb1-dev libxcb-res0-dev libxau-dev tomb cryptsetup-bin jq restic rsync pinentry-curses \
    gnupg scdaemon steghide qrencode lsof systemd util-linux procps
mkdir -p build
cc -std=c11 -O2 -Wall -Wextra src/service/tomb-mount.c -o build/tomb-mount
cc -std=c11 -O2 -Wall -Wextra src/service/pinentry.c -o build/pinentry-octovault
cc -std=c11 -O2 -Wall -Wextra src/service/steghide.c -o build/steghide -lutil
read -r -a glib_cflags <<<"$(pkg-config --cflags glib-2.0)"
read -r -a glib_libs <<<"$(pkg-config --libs glib-2.0)"
cc -std=c11 -O2 -Wall -Wextra "${glib_cflags[@]}" src/service/text-carrier.c -o build/text-carrier "${glib_libs[@]}"
read -r -a close_cflags <<<"$(pkg-config --cflags glib-2.0 xcb xcb-res xau)"
read -r -a close_libs <<<"$(pkg-config --libs glib-2.0 xcb xcb-res xau)"
cc -std=c11 -O2 -Wall -Wextra "${close_cflags[@]}" src/session/close-window.c -o build/close-window "${close_libs[@]}"
install -d /usr/lib/octovault /usr/libexec/octovault /usr/share/octovault/cloak-ciphers /dev/mapper
install -m 0755 build/pinentry-octovault /usr/bin/pinentry-octovault
install -m 0755 build/steghide /usr/libexec/octovault/steghide
install -m 0755 build/text-carrier build/tomb-mount build/close-window /usr/libexec/octovault/
install -m 0644 lib/octovault/*.{sh,zsh,jq} lib/octovault/close-apps.py /usr/lib/octovault/
install -m 0644 data/cloak-ciphers/words /usr/share/octovault/cloak-ciphers/words
test -c /dev/mapper/control || mknod /dev/mapper/control c 10 236
bash scripts/test-tomb-capabilities.sh
# The workspace is an ext4-backed host bind mount on the disposable runner.
# A swap file on the container's writable overlay cannot be activated by Linux.
OCTOVAULT_TEST_SWAP_DIR=$(mktemp -d "$PWD/.ci-swap.XXXXXXXX")
export OCTOVAULT_TEST_SWAP_DIR
trap 'rmdir -- "$OCTOVAULT_TEST_SWAP_DIR"' EXIT
bash tests/test-vault.sh --integration
