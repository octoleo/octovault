#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# A private Xvfb and a non-root disposable user are supplied by CI.
set -Eeuo pipefail
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
read -r -a compile <<<"$(pkg-config --cflags glib-2.0 xcb)"
read -r -a libs <<<"$(pkg-config --libs glib-2.0 xcb)"
cc -std=c11 -Wall -Wextra "${compile[@]}" tests/service/test_close_window.c -o "$work/firefox" "${libs[@]}"
for mode in one two dialog stale spoof managed managed-two; do
    "$work/firefox" "$PWD/build/close-window" "$mode"
done
