#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
read -r -a cflags <<<"$(pkg-config --cflags gio-2.0 gio-unix-2.0 json-glib-1.0 libfido2 openssl)"
read -r -a libs <<<"$(pkg-config --libs gio-2.0 gio-unix-2.0 json-glib-1.0 libfido2 openssl)"
cc -std=c11 -Wall -Wextra -Werror -Isrc/service "${cflags[@]}" tests/service/test_app_factors.c src/service/client.c -o "$work/test-factors" "${libs[@]}"
G_DEBUG=fatal-criticals "$work/test-factors"
