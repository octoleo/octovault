#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
read -r -a flags <<<"$(pkg-config --cflags gio-2.0 json-glib-1.0 libfido2 openssl)"
read -r -a libs <<<"$(pkg-config --libs gio-2.0 json-glib-1.0 libfido2 openssl)"
cc -std=c11 -Wall -Wextra -Werror "${flags[@]}" tests/service/test_fido2.c -o "$work/test-fido2" "${libs[@]}"
G_DEBUG=fatal-criticals "$work/test-fido2"
cc -std=c11 -Wall -Wextra -Werror "${flags[@]}" src/service/fido2.c -o "$work/fido2" "${libs[@]}"
# Both operations require root-created anonymous pipes. The former public
# enrollment mode and any attempt to write a secret directly to disk fail.
for action in enroll enroll-passphrase open; do
    if printf '%s' '{}' | "$work/fido2" "$action" > "$work/result"; then exit 1; fi
    [[ ! -s "$work/result" ]]
    if printf '%s' '{}' | "$work/fido2" "$action" "$(id -u)" > "$work/result"; then exit 1; fi
    [[ ! -s "$work/result" ]]
done
if printf '%s' '{"pin":"123456","enrollment":{}}' | "$work/fido2" unlock > "$work/result"; then exit 1; fi
[[ ! -s "$work/result" ]]
if (( EUID == 0 )); then
    # Only the hardware exchange is a fixture. Test the production protocol,
    # including user identity drop and separation of metadata from secrets.
    cc -std=c11 -Wall -Wextra -Werror "${flags[@]}" tests/service/fido_fixture.c -o "$work/fixture" "${libs[@]}"
    owner=$(id -u nobody)
    if printf '%s' '{"id":"example","pin":"123456","password":"must-be-rejected"}' |
        "$work/fixture" enroll "$owner" 2>"$work/status" | wc -c >"$work/length"; then exit 1; fi
    [[ $(<"$work/length") == 0 ]]
    jq -e '.error == "invalid_request"' "$work/status" >/dev/null
    digest=$(printf '%s' '{"id":"example","pin":"123456"}' |
        "$work/fixture" enroll "$owner" 2>"$work/status" | sha256sum)
    jq -e 'keys == ["enrollment"] and (.enrollment | .version==2 and .vault_id=="example" and
        keys==["credential","salt","vault_id","version"])' "$work/status" >/dev/null
    recovered=$(jq -c '. + {id:"example",pin:"123456"}' "$work/status" |
        "$work/fixture" open "$owner" | sha256sum)
    [[ $recovered == "$digest" ]]
    digest=$(printf '%s' '{"id":"example","pin":"123456","password":"fixture recovery"}' |
        "$work/fixture" enroll-passphrase "$owner" 2>"$work/status" | sha256sum)
    [[ $digest == "$(printf '%s' 'fixture recovery' | sha256sum)" ]]
    jq -e 'keys == ["enrollment"] and (.enrollment | .version==1 and .vault_id=="example" and
        keys==["ciphertext","credential","nonce","salt","tag","vault_id","version"])' "$work/status" >/dev/null
    recovered=$(jq -c '. + {id:"example",pin:"123456"}' "$work/status" |
        "$work/fixture" open "$owner" | sha256sum)
    [[ $recovered == "$digest" ]]
fi
printf 'FIDO2 protocol-object, cryptography and input-boundary tests passed.\n'
