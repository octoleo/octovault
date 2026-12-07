#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Verify that registering FIDO metadata cannot replace the recovery secret.
# shellcheck disable=SC1091,SC2317,SC2034
set -Eeuo pipefail
PROJECT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
source "$PROJECT/lib/octovault/common.sh"
source "$PROJECT/lib/octovault/vault.sh"
WORK=$(mktemp -d)
trap 'ov_secret_close; gpgconf --homedir "$WORK/gpg" --kill all >/dev/null 2>&1 || true; rm -rf -- "$WORK"' EXIT
OV_UID=$(id -u); OV_HOME=$WORK; OV_USER=$(id -un); OV_ROOT="$WORK/state"; OV_VAULT_TEMP_DIR="$WORK/temp"
install -d -m 0700 "$WORK/gpg" "$OV_VAULT_TEMP_DIR"
ov_vault_temporary() { :; }
ov_as_user() { "$@"; }
ov_secret_fd() { exec {OV_SECRET_FD}< <(printf '%s' "$1"); }
ov_vault_status() { printf '%s\n' "$1"; }
ov_vault_pin() { OV_VAULT_CONTAINER_ALIAS=/unit-fixture; }
ov_vault_verify_luks_key() { cmp -s - "$WORK/plain.key"; }
ov_load() { OV_RECORD=$SAVED; }
ov_save() { SAVED=$3; printf '%s\n' "$SAVED" > "$WORK/saved.json"; }
ov_ok() { printf '%s\n' "$1"; }
assert_fails() { if ( "$@" ) >/dev/null 2>&1; then printf 'Expected failure: %s\n' "$*" >&2; exit 1; fi; }
assert_error() {
    local code=$1 output
    shift
    if output=$( "$@" 2>/dev/null ); then printf 'Expected error: %s\n' "$code" >&2; exit 1; fi
    jq -e --arg code "$code" '.ok==false and .error.code==$code' <<< "$output" >/dev/null
}
# Real symmetric encryption ensures the backend verifies the existing key even
# if a user submits the update while its vault is already open.
REAL_GPG=true
head -c 256 /dev/urandom > "$WORK/plain.key"
if ! printf 'recovery-passphrase' | gpg --no-options --homedir "$WORK/gpg" --batch --no-tty --pinentry-mode loopback --passphrase-fd 0 --armor --symmetric --cipher-algo AES256 --output "$WORK/tomb.key" "$WORK/plain.key" 2>/dev/null; then
    REAL_GPG=false
    if [[ ${CI:-} == true ]]; then printf 'Real GPG enrollment verification failed
' >&2; exit 1; fi
    # Restricted sandboxes may forbid gpg-agent sockets. Keep schema/update
    # tests runnable here; CI must exercise the actual encrypted key above.
    mkdir "$WORK/bin"
    export OCTOVAULT_TEST_PLAIN_KEY="$WORK/plain.key"
    cat > "$WORK/bin/gpg" <<'MOCK'
#!/bin/bash
status_fd=''
while (($#)); do
    case $1 in
        --passphrase-fd) fd=$2; shift ;;
        --status-fd) status_fd=$2; shift ;;
    esac
    shift
done
value=$(cat <&"$fd")
if [[ $value != recovery-passphrase ]]; then
    if [[ -n $status_fd ]]; then printf '[GNUPG:] ERROR symkey_decrypt.maybe_error 11_BAD_PASSPHRASE\n' >&"$status_fd"; fi
    exit 2
fi
if [[ -n $status_fd ]]; then printf '[GNUPG:] DECRYPTION_OKAY\n' >&"$status_fd"; fi
cat -- "$OCTOVAULT_TEST_PLAIN_KEY"
MOCK
    chmod +x "$WORK/bin/gpg"
    export PATH="$WORK/bin:$PATH"
    printf 'mock encrypted key' > "$WORK/tomb.key"
    printf 'note - sandbox blocks GPG agent; real key decryption is required in CI
'
fi
DESC=$(jq -nc '{version:1,vault_id:"vaulttest",credential:"YWJj",salt:"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",nonce:"AAAAAAAAAAAAAAAA",tag:"AAAAAAAAAAAAAAAAAAAAAA==",ciphertext:"YWJj"}')
SAVED=$(jq -nc --arg key "$WORK/tomb.key" '{id:"vaulttest",name:"Test",file:"/dummy",key_file:$key,mountpoint:"/dummy/mount",auth:"key",execution_scope:"system",open_on:"login",close_on:["shutdown"],force_close:false,hooks:{}}')
ov_vault_validate_record "$SAVED"
ov_vault_validate_record "$(jq --argjson fido "$DESC" '.fido2=$fido' <<< "$SAVED")"
assert_fails ov_vault_validate_record "$(jq --argjson fido "$DESC" '.id="other"|.fido2=$fido' <<< "$SAVED")"
assert_fails ov_vault_validate_record "$(jq --argjson fido "$DESC" '.auth="gpg"|.fido2=$fido' <<< "$SAVED")"
assert_fails ov_vault_validate_record "$(jq '.prompt_after_unlock="true"' <<< "$SAVED")"
assert_fails ov_vault_validate_record "$(jq '.prompt_after_resume=1' <<< "$SAVED")"
OV_PARAMS=$(jq -nc --argjson fido "$DESC" '{id:"vaulttest",fido2:$fido,password:"wrong"}')
assert_error invalid_password ov_vault_update
[[ $(jq -r '.fido2//empty' <<< "$SAVED") == '' ]]
[[ ! -e $WORK/saved.json ]]
OV_PARAMS=$(jq -nc --argjson fido "$DESC" '{id:"vaulttest",fido2:$fido,password:"recovery-passphrase",prompt_after_unlock:true,prompt_after_resume:true}')
ov_vault_update >/dev/null
jq -e '.fido2.version==1 and .prompt_after_unlock and .prompt_after_resume' <<< "$SAVED" >/dev/null
printf 'ok - FIDO descriptor requires vault identity, supported method and verified recovery passphrase\n'
# A failed GPG process or timeout must not be reported as a wrong passphrase,
# and must not overwrite a previously saved enrollment.
cp "$WORK/saved.json" "$WORK/verified-record.json"
for failure_case in 0:key_verification_failed 2:key_verification_failed 124:verification_timeout 137:verification_timeout; do
    (
        timeout() { return "${failure_case%%:*}"; }
        assert_error "${failure_case#*:}" ov_vault_update
        cmp "$WORK/saved.json" "$WORK/verified-record.json"
    )
done
printf 'ok - GPG infrastructure failures and timeouts preserve the saved enrollment and report their cause\n'
(
    generation=$(jq -er .fido2_generation <<<"$SAVED")
    OV_PARAMS=$(jq -nc --arg g "$generation" '{id:"vaulttest",fido2:null,fido2_generation:$g}')
    assert_error password_required ov_vault_update
    OV_PARAMS=$(jq '.password="wrong"' <<<"$OV_PARAMS")
    assert_error invalid_password ov_vault_update
    OV_PARAMS=$(jq '.password="recovery-passphrase" | .name="unrelated edit"' <<<"$OV_PARAMS")
    assert_error invalid_fido2_update ov_vault_update
    OV_PARAMS=$(jq 'del(.name) | .fido2_generation="stale"' <<<"$OV_PARAMS")
    assert_error fido2_changed ov_vault_update
    OV_PARAMS=$(jq --arg g "$generation" '.fido2_generation=$g' <<<"$OV_PARAMS")
    (
        ov_vault_verify_luks_key() { cat >/dev/null; return 1; }
        assert_error key_verification_failed ov_vault_update
    )
    cmp "$WORK/saved.json" "$WORK/verified-record.json"
    ov_vault_update >/dev/null
    jq -e 'has("fido2")==false and has("fido2_generation")==false' <<<"$SAVED" >/dev/null
    assert_error fido2_changed ov_vault_update
)
printf 'ok - removing a security key requires its original matching Tomb credential and generation\n'
# Image carriers contain the encrypted key without its public armor. Exercise
# actual GPG and steghide together; only redirect the installed helper path.
if [[ $REAL_GPG == true ]] && command -v steghide >/dev/null; then
    (
        cc -std=c11 -O2 -Wall -Wextra -Werror "$PROJECT/tests/steghide-driver.c" -o "$WORK/cover-generator"
        cc -std=c11 -O2 -Wall -Wextra -Werror "-DOCTOVAULT_STEGHIDE_PATH=\"$(command -v steghide)\"" \
            "$PROJECT/src/service/steghide.c" -lutil -o "$WORK/steghide-helper"
        "$WORK/cover-generator" --make-cover "$WORK/cover.bmp"
        awk '/^-----/ {next} /^Version/ {next} {print}' "$WORK/tomb.key" > "$WORK/image-payload"
        [[ -s $WORK/image-payload ]]
        ! grep -q '^-----BEGIN PGP MESSAGE-----' "$WORK/image-payload"
        ov_secret_fd() {
            local secret
            secret=$(mktemp "$WORK/secret.XXXXXXXX")
            printf '%s' "$1" > "$secret"
            exec {OV_SECRET_FD}< "$secret"
            rm -f -- "$secret"
            export OV_SECRET_FD
        }
        ov_vault_image_extract() {
            local rc=0
            ov_secret_fd "$OV_VAULT_PASSWORD"
            timeout 30 "$WORK/steghide-helper" extract "$1" "$2" >/dev/null 2>&1 || rc=$?
            ov_secret_close
            return "$rc"
        }
        for payload in image-payload tomb.key; do
            ov_secret_fd recovery-passphrase
            timeout 30 "$WORK/steghide-helper" embed "$WORK/cover.bmp" "$WORK/$payload" "$WORK/carrier.bmp"
            ov_secret_close
            cp "$WORK/carrier.bmp" "$WORK/carrier.original.bmp"
            SAVED=$(jq --arg key "$WORK/carrier.bmp" '.auth="image" | .key_file=$key | del(.fido2)' <<< "$SAVED")
            ov_save vaults vaulttest "$SAVED"
            cp "$WORK/saved.json" "$WORK/image-record.original.json"
            OV_PARAMS=$(jq -nc --argjson fido "$DESC" '{id:"vaulttest",fido2:$fido,password:"wrong"}')
            assert_fails ov_vault_update
            cmp "$WORK/saved.json" "$WORK/image-record.original.json"
            cmp "$WORK/carrier.bmp" "$WORK/carrier.original.bmp"
            OV_PARAMS=$(jq -nc --argjson fido "$DESC" '{id:"vaulttest",fido2:$fido,password:"recovery-passphrase"}')
            ov_vault_update >/dev/null
            jq -e '.auth=="image" and .fido2.version==1' "$WORK/saved.json" >/dev/null
            cmp "$WORK/carrier.bmp" "$WORK/carrier.original.bmp"
        done
        printf 'ok - real image-carried Tomb keys enroll with or without armor and retain the original carrier\n'
    )
elif [[ ${CI:-} == true ]]; then
    printf 'Real GPG and steghide are required for image enrollment verification in CI\n' >&2
    exit 1
else
    printf 'note - real image enrollment requires GPG agent access and steghide; required in CI\n'
fi
# A new key file means a new recovery secret; a saved old descriptor is removed.
cp "$WORK/tomb.key" "$WORK/other.key"
OV_PARAMS=$(jq -nc --arg key "$WORK/other.key" '{id:"vaulttest",key_file:$key}')
assert_error password_required ov_vault_update
OV_PARAMS=$(jq '.password="recovery-passphrase"' <<<"$OV_PARAMS")
ov_vault_update >/dev/null
jq -e 'has("fido2")|not' <<< "$SAVED" >/dev/null
printf 'ok - changing the Tomb key invalidates FIDO enrollment without changing the key bytes\n'
# These mutation fixtures stub only Tomb's key rewrite and verify the saved
# authorization descriptor cannot survive a changed recovery credential.
SAVED=$(jq --argjson fido "$DESC" '.fido2=$fido' <<< "$SAVED")
ov_vault_tomb() { :; }
OV_PARAMS='{"password":"new-recovery","old_password":"recovery-passphrase"}'
ov_vault_change_password "$SAVED" >/dev/null
jq -e 'has("fido2")|not' <<< "$SAVED" >/dev/null
SAVED=$(jq --argjson fido "$DESC" '.fido2=$fido' <<< "$SAVED")
ov_vault_require_closed() { :; }
ov_vault_pin() { OV_VAULT_CONTAINER_ALIAS=/dummy; }
ov_vault_unpin() { :; }
OV_PARAMS=$(jq -nc --arg key "$WORK/tomb.key" '{new_key_file:$key,password:"replacement-passphrase",old_password:"new-recovery"}')
ov_vault_replace_key "$SAVED" >/dev/null
jq -e 'has("fido2")|not' <<< "$SAVED" >/dev/null
printf 'ok - passphrase changes and replacement keys remove stale FIDO credentials\n'
