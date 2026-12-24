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
ov_secret_empty_fd() {
    local path
    path=$(mktemp "$WORK/derived.XXXXXXXX")
    exec {OV_SECRET_FD}<>"$path"
    rm -- "$path"
}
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
head -c 256 /dev/urandom > "$WORK/plain.key"
# Use the same fixed high S2K count for all test fixtures. This keeps the
# real GPG tests independent of a running agent for S2K calibration.
protect_fixture() {
    gpg --no-options --homedir "$WORK/gpg" --batch --yes --no-tty --pinentry-mode loopback \
        --no-symkey-cache --s2k-count 65011712 --passphrase-fd 0 --armor --symmetric \
        --cipher-algo AES256 --output "$1" "$WORK/plain.key"
}
printf 'recovery-passphrase' | protect_fixture "$WORK/tomb.key"
# Only the token and Tomb's passwd step are substituted here. The disposable
# integration job runs real Tomb with a CTAP transport fixture and a real LUKS
# container. Only explicit v1 enrollment sends a password to the helper.
ov_vault_fido_helper() {
    local request
    request=$(cat)
    if [[ $1 == enroll ]]; then
        jq -e 'keys==["id","pin"] and .pin=="123456"' <<< "$request" >/dev/null || return 1
        jq -cn '{enrollment:{version:2,vault_id:"vaulttest",credential:"YWJj",salt:"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}' >&2
    elif [[ $1 == enroll-passphrase ]]; then
        jq -e 'keys==["id","password","pin"] and .pin=="123456" and .password=="recovery-passphrase"' \
            <<< "$request" >/dev/null || return 1
        jq -cn --argjson descriptor "$DESC" '{enrollment:$descriptor}' >&2
        printf '%s' "${RESULT_PASSWORD:-recovery-passphrase}"
        return
    else
        jq -e 'keys==["enrollment","id","pin"] and .pin=="123456" and
            (.enrollment|keys==["credential","salt","vault_id","version"])' <<< "$request" >/dev/null || return 1
    fi
    printf '%064x' 1
}
ov_vault_tomb() {
    [[ $1 == passwd && $2 == -k && $3 != "$WORK/tomb.key" && $OV_VAULT_OLD_PASSWORD == recovery-passphrase ]] || return 1
    if [[ -n ${OV_FIDO_FD:-} ]]; then
        cat "/proc/self/fd/$OV_FIDO_FD"
    else
        printf '%s' "$OV_VAULT_PASSWORD"
    fi | protect_fixture "$3"
}
DESC=$(jq -nc '{version:1,vault_id:"vaulttest",credential:"YWJj",salt:"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",nonce:"AAAAAAAAAAAAAAAA",tag:"AAAAAAAAAAAAAAAAAAAAAA==",ciphertext:"YWJj"}')
SAVED=$(jq -nc --arg key "$WORK/tomb.key" '{id:"vaulttest",name:"Test",file:"/dummy",key_file:$key,mountpoint:"/dummy/mount",auth:"key",execution_scope:"system",open_on:"login",close_on:["shutdown"],force_close:false,hooks:{}}')
ov_vault_validate_record "$SAVED"
ov_vault_validate_record "$(jq --argjson fido "$DESC" '.fido2=$fido' <<< "$SAVED")"
assert_fails ov_vault_validate_record "$(jq --argjson fido "$DESC" '.id="other"|.fido2=$fido' <<< "$SAVED")"
assert_fails ov_vault_validate_record "$(jq --argjson fido "$DESC" '.auth="gpg"|.fido2=$fido' <<< "$SAVED")"
assert_fails ov_vault_validate_record "$(jq '.prompt_after_unlock="true"' <<< "$SAVED")"
assert_fails ov_vault_validate_record "$(jq '.prompt_after_resume=1' <<< "$SAVED")"
OV_PARAMS=$(jq -nc --argjson fido "$DESC" '{id:"vaulttest",fido2:$fido,password:"recovery-passphrase"}')
assert_error invalid_fido2_update ov_vault_update
OV_PARAMS='{"id":"vaulttest","fido2":{"pin":"123456"},"password":"wrong"}'
assert_error invalid_password ov_vault_update
[[ $(jq -r '.fido2//empty' <<< "$SAVED") == '' ]]
[[ ! -e $WORK/saved.json ]]
SAVED=$(jq --argjson old "$DESC" '.fido2=$old | .prompt_after_unlock=true | .prompt_after_resume=true' <<< "$SAVED")
enroll='{"id":"vaulttest","fido2":{"pin":"123456"},"password":"recovery-passphrase"}'
OV_PARAMS=$enroll
cp "$WORK/tomb.key" "$WORK/original.key"
(
    ov_vault_tomb() { return 1; }
    assert_error key_failed ov_vault_update
    [[ ! -e $WORK/saved.json ]]
    cmp "$WORK/tomb.key" "$WORK/original.key"
)
ov_vault_update >/dev/null
jq -e '.fido2.version==2 and .open_on=="login" and (has("prompt_after_unlock") or has("prompt_after_resume") | not) and
    (.fido2|keys==["credential","key","salt","vault_id","version"])' <<< "$SAVED" >/dev/null
V2=$SAVED
cmp "$WORK/tomb.key" "$WORK/original.key"
(
    OV_PARAMS=$(jq -c '{id,fido2_credential:.fido2.credential,fido2_generation,fido2_pin:"123456"}' <<< "$SAVED")
    ov_vault_check_hardware_request "$SAVED"
    ov_vault_fido_exchange "$SAVED" open
    ov_vault_tomb() {
        [[ $1 == open && $3 == -k ]] && jq -r '.fido2.key' <<< "$SAVED" | base64 -d | cmp -s - "$4"
    }
    ov_vault_plain_key() { exit 1; }
    ov_vault_tomb_keyed "$SAVED" open /dummy
    ov_vault_finish_fido
)
printf 'ok - verified upgrade stores an independent Tomb key, preserves recovery and refuses client-provided credentials\n'
cp "$WORK/saved.json" "$WORK/before-switch.json"
old_generation=$(jq -er .fido2_generation <<<"$SAVED")
OV_PARAMS=$(jq --arg g "$old_generation" '.fido2_generation=$g | .fido2_method="auto"' <<<"$enroll")
assert_error invalid_fido2_update ov_vault_update
OV_PARAMS=$(jq '.fido2_method="passphrase"' <<<"$OV_PARAMS")
RESULT_PASSWORD=incorrect assert_error invalid_password ov_vault_update
cmp "$WORK/saved.json" "$WORK/before-switch.json"
(
    ov_vault_tomb() { exit 1; }
    ov_vault_update >/dev/null
    jq -e --arg g "$old_generation" '.fido2.version==1 and (.fido2 | has("key")|not) and
        .fido2_generation!=$g and .open_on=="login"' <<<"$SAVED" >/dev/null
    cmp "$WORK/tomb.key" "$WORK/original.key"
)
SAVED=$(<"$WORK/saved.json")
OV_PARAMS=$(jq --arg g "$old_generation" '.fido2_generation=$g | .fido2_method="tomb-key"' <<<"$enroll")
assert_error fido2_changed ov_vault_update
OV_PARAMS=$(jq --arg g "$(jq -er .fido2_generation <<<"$SAVED")" '.fido2_generation=$g' <<<"$OV_PARAMS")
ov_vault_update >/dev/null
jq -e '.fido2.version==2 and (.fido2 | has("ciphertext")|not)' <<<"$SAVED" >/dev/null
cmp "$WORK/tomb.key" "$WORK/original.key"
printf 'ok - both methods switch atomically, reject stale generations and keep recovery intact\n'
for failure in device_missing device_scan_failed device_open_failed device_info_failed unsupported_device; do
    (
        ov_vault_fido_helper() { cat >/dev/null; jq -cn --arg code "$failure" '{error:$code,message:"private"}' >&2; return 1; }
        OV_PARAMS=$enroll
        assert_error "$failure" ov_vault_fido_exchange "$SAVED" enroll
    )
done
printf 'ok - device discovery errors remain distinct through the backend\n'
# A failed GPG process or timeout must not be reported as a wrong passphrase,
# and must not overwrite a previously saved enrollment.
cp "$WORK/saved.json" "$WORK/verified-record.json"
OV_PARAMS=$enroll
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
if command -v steghide >/dev/null; then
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
            OV_PARAMS=$(jq '.password="wrong"' <<< "$enroll")
            assert_fails ov_vault_update
            cmp "$WORK/saved.json" "$WORK/image-record.original.json"
            cmp "$WORK/carrier.bmp" "$WORK/carrier.original.bmp"
            OV_PARAMS=$enroll
            ov_vault_update >/dev/null
            jq -e '.auth=="image" and .fido2.version==2' "$WORK/saved.json" >/dev/null
            cmp "$WORK/carrier.bmp" "$WORK/carrier.original.bmp"
        done
        printf 'ok - real image-carried Tomb keys enroll with or without armor and retain the original carrier\n'
    )
elif [[ ${CI:-} == true ]]; then
    printf 'Real GPG and steghide are required for image enrollment verification in CI\n' >&2
    exit 1
else
    printf 'note - real image enrollment requires steghide; required in CI\n'
fi
# A new key file means a new recovery secret; a saved old descriptor is removed.
cp "$WORK/tomb.key" "$WORK/other.key"
OV_PARAMS=$(jq -nc --arg key "$WORK/other.key" '{id:"vaulttest",key_file:$key}')
assert_error password_required ov_vault_update
OV_PARAMS=$(jq '.password="recovery-passphrase"' <<<"$OV_PARAMS")
ov_vault_update >/dev/null
jq -e 'has("fido2")|not' <<< "$SAVED" >/dev/null
printf 'ok - changing the Tomb key invalidates FIDO enrollment without changing the key bytes\n'
# A failed rotation must leave the original file intact. Successful rotation
# clears legacy copies on all references and keeps independent token keys.
SAVED=$(jq --argjson fido "$DESC" '.fido2=$fido' <<< "$SAVED")
OV_PARAMS='{"password":"new-recovery","old_password":"recovery-passphrase"}'
(
    ov_vault_verify_luks_key() { cat >/dev/null; return 1; }
    assert_error key_verification_failed ov_vault_change_password "$SAVED"
    cmp "$WORK/other.key" "$WORK/original.key"
)
(
    cp "$WORK/original.key" "$WORK/shared.key"
    SAVED=$(jq --arg path "$WORK/shared.key" '.key_file=$path' <<< "$V2")
    ov_list() { jq --argjson old "$DESC" '[. + {id:"peer",fido2:($old+{vault_id:"peer"})}]' <<< "$SAVED"; }
    ov_save() { printf '%s\n' "$3" > "$WORK/$2.json"; }
    ov_vault_change_password "$SAVED" >/dev/null
    jq -e '.fido2.version==2' "$WORK/vaulttest.json" >/dev/null
    jq -e 'has("fido2")|not' "$WORK/peer.json" >/dev/null
)
ov_vault_change_password "$SAVED" >/dev/null
jq -e 'has("fido2")|not' <<< "$SAVED" >/dev/null
SAVED=$(jq --argjson v2 "$V2" '.fido2=$v2.fido2' <<< "$SAVED")
ov_vault_tomb() { :; }
ov_vault_require_closed() { :; }
ov_vault_pin() { OV_VAULT_CONTAINER_ALIAS=/dummy; }
ov_vault_unpin() { :; }
OV_PARAMS=$(jq -nc --arg key "$WORK/tomb.key" '{new_key_file:$key,password:"replacement-passphrase",old_password:"new-recovery"}')
ov_vault_replace_key "$SAVED" >/dev/null
jq -e 'has("fido2")|not' <<< "$SAVED" >/dev/null
printf 'ok - passphrase changes and replacement keys remove stale FIDO credentials\n'
