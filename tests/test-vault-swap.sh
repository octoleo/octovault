#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Test real request dispatch without touching the host's swap or mounting a vault.
# shellcheck disable=SC1091,SC2034,SC2317
set -Eeuo pipefail
cd "$(dirname "$0")/.."
source lib/octovault/common.sh
source lib/octovault/vault.sh
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
OV_HOME="$work/home"; OV_ROOT="$work/state"; OV_UID=$(id -u); OV_USER=$(id -un)
mkdir -p "$OV_HOME/mount" "$OV_ROOT/vaults"
touch "$OV_HOME/container" "$OV_HOME/key"
ov_as_user() { "$@"; }
ov_resource_lock() { :; }
ov_vault_is_open() { return 1; }
ov_vault_attached() { return 1; }
ov_vault_engine_mount() { printf '%s\n' "$work/engine"; }
ov_vault_swap_active() { [[ -e $work/swap-state ]] && cat "$work/swap-state"; }
ov_secure_swap_guard() { [[ -e $work/verified ]]; }
ov_progress() { :; }
swapoff() {
    [[ $# == 1 && $1 == --all ]] || return 2
    echo called >> "$work/swapoff"
    case ${swapoff_result:-ok} in fail) return 1 ;; busy) return 0 ;; esac
    echo false > "$work/swap-state"
}
install() {
    if [[ $* == *'/run/octovault/'* ]]; then return 0; fi
    command install "$@"
}
ov_vault_tomb_keyed() { printf '%s\n' "$@" > "$work/tomb-args"; return 1; }

expect_failure() {
    local code=$1 result status=0
    shift
    result=$("$@") || status=$?
    if [[ $status == 0 ]] || ! jq -e --arg code "$code" '.error.code==$code' <<< "$result" >/dev/null; then
        printf 'Expected %s, got %s\n' "$code" "$result" >&2; exit 1
    fi
}
dispatch() ( OV_OP=$1; OV_PARAMS=$2; ov_vault_dispatch; )
OV_PARAMS=$(jq -n --arg home "$OV_HOME" '{name:"Swap test",file:($home+"/container"),key_file:($home+"/key"),mountpoint:($home+"/mount")}')
ov_vault_new_record test
[[ $(jq -r .swap_policy <<< "$OV_RECORD") == ask ]]
# A pre-policy registration receives the same first-active-unlock behavior.
ov_save vaults test "$(jq 'del(.swap_policy)' <<< "$OV_RECORD")"
echo true > "$work/swap-state"
dispatch vault.get '{"id":"test"}' | jq -e '.data.swap_active == true' >/dev/null
expect_failure swap_policy_required dispatch vault.open '{"id":"test"}'
[[ ! -e $work/tomb-args && ! -e $work/swapoff ]]
OV_EXECUTION_SCOPE=personal
# Legacy records default to system scope. Exercise the same check on a personal registration.
ov_load vaults test
ov_save vaults test "$(jq '.execution_scope="personal"' <<< "$OV_RECORD")"
expect_failure admin_required dispatch vault.update '{"id":"test","swap_policy":"disable"}'
expect_failure admin_required dispatch vault.open '{"id":"test","swap_policy":"disable"}'
[[ ! -e $work/swapoff && ! -e $work/tomb-args ]]
expect_failure unlock_failed dispatch vault.open '{"id":"test","swap_policy":"ignore"}'
grep -Fxq -- -f "$work/tomb-args"
jq -e '.swap_policy=="ignore" and (has("swap_active")|not)' "$OV_ROOT/vaults/test.json" >/dev/null
rm "$work/tomb-args"
expect_failure unlock_failed dispatch vault.open '{"id":"test"}'
grep -Fxq -- -f "$work/tomb-args"
expect_failure swap_policy_changed dispatch vault.open '{"id":"test","swap_policy":"disable"}'
OV_EXECUTION_SCOPE=system
dispatch vault.update '{"id":"test","swap_policy":"disable"}' | jq -e '.data.swap_policy=="disable"' >/dev/null
rm "$work/tomb-args"
OV_EXECUTION_SCOPE=personal expect_failure admin_required dispatch vault.open '{"id":"test"}'
swapoff_result=fail expect_failure swapoff_failed dispatch vault.open '{"id":"test"}'
swapoff_result=busy expect_failure swapoff_failed dispatch vault.open '{"id":"test"}'
[[ ! -e $work/tomb-args ]]
expect_failure unlock_failed dispatch vault.open '{"id":"test"}'
[[ $(cat "$work/swap-state") == false && $(wc -l < "$work/swapoff") == 3 ]]
! grep -Fxq -- -f "$work/tomb-args" || exit 1
dispatch vault.update '{"id":"test","swap_policy":"ask"}' | jq -e '.data.swap_policy=="ask"' >/dev/null
expect_failure unlock_failed dispatch vault.open '{"id":"test"}'
! grep -Fxq -- -f "$work/tomb-args" || exit 1
expect_failure invalid_swap_policy dispatch vault.open '{"id":"test","swap_policy":"invalid"}'
expect_failure invalid_vault dispatch vault.update '{"id":"test","swap_policy":false}'
rm "$work/swap-state" "$work/tomb-args"
expect_failure swap_status_failed dispatch vault.open '{"id":"test"}'
[[ ! -e $work/tomb-args ]]

# Requiring secure swap is available to personal users. Saving the choice
# cannot configure this machine or let the caller bypass the verification.
echo true > "$work/swap-state"
OV_EXECUTION_SCOPE=personal
expect_failure secure_swap_required dispatch vault.open '{"id":"test","swap_policy":"secure"}'
jq -e '.swap_policy=="secure"' "$OV_ROOT/vaults/test.json" >/dev/null
for operation in vault.open vault.resize vault.passwd vault.setkey vault.key-export vault.index vault.search; do
    expect_failure secure_swap_required dispatch "$operation" '{"id":"test"}'
done
create=$(jq -n --arg directory "$OV_HOME" '{name:"Protected",directory:$directory,size_gb:"0.1",swap_policy:"secure"}')
expect_failure secure_swap_required dispatch vault.create "$create"
[[ ! -e $OV_HOME/Protected && ! -e $work/tomb-args && $(wc -l < "$work/swapoff") == 3 ]]

# The legacy Tomb compatibility flag is scoped to swap and used only after
# successful verification, including during a later key-bearing operation.
touch "$work/verified"
expect_failure unlock_failed dispatch vault.open '{"id":"test"}'
grep -Fxq -- --ignore-swap "$work/tomb-args"
! grep -Fxq -- -f "$work/tomb-args" || exit 1
expect_failure resize_failed dispatch vault.resize '{"id":"test","size_gb":"1"}'
grep -Fxq -- --ignore-swap "$work/tomb-args"
(
    OV_VAULT_TEMP_DIR="$work/creation"
    mkdir "$OV_VAULT_TEMP_DIR"
    ov_vault_temporary() { :; }
    ov_vault_unpin() { :; }
    tomb() { [[ $1 == --no-color && $2 == dig ]] && touch "${!#}"; }
    ov_vault_tomb() {
        [[ $1 == forge && $2 == -k && $4 == --ignore-swap ]] && printf 'test key\n' > "$3"
    }
    ov_vault_tomb_keyed() { [[ $2 == lock && $4 == --ignore-swap ]]; }
    dispatch vault.create "$(jq '.password="test passphrase"' <<< "$create")" |
        jq -e '.ok and .data.swap_policy=="secure" and .data.creation_state=="ready"' >/dev/null
)
echo false > "$work/swap-state"
expect_failure unlock_failed dispatch vault.open '{"id":"test"}'
! grep -Fxq -- --ignore-swap "$work/tomb-args" || exit 1
rm "$work/verified"
dispatch vault.close '{"id":"test"}' | jq -e '.ok' >/dev/null
(
    exec {OV_SECURE_SWAP_FD}>"$work/worker.lock"
    flock -s "$OV_SECURE_SWAP_FD"
    ov_vault_run_key_tool bash -c '[[ ! -e /proc/self/fd/$1 ]]' bash "$OV_SECURE_SWAP_FD"
    # The worker still holds its shared lock after the key tool returns.
    if flock -xn "$work/worker.lock" true; then exit 1; fi
)
flock -xn "$work/worker.lock" true
printf 'ok - per-vault swap policies, host authorization, secure verification, and Tomb arguments\n'
