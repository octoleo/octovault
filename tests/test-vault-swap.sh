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
printf 'ok - first-use choice, per-vault persistence, host-wide swap authorization, verified swapoff, and Tomb arguments\n'
