#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Exercise the production dispatcher and registry readers against a held lock.
set -Eeuo pipefail
project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/lib" "$work/state"
cp "$project/lib/octovault/"*.{sh,zsh,jq} "$work/lib/"
# Replace only the production identity/state-directory setup and live mount
# probing. Dispatch, operation locking and JSON record reading remain real.
cat >> "$work/lib/common.sh" <<'INIT'
ov_init() {
    OV_ROOT=$OV_TEST_ROOT
    OV_UID=$(id -u) OV_USER=$(id -un) OV_HOME=$OV_TEST_ROOT
}
INIT
cat >> "$work/lib/vault.sh" <<'STATUS'
ov_vault_tomb_inventory() {
    echo list >> "$OV_ROOT/tomb-list"
    printf '/run/octovault/mounts/%s/existing\n' "$OV_UID"
}
ov_vault_active_mount() { printf '/test-only-mount\n'; }
ov_vault_is_open() {
    [[ $2 == "/run/octovault/mounts/$OV_UID/existing" ]] || return 1
    : > "$OV_ROOT/live-probe"
    if flock -n "$OV_ROOT/operation.lock" true; then : > "$OV_ROOT/unsafe-probe"; fi
    return 1
}
ov_vault_attached() { return 1; }
STATUS
sed "s|readonly OV_LIB=/usr/lib/octovault|readonly OV_LIB=$work/lib|" \
    "$project/lib/octovault/backend" > "$work/backend"
for collection in vaults destinations repositories plans; do
    mkdir "$work/state/$collection"
    jq -cn --arg name "$collection" \
        '{schema_version:1,id:"existing",name:$name}' > "$work/state/$collection/existing.json"
done
sha256sum "$work/state/"*/existing.json > "$work/before.sha256"
exec {holder}>"$work/state/operation.lock"
flock -n "$holder"
for operation in vault.list destination.list repository.list backup.list; do
    request=$(jq -cn --arg op "$operation" '{op:$op,params:{}}')
    output=$(timeout 3 env OV_TEST_ROOT="$work/state" bash "$work/backend" "$(id -u)" <<< "$request")
    jq -e '.ok and (.data | length == 1) and .data[0].id == "existing"' <<< "$output" >/dev/null
    if [[ $operation == vault.list ]]; then
        jq -e '.data[0] | .status == "unknown" and .status_reason == "operation_in_progress" and .usage == null and .protected_locations == null' <<< "$output" >/dev/null
    fi
done
[[ ! -e $work/state/live-probe && ! -e $work/state/tomb-list ]]
sha256sum --check --status "$work/before.sha256"
printf 'ok - all four inventories read unchanged records while the operation lock is held\n'

# Vault work and configuration changes still wait for a vault writer.
for operation in vault.open diagnostic.list; do
    request=$(jq -cn --arg op "$operation" '{op:$op,params:{id:"existing"}}')
    status=0
    timeout --kill-after=1 1 env OV_TEST_ROOT="$work/state" \
        bash "$work/backend" "$(id -u)" <<< "$request" > "$work/blocked" 2>/dev/null || status=$?
    [[ $status == 124 && ! -s $work/blocked ]]
done
exec {holder}>&-
printf 'ok - other operations still wait for the exclusive operation lock\n'

# With no writer active, live probes hold a shared operation lock. A close
# from the daemon or an independent system guard must wait for those probes.
output=$(timeout 3 env OV_TEST_ROOT="$work/state" bash "$work/backend" "$(id -u)" <<< '{"op":"vault.list","params":{}}')
jq -e '.ok and .data[0].status == "missing" and (.data[0] | has("status_reason") | not)' <<< "$output" >/dev/null
[[ -e $work/state/live-probe && ! -e $work/state/unsafe-probe ]]
[[ $(cat "$work/state/tomb-list") == list ]]
flock -n "$work/state/operation.lock" true
printf 'ok - live vault probes exclude unmounting and release their shared lock\n'

# Exercise the real reader when a legitimate writer removes a record between
# directory enumeration and opening it. Existing records must still be shown.
source "$project/lib/octovault/common.sh"
OV_ROOT=$work/state
cp "$OV_ROOT/vaults/existing.json" "$OV_ROOT/vaults/removed.json"
find() {
    command find "$@"
    rm -f -- "$OV_ROOT/vaults/removed.json"
}
output=$(ov_list vaults)
unset -f find
jq -e 'length == 1 and .[0].id == "existing"' <<< "$output" >/dev/null

# Atomic replacement yields a complete new record, with no partial JSON.
jq -cn '{schema_version:1,id:"existing",name:"Updated"}' > "$work/replacement"
find() {
    command find "$@"
    mv -fT -- "$work/replacement" "$OV_ROOT/vaults/existing.json"
}
output=$(ov_list vaults)
unset -f find
jq -e 'length == 1 and .[0].name == "Updated"' <<< "$output" >/dev/null
printf 'ok - concurrent record removal and atomic replacement preserve readable inventory\n'

printf '{broken' > "$OV_ROOT/vaults/existing.json"
status=0
(ov_list vaults) > "$work/invalid" 2>/dev/null || status=$?
[[ $status != 0 ]]
jq -e '.ok == false and .error.code == "invalid_state"' "$work/invalid" >/dev/null
printf 'ok - malformed records return an error instead of an empty inventory\n'
