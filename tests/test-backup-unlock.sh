#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Different backend processes use real flocks. Only the identity, filesystems,
# credentials and external engines are replaced by fixtures.
set -Eeuo pipefail
project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
worker=''
queued=''
cleanup() {
    touch "$work/release"
    if [[ -n $worker ]]; then wait "$worker" || :; fi
    if [[ -n $queued ]]; then wait "$queued" || :; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
mkdir -p "$work/lib" "$work/state/"{plans,repositories,destinations,vaults} "$work/mount" "$work/source"
cp "$project/lib/octovault/"*.{sh,zsh,jq} "$work/lib/"
sed -i "s|/run/octovault|$work/run|g" "$work/lib/common.sh"
sed "s|readonly OV_LIB=/usr/lib/octovault|readonly OV_LIB=$work/lib|" "$project/lib/octovault/backend" > "$work/backend"
export OV_TEST_DIR=$work OV_RUNTIME_ROOT="$work/run"
cat >> "$work/lib/common.sh" <<'FIXTURE'
ov_init() { OV_UID=$(id -u); OV_USER=$(id -un); OV_HOME=$OV_TEST_DIR; OV_ROOT=$OV_TEST_DIR/state; }
ov_credential_get() { printf 'test-password'; }
ov_as_user() { "$@"; }
flock() {
    local fd=${!#}
    if [[ ${OV_TEST_WATCH_GUARD:-} == yes && $fd =~ ^[0-9]+$ &&
          $(readlink "/proc/self/fd/$fd") == "$OV_TEST_DIR/run/locks/"* ]]; then
        if command flock -n "$fd"; then
            echo 'Queued backup should meet the unlock holding this inode' >&2
            return 1
        fi
        touch "$OV_TEST_DIR/guard-contended"
    fi
    command flock "$@"
}
test_engine() {
    [[ $1 == "${OV_TEST_HOLD:-}" ]] || return 0
    touch "$OV_TEST_DIR/ready"
    while [[ ! -e $OV_TEST_DIR/release ]]; do sleep 0.05; done
}
FIXTURE
cat >> "$work/lib/vault.sh" <<'FIXTURE'
ov_vault_active_mount() { ov_vault_field "$1" mountpoint; }
ov_vault_is_open() { [[ -e $OV_ROOT/open-$(ov_vault_field "$1" id) ]]; }
ov_vault_attached() { ov_vault_is_open "$1"; }
ov_vault_is_exposed() { ov_vault_is_open "$1"; }
findmnt() {
    if [[ ${5:-} == MAJ:MIN && ( $3 == "$OV_TEST_DIR/mount" || $3 == "$OV_TEST_DIR/mount/source" ) ]]; then printf '254:1\n';
    else command findmnt "$@"; fi
}
ov_vault_open_record() { test_engine tomb; touch "$OV_ROOT/open-$(ov_vault_field "$1" id)"; }
FIXTURE
cat >> "$work/lib/backup.sh" <<'FIXTURE'
ov_backup_require_tools() { :; }
ov_backup_restic_process() {
    [[ $1 == backup ]] || return 2
    test_engine restic
    printf '{"message_type":"summary","snapshot_id":"12345678"}\n'
}
FIXTURE
# A successful edit need not synchronize real systemd units in this fixture.
printf '\nov_schedule_sync() { :; }\n' >> "$work/lib/events.sh"

for id in desktop linked; do
    touch "$work/$id.container"
    jq -cn --arg id "$id" --arg root "$work" \
        '{schema_version:1,id:$id,name:$id,file:($root+"/"+$id+".container"),mountpoint:($root+"/mount"),auth:"key",open_on:"login",swap_policy:"ignore"}' \
        > "$work/state/vaults/$id.json"
done
jq -cn '{schema_version:1,id:"local",type:"local"}' > "$work/state/destinations/local.json"
jq -cn '{schema_version:1,id:"repo",destination_id:"local",credential_id:"test",repository:"unused"}' > "$work/state/repositories/repo.json"
touch "$work/mount/source"
for id in independent guarded open-files; do
    jq -cn --arg id "$id" --arg source "$work/source" --arg protected "$work/mount/source" \
        '{schema_version:1,id:$id,name:$id,repository_id:"repo",sources:[$source],on_battery:true,metered:true}
         + (if $id=="guarded" then {vault_mode:"closed-container",vault_id:"linked"}
            elif $id=="open-files" then {vault_mode:"open-files",vault_id:"desktop",sources:[$protected]}
            else {vault_mode:"none"} end)' \
        > "$work/state/plans/$id.json"
done

timer_launcher=()
if ((EUID != 0)); then
    if unshare --user --map-root-user true 2>/dev/null; then
        timer_launcher=(unshare --user --map-root-user)
    else
        # In sandboxes without user namespaces, let our test UID impersonate
        # the system timer in its private copy of the event dispatcher.
        sed -i "s/EUID -eq 0/EUID -eq $EUID/" "$work/lib/events.sh"
    fi
fi
request() {
    local op=$1 params=$2 seconds=${3:-8}
    local -a launch=()
    if [[ $op == event.handle ]]; then launch=("${timer_launcher[@]}"); fi
    timeout --kill-after=1 "$seconds" "${launch[@]}" env OV_INTERNAL=1 bash "$work/backend" "$(id -u)" \
        <<< "$(jq -cn --arg op "$op" --argjson params "$params" '{op:$op,params:$params}')"
}
hold_worker() {
    local engine=$1 deadline=$((SECONDS + 12))
    rm -f -- "$work/ready" "$work/release"
    OV_TEST_HOLD=$engine request "$2" "$3" 30 > "$work/worker-output" &
    worker=$!
    until [[ -f $work/ready ]]; do
        if ! kill -0 "$worker" 2>/dev/null || ((SECONDS >= deadline)); then
            cat "$work/worker-output" >&2
            printf '%s did not reach its test engine\n' "$2" >&2; return 1
        fi
        sleep 0.05
    done
}
finish_worker() {
    touch "$work/release"
    wait "$worker"
    worker=''
    jq -e "$1" "$work/worker-output" >/dev/null
}
login_and_unlock() {
    local output
    output=$(request event.session '{"event":"login"}')
    jq -e '.ok and (.data.unlock_requests | index("desktop") != null)' <<< "$output" >/dev/null
    output=$(request vault.list '{}')
    jq -e '.ok and any(.data[]; .id=="desktop" and .status=="closed")' <<< "$output" >/dev/null
    output=$(request vault.get '{"id":"desktop"}')
    jq -e '.ok and .data.status=="closed"' <<< "$output" >/dev/null
    output=$(request vault.open '{"id":"desktop","password":"test"}')
    jq -e '.ok and .data.status=="open"' <<< "$output" >/dev/null
}
expect_contention() {
    local output rc=0
    output=$(request "$1" "$2" 2 2> "$work/contention-errors") || rc=$?
    if [[ $rc != 124 ]]; then
        [[ $rc != 0 ]] && jq -e '.ok==false and .error.code=="busy"' <<< "$output" >/dev/null || {
            cat "$work/contention-errors" >&2
            printf 'Expected contention for %s, received %s\n' "$1" "$output" >&2; return 1;
        }
    fi
}

hold_worker restic backup.run '{"id":"independent"}'
login_and_unlock
expect_contention backup.save '{"id":"independent","name":"changed"}'
jq -e '.name=="independent"' "$work/state/plans/independent.json" >/dev/null
finish_worker '.ok and .data.status=="success"'
request backup.save '{"id":"independent","name":"changed"}' | jq -e '.ok and .data.name=="changed" and .data.last_run.status=="success"' >/dev/null
printf 'ok - login, live status and vault unlock complete during a manual backup, while plan edits stay serialized\n'

rm -f "$work/state/open-desktop"
hold_worker restic event.handle '{"event":"timer","id":"independent"}'
login_and_unlock
finish_worker '.ok and .data.status=="success"'
printf 'ok - login and unlock complete while the scheduled backup is still in Restic\n'

rm -f "$work/state/open-desktop"
hold_worker restic backup.run '{"id":"guarded"}'
expect_contention vault.open '{"id":"linked"}'
[[ ! -e $work/state/open-linked ]]
request vault.open '{"id":"desktop"}' | jq -e '.ok and .data.status=="open"' >/dev/null
finish_worker '.ok and .data.status=="success"'
request vault.open '{"id":"linked"}' | jq -e '.ok and .data.status=="open"' >/dev/null
printf 'ok - a closed-container backup keeps its vault protected and allows another vault to unlock\n'

rm -f "$work/state/open-desktop"
hold_worker tomb vault.open '{"id":"desktop"}'
request backup.run '{"id":"independent"}' | jq -e '.ok and .data.status=="success"' >/dev/null
# The open-triggered service may already be scheduled while Tomb is still
# finishing the mount. Observe actual contention before releasing the unlock.
OV_TEST_WATCH_GUARD=yes request event.handle '{"event":"timer","id":"open-files"}' 25 > "$work/queued-output" &
queued=$!
deadline=$((SECONDS+10))
until [[ -f $work/guard-contended ]]; do
    if ! kill -0 "$queued" 2>/dev/null || ((SECONDS >= deadline)); then
        cat "$work/queued-output" >&2
        echo 'Scheduled open-files backup did not reach the held inode guard' >&2; exit 1
    fi
    sleep 0.05
done
finish_worker '.ok and .data.status=="open"'
wait "$queued"
queued=''
jq -e '.ok and .data.status=="success"' "$work/queued-output" >/dev/null
printf 'ok - an independent backup runs during unlock and a queued open-files backup verifies the vault after unlock\n'
