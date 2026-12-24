#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Isolated automation contracts. Never modifies real system units or mounts.
# Sourced adapters consume the shared OV_* variables and mocked commands.
# shellcheck disable=SC1091,SC2034,SC2317
set -euo pipefail
cd "$(dirname "$0")/.."
source lib/octovault/common.sh
source lib/octovault/vault.sh
source lib/octovault/backup.sh
source lib/octovault/events.sh
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
OV_UID=1001
OV_ROOT="$work/state"
OV_LIFECYCLE_DIR="$work/lifecycle"
OV_SYSTEMD_DIR="$work/units"
OV_USER=tester
OV_HOME="$work/home"
OV_PARAMS='{}'
OV_OP=schedule.sync
mkdir -p "$OV_ROOT" "$OV_SYSTEMD_DIR" "$OV_HOME"
log="$work/calls"
: > "$log"
systemctl() { printf '%s\n' "$*" >> "$log"; }
systemd-analyze() { [[ $1 == calendar && $2 == daily ]]; }
busctl() { printf 'u 0\n'; }
findmnt() { [[ $* == *UUID=SAFE-1234* ]]; }
ov_vault_tomb_inventory() { return 1; }
ov_vault_is_open() {
    [[ $(jq -r '.test_open // false' <<<"$1") == true && ! -e $OV_ROOT/test-closed-$(jq -r '.id' <<<"$1") ]]
}
ov_vault_attached() { ov_vault_is_open "$1"; }
ov_vault_prepare_close_app() { printf 'prepare %s\n' "$1" >>"$log"; }
ov_vault_recheck_close_app() { printf 'recheck %s\n' "$1" >>"$log"; return 1; }
ov_as_user() { return 0; }
ov_vault_dispatch() {
    local id
    id=$(ov_require id)
    printf '%s %s\n' "$OV_OP" "$id" >> "$log"
    [[ "$id" != fail ]] || ov_fail busy 'Test lock blocker'
    touch "$OV_ROOT/test-closed-$id"
    ov_ok '{"locked":true}'
}
ov_backup_dispatch() { printf 'backup %s\n' "$(ov_require id)" >> "$log"; ov_ok '{"complete":true}'; }
assert_contains() { grep -q -F -- "$2" "$1" || { printf 'Missing %s in %s\n' "$2" "$1" >&2; exit 1; }; }
assert_json() { jq -e "$2" <<<"$1" >/dev/null; }
ov_save plans daily '{"name":"Daily","trigger":"calendar","calendar":"daily"}'
ov_save plans boot '{"name":"Boot","trigger":"boot","boot_delay_sec":3600}'
ov_save plans manual '{"name":"Manual","trigger":"manual"}'
out=$(ov_event_dispatch)
assert_json "$out" '.ok and .data.synchronized'
assert_contains "$OV_SYSTEMD_DIR/octovault-backup-1001-daily.timer" 'OnCalendar=daily'
assert_contains "$OV_SYSTEMD_DIR/octovault-backup-1001-boot.timer" 'OnBootSec=3600s'
assert_contains "$OV_SYSTEMD_DIR/octovault-backup-1001-manual.service" 'ExecStart=/usr/libexec/octovault/run-plan 1001 manual'
[[ ! -f "$OV_SYSTEMD_DIR/octovault-backup-1001-manual.timer" ]]
assert_contains "$log" 'enable --now'
# Invalid calendar data cannot inject unit directives or destroy previous timers.
ov_save plans unsafe '{"name":"Unsafe","trigger":"calendar","calendar":"daily\nExecStart=/bin/false"}'
if (ov_schedule_sync > "$work/rejected"); then printf 'Unsafe calendar accepted\n' >&2; exit 1; fi
assert_json "$(cat "$work/rejected")" '.error.code == "invalid_schedule"'
[[ -f "$OV_SYSTEMD_DIR/octovault-backup-1001-daily.timer" ]]
rm "$OV_ROOT/plans/unsafe.json"
# Removed plans lose only this owner's generated units.
printf 'untouched\n' > "$OV_SYSTEMD_DIR/octovault-backup-999-other.timer"
rm "$OV_ROOT/plans/boot.json"
ov_schedule_sync
[[ ! -f "$OV_SYSTEMD_DIR/octovault-backup-1001-boot.timer" ]]
[[ -f "$OV_SYSTEMD_DIR/octovault-backup-999-other.timer" ]]
ov_save vaults login '{"name":"Login","open_on":"login","close_on":["sleep","screen-lock"]}'
ov_save vaults manual '{"name":"Manual","open_on":"manual","close_on":["shutdown"]}'
ov_save vaults open '{"name":"Already open","open_on":"login","test_open":true,"close_on":[]}'
OV_OP=event.session OV_PARAMS='{"event":"login"}'
out=$(ov_event_dispatch)
assert_json "$out" '.ok and .data.unlock_requests == ["login"]'
# A previously closed vault must never receive an offer just because it has
# a return policy. Overlapping lock events still produce only one trigger.
ov_save vaults paired '{"open_on":"manual","close_on":["screen-lock","sleep"],"prompt_after_unlock":true,"prompt_after_resume":true,"test_open":true}'
ov_save vaults screen '{"open_on":"screen-unlock","close_on":["screen-lock","sleep"],"test_open":true}'
ov_save vaults already_closed '{"close_on":["screen-lock","sleep"],"prompt_after_unlock":true,"prompt_after_resume":true}'
ov_save vaults unpaired '{"close_on":[],"prompt_after_resume":true}'
OV_PARAMS='{"event":"screen-lock"}'
out=$(
    ov_vault_tomb_inventory() {
        echo inventory >>"$log"
        printf '%s\n' /run/octovault/mounts/1001/paired /run/octovault/mounts/1002/already_closed
    }
    ov_event_dispatch
)
[[ $(grep -Fxc inventory "$log") == 1 ]]
assert_json "$out" '.ok and (.data | .scanned==7 and .selected==4 and .already_closed==2 and .completed==2 and .failed==0)'
assert_contains "$log" 'vault.close paired'
OV_PARAMS='{"event":"sleep"}'
out=$(ov_event_dispatch); assert_json "$out" '.data.delegated_to_system_guard'
out=$(ov_event_close_batch sleep "")
assert_json "$out" '.ok and (.data | .selected==4 and .already_closed==4 and .completed==0 and .failed==0)'
OV_PARAMS='{"event":"screen-unlock"}'
out=$(ov_event_dispatch); assert_json "$out" '.data.unlock_requests == ["screen"]'
OV_PARAMS='{"event":"resume"}'
out=$(ov_event_dispatch); assert_json "$out" '.data.unlock_requests == ["paired"]'
out=$(ov_event_dispatch); assert_json "$out" '.data.unlock_requests == ["paired"]'
# A worker can be interrupted between detach and completion publication.
mv "$OV_LIFECYCLE_DIR/sleep/paired.closed" "$OV_LIFECYCLE_DIR/sleep/paired.closing"
out=$(ov_event_dispatch); assert_json "$out" '.data.unlock_requests == ["paired"]'
[[ -e $OV_LIFECYCLE_DIR/sleep/paired.closed && ! -e $OV_LIFECYCLE_DIR/sleep/paired.closing ]]
# A fresh session for the same UID may not consume a previous desktop's offers.
(OV_EVENT_SESSION_PATH=/org/freedesktop/login1/session/c2; ov_event_bind_session)
out=$(ov_event_dispatch); assert_json "$out" '.data.unlock_requests == []'
# Cancellation after a returned cycle leaves already-closed files alone.
out=$(ov_event_close_batch sleep ""); out=$(ov_event_dispatch)
assert_json "$out" '.data.unlock_requests == []'
ov_event_forget_vault paired
OV_PARAMS='{"event":"screen-unlock"}'
out=$(ov_event_dispatch); assert_json "$out" '.data.unlock_requests == []'
rm "$OV_ROOT/vaults/paired.json" "$OV_ROOT/vaults/already_closed.json" "$OV_ROOT/vaults/unpaired.json" "$OV_ROOT/vaults/screen.json"
OV_PARAMS='{"event":"login","force":true}'
if (ov_event_dispatch > "$work/rejected"); then exit 1; fi
assert_json "$(cat "$work/rejected")" '.error.code == "invalid_event"'
# Backend never turns arbitrary session requests into privileged timer execution.
OV_PARAMS='{"event":"timer","id":"daily"}'
if (ov_event_dispatch > "$work/rejected"); then exit 1; fi
assert_json "$(cat "$work/rejected")" '.error.code == "forbidden"'
OV_OP=event.handle OV_INTERNAL=0
if (ov_event_dispatch > "$work/rejected"); then exit 1; fi
assert_json "$(cat "$work/rejected")" '.error.code == "forbidden"'
OV_INTERNAL=1
if ((EUID == 0)); then
    out=$(ov_event_dispatch)
    assert_json "$out" '.ok and .data.complete'
fi
OV_OP=event.session
# Sleep guard must return failure, never a successful-lock assumption.
ov_save vaults fail '{"name":"Busy","test_open":true,"close_on":["sleep"]}'
OV_PARAMS='{"event":"sleep"}'
if (ov_event_close_batch sleep "" > "$work/rejected"); then exit 1; fi
assert_json "$(cat "$work/rejected")" '.error.code == "event_incomplete"'
[[ $(grep -Fxc 'vault.close fail' "$log") == 2 ]]
rm "$OV_ROOT/vaults/fail.json"
# A missing loop association is insufficient when either mount survives.
# Use the real verification functions with simulated kernel observations.
(
    source lib/octovault/vault.sh
    OV_ROOT="$work/conflict"; OV_LIFECYCLE_DIR="$OV_ROOT/lifecycle"
    ov_save vaults private '{"name":"Private name","file":"/private/file","mountpoint":"/private/mount","close_on":["sleep"]}'
    ov_save vaults excluded '{"close_on":["shutdown"]}'
    ov_vault_dispatch() { touch "$work/wrong-close"; }
    cryptsetup() { printf 'device: /dev/loop4\n'; }
    findmnt() {
        [[ $* == *"--mountpoint $surviving_mount"* ]] || return 1
        printf '/dev/mapper/tomb.unverified\n'
    }
    losetup() { return 0; }
    for surviving_mount in /run/octovault/mounts/1001/private /private/mount; do
        if (ov_event_close_batch sleep "" > "$work/rejected" 2>"$work/diagnostic"); then exit 1; fi
        assert_json "$(cat "$work/rejected")" '.error.code=="event_incomplete"'
        jq -se 'any(.[]; .event=="sleep" and .scanned==2 and .selected==1 and .already_closed==0 and .completed==0 and .failed==1)' "$work/diagnostic" >/dev/null
        if grep -E 'Private name|/private/|1001' "$work/diagnostic"; then exit 1; fi
    done
    # Even a listed private mount must match this record's backing device.
    surviving_mount=/run/octovault/mounts/1001/private
    ov_vault_tomb_inventory() { printf '%s\n' "$surviving_mount"; }
    losetup() { printf '/dev/loop9\n'; }
    if (ov_event_close_batch sleep "" > "$work/rejected" 2>/dev/null); then exit 1; fi
    [[ ! -e $work/wrong-close && ! -e $OV_LIFECYCLE_DIR/sleep/private.closed ]]
)
# Offer recovery can rediscover a vault without replaying backup scheduling.
mkdir -p "$OV_ROOT/events"
printf '{"plan_id":"daily","reason":"sleep"}\n' > "$OV_ROOT/events/interrupted-daily.json"
OV_PARAMS='{"event":"resume","offers_only":true}'
out=$(ov_event_dispatch); assert_json "$out" '.ok'
[[ -f $OV_ROOT/events/interrupted-daily.json ]]
rm "$OV_ROOT/events/interrupted-daily.json"
OV_PARAMS='{"event":"sleep","offers_only":true}'
if (ov_event_dispatch > "$work/rejected"); then exit 1; fi
assert_json "$(cat "$work/rejected")" '.error.code == "invalid_event"'
# Drive notification must correspond to an actual mounted identifier.
OV_OP=event.session OV_PARAMS='{"event":"drive","drive_uuid":"MISSING"}'
if (ov_event_dispatch > "$work/rejected"); then exit 1; fi
assert_json "$(cat "$work/rejected")" '.error.code == "missing_drive"'
ov_save vaults drive '{"name":"Drive","open_on":"drive","drive_uuid":"SAFE-1234","close_on":[]}'
OV_PARAMS='{"event":"drive","drive_uuid":"SAFE-1234"}'
out=$(ov_event_dispatch)
assert_json "$out" '.ok and .data.unlock_requests == ["drive"]'
# A shortcut targets exactly one closed vault. Generic card triggers from
# older releases and other connected keys must never reveal a vault.
(
    OV_ROOT="$work/triggers"
    ov_save vaults hotkey '{"open_on":"shortcut","shortcut":"<Control><Alt>v"}'
    ov_save vaults other '{"open_on":"shortcut","shortcut":"<Control><Alt>p"}'
    ov_save vaults unbound '{"open_on":"token"}'
    ov_save vaults key '{"open_on":"token","token_id":"pgp-D2760001240100000000000001230000"}'
    ov_save vaults unrelated '{"open_on":"token","token_id":"pgp-D2760001240100000000000004560000"}'
    OV_PARAMS='{"event":"login"}'
    out=$(ov_event_dispatch); assert_json "$out" '.data.unlock_requests == []'
    OV_PARAMS='{"event":"shortcut","shortcut_id":"hotkey"}'
    out=$(ov_event_dispatch); assert_json "$out" '.data.unlock_requests == ["hotkey"]'
    ov_save vaults hotkey '{"open_on":"shortcut","shortcut":"<Control><Alt>v","test_open":true}'
    out=$(ov_event_dispatch); assert_json "$out" '.data.unlock_requests == []'
    OV_PARAMS='{"event":"shortcut","shortcut_id":"key"}'
    out=$(ov_event_dispatch); assert_json "$out" '.data.unlock_requests == []'
    ov_as_user() {
        [[ ${*: -1} == /usr/libexec/octovault/key-devices ]] || return 1
        printf '[{"id":"pgp-D2760001240100000000000001230000"}]\n'
    }
    OV_PARAMS='{"event":"token","token_id":"pgp-D2760001240100000000000001230000"}'
    out=$(ov_event_dispatch); assert_json "$out" '.data.unlock_requests == ["key"]'
    OV_PARAMS='{"event":"token","token_id":"pgp-D2760001240100000000000004560000"}'
    out=$(ov_event_dispatch); assert_json "$out" '.data.skipped and .data.reason == "key-unavailable"'
)
# Vault events queue without waiting for another worker under the same user lock.
ov_save plans attached '{"name":"After open","trigger":"vault-open","vault_id":"login"}'
: > "$log"
ov_event_vault_transition vault-open login
assert_contains "$log" 'start --no-block octovault-backup-1001-attached.service'
# Idle emits once per idle episode, then resets once activity resumes.
ov_save plans idle '{"name":"Idle","trigger":"idle","idle_sec":60}'
OV_PARAMS='{"event":"idle","idle_seconds":120}'
out=$(ov_event_dispatch); assert_json "$out" '.data.completed == 1'
out=$(ov_event_dispatch); assert_json "$out" '.data.completed == 0'
OV_PARAMS='{"event":"idle","idle_seconds":0}'
ov_event_dispatch >/dev/null
OV_PARAMS='{"event":"idle","idle_seconds":"08"}'
out=$(ov_event_dispatch); assert_json "$out" '.ok and .data.completed == 0'
OV_PARAMS='{"event":"idle","idle_seconds":120}'
out=$(ov_event_dispatch); assert_json "$out" '.data.completed == 1'
# Metered restrictions postpone; they do not consume the next idle opportunity.
rm "$OV_ROOT/events/idle-idle"
busctl() { printf 'u 1\n'; }
out=$(ov_event_dispatch); assert_json "$out" '.ok and .data.completed == 0'
[[ ! -f "$OV_ROOT/events/idle-idle" ]]
busctl() { printf 'u 0\n'; }
out=$(ov_event_dispatch); assert_json "$out" '.data.completed == 1'
# Interrupted scheduled jobs are retried after resume without unlocking a vault.
printf '{"plan_id":"daily","reason":"sleep"}\n' > "$OV_ROOT/events/interrupted-daily.json"
OV_PARAMS='{"event":"resume"}'
out=$(ov_event_dispatch); assert_json "$out" '.ok and .data.unlock_requests == []'
[[ ! -e "$OV_ROOT/events/interrupted-daily.json" ]]
assert_contains "$log" 'start --no-block octovault-backup-1001-daily.service'
# Independent interrupted jobs start at login. The linked job keeps its marker
# until Tomb is open and the network policy permits a service start.
(
    OV_ROOT="$work/recovery"
    mkdir -p "$OV_ROOT/events"
    : > "$log"
    ov_vault_is_open() {
        jq -e '.test_open == true' <<<"$1" >/dev/null
    }
    rm() {
        if [[ ${*: -1} == "$OV_ROOT/events/interrupted-"* ]] && flock -n "$OV_ROOT/events" true; then
            touch "$work/unlocked-removal"
        fi
        command rm "$@"
    }
    interrupt_plan() { jq -nc --arg id "$1" '{plan_id:$id}' > "$OV_ROOT/events/interrupted-$1.json"; }
    starts() { grep -Fxc "start --no-block octovault-backup-1001-$1.service" "$log" || true; }
    ov_save vaults files '{"open_on":"manual"}'
    ov_save plans first '{"trigger":"calendar"}'
    ov_save plans second '{"trigger":"boot"}'
    ov_save plans linked '{"trigger":"vault-open","vault_id":"files","vault_mode":"open-files"}'
    ov_save plans manual '{"trigger":"manual","vault_id":"files","vault_mode":"open-files"}'
    for id in first second linked; do interrupt_plan "$id"; done
    OV_PARAMS='{"event":"login"}'
    ov_event_dispatch >/dev/null
    [[ $(starts first) == 1 && $(starts second) == 1 && $(starts linked) == 0 ]]
    ov_event_vault_transition vault-open unrelated
    [[ -e $OV_ROOT/events/interrupted-linked.json && $(starts linked) == 0 ]]

    ov_save vaults files '{"test_open":false}'
    ov_event_vault_transition vault-open files
    ov_save vaults files '{"test_open":true}'
    busctl() { printf 'u 1\n'; }
    ov_event_vault_transition vault-open files
    [[ $(starts linked) == 0 && -e $OV_ROOT/events/interrupted-linked.json ]]

    busctl() { printf 'u 0\n'; }
    ov_event_vault_transition vault-open files
    ov_event_dispatch >/dev/null
    [[ $(starts linked) == 1 && $(starts manual) == 0 && ! -e $OV_ROOT/events/interrupted-linked.json ]]
    [[ $(starts first) == 1 && $(starts second) == 1 ]]
    interrupt_plan manual
    ov_event_vault_transition vault-open files
    [[ $(starts linked) == 2 && $(starts manual) == 1 && ! -e $OV_ROOT/events/interrupted-manual.json ]]

    # run-plan may atomically publish a new interruption during the start.
    source lib/octovault/priority.sh
    interrupt_plan first
    systemctl() {
        flock -n "$OV_ROOT/events" true || return 1
        OV_PRIORITY_STATE=$OV_ROOT ov_priority_defer first "new close"
    }
    ov_event_resume_plans
    jq -e '.reason == "new close"' "$OV_ROOT/events/interrupted-first.json" >/dev/null
    [[ ! -e $work/unlocked-removal ]]
)
# Damaged root-owned state cannot silently report a successful lock.
printf '{broken' > "$OV_ROOT/vaults/broken.json"
OV_PARAMS='{"event":"sleep"}'
ov_save vaults undamaged '{"test_open":true,"close_on":["sleep"]}'
if (ov_event_close_batch sleep "" > "$work/rejected" 2>/dev/null); then exit 1; fi
assert_json "$(cat "$work/rejected")" '.error.code == "invalid_state"'
[[ -f $OV_ROOT/test-closed-undamaged ]]
OV_OP=event.session OV_PARAMS='{"event":"login","offers_only":true}'
out=$(ov_event_dispatch); assert_json "$out" '.ok and (.data.unlock_requests | index("login") != null)'
rm "$OV_ROOT/vaults/broken.json"
# One user may have multiple vaults sharing an application requirement.
(
    OV_ROOT="$work/batch"; OV_LIFECYCLE_DIR="$work/batch-reasons"
    mkdir -p "$OV_ROOT"; : >"$log"
    terminal_quiet="$work/terminal-quiet"
    ov_vault_prepare_close_app() {
        printf 'prepare %s\n' "$1" >>"$log"; printf 'initial identities\n' > "$2"
        [[ $1 != ptyxis ]]
    }
    ov_vault_recheck_close_app() {
        [[ -s $2 ]] || return 2
        printf 'recheck %s\n' "$1" >>"$log"; [[ -f $terminal_quiet ]]
    }
    ov_vault_dispatch() {
        local id; id=$(ov_require id)
        printf 'close %s\n' "$id" >> "$log"
        if [[ $id == once && $(grep -Fxc "close $id" "$log") == 1 ]]; then ov_fail busy 'Busy in fixture'; fi
        touch "$OV_ROOT/test-closed-$id"
        if [[ $id == hook ]]; then ov_fail hook_failed 'The post-close hook failed.'; fi
        if [[ $id == verified ]]; then ov_ok '{"status":"closed","warnings":[{"code":"after_close_hook_failed"}]}'; return; fi
        ov_ok '{"locked":true}'
    }
    for id in first second once hook verified; do
        ov_save vaults "$id" '{"test_open":true,"close_on":["screen-lock"],"close_apps":["browsers"]}'
    done
    for id in strict forced; do
        ov_save vaults "$id" '{"test_open":true,"force_close":true,"close_on":["screen-lock"],"close_apps":["browsers","terminals"]}'
    done
    if (ov_event_close_batch screen-lock "" >"$work/rejected"); then exit 1; fi
    for app in firefox chrome chromium ptyxis; do [[ $(grep -Fxc "prepare $app" "$log") == 1 ]]; done
    [[ $(grep -Fxc 'recheck ptyxis' "$log") == 1 && $(grep -Fxc 'close once' "$log") == 2 ]]
    [[ $(grep -Fxc 'close hook' "$log") == 1 && -f $OV_LIFECYCLE_DIR/screen-lock/hook.closed ]]
    ! grep -Eq '^close (strict|forced)$' "$log"
    jq -se 'any(.[]; .error.closure=="closed with warning" and .error.vault_id=="hook") and
        any(.[]; .error.closure=="closed with warning" and .error.vault_id=="verified" and .error.code=="after_close_hook_failed") and
        any(.[]; .error.vault_id=="strict" and .error.code=="apps_still_running")' "$OV_ROOT/diagnostics/"*.json >/dev/null
    touch "$work/terminal-quiet"
    out=$(ov_event_close_batch screen-lock ""); assert_json "$out" '.ok and .data.completed==2'
)
# A browser that never confirmed a clean quit stays blocked throughout this
# transition, even when a later process scan would find nothing running.
for status in 3 4; do (
    OV_ROOT="$work/browser-status-$status"; OV_LIFECYCLE_DIR="$OV_ROOT/reasons"
    : > "$log"
    ov_vault_prepare_close_app() { if [[ $1 == firefox ]]; then return "$status"; fi; }
    ov_vault_recheck_close_app() { echo "unexpected browser recheck" >> "$log"; }
    ov_save vaults guarded '{"test_open":true,"force_close":true,"close_on":["sleep"],"close_apps":["browsers"]}'
    ov_save vaults independent '{"test_open":true,"close_on":["sleep"],"close_apps":["chromium"]}'
    if (ov_event_close_batch sleep "" > "$work/rejected"); then exit 1; fi
    [[ -e $OV_ROOT/test-closed-independent && ! -e $OV_ROOT/test-closed-guarded ]]
    ! grep -Fq 'unexpected browser recheck' "$log"
    if [[ $status == 3 ]]; then code=browser_manual_quit_required; else code=browser_shutdown_unverified; fi
    jq -se --arg code "$code" 'any(.[]; .error.vault_id=="guarded" and .error.code==$code and .error.application=="firefox") and all(.[]; .error.vault_id!="independent")' "$OV_ROOT/diagnostics/"*.json >/dev/null
); done
# A late Firefox restart is discovered inside a vault's final check. A
# Chromium-only vault still closes; a second Firefox vault stays protected.
(
    OV_ROOT="$work/late-app"; OV_LIFECYCLE_DIR="$OV_ROOT/reasons"; : > "$log"
    ov_save vaults a_mixed '{"test_open":true,"close_on":["sleep"],"close_apps":["browsers","firefox"]}'
    ov_save vaults b_chromium '{"test_open":true,"close_on":["sleep"],"close_apps":["chromium"]}'
    ov_save vaults c_firefox '{"test_open":true,"close_on":["sleep"],"close_apps":["firefox"]}'
    ov_vault_app_guard() {
        printf 'final %s %s\n' "$1" "$2" >> "$log"
        [[ $2 != firefox ]]
    }
    ov_vault_dispatch() {
        local id; id=$(ov_require id)
        ov_vault_check_close_apps "$(cat "$OV_ROOT/vaults/$id.json")"
        touch "$OV_ROOT/test-closed-$id"; ov_ok '{"locked":true}'
    }
    if (ov_event_close_batch sleep "" > "$work/rejected"); then exit 1; fi
    [[ -e $OV_ROOT/test-closed-b_chromium && ! -e $OV_ROOT/test-closed-a_mixed && ! -e $OV_ROOT/test-closed-c_firefox ]]
    [[ $(grep -Fxc 'prepare firefox' "$log") == 1 && $(grep -Fxc 'final check firefox' "$log") == 1 ]]
    jq -se '[.[]|select(.error.code=="applications_busy" and .error.application=="firefox")|.error.vault_id] |
        sort==["a_mixed","c_firefox"]' "$OV_ROOT/diagnostics/"*.json >/dev/null
)
# The machine guard keeps an unrelated owner's configuration stable without
# waiting on the backup lock held by that owner's independent active backup.
(
    OV_ROOT="$work/unaffected"; OV_PARAMS='{"event":"sleep"}'
    ov_save vaults quiet '{"close_on":["shutdown"]}'
    exec 8>"$OV_ROOT/backup.lock"; command flock -x 8
    flock() {
        if [[ $1 == -w ]]; then shift 2; command flock -n "$@"; else command flock "$@"; fi
    }
    ov_operation_lock event.handle
    [[ -n ${OV_LOCK_FD:-} && -z ${OV_BACKUP_LOCK_FD:-} ]]
    ! command flock -xn "$OV_ROOT/operation.lock" true
)
printf 'Automation tests passed.\n'
