#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Exercise native client/daemon framing, identity handling, jobs and cancellation.
set -euo pipefail
cd "$(dirname "$0")/.."
for command in pkg-config cc dbus-run-session jq gdbus timeout; do
    command -v "$command" >/dev/null || { printf 'Required test dependency missing: %s\n' "$command" >&2; exit 1; }
done
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cat > "$work/backend" <<'BACKEND'
#!/usr/bin/env bash
set -euo pipefail
work=$(dirname -- "$0")
request=$(cat)
case $(jq -r .op <<<"$request") in
    vault.update)
        if jq -e '(.params.fido2 == null or .params.fido2 == {pin:"fixture-pin"}) and .params.password == "fixture-original"' <<<"$request" >/dev/null; then
            printf '%s\n' '{"ok":true,"data":{"verified":true}}'
            exit 0
        fi
        ;;
    vault.open|task.open)
        if jq -e '.params.fido2_pin == "fixture-pin" and .params.fido2_generation == "current"' <<<"$request" >/dev/null; then
            printf '%s\n' '{"ok":true,"data":{"verified":true}}'
            exit 0
        fi
        ;;
    backup.run)
        printf '{"stage":"backup","message":"Backing up","percent":10}\n' >&2
        if jq -e '.params.await_cancel == true' <<<"$request" >/dev/null; then
            : > "$work/cancel-worker-started"
            until [[ -e $work/release-cancel-worker ]]; do sleep .05; done
        elif jq -e '.params.hold == true' <<<"$request" >/dev/null; then
            : > "$work/backup-started"
            until [[ -e $work/release-backup ]]; do sleep .05; done
        else sleep 20; fi
        ;;
    vault.list|destination.list|repository.list|backup.list)
        if jq -e '.params.hold == true' <<<"$request" >/dev/null; then
            if [[ -e $work/hold-reader-shutdown ]]; then
                trap ': > "$work/reader-termination-started"; until [[ -e $work/release-reader-shutdown ]]; do sleep .01; done; : > "$work/reader-exited"; exit 143' TERM
                : > "$work/reader-started"
            fi
            printf '%s\n' "$(jq -r .op <<<"$request")" >> "$work/inventory-started"
            until [[ -e $work/release-inventory ]]; do sleep .05; done
        fi
        ;;
    vault.close)
        if [[ -e $work/hold-reader-shutdown ]]; then
            : > "$work/close-started"
            [[ -e $work/reader-exited ]] || : > "$work/close-before-reader-exit"
            until [[ -e $work/release-close ]]; do sleep .01; done
        fi
        ;;
    backup.save)
        if [[ -e $work/backup-started && ! -e $work/release-backup ]]; then : > "$work/write-during-backup"; fi
        if ! mkdir "$work/mutating" 2>/dev/null; then : > "$work/overlapping-writes"; exit 1; fi
        printf 'write\n' >> "$work/writes-started"
        sleep .05
        rmdir "$work/mutating"
        ;;
    repository.recovery|diagnostic.list)
        if [[ -e $work/backup-started && ! -e $work/release-backup ]]; then : > "$work/ordinary-read-during-backup"; fi
        ;;
    vault.search) printf 'non JSON private diagnostic\n' >&2; printf 'not JSON'; exit 1 ;;
esac
jq -cn --argjson request "$request" --arg uid "$1" '{ok:true,data:{uid:$uid,request:$request}}'
BACKEND
chmod 755 "$work/backend"
cat > "$work/priority-backend" <<'PRIORITY'
#!/usr/bin/env bash
set -euo pipefail
work=$(dirname -- "$0")
printf '%s\n' "$1" > "$work/priority-called"
exec "$work/backend" "$@"
PRIORITY
chmod 755 "$work/priority-backend"
# Test-only binary: private bus and compile-time authorization bypass. Never installed.
read -r -a cflags <<<"$(pkg-config --cflags gio-2.0 gio-unix-2.0 json-glib-1.0 libfido2 openssl)"
read -r -a libs <<<"$(pkg-config --libs gio-2.0 gio-unix-2.0 json-glib-1.0 libfido2 openssl)"
cc -std=c11 -Wall -Wextra -Werror -DOCTOVAULT_TEST "-DOV_BACKEND_PATH=\"$work/backend\"" \
    "-DOV_PRIORITY_BACKEND_PATH=\"$work/priority-backend\"" \
    -Isrc/service "${cflags[@]}" src/service/daemon.c src/service/client.c -o "$work/daemon" "${libs[@]}"
cc -std=c11 -Wall -Wextra -Werror -DOCTOVAULT_TEST -Isrc/service "${cflags[@]}" \
    src/service/cli.c src/service/client.c -o "$work/cli" "${libs[@]}"
cc -std=c11 -Wall -Wextra -Werror -DOCTOVAULT_TEST -Isrc/service "${cflags[@]}" \
    tests/service/job_client.c src/service/client.c -o "$work/job-client" "${libs[@]}"
cat > "$work/exercise" <<'EXERCISE'
#!/usr/bin/env bash
set -Eeuo pipefail
work=$1
stage='starting the private test service'
# Report the failed check without printing a request or its secret fields.
trap 'status=$?; printf "Service test failed during %s (line %s, exit %s).\n" "$stage" "$LINENO" "$status" >&2; exit "$status"' ERR
"$work/daemon" & daemon=$!
trap 'kill "$daemon" 2>/dev/null || true; wait "$daemon" || true' EXIT
ready=false
for _ in {1..50}; do
    if gdbus introspect --session --dest io.vdm.OctoVault1 --object-path /io/vdm/OctoVault1 >/dev/null 2>&1; then ready=true; break; fi
    sleep .05
done
[[ $ready == true ]]
stage='CLI version and typed request framing'
"$work/cli" --version | grep -q OctoVault
output=$("$work/cli" --json vault create --size-gb 1.5 --name 'My documents' --close-on sleep --close-on shutdown --close-apps browsers --close-apps terminals --force-close false)
jq -e --arg uid "$(id -u)" '.ok and .data.uid == $uid and .data.request.params.size_gb == "1.5" and .data.request.params.close_on == ["sleep","shutdown"] and .data.request.params.close_apps == ["browsers","terminals"] and .data.request.params.force_close == false' <<<"$output" >/dev/null
stage='delivering isolated vault credentials over an anonymous descriptor'
for request in '{"op":"vault.update","params":{"id":"sample","password":"fixture-original","fido2":null}}' \
    '{"op":"vault.update","params":{"id":"sample","password":"fixture-original","fido2":{"pin":"fixture-pin"}}}' \
    '{"op":"vault.update","params":{"id":"sample","password":"fixture-original","fido2_method":"passphrase","fido2":{"pin":"fixture-pin"}}}' \
    '{"op":"vault.update","params":{"id":"sample","password":"fixture-original","fido2_method":"tomb-key","fido2":{"pin":"fixture-pin"}}}' \
    '{"op":"task.open","params":{"id":"sample","fido2_pin":"fixture-pin","fido2_credential":"key","fido2_generation":"current"}}'; do
    printf '%s\n' "$request" | "$work/cli" --json request - | jq -e '.data.verified == true' >/dev/null
done
# Direct submitters cannot put a token PIN in the ordinary string message or
# omit the descriptor and obtain the FIDO path with an empty PIN marker.
if gdbus call --session --dest io.vdm.OctoVault1 --object-path /io/vdm/OctoVault1 \
    --method io.vdm.OctoVault1.Submit '{"op":"vault.open","params":{"id":"sample","fido2_pin":"","fido2_generation":"current"}}' \
    >"$work/bare-private" 2>&1; then exit 1; fi
grep -q 'io.vdm.OctoVault1.InvalidRequest' "$work/bare-private"
stage='preserving decimal capacity through client and service'
output=$("$work/cli" --json vault create --size-gb 0.05 --name 'Small vault')
jq -e '.ok and .data.request.params.size_gb == "0.05"' <<<"$output" >/dev/null
stage='rejecting command-line secrets and identity overrides'
if "$work/cli" --json vault open --id x --password do-not-leak >"$work/rejected"; then exit 1; fi
if grep -q 'do-not-leak' "$work/rejected"; then printf 'Rejected credential appeared in client output.\n' >&2; exit 1; fi
if printf '{"op":"vault.list","params":{"uid":999}}' | "$work/cli" --json request - >"$work/identity"; then exit 1; fi
jq -e '.ok == false' "$work/identity" >/dev/null
if printf '{"op":"event.handle","params":{"event":"sleep"}}' | "$work/cli" --json request - >"$work/internal"; then exit 1; fi
jq -e '.ok == false' "$work/internal" >/dev/null
if "$work/cli" --json vault create --size-gb NaN >"$work/nan"; then exit 1; fi
stage='handling invalid backend output without disclosing raw diagnostics'
if "$work/cli" --json vault search --id x --query x >"$work/invalid"; then exit 1; fi
jq -e '.error.code == "BACKEND_FAILURE"' "$work/invalid" >/dev/null
if grep -q 'private diagnostic' "$work/invalid"; then printf 'Raw backend diagnostics appeared in client output.\n' >&2; exit 1; fi
stage='binding jobs to the requesting connection'
mkfifo "$work/input" "$work/output"
"$work/job-client" <"$work/input" >"$work/output" & owner=$!
exec {job_input_fd}>"$work/input"
exec {job_output_fd}<"$work/output"
trap 'touch "$work/release-cancel-worker"; kill "$owner" "$daemon" 2>/dev/null || true; wait "$owner" "$daemon" 2>/dev/null || true' EXIT
job() {
    local result payload
    printf '%s\t%s\n' "$1" "$2" >&"$job_input_fd"
    IFS=$'\t' read -r -t 10 result payload <&"$job_output_fd" || return 1
    if [[ $result == ok ]]; then printf '%s\n' "$payload"; return; fi
    printf '%s\n' "$payload" >&2
    return 1
}
submit() { job submit "$1"; }
id=$(submit '{"op":"backup.run","params":{"await_cancel":true}}')
[[ -n $id ]]
for _ in {1..50}; do [[ ! -e $work/cancel-worker-started ]] || break; sleep .05; done
[[ -e $work/cancel-worker-started ]]
# Use bare D-Bus calls from another connection. The management CLI requests
# authorization first, which tests a different path from direct job isolation.
for operation in get cancel; do
    response=$(printf '%s\t%s\n' "$operation" "$id" | "$work/job-client")
    [[ $response == $'error\tio.vdm.OctoVault1.NotFound' ]]
done
job get "$id" | jq -e '.state == "running"' >/dev/null
stage='cancelling an asynchronous job'
job cancel "$id" | jq -e '.cancelled' >/dev/null
for _ in {1..40}; do
    result=$(job get "$id")
    [[ $(jq -r .state <<<"$result") == cancelled ]] && break
    sleep .1
done
jq -e '.state == "cancelled" and .result.error.code == "CANCELLED"' <<<"$result" >/dev/null
[[ ! -e $work/priority-called ]]
# A close takes priority without blindly cancelling a different backup.
stage='prioritizing vault locking over a running backup'
id=$(submit '{"op":"backup.run","params":{}}')
timeout 10 "$work/cli" --json vault close --id x | jq -e '.ok and .data.request.op == "vault.close"' >/dev/null
[[ $(cat "$work/priority-called") == "$(id -u)" ]]
job get "$id" | jq -e '.state == "running"' >/dev/null
job cancel "$id" | jq -e '.cancelled' >/dev/null
# A long backup and a full operation queue must not hide saved inventory.
# Hold all four inventory workers to exercise their independent capacity bound.
stage='reading inventory while the ordinary operation queue is full'
backup=$(submit '{"op":"backup.run","params":{"hold":true}}')
[[ -n $backup ]]
for _ in {1..40}; do [[ ! -e $work/backup-started ]] || break; sleep .05; done
[[ -e $work/backup-started ]]
ordinary=()
for operation in repository.recovery diagnostic.list {1..13}; do
    [[ $operation == repository.recovery || $operation == diagnostic.list ]] || operation=backup.save
    id=$(submit "$(jq -cn --arg op "$operation" '{op:$op,params:{}}')")
    [[ -n $id ]]; ordinary+=("$id")
done
if submit '{"op":"backup.save","params":{}}' >"$work/queue-full" 2>"$work/queue-error"; then exit 1; fi
grep -q 'io.vdm.OctoVault1.Busy' "$work/queue-error"
inventory=()
for operation in vault.list destination.list repository.list backup.list; do
    id=$(submit "$(jq -cn --arg op "$operation" '{op:$op,params:{hold:true}}')")
    [[ -n $id ]]; inventory+=("$id")
done
for _ in {1..40}; do
    [[ ! -f $work/inventory-started || $(wc -l <"$work/inventory-started") != 4 ]] || break
    sleep .05
done
[[ -f $work/inventory-started && $(wc -l <"$work/inventory-started") == 4 ]]
if submit '{"op":"vault.list","params":{}}' >"$work/read-full" 2>"$work/read-error"; then exit 1; fi
grep -q 'io.vdm.OctoVault1.Busy' "$work/read-error"
job get "$backup" | jq -e '.state == "running"' >/dev/null
for id in "${ordinary[@]}"; do job get "$id" | jq -e '.state == "queued"' >/dev/null; done
: > "$work/release-inventory"
for id in "${inventory[@]}"; do
    for _ in {1..40}; do
        result=$(job get "$id")
        [[ $(jq -r .state <<<"$result") == succeeded ]] && break
        sleep .05
    done
    jq -e '.state == "succeeded" and .result.ok' <<<"$result" >/dev/null
done
for collection in vault destination repository backup; do
    timeout 5 "$work/cli" --json "$collection" list | jq -e .ok >/dev/null
done
job get "$backup" | jq -e '.state == "running"' >/dev/null
[[ ! -e $work/write-during-backup && ! -e $work/ordinary-read-during-backup && ! -e $work/writes-started ]]
stage='preserving mutation serialization after concurrent inventory reads'
: > "$work/release-backup"
for id in "$backup" "${ordinary[@]}"; do
    for _ in {1..80}; do
        result=$(job get "$id")
        [[ $(jq -r .state <<<"$result") == succeeded ]] && break
        sleep .05
    done
    jq -e '.state == "succeeded" and .result.ok' <<<"$result" >/dev/null
done
[[ ! -e $work/overlapping-writes && $(wc -l <"$work/writes-started") == 13 ]]
# A reader can hold files inside a live mount. Cancel and drain it before
# unmounting, and exclude new inventory until the priority close finishes.
stage='draining inventory before priority vault locking'
rm -- "$work/release-inventory"
: > "$work/hold-reader-shutdown"
reader=$(submit '{"op":"vault.list","params":{"hold":true}}')
for _ in {1..40}; do [[ ! -e $work/reader-started ]] || break; sleep .05; done
[[ -e $work/reader-started ]]
close=$(submit '{"op":"vault.close","params":{"id":"x"}}')
for _ in {1..40}; do [[ ! -e $work/reader-termination-started ]] || break; sleep .05; done
[[ -e $work/reader-termination-started && ! -e $work/close-started ]]
if submit '{"op":"destination.list","params":{}}' >"$work/close-gate" 2>"$work/close-gate-error"; then exit 1; fi
grep -q 'io.vdm.OctoVault1.Busy' "$work/close-gate-error"
: > "$work/release-reader-shutdown"
for _ in {1..40}; do [[ ! -e $work/close-started ]] || break; sleep .05; done
[[ -e $work/close-started && ! -e $work/close-before-reader-exit ]]
job get "$reader" | jq -e '.state == "cancelled"' >/dev/null
if submit '{"op":"vault.list","params":{}}' >"$work/close-gate" 2>"$work/close-gate-error"; then exit 1; fi
grep -q 'io.vdm.OctoVault1.Busy' "$work/close-gate-error"
: > "$work/release-close"
for _ in {1..40}; do
    result=$(job get "$close")
    [[ $(jq -r .state <<<"$result") == succeeded ]] && break
    sleep .05
done
jq -e '.state == "succeeded" and .result.ok' <<<"$result" >/dev/null
: > "$work/release-inventory"
# Complete results do not consume the active-job allowance; repeated dashboard refresh works.
stage='repeated dashboard refresh after completed jobs'
for _ in {1..20}; do "$work/cli" --json vault list | jq -e .ok >/dev/null; done
printf 'Native service and CLI tests passed.\n'
EXERCISE
chmod 755 "$work/exercise"
dbus-run-session -- "$work/exercise" "$work"
