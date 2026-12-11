#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Exercise the real encrypted account store using an isolated host key.
set -Eeuo pipefail
umask 077
cd "$(dirname "$0")/.."
source lib/octovault/common.sh
source lib/octovault/activity.sh

activity_tmp=$(mktemp -d)
trap 'rm -rf -- "$activity_tmp"' EXIT
OV_ROOT=$activity_tmp/account
OV_UID=1000
mkdir -m 0700 "$OV_ROOT" "$activity_tmp/host"
export SYSTEMD_CREDENTIAL_SECRET="$activity_tmp/host/credential.secret"
if ! printf test | systemd-creds encrypt --name=probe --with-key=auto - "$activity_tmp/probe" 2>/dev/null; then
    [[ ${CI:-false} != true ]] || { echo 'CI requires real credential encryption' >&2; exit 1; }
    echo 'Activity test requires working systemd host credential encryption'
    exit 0
fi

ov_save repositories example-check '{"execution_scope":"system"}'
OV_PARAMS='{"id":"example-check","password":"private-text-for-test"}'
OV_OP=repository.check
if (ov_activity_encrypt() { return 1; }; ov_activity_store activity.list >/dev/null); then
    echo 'Activity reported an empty log with encryption unavailable' >&2
    exit 1
fi
ov_activity_start
ov_activity_store activity.list | jq -e '.data|length==1 and .[0].status=="running" and .[0].resource_id=="example-check" and (.[0]|has("worker_pid")|not)' >/dev/null
OV_ERROR_FILE=$activity_tmp/failure
report=$(ov_new_id)
jq -n --arg id "$report" '{error:{code:"repository_locked",diagnostic_id:$id,message:"private-text-for-test"}}' >"$OV_ERROR_FILE"
ov_activity_finish 1
ov_activity_store activity.list | jq -e --arg report "$report" '.data[0] | .status=="failed" and .error_code=="repository_locked" and .diagnostic_id==$report and (has("message")|not)' >/dev/null
OV_EXECUTION_SCOPE=personal
ov_activity_store activity.list | jq -e '.data==[]' >/dev/null
OV_OP=repository.check
# A personal worker may receive a rejected system-resource ID. Do not record it.
ov_activity_start
ov_activity_finish 0
archive_id=$(ov_activity_store activity.archive | jq -er '.data | select(.count==1) | .id')
OV_PARAMS=$(jq -cn --arg id "$archive_id" '{$id}')
ov_activity_store activity.read | jq -e '.data|length==1 and .[0].operation=="repository.check" and (.[0]|has("resource_id")|not)' >/dev/null
OV_EXECUTION_SCOPE=system
OV_PARAMS='{}'
ov_activity_store activity.list | jq -e '.data|length==1 and .[0].operation=="repository.check"' >/dev/null

# Recreate the exact two-file crash boundary after publishing an archive and
# before cleaning its previous current generation. A fresh reader finishes it.
cp "$OV_ROOT/activity/current.cred" "$activity_tmp/before"
system_archive=$(ov_activity_store activity.archive | jq -er '.data.id')
cp "$activity_tmp/before" "$OV_ROOT/activity/current.cred"
ov_activity_store activity.list | jq -e '.data==[]' >/dev/null
ov_activity_store activity.archives | jq -e '.data|length==2' >/dev/null
OV_EXECUTION_SCOPE=personal
ov_activity_store activity.archives | jq -e --arg id "$archive_id" '.data|length==1 and .[0].id==$id and .[0].count==1' >/dev/null
OV_PARAMS=$(jq -cn --arg id "$system_archive" '{$id}')
if ov_activity_store activity.read >/dev/null; then echo 'Personal access opened a system-only archive' >&2; exit 1; fi
OV_PARAMS='{}'
OV_EXECUTION_SCOPE=system
OV_ERROR_FILE=''
# An abandoned worker must stop appearing as running when the next client opens.
(ov_activity_start)
ov_activity_store activity.list | jq -e '.data|length==1 and .[0].status=="interrupted"' >/dev/null
# Concurrent worker processes each publish one terminal record.
worker_pids=()
for _ in {1..4}; do (ov_activity_start && ov_activity_finish 0) & worker_pids+=("$!"); done
for worker_pid in "${worker_pids[@]}"; do wait "$worker_pid"; done
ov_activity_store activity.list | jq -e '.data|length==5 and ([.[].id]|unique|length)==5' >/dev/null

# Seed the threshold with the production codec, then complete a real operation.
directory=$OV_ROOT/activity
ledger=$(jq -cn --arg generation "$(ov_new_id)" '{$generation,entries:[range(99)|{id:tostring,scope:"system",operation:"backup.run",started_at:"2026-01-01T00:00:00Z",status:"succeeded"}]}')
ov_activity_save
ov_activity_start
running_id=$OV_ACTIVITY_ID
(ov_activity_start && ov_activity_finish 0)
ov_activity_store activity.list | jq -e --arg id "$running_id" '.data|length==1 and .[0].id==$id and .[0].status=="running"' >/dev/null
auto_id=$(ov_activity_store activity.archives | jq -er '.data[0] | select(.count==100) | .id')
OV_PARAMS=$(jq -cn --arg id "$auto_id" '{$id,offset:96,limit:10}')
# Equal timestamps retain reverse insertion order; UUID/ID lexicographic order
# would place a different entries at the end of this page.
ov_activity_store activity.read | jq -e '.data | map(.id)==["3","2","1","0"]' >/dev/null
OV_PARAMS='{}'
ov_activity_finish 143
ov_activity_store activity.list | jq -e '.data[0].status=="cancelled"' >/dev/null
[[ $(stat -c %a "$directory") == 700 && $(stat -c %a "$directory/current.cred") == 600 ]]
if grep -rEq 'private-text-for-test|repository_locked|repository.check|backup.run' "$directory"; then
    echo 'Activity contains plaintext operation material' >&2; exit 1
fi
# An account cannot read copied ciphertext under its own credential name.
OV_UID=1001
if ov_activity_store activity.list >/dev/null; then echo 'Activity accepted another account credential' >&2; exit 1; fi
echo 'activity: encrypted current and archive lifecycle, access, recovery, rotation and concurrency passed'
