#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -Eeuo pipefail
umask 077
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
source "$root/lib/octovault/common.sh"
source "$root/lib/octovault/backup.sh"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

# Restic stores arbitrary Linux filename bytes losslessly but its JSON views
# can present two distinct nodes with the same path. Exercise the worker after
# repository credential preparation with a real, disposable repository.
export RESTIC_REPOSITORY="$work/repo" RESTIC_PASSWORD_FILE="$work/password"
cat /proc/sys/kernel/random/uuid >"$RESTIC_PASSWORD_FILE"
# shellcheck disable=SC2034 # Sourced worker variables.
OV_RESTIC_REPOSITORY=$RESTIC_REPOSITORY OV_RESTIC_PASSWORD_FILE=$RESTIC_PASSWORD_FILE
# shellcheck disable=SC2034
OV_UID=$(id -u) OV_USER=$(id -un) OV_HOME="$work" OV_ROOT="$work/state" OV_BACKUP_TMP="$work/runtime" OV_RESTORE_TARGET_HELPER="$root/build/restore-target"
# shellcheck disable=SC2034
OV_RESTIC_OPTIONS=() OV_RESTIC_ENV=()
make -s -C "$root" build/restore-target
ov_backup_prepare_repository() { :; }
request() ( OV_PARAMS=$2 ov_repository_action "$1" '{}' )
ambiguous() {
    local result
    if result=$(request "$@" 2>/dev/null); then return 1; fi
    jq -e '.ok==false and .error.code=="ambiguous_path"' >/dev/null <<<"$result"
}

raw=$'item-\xff'; replacement=$'item-\xef\xbf\xbd'; unicode=$'caf\xc3\xa9'
archive="$work/source/parent"
mkdir -p "$archive/$raw-dir" "$archive/$replacement-dir" "$OV_BACKUP_TMP" "$OV_ROOT"
printf 'legacy bytes\n' >"$archive/$raw"
printf 'genuine replacement character\n' >"$archive/$replacement"
printf 'a distinct Unicode name\n' >"$archive/$unicode"
printf 'raw directory\n' >"$archive/$raw-dir/leaf"
printf 'UTF-8 directory\n' >"$archive/$replacement-dir/leaf"
restic init -q
(cd "$work/source" && restic backup -q .)
snapshot=$(restic snapshots --json | jq -er 'first.id')

query=$(jq -nc --arg snap "$snapshot" '{snapshot:$snap,path:"/parent",page_size:30}')
listing=$(request files "$query")
jq -e --arg name "$replacement" '.data.items|map(select(.name==$name))|length==2' >/dev/null <<<"$listing"
path=$(jq -er --arg name "$replacement" 'first(.data.items[]|select(.name==$name)).path' <<<"$listing")
directory=$(jq -er --arg name "$replacement-dir" 'first(.data.items[]|select(.name==$name)).path' <<<"$listing")
query=$(jq --arg dir "$directory" '.path=$dir' <<<"$query")
ambiguous files "$query"
ambiguous files "$(jq 'del(.page_size)' <<<"$query")"
query=$(jq -nc --arg snap "$snapshot" --arg target "$work/rejected" --arg path "$path" \
    '{snapshot:$snap,location:"alternate",overwrite:"always",target:$target,literal_path:$path}')
ambiguous restore "$query"
ambiguous restore "$(jq --arg dir "$directory" 'del(.literal_path)|.literal_paths=["/parent",($dir+"/leaf")]' <<<"$query")"
[[ ! -e $work/rejected ]]

result=$(request restore "$(jq --arg target "$work/unicode" --arg path "/parent/$unicode" '.target=$target|.literal_path=$path' <<<"$query")")
jq -e '.ok and .data.verified' >/dev/null <<<"$result"
cmp "$archive/$unicode" "$work/unicode/parent/$unicode"
[[ ! -e $work/unicode/parent/$replacement && ! -e $work/unicode/parent/$raw ]]
result=$(request restore "$(jq --arg target "$work/recovered" '.target=$target|.literal_path="/parent"' <<<"$query")")
jq -e '.ok and .data.verified' >/dev/null <<<"$result"
for name in "$raw" "$replacement" "$unicode" "$raw-dir/leaf" "$replacement-dir/leaf"; do
    cmp "$archive/$name" "$work/recovered/parent/$name"
done
printf 'ok - ambiguous archived bytes refuse literal selection, distinct Unicode and containing folders restore exactly\n'
