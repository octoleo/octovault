#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -Eeuo pipefail
umask 077
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
source "$root/lib/octovault/common.sh"
source "$root/lib/octovault/backup.sh"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/source" "$work/page"
# shellcheck disable=SC2034 # Consumed by the sourced repository worker.
OV_BACKUP_TMP="$work/page"
export RESTIC_REPOSITORY="$work/repository" RESTIC_PASSWORD_FILE="$work/key"
cat /proc/sys/kernel/random/uuid >"$RESTIC_PASSWORD_FILE"
# Exercise the public repository action with the fixture's existing repository
# already opened in the same execution scope as the test account.
ov_backup_prepare_repository() { :; }
ov_backup_restic_process() { restic --json "$@"; }
page() ( OV_PARAMS=$2 ov_repository_action "$1" '{}' )
invalid() {
    local result code
    code=$1; shift
    if result=$(page "$@" 2>/dev/null); then return 1; fi
    jq -e --arg code "$code" '.ok==false and .error.code==$code' >/dev/null <<<"$result"
}
data() { jq -e "$1" >/dev/null <<<"$2"; }
restic init >/dev/null
cd "$work/source"
folder=$'batch[*]\n'
mkdir -- "$folder"
printf 'historic content' >"$folder/old[1]"
printf 'both dates' >"$folder/each"
printf 'sibling' >top
restic backup --time '2024-03-02 01:00:00' . >/dev/null
first=$(restic snapshots --json | jq -er 'first.id')
rm -- "$folder/old[1]"
printf 'changed' >"$folder/each"
printf 'new' >"$folder/recent"
restic backup --time '2024-03-03 01:00:00' . >/dev/null
latest=$(restic snapshots --json | jq -er 'max_by(.time).id')
[[ $latest != "$first" ]]

result=$(page snapshots '{"page_size":1}')
jq -e --arg id "$latest" '.data|.items[0].id==$id and .offset==0 and .next_offset==1' >/dev/null <<<"$result"
result=$(page snapshots '{"page_size":1,"offset":1}')
jq -e --arg id "$first" '.data|.items[0].id==$id and .next_offset==null' >/dev/null <<<"$result"
result=$(page files '{"page_size":10}')
jq -e --arg id "$latest" --arg dir "$folder" '.data|.snapshot==$id and .path=="/" and (.paths|length)>0 and
    (.items|map(.name)|sort)==([$dir,"top"]|sort)' >/dev/null <<<"$result"
query_json=$(jq -nc --arg dir "/$folder" --arg snap "$first" '{path:$dir,snapshot:$snap,page_size:1}')
result=$(page files "$query_json")
jq -e --arg dir "/$folder" '.data|.path==$dir and .next_offset==1 and .items[0].name=="each"' >/dev/null <<<"$result"
result=$(page files "$(jq '.offset=1' <<<"$query_json")")
jq -e --arg path "/$folder/old[1]" '.data|.next_offset==null and .items[0].path==$path' >/dev/null <<<"$result"

result=$(page find '{"pattern":"each","page_size":1}')
data '.data|.next_offset==1 and (.items[0]|.time and .hostname and .type=="file")' "$result"
next=$(page find '{"pattern":"each","page_size":1,"offset":1}')
jq -ne --argjson a "$result" --argjson b "$next" --arg old "$first" --arg new "$latest" '
    $b.data.next_offset==null and ([$a.data.items[0].snapshot,$b.data.items[0].snapshot]|sort)==([$old,$new]|sort)' >/dev/null
result=$(page find "$(jq -nc --arg snap "$first" '{pattern:"old*",page_size:10,snapshot:$snap}')")
jq -e --arg id "$first" --arg path "/$folder/old[1]" '
    .data.items|length==1 and .[0].snapshot==$id and .[0].path==$path and (.[0].time|startswith("2024-03-02"))' >/dev/null <<<"$result"
result=$(page find "$(jq -nc --arg snap "$latest" '{pattern:"old*",page_size:10,snapshot:$snap}')")
data '.data|.items==[] and .next_offset==null' "$result"
invalid invalid_parameter snapshots '{"page_size":0}'
invalid invalid_parameter snapshots '{"page_size":101}'
invalid invalid_parameter snapshots '{"offset":0.5}'
invalid invalid_path files '{"page_size":10,"path":"/a/../b"}'
invalid invalid_path files '{"page_size":10,"path":"/a\u0000b"}'

# Two simultaneous snapshots may come from different hosts. Restic does not
# supply a stable tie break in find output; page-by-page retrieval must.
printf 'another revision' >"$folder/each"
restic backup --time '2024-03-03 01:00:00' . >/dev/null
restic snapshots --json | jq -c 'sort_by([.time,.id]) | group_by(.time) | reverse | flatten | map(.id)' >"$work/order"
for index in 0 1 2; do
    result=$(page find "$(jq -nc --argjson offset "$index" '{pattern:"each",page_size:1,offset:$offset}')")
    jq -e --slurpfile order "$work/order" --argjson i "$index" '
        .data.items[0].snapshot==$order[0][$i] and .data.next_offset==(if $i==2 then null else $i+1 end)' >/dev/null <<<"$result"
done
# Compare a page starting inside one snapshot and ending inside another with
# the native per-snapshot search results in the required chronological order.
while IFS= read -r snapshot_id; do
    restic --json find --snapshot "$snapshot_id" -- '*' |
        jq -c '.[]|.snapshot as $id|.matches[]|{snapshot:$id,path,type}'
done < <(jq -r '.[]' "$work/order") >"$work/hits"
result=$(page find '{"pattern":"*","page_size":4,"offset":2}')
jq -e --slurpfile hits "$work/hits" '.data|(.items|map({snapshot,path,type}))==$hits[2:6] and .next_offset==6' >/dev/null <<<"$result"
result=$(page find "$(jq -nc --arg id "$first" '{patterns:["old*","each"],snapshot:$id,page_size:10}')")
jq -e --arg snap "$first" --arg dir "/$folder" '.data.items |
    all(.[];.snapshot==$snap) and (map(.path)|sort)==([$dir+"/each",$dir+"/old[1]"]|sort)' >/dev/null <<<"$result"
invalid invalid_parameter find '{"patterns":["one"],"pattern":"two","page_size":10}'

# Simulate a private engine pipe with unusually large UTF-8 paths. The row
# count alone is insufficient to stay under the service's job transport limit.
ov_backup_restic_process() {
    jq -nc --arg snap "$latest" '{id:$snap,time:"2024-03-03T01:00:00Z",paths:["/"],hostname:"host",struct_type:"snapshot"},
        (range(100) as $n | (("é"*1800)+($n|tostring)) as $name |
        {struct_type:"node",type:"file",size:4,path:("/"+$name),name:$name})'
}
page files '{"page_size":100}' >"$work/large"
count=$(jq -er '.data|.next_offset|select(.>0 and .<100)' "$work/large")
[[ $(wc -c <"$work/large") -lt 220000 ]]
jq -e --argjson n "$count" '.data.items|length==$n' "$work/large" >/dev/null
page files "$(jq -nc --argjson n "$count" '{offset:$n,page_size:100}')" >"$work/next"
jq -e --argjson n "$count" '.data.items[0].name==(("é"*1800)+($n|tostring))' "$work/next" >/dev/null

# A nonzero Restic status or invalid JSON cannot publish a successful page,
# even when valid rows have already reached the parser.
ov_backup_restic_process() { printf '%s\n' '[]'; return 11; }
invalid repository_locked snapshots '{"page_size":1}'
ov_backup_restic_process() { printf '%s\n' '[{"path":'; }
invalid invalid_output snapshots '{"page_size":1}'
printf 'ok - paginated Restic history, directory browsing, dated searches and bounded responses\n'
