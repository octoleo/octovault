#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=lib/octovault/common.sh
source lib/octovault/common.sh
# shellcheck source=lib/octovault/restore-result.sh
source lib/octovault/restore-result.sh

work=$(mktemp -d)
trap 'chmod -R u+rwx -- "$work"; rm -rf -- "$work"' EXIT
export RESTIC_REPOSITORY="$work/repo" RESTIC_PASSWORD=temporary-test-password
OV_BACKUP_TMP="$work/worker"
OV_RETAINED_PATHS=()
mkdir -p "$OV_BACKUP_TMP" "$work/source/docs/empty" "$work/source/blocked/sub" "$work/target"
name=$'part [1]: final\nnotes'
printf 'expected\n' >"$work/source/docs/$name"
printf 'restorable\n' >"$work/source/docs/good"
printf 'unavailable\n' >"$work/source/blocked/sub/file"
restic init -q
(cd "$work/source" && restic backup -q .)
snapshot=$(restic snapshots --json | jq -er '.[0].id')
target="$work/target"
ov_backup_restic_process() { restic --json "$@"; }
restore() {
    ov_restore_run "$snapshot" "$target" "$1" restore "$snapshot" --target "$target" --verify "${@:2}"
}
OV_PARAMS='{"restore_scope":"selection"}'
jq -nc --arg file "/docs/$name" '[$file]' >"$OV_BACKUP_TMP/selection"
result=$(restore always --include '/docs/part*')
jq -e --arg dst "$target" --arg snap "$snapshot" '
    .ok and (.data|.restored==1 and .failed==0 and .verified and .location==$dst and .snapshot==$snap)' <<<"$result" >/dev/null
cmp -- "$work/source/docs/$name" "$target/docs/$name"
if [[ $(restic restore --help) == *--overwrite* ]]; then
    printf 'keep my version' >"$target/docs/$name"
    result=$(restore never --overwrite never --include '/docs/part*')
    jq -e '.data|.status=="skipped" and .restored==0 and .skipped==1 and (.verified|not)' <<<"$result" >/dev/null
    [[ $(<"$target/docs/$name") == "keep my version" ]]
fi
printf '%s\n' '["/docs/empty"]' >"$OV_BACKUP_TMP/selection"
result=$(restore always --include /docs/empty)
jq -e '.data|.restored==1 and .status=="restored"' <<<"$result" >/dev/null
[[ -d $target/docs/empty ]]
if (( EUID != 0 )); then
    mkdir "$target/blocked"
    chmod 0500 "$target/blocked"
    printf '%s\n' '["/docs/good","/blocked/sub/file"]' >"$OV_BACKUP_TMP/selection"
    if result=$(restore always --include /docs/good --include /blocked/sub/file); then exit 1; fi
    jq -e '.error.restore|.status=="partial" and .restored==1 and .failed==1 and (.verified|not)' <<<"$result" >/dev/null
    cmp -- "$work/source/docs/good" "$target/docs/good"
fi
OV_PARAMS='{"restore_scope":"patterns"}'
if result=$(restore always --include /missing); then exit 1; fi
jq -e '.error.restore|.status=="no_matches" and .restored==0 and .failed==0 and (.verified|not)' <<<"$result" >/dev/null
# Simulate another desktop process creating a conflicting entry after Restic
# verified the private restore and before the old-engine guard publishes it.
race="$work/changed-destination"
rc=0
bash lib/octovault/restore-empty.sh "$race" bash -ec '
    restic --json restore "$1" --target . --include /docs/good --verify
    mkdir "$2/docs"
    printf "created concurrently" >"$2/docs/good"
' _ "$snapshot" "$race" >"$work/race-output" 2>"$work/race-error" || rc=$?
[[ $rc == 73 && $(<"$race/docs/good") == "created concurrently" ]]
grep -qx 'OctoVault: empty restore destination changed' "$work/race-error"
[[ $(find "$race" -mindepth 1 -maxdepth 1 | wc -l) == 1 ]]
printf 'Restore-result counts, contents, skipped conflicts, zero selection and private diagnostics passed.\n'
