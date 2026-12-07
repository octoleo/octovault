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
# shellcheck disable=SC2034 # Consumed by ov_fail in the sourced worker.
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
# Restic 0.16's text errors omit reliable path framing. A known failed
# literal alongside a failure inside a selected directory cannot provide a
# unique failed-entry count. Exercise this even when running CI as root.
(
    OV_PARAMS='{"restore_scope":"selection"}'
    printf '%s\n' '["/good","/single","/tree"]' >"$OV_BACKUP_TMP/selection"
    ov_backup_restic_process() {
        jq -nc '(range(0;200)|0),0.257,0.259,0.25,0.02,1,1 |
            {message_type:"status",percent_done:.}'
        printf '%s\n' '{"message_type":"summary","total_files":1,"files_restored":2}'
        printf 'ignoring error for /single: permission denied\nignoring error for /tree/child: permission denied\n' >&2
        return 1
    }
    if result=$(restore always 2>"$work/legacy-progress"); then exit 1; fi
    jq -e '.error.restore | .status=="partial" and .restored==1 and .failed==null and (.verified|not)' <<<"$result" >/dev/null
    jq -se 'map(.percent)==[0,25,99]' "$work/legacy-progress" >/dev/null
)
(
    ov_backup_restic_process() {
        printf '%s\n' '{"message_type":"summary","total_files":2,"files_restored":2}'
        printf '%s\n' "$guard_marker" >&2
        return "$guard_rc"
    }
    for guard_rc in 72 73 74 75 76 77; do
        case $guard_rc in
            72) guard_code=unsafe_path; guard_marker='OctoVault: unsafe restore destination' ;;
            73) guard_code=destination_changed; guard_marker='OctoVault: empty restore destination changed' ;;
            74) guard_code=destination_changed; guard_marker='OctoVault: restore destination identity changed' ;;
            75) guard_code=restic_upgrade_required; guard_marker='OctoVault: restore destination is occupied' ;;
            76) guard_code=private_mount_unavailable; guard_marker='OctoVault: cannot establish private restore mount' ;;
            77) guard_code=permission_denied; guard_marker='OctoVault: restore destination permission denied' ;;
        esac
        if result=$(restore always 2>/dev/null); then exit 1; fi
        jq -e --arg code "$guard_code" --argjson rc "$guard_rc" '
            .error.code==$code and (.error.restore | (.verified|not) and .failed==null and
                .location==null and
                (if $rc==74 then .restored==null and .skipped==null
                 else .restored==0 and .skipped==0 end))' <<<"$result" >/dev/null
    done
)
# The guard's publish boundary applies even when the engine reports successful
# writes before a verification error, cancellation, or a new-name collision.
make -s build/restore-target
helper="$PWD/build/restore-target"
(
    OV_RESTORE_GUARD=empty
    OV_PARAMS='{"restore_scope":"selection"}'
    printf '%s\n' '["/docs/good"]' >"$OV_BACKUP_TMP/selection"
    ov_backup_restic_process() {
        "$helper" alternate "$target" empty /bin/bash -ec '
            action=$1; destination=$2; shift 2
            restic --json "$@"
            case $action in
                collision) mkdir -p "$destination/docs"; printf "concurrent" >"$destination/docs/good" ;;
                failed) exit 1 ;;
                cancel) kill -TERM "$PPID" ;;
            esac' _ "$action" "$target" "$@"
    }
    for action in success collision failed cancel; do
        target="$work/publish-$action"
        rc=0
        reply=$(ov_restore_run "$snapshot" "$target" never restore "$snapshot" --include /docs/good --verify 2>"$work/progress") || rc=$?
        if [[ $action == success ]]; then
            ((rc == 0))
            jq -e '.data | .status=="restored" and .restored==1 and .verified' <<<"$reply" >/dev/null
            cmp "$work/source/docs/good" "$target/docs/good"
        else
            ((rc != 0))
            jq -e '.error.restore | .restored==0 and .skipped==0 and .location==null and (.verified|not)' <<<"$reply" >/dev/null
            case $action in
                collision)
                    jq -e '.error.code=="destination_changed"' <<<"$reply" >/dev/null
                    [[ $(<"$target/docs/good") == concurrent ]] ;;
                failed)
                    jq -e '.error.code=="restore_failed"' <<<"$reply" >/dev/null
                    [[ ! -e $target ]] ;;
                cancel)
                    jq -e '.error.code=="cancelled"' <<<"$reply" >/dev/null
                    [[ ! -e $target ]] ;;
            esac
        fi
        [[ -z $(find "$work" -maxdepth 1 -name '.octovault-restore.*' -print -quit) ]]
    done
    # Even an empty pre-existing folder is ineligible for legacy keep.
    target="$work/preexisting"
    mkdir "$target"
    if reply=$(ov_restore_run "$snapshot" "$target" never restore "$snapshot" --verify 2>/dev/null); then exit 1; fi
    jq -e '.error.code=="restic_upgrade_required" and .error.restore.restored==0' <<<"$reply" >/dev/null
    [[ -z $(ls -A "$target") ]]
)
# Failed restores can include read-only archived directories and dangling
# symlinks. An unrelated tree mounted below a stage must survive cleanup,
# including a bind mount whose contents have the same st_dev as the stage.
cc -std=c11 -Wall -Wextra -Werror -O2 tests/service/test_restore_stage.c -o "$work/test-stage"
private="$work/cleanup"
mkdir -p "$private/stage/restricted/deep" "$private/outside"
printf 'outside' >"$private/outside/keep"
printf 'partial' >"$private/stage/restricted/deep/partial"
ln -s "$private/outside" "$private/stage/link"
ln -s missing "$private/stage/dangling"
chmod 000 "$private/stage/restricted"
rc=0
"$work/test-stage" "$private" 2>"$work/cleanup-errors" || rc=$?
[[ $rc == 1 && ! -e $private/stage && $(<"$private/outside/keep") == outside ]]
grep -Fxq 'OctoVault: unpublished staged restore' "$work/cleanup-errors"
if unshare -Urnm -- true 2>/dev/null; then
    unshare -Urnm -- /bin/bash -ec '
        mount --make-rprivate /
        mkdir -p "$1/stage/nested"
        mount --bind "$1/outside" "$1/stage/nested"
        [[ $(stat -c %d "$1/stage/nested") == "$(stat -c %d "$1/stage")" ]]
        rc=0
        "$2" "$1" 2>"$3" || rc=$?
        [[ $rc == 1 && -d $1/stage && $(<"$1/outside/keep") == outside ]]
        grep -Fxq "OctoVault: private restore stage retained" "$3"
        umount "$1/stage/nested"
        rmdir "$1/stage/nested" "$1/stage"
    ' _ "$private" "$work/test-stage" "$work/cleanup-errors"
fi
printf 'Restore reports, verified atomic publication, conflicts, cancellation and private diagnostics passed.\n'
