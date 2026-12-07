#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")/.."
make -s build/restore-target
helper="$PWD/build/restore-target"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export RESTIC_REPOSITORY="$work/repository" RESTIC_PASSWORD=temporary-test-password
mkdir -m 0700 "$work/source"
printf 'pinned restore fixture\n' >"$work/source/example"
restic --no-cache init -q
(cd "$work/source" && restic --no-cache backup -q .)
snapshot=$(restic --no-cache snapshots --json | jq -er '.[0].id')
restore=(restic --no-cache restore "$snapshot" --verify)

# An ordinary rename after the worker selected and opened its destination
# must not redirect the live engine to a replacement at the former name.
target="$work/direct"
rc=0
"$helper" alternate "$target" direct /bin/bash -ec '
    target=$1
    shift
    mv -T -- "$target" "$target-moved"
    mkdir -- "$target"
    exec "$@"
' _ "$target" "${restore[@]}" >"$work/report" 2>"$work/errors" || rc=$?
[[ $rc == 74 ]]
grep -Fxq 'OctoVault: restore destination identity changed' "$work/errors"
cmp "$work/source/example" "$target-moved/example"
[[ ! -e $target/example ]]

# The old engine works in a private sibling. Publication happens only after
# successful verification, while the confirmed parent still has its identity.
parent="$work/legacy-parent"
mkdir "$parent"
rc=0
"$helper" alternate "$parent/output" empty /bin/bash -ec '
    parent=$1
    shift
    mv -T -- "$parent" "$parent-moved"
    mkdir -- "$parent"
    exec "$@"
' _ "$parent" "${restore[@]}" >"$work/report" 2>"$work/errors" || rc=$?
[[ $rc == 74 ]]
grep -Fxq 'OctoVault: restore destination identity changed' "$work/errors"
[[ ! -e $parent/output && ! -e $parent-moved/output ]]
[[ -z $(find "$parent-moved" -mindepth 1 -print -quit) ]]
"$helper" alternate "$parent/output" empty "${restore[@]}" >"$work/report"
cmp "$work/source/example" "$parent/output/example"
mkdir "$parent/existing"
rc=0
"$helper" alternate "$parent/existing" empty /usr/bin/true 2>"$work/errors" || rc=$?
[[ $rc == 75 && -z $(find "$parent/existing" -mindepth 1 -print -quit) ]]
grep -Fxq 'OctoVault: restore destination is occupied' "$work/errors"

# A descriptor inherited from another worker must never reach Restic.
exec 77<"$work/source/example"
"$helper" alternate "$target" direct /bin/bash -ec '[[ ! -e /proc/self/fd/77 ]]'
exec 77<&-

# Explicit original-root validation uses a no-op child and never restores to /.
"$helper" original / direct /usr/bin/true
ln -s "$work/source" "$work/alias"
for path in / // "$work/alias" "$work/alias/sub" "$work/./source" "$work/source/../source"; do
    rc=0
    "$helper" alternate "$path" direct /usr/bin/true 2>"$work/errors" || rc=$?
    [[ $rc == 72 ]]
    grep -Fxq 'OctoVault: unsafe restore destination' "$work/errors"
done
[[ ! -d $work/source/sub ]]

# A bind alias for the filesystem root has the same inode as /. On hosts
# supporting an isolated mount namespace, validate it without changing host mounts.
mkdir "$work/root-alias"
if command -v unshare >/dev/null && unshare -Urnm -- mount --bind / "$work/root-alias" 2>/dev/null; then
    unshare -Urnm -- /bin/bash -ec '
        mount --bind / "$2"
        rc=0
        "$1" alternate "$2" direct /usr/bin/true 2>"$3" || rc=$?
        [[ $rc == 72 ]]
        grep -Fxq "OctoVault: unsafe restore destination" "$3"
    ' _ "$helper" "$work/root-alias" "$work/errors"
fi
printf 'Pinned native and staged recovery targets, explicit original root, and pathname validation passed.\n'
