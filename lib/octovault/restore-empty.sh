#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Restic 0.16 always overwrites. Run it in a private empty directory beneath
# the selected destination, then publish its top-level entries without replacing
# anything that appeared during the restore. This runs as the restore account.
set -euo pipefail
umask 077
target=$1
shift
changed() { echo 'OctoVault: empty restore destination changed' >&2; exit 73; }
mkdir -p -- "$target"
cd -- "$target"
shopt -s dotglob nullglob
present=(./*)
(( ${#present[@]} == 0 )) || changed
exec {destination}<.
stage=$(mktemp -d .octovault-restore.XXXXXXXX)
cd -- "$stage"
destination_dir="/proc/self/fd/$destination"
cleanup() {
    # The working directory still identifies this job's staging inode even if
    # the chosen destination is renamed while Restic is running.
    find . -xdev -depth -mindepth 1 -delete 2>/dev/null || :
    rmdir -- "$destination_dir/$stage" 2>/dev/null || :
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

rc=0
"$@" || rc=$?
for entry in ./*; do
    mv -nT -- "$entry" "$destination_dir/${entry#./}" || changed
    [[ ! -e $entry && ! -L $entry ]] || changed
done
exit "$rc"
