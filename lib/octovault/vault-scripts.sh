#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Invoked as the vault owner. All script reads and writes, including reads of
# imported vault metadata, use that identity. The generated hook only needs sh.
set -euo pipefail
umask 077
action=$1
mountpoint=$2
cd -- "$mountpoint"
hook=exec-hooks
script_directory=
state=missing

dispatcher() {
    printf '%s\n' '#!/bin/sh' '# OctoVault native Tomb lifecycle scripts' "scripts=$1"
    cat <<'DISPATCH'
case "$1" in
    open|close) ;;
    *) exit 0 ;;
esac
script="$2/$scripts/$1"
[ ! -f "$script" ] || exec "$script" "$@"
DISPATCH
}

inspect() {
    local entry candidate
    if [[ -L $hook || ( -e $hook && ! -f $hook ) ]]; then state=invalid; return; fi
    [[ -e $hook ]] || return 0
    if [[ ! -x $hook ]]; then state=non_executable; return; fi
    state=executable
    # Inspect a fixed-size prefix only. Never source or execute imported text.
    entry=$(head -c 256 -- "$hook" | sed -n '3p') || return 0
    candidate=${entry#scripts=}
    [[ $candidate =~ ^\.octovault/scripts\.[[:alnum:]]{10}$ ]] || return 0
    cmp -s -- "$hook" <(dispatcher "$candidate") || return 0
    script_directory=$candidate
    if [[ -L .octovault || ! -d $candidate || -L $candidate ]]; then state=invalid; return; fi
    for entry in open close; do
        if [[ -L $candidate/$entry || ( -e $candidate/$entry && ( ! -f $candidate/$entry || ! -x $candidate/$entry ) ) ]]; then
            state=invalid; return
        fi
    done
    state=managed
}

report() {
    local opening='' closing=''
    if [[ $state == managed ]]; then
        [[ ! -f $script_directory/open ]] || opening="$mountpoint/$script_directory/open"
        [[ ! -f $script_directory/close ]] || closing="$mountpoint/$script_directory/close"
    fi
    jq -cn --arg state "$state" --arg folder "${script_directory##*/}" --arg opening "$opening" --arg closing "$closing" \
        '{exec_hook_state:$state,native_scripts:{open:$opening,close:$closing}} +
         (if $folder=="" then {} else {native_script_folder:$folder} end)'
}

inspect
if [[ $action == status ]]; then report; exit; fi
[[ $action == install && $# == 5 ]] || exit 1
# cd pins the filesystem for this update; an independently closed Tomb must
# never receive scripts in its unencrypted mountpoint placeholder.
[[ $(stat -Lc '%d:%i' .) == "$3" ]] || exit 5
opening=$4
closing=$5
# Hand-written hooks and edited managed dispatchers belong to the user.
[[ $state == managed || $state == missing ]] || exit 3
[[ ! -L .octovault ]] || exit 3
previous=$script_directory
stage=
pending=
cleanup() {
    if [[ -n $pending ]]; then rm -f -- "$pending"; fi
    if [[ -n $stage ]]; then rm -f -- "$stage/open" "$stage/close"; rmdir -- "$stage" || :; fi
}
trap cleanup EXIT

if [[ -n $opening || -n $closing ]]; then
    mkdir -p -- .octovault
    stage=$(mktemp -d -- .octovault/scripts.XXXXXXXXXX)
    for event in open close; do
        if [[ $event == open ]]; then source_file=$opening; else source_file=$closing; fi
        [[ -n $source_file ]] || continue
        [[ $source_file == /* && -f $source_file && ! -L $source_file && -r $source_file ]] || exit 4
        install -m 0700 -- "$source_file" "$stage/$event"
    done
    pending=$(mktemp -- .octovault/dispatcher.XXXXXXXXXX)
    dispatcher "$stage" > "$pending"
    chmod 0700 -- "$pending"
    if [[ $state == missing ]]; then
        # Publish without replacing anything added while the form was open.
        ln -T -- "$pending" "$hook"
    else
        cmp -s -- "$hook" <(dispatcher "$previous") || exit 3
        mv -fT -- "$pending" "$hook"
    fi
    stage=
elif [[ $state == managed ]]; then
    cmp -s -- "$hook" <(dispatcher "$previous") || exit 3
    rm -- "$hook"
fi

if [[ -n $previous ]]; then
    rm -f -- "$previous/open" "$previous/close"
    # An owner may have added other files to this directory.
    rmdir --ignore-fail-on-non-empty -- "$previous"
fi
