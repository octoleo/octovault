#!/bin/bash -p
# SPDX-License-Identifier: Apache-2.0
# Fixed entry point for the installed Tomb functions. This is a worker child,
# with no setuid bit or standalone privilege grant.
set -euo pipefail
source /usr/lib/octovault/common.sh
source /usr/lib/octovault/vault.sh
export OV_UID=$SUDO_UID OV_USER=$SUDO_USER OV_HOME=$OV_TOMB_HOME
case $1 in
    prepare)
        ov_vault_is_open "$OV_TOMB_RECORD" && ov_vault_mount_safe "$OV_TOMB_ENGINE" || exit 1
        if [[ $(ov_vault_field "$OV_TOMB_RECORD" created_by_octovault) == true &&
              -z $(ov_vault_field "$OV_TOMB_RECORD" last_opened_at) ]]; then
            chown --no-dereference "$OV_UID:$SUDO_GID" -- "$OV_TOMB_ENGINE"
        fi
        ov_vault_expose "$OV_TOMB_RECORD"
        ;;
    snapshot) ov_vault_bind_snapshot "$OV_TOMB_PUBLIC/bind-hooks" ;;
    bind)
        [[ $2 == "$OV_TOMB_PUBLIC/"* && $3 == "$OV_HOME/"* ]] || exit 1
        /usr/libexec/octovault/tomb-mount bind "$OV_TOMB_ENGINE" "$OV_USER" "${2#"$OV_TOMB_PUBLIC/"}" "${3#"$OV_HOME/"}"
        ov_vault_mount_safe "$3"
        ;;
    unbind)
        engine=$(findmnt -rn --mountpoint "$OV_TOMB_ENGINE" --output SOURCE) || exit 1
        mounted=$(findmnt -rn --mountpoint "$2" --output SOURCE) || exit 1
        [[ $engine == /dev/mapper/tomb.* && ${mounted%%\[*} == "$engine" && $2 != "$OV_TOMB_ENGINE" ]] || exit 1
        /usr/libexec/octovault/tomb-mount unbind "$OV_TOMB_ENGINE" "$2"
        ;;
    exec)
        ov_vault_is_exposed "$OV_TOMB_RECORD" && ov_vault_mount_safe "$OV_TOMB_PUBLIC" || exit 1
        shift
        # stdin can contain a decrypted key; every other inherited descriptor
        # beyond stderr is also closed by ov_as_user before executing Tomb.
        ov_as_user timeout --signal=TERM --kill-after=5 60 /usr/bin/zsh -f -c '
            source /usr/bin/tomb source || exit 1
            exec_safe_func_hooks "$@"
        ' octovault-hook "$@" </dev/null
        ;;
    *) exit 1 ;;
esac
