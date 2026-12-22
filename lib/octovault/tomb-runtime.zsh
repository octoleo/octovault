# SPDX-License-Identifier: Apache-2.0
# Invoked by the privileged worker with fixed paths and a sanitized environment.
source /usr/bin/tomb source || exit 1
source /usr/lib/octovault/tomb-bind-compat.zsh || exit 1
TMPDIR=$OV_TOMB_TMP
_get_home() { print -r -- "$OV_TOMB_TMP"; }
_track_stat() { return 0; }
_restore_stat() { return 0; }
_update_control_file() { return 0; }
ov_tomb_action=$1
touch() {
    [[ -n "$OV_TOMB_ENGINE" && "${@[-1]}" == "$OV_TOMB_ENGINE/.cleanexit" ]] && return 0
    command touch "$@"
}
cat() {
    local arg
    for arg in "$@"; do
        # Native list inspects every visible Tomb, including other owners'.
        # Reading their optional session metadata is unnecessary for mountpoints.
        if [[ $ov_tomb_action == list ]]; then
            case "$arg" in */.last|*/.uid|*/.host|*/.tty) return 1 ;; esac
        fi
        case "$arg" in
            "$OV_TOMB_ENGINE/.last"|"$OV_TOMB_ENGINE/.uid"|"$OV_TOMB_ENGINE/.host"|"$OV_TOMB_ENGINE/.tty") return 1 ;;
        esac
    done
    command cat "$@"
}
if (( $+functions[_cat] )); then _cat() { cat "$@"; }; fi

callback() { /bin/bash -p /usr/lib/octovault/tomb-callback.sh "$@"; }

# Tomb decides when to process each native hook. Its privilege helper authorizes
# the individual mount it requests. Read the hook as the owner, even though the
# crypto worker is root. Shadow zsh/mapfile only inside this native callback.
functions[octovault_native_binds]=$functions[exec_safe_bind_hooks]
exec_safe_bind_hooks() (
    local HOME=$OV_TOMB_HOME mnt=$OV_TOMB_PUBLIC snapshot
    local -hA mapfile
    callback prepare || { print -r -- mapping > "$OV_TOMB_TMP/hook-error"; return 1; }
    snapshot=$(callback snapshot) || { print -r -- mapping > "$OV_TOMB_TMP/hook-error"; return 1; }
    mapfile[$mnt/bind-hooks]=$snapshot
    _sudo() {
        if [[ $# == 5 && $1 == mount && $2 == -o && $3 == bind,rw,noatime,nodev,nosuid ]]; then
            callback bind "$4" "$5" && return 0
        elif [[ $# == 2 && $1 == umount ]]; then
            callback unbind "$2" && return 0
        fi
        print -r -- mapping > "$OV_TOMB_TMP/hook-error"
        return 1
    }
    octovault_native_binds "$mnt" || { print -r -- mapping > "$OV_TOMB_TMP/hook-error"; return 1; }
)

# Re-enter the installed Tomb exec runner after dropping credentials. An
# imported executable never runs under the root identity of this process.
exec_safe_func_hooks() {
    [[ ! -e "$OV_TOMB_TMP/hook-error" ]] || return 1
    [[ $OV_TOMB_TRUST == true ]] || return 0
    callback exec "$1" "$OV_TOMB_PUBLIC" "${3-}" "${4-}" "${5-}" && return 0
    print -r -- script > "$OV_TOMB_TMP/hook-error"
    return 1
}

if [[ $1 == close || $1 == slam ]]; then
    OPTS[--no-color]=1
    [[ ${3-} == -n ]] && OPTS[-n]=1
    # Scope both native lookup APIs to the verified mapper. Older Tomb looks
    # up bind mounts by label and two different vaults can share a label. The
    # ordinary user-facing mount is released by Tomb with the other binds.
    ov_mapper=$(command findmnt -rn --mountpoint "$OV_TOMB_ENGINE" --output SOURCE) || exit 1
    [[ "$ov_mapper" == /dev/mapper/tomb.*."$2".* ]] || exit 1
    list_tomb_mounts() {
        command findmnt -rn --mountpoint "$OV_TOMB_ENGINE" --output SOURCE,TARGET,FSTYPE,OPTIONS,LABEL |
            awk -v expected="$ov_mapper" '$1 == expected { print $1 ";" $2 ";" $3 ";(" $4 ");[" $5 "]" }'
    }
    # Tomb's internal command substitutions discard the lookup's exit code.
    # Validate the inventory before starting and refresh it after close hooks.
    # findmnt --raw already selects a flat listing.
    list_tomb_binds() {
        setopt localoptions pipefail
        command findmnt -rn --source "$ov_mapper" --output SOURCE,TARGET,FSTYPE,OPTIONS,LABEL |
        awk -v engine="$OV_TOMB_ENGINE" -v public="$OV_TOMB_PUBLIC" -v mapper="$ov_mapper" '
            $2 == engine {found=1; next}
            {
                is_public=($2==public)
                n=split($2,parts,";"); target=parts[1]
                for(i=2;i<=n;i++) target=target "\\x3b" parts[i]
                row=mapper ";" target ";" $3 ";(" $4 ");[" $5 "]"
                if (is_public) exposure=row; else print row
            }
            END {if (!found) exit 1; if (exposure!="") print exposure}
        '
    }
    list_tomb_binds >/dev/null || exit 1
    functions[octovault_native_sudo]=$functions[_sudo]
    _sudo() {
        if [[ $1 == umount && $# == 2 && $2 != "$OV_TOMB_ENGINE" ]]; then
            local target=$2
            # Current Tomb decodes findmnt's raw path itself. The older close
            # implementation passes the encoded path straight through.
            (( $+functions[slam_tomb] )) && target=$(printf '%b' "$target")
            callback unbind "$target"
        else
            if [[ $1 == umount && $2 == "$OV_TOMB_ENGINE" ]]; then
                local remaining
                remaining=$(list_tomb_binds) || return 1
                [[ -z $remaining ]] || return 1
            fi
            octovault_native_sudo "$@"
        fi
    }
    if [[ $1 == slam ]] && (( $+functions[slam_tomb] )); then
        slam_tomb "$2"
    else
        [[ $1 == slam ]] && SLAM=1
        umount_tomb "$2"
    fi
else
    main --no-color "$@"
fi
