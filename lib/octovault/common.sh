#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Shared worker utilities. Configuration is JSON data, never sourced as code.

ov_now() { date -u +'%Y-%m-%dT%H:%M:%SZ'; }
ov_new_id() { cat /proc/sys/kernel/random/uuid; }
ov_error_init() {
    # A private file carries the first typed failure out of command
    # substitutions. Their stdout is data and cannot also carry an error.
    OV_ERROR_FILE=$(mktemp "$OV_ROOT/.failure.XXXXXXXX")
    chmod 0600 "$OV_ERROR_FILE"
    OV_STAGE=validation
    OV_RETAINED_PATHS=()
}
ov_error_cleanup() {
    [[ -z ${OV_ERROR_FILE:-} ]] || rm -f -- "$OV_ERROR_FILE"
    unset OV_ERROR_FILE
}
ov_failure_retain() { OV_RETAINED_PATHS+=("$1"); }
ov_error_publish() {
    local response=$1 directory="$OV_ROOT/diagnostics" id path temporary report
    [[ -d $OV_ROOT && ! -L $directory ]] || return 1
    install -d -m 0700 "$directory" || return 1
    id=$(ov_new_id) || return 1
    path="$directory/$id.json"
    temporary=$(mktemp "$directory/.report.XXXXXXXX") || return 1
    # Only application-authored error fields are saved. Requests, environment,
    # passwords, PINs, key contents and raw subprocess output never enter here.
    report=$(jq -c --arg id "$id" --arg path "$path" --arg op "${OV_OP:-unknown}" --arg time "$(ov_now)" \
        '. + {id:$id,schema_version:1,operation:$op,created_at:$time} |
         .error += {diagnostic_id:$id,diagnostic_file:$path}' <<< "$response") || { rm -f -- "$temporary"; return 1; }
    if ! printf '%s\n' "$report" > "$temporary" || ! chmod 0600 "$temporary" ||
        ! sync -f "$temporary" || ! mv -fT -- "$temporary" "$path"; then
        rm -f -- "$temporary"; return 1
    fi
    # Keep the most recent hundred private summaries per account.
    while IFS= read -r -d '' report; do
        report=${report#* }
        [[ $report =~ ^[a-f0-9-]+\.json$ ]] && rm -f -- "$directory/$report"
    done < <(find "$directory" -maxdepth 1 -type f -name '*.json' -printf '%T@ %f\0' | sort -z -nr | tail -z -n +101)
    jq -c '{ok,error}' <<< "$(cat -- "$path")"
}
ov_fail() {
    local response saved path retained='[]'
    if [[ -n ${OV_ERROR_FILE:-} && -s $OV_ERROR_FILE ]]; then
        cat -- "$OV_ERROR_FILE"
        exit 1
    fi
    for path in "${OV_RETAINED_PATHS[@]-}"; do
        if [[ -n $path && ( -e $path || -L $path ) ]]; then
            retained=$(jq -c --arg path "$path" '. + [$path] | unique' <<< "$retained")
        fi
    done
    response=$(jq -cn --arg code "$1" --arg message "$2" --arg stage "${OV_STAGE:-validation}" --argjson retained "$retained" \
        '{ok:false,error:{code:($code[:128]),message:($message[:2048]),stage:($stage[:128]),retained_paths:$retained}}')
    if [[ -n ${3:-} ]]; then
        response=$(jq -c --argjson report "$3" '.error.restore=$report' <<<"$response")
    fi
    if [[ -n ${OV_ERROR_FILE:-} && -n ${OV_ROOT:-} ]] && saved=$(ov_error_publish "$response" 2>/dev/null); then
        response=$saved
    fi
    if [[ -n ${OV_ERROR_FILE:-} ]]; then printf '%s\n' "$response" > "$OV_ERROR_FILE"; fi
    printf '%s\n' "$response"
    exit 1
}
ov_abort() {
    # Deliberately omit the failed command: its arguments could contain secrets.
    ov_fail operation_failed 'The operation stopped unexpectedly. Review the failure details before trying again.'
}
ov_ok() { jq -c '{ok:true,data:.}' <<<"${1:-null}"; }
ov_progress() {
    local percent=${3:-0}
    OV_STAGE=$1
    [[ $percent == -1 || $percent =~ ^[0-9]+([.][0-9]+)?$ ]] || percent=0
    jq -cn --arg stage "$1" --arg message "$2" --argjson percent "$percent" \
        '{stage:$stage,message:$message,percent:$percent}' >&2
}
ov_param() { jq -r --arg key "$1" --arg fallback "${2-}" 'if has($key) and .[$key] != null then .[$key] else $fallback end' <<<"$OV_PARAMS"; }
ov_require() {
    local value
    value=$(ov_param "$1")
    [[ -n $value && $value != null ]] || ov_fail invalid_request "Missing required field: $1"
    printf '%s' "$value"
}
ov_id() { [[ $1 =~ ^[a-zA-Z0-9_-]{1,64}$ ]] || ov_fail invalid_id 'Invalid record identifier.'; }
ov_execution_scope() {
    case ${1-system} in personal|system) printf '%s\n' "${1-system}" ;; *) ov_fail invalid_scope 'The service supplied an invalid execution scope.' ;; esac
}
ov_record_scope() {
    local scope
    scope=$(jq -er '.execution_scope // "system" | select(. == "personal" or . == "system")' <<< "$1") ||
        ov_fail invalid_state 'The saved execution scope is invalid.'
    printf '%s\n' "$scope"
}
ov_scope_require_record() {
    local scope
    scope=$(ov_record_scope "$1") || ov_fail invalid_state 'The saved execution scope is invalid.'
    if [[ ${OV_EXECUTION_SCOPE:-system} == personal && $scope != personal ]]; then
        ov_fail admin_required 'This resource was configured for system access. Unlock administrator access to use or change it.'
    fi
}
ov_personal_enrolled() {
    local file=${OV_ACCESS_FILE:-/var/lib/octovault/access.json}
    [[ -f $file && ! -L $file && $(stat -c '%u:%a' "$file") == 0:600 ]] || return 1
    jq -e --argjson uid "$OV_UID" --arg user "$OV_USER" \
        '.schema_version == 1 and any(.grants[]?; .uid == $uid and .user == $user)' "$file" >/dev/null 2>&1
}
ov_collection() {
    case "$1" in vaults|destinations|repositories|plans|migrations|history|settings|diagnostics) ;; *) ov_fail invalid_collection 'Invalid record collection.';; esac
}
ov_load() {
    ov_collection "$1"; ov_id "$2"
    local file="$OV_ROOT/$1/$2.json"
    [[ -f $file && ! -L $file ]] || ov_fail not_found 'The requested record does not exist.'
    # shellcheck disable=SC2034 # Shared result consumed by sourced adapters.
    OV_RECORD=$(jq -ce 'select(type == "object" and .schema_version == 1)' "$file") || ov_fail invalid_state 'The saved record is damaged or has an unsupported version.'
}
ov_save() {
    ov_collection "$1"; ov_id "$2"
    local dir="$OV_ROOT/$1" tmp now
    [[ ! -L $dir ]] || ov_fail unsafe_state 'Unsafe state directory.'
    install -d -m 0700 "$dir"
    now=$(ov_now)
    tmp=$(mktemp "$dir/.record.XXXXXX") || ov_fail storage_error 'Cannot prepare saved state.'
    if ! jq -ce --arg id "$2" --arg now "$now" \
        'select(type == "object") | .id=$id | .schema_version=1 | .created_at=(.created_at // $now) | .updated_at=$now' <<<"$3" >"$tmp"; then
        rm -f -- "$tmp"; ov_fail invalid_state 'Cannot save invalid state.'
    fi
    chmod 0600 "$tmp"
    sync -f "$tmp"
    mv -fT -- "$tmp" "$dir/$2.json"
}
ov_list() {
    ov_collection "$1"
    local files=() records=() file record descriptor
    if [[ -d $OV_ROOT/$1 ]]; then
        while IFS= read -r -d '' file; do
            [[ ! -L $file ]] || ov_fail unsafe_state 'Unsafe record file.'
            files+=("$file")
        done < <(find "$OV_ROOT/$1" -maxdepth 1 -type f -name '*.json' -print0)
    fi
    for file in "${files[@]}"; do
        # Writers publish records by atomic rename. Keep an open descriptor so
        # a concurrent replacement cannot expose a partial record; a record
        # removed before opening simply no longer belongs in this inventory.
        if ! { exec {descriptor}<"$file"; } 2>/dev/null; then
            [[ ! -e $file && ! -L $file ]] && continue
            ov_fail storage_error 'Cannot read a saved record.'
        fi
        if ! record=$(jq -c 'select(type == "object" and .schema_version == 1)' <&"$descriptor"); then
            exec {descriptor}<&-
            ov_fail invalid_state 'A saved record is damaged.'
        fi
        exec {descriptor}<&-
        [[ -z $record ]] || records+=("$record")
    done
    printf '%s\n' "${records[@]}" | jq -sc 'sort_by(.name // .id)'
}
ov_session_init() {
    local session=$1 value
    OV_USER_ENV=()
    jq -e 'type=="object" and all(to_entries[];
        (.key|IN("display","xauthority","wayland_display","gpg_tty","gnupg_home")) and
        (.value|type=="string" and length<=4096 and (explode | all(. >= 32 and . != 127))))' <<< "$session" >/dev/null ||
        ov_fail invalid_session 'The desktop authentication session is invalid. Reopen OctoVault from your desktop.'
    value=$(jq -r '.display // empty' <<< "$session")
    [[ -z $value ]] || OV_USER_ENV+=("DISPLAY=$value")
    value=$(jq -r '.xauthority // empty' <<< "$session")
    if [[ -n $value ]]; then
        [[ $value == /* && -f $value ]] && [[ $(stat -Lc %u -- "$value") == "$OV_UID" ]] ||
            ov_fail invalid_session 'The X11 authentication file is unavailable. Reopen OctoVault from your desktop session.'
        OV_USER_ENV+=("XAUTHORITY=$value")
    fi
    value=$(jq -r '.wayland_display // empty' <<< "$session")
    if [[ -n $value ]]; then
        [[ $value != */* || $value == /run/user/"$OV_UID"/* ]] ||
            ov_fail invalid_session 'The Wayland display must belong to your desktop session.'
        OV_USER_ENV+=("WAYLAND_DISPLAY=$value")
    fi
    value=$(jq -r '.gpg_tty // empty' <<< "$session")
    if [[ -n $value ]]; then
        [[ $value == /dev/pts/+([0-9]) || $value == /dev/tty+([0-9]) ]] &&
            [[ -c $value && $(stat -Lc %u -- "$value") == "$OV_UID" ]] ||
            ov_fail invalid_session 'The authentication terminal is unavailable. Reopen OctoVault from your desktop or terminal.'
        OV_USER_ENV+=("GPG_TTY=$value")
    fi
    value=$(jq -r '.gnupg_home // empty' <<< "$session")
    if [[ -n $value ]]; then
        [[ $value == /* && -d $value ]] &&
            [[ $(stat -Lc %u -- "$value") == "$OV_UID" ]] ||
            ov_fail invalid_session 'Your selected GnuPG keyring must be an existing folder owned by your account.'
        OV_USER_ENV+=("GNUPGHOME=$value")
    fi
}
ov_as_user() (
    # Close inherited worker descriptors in this child only. In particular, a
    # user hook must not be able to unlock the parent's flock open description
    # or read an inherited credential FD. Stdin/stdout/stderr remain available
    # for deliberate streaming (including GPG key input/output).
    local descriptor path
    [[ -r /proc/self/fd ]] || return 125
    for path in /proc/self/fd/*; do
        descriptor=${path##*/}
        [[ $descriptor =~ ^[0-9]+$ && $descriptor -gt 2 ]] || continue
        exec {descriptor}>&-
    done
    if [[ $OV_UID == 0 ]]; then
        exec env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME="$OV_HOME" USER="$OV_USER" LOGNAME="$OV_USER" LANG=C.UTF-8 "${OV_USER_ENV[@]}" "$@"
    else
        exec runuser -u "$OV_USER" -- env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME="$OV_HOME" USER="$OV_USER" LOGNAME="$OV_USER" \
            LANG=C.UTF-8 XDG_RUNTIME_DIR="/run/user/$OV_UID" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$OV_UID/bus" "${OV_USER_ENV[@]}" "$@"
    fi
)
ov_run() { "$@" >&2; }
ov_credential_set() {
    ov_id "$1"
    local dir="$OV_ROOT/credentials" tmp
    [[ ! -L $dir ]] || ov_fail unsafe_state 'Unsafe credential directory.'
    install -d -m 0700 "$dir"
    tmp=$(mktemp "$dir/.credential.XXXXXX") || ov_fail credential_error 'Cannot prepare encrypted credential.'
    if ! printf '%s' "$2" | systemd-creds encrypt --name="$1" --with-key=auto - "$tmp" >/dev/null 2>&1; then
        rm -f -- "$tmp"; ov_fail credential_error 'The operating system could not encrypt this credential. Check systemd credential support.'
    fi
    chmod 0600 "$tmp"; sync -f "$tmp"; mv -fT -- "$tmp" "$dir/$1.cred"
}
ov_credential_get() {
    ov_id "$1"
    [[ -f $OV_ROOT/credentials/$1.cred && ! -L $OV_ROOT/credentials/$1.cred ]] || ov_fail credential_missing 'The encrypted credential is unavailable.'
    systemd-creds decrypt --name="$1" "$OV_ROOT/credentials/$1.cred" - 2>/dev/null || ov_fail credential_error 'Cannot unlock the stored credential on this installation. Restore it using your recovery information.'
}
# Allocate the seekable input required by Tomb's pinentry and carrier readers.
# Only an empty inode ever has a name. A terminated writer leaves no plaintext
# directory entry. Some containers mount /run on disk, so check the filesystem.
ov_secret_allocate() {
    local -n result_fd=$1
    local directory=/run/octovault file
    install -d -m 0700 "$directory"
    if [[ $(stat -f -c %t -- "$directory") != 1021994 ]]; then
        directory=/dev/shm
        [[ $(stat -f -c %t -- "$directory") == 1021994 ]] ||
            ov_fail credential_error 'A private memory-backed passphrase input is unavailable.'
    fi
    file=$(mktemp "$directory/.octovault-secret.XXXXXXXX") ||
        ov_fail credential_error 'Cannot allocate private passphrase input.'
    local fd
    if ! exec {fd}<>"$file"; then
        rm -f -- "$file"
        ov_fail credential_error 'Cannot open private passphrase input.'
    fi
    rm -f -- "$file" || ov_fail credential_error 'Cannot detach private passphrase input.'
    # shellcheck disable=SC2034 # This nameref sets the caller's descriptor.
    result_fd=$fd
}
ov_secret_empty_fd() {
    ov_secret_allocate OV_SECRET_FD
    export OV_SECRET_FD
}
ov_secret_fd() {
    ov_secret_empty_fd
    printf '%s' "$1" >"/proc/self/fd/$OV_SECRET_FD"
}
ov_secret_close() {
    if [[ ${OV_SECRET_FD-} =~ ^[0-9]+$ ]]; then exec {OV_SECRET_FD}<&-; fi
    if [[ ${OV_OLD_SECRET_FD-} =~ ^[0-9]+$ ]]; then exec {OV_OLD_SECRET_FD}<&-; fi
    unset OV_SECRET_FD OV_OLD_SECRET_FD OV_OLD_KEY_PATH
}
ov_old_secret_fd() {
    ov_secret_allocate OV_OLD_SECRET_FD
    printf '%s' "$1" >"/proc/self/fd/$OV_OLD_SECRET_FD"
    export OV_OLD_SECRET_FD
}
ov_validate_path() {
    [[ $1 == /* && $1 != *$'\n'* && $1 != *$'\r'* ]] || ov_fail invalid_path 'Use an absolute path without line breaks.'
}
ov_resource_lock_path() {
    local identity
    install -d -m 0700 /run/octovault/locks || return 1
    if [[ -e $1 ]]; then
        identity=$(stat -Lc '%d_%i' -- "$1") || return 1
    else
        identity=$(realpath -m -- "$1" | sha256sum | cut -d' ' -f1) || return 1
    fi
    printf '%s\n' "/run/octovault/locks/$identity.lock"
}
# One shared lease per requested state. Several callers can wait for the
# same transition, and a killed caller releases its intent automatically.
ov_resource_announce() {
    # transition_fd belongs to the caller. It stays open until the lock that
    # prevents the state change has been acquired.
    exec {transition_fd}>"$1.$2"
    flock -s "$transition_fd" || ov_fail busy 'Could not announce the vault state change.'
}
ov_resource_lock() {
    local transition_fd
    [[ -z ${OV_RESOURCE_FD-} ]] || return 0
    OV_RESOURCE_LOCK_PATH=$(ov_resource_lock_path "$1") || ov_fail unavailable 'Cannot identify the vault container.'
    if [[ -n ${3:-} ]]; then ov_resource_announce "$OV_RESOURCE_LOCK_PATH" "$3"; fi
    exec {OV_RESOURCE_FD}>"$OV_RESOURCE_LOCK_PATH"
    flock -w "${2:-0}" "$OV_RESOURCE_FD" || ov_fail busy 'The vault container is in use.'
    if [[ -n ${transition_fd:-} ]]; then exec {transition_fd}>&-; fi
}
ov_resource_transition_pending() {
    local opposite
    case $1 in open) opposite=closed ;; closed) opposite=open ;; *) return 0 ;; esac
    [[ -n ${OV_RESOURCE_LOCK_PATH:-} && -e $OV_RESOURCE_LOCK_PATH.$opposite ]] || return 1
    ! flock -xn "$OV_RESOURCE_LOCK_PATH.$opposite" true
}
ov_resource_unlock() {
    if [[ ${OV_RESOURCE_FD-} =~ ^[0-9]+$ ]]; then exec {OV_RESOURCE_FD}>&-; fi
    unset OV_RESOURCE_FD OV_RESOURCE_LOCK_PATH
}
ov_validate_close_request() {
    jq -e 'has("force") | not' <<< "$OV_PARAMS" >/dev/null ||
        jq -e '.force | type == "boolean"' <<< "$OV_PARAMS" >/dev/null ||
        ov_fail invalid_request 'Force locking must be a true or false choice.'
    if [[ ${OV_EXECUTION_SCOPE:-system} == personal && $(ov_param force false) == true ]]; then
        ov_fail admin_required 'Force close requires administrator access.'
    fi
}
ov_init() {
    [[ $EUID == 0 ]] || ov_fail permission_denied 'The OctoVault worker must run through the system service.'
    [[ ${1-} =~ ^[0-9]+$ ]] || ov_fail invalid_owner 'Invalid account identifier.'
    OV_UID=$1
    local entry
    entry=$(getent passwd "$OV_UID") || ov_fail invalid_owner 'The account no longer exists.'
    OV_USER=$(cut -d: -f1 <<<"$entry"); OV_HOME=$(cut -d: -f6 <<<"$entry")
    [[ $OV_HOME == /* ]] || ov_fail invalid_owner 'The account home is invalid.'
    OV_ROOT="/var/lib/octovault/users/$OV_UID"
    [[ ! -L /var/lib/octovault && ! -L /var/lib/octovault/users && ! -L $OV_ROOT ]] || ov_fail unsafe_state 'Unsafe application state path.'
    install -d -m 0700 /var/lib/octovault /var/lib/octovault/users "$OV_ROOT"
    install -d -m 0700 /run/octovault
    export OV_UID OV_USER OV_HOME OV_ROOT
}
# An unrelated user's backup can continue throughout a power transition.
# Establish this under operation.lock so a concurrent edit cannot add a rule
# between checking it and finishing the guard. Release before falling back to
# the standard backup-then-operation lock order for any affected owner.
ov_event_lock_unaffected_owner() {
    local event=$1 file unaffected=true
    exec {OV_LOCK_FD}>"$OV_ROOT/operation.lock" || return 1
    if flock -x -w 300 "$OV_LOCK_FD"; then
        for file in "$OV_ROOT/vaults/"*.json; do
            [[ -e $file || -L $file ]] || continue
            if [[ ! -f $file || -L $file ]] || ! jq -e --arg event "$event" \
                'type == "object" and .schema_version == 1 and ((.close_on // ["shutdown"]) |
                 type == "array" and index($event) == null)' "$file" >/dev/null 2>&1; then
                unaffected=false; break
            fi
        done
        [[ $unaffected == false ]] || return 0
    fi
    exec {OV_LOCK_FD}>&-
    unset OV_LOCK_FD
    return 1
}
# shellcheck disable=SC2034 # Busy state is consumed by the sourced vault adapter.
ov_operation_lock() {
    local operation=$1 transition_fd path
    OV_VAULT_INVENTORY_BUSY=false
    case "$operation" in
        destination.list|repository.list|repository.check|backup.list|system.secure-swap-status|system.secure-swap-enable|system.secure-swap-undo) return ;;
        event.handle|event.session) operation+=".$(ov_param event)" ;;
    esac

    # The per-owner desktop only acknowledges power transitions. The root
    # guard holds the operation locks while applying the saved close policy.
    case "$operation" in
        event.session.sleep|event.session.shutdown) return ;;
        event.handle.sleep|event.handle.shutdown)
            if ov_event_lock_unaffected_owner "${operation##*.}"; then return; fi ;;
    esac

    # Backups and vault opens can overlap. Configuration changes take both
    # locks, backup first, so a waiting writer never blocks a vault unlock.
    case "$operation" in
        vault.list|vault.get|vault.auth-check|vault.open|event.session.login|event.session.screen-unlock|event.session.resume|event.session.drive|event.session.token|event.session.idle) ;;
        *)
            exec {OV_BACKUP_LOCK_FD}>"$OV_ROOT/backup.lock"
            if [[ $operation == vault.close ]] && ! flock -n "$OV_BACKUP_LOCK_FD"; then
                # A standalone backup can already hold backup.lock and the
                # linked vault lock. Notify its monitor before waiting on it.
                ov_validate_close_request
                ov_load vaults "$(ov_require id)"
                ov_scope_require_record "$OV_RECORD"
                path=$(ov_resource_lock_path "$(jq -er '.file' <<< "$OV_RECORD")") ||
                    ov_fail unavailable 'Cannot identify the vault container.'
                ov_resource_announce "$path" closed
            fi
            if [[ $operation == event.handle.timer ]]; then
                # systemd can cancel queued plans on shutdown or priority close.
                flock "$OV_BACKUP_LOCK_FD" || ov_fail busy 'Backup queue unavailable.'
            else
                flock -w 300 "$OV_BACKUP_LOCK_FD" || ov_fail busy 'Another backup or configuration change is running.'
            fi
            if [[ -n ${transition_fd:-} ]]; then exec {transition_fd}>&-; fi
            if [[ $operation == backup.run || $operation == event.handle.timer ]]; then
                return 0
            fi
            ;;
    esac

    exec {OV_LOCK_FD}>"$OV_ROOT/operation.lock"
    if [[ $operation == vault.list ]]; then
        local status=0
        flock -sn "$OV_LOCK_FD" || status=$?
        if ((status)); then
            exec {OV_LOCK_FD}>&-
            unset OV_LOCK_FD
            ((status == 1)) || ov_fail storage_error 'Cannot check the saved vault status safely.'
            OV_VAULT_INVENTORY_BUSY=true
        fi
        return
    fi
    flock -w 300 "$OV_LOCK_FD" || ov_fail busy 'Another vault operation is running.'
}
