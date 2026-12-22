#!/bin/bash
# OctoVault's Restic adapter. Sourced only by the privileged, authorized worker.
# Credentials never enter command arguments, persistent logs or configuration.

# Always initialize on source. Privileged workers never inherit this executable
# or target choice from their environment.
OV_RESTORE_TARGET_HELPER=/usr/libexec/octovault/restore-target
OV_RESTORE_TARGET=
OV_BACKUP_GUARDED_PID=
OV_BACKUP_DIRECT=false
OV_REPOSITORY_LOCK_FDS=()
OV_PENDING_DESTINATION=

# shellcheck source=lib/octovault/restore.sh
source "${BASH_SOURCE[0]%/*}/restore.sh"
# shellcheck source=lib/octovault/recovery-list.sh
source "${BASH_SOURCE[0]%/*}/recovery-list.sh"

# A saved registration and its aliases have the same Restic config ID.
# Backups, including systemd plans, take a shared lock. Only Check needs
# exclusivity. Restic still takes its own repository locks for external clients.
ov_repository_job_keys() {
    local id target='' key
    local -a keys=()
    case $OV_OP in
        backup.run|event.handle)
            if [[ $OV_OP == event.handle && $(ov_param event) != timer ]]; then return 0; fi
            ov_load plans "$(ov_require id)"
            ov_scope_require_record "$OV_RECORD"
            id=$(jq -er .repository_id <<<"$OV_RECORD") || ov_fail invalid_state 'The plan is missing its repository.'
            ;;
        repository.copy) id=$(ov_require id); target=$(ov_require target_id) ;;
        repository.check|repository.snapshots|repository.stats|repository.files|repository.find|repository.diff|repository.restore|repository.forget|repository.prune|repository.password|repository.remove)
            id=$(ov_require id) ;;
        *) return 0 ;;
    esac
    for id in "$id" "$target"; do
        [[ -n $id ]] || continue
        ov_load repositories "$id"
        ov_scope_require_record "$OV_RECORD"
        key=$(jq -r '.repository_id // empty' <<<"$OV_RECORD")
        [[ $key =~ ^[0-9a-fA-F]{64}$ ]] || ov_fail invalid_state 'The saved Restic repository identity is invalid.'
        keys+=("${key,,}")
    done
    printf '%s\n' "${keys[@]}"
}

ov_repository_job_locks() {
    local directory="${OV_RUNTIME_ROOT:-/run/octovault}/repository-locks" key fd mode=-s detail
    OV_REPOSITORY_LOCK_KEYS=$(ov_repository_job_keys) || { printf '%s\n' "$OV_REPOSITORY_LOCK_KEYS"; exit 1; }
    [[ -n $OV_REPOSITORY_LOCK_KEYS ]] || return 0
    install -d -m 0700 -- "$directory" || ov_fail storage_error 'Cannot prepare repository coordination.'
    detail='Waiting for the check on this repository to finish.'
    if [[ $OV_OP == repository.check ]]; then
        mode=-x; detail='Waiting for another operation using this repository to finish.'
    fi
    while read -r key; do
        exec {fd}>"$directory/$key.lock" || ov_fail storage_error 'Cannot open the repository lock.'
        OV_REPOSITORY_LOCK_FDS+=("$fd")
        if ! flock -n "$mode" "$fd"; then
            ov_progress waiting_repository "$detail" -1
            flock "$mode" "$fd" || ov_fail busy 'Could not acquire the repository lock.'
        fi
    done < <(sort -u <<<"$OV_REPOSITORY_LOCK_KEYS")
}

ov_repository_verify_job_locks() {
    local current
    [[ -n $OV_REPOSITORY_LOCK_KEYS ]] || return 0
    current=$(ov_repository_job_keys) || { printf '%s\n' "$current"; exit 1; }
    [[ $current == "$OV_REPOSITORY_LOCK_KEYS" ]] ||
        ov_fail repository_changed 'The saved operation changed repositories while it was queued. Submit it again.'
}

# This PID is the backup engine (or runuser, which forwards TERM and reaps the
# personal engine). Keep it in the worker's process group for daemon shutdown.
ov_backup_stop_engine() {
    local pid=$OV_BACKUP_GUARDED_PID i
    [[ -n $pid ]] || return 0
    kill -TERM "$pid" 2>/dev/null || :
    for ((i=0; i<50; i++)); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1 || :
    done
    if (( i == 50 )); then kill -KILL "$pid" 2>/dev/null || :; fi
    wait "$pid" 2>/dev/null || :
    OV_BACKUP_GUARDED_PID=
}

ov_backup_cleanup() {
    ov_backup_stop_engine
    if [[ -n ${OV_PENDING_DESTINATION:-} ]]; then
        ov_backup_retire_credentials "$OV_PENDING_DESTINATION"
        OV_PENDING_DESTINATION=
    fi
    [[ -z ${OV_BACKUP_TMP:-} ]] || rm -rf -- "$OV_BACKUP_TMP"
    [[ -z ${OV_BACKUP_IO:-} || ${OV_BACKUP_IO:-} == "${OV_BACKUP_TMP:-}" ]] || rm -rf -- "$OV_BACKUP_IO"
    unset OV_BACKUP_TMP OV_BACKUP_IO OV_BACKUP_WORKSPACE_SCOPE
    if declare -F ov_secret_close >/dev/null; then ov_secret_close; fi
    if declare -F ov_resource_unlock >/dev/null; then ov_resource_unlock; fi
    if declare -F ov_error_cleanup >/dev/null; then ov_error_cleanup; fi
    # A vault event can enter the backup adapter in the same worker. Preserve
    # the backend's vault cleanup when this adapter installs its EXIT trap.
    # ov_vault_unpin deliberately retains aliases that still have a loop device.
    if declare -F ov_vault_cleanup >/dev/null; then ov_vault_cleanup; fi
}

ov_backup_workspace() {
    local scope=${OV_BACKUP_SCOPE:-${OV_EXECUTION_SCOPE:-system}}
    if [[ -n ${OV_BACKUP_TMP:-} ]]; then
        [[ ${OV_BACKUP_WORKSPACE_SCOPE:-system} == "$scope" ]] || ov_fail scope_mismatch 'Backup execution scope changed while preparing private inputs.'
        return 0
    fi
    OV_BACKUP_WORKSPACE_SCOPE=$scope
    install -d -m 0700 "${OV_RUNTIME_ROOT:-/run/octovault}"
    OV_BACKUP_TMP=$(mktemp -d "${OV_RUNTIME_ROOT:-/run/octovault}/backup.XXXXXXXX")
    chmod 0700 "$OV_BACKUP_TMP"
    OV_BACKUP_IO=$OV_BACKUP_TMP
    if [[ $scope == personal ]]; then
        # Root owns every directory entry. The owner process can read only the
        # individual inputs prepared for this operation, not replace entries.
        local base=/run/octovault-personal
        [[ ! -L $base ]] || ov_fail unsafe_state 'Unsafe personal backup runtime directory.'
        install -d -o root -g root -m 0711 "$base"
        [[ $(stat -c '%u:%a' "$base") == 0:711 ]] || ov_fail unsafe_state 'Unsafe personal backup runtime permissions.'
        OV_BACKUP_IO=$(mktemp -d "$base/job.XXXXXXXX")
        chmod 0711 "$OV_BACKUP_IO"
    fi
    # The production worker also finishes Activity before removing diagnostic
    # state. Standalone adapter callers still own cleanup of their workspace.
    if ! declare -F ov_worker_exit >/dev/null; then trap ov_backup_cleanup EXIT; fi
}

ov_backup_use_record() {
    ov_scope_require_record "$1"
    OV_BACKUP_SCOPE=$(ov_record_scope "$1")
}

ov_backup_require_record() {
    local actual expected=${OV_BACKUP_SCOPE:-${OV_EXECUTION_SCOPE:-system}} name
    ov_scope_require_record "$1"
    actual=$(ov_record_scope "$1")
    if [[ $actual != "$expected" ]]; then
        name=$(jq -r '.name // .id' <<<"$1")
        ov_fail scope_mismatch "${2^} '$name' is configured for $actual access. This backup uses $expected access. Choose a $expected $2."
    fi
}

ov_backup_process() ( ov_backup_child "$@"; )

ov_backup_child() {
    local lock_fd
    # Only the supervising worker needs the locks. In particular a surviving
    # SSH transport must not retain a lock after Check or a backup finishes.
    for lock_fd in "${OV_REPOSITORY_LOCK_FDS[@]}"; do exec {lock_fd}>&-; done
    local item path descriptor name owner_user=$OV_USER owner_home=$OV_HOME owner_uid=$OV_UID
    local target_helper=$OV_RESTORE_TARGET_HELPER
    if [[ ${OV_BACKUP_SCOPE:-system} == personal ]]; then
        # These directory entries remain root-owned. Root never executes their
        # contents: an SSH askpass helper runs with the owner's identity.
        for path in "$OV_BACKUP_IO/"*; do
            [[ -e $path ]] || continue
            [[ -f $path && ! -L $path ]] || ov_fail unsafe_state 'Unsafe personal backup input.'
            chown "$OV_UID:$(id -g "$OV_USER")" -- "$path"
            if [[ ${path##*/} == askpass ]]; then chmod 0500 "$path"; else chmod 0400 "$path"; fi
        done
        # Credentials belong in the child environment, never env(1) arguments.
        for path in /proc/self/fd/*; do
            descriptor=${path##*/}
            [[ $descriptor =~ ^[0-9]+$ && $descriptor -gt 2 ]] || continue
            exec {descriptor}>&-
        done
        while IFS= read -r name; do unset "$name" 2>/dev/null || true; done < <(compgen -e)
        export PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C.UTF-8 LC_ALL=C.UTF-8
        export HOME="$owner_home" USER="$owner_user" LOGNAME="$owner_user"
        for item in "${OV_RESTIC_ENV[@]}"; do export "${item?}"; done
        [[ -z ${OV_RESTIC_PASSWORD_FILE:-} ]] || export RESTIC_PASSWORD_FILE="$OV_RESTIC_PASSWORD_FILE"
        if [[ $1 == "$target_helper" ]]; then
            shift
            exec "$target_helper" --as-user "$owner_user" "$owner_uid" "$@"
        fi
        exec runuser --preserve-environment -u "$owner_user" -- "$@"
    fi
    unset RESTIC_PASSWORD RESTIC_PASSWORD_COMMAND RESTIC_REPOSITORY RESTIC_REPOSITORY_FILE
    unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_PROFILE
    unset RESTIC_REST_USERNAME RESTIC_REST_PASSWORD SSH_AUTH_SOCK
    for item in "${OV_RESTIC_ENV[@]}"; do export "${item?}"; done
    [[ -z ${OV_RESTIC_PASSWORD_FILE:-} ]] || export RESTIC_PASSWORD_FILE="$OV_RESTIC_PASSWORD_FILE"
    if [[ $OV_BACKUP_DIRECT == true ]]; then
        # The worker owns the locks. An SSH transport surviving a failed
        # repository connection must not keep the vault or queue locked.
        if [[ ${OV_RESOURCE_FD:-} =~ ^[0-9]+$ ]]; then exec {OV_RESOURCE_FD}>&-; fi
        if [[ ${OV_LOCK_FD:-} =~ ^[0-9]+$ ]]; then exec {OV_LOCK_FD}>&-; fi
        if [[ ${OV_BACKUP_LOCK_FD:-} =~ ^[0-9]+$ ]]; then exec {OV_BACKUP_LOCK_FD}>&-; fi
        exec "$@"
    fi
    "$@"
}

ov_backup_string() {
    local value=$1 label=$2
    [[ $value != *$'\n'* && $value != *$'\r'* && $value != *$'\t'* ]] || ov_fail invalid_parameter "$label must not contain control characters."
}

ov_backup_absolute() {
    ov_backup_string "$1" path
    [[ $1 == /* && $1 != / && $1 != *'/../'* && $1 != */.. ]] || ov_fail invalid_path 'Provide an absolute path other than the filesystem root, without parent traversal.'
}

ov_backup_relative() {
    ov_backup_string "$1" path
    [[ $1 != /* && $1 != .. && $1 != ../* && $1 != *'/../'* && $1 != */.. ]] || ov_fail invalid_path 'Repository paths must be relative to their destination without parent traversal.'
}

ov_backup_number() {
    [[ $1 =~ ^[0-9]+$ && ${#1} -le 9 ]] || ov_fail invalid_parameter "$2 must be a nonnegative integer."
}

ov_backup_snapshot() {
    [[ $1 == latest || $1 =~ ^[a-fA-F0-9]{8,64}$ ]] || ov_fail invalid_snapshot 'Choose a snapshot ID or latest.'
}

ov_recovery_require_exact_path() {
    # Restic JSON encodes both an invalid filename byte and a genuine U+FFFD
    # as the same character. A literal request cannot identify that tree node.
    [[ $1 != *$'\xef\xbf\xbd'* ]] ||
        ov_fail ambiguous_path 'Restic cannot distinguish the bytes in this archived name. Restore a containing folder with a distinct name or the entire snapshot.'
}

ov_backup_require_tools() {
    command -v restic >/dev/null || ov_fail dependency_missing 'The backup engine is not installed.'
}

ov_backup_save_record() {
    local collection=$1 id=$2 record=$3 now
    now=$(ov_now)
    record=$(jq --arg now "$now" --arg scope "${OV_BACKUP_SCOPE:-${OV_EXECUTION_SCOPE:-system}}" '.execution_scope=$scope | .schema_version=1 | .created_at=(.created_at // $now) | .updated_at=$now' <<<"$record")
    ov_save "$collection" "$id" "$record"
}

# Retire only credentials from the replaced registration. Keep any still in
# use, including shared references, and leave files alone on an uncertain read.
# Configuration writers hold backup.lock until after the record is published.
ov_backup_retire_credentials() {
    local previous=$1 references reference file directory="$OV_ROOT/credentials"
    local -a records=()
    [[ -d $directory && ! -L $directory ]] || return 0
    references=$(jq -r '(.credential_id, (.credentials // {})[]) | strings |
        select(test("\\A(destination|repository)-[a-zA-Z0-9_-]+\\z") and length <= 64)' <<<"$previous") || return 0
    [[ -n $references ]] || return 0
    for file in "$OV_ROOT"/{destinations,repositories}/*.json; do
        [[ -e $file || -L $file ]] || continue
        [[ -f $file && ! -L $file ]] || return 0
        records+=("$file")
    done
    while IFS= read -r reference; do
        file="$directory/$reference.cred"
        [[ -f $file && ! -L $file ]] || continue
        if (( ${#records[@]} )) && ! jq -es --arg ref "$reference" --argjson count "${#records[@]}" '
            length == $count and
            all(.[]; .schema_version == 1 and .credential_id != $ref and
                all((.credentials // {})[]; . != $ref))' "${records[@]}" >/dev/null 2>&1; then
            continue
        fi
        rm -f -- "$file" || ov_progress cleanup 'An obsolete encrypted backup credential could not be removed.' -1
    done <<<"$references"
}

# Use a new name for each changed secret. An interrupted multi-field edit must
# not overwrite a working credential before the new configuration is committed.
ov_backup_new_reference() {
    local reference suffix
    while :; do
        suffix=$(ov_new_id) || return 1
        reference="$1-${suffix:0:12}"
        [[ -e $OV_ROOT/credentials/$reference.cred || -L $OV_ROOT/credentials/$reference.cred ]] || break
    done
    printf '%s' "$reference"
}

ov_backup_get_destination() {
    ov_load destinations "$1"
    OV_DESTINATION=$OV_RECORD
    ov_backup_require_record "$OV_DESTINATION" destination
}

# Older registrations may still refer to secrets for a previous storage type.
# Select only the current backend's fields for both saving and recovery.
# shellcheck disable=SC2034 # The nameref populates the caller's array.
ov_destination_credential_fields() {
    local -n selected_fields=$2
    case $1 in
        local) selected_fields=() ;;
        s3) selected_fields=(access_key secret_key) ;;
        sftp) selected_fields=(ssh_private_key ssh_passphrase) ;;
        rest) selected_fields=(rest_username rest_password) ;;
        *) ov_fail invalid_type 'Destination type must be local, s3, sftp or rest.' ;;
    esac
}

ov_backup_url() {
    local destination=$1 relative=$2 kind base host user port endpoint bucket
    ov_backup_relative "$relative"
    kind=$(jq -r .type <<<"$destination")
    base=$(jq -r '.path // ""' <<<"$destination")
    [[ -z $relative ]] || base="${base%/}/$relative"
    case "$kind" in
        local) printf '%s' "$base" ;;
        s3)
            endpoint=$(jq -r .endpoint <<<"$destination")
            bucket=$(jq -r .bucket <<<"$destination")
            printf 's3:%s/%s/%s' "${endpoint%/}" "$bucket" "${base#/}"
            ;;
        sftp)
            host=$(jq -r .host <<<"$destination")
            user=$(jq -r .user <<<"$destination")
            port=$(jq -r '.port // 22' <<<"$destination")
            [[ $host != *:* ]] || host="[$host]"
            printf 'sftp://%s@%s:%s/%s' "$user" "$host" "$port" "$base"
            ;;
        rest)
            endpoint=$(jq -r .endpoint <<<"$destination")
            printf 'rest:%s/%s' "${endpoint%/}" "${base#/}"
            ;;
        *) ov_fail invalid_destination 'Unsupported destination type.' ;;
    esac
}

# Write the secret directly to a private runtime file. Never place it in argv.
ov_backup_secret_file() {
    local reference=$1 output=$2
    ov_id "$reference"
    (umask 077; ov_credential_get "$reference" >"$output") || ov_fail credential_unavailable 'Unable to decrypt the backup credentials.'
}

ov_backup_prepare_destination() {
    local destination=$1 prefix=${2:-primary} kind reference value key_file known_file pass_file config_file host
    ov_backup_require_record "$destination" destination
    ov_backup_workspace
    kind=$(jq -r .type <<<"$destination")
    OV_RESTIC_OPTIONS=()
    OV_RESTIC_ENV=()
    case "$kind" in
        s3)
            for reference in access_key secret_key; do
                value=$(ov_credential_get "$(jq -r ".credentials.$reference" <<<"$destination")") || ov_fail credential_unavailable 'Unable to decrypt the S3 credentials.'
                case $reference in
                    access_key) OV_RESTIC_ENV+=("AWS_ACCESS_KEY_ID=$value") ;;
                    secret_key) OV_RESTIC_ENV+=("AWS_SECRET_ACCESS_KEY=$value") ;;
                esac
            done
            OV_RESTIC_ENV+=("AWS_DEFAULT_REGION=$(jq -r '.region // "us-east-1"' <<<"$destination")")
            ;;
        rest)
            for reference in rest_username rest_password; do
                if [[ $(jq -r ".credentials.$reference // empty" <<<"$destination") ]]; then
                    value=$(ov_credential_get "$(jq -r ".credentials.$reference" <<<"$destination")") || ov_fail credential_unavailable 'Unable to decrypt the server credentials.'
                    case $reference in
                        rest_username) OV_RESTIC_ENV+=("RESTIC_REST_USERNAME=$value") ;;
                        rest_password) OV_RESTIC_ENV+=("RESTIC_REST_PASSWORD=$value") ;;
                    esac
                fi
            done
            ;;
        sftp)
            key_file="$OV_BACKUP_IO/$prefix.identity"
            known_file="$OV_BACKUP_IO/$prefix.known_hosts"
            config_file="$OV_BACKUP_IO/$prefix.ssh_config"
            pass_file="$OV_BACKUP_IO/$prefix.passphrase"
            ov_backup_secret_file "$(jq -r .credentials.ssh_private_key <<<"$destination")" "$key_file"
            printf '\n' >>"$key_file"
            jq -r .known_hosts <<<"$destination" >"$known_file"
            host=$(jq -r .host <<<"$destination")
            {
                printf 'Host %s\n  HostName %s\n' "$host" "$host"
                printf '  User %s\n  Port %s\n' "$(jq -r .user <<<"$destination")" "$(jq -r .port <<<"$destination")"
                printf '  IdentityFile %s\n  UserKnownHostsFile %s\n' "$key_file" "$known_file"
                printf '  IdentitiesOnly yes\n  StrictHostKeyChecking yes\n  PasswordAuthentication no\n  KbdInteractiveAuthentication no\n  ConnectTimeout 20\n  ServerAliveInterval 30\n  ServerAliveCountMax 3\n'
            } >"$config_file"
            reference=$(jq -r '.credentials.ssh_passphrase // empty' <<<"$destination")
            if [[ -n $reference ]]; then
                ov_backup_secret_file "$reference" "$pass_file"
                printf '#!/bin/sh\nexec /bin/cat "$OCTOVAULT_SSH_PASSPHRASE_FILE"\n' >"$OV_BACKUP_IO/askpass"
                chmod 0700 "$OV_BACKUP_IO/askpass"
                OV_RESTIC_ENV+=("SSH_ASKPASS=$OV_BACKUP_IO/askpass" 'SSH_ASKPASS_REQUIRE=force' 'DISPLAY=:0' "OCTOVAULT_SSH_PASSPHRASE_FILE=$pass_file")
            else
                printf '  BatchMode yes\n' >>"$config_file"
            fi
            OV_RESTIC_OPTIONS+=(-o "sftp.args=-F $config_file")
            ;;
        local) ;;
        *) ov_fail invalid_destination 'Unsupported destination type.' ;;
    esac
}

ov_backup_prepare_repository() {
    local record=$1 prefix=${2:-primary} credential_lock=''
    ov_backup_require_record "$record" repository
    ov_backup_require_tools
    # Background checks bypass backup.lock. Protect just the short interval
    # between loading a destination and copying its secrets to private inputs.
    if [[ $OV_OP == repository.check ]]; then
        exec {credential_lock}<"$OV_ROOT"
        flock -s "$credential_lock" || ov_fail busy 'Cannot read destination credentials safely.'
    fi
    ov_backup_get_destination "$(jq -r .destination_id <<<"$record")"
    ov_backup_prepare_destination "$OV_DESTINATION" "$prefix"
    if [[ -n $credential_lock ]]; then exec {credential_lock}>&-; fi
    OV_RESTIC_REPOSITORY=$(jq -r .repository <<<"$record")
    OV_RESTIC_PASSWORD_FILE="$OV_BACKUP_IO/$prefix.password"
    ov_backup_secret_file "$(jq -r .credential_id <<<"$record")" "$OV_RESTIC_PASSWORD_FILE"
}

# env arguments are populated by the shell, and would otherwise expose secrets
# in /proc/.../cmdline. Export only inside this short-lived subshell instead.
ov_backup_restic_process() {
    local runner=ov_backup_process
    # Already in the one child being watched. Avoid an intermediate shell
    # which would take the signal while leaving Restic reading the sources.
    if [[ $OV_BACKUP_DIRECT == true ]]; then runner=ov_backup_child; fi
    # Root jobs cache encrypted repository metadata inside this owner's
    # private state. Personal Restic runs create their cache as the owner.
    local cache="$OV_ROOT/restic-cache"
    if [[ ${OV_BACKUP_SCOPE:-system} == personal ]]; then cache="$OV_HOME/.cache/octovault/restic"; fi
    local -a cmd=(restic --json --cache-dir "$cache" --repo "$OV_RESTIC_REPOSITORY" "${OV_RESTIC_OPTIONS[@]}" "$@")
    if [[ -n ${OV_RESTORE_TARGET:-} ]]; then
        "$runner" "$OV_RESTORE_TARGET_HELPER" "$OV_RESTORE_LOCATION" "$OV_RESTORE_TARGET" \
            "$OV_RESTORE_GUARD" "${cmd[@]}"
    else
        "$runner" "${cmd[@]}"
    fi
}

# Retain the container lock in the parent until the reader has exited. A
# managed opposite transition announces its intent and waits on that lock.
# External Tomb changes have no such handshake, so verify live state too.
ov_backup_guarded_restic() {
    local parser=$1 result=0 stopping=false saved_term next_probe=$((SECONDS + 5))
    shift
    saved_term=$(trap -p TERM)
    # systemd stops the entire scheduled worker group on shutdown.
    # Remain alive long enough to reap the reader and record this attempt.
    trap 'stopping=true' TERM
    if ov_resource_transition_pending "$OV_BACKUP_REQUIRED_STATE" ||
       ! ov_backup_vault_state_matches "$OV_BACKUP_VAULT_RECORD" "$OV_BACKUP_REQUIRED_STATE"; then
        OV_BACKUP_INTERRUPTED=true
    fi
    if [[ $stopping == true || $OV_BACKUP_INTERRUPTED == true ]]; then
        # There will be no writer to wake the progress parser.
        kill -TERM "$parser" 2>/dev/null || :
    else
        OV_BACKUP_DIRECT=true ov_backup_restic_process "$@" >"$OV_BACKUP_TMP/progress" 2>"$OV_BACKUP_TMP/errors" &
        OV_BACKUP_GUARDED_PID=$!
        while kill -0 "$OV_BACKUP_GUARDED_PID" 2>/dev/null; do
            if [[ $stopping == true ]]; then ov_backup_stop_engine; break; fi
            # Managed changes announce themselves on the container lock.
            # Only external Tomb operations require a periodic state check.
            if ov_resource_transition_pending "$OV_BACKUP_REQUIRED_STATE"; then
                OV_BACKUP_INTERRUPTED=true
            elif (( SECONDS >= next_probe )); then
                ov_backup_vault_state_matches "$OV_BACKUP_VAULT_RECORD" "$OV_BACKUP_REQUIRED_STATE" || OV_BACKUP_INTERRUPTED=true
                next_probe=$((SECONDS + 5))
            fi
            if [[ $OV_BACKUP_INTERRUPTED == true ]]; then ov_backup_stop_engine; break; fi
            sleep 0.5 || :
        done
        if [[ -n $OV_BACKUP_GUARDED_PID ]]; then
            wait "$OV_BACKUP_GUARDED_PID" || result=$?
            if [[ $stopping == true ]]; then ov_backup_stop_engine; fi
            OV_BACKUP_GUARDED_PID=
        fi
        if [[ $stopping != true && $OV_BACKUP_INTERRUPTED != true ]] &&
            ! ov_backup_vault_state_matches "$OV_BACKUP_VAULT_RECORD" "$OV_BACKUP_REQUIRED_STATE"; then
            OV_BACKUP_INTERRUPTED=true
        fi
    fi
    if [[ -n $saved_term ]]; then eval "$saved_term"; else trap - TERM; fi
    if [[ $stopping == true ]]; then return 143; fi
    if [[ $OV_BACKUP_INTERRUPTED == true ]]; then return 130; fi
    return "$result"
}

ov_backup_execute() {
    local stage=$1 parser result=0
    shift
    : >"$OV_BACKUP_TMP/output"
    : >"$OV_BACKUP_TMP/errors"
    rm -f "$OV_BACKUP_TMP/progress"
    mkfifo -m 0600 "$OV_BACKUP_TMP/progress"
    # A single streaming reader forwards only aggregate progress. For a
    # backup the summary is the only output we need to retain.
    if [[ $stage == backup || $stage == check ]]; then
        jq --unbuffered -Rc --arg stage "$stage" '
            fromjson? | objects |
            if .message_type == "status" and (.percent_done | type == "number") then
                {stage:$stage,message:"Restic is processing the operation.",
                 percent:([0, (.percent_done * 100 | floor), 99] | sort | .[1])}
                | tojson + "\n" | stderr | empty
            else select(.message_type == "summary") end
        ' <"$OV_BACKUP_TMP/progress" >"$OV_BACKUP_TMP/output" &
    else
        cat <"$OV_BACKUP_TMP/progress" >"$OV_BACKUP_TMP/output" &
    fi
    parser=$!
    if [[ $stage == check ]]; then
        if [[ $(ov_param read_data false) == true ]]; then
            ov_progress check 'Verifying repository structure and stored data' -1
        else
            ov_progress check 'Verifying repository structure' -1
        fi
    else
        ov_progress "$stage" 'Starting the backup engine.' 0
    fi
    if [[ -n ${OV_BACKUP_REQUIRED_STATE:-} && ( $stage == backup || $stage == check ) ]]; then
        ov_backup_guarded_restic "$parser" "$@" || result=$?
    else
        ov_backup_restic_process "$@" >"$OV_BACKUP_TMP/progress" 2>"$OV_BACKUP_TMP/errors" || result=$?
    fi
    if ! wait "$parser" && (( result == 0 )); then result=1; fi
    rm -f "$OV_BACKUP_TMP/progress"
    OV_RESTIC_STATUS=$result
    OV_RESTIC_OUTPUT=$(cat "$OV_BACKUP_TMP/output")
    # Diagnostics can contain backend credentials. Keep them runtime-only and
    # return an actionable classified error instead of echoing raw stderr.
    return "$result"
}

ov_backup_check_result() {
    case ${OV_RESTIC_STATUS:-1} in
        0) return 0 ;;
        3)
            local unreadable_items=''
            if [[ ${OV_STAGE:-} == backup ]]; then
                # Only display paths identified as source items by Restic.
                # Raw error text can contain credentials for remote backends.
                unreadable_items=$(jq -Rnr --args '[limit(5; inputs | fromjson? |
                    select(.message_type == "error" and (.during == "scan" or .during == "archival")) |
                    .item | strings | . as $path | select(any($ARGS.positional[];
                        . as $root | $path == $root or ($path | startswith(($root | rtrimstr("/")) + "/")))))] |
                    unique | map(@json) | join(", ")' -- "${OV_BACKUP_SOURCES[@]}" <"$OV_BACKUP_TMP/errors") || unreadable_items=''
            fi
            if [[ -n $unreadable_items ]]; then ov_fail partial "Restic could not read these backup paths: $unreadable_items"; fi
            ov_fail partial 'Some files could not be read or removed.'
            ;;
        10) ov_fail repository_missing 'The backup repository does not exist at the configured location.' ;;
        11) ov_fail repository_locked 'The backup repository is locked.' ;;
        12) ov_fail incorrect_password 'The repository password is incorrect.' ;;
        130|143) ov_fail cancelled 'The backup operation was cancelled.' ;;
        *)
            # Older Restic uses exit 1 for all of these. Never forward raw
            # stderr, which may contain repository URLs or remote credentials.
            if grep -Eiq 'unable to create lock|repository (is )?(already |exclusively )?locked' "$OV_BACKUP_TMP/errors"; then
                ov_fail repository_locked 'The backup repository is locked by another operation.'
            elif grep -Eiq 'wrong password|no key found' "$OV_BACKUP_TMP/errors"; then
                ov_fail incorrect_password 'The repository credentials were not accepted.'
            elif grep -Eiq 'permission denied|access is denied|operation not permitted' "$OV_BACKUP_TMP/errors"; then
                ov_fail permission_denied 'The backup account lacks permission to read or write a required path.'
            elif grep -Eiq 'is there a repository|does not exist.*repository' "$OV_BACKUP_TMP/errors"; then
                ov_fail repository_missing 'No existing repository was found at this location.'
            fi
            ov_fail restic_failed "Restic failed (exit code ${OV_RESTIC_STATUS:-1})." ;;

    esac
}

ov_backup_json_result() {
    local mode=${1:-array} result
    if [[ $mode == text ]]; then
        # Never return raw backend errors or unsanitized text.
        ov_ok '{"completed":true}'
    elif [[ -z ${OV_RESTIC_OUTPUT:-} ]]; then
        ov_ok '{}'
    else
        result=$(jq -sc 'if length == 1 then .[0] else . end' <<<"$OV_RESTIC_OUTPUT") || ov_fail invalid_output 'The backup engine returned an unexpected response.'
        ov_ok "$result"
    fi
}

ov_destination_save() {
    local id record kind name key value reference old known fingerprint host port endpoint bucket path existing credential_lock
    local -a fields=()
    id=$(ov_param id)
    if [[ -n $id ]]; then ov_load destinations "$id"; record=$OV_RECORD; else id=$(ov_new_id); record='{}'; fi
    if [[ $record != '{}' ]]; then ov_backup_use_record "$record"; fi
    old=$record
    record=$(jq --arg id "$id" --argjson old "$record" '$old + ({name,type,endpoint,region,bucket,host,port,user,path,host_fingerprint} | with_entries(select(.value != null))) | .id=$id | .credentials=(.credentials // {})' <<<"$OV_PARAMS")
    kind=$(jq -r '.type // ""' <<<"$record")
    name=$(jq -r '.name // ""' <<<"$record")
    [[ -n $name ]] || ov_fail invalid_parameter 'A destination name is required.'
    ov_backup_string "$name" name
    if [[ $old != '{}' ]] && [[ $(jq -c '{type,endpoint,bucket,host,port,user,path}' <<<"$old") != "$(jq -c '{type,endpoint,bucket,host,port,user,path}' <<<"$record")" ]]; then
        for existing in "$OV_ROOT/repositories/"*.json; do
            [[ -f $existing ]] || continue
            if jq -e --arg id "$id" '.destination_id == $id' "$existing" >/dev/null; then
                ov_fail destination_in_use 'A destination used by repositories cannot change its storage location or account. Add another destination and import or copy the repository instead.'
            fi
        done
    fi
    case $kind in
        local)
            path=$(jq -r '.path // ""' <<<"$record")
            ov_backup_absolute "$path"
            ;;
        s3|rest)
            endpoint=$(jq -r '.endpoint // ""' <<<"$record")
            ov_backup_string "$endpoint" endpoint
            [[ $endpoint =~ ^https://[^/@?#[:space:]]+(:[0-9]+)?(/[^?#[:space:]]*)?$ || $endpoint =~ ^http://(127\.0\.0\.1|localhost)(:[0-9]+)?(/[^?#[:space:]]*)?$ ]] || ov_fail invalid_endpoint 'Use an HTTPS endpoint without embedded credentials, query parameters or fragments. HTTP is allowed only for local testing.'
            path=$(jq -r '.path // ""' <<<"$record")
            ov_backup_relative "$path"
            if [[ $kind == s3 ]]; then
                bucket=$(jq -r '.bucket // ""' <<<"$record")
                [[ $bucket =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{1,62}$ ]] || ov_fail invalid_bucket 'Provide a valid S3 bucket name.'
                value=$(jq -r '.region // "us-east-1"' <<<"$record")
                [[ -n $value ]] || value=us-east-1
                [[ $value =~ ^[a-zA-Z0-9_-]+$ ]] || ov_fail invalid_region 'Provide a valid S3 region identifier.'
                record=$(jq --arg region "$value" '.region=$region' <<<"$record")
            fi
            ;;
        sftp)
            host=$(jq -r '.host // ""' <<<"$record")
            [[ $host =~ ^[a-zA-Z0-9][a-zA-Z0-9.:-]*$ ]] || ov_fail invalid_host 'Provide a hostname or IP address.'
            value=$(jq -r '.user // ""' <<<"$record")
            [[ $value =~ ^[a-zA-Z_][a-zA-Z0-9_.-]*$ ]] || ov_fail invalid_user 'Provide a valid remote account name.'
            port=$(jq -r '.port // 22' <<<"$record")
            ov_backup_number "$port" port
            (( 10#$port >= 1 && 10#$port <= 65535 )) || ov_fail invalid_port 'SSH port must be between 1 and 65535.'
            path=$(jq -r '.path // ""' <<<"$record")
            ov_backup_string "$path" path
            [[ -n $path && $path != *'"'* && $path != *'\\'* ]] || ov_fail invalid_path 'Provide a remote path without quotes or backslashes.'
            fingerprint=$(jq -r '.host_fingerprint // ""' <<<"$record")
            [[ $fingerprint =~ ^SHA256:[A-Za-z0-9+/]+={0,2}$ ]] || ov_fail fingerprint_required 'Provide the server SSH SHA256 host-key fingerprint verified through a trusted channel.'
            ov_backup_workspace
            ssh-keyscan -T 10 -p "$port" "$host" >"$OV_BACKUP_TMP/keyscan" 2>/dev/null || ov_fail host_unreachable 'Unable to retrieve the SSH server host key.'
            known=''
            while IFS= read -r value; do
                [[ -n $value && $value != \#* ]] || continue
                printf '%s\n' "$value" >"$OV_BACKUP_TMP/keycandidate"
                if [[ $(ssh-keygen -lf "$OV_BACKUP_TMP/keycandidate" -E sha256 2>/dev/null | awk '{print $2}') == "$fingerprint" ]]; then known=$value; break; fi
            done <"$OV_BACKUP_TMP/keyscan"
            [[ -n $known ]] || ov_fail host_key_mismatch 'The SSH server key does not match the trusted fingerprint.'
            record=$(jq --arg known "$known" --argjson port "$port" '.known_hosts=$known | .port=$port' <<<"$record")
            ;;
    esac
    ov_destination_credential_fields "$kind" fields
    record=$(jq --args '.credentials |= with_entries(select(.key as $k | $ARGS.positional | index($k)))' -- "${fields[@]}" <<<"$record")
    for key in "${fields[@]}"; do
        value=$(jq -r --arg key "$key" '.[$key] // empty' <<<"$OV_PARAMS")
        [[ -n $value ]] || continue
        [[ $key == ssh_private_key ]] || ov_backup_string "$value" "$key"
        ov_backup_workspace
        reference=$(ov_backup_new_reference "destination-$id")
        record=$(jq --arg key "$key" --arg reference "$reference" '.credentials[$key]=$reference' <<<"$record")
        OV_PENDING_DESTINATION=$record
        ov_credential_set "$reference" "$value"
    done
    case $kind in
        s3) jq -e '.credentials.access_key and .credentials.secret_key' >/dev/null <<<"$record" || ov_fail credentials_required 'S3 access key and secret access key are required.' ;;
        sftp) jq -e .credentials.ssh_private_key >/dev/null <<<"$record" || ov_fail credentials_required 'An SSH private key is required.' ;;
    esac
    if systemd-creds has-tpm2 >/dev/null 2>&1; then value='tpm2-and-host'; else value='host-key'; fi
    record=$(jq --arg protection "$value" '.credential_protection=$protection' <<<"$record")
    exec {credential_lock}<"$OV_ROOT"
    flock -x "$credential_lock" || ov_fail busy 'Cannot update destination credentials safely.'
    ov_backup_save_record destinations "$id" "$record"
    OV_PENDING_DESTINATION=
    ov_backup_retire_credentials "$old"
    exec {credential_lock}>&-
    ov_load destinations "$id"
    ov_ok "$OV_RECORD"
}

ov_backup_curl_quote() {
    local value=$1
    value=${value//\\/\\\\}; value=${value//\"/\\\"}
    printf '%s' "$value"
}

ov_destination_test() {
    local destination=$1 kind endpoint bucket access secret region username password path result=0
    ov_backup_prepare_destination "$destination"
    kind=$(jq -r .type <<<"$destination")
    path=$(jq -r '.path // ""' <<<"$destination")
    case $kind in
        local)
            if ! ov_backup_process test -d "$path" || ! ov_backup_process test -r "$path" || ! ov_backup_process test -w "$path"; then
                ov_fail destination_unavailable 'The local destination must exist and be readable and writable by the configured backup account.'
            fi
            ;;
        sftp)
            printf 'ls "%s"\n' "$path" >"$OV_BACKUP_IO/sftp_batch"
            ov_backup_process sftp -oBatchMode=no -F "$OV_BACKUP_IO/primary.ssh_config" -b "$OV_BACKUP_IO/sftp_batch" "$(jq -r .host <<<"$destination")" \
                >"$OV_BACKUP_TMP/test.out" 2>"$OV_BACKUP_TMP/test.err" || result=$?
            ;;
        s3|rest)
            endpoint=$(jq -r .endpoint <<<"$destination")
            {
                printf 'silent\nshow-error\nfail\nconnect-timeout = 15\nmax-time = 30\n'
                if [[ $kind == s3 ]]; then
                    bucket=$(jq -r .bucket <<<"$destination")
                    region=$(jq -r '.region // "us-east-1"' <<<"$destination")
                    access=$(ov_credential_get "$(jq -r .credentials.access_key <<<"$destination")")
                    secret=$(ov_credential_get "$(jq -r .credentials.secret_key <<<"$destination")")
                    printf 'aws-sigv4 = "aws:amz:%s:s3"\n' "$(ov_backup_curl_quote "$region")"
                    printf 'user = "%s:%s"\n' "$(ov_backup_curl_quote "$access")" "$(ov_backup_curl_quote "$secret")"
                    printf 'url = "%s/%s?list-type=2&max-keys=1"\n' "$(ov_backup_curl_quote "${endpoint%/}")" "$bucket"
                else
                    username=''; password=''
                    [[ $(jq -r '.credentials.rest_username // empty' <<<"$destination") == '' ]] || username=$(ov_credential_get "$(jq -r .credentials.rest_username <<<"$destination")")
                    [[ $(jq -r '.credentials.rest_password // empty' <<<"$destination") == '' ]] || password=$(ov_credential_get "$(jq -r .credentials.rest_password <<<"$destination")")
                    printf 'user = "%s:%s"\n' "$(ov_backup_curl_quote "$username")" "$(ov_backup_curl_quote "$password")"
                    printf 'url = "%s/%s/"\n' "$(ov_backup_curl_quote "${endpoint%/}")" "$(ov_backup_curl_quote "${path#/}")"
                fi
            } >"$OV_BACKUP_IO/curl.config"
            ov_backup_process curl --config "$OV_BACKUP_IO/curl.config" >"$OV_BACKUP_TMP/test.out" 2>"$OV_BACKUP_TMP/test.err" || result=$?
            ;;
    esac
    (( result == 0 )) || ov_fail destination_unavailable 'Destination access failed. Check network connectivity, credentials, remote path and access permissions.'
    ov_ok '{"reachable":true,"message":"Destination access succeeded. Repository operations also verify write permissions."}'
}

ov_repository_create() {
    local action=$1 id name destination_id relative destination repository password credential record rid
    id=$(ov_new_id)
    name=$(ov_require name)
    destination_id=$(ov_require destination_id)
    relative=$(ov_param path)
    ov_load destinations "$destination_id"
    ov_backup_use_record "$OV_RECORD"
    ov_backup_get_destination "$destination_id"; destination=$OV_DESTINATION
    repository=$(ov_backup_url "$destination" "$relative")
    if [[ $action == import ]]; then password=$(ov_require password); else password=$(head -c 48 /dev/urandom | base64 -w 0); fi
    credential="repository-$id"
    record=$(jq -n --arg id "$id" --arg name "$name" --arg did "$destination_id" --arg path "$relative" --arg repository "$repository" --arg cid "$credential" --arg scope "$OV_BACKUP_SCOPE" '{id:$id,name:$name,destination_id:$did,path:$path,repository:$repository,credential_id:$cid,execution_scope:$scope}')
    if [[ $action == import ]]; then
        # A recovery connection must open an existing repository before saving
        # credentials or publishing a record. This path never calls Restic init.
        ov_backup_require_tools
        ov_backup_prepare_destination "$destination"
        OV_RESTIC_REPOSITORY=$repository
        OV_RESTIC_PASSWORD_FILE="$OV_BACKUP_IO/connect.password"
        printf '%s' "$password" >"$OV_RESTIC_PASSWORD_FILE"
        ov_backup_execute import cat config || ov_backup_check_result
    else
        ov_credential_set "$credential" "$password"
        ov_backup_prepare_repository "$record"
        ov_backup_execute initialize init || ov_backup_check_result
        ov_backup_execute inspect cat config || ov_backup_check_result
    fi
    rid=$(jq -r .id <<<"$OV_RESTIC_OUTPUT")
    [[ $rid =~ ^[a-fA-F0-9]{64}$ ]] || ov_fail invalid_repository 'The repository did not provide a valid identity.'
    if [[ $action == import ]]; then ov_credential_set "$credential" "$password"; fi
    unset password
    record=$(jq --arg rid "$rid" '.repository_id=$rid' <<<"$record")
    ov_backup_save_record repositories "$id" "$record"
    ov_load repositories "$id"
    ov_ok "$(jq '. + {recovery_required:true}' <<<"$OV_RECORD")"
}

ov_repository_recovery() {
    local record=$1 destination result key reference value
    local -a fields=()
    ov_backup_require_record "$record" repository
    ov_backup_get_destination "$(jq -r .destination_id <<<"$record")"; destination=$OV_DESTINATION
    ov_destination_credential_fields "$(jq -r .type <<<"$destination")" fields
    # Secret values enter jq through stdin, never its argv. jq --rawfile reads
    # only transient files whose names contain no secret information.
    ov_backup_workspace
    ov_backup_secret_file "$(jq -r .credential_id <<<"$record")" "$OV_BACKUP_TMP/recovery-password"
    result=$(jq --rawfile password "$OV_BACKUP_TMP/recovery-password" --argjson d "$destination" '{name,repository,repository_id,RESTIC_REPOSITORY:.repository,RESTIC_PASSWORD:$password,destination_type:$d.type,endpoint:$d.endpoint,region:$d.region,AWS_DEFAULT_REGION:(if $d.type == "s3" then ($d.region // "us-east-1") else null end),bucket:$d.bucket,ssh_host:$d.host,ssh_port:$d.port,ssh_user:$d.user,ssh_host_fingerprint:$d.host_fingerprint,ssh_known_hosts:$d.known_hosts} | with_entries(select(.value != null))' <<<"$record")
    for key in "${fields[@]}"; do
        reference=$(jq -r --arg key "$key" '.credentials[$key] // empty' <<<"$destination")
        [[ -n $reference ]] || continue
        ov_backup_secret_file "$reference" "$OV_BACKUP_TMP/recovery-secret"
        case $key in access_key) key=AWS_ACCESS_KEY_ID ;; secret_key) key=AWS_SECRET_ACCESS_KEY ;; rest_username) key=RESTIC_REST_USERNAME ;; rest_password) key=RESTIC_REST_PASSWORD ;; esac
        result=$(jq --arg key "$key" --rawfile secret "$OV_BACKUP_TMP/recovery-secret" '.[$key]=(if $key == "ssh_private_key" then $secret + "\n" else $secret end)' <<<"$result")
    done
    ov_ok "$result"
}

# A local repository can be reached through any bind mount of an open Tomb.
# Use the mounted filesystem's device, then reuse the backup adapter's existing
# state-transition handshake so manual and policy closes can stop its reader.
ov_check_local_vault() {
    local path=$1 device file vault mountpoint
    [[ $path == /* && -d $path ]] || return 0
    device=$(stat -Lc %d -- "$path") || ov_fail destination_unavailable 'The local repository is unavailable.'
    for file in "$OV_ROOT/vaults/"*.json; do
        [[ -f $file && ! -L $file ]] || continue
        vault=$(jq -ce 'select(.schema_version == 1)' "$file") || continue
        mountpoint=$(ov_vault_active_mount "$vault") || continue
        [[ -n $mountpoint && $(stat -Lc %d -- "$mountpoint" 2>/dev/null) == "$device" ]] || continue
        ov_vault_is_open "$vault" || continue
        ov_progress check_preparing 'Preparing to check the repository inside its open vault.' -1
        ov_resource_lock "$(jq -er .file <<<"$vault")" 300
        if ! ov_vault_is_open "$vault" || [[ $(stat -Lc %d -- "$path" 2>/dev/null) != "$device" ]]; then
            ov_fail vault_state_changed 'The repository vault closed before the check could start.'
        fi
        OV_BACKUP_VAULT_RECORD=$vault
        OV_BACKUP_REQUIRED_STATE=open
        return 0
    done
    [[ $(stat -Lc %d -- "$path" 2>/dev/null) == "$device" ]] ||
        ov_fail destination_unavailable 'The local repository mount changed while preparing the check.'
}

ov_repository_action() {
    local action=$1 record=$2 snapshot path value key new_password new_credential id result dry_run
    local OV_BACKUP_VAULT_RECORD='' OV_BACKUP_REQUIRED_STATE='' OV_BACKUP_INTERRUPTED=false
    local -a args=()
    if [[ $action == restore-options ]]; then
        ov_backup_require_tools
        ov_ok "$(ov_restore_options)"
        return
    fi
    ov_backup_prepare_repository "$record"
    if [[ $action == files || $action == find || $action == snapshots ]] &&
        jq -e 'has("page_size") or has("offset")' >/dev/null <<<"$OV_PARAMS"; then
        ov_recovery_list "$action"
        return
    fi
    case $action in
        snapshots) args=(snapshots) ;;
        stats) args=(stats --mode raw-data) ;;
        check)
            ov_check_local_vault "$OV_RESTIC_REPOSITORY"
            args=(check)
            [[ $(ov_param read_data false) != true ]] || args+=(--read-data)
            ;;
        files)
            snapshot=$(ov_param snapshot latest); ov_backup_snapshot "$snapshot"
            args=(ls "$snapshot")
            # Restic ls takes a literal directory prefix. Keep every byte from
            # the selected row, including a trailing newline in a folder name.
            IFS= read -r -d '' path < <(jq -j '
                (.path // "") | select(type == "string" and index("\u0000") == null) | ., "\u0000"
            ' <<<"$OV_PARAMS") || ov_fail invalid_path 'The snapshot folder path is invalid.'
            ov_recovery_require_exact_path "$path"
            [[ -z $path ]] || args+=(-- "$path")
            ;;
        find)
            value=$(ov_require pattern)
            args=(find -- "$value")
            ;;
        diff)
            snapshot=$(ov_require snapshot_a); ov_backup_snapshot "$snapshot"
            value=$(ov_require snapshot_b); ov_backup_snapshot "$value"
            args=(diff --metadata "$snapshot" "$value")
            ;;
        restore) ov_repository_restore; return ;;
        forget)
            args=(forget)
            result=0
            for key in keep_daily keep_weekly keep_monthly; do
                value=$(ov_param "$key" 0); ov_backup_number "$value" "$key"
                if (( 10#$value > 0 )); then args+=("--${key//_/-}" "$value"); result=1; fi
            done
            (( result )) || ov_fail retention_required 'Keep at least one daily, weekly or monthly snapshot.'
            dry_run=$(ov_param dry_run true)
            [[ $dry_run == false ]] || args+=(--dry-run)
            ;;
        prune) args=(prune) ;;
        password)
            new_password=$(ov_param password)
            [[ -n $new_password ]] || new_password=$(head -c 48 /dev/urandom | base64 -w 0)
            id=$(jq -r .id <<<"$record")
            new_credential=$(ov_backup_new_reference "repository-$id")
            ov_credential_set "$new_credential" "$new_password"
            ov_backup_secret_file "$new_credential" "$OV_BACKUP_IO/new-password"
            args=(key passwd --new-password-file "$OV_BACKUP_IO/new-password")
            ;;
        *) ov_fail unknown_operation 'Unknown repository operation.' ;;
    esac
    ov_backup_execute "$action" "${args[@]}" || :
    if [[ $action == check ]]; then
        ov_resource_unlock
        id=$(jq -er .id <<<"$record")
        ov_load repositories "$id"
        record=$(jq --arg checked "$(ov_now)" --argjson read_data "$(ov_param read_data false)" --argjson status "$OV_RESTIC_STATUS" '.last_check={at:$checked,read_data:$read_data,successful:($status == 0)}' <<<"$OV_RECORD")
        ov_backup_save_record repositories "$id" "$record"
        [[ $OV_BACKUP_INTERRUPTED != true ]] || ov_fail vault_state_changed 'Repository check stopped because its vault is closing.'
    fi
    ov_backup_check_result
    if [[ $action == password ]]; then
        result=$(jq --arg cid "$new_credential" '.credential_id=$cid' <<<"$record")
        ov_backup_save_record repositories "$id" "$result"
        ov_backup_retire_credentials "$record"
        ov_ok '{"changed":true,"recovery_required":true}'
    elif [[ $action == check ]]; then
        ov_ok "$(jq .last_check <<<"$record")"
    elif [[ $action == prune ]]; then ov_backup_json_result text
    elif [[ $action == files || $action == find || $action == diff ]]; then
        result=$(jq -sc 'if length == 1 and (.[0] | type == "array") then .[0] else . end' <<<"$OV_RESTIC_OUTPUT") || ov_fail invalid_output 'The backup engine returned an unexpected response.'
        ov_ok "$result"
    else ov_backup_json_result; fi
}

ov_backup_clear_retry() {
    # A pending run belongs to the previous plan, never its replacement.
    [[ -d $OV_ROOT/events ]] || return 0
    flock "$OV_ROOT/events" rm -f -- "$OV_ROOT/events/interrupted-$1.json"
}

ov_backup_plan_save() {
    local id record value key source vault mode trigger repository_id existing=false
    id=$(ov_param id)
    if [[ -n $id ]]; then ov_load plans "$id"; record=$OV_RECORD; existing=true; else id=$(ov_new_id); record='{}'; fi
    if [[ $record != '{}' ]]; then ov_backup_use_record "$record"; fi
    record=$(jq --arg id "$id" --argjson old "$record" '$old + ({name,repository_id,sources,excludes,one_file_system,vault_id,vault_mode,trigger,calendar,boot_delay_sec,idle_sec,drive_uuid,on_battery,metered,retention} | with_entries(select(.value != null))) | .id=$id | .excludes=(.excludes // []) | .one_file_system=(.one_file_system // false) | .vault_mode=(.vault_mode // "none") | .trigger=(.trigger // "manual") | .on_battery=(.on_battery // false) | .metered=(.metered // false)' <<<"$OV_PARAMS")
    [[ $(jq -r '.name // empty' <<<"$record") ]] || ov_fail invalid_parameter 'A backup plan name is required.'
    repository_id=$(jq -r '.repository_id // empty' <<<"$record")
    ov_load repositories "$repository_id"
    if [[ $existing == false ]]; then ov_backup_use_record "$OV_RECORD"; fi
    ov_backup_require_record "$OV_RECORD" repository
    ov_backup_get_destination "$(jq -r .destination_id <<< "$OV_RECORD")"
    jq -e '(.sources | type == "array" and length > 0 and all(.[]; type == "string" and length > 0)) and (.excludes | type == "array" and all(.[]; type == "string")) and (.one_file_system | type == "boolean") and (.on_battery | type == "boolean") and (.metered | type == "boolean")' >/dev/null <<<"$record" || ov_fail invalid_plan 'Select at least one source path and valid backup options.'
    mode=$(jq -r .vault_mode <<<"$record")
    trigger=$(jq -r .trigger <<<"$record")
    while IFS= read -r -d '' source; do
        ov_backup_absolute "$source"
        # Event sources can appear or disappear when Tomb changes state.
        if [[ $OV_BACKUP_SCOPE == personal && $mode == none && $trigger != vault-open && $trigger != vault-close ]]; then
            ov_as_user test -r "$source" || ov_fail permission_denied "Your account cannot read the selected backup source: $source"
        fi
    done < <(jq -j '.sources[] | ., "\u0000"' <<<"$record")
    case $mode in
        none|open-files|closed-container) ;;
        *) ov_fail invalid_mode 'Vault mode must be none, open-files or closed-container.' ;;
    esac
    if [[ $mode != none || $trigger == vault-open || $trigger == vault-close ]]; then
        vault=$(jq -r '.vault_id // empty' <<<"$record")
        [[ -n $vault ]] || ov_fail invalid_trigger 'Select the vault whose state should control this backup.'
        # The owner may observe a vault in their own inventory without gaining
        # the vault's management privileges. Explicit container backups still
        # use the container itself as a source and retain its scope check.
        ov_load vaults "$vault"
        if [[ $mode == closed-container ]]; then ov_backup_require_record "$OV_RECORD" vault; fi
    fi
    case $trigger in
        manual|calendar|boot|idle|drive|vault-open|vault-close) ;;
        *) ov_fail invalid_trigger 'Unsupported backup trigger.' ;;
    esac
    case $trigger in
        vault-open)
            [[ $mode != closed-container ]] || ov_fail invalid_trigger 'An encrypted container backup needs the vault closed. Choose the vault-close trigger or select files to back up.'
            ;;
        calendar)
            value=$(jq -r '.calendar // empty' <<<"$record")
            [[ -n $value ]] || ov_fail invalid_calendar 'A calendar schedule is required.'
            systemd-analyze calendar "$value" >/dev/null 2>&1 || ov_fail invalid_calendar 'The calendar schedule is invalid.'
            ;;
        drive) [[ $(jq -r '.drive_uuid // empty' <<<"$record") =~ ^[a-zA-Z0-9-]+$ ]] || ov_fail invalid_drive 'A filesystem UUID is required.' ;;
    esac
    for key in boot_delay_sec idle_sec; do value=$(jq -r --arg key "$key" '.[$key] // 3600' <<<"$record"); ov_backup_number "$value" "$key"; done
    if [[ $trigger == idle ]]; then
        value=$(jq -r '.idle_sec // 3600' <<<"$record")
        (( 10#$value >= 60 )) || ov_fail invalid_schedule 'The idle delay must be at least 60 seconds.'
    fi
    jq -e '(.retention // {}) | type == "object" and all(to_entries[]; (.key == "keep_daily" or .key == "keep_weekly" or .key == "keep_monthly") and (.value | type == "number" and . >= 0 and . <= 100000 and floor == .))' >/dev/null <<<"$record" || ov_fail invalid_retention 'Retention must contain nonnegative integer keep_daily, keep_weekly or keep_monthly values.'
    if declare -F ov_schedule_validate_record >/dev/null; then ov_schedule_validate_record "$record"; fi
    ov_backup_save_record plans "$id" "$record"
    if [[ $existing == true ]]; then ov_backup_clear_retry "$id"; fi
    if declare -F ov_schedule_sync >/dev/null; then ov_schedule_sync >/dev/null; fi
    ov_load plans "$id"
    ov_ok "$OV_RECORD"
}

# The event controls when selected paths are read. Legacy open-files plans
# on other schedules still require an open vault, and explicit container plans
# only ever read a closed encrypted volume.
ov_backup_required_vault_state() {
    jq -r 'if .trigger == "vault-open" then "open"
           elif .trigger == "vault-close" or .vault_mode == "closed-container" then "closed"
           elif .vault_mode == "open-files" then "open" else empty end' <<<"$1"
}

ov_backup_vault_state_matches() {
    local rc=0
    case $2 in
        open) ov_vault_is_open "$1" ;;
        closed)
            ov_vault_attached "$1" || rc=$?
            (( rc == 1 ))
            ;;
        *) return 1 ;;
    esac
}

ov_backup_vault_guard() {
    local plan=$1 started=$2 mode container attached_status=0
    OV_BACKUP_REQUIRED_STATE=$(ov_backup_required_vault_state "$plan")
    [[ -n $OV_BACKUP_REQUIRED_STATE ]] || return 0
    mode=$(jq -r '.vault_mode // "none"' <<<"$plan")
    ov_load vaults "$(jq -r .vault_id <<<"$plan")"
    OV_BACKUP_VAULT_RECORD=$OV_RECORD
    if [[ $mode == closed-container ]]; then ov_backup_require_record "$OV_BACKUP_VAULT_RECORD" vault; fi
    # An event can start before the lifecycle worker has completed its mount
    # or teardown. Wait for the same container lock, then check the real state.
    ov_resource_lock "$(jq -r .file <<<"$OV_BACKUP_VAULT_RECORD")" 300
    if [[ $OV_BACKUP_REQUIRED_STATE == open ]]; then
        ov_vault_is_open "$OV_BACKUP_VAULT_RECORD" || ov_backup_reject_run "$plan" "$started" vault_closed 'The linked vault is locked.'
    else
        ov_vault_attached "$OV_BACKUP_VAULT_RECORD" || attached_status=$?
        case $attached_status in
            0) ov_backup_reject_run "$plan" "$started" vault_open 'The linked vault must be closed before this backup can run.' ;;
            1) ;;
            *) ov_backup_reject_run "$plan" "$started" vault_verification_failed 'Unable to verify that the linked vault is closed.' ;;
        esac
    fi
    if [[ $mode == closed-container ]]; then
        container=$(realpath -e -- "$(jq -r .file <<<"$OV_BACKUP_VAULT_RECORD")") || ov_backup_reject_run "$plan" "$started" vault_missing 'The encrypted vault container is unavailable.'
        OV_BACKUP_SOURCES=("$container")
    fi
}

ov_backup_history_add() {
    local id=$1 entry=$2 directory="$OV_ROOT/history" tmp
    install -d -m 0700 "$directory"
    tmp=$(mktemp "$directory/.history.XXXXXXXX")
    if [[ -f $directory/$id.json ]]; then
        jq --argjson entry "$entry" '. + [$entry] | .[-200:]' "$directory/$id.json" >"$tmp"
    else jq -n --argjson entry "$entry" '[$entry]' >"$tmp"; fi
    chmod 0600 "$tmp"
    mv -f -- "$tmp" "$directory/$id.json"
}

# Show a failed attempt in Activity even when the required state or one of
# the selected paths is unavailable before Restic starts.
ov_backup_reject_run() {
    local plan=$1 started=$2 code=$3 message=$4 id history
    id=$(jq -r .id <<<"$plan")
    # A scheduled worker may have waited on the queue while the Tomb
    # changed state. Keep the retry for the next eligible transition.
    if [[ ${OV_INTERNAL:-0} == 1 && ( $code == vault_closed || $code == vault_open ) ]]; then
        ov_event_defer_plan "$id" vault-transition
    fi
    history=$(jq -cn --arg started "$started" --arg finished "$(ov_now)" --arg code "$code" --arg message "$message" \
        '{started_at:$started,finished_at:$finished,status:"failed",exit_code:1,summary:{},error:{code:$code,message:$message}}')
    ov_backup_history_add "$id" "$history"
    ov_backup_save_record plans "$id" "$(jq --argjson history "$history" '.last_run=$history' <<<"$plan")"
    ov_fail "$code" "$message"
}

ov_backup_run_plan() {
    local plan=$1 id record source value started finished status snapshot summary history key maintenance=0
    local OV_BACKUP_REQUIRED_STATE='' OV_BACKUP_VAULT_RECORD='' OV_BACKUP_INTERRUPTED=false
    local -a args=() retention_args=()
    ov_backup_use_record "$plan"
    if [[ $OV_BACKUP_SCOPE == personal ]] && ! ov_personal_enrolled; then
        ov_fail access_revoked 'Personal backup access was revoked.'
    fi
    id=$(jq -r .id <<<"$plan")
    ov_load repositories "$(jq -r .repository_id <<<"$plan")"; record=$OV_RECORD
    ov_backup_prepare_repository "$record"
    OV_BACKUP_SOURCES=()
    while IFS= read -r -d '' source; do OV_BACKUP_SOURCES+=("$source"); done < <(jq -j '.sources[] | ., "\u0000"' <<<"$plan")
    started=$(ov_now)
    ov_backup_vault_guard "$plan" "$started"
    for source in "${OV_BACKUP_SOURCES[@]}"; do
        [[ -e $source || -L $source ]] || ov_backup_reject_run "$plan" "$started" source_missing "The selected backup source is missing: $source"
        if [[ $OV_BACKUP_SCOPE == personal ]]; then
            ov_as_user test -r "$source" || ov_backup_reject_run "$plan" "$started" permission_denied "Your account cannot read the selected backup source: $source"
        fi
    done
    args=(backup --tag "octovault-plan:$id")
    [[ $(jq -r '.one_file_system // false' <<<"$plan") != true ]] || args+=(--one-file-system)
    while IFS= read -r -d '' value; do args+=(--exclude "$value"); done < <(jq -j '(.excludes // [])[] | ., "\u0000"' <<<"$plan")
    args+=(-- "${OV_BACKUP_SOURCES[@]}")
    ov_backup_execute backup "${args[@]}" || :
    if [[ $OV_BACKUP_INTERRUPTED == true && ${OV_INTERNAL:-0} == 1 ]]; then
        ov_event_defer_plan "$id" vault-transition
    fi
    ov_resource_unlock
    finished=$(ov_now)
    case $OV_RESTIC_STATUS in 0) status=success ;; 3) status=partial ;; 130|143) status=cancelled ;; *) status=failed ;; esac
    if [[ $OV_BACKUP_INTERRUPTED == true ||
        ( -n $OV_BACKUP_REQUIRED_STATE && $OV_RESTIC_STATUS == 143 && -f $OV_ROOT/events/interrupted-$id.json ) ]]; then
        status=interrupted
    fi
    summary=${OV_RESTIC_OUTPUT:-'{}'}
    history=$(jq -n --arg started "$started" --arg finished "$finished" --arg status "$status" --argjson code "$OV_RESTIC_STATUS" --argjson summary "$summary" '{started_at:$started,finished_at:$finished,status:$status,exit_code:$code,summary:$summary}')
    record=$(jq --argjson history "$history" '.last_run=$history' <<<"$plan")
    if (( OV_RESTIC_STATUS != 0 )); then
        ov_backup_history_add "$id" "$history"
        ov_backup_save_record plans "$id" "$record"
        if [[ $OV_BACKUP_INTERRUPTED == true ]]; then
            ov_fail vault_state_changed "Backup stopped because the linked vault did not remain $OV_BACKUP_REQUIRED_STATE or a vault state change was requested."
        fi
        if [[ $status == interrupted ]]; then ov_fail interrupted 'The scheduled backup was interrupted for a priority vault operation.'; fi
        ov_backup_check_result
    fi
    # Retention is opt-in and scoped to this plan's stable tag. Space reclaiming
    # is a separate explicit prune operation, never hidden inside backup.
    retention_args=(forget --tag "octovault-plan:$id" --group-by 'host,paths,tags')
    for key in keep_daily keep_weekly keep_monthly; do
        value=$(jq -r --arg key "$key" '.retention[$key] // 0' <<<"$plan")
        if (( value > 0 )); then retention_args+=("--${key//_/-}" "$value"); maintenance=1; fi
    done
    if (( maintenance )); then
        ov_backup_execute retention "${retention_args[@]}" || :
        if (( OV_RESTIC_STATUS != 0 )); then
            history=$(jq '.retention={successful:false,message:"Backup succeeded, but retention failed. Retry maintenance."}' <<<"$history")
        else history=$(jq '.retention={successful:true}' <<<"$history"); fi
        record=$(jq --argjson history "$history" '.last_run=$history' <<<"$record")
    fi
    ov_backup_history_add "$id" "$history"
    ov_backup_save_record plans "$id" "$record"
    ov_ok "$history"
}

ov_repository_copy() {
    local source=$1 target_id target source_destination target_destination snapshot saved_repo saved_password source_type target_type
    local -a source_options=() source_env=() target_options=() target_env=()
    target_id=$(ov_require target_id)
    [[ $target_id != "$(jq -r .id <<<"$source")" ]] || ov_fail invalid_target 'Source and target repositories must differ.'
    ov_load repositories "$target_id"; target=$OV_RECORD
    snapshot=$(ov_param snapshot latest); ov_backup_snapshot "$snapshot"
    ov_backup_prepare_repository "$source" source
    source_destination=$OV_DESTINATION
    saved_repo=$OV_RESTIC_REPOSITORY; saved_password=$OV_RESTIC_PASSWORD_FILE
    source_options=("${OV_RESTIC_OPTIONS[@]}"); source_env=("${OV_RESTIC_ENV[@]}")
    ov_backup_prepare_repository "$target" target
    target_destination=$OV_DESTINATION
    target_options=("${OV_RESTIC_OPTIONS[@]}"); target_env=("${OV_RESTIC_ENV[@]}")
    source_type=$(jq -r .type <<<"$source_destination"); target_type=$(jq -r .type <<<"$target_destination")
    if [[ $source_type == "$target_type" && $source_type != local && $(jq -r .id <<<"$source_destination") != "$(jq -r .id <<<"$target_destination")" ]]; then
        ov_fail incompatible_copy_credentials 'Direct copy between different accounts of the same remote backend is not supported by this backup engine credential interface. Copy through a local repository or use a shared destination account.'
    fi
    if [[ $source_type == sftp && $target_type == sftp ]]; then
        # A shared destination uses the same host/account/key. Either private
        # config is valid for both repository paths.
        OV_RESTIC_OPTIONS=("${target_options[@]}")
    else OV_RESTIC_OPTIONS=("${source_options[@]}" "${target_options[@]}"); fi
    OV_RESTIC_ENV=("${source_env[@]}" "${target_env[@]}")
    ov_backup_execute copy copy --from-repo "$saved_repo" --from-password-file "$saved_password" "$snapshot" || :
    ov_backup_check_result
    ov_backup_json_result text
}

ov_backup_remove() {
    local collection=$1 id=$2 record=$3 files
    case $collection in
        destinations)
            for files in "$OV_ROOT/repositories/"*.json; do
                [[ -f $files ]] || continue
                jq -e --arg id "$id" '.destination_id == $id' "$files" >/dev/null && ov_fail in_use 'Remove or reassign repositories using this destination first.'
            done
            ;;
        repositories)
            for files in "$OV_ROOT/plans/"*.json; do
                [[ -f $files ]] || continue
                jq -e --arg id "$id" '.repository_id == $id' "$files" >/dev/null && ov_fail in_use 'Remove or reassign backup plans using this repository first.'
            done
            ;;
    esac
    rm -f -- "$OV_ROOT/$collection/$id.json"
    if [[ $collection == plans ]]; then ov_backup_clear_retry "$id"; fi
    if [[ $collection != plans ]]; then ov_backup_retire_credentials "$record"; fi
    if [[ $collection == plans ]] && declare -F ov_schedule_sync >/dev/null; then ov_schedule_sync >/dev/null; fi
    ov_ok '{"removed":true,"data_preserved":true}'
}

ov_backup_dispatch() {
    local id action collection record
    OV_BACKUP_SCOPE=${OV_EXECUTION_SCOPE:-system}
    jq -e '[.. | strings | contains("\u0000")] | any | not' >/dev/null <<<"$OV_PARAMS" || ov_fail invalid_parameter 'NUL characters are not supported in application parameters.'
    case "$OV_OP" in
        destination.*) collection=destinations ;;
        repository.*) collection=repositories ;;
        backup.*) collection=plans ;;
        *) ov_fail unknown_operation 'Unknown backup operation.' ;;
    esac
    action=${OV_OP#*.}
    case "$OV_OP" in
        destination.list|repository.list|backup.list) ov_ok "$(ov_list "$collection")"; return ;;
        destination.save) ov_destination_save; return ;;
        repository.create|repository.import) ov_repository_create "$action"; return ;;
        backup.save) ov_backup_plan_save; return ;;
    esac
    id=$(ov_require id); ov_id "$id"; ov_load "$collection" "$id"; record=$OV_RECORD
    case "$OV_OP" in
        destination.get|repository.get|backup.get|backup.history) ;;
        *) ov_backup_use_record "$record" ;;
    esac
    case "$OV_OP" in
        destination.get|repository.get|backup.get) ov_ok "$record" ;;
        destination.remove|repository.remove|backup.remove) ov_backup_remove "$collection" "$id" "$record" ;;
        destination.test) ov_destination_test "$record" ;;
        repository.recovery) ov_repository_recovery "$record" ;;
        repository.copy) ov_repository_copy "$record" ;;
        repository.*) ov_repository_action "$action" "$record" ;;
        backup.run) ov_backup_run_plan "$record" ;;
        backup.history)
            if [[ -f $OV_ROOT/history/$id.json ]]; then ov_ok "$(cat "$OV_ROOT/history/$id.json")"; else ov_ok '[]'; fi
            ;;
        *) ov_fail unknown_operation 'Unknown backup operation.' ;;
    esac
}
