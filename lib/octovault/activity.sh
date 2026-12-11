#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Only sanitized operation summaries enter this store. The account is selected
# by ov_init from the authenticated system-bus caller (or the system scheduler).
ov_activity_encrypt() {
    local path=$1 name=$2 temporary
    temporary=$(mktemp "${path%/*}/.encrypted.XXXXXXXX") || return 1
    if ! systemd-creds encrypt --with-key=auto --name="$name" - "$temporary" 2>/dev/null ||
        ! chmod 0600 "$temporary" || ! sync -- "$temporary" || ! mv -fT -- "$temporary" "$path"; then
        rm -f -- "$temporary"
        return 1
    fi
    sync -- "${path%/*}"
}

ov_activity_decrypt() {
    [[ -f $1 && ! -L $1 ]] &&
        systemd-creds decrypt --name="$2" "$1" - 2>/dev/null
}

ov_activity_save() {
    printf '%s\n' "$ledger" | ov_activity_encrypt "$directory/current.cred" "octovault-activity-$OV_UID"
}

# Linux start ticks plus boot ID distinguish a live worker from a recycled PID.
ov_activity_ticks() {
    local stat
    [[ $1 =~ ^[1-9][0-9]*$ ]] && IFS= read -r stat <"/proc/$1/stat" 2>/dev/null || return 1
    stat=${stat##*) }
    local -a fields
    read -ra fields <<<"$stat"
    [[ ${fields[0]:-Z} != Z && ${fields[19]:-} =~ ^[0-9]+$ ]] || return 1
    printf '%s\n' "${fields[19]}"
}

ov_activity_archive_id() {
    [[ $1 =~ ^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$ ]]
}

# Publish the encrypted archive first. Its name contains the old current
# generation. After an interruption the next reader completes the same move,
# without losing or duplicating entries or touching ongoing operations.
ov_activity_remove_archived() {
    local path=$1 id=$2 archive
    archive=$(ov_activity_decrypt "$path" "octovault-activity-$OV_UID-$id") || return 1
    ledger=$(printf '%s\n' "$ledger" "$archive" | jq -ces --arg next "$(ov_new_id)" '
        .[1] as $archive | .[0] | .generation=$next |
        .entries |= map(select(.id as $id | all($archive[]; .id != $id)))') || return 1
    ov_activity_save
}

ov_activity_rotate() {
    local scope=$1 id archive personal system stamp path
    archive=$(jq -c --arg scope "$scope" '[.entries[] |
        select(.status != "running" and ($scope=="system" or .scope=="personal"))]' < <(printf '%s\n' "$ledger")) || return 1
    local counts
    counts=$(jq -r '[(map(select(.scope=="personal")) | length), (map(select(.scope=="system")) | length)] | @tsv' < <(printf '%s\n' "$archive")) || return 1
    read -r personal system <<<"$counts"
    if ((personal + system == 0)); then
        rotation='{"archived":false,"count":0}'
        return 0
    fi
    id=$(jq -er .generation < <(printf '%s\n' "$ledger")) || return 1
    stamp=$(date -u +%Y%m%dT%H%M%S%NZ) || return 1
    path="$directory/archives/$stamp.$id.$personal.$system.cred"
    printf '%s\n' "$archive" | ov_activity_encrypt "$path" "octovault-activity-$OV_UID-$id" || return 1
    ov_activity_remove_archived "$path" "$id" || return 1
    rotation=$(jq -cn --arg id "$id" --argjson count "$((personal + system))" '{archived:true,$id,$count}')
}

ov_activity_page() {
    jq -c --arg scope "$scope" --argjson offset "$offset" --argjson limit "$limit" '
        map(select($scope=="system" or .scope=="personal") | del(.scope,.worker_pid,.worker_ticks,.boot)) |
        reverse | .[$offset:$offset+$limit]'
}

ov_activity_archive_list() {
    local i file stamp id personal system suffix count index=0 emitted=0
    local -a files=("$directory/archives/"*.cred)
    # UTC nanosecond filenames sort by creation time, independent of display locale.
    for ((i=${#files[@]}-1; i>=0 && emitted<limit; i--)); do
        file=${files[i]##*/}
        IFS=. read -r stamp id personal system suffix <<<"$file"
        [[ $stamp =~ ^[0-9]{8}T[0-9]{15}Z$ && $personal =~ ^[0-9]+$ && $system =~ ^[0-9]+$ && $suffix == cred ]] &&
            ov_activity_archive_id "$id" || return 1
        count=$personal
        if [[ $scope == system ]]; then count=$((count+system)); fi
        ((count)) || continue
        index=$((index+1))
        ((index>offset)) || continue
        local created="${stamp:0:4}-${stamp:4:2}-${stamp:6:2}T${stamp:9:2}:${stamp:11:2}:${stamp:13:2}Z"
        printf '{"id":"%s","created_at":"%s","count":%d}\n' "$id" "$created" "$count"
        emitted=$((emitted+1))
    done
}

# Keep the read/modify/rename transaction independent of vault and backup locks.
# Reads get the same lock so an interrupted rotation is reconciled before display.
ov_activity_store() (
    set -o pipefail
    umask 077
    shopt -s nullglob
    local action=$1 directory="$OV_ROOT/activity" ledger rotation='{}' now id pid ticks boot dirty=false
    local scope=${OV_EXECUTION_SCOPE:-system} limit=100 offset=0 arg payload state error_code diagnostic_id
    local credential="octovault-activity-$OV_UID"
    [[ $scope == personal || $scope == system ]] || return 1
    [[ ! -L $directory && ! -L $directory/archives ]] || return 1
    install -d -m 0700 "$directory" "$directory/archives" || return 1
    [[ ! -L $directory/write.lock ]] || return 1
    exec 9>"$directory/write.lock" || return 1
    flock -x -w 15 9 || return 1
    if [[ -e $directory/current.cred || -L $directory/current.cred ]]; then
        ledger=$(ov_activity_decrypt "$directory/current.cred" "$credential") || return 1
    else
        ledger=$(jq -cn --arg generation "$(ov_new_id)" '{$generation,entries:[]}') || return 1
        # A fresh Activity page must surface an unavailable credential store.
        dirty=true
    fi
    id=$(jq -er 'select(.entries|type=="array") | .generation' < <(printf '%s\n' "$ledger")) && ov_activity_archive_id "$id" || return 1
    local -a archive_files=("$directory/archives/"*."$id".*.cred)
    if ((${#archive_files[@]})); then
        ((${#archive_files[@]}==1)) && ov_activity_remove_archived "${archive_files[0]}" "$id" || return 1
    fi
    now=$(date -u +'%Y-%m-%dT%H:%M:%S.%NZ')
    local boot_id
    boot_id=$(</proc/sys/kernel/random/boot_id)
    while IFS=$'\t' read -r id pid ticks boot; do
        [[ -n $id ]] || continue
        if [[ $boot != "$boot_id" || $(ov_activity_ticks "$pid" 2>/dev/null) != "$ticks" ]]; then
            ledger=$(jq -c --arg id "$id" --arg now "$now" '(.entries[] | select(.id==$id)) |=
                (del(.boot,.worker_pid,.worker_ticks) + {status:"interrupted",finished_at:$now})' < <(printf '%s\n' "$ledger")) || return 1
            dirty=true
        fi
    done < <(jq -r '.entries[] | select(.status=="running") | [.id,.worker_pid,.worker_ticks,.boot] | @tsv' < <(printf '%s\n' "$ledger"))
    case $action in
        start)
            state=$(jq -cn --arg id "$OV_ACTIVITY_ID" --arg operation "$OV_OP" --arg scope "$scope" \
                --arg resource "$(ov_activity_resource_id)" --arg time "$OV_ACTIVITY_STARTED" --arg boot "$boot_id" --arg pid "$2" --arg ticks "$3" \
                '{$id,$operation,$scope,started_at:$time,status:"running",$boot,worker_pid:$pid,worker_ticks:$ticks} +
                (if $resource=="" then {} else {resource_id:$resource} end)') || return 1
            ledger=$(jq -c --argjson entry "$state" '.entries += [$entry]' < <(printf '%s\n' "$ledger")) || return 1
            dirty=true ;;
        finish)
            state=succeeded
            error_code=''; diagnostic_id=''
            if (($2)); then
                state=failed
                if [[ -s ${OV_ERROR_FILE:-} ]]; then
                    error_code=$(jq -r '.error.code // "" | select(type=="string" and test("^[A-Za-z0-9_]{1,128}$"))' "$OV_ERROR_FILE" 2>/dev/null) || error_code=''
                    diagnostic_id=$(jq -r '.error.diagnostic_id // ""' "$OV_ERROR_FILE" 2>/dev/null) || diagnostic_id=''
                    ov_activity_archive_id "$diagnostic_id" || diagnostic_id=''
                fi
                if [[ $2 == 130 || $2 == 143 || $error_code == cancelled ]]; then state=cancelled; fi
            fi
            ledger=$(jq -c --arg id "$OV_ACTIVITY_ID" --arg now "$now" --arg status "$state" --arg code "$error_code" --arg report "$diagnostic_id" '
                (.entries[] | select(.id==$id)) |= (del(.boot,.worker_pid,.worker_ticks) + {$status,finished_at:$now} +
                (if $code=="" then {} else {error_code:$code} end) +
                (if $report=="" then {} else {diagnostic_id:$report} end))' < <(printf '%s\n' "$ledger")) || return 1
            dirty=true ;;
    esac
    if [[ $dirty == true ]]; then ov_activity_save || return 1; fi
    if [[ $action != activity.archive ]] && jq -e '[.entries[] | select(.status!="running")] | length >= 100' < <(printf '%s\n' "$ledger") >/dev/null; then
        ov_activity_rotate system || return 1
    fi
    case $action in
        start|finish) return 0 ;;
        activity.archive) ov_activity_rotate "$scope" && ov_ok "$rotation"; return ;;
    esac
    arg=$(jq -er '[(.offset // 0),(.limit // 100)] |
        select(all(.[]; type=="number" and floor==. and .>=0) and .[0]<=2147483647 and .[1]>=1 and .[1]<=200) | @tsv' < <(printf '%s\n' "$OV_PARAMS")) ||
        ov_fail invalid_parameter 'Invalid Activity page.'
    read -r offset limit <<<"$arg"
    case $action in
        activity.list) payload=$(jq -c .entries < <(printf '%s\n' "$ledger") | ov_activity_page) || return 1 ;;
        activity.archives) payload=$(ov_activity_archive_list | jq -cs .) || return 1 ;;
        activity.read)
            id=$(ov_require id) && ov_activity_archive_id "$id" || ov_fail not_found 'Activity archive not found.'
            archive_files=("$directory/archives/"*."$id".*.cred)
            ((${#archive_files[@]}==1)) || ov_fail not_found 'Activity archive not found.'
            state=$(ov_activity_decrypt "${archive_files[0]}" "$credential-$id") || return 1
            if [[ $scope == personal ]] && ! jq -e 'any(.[]; .scope=="personal")' < <(printf '%s\n' "$state") >/dev/null; then ov_fail not_found 'Activity archive not found.'; fi
            payload=$(ov_activity_page < <(printf '%s\n' "$state")) || return 1 ;;
        *) return 1 ;;
    esac
    printf '%s\n' "$payload" | jq -c '{ok:true,data:.}'
)

# Only refer to an existing, visible record. A rejected request can contain
# arbitrary strings, so a well-formed request parameter by itself is insufficient.
ov_activity_resource_id() {
    local collection id path
    case "$OV_OP" in
        vault.*|migration.*) collection=vaults ;;
        destination.*) collection=destinations ;;
        repository.*) collection=repositories ;;
        backup.*) collection=plans ;;
        *) return ;;
    esac
    id=$(printf '%s\n' "$OV_PARAMS" | jq -er '.id | strings | select(test("^[a-zA-Z0-9_-]{1,64}$"))') || return 0
    path="$OV_ROOT/$collection/$id.json"
    [[ -f $path && ! -L $path && ! -L $OV_ROOT/$collection ]] || return 0
    if jq -e --arg id "$id" --arg scope "${OV_EXECUTION_SCOPE:-system}" '
        .id==$id and .schema_version==1 and ($scope=="system" or .execution_scope=="personal")' "$path" >/dev/null; then
        printf '%s\n' "$id"
    fi
}

ov_activity_start() {
    local pid=$BASHPID ticks
    OV_ACTIVITY_ID=$(ov_new_id) && OV_ACTIVITY_STARTED=$(date -u +'%Y-%m-%dT%H:%M:%S.%NZ') && ticks=$(ov_activity_ticks "$pid") &&
        ov_activity_store start "$pid" "$ticks" && return 0
    OV_ACTIVITY_ID=''
    return 1
}

ov_activity_finish() {
    [[ -z ${OV_ACTIVITY_ID:-} ]] || ov_activity_store finish "$1"
}

ov_activity_dispatch() {
    # Validation failures already carry their typed backend reply.
    local result
    if result=$(ov_activity_store "$OV_OP"); then printf '%s\n' "$result"
    elif [[ -n $result ]] && jq -e '.ok==false' >/dev/null 2>&1 < <(printf '%s\n' "$result"); then printf '%s\n' "$result"; return 1
    else ov_fail activity_unavailable 'Encrypted Activity history could not be opened or updated on this installation.'
    fi
}
