#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# All calls operate under the owner's backend operation lock. Runtime markers
# describe this boot only; a cold login continues to use the saved login rule.
ov_event_lifecycle_dir() { printf '%s\n' "${OV_LIFECYCLE_DIR:-/run/octovault/lifecycle/$OV_UID}"; }

# Only the daemon can supply the verified logind path. Drop old decisions
# when a user logs out/another graphical session becomes the foreground one.
ov_event_bind_session() {
    local path=${OV_EVENT_SESSION_PATH:-} dir old
    [[ -n $path ]] || return 0
    [[ $path =~ ^/org/freedesktop/login1/session/[a-zA-Z0-9_]+$ ]] || return 1
    dir=$(ov_event_lifecycle_dir)
    old=$(cat "$dir/session" 2>/dev/null) || old=
    if [[ $path != "$old" ]]; then
        install -d -m 0700 "$dir" || return 1
        rm -f -- "$dir/sleep/active" "$dir/screen-lock/active" "$dir/sleep/"*.closed "$dir/screen-lock/"*.closed "$dir/sleep/"*.closing "$dir/screen-lock/"*.closing || return 1
        printf '%s\n' "$path" > "$dir/session" || return 1
    fi
}

ov_event_forget_vault() {
    local dir
    ov_id "$1"
    dir=$(ov_event_lifecycle_dir)
    rm -f -- "$dir/sleep/$1.closed" "$dir/screen-lock/$1.closed" "$dir/sleep/$1.closing" "$dir/screen-lock/$1.closing"
}

ov_event_begin_close() {
    local dir=$1 event=$2
    case $event in
        sleep|screen-lock)
            if [[ $event == sleep || ! -f $dir/$event/active ]]; then
                install -d -m 0700 "$dir/$event" || return 1
                rm -f -- "$dir/$event/"*.closed "$dir/$event/"*.closing || return 1
                : > "$dir/$event/active"
            fi ;;
        logout|shutdown)
            rm -f -- "$dir/sleep/active" "$dir/screen-lock/active" "$dir/sleep/"*.closed "$dir/screen-lock/"*.closed "$dir/sleep/"*.closing "$dir/screen-lock/"*.closing ;;
    esac
}

# Ask the installed Tomb for its mountpoints once per owner batch. Some
# versions return nonzero for an empty list. Neither absence nor a failed
# inventory establishes that a particular vault is safely detached.
ov_event_tomb_inventory() {
    OV_TOMB_TMP="$1" HOME="$1" GNUPGHOME="$1" \
        timeout --kill-after=1s 5s /usr/bin/zsh -f /usr/lib/octovault/tomb-runtime.zsh \
        list --get-mountpoint </dev/null 2>/dev/null
}

ov_event_close_state() {
    local record=$1 listed=${2:-} rc=0
    # A listed private mount saves rediscovery. Still verify its backing
    # identity before quitting any apps, even for identically named Tombs.
    if [[ -z $listed ]]; then
        ov_vault_attached "$record" || rc=$?
        case $rc in
            1) printf 'closed\n'; return ;;
            0) ;;
            *) printf 'unknown\n'; return ;;
        esac
    fi
    if ov_vault_is_open "$record" "$listed"; then printf 'open\n'; else printf 'unknown\n'; fi
}

# Called only after kernel verification. When screen lock and sleep overlap,
# both return policies may refer to the same earlier automatic closure.
ov_event_mark_closed() {
    local dir=$1 event=$2 id=$3 original=$4 other
    case $event in sleep) other=screen-lock ;; screen-lock) other="sleep" ;; *) return 0 ;; esac
    if [[ -f $dir/$event/$id.closing ]]; then
        mv -fT -- "$dir/$event/$id.closing" "$dir/$event/$id.closed" || return 1
    elif [[ $original == open || ( -f $dir/$other/active && ( -f $dir/$other/$id.closed || -f $dir/$other/$id.closing ) ) ]]; then
        : > "$dir/$event/$id.closed"
    fi
}

ov_event_record_for_close() {
    local file=$1 id=$2
    [[ -f $file && ! -L $file && $id =~ ^[a-zA-Z0-9_-]{1,64}$ ]] || return 1
    jq -L "${BASH_SOURCE[0]%/*}" -cse --arg id "$id" --arg event "${3:-}" '
       include "vault-close-apps";
       select(length == 1) | .[0] | select(type == "object" and .schema_version == 1 and .id == $id and
         ((if has("close_on") then .close_on else ["shutdown"] end) |
             type == "array" and all(.[]; IN("screen-lock","sleep","shutdown","logout"))) and
         ((.force_close // false) | type == "boolean")) | close_app_ids as $apps |
       if $event != "" and ((.close_on // ["shutdown"]) | index($event) == null)
       then {} else .close_apps = $apps end' "$file" 2>/dev/null
}

# Keep the vault name and application details in the private diagnostic.
ov_event_close_report() {
    local event=$1 id=$2 status=$3 code=$4 app=${5:-}
    local message response name=''
    if [[ $code != invalid_record && -f $OV_ROOT/vaults/$id.json && ! -L $OV_ROOT/vaults/$id.json ]]; then
        name=$(jq -er '.name | select(type == "string") | gsub("[[:cntrl:]]"; " ") | .[:120]' "$OV_ROOT/vaults/$id.json" 2>/dev/null) || name=''
    fi
    message="Vault ${name:+$name }($id) during $event: $status${app:+ [$app]} ($code)."
    case $code in
        state_unknown) message+=" Check the mount and backing device. Lock the vault manually before retrying." ;;
        browser_manual_quit_required) message+=" Use the browser's Quit command, then retry the vault close." ;;
        browser_shutdown_unverified) message+=" The browser did not confirm a clean shutdown. Check the browser before retrying the vault close." ;;
    esac
    ov_progress vault-event "A saved vault requires attention. See its private diagnostic report."
    response=$(jq -nc --arg message "$message" --arg code "$code" --arg id "$id" --arg event "$event" --arg status "$status" --arg app "$app" \
        '{ok:false,error:({code:$code,message:$message,stage:"automatic-close",vault_id:$id,event:$event,closure:$status} + (if $app=="" then {} else {application:$app} end))}') || return 1
    ov_error_publish "$response" >/dev/null
}

ov_event_run_close() (
    local id=$1 record=$2 force
    # shellcheck disable=SC2034 # Used by the sourced vault adapter.
    local OV_OP=vault.close OV_EXECUTION_SCOPE=system OV_EVENT_APPS_PREPARED=1 OV_EVENT_APP_FAILURE_FILE=$3
    force=$(jq -r '.force_close // false' <<<"$record")
    # shellcheck disable=SC2034 # Used by the sourced vault adapter.
    OV_PARAMS=$(jq -nc --arg id "$id" --argjson force "$force" '{id:$id,force:$force}')
    # A failed vault must not poison following operations' typed error reports.
    ov_error_init
    if declare -F ov_worker_start_activity >/dev/null; then
        trap 'ov_worker_exit "$?"' EXIT
        ov_worker_start_activity
    else
        trap 'if declare -F ov_vault_cleanup >/dev/null; then ov_vault_cleanup; fi; ov_error_cleanup' EXIT
    fi
    ov_vault_dispatch
)

# The privileged system launcher creates the rendezvous directory and releases
# all owners once each has prepared or reported a failure. Individual workers
# hold their existing owner lock, so configuration cannot change mid-batch.
ov_event_prepared() {
    local batch=$1 path deadline
    [[ -n $batch ]] || return 0
    [[ $OV_OP == event.handle && ${OV_INTERNAL:-0} == 1 && $batch =~ ^batch-[a-zA-Z0-9]{10}$ ]] || return 1
    path="/run/octovault/$batch"
    [[ -d $path && ! -L $path && $(stat -c '%u:%a' -- "$path") == 0:700 ]] || return 1
    : > "$path/ready-$OV_UID" || return 1
    deadline=$((SECONDS + 130))
    while [[ ! -f $path/commit ]]; do
        [[ -d $path && $SECONDS -lt $deadline ]] || return 1
        sleep 0.1
    done
}

ov_event_close_batch() (
    local event=$1 batch=$2 dir work app id record file state output code pass apps issue failed_app blocked
    # shellcheck disable=SC2034 # Marks a policy close inside the vault adapter.
    local OV_CLOSE_EVENT=$event
    local scanned=0 selected=0 already_closed=0 failures=0 completed=0 warnings=0 damaged=0
    local inventory='' listed summary
    local -a ids=()
    local -A records=() needed=() processes=() app_status=() remaining=()
    dir=$(ov_event_lifecycle_dir)
    ov_event_begin_close "$dir" "$event" || ov_fail storage_error 'Could not record the vault close transition.'
    work=$(mktemp -d "$OV_ROOT/.close-batch.XXXXXXXX") || ov_fail storage_error 'Could not prepare the close batch.'
    trap 'rm -rf -- "$work"' EXIT

    for file in "$OV_ROOT/vaults/"*.json; do
        [[ -e $file || -L $file ]] || continue
        scanned=$((scanned + 1))
        id=${file##*/}; id=${id%.json}
        if ! record=$(ov_event_record_for_close "$file" "$id" "$event"); then
            damaged=$((damaged + 1))
            [[ $id =~ ^[a-zA-Z0-9_-]{1,64}$ ]] || id=unidentified
            ov_event_close_report "$event" "$id" 'state unknown' invalid_record || true
            continue
        fi
        [[ $record != '{}' ]] || continue
        selected=$((selected + 1))
        if ((selected == 1)); then inventory=$(ov_event_tomb_inventory "$work") || inventory=''; fi
        listed="/run/octovault/mounts/$OV_UID/$id"
        [[ $'\n'$inventory$'\n' == *$'\n'"$listed"$'\n'* ]] || listed=''
        state=$(ov_event_close_state "$record" "$listed")
        if [[ $state == unknown ]]; then state=$(ov_event_close_state "$record"); fi
        case $state in
            closed)
                already_closed=$((already_closed + 1))
                ov_event_mark_closed "$dir" "$event" "$id" closed || ov_fail storage_error 'Could not record a verified close.'
                continue ;;
            unknown)
                failures=$((failures + 1))
                ov_event_close_report "$event" "$id" 'state unknown after verification retry' state_unknown || true
                continue ;;
        esac
        ids+=("$id"); records[$id]=$record; remaining[$id]=1
        while read -r app; do [[ -z $app ]] || needed[$app]=1; done < <(jq -r '.close_apps[]?' <<<"$record")
    done

    # One request per app per owner. The grace periods run concurrently.
    for app in "${!needed[@]}"; do
        (ov_vault_prepare_close_app "$app" "$work/$app" || exit $?) >&2 & processes[$app]=$!
    done
    for app in "${!processes[@]}"; do
        app_status[$app]=0; wait "${processes[$app]}" || app_status[$app]=$?
    done
    ov_event_prepared "$batch" || ov_fail event_incomplete 'The system close preparation did not finish.'

    for pass in 1 2; do
        if [[ $pass == 2 ]]; then
            # Retain original descendant identities even if their terminal has
            # exited. Verification never sends another quit request.
            for app in "${!needed[@]}"; do
                if [[ ${app_status[$app]} == 1 ]]; then
                    (ov_vault_recheck_close_app "$app" "$work/$app" || exit $?) >&2 & processes[$app]=$!
                else unset 'processes[$app]'; fi
            done
            for app in "${!processes[@]}"; do
                app_status[$app]=0; wait "${processes[$app]}" || app_status[$app]=$?
            done
        fi
        for id in "${ids[@]}"; do
            [[ -v remaining[$id] ]] || continue
            record=${records[$id]}; issue=; code=
            apps=$(jq -r '.close_apps[]?' <<<"$record")
            blocked=false
            while read -r app; do
                [[ -n $app ]] || continue
                case ${app_status[$app]} in
                    0) continue ;;
                    1) issue=apps_still_running ;;
                    3) issue=browser_manual_quit_required ;;
                    4) issue=browser_shutdown_unverified ;;
                    restarted) issue=applications_busy ;;
                    *) issue=applications_unknown ;;
                esac
                blocked=true
                if [[ $pass == 2 ]]; then
                    ov_event_close_report "$event" "$id" 'closure unconfirmed after retry' "$issue" "$app" || true
                fi
            done <<<"$apps"
            if [[ $blocked == true ]]; then
                if [[ $pass == 2 ]]; then failures=$((failures + 1)); fi
                continue
            fi
            # Recover a worker that dies after Tomb detaches and before its
            # completion marker is published. A later reader rechecks the
            # kernel; explicit user actions discard both kinds of marker.
            case $event in sleep|screen-lock)
                : > "$dir/$event/$id.closing" || ov_fail storage_error 'Could not record a pending automatic close.' ;;
            esac
            rm -f -- "$work/failed-app"
            output=$(ov_event_run_close "$id" "$record" "$work/failed-app") || true
            if ! jq -e '.ok == true' <<<"$output" >/dev/null 2>&1; then
                code=$(jq -er '.error.code | select(type=="string" and test("^[a-zA-Z0-9_-]{1,128}$"))' <<<"$output" 2>/dev/null) || code=close_failed
            fi
            state=$(ov_event_close_state "$record")
            if [[ $state == closed ]]; then
                ov_event_mark_closed "$dir" "$event" "$id" open || ov_fail storage_error 'Could not record a verified close.'
                completed=$((completed + 1)); unset 'remaining[$id]'
                if [[ -z $code ]]; then
                    code=$(jq -r '.data.warnings[]?.code | select(type=="string" and test("^[a-zA-Z0-9_-]{1,128}$"))' <<<"$output" 2>/dev/null) || code=invalid_result
                fi
                if [[ -n $code ]]; then
                    warnings=$((warnings + 1))
                    while read -r issue; do
                        ov_event_close_report "$event" "$id" 'closed with warning' "$issue" || true
                    done <<<"$code"
                fi
                continue
            fi
            case $event in sleep|screen-lock) rm -f -- "$dir/$event/$id.closing" ;; esac
            failed_app=
            if [[ -s $work/failed-app ]]; then
                read -r failed_app < "$work/failed-app" || failed_app=
                if [[ -n $failed_app && -v app_status[$failed_app] ]]; then
                    case $code in
                        applications_busy) app_status[$failed_app]=restarted ;;
                        applications_unknown) app_status[$failed_app]=2 ;;
                        browser_manual_quit_required) app_status[$failed_app]=3 ;;
                        browser_shutdown_unverified) app_status[$failed_app]=4 ;;
                    esac
                fi
            fi
            issue=${code:-verification_failed}
            if [[ $state == unknown ]]; then issue=state_unknown; fi
            if [[ $pass == 2 ]]; then
                failures=$((failures + 1))
                ov_event_close_report "$event" "$id" 'closure unconfirmed after retry' "$issue" "$failed_app" || true
            fi
        done
    done
    summary=$(jq -nc --arg event "$event" --argjson scanned "$scanned" --argjson selected "$selected" \
        --argjson closed "$already_closed" --argjson completed "$completed" --argjson warnings "$warnings" \
        --argjson failed "$failures" --argjson invalid "$damaged" \
        '{event:$event,scanned:$scanned,selected:$selected,already_closed:$closed,completed:$completed,
          failed:$failed,invalid:$invalid,warnings:$warnings,unlock_requests:[]}')
    # Keep counts observable even when the service must stop suspend. Never
    # include per-vault details or private diagnostic paths in this summary.
    if [[ -n $batch || $failures != 0 || $damaged != 0 ]]; then printf '%s\n' "$summary" >&2; fi
    ((damaged == 0)) || ov_fail invalid_state 'One or more saved vault records are damaged. Other eligible vaults were processed. See saved diagnostic reports.'
    ((failures == 0)) || ov_fail event_incomplete 'Some vaults could not be verified closed. Check the saved diagnostics and lock them manually before retrying.'
    ov_ok "$summary"
)
