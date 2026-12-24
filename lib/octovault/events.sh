#!/usr/bin/env bash
# OctoVault automation. Only root-owned stored policies are interpreted here.
# SPDX-License-Identifier: Apache-2.0

# shellcheck source=lib/octovault/vault-events.sh
source "${BASH_SOURCE[0]%/*}/vault-events.sh"

ov_event_unit_name() {
    ov_id "$1"
    printf 'octovault-backup-%s-%s' "$OV_UID" "$1"
}

ov_event_records() {
    local collection=$1 record
    [[ -d "$OV_ROOT/$collection" ]] || return 0
    for record in "$OV_ROOT/$collection"/*.json; do
        [[ -f "$record" ]] || continue
        [[ ! -L "$record" ]] || return 1
        jq -ce 'select(type == "object" and .schema_version == 1)' "$record" || return 1
    done
}

ov_schedule_validate_record() {
    local record=$1 trigger calendar delay
    ov_record_scope "$record" >/dev/null
    ov_id "$(jq -er '.id' <<<"$record")"
    trigger=$(jq -r '.trigger // "manual"' <<<"$record")
    case "$trigger" in
        calendar)
            calendar=$(jq -er '.calendar' <<<"$record") || ov_fail invalid_schedule 'A calendar schedule needs an expression.'
            [[ "$calendar" != *$'\n'* && "$calendar" != *$'\r'* && "$calendar" != *'%'* && ${#calendar} -le 200 ]] || ov_fail invalid_schedule 'Invalid calendar expression.'
            systemd-analyze calendar "$calendar" >/dev/null 2>&1 || ov_fail invalid_schedule 'The calendar expression is not valid for systemd.'
            ;;
        boot)
            delay=$(jq -r '.boot_delay_sec // 3600' <<<"$record")
            [[ "$delay" =~ ^[0-9]+$ && ${#delay} -le 8 && $delay -ge 1 ]] || ov_fail invalid_schedule 'Boot delay must be a positive number of seconds.'
            ;;
        manual|idle|vault-open|vault-close|drive) ;;
        *) ov_fail invalid_schedule 'Unknown backup schedule trigger.' ;;
    esac
}

ov_schedule_sync() {
    local unit_dir=${OV_SYSTEMD_DIR:-/etc/systemd/system}
    local record id base trigger timer calendar delay file records scope
    [[ $OV_UID =~ ^[0-9]+$ ]] || ov_fail invalid_user 'Invalid schedule owner.'
    records=$(ov_event_records plans) || ov_fail invalid_state 'A saved backup plan is damaged; existing schedules were retained.'
    if [[ ${OV_EXECUTION_SCOPE:-system} == personal ]]; then
        records=$(jq -c 'select(.execution_scope == "personal")' <<< "$records")
    fi
    # Validate every expression before changing any existing working timer.
    while IFS= read -r record; do
        [[ -n "$record" ]] || continue
        ov_schedule_validate_record "$record"
    done <<<"$records"
    mkdir -p -- "$unit_dir"
    # Names contain only the validated numeric owner and safe record identifier.
    # Stop old timers before replacing; active backups are deliberately not stopped.
    for file in "$unit_dir/octovault-backup-$OV_UID-"*.timer; do
        [[ -f "$file" ]] || continue
        if [[ ${OV_EXECUTION_SCOPE:-system} == personal ]]; then
            grep -qx '# OctoVault-Execution-Scope=personal' "$file" || continue
        fi
        systemctl disable --now "${file##*/}" >/dev/null 2>&1 || true
        rm -f -- "$file"
    done
    for file in "$unit_dir/octovault-backup-$OV_UID-"*.service; do
        [[ -f "$file" ]] || continue
        if [[ ${OV_EXECUTION_SCOPE:-system} == personal ]]; then
            grep -qx '# OctoVault-Execution-Scope=personal' "$file" || continue
        fi
        rm -f -- "$file"
    done
    local -a timers=()
    while IFS= read -r record; do
        [[ -n "$record" ]] || continue
        id=$(jq -er '.id' <<<"$record") || ov_fail invalid_plan 'A backup plan has no identifier.'
        scope=$(ov_record_scope "$record")
        base=$(ov_event_unit_name "$id")
        trigger=$(jq -r '.trigger // "manual"' <<<"$record")
        # Every plan has a fixed worker service so desktop/vault events can queue it.
        file="$unit_dir/$base.service"
        (umask 022; cat > "$file" <<UNIT
# OctoVault-Execution-Scope=$scope
[Unit]
Description=OctoVault backup for user $OV_UID ($id)
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/libexec/octovault/run-plan $OV_UID $id
TimeoutStartSec=infinity
TimeoutStopSec=20s
KillMode=control-group
UMask=0077
LimitCORE=0
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7
NoNewPrivileges=yes
UNIT
        )
        timer=''
        case "$trigger" in
            calendar)
                calendar=$(jq -er '.calendar' <<<"$record") || ov_fail invalid_schedule 'A calendar schedule needs an expression.'
                [[ "$calendar" != *$'\n'* && "$calendar" != *$'\r'* && "$calendar" != *'%'* && ${#calendar} -le 200 ]] || ov_fail invalid_schedule 'Invalid calendar expression.'
                systemd-analyze calendar "$calendar" >/dev/null 2>&1 || ov_fail invalid_schedule 'The calendar expression is not valid for systemd.'
                timer=$(printf 'OnCalendar=%s\nPersistent=true' "$calendar")
                ;;
            boot)
                delay=$(jq -r '.boot_delay_sec // 3600' <<<"$record")
                [[ "$delay" =~ ^[0-9]+$ && ${#delay} -le 8 && $delay -ge 1 ]] || ov_fail invalid_schedule 'Boot delay must be a positive number of seconds.'
                timer="OnBootSec=${delay}s"
                ;;
            manual|idle|vault-open|vault-close|drive) ;;
            *) ov_fail invalid_schedule 'Unknown backup schedule trigger.' ;;
        esac
        if [[ -n "$timer" ]]; then
            file="$unit_dir/$base.timer"
            (umask 022; cat > "$file" <<UNIT
# OctoVault-Execution-Scope=$scope
[Unit]
Description=OctoVault backup schedule for user $OV_UID ($id)

[Timer]
$timer
AccuracySec=30s
RandomizedDelaySec=30s
Unit=$base.service

[Install]
WantedBy=timers.target
UNIT
            )
            timers+=("$base.timer")
        fi
    done <<<"$records"
    systemctl daemon-reload >/dev/null || ov_fail schedule_reload 'Could not reload backup schedules.'
    if ((${#timers[@]})); then
        systemctl enable --now "${timers[@]}" >/dev/null || ov_fail schedule_enable 'Could not enable backup schedules.'
    fi
}

ov_event_plan_allowed() {
    local record=$1 online supply battery=0 meter
    if [[ $(jq -r '.on_battery // false' <<<"$record") != true ]]; then
        for supply in /sys/class/power_supply/*; do
            [[ -f "$supply/type" ]] || continue
            if [[ $(<"$supply/type") == Battery ]]; then battery=1; fi
        done
        if ((battery)); then
            online=0
            for supply in /sys/class/power_supply/*/online; do
                [[ -r "$supply" ]] || continue
                [[ $(<"$supply") == 1 ]] && online=1
            done
            ((online)) || return 1
        fi
    fi
    if [[ $(jq -r '.metered // false' <<<"$record") != true ]]; then
        # NM_METERED_YES=1 and NM_METERED_GUESS_YES=3. Unknown is not guessed metered.
        meter=$(busctl --system get-property org.freedesktop.NetworkManager /org/freedesktop/NetworkManager org.freedesktop.NetworkManager Metered 2>/dev/null) || meter='u 0'
        [[ "$meter" != 'u 1' && "$meter" != 'u 3' ]] || return 1
    fi
    return 0
}

ov_event_queue_plan() {
    local id=$1 record=$2 base
    if [[ $(ov_record_scope "$record") == personal ]] && ! ov_personal_enrolled; then return 2; fi
    ov_event_plan_allowed "$record" || return 2
    base=$(ov_event_unit_name "$id")
    # No blocking start: the worker currently owns the per-user backend lock.
    # systemd coalesces an already active service rather than overlapping it.
    systemctl start --no-block "$base.service" >/dev/null 2>&1 || {
        ov_progress scheduling 'A matching backup could not be queued.'
        return 1
    }
}

ov_event_retry_plan() (
    local id=$1 record=$2 marker=$3 vault state OV_RECORD
    # priority-close can replace a marker while systemd accepts the start.
    exec 3< "$marker" || return 1
    state=$(ov_backup_required_vault_state "$record") || return 1
    if [[ -n $state ]]; then
        vault=$(jq -r '.vault_id // empty' <<<"$record")
        [[ $vault =~ ^[a-zA-Z0-9_-]{1,64}$ && -f $OV_ROOT/vaults/$vault.json ]] || return 0
        ov_load vaults "$vault"
        ov_backup_vault_state_matches "$OV_RECORD" "$state" || return 0
    fi
    ov_event_queue_plan "$id" "$record" || return 0
    # Hold the publisher's directory lock only for the identity check and unlink.
    exec 4< "$OV_ROOT/events" || return 1
    flock 4 || return 1
    if [[ $marker -ef /proc/self/fd/3 ]]; then rm -f -- "$marker"; fi
)

ov_event_defer_plan() {
    # Reuse the scheduled worker's atomic retry record. Retry only when the
    # required state and the plan's network and power rules allow it.
    # shellcheck source=lib/octovault/priority.sh
    source "${BASH_SOURCE[0]%/*}/priority.sh"
    OV_PRIORITY_STATE=$OV_ROOT ov_priority_defer "$1" "$2" ||
        ov_progress scheduling 'Could not record a pending backup for retry.'
}

ov_event_vault_transition() {
    local event=$1 vault=$2 record trigger id records marker state
    case $event in
        vault-open) state=open; ov_event_forget_vault "$vault" || return 1 ;;
        vault-close) state=closed ;;
        *) return 1 ;;
    esac
    records=$(ov_event_records plans) || return 1
    while IFS= read -r record; do
        [[ -n "$record" && $(jq -r '.vault_id // ""' <<<"$record") == "$vault" ]] || continue
        trigger=$(jq -r '.trigger // "manual"' <<<"$record")
        id=$(jq -er '.id' <<<"$record") || continue; ov_id "$id"
        marker="$OV_ROOT/events/interrupted-$id.json"
        if [[ -f $marker && ! -L $marker && $(ov_backup_required_vault_state "$record") == "$state" ]]; then
            ov_event_retry_plan "$id" "$record" "$marker" || true
        elif [[ $trigger == "$event" ]]; then
            if ! ov_event_queue_plan "$id" "$record"; then
                ov_event_defer_plan "$id" "$event"
            fi
        fi
    done <<<"$records"
}

ov_event_resume_plans() {
    local marker id OV_RECORD
    [[ -d "$OV_ROOT/events" ]] || return 0
    for marker in "$OV_ROOT/events/"interrupted-*.json; do
        [[ -f "$marker" && ! -L "$marker" ]] || continue
        id=$(jq -er '.plan_id' "$marker") || continue
        ov_id "$id"
        [[ $marker == "$OV_ROOT/events/interrupted-$id.json" ]] || continue
        if [[ ! -f "$OV_ROOT/plans/$id.json" ]]; then flock "$OV_ROOT/events" rm -f -- "$marker"; continue; fi
        ov_load plans "$id"
        ov_event_retry_plan "$id" "$OV_RECORD" "$marker" || true
    done
}

ov_event_offer_records() {
    local event=$1 file id record
    for file in "$OV_ROOT/vaults/"*.json; do
        [[ -e $file || -L $file ]] || continue
        id=${file##*/}; id=${id%.json}
        if record=$(ov_event_record_for_close "$file" "$id"); then
            jq -L "${BASH_SOURCE[0]%/*}" -c --arg event "$event" \
                'include "vault-prompt"; saved_prompt | select(.open_on == $event)' <<< "$record"
        else
            [[ $id =~ ^[a-zA-Z0-9_-]{1,64}$ ]] || id=unidentified
            ov_event_close_report "$event" "$id" 'offer unavailable' invalid_record >&2 || true
        fi
    done
}

ov_event_dispatch() {
    local event id record state return_reason='' state_dir batch offers_only=false failures=0 count=0 drive idle threshold trigger now marker queue_status records unlock_requests='[]'
    local token_id shortcut_id
    case "$OV_OP" in
        schedule.sync)
            ov_schedule_sync
            ov_ok '{"synchronized":true}'
            return ;;
        event.handle)
            [[ ${OV_INTERNAL:-0} == 1 && $EUID -eq 0 ]] || ov_fail forbidden 'This event is reserved for the system service.' ;;
        event.session) ;;
        *) ov_fail invalid_operation 'Unknown automation operation.' ;;
    esac
    event=$(ov_require event)
    case "$event" in login|resume|screen-unlock|screen-lock|logout|sleep|shutdown|idle|drive|token|shortcut|vault-open|vault-close|timer) ;;
        *) ov_fail invalid_event 'Unsupported event.' ;; esac
    if [[ "$OV_OP" == event.session ]]; then
        case "$event" in vault-open|vault-close|timer) ov_fail forbidden 'This event cannot originate in a desktop session.' ;; esac
        jq -e 'keys | all(.[]; IN("event","drive_uuid","token_id","shortcut_id","idle_seconds","offers_only"))' <<<"$OV_PARAMS" >/dev/null ||
            ov_fail invalid_event 'Desktop events cannot include operation or configuration overrides.'
    fi
    if jq -e 'has("offers_only")' <<<"$OV_PARAMS" >/dev/null; then
        case "$OV_OP/$event" in
            event.session/login|event.session/resume|event.session/screen-unlock|event.session/drive|event.session/token|event.session/shortcut) ;;
            *) ov_fail invalid_event 'This event cannot refresh vault offers.' ;;
        esac
        jq -e '.offers_only | type == "boolean"' <<<"$OV_PARAMS" >/dev/null || ov_fail invalid_event 'Invalid offer refresh.'
        offers_only=$(ov_param offers_only)
    fi
    if [[ $OV_OP == event.session ]]; then
        case "$event" in
            sleep|shutdown)
                # The machine guard coordinates closures across all owners.
                ov_ok '{"delegated_to_system_guard":true}'; return ;;
            screen-lock|screen-unlock|resume|login|logout)
                ov_event_bind_session || ov_fail invalid_state 'The desktop session could not be verified.' ;;
        esac
    fi
    case "$event" in
        sleep|shutdown|screen-lock|logout)
            batch=$(ov_param batch)
            ov_event_close_batch "$event" "$batch"; return ;;
        resume) return_reason="sleep" ;;
        screen-unlock) return_reason=screen-lock ;;
    esac
    if [[ -n $return_reason ]]; then
        state_dir=$(ov_event_lifecycle_dir)
        # Keep evidence while the same return event is retried. The next
        # lock starts a fresh cycle, and manual lock/open clears this vault.
        rm -f -- "$state_dir/$return_reason/active"
    fi
    if [[ "$event" == idle ]]; then
        idle=$(ov_param idle_seconds 0)
        [[ "$idle" =~ ^[0-9]+$ && ${#idle} -le 12 ]] || ov_fail invalid_idle 'Invalid idle duration.'
        idle=$((10#$idle))
    fi
    if [[ "$event" == timer ]]; then
        id=$(ov_require id); ov_load plans "$id"; record=$OV_RECORD
        if ! ov_event_plan_allowed "$record"; then
            ov_ok '{"skipped":true,"reason":"power-or-network-policy"}'; return
        fi
        if declare -F ov_worker_start_activity >/dev/null; then
            OV_OP=backup.run ov_worker_start_activity
        fi
        OV_OP=backup.run OV_PARAMS=$(jq -nc --arg id "$id" '{id:$id}') ov_backup_dispatch
        return
    fi
    if [[ "$event" == vault-open || "$event" == vault-close ]]; then
        id=$(ov_require id); ov_load vaults "$id"
        ov_event_vault_transition "$event" "$id"
        ov_ok '{"queued":true}'; return
    fi
    drive=$(ov_param drive_uuid '')
    if [[ "$event" == drive ]]; then
        [[ "$drive" =~ ^[a-zA-Z0-9-]{1,128}$ ]] || ov_fail invalid_drive 'Invalid drive identifier.'
        findmnt --noheadings --output TARGET --source "UUID=$drive" >/dev/null 2>&1 || ov_fail missing_drive 'The configured drive is not mounted.'
    fi
    if [[ "$event" == token ]]; then
        # Confirm presence as the vault owner. This never grants access.
        token_id=$(ov_param token_id)
        [[ $token_id =~ ^(pgp-[0-9A-F]{32}|usb-[0-9a-f]{64})$ ]] || ov_fail invalid_event 'Invalid security key identifier.'
        if ! ov_as_user timeout --kill-after=1s 6s /usr/libexec/octovault/key-devices </dev/null |
            jq -e --arg id "$token_id" 'type=="array" and any(.[]; .id == $id)' >/dev/null; then
            ov_ok '{"skipped":true,"reason":"key-unavailable"}'; return
        fi
    elif [[ "$event" == shortcut ]]; then
        shortcut_id=$(ov_param shortcut_id)
        ov_id "$shortcut_id"
    fi
    if [[ $offers_only == false ]]; then
        case "$event" in
            login|resume|idle|drive)
                # A damaged interrupted backup must not consume a vault offer.
                (ov_event_resume_plans) >&2 || ov_progress scheduling 'An interrupted backup could not be resumed.' ;;
        esac
    fi
    records=
    case "$event" in
        login|screen-unlock|resume|drive|token|shortcut) records=$(ov_event_offer_records "$event") ;;
    esac
    while IFS= read -r record; do
        [[ -n "$record" ]] || continue
        id=$(jq -er '.id' <<<"$record") || continue
        case "$event" in
            login|screen-unlock|resume|drive|token|shortcut)
                if [[ $event == shortcut && $id != "$shortcut_id" ]]; then continue; fi
                if [[ $event == token && $(jq -r '.token_id' <<<"$record") != "$token_id" ]]; then continue; fi
                if [[ -n $return_reason ]]; then
                    [[ $id =~ ^[a-zA-Z0-9_-]{1,64}$ ]] || continue
                    [[ -f $state_dir/$return_reason/$id.closed || -f $state_dir/$return_reason/$id.closing ]] || continue
                    state=$(ov_event_close_state "$record")
                    [[ $state == closed ]] || continue
                    if [[ -f $state_dir/$return_reason/$id.closing ]]; then
                        ov_event_mark_closed "$state_dir" "$return_reason" "$id" open || ov_fail storage_error 'Could not verify a pending automatic close.'
                    fi
                    jq -e --arg reason "$return_reason" '(.close_on // ["shutdown"]) | index($reason) != null' <<<"$record" >/dev/null || continue
                fi
                if [[ "$event" == drive && $(jq -r '.drive_uuid // ""' <<<"$record") != "$drive" ]]; then continue; fi
                # Authentication belongs in the owning desktop. Never launch root pinentry.
                # Existing mounts need no prompt; the session agent receives only safe IDs.
                if [[ -n $return_reason ]] || ! ov_vault_is_open "$record"; then
                    unlock_requests=$(jq -c --arg id "$id" '. + [$id]' <<<"$unlock_requests")
                fi
                ;;
        esac
    done <<<"$records"
    if [[ $offers_only == false && ( "$event" == idle || "$event" == drive ) ]]; then
        now=$(date +%s)
        mkdir -p -- "$OV_ROOT/events"; chmod 0700 "$OV_ROOT/events"
        records=$(ov_event_records plans) || ov_fail invalid_state 'A saved backup plan is damaged.'
        while IFS= read -r record; do
            [[ -n "$record" ]] || continue
            trigger=$(jq -r '.trigger // "manual"' <<<"$record")
            [[ "$trigger" == "$event" ]] || continue
            id=$(jq -er '.id' <<<"$record") || continue; ov_id "$id"
            if [[ "$event" == drive ]]; then
                [[ $(jq -r '.drive_uuid // ""' <<<"$record") == "$drive" ]] || continue
            else
                threshold=$(jq -r '.idle_sec // 900' <<<"$record")
                [[ "$threshold" =~ ^[0-9]+$ && ${#threshold} -le 8 && $threshold -ge 60 ]] || continue
                marker="$OV_ROOT/events/idle-$id"
                # One run per idle episode. Activity clears the marker.
                if ((idle < threshold)); then rm -f -- "$marker"; continue; fi
                [[ ! -f "$marker" ]] || continue
            fi
            if ov_event_queue_plan "$id" "$record"; then
                [[ "$event" != idle ]] || (umask 077; printf '%s\n' "$now" > "$marker")
                ((count+=1))
            else
                queue_status=$?
                [[ $queue_status == 2 ]] || ((failures+=1))
            fi
        done <<<"$records"
    fi
    ((failures == 0)) || ov_fail event_incomplete 'One or more event operations failed; vaults must not be assumed locked.'
    ov_ok "$(jq -nc --arg event "$event" --argjson count "$count" --argjson unlock_requests "$unlock_requests" '{event:$event,completed:$count,unlock_requests:$unlock_requests}')"
}
