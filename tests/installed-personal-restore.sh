#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Exercise the installed systemd service, its actual PAM authorization and its
# privilege drop on a stock Ubuntu machine with the distribution's system Restic.
# shellcheck disable=SC2154  # The authorization fixture supplies work and the query response in last.
test_installed_personal_restore() {
    local owner=$1 home source target dest repository plan snapshot restore deadline authenticated
    home=$(getent passwd "$owner" | cut -d: -f6)
    source="$home/stock-vm-recovery.txt"
    target="$work/group-recovery/recovered-from-snapshot"
    step 'waiting for Polkit to recognize the active local login on the Ubuntu guest'
    # loginctl activation and Polkit seat notifications finish independently.
    # Ask the installed service for its noninteractive policy check from the
    # same D-Bus sender that will make the single interactive sign-in request.
    deadline=$((SECONDS + 20))
    while :; do
        query "$owner" '{"op":"access.status","params":{}}'
        if jq -e '.response.ok and .response.data.can_request_system' <<<"$last" >/dev/null; then break; fi
        if (( SECONDS >= deadline )); then
            jq -c '.response | if .ok then .data | {available,can_request_system,authorized} else .error end' <<<"$last" >&2
            pkaction --action-id io.vdm.octovault.session --verbose >&2 || true
            return 1
        fi
        sleep 0.2
    done
    step 'granting personal backup access through the installed service'
    query "$owner" '{"test":"mode","value":"approve"}'
    authenticated=$(jq -er .authentications <<<"$last")
    query "$owner" '{"op":"access.unlock","params":{"scope":"system"}}'
    check ".response.ok and .response.data.scope==\"system\" and .authentications==($authenticated+1)"
    query "$owner" "$(jq -cn --arg user "$owner" '{op:"access.grant",params:{user:$user}}')"
    check '.response.ok'
    query "$owner" '{"op":"access.unlock","params":{"scope":"personal"}}'
    check '.response.ok and .response.data.scope=="personal"'
    query "$owner" "$(jq -cn --arg path "$home/backups" '{op:"destination.save",params:{type:"local",path:$path,name:"Cloud image recovery"}}')"
    dest=$(jq -er .response.data.id <<<"$last")
    query "$owner" "$(jq -cn --arg id "$dest" '{op:"repository.create",params:{destination_id:$id,path:"guest-repo",name:"Guest backups"}}')"
    repository=$(jq -er .response.data.id <<<"$last")
    printf 'Packaged OctoVault on a stock Ubuntu image.\n' >"$work/expected-restore"
    chmod 0644 "$work/expected-restore"
    runuser -u "$owner" -- cp "$work/expected-restore" "$source"
    query "$owner" "$(jq -cn --arg id "$repository" --arg file "$source" '{op:"backup.save",params:{repository_id:$id,name:"Guest fixture",sources:[$file],trigger:"manual"}}')"
    plan=$(jq -er .response.data.id <<<"$last")
    query "$owner" "$(jq -cn --arg id "$plan" '{op:"backup.run",params:{id:$id}}')"
    check '.response.ok and .response.data.status=="success"'
    query "$owner" "$(jq -cn --arg id "$repository" '{op:"repository.snapshots",params:{id:$id}}')"
    snapshot=$(jq -er '.response.data[0].id|select(length==64)' <<<"$last")
    restore=$(jq -cn --arg id "$repository" --arg snapshot "$snapshot" --arg target "$target" --arg entry "$source" \
        '{op:"repository.restore",params:{id:$id,snapshot:$snapshot,restore_scope:"selection",literal_paths:[$entry],location:"alternate",target:$target,overwrite:"never"}}')
    step 'recovering files as their owner under stock systemd and AppArmor settings'
    query "$owner" "$restore"
    check '.response.ok and .response.data.verified and .response.data.restored>0'
    runuser -u "$owner" -- cmp "$work/expected-restore" "$target$source"
    [[ $(stat -c %u "$target$source") == "$(id -u "$owner")" ]]
    runuser -u "$owner" -- rm "$source"
    query "$owner" "$(jq -c '.params |= (del(.target) | .location="original" | .overwrite="always")' <<<"$restore")"
    check '.response.ok and .response.data.verified'
    runuser -u "$owner" -- cmp "$work/expected-restore" "$source"
    [[ $(stat -c %u "$source") == "$(id -u "$owner")" ]]
    query "$owner" "$(jq -c --arg target "/root/$owner-restore" '.params.target=$target' <<<"$restore")"
    check '(.response.ok|not)'
    [[ ! -e /root/$owner-restore ]]
    printf 'Installed-package personal recovery passed with %s.\n' "$(restic version)"
}
