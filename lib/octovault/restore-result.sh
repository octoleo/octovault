#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Restic owns file selection, writes and verification. Result counts describe
# selected snapshot entries (including named directories), never bytes/files
# inferred from the destination. Raw engine messages stay in private runtime.

ov_restore_run() {
    local snapshot=$1 target=$2 overwrite=$3
    shift 3
    local spec=$2 prefix='' rc=0 scope result status message code count retained='' unpublished=false
    local -a pipe_status
    local roots="$OV_BACKUP_TMP/restore-roots" events="$OV_BACKUP_TMP/restore-events" errors="$OV_BACKUP_TMP/errors"
    scope=$(jq -r '.restore_scope // (if has("literal_path") or has("literal_paths") then "selection" else "patterns" end)' <<<"$OV_PARAMS")
    if [[ $scope == selection ]]; then
        cp -- "$OV_BACKUP_TMP/selection" "$roots"
    else
        printf '%s\n' 'null' >"$roots"
    fi
    if [[ $spec == "$snapshot:"* ]]; then prefix=${spec#"$snapshot:"}; fi
    ov_progress restore 'Restoring the selected entries and verifying recovered file contents.' 0
    # One engine call. No filenames, diagnostics or cloud credentials go into
    # progress messages. --verify finishes after the engine emits its summary.
    if ov_backup_restic_process --verbose=2 "$@" 2>"$errors" | tee -- "$events" |
        jq --unbuffered -nc '
            foreach (inputs | select(.message_type=="status" and (.percent_done|type=="number")) |
                [99,(.percent_done*100|floor)] | min) as $percent
              ({highest:0};
               .advance=($percent>.highest) | if .advance then .highest=$percent else . end;
               select(.advance) | {stage:"restore",message:"Restic is processing the restore.",percent:.highest})' >&2; then
        pipe_status=("${PIPESTATUS[@]}")
    else
        pipe_status=("${PIPESTATUS[@]}")
    fi
    rc=${pipe_status[0]}
    if (( rc != 0 )) && [[ ${OV_RESTORE_GUARD:-direct} == empty ]]; then
        if grep -Fxq 'OctoVault: unpublished staged restore' "$errors"; then unpublished=true; fi
        if grep -Fxq 'OctoVault: private restore stage retained' "$errors"; then
            retained=' A private staging folder could not be fully cleaned up.'
        fi
    fi
    if (( rc == 74 )) && grep -Fxq 'OctoVault: restore destination identity changed' "$errors"; then
        result=$(jq -nc --arg snapshot "$snapshot" --arg overwrite "$overwrite" \
            '{status:"destination_changed",location:null,snapshot:$snapshot,overwrite:$overwrite,
              restored:null,skipped:null,failed:null,verified:false}')
        ov_fail destination_changed "The restore destination moved or was replaced. Its final location and the number of entries restored could not be confirmed.$retained" "$result"
    fi
    if (( rc == 75 )) && grep -Fxq 'OctoVault: restore destination is occupied' "$errors"; then
        code=restic_upgrade_required; message='This Restic requires a new folder name to keep existing files. Enter a destination that does not exist or explicitly approve overwriting.'
    elif (( rc == 76 )) && grep -Fxq 'OctoVault: cannot establish private restore mount' "$errors"; then
        code=private_mount_unavailable; message='The system could not create a private mount for this restore. Check mount-namespace permissions and try again.'
    elif (( rc == 72 )) && grep -Fxq 'OctoVault: unsafe restore destination' "$errors"; then
        code=unsafe_path; message='The restore destination is unsafe. Choose a directory without symbolic links.'
    elif (( rc == 77 )) && grep -Fxq 'OctoVault: restore destination permission denied' "$errors"; then
        code=permission_denied; message='The restore account could not access the destination. Restore did not start.'
    fi
    if [[ -n ${code:-} ]]; then
        result=$(jq -nc --arg snapshot "$snapshot" --arg overwrite "$overwrite" \
            '{status:"failed",location:null,snapshot:$snapshot,overwrite:$overwrite,
              restored:0,skipped:0,failed:null,verified:false}')
        ov_fail "$code" "$message$retained" "$result"
    fi
    if (( rc == 73 )) && grep -Fxq 'OctoVault: empty restore destination changed' "$errors"; then
        result=$(jq -nc --arg snapshot "$snapshot" --arg overwrite "$overwrite" \
            '{status:"destination_changed",location:null,snapshot:$snapshot,overwrite:$overwrite,
              restored:0,skipped:0,failed:null,verified:false}')
        ov_fail destination_changed "Another entry appeared at the new destination during recovery. It was preserved. Nothing from this restore was published.$retained" "$result"
    fi
    if (( pipe_status[1] != 0 || pipe_status[2] != 0 )); then
        ov_fail invalid_output 'Could not read the complete restore report. Review the destination before retrying.'
    fi
    result=$(jq -Rnc --arg errors "$errors" --arg prefix "$prefix" --slurpfile roots "$roots" \
        --arg snapshot "$snapshot" --arg location "$target" --arg overwrite "$overwrite" --argjson rc "$rc" '
        def selected($keys; $item):
            if $keys == null then true
            else ($item | split("/")) as $parts |
                any(range(2;($parts|length)+1); . as $i | $keys | has($parts[:$i] | join("/")))
            end;
        ($roots[0] | if type=="array" then INDEX(.) else null end) as $keys |
        reduce inputs as $line (
          {summary:null, writes:0, skips:0, verbose:false, bad:{}, ancestors:{}, typed:false, legacy:false, unknown:false};
          if input_filename == $errors then
            ($line | try fromjson catch null) as $event |
            if $event.message_type? == "error" then
                .typed=true | if ($event.item|type)=="string" and $event.item!="" then
                    if selected($keys; $prefix+$event.item) then .bad[$event.item]=true else . end
                else .unknown=true end
            elif $line | startswith("ignoring error for /") then
                .legacy=true |
                # 0.16 provides unescaped human-readable paths. Count only
                # unambiguous literal selections. A directory subtree, embedded
                # newline or delimiter can make path identity unknowable.
                ($line | ltrimstr("ignoring error for ")) as $body |
                ($body | split(": ")[0]) as $item | ($prefix+$item) as $path |
                if $keys==null or ($body|contains(": ")|not) then .unknown=true
                elif $keys|has($path) then .bad[$item]=true
                elif selected($keys;$path) then .unknown=true
                elif any($roots[0][]; startswith($path+"/")) then .ancestors[$path]=true
                else .unknown=true end
            else . end
          else
            ($line | fromjson) as $event |
            if $event.message_type == "summary" then .summary=$event
            elif $event.message_type == "verbose_status" then .verbose=true |
                if selected($keys; $prefix+$event.item) and (.bad | has($event.item) | not) then
                    if $event.action=="unchanged" then .skips+=1
                    elif $event.action=="restored" or $event.action=="updated" then .writes+=1 else . end
                else . end
            else . end
          end) |
        # Errors for an implicit parent can accompany errors already counted
        # for individual leaves. An ancestor error with an unaccounted-for
        # requested descendant can cover several entries; its count is unknown.
        . as $state |
        if (.ancestors|length)>0 and any($roots[0][]; . as $path |
                selected($state.ancestors;$path) and ($state.bad | has($path|ltrimstr($prefix)) | not))
        then .unknown=true else . end |
        . as $s | ($s.summary // {}) as $summary |
        ($summary.total_files // 0) as $total |
        (if $rc!=0 and $s.summary==null then (if $s.verbose then $s.writes else null end)
         elif $s.verbose and $keys!=null then $s.writes
         elif $s.legacy and ($s.unknown|not) and $keys!=null and ($s.bad|length)==($keys|length) then 0
         else [($summary.files_restored // $s.writes), $total] | min end) as $restored |
        (if $rc!=0 and $s.summary==null and ($s.verbose|not) then null
         elif $s.verbose and $keys!=null then $s.skips else ($summary.files_skipped // $s.skips) end) as $skipped |
        {snapshot:$snapshot,location:$location,overwrite:$overwrite,verified:($rc==0 and $s.summary!=null),
         restored:$restored,skipped:$skipped,failed:(if $rc==0 then 0 elif $s.unknown then null
            elif $s.typed and ($s.bad|length)>0 then $s.bad|length
            elif $s.legacy and $keys!=null and ($s.bad|length)>0 and
                ($roots[0]|all(.[]; contains(": ")==false and contains("\n")==false)) then $s.bad|length
            else null end),
         summary:($s.summary!=null),verbose:$s.verbose}' "$errors" "$events") || {
        ov_fail invalid_output 'Restic returned an unreadable restore report. Review the destination before retrying.'
    }

    # A skipped symlink or hardlink can count in total_files while an unchanged
    # regular file does not. When mixed pattern outcomes are ambiguous, let
    # Restic count the matches itself against an empty virtual target. Its
    # dry-run performs no writes. Literal outcomes already have exact path IDs.
    if (( rc == 0 )) && [[ $scope == patterns ]] &&
        jq -e '.verbose and .restored > 0 and .skipped > 0' >/dev/null <<<"$result"; then
        if OV_RESTORE_TARGET='' ov_backup_restic_process "$@" --verify=false --dry-run --overwrite always \
                --target "${OV_BACKUP_IO:-$OV_BACKUP_TMP}/.restore-count" >"$events" 2>"$errors" &&
           count=$(jq -ne 'reduce inputs as $e (null; if $e.message_type=="summary" then ($e.total_files // 0) else . end) | numbers' "$events"); then
            result=$(jq -c --argjson count "$count" '.restored=([$count-.skipped,0]|max)' <<<"$result")
        else
            ov_fail invalid_output 'Restic finished the restore, but the selected entry count could not be confirmed. Review the destination before retrying.'
        fi
    fi
    if [[ $unpublished == true ]]; then
        # The engine wrote only inside a private stage. No staged entry became
        # part of the requested destination when verification or commit failed.
        result=$(jq -c '.location=null | .restored=0 | .skipped=0 | .verified=false' <<<"$result")
    fi
    status=$(jq -r --argjson rc "$rc" '
        if $rc!=0 then if .restored>0 then "partial" else "failed" end
        elif (.summary|not) then "invalid_output"
        elif .restored>0 then "restored" elif .skipped>0 then "skipped" else "no_matches" end' <<<"$result")
    result=$(jq -c --arg status "$status" 'del(.summary,.verbose) | .verified=(.verified and .restored>0) | .status=$status' <<<"$result")
    case $status in
        restored|skipped)
            ov_progress restore 'Restic finished applying the restore policy.' 100
            ov_ok "$result" ;;
        no_matches)
            if [[ $scope == entire ]]; then message='The selected snapshot contained no entries to restore.'
            else message='No snapshot entries matched the restore selection.'; fi
            ov_fail no_matches "$message" "$result" ;;
        invalid_output)
            ov_fail invalid_output 'Restic did not return its completion report. Review the destination before retrying.' "$result" ;;
        *)
            code=restore_failed
            message='Restic could not complete the restore or verify all restored contents.'
            if [[ $status == partial ]]; then
                code=partial
                message='Restic restored some entries before reporting a failure. Review the destination before retrying.'
            elif (( rc == 130 || rc == 143 )); then
                code=cancelled; message='The restore was cancelled. Review the destination for partially restored data.'
            elif (( rc == 10 )); then code=repository_missing; message='The backup repository could not be found.'
            elif (( rc == 11 )); then code=repository_locked; message='The backup repository is locked.'
            elif (( rc == 12 )); then code=incorrect_password; message='The repository credentials were not accepted.'
            elif grep -Eiq 'permission denied|operation not permitted|access is denied' "$errors"; then
                code=permission_denied; message='The restore account lacks permission to read or write a required path.'
            fi
            if [[ $unpublished == true ]]; then message="$message No staged files were published."; fi
            ov_fail "$code" "$message$retained" "$result" ;;
    esac
}
