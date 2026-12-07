#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Recovery shares the repository adapter's credentials, execution scope and
# Restic process runner. Only explicit original-location recovery targets /.

# shellcheck source=lib/octovault/restore-result.sh
source "${BASH_SOURCE[0]%/*}/restore-result.sh"

ov_restore_options() {
    local help version modes native=false
    help=$(restic restore --help) || ov_fail dependency_missing 'Cannot inspect the installed Restic restore command.'
    version=$(restic version) || ov_fail dependency_missing 'Cannot identify the installed Restic version.'
    modes='["never","always"]'
    if [[ $help == *--overwrite* ]]; then
        native=true
        modes='["never","if-newer","if-changed","always"]'
    fi
    jq -nc --arg engine "$version" --argjson overwrite "$modes" --argjson native "$native" \
        '{engine:$engine,overwrite:$overwrite,native_overwrite:$native}'
}

# Translate a literal snapshot path to an anchored Restic include. An Advanced
# pattern bypasses this translation and follows the installed engine's syntax.
ov_restore_literal() {
    local path=$1
    path=${path//\\/\\\\}
    path=${path//\[/\\[}
    path=${path//\]/\\]}
    path=${path//\*/\\*}
    path=${path//\?/\\?}
    args+=(--include "$path")
}

ov_restore_snapshot() {
    local requested=$1
    ov_backup_snapshot "$requested"
    if [[ $requested =~ ^[0-9a-f]{64}$ ]]; then
        printf '%s\n' "$requested"
        return
    fi
    # Resolve an alias once for CLI callers. The desktop supplies the full ID.
    ov_backup_execute snapshots snapshots "$requested" || ov_backup_check_result
    jq -er 'select(type == "array" and length == 1) | .[0].id | select(test("^[0-9a-f]{64}$"))' \
        <<<"$OV_RESTIC_OUTPUT" || ov_fail invalid_snapshot 'Choose an available snapshot.'
}

ov_repository_restore() {
    local requested snapshot target location scope overwrite options path base parent rc=0
    local -a paths=() args=()
    local OV_RESTORE_TARGET='' OV_RESTORE_GUARD=direct OV_RESTORE_LOCATION
    requested=$(ov_param snapshot latest)
    ov_backup_snapshot "$requested"
    location=$(ov_param location alternate)
    case $location in
        original)
            jq -e '(.target // "") == ""' >/dev/null <<<"$OV_PARAMS" ||
                ov_fail invalid_path 'Original location uses the absolute paths stored in the snapshot.'
            target=/
            ;;
        alternate)
            jq -e '.target | type == "string" and length > 0 and
                (explode | all(. != 0 and . != 9 and . != 10 and . != 13))' >/dev/null <<<"$OV_PARAMS" ||
                ov_fail invalid_path 'Choose an absolute destination folder without control characters.'
            target=$(ov_require target); ov_backup_absolute "$target"
            # The native runner pins and checks each component as the actual
            # restore account. Keep the original path for its final identity check.
            ;;
        *) ov_fail invalid_path 'Choose Original location or another folder.' ;;
    esac
    jq -e 'if has("include") then (.include | type == "array") else true end' >/dev/null <<<"$OV_PARAMS" ||
        ov_fail invalid_include 'Include must be an array of Restic patterns.'
    scope=$(jq -er '
        if has("restore_scope") then .restore_scope
        elif has("literal_path") or has("literal_paths") then "selection"
        elif (.include | type == "array" and length > 0) then "patterns"
        else "unspecified" end | select(type == "string")' <<<"$OV_PARAMS") ||
        ov_fail invalid_selection 'Choose what to restore.'
    overwrite=$(ov_param overwrite never)
    options=$(ov_restore_options)
    jq -e --arg mode "$overwrite" '.overwrite | index($mode) != null' >/dev/null <<<"$options" ||
        ov_fail invalid_overwrite 'This overwrite choice is unavailable in the installed Restic.'
    case $scope in
        selection)
            jq -ec '
                def valid: type == "string" and startswith("/") and
                    index("\u0000") == null and (split("/")[1:] | all(. != "" and . != "." and . != ".."));
                select((.include // []) == [] and (has("literal_path") != has("literal_paths"))) |
                (if has("literal_paths") then .literal_paths else [.literal_path] end) |
                select(type == "array" and length > 0 and all(.[];valid)) | unique' \
                <<<"$OV_PARAMS" >"$OV_BACKUP_TMP/selection" ||
                ov_fail invalid_selection 'Select one or more absolute snapshot paths.'
            mapfile -d '' -t paths < <(jq -j '.[] | ., "\u0000"' "$OV_BACKUP_TMP/selection")
            for path in "${paths[@]}"; do ov_recovery_require_exact_path "$path"; done
            ;;
        patterns)
            jq -e 'has("literal_path") == false and has("literal_paths") == false and
                (.include | type == "array" and length > 0 and all(.[];type == "string" and length > 0 and index("\u0000") == null))' \
                >/dev/null <<<"$OV_PARAMS" || ov_fail invalid_include 'Enter one or more Restic include patterns.'
            ;;
        entire)
            jq -e 'has("literal_path") == false and has("literal_paths") == false and (.include // []) == []' \
                >/dev/null <<<"$OV_PARAMS" || ov_fail invalid_selection 'Choose either the entire snapshot or selected items.'
            ;;
        *) ov_fail selection_required 'Select files or folders, enter patterns, or explicitly choose Restore entire snapshot.' ;;
    esac
    snapshot=$(ov_restore_snapshot "$requested") || { printf '%s\n' "$snapshot"; return 1; }
    args=(restore "$snapshot" --verify)
    if [[ $scope == selection ]]; then
        # Restic can return success when nothing matched. Verify every selected
        # path against the pinned tree before it is allowed to write any files.
        ov_backup_restic_process ls "$snapshot" -- "${paths[@]}" >"$OV_BACKUP_TMP/selection-list" 2>"$OV_BACKUP_TMP/errors" || rc=$?
        if (( rc != 0 )); then
            # shellcheck disable=SC2034 # Read by ov_backup_check_result.
            OV_RESTIC_STATUS=$rc
            ov_backup_check_result
        fi
        jq -ne --slurpfile wanted "$OV_BACKUP_TMP/selection" '
            ($wanted[0] | INDEX(.)) as $keys |
            reduce inputs as $n ({}; if ($n.path? and ($keys|has($n.path))) then .[$n.path]=true else . end) |
            length == ($keys | length)' "$OV_BACKUP_TMP/selection-list" >/dev/null ||
            ov_fail no_matches 'One or more selected paths are missing from this snapshot. No files were restored.'
        # For original locations anchor Restic at the closest common, existing
        # parent. This avoids applying snapshot metadata to unrelated ancestors
        # such as /home when recovering a single file under Documents.
        base=''
        if [[ $location == original ]]; then
            base=${paths[0]%/*}
            for path in "${paths[@]}"; do
                while [[ -n $base && $path != "$base/"* ]]; do base=${base%/*}; done
                parent=${path%/*}
                while [[ -n $parent ]]; do
                    ! ov_backup_process test -L "$parent" || ov_fail unsafe_path 'An original parent folder is a symbolic link. Choose another restore folder.'
                    parent=${parent%/*}
                done
            done
            while [[ -n $base ]] && ! ov_backup_process test -d "$base"; do base=${base%/*}; done
            if [[ -n $base ]]; then
                target=$base
                args=(restore "$snapshot:$base" --verify)
            fi
        fi
        for path in "${paths[@]}"; do ov_restore_literal "${path#"$base"}"; done
    elif [[ $scope == patterns ]]; then
        while IFS= read -r -d '' path; do args+=(--include "$path"); done < <(jq -j '.include[] | ., "\u0000"' <<<"$OV_PARAMS")
    fi
    if jq -e .native_overwrite >/dev/null <<<"$options"; then
        args+=(--overwrite "$overwrite")
    elif [[ $overwrite == never ]]; then
        [[ $location != original ]] ||
            ov_fail restic_upgrade_required 'This Restic requires explicit overwrite approval for original locations. Enter a new folder name to keep existing files.'
        # Publish a verified stage atomically under a previously unused name.
        # shellcheck disable=SC2034 # Read by ov_backup_restic_process.
        OV_RESTORE_GUARD=empty
    fi
    [[ -x $OV_RESTORE_TARGET_HELPER ]] || ov_fail dependency_missing 'The restore destination helper is unavailable.'
    # shellcheck disable=SC2034 # Used across the sourced backup adapter.
    OV_RESTORE_LOCATION=$location
    # shellcheck disable=SC2034 # Read only when executing the restoring engine.
    OV_RESTORE_TARGET=$target
    ov_restore_run "$snapshot" "$target" "$overwrite" "${args[@]}"
}
