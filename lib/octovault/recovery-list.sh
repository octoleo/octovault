#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Paged, read-only Restic operations. Data and errors stay inside the prepared
# repository's private workspace until a complete, bounded page is available.

ov_recovery_filter() {
    local mode=$1 history=false
    local -a jq_cmd=(jq -L "${BASH_SOURCE[0]%/*}" --argjson limit "$page_size" --argjson offset "$offset")
    case $mode in
        files)
            "${jq_cmd[@]}" -nce --arg dir "$path" 'include "recovery-list"; ls_page($dir)'
            ;;
        snapshots|plan)
            [[ $mode != snapshots ]] || history=true
            # GNU sort spills compact snapshot summaries to the private
            # workspace when a history exceeds its memory budget.
            "${jq_cmd[@]}" --stream -nr --argjson history "$history" 'include "recovery-list"; snapshot_lines($history)' |
                LC_ALL=C sort -S 16M -T "$OV_BACKUP_TMP" -t $'\t' -k1,1nr -k2,2r -k3,3 |
                cut -f4- | if [[ $mode == snapshots ]]; then
                    "${jq_cmd[@]}" -nce 'include "recovery-list"; sorted_page'
                else
                    "${jq_cmd[@]}" -nce --slurpfile counts "$OV_BACKUP_TMP/counts" 'include "recovery-list"; search_plan($counts[0])'
                fi
            ;;
        counts) "${jq_cmd[@]}" --stream -nce 'include "recovery-list"; hit_counts' ;;
        find)
            "${jq_cmd[@]}" --stream -nce --slurpfile plan "$OV_BACKUP_TMP/plan" 'include "recovery-list"; pinned_matches($plan[0])'
            ;;
    esac
}

ov_recovery_query() {
    local mode=$1
    shift
    local -a status
    if ov_backup_restic_process "$@" 2>"$OV_BACKUP_TMP/errors" |
        ov_recovery_filter "$mode" >"$OV_BACKUP_TMP/page" 2>"$OV_BACKUP_TMP/page-errors"; then
        return 0
    else
        status=("${PIPESTATUS[@]}")
    fi
    if ((status[0] != 0 && status[0] != 141)); then
        OV_RESTIC_STATUS=${status[0]} ov_backup_check_result
    fi
    ov_fail invalid_output 'The backup engine could not produce a complete page for this request.'
}

ov_recovery_list() {
    local action=$1 offset page_size snapshot path id
    local -a patterns args ids
    page_size=$(jq -er 'if has("page_size") then .page_size else 50 end | select(type=="number" and floor==. and .>=1 and .<=100)' <<<"$OV_PARAMS") ||
        ov_fail invalid_parameter 'The page size must be an integer between 1 and 100.'
    offset=$(jq -er 'if has("offset") then .offset else 0 end | select(type=="number" and floor==. and .>=0 and .<=2147483647)' <<<"$OV_PARAMS") ||
        ov_fail invalid_parameter 'The page offset must be a nonnegative integer.'
    ov_progress "$action" 'Reading the backup repository.' 0
    case $action in
        files)
            snapshot=$(ov_param snapshot latest); ov_backup_snapshot "$snapshot"
            IFS= read -r -d '' path < <(jq -j '
                (.path // "/") | if .=="" then "/" else . end |
                select(type=="string" and startswith("/") and index("\u0000")==null and
                    (.=="/" or (split("/")[1:] | all(.!="." and .!=".." and .!="")))) |
                ., "\u0000"' <<<"$OV_PARAMS") || ov_fail invalid_path 'Choose an absolute snapshot folder.'
            ov_recovery_require_exact_path "$path"
            ov_recovery_query files ls "$snapshot" -- "$path"
            ;;
        snapshots) ov_recovery_query snapshots snapshots ;;
        find)
            jq -ce '
                (if has("patterns") and (has("pattern")|not) then .patterns
                 elif has("pattern") and (has("patterns")|not) then [.pattern] else null end) |
                select(type=="array" and length>0 and all(.[]; type=="string" and length>0 and index("\u0000")==null))
            ' <<<"$OV_PARAMS" >"$OV_BACKUP_TMP/patterns" || ov_fail invalid_parameter 'Enter one or more Restic search patterns.'
            mapfile -d '' -t patterns < <(jq -j '.[] | ., "\u0000"' "$OV_BACKUP_TMP/patterns")
            args=(snapshots)
            if jq -e 'has("snapshot")' >/dev/null <<<"$OV_PARAMS"; then
                snapshot=$(ov_param snapshot); ov_backup_snapshot "$snapshot"; args+=("$snapshot")
                printf '%s\n' null >"$OV_BACKUP_TMP/counts"
            else
                ov_recovery_query counts find -- "${patterns[@]}"
                mv -T -- "$OV_BACKUP_TMP/page" "$OV_BACKUP_TMP/counts"
            fi
            ov_recovery_query plan "${args[@]}"
            mv -T -- "$OV_BACKUP_TMP/page" "$OV_BACKUP_TMP/plan"
            mapfile -t ids < <(jq -r '.[].id' "$OV_BACKUP_TMP/plan")
            if (("${#ids[@]}")); then
                args=(find)
                for id in "${ids[@]}"; do args+=(--snapshot "$id"); done
                ov_recovery_query find "${args[@]}" -- "${patterns[@]}"
            else
                jq -cn --argjson offset "$offset" '{offset:$offset,items:[],next_offset:null}' >"$OV_BACKUP_TMP/page"
            fi
            ;;
    esac
    # Never send a fragment or turn a parse failure into a successful result.
    jq -ce '{ok:true,data:.}' "$OV_BACKUP_TMP/page" ||
        ov_fail invalid_output 'The backup engine returned an incomplete recovery page.'
}
