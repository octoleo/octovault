#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Paged, read-only Restic operations. Data and errors stay inside the prepared
# repository's private workspace until a complete, bounded page is available.

ov_recovery_filter() {
    local mode=$1
    local -a jq_cmd=(jq -L "${BASH_SOURCE[0]%/*}" --argjson limit "$page_size" --argjson offset "$offset")
    case $mode in
        files)
            "${jq_cmd[@]}" -nce --arg dir "$path" 'include "recovery-list"; ls_page($dir)'
            ;;
        snapshots)
            # Sort on disk when even compact snapshot summaries exceed memory.
            "${jq_cmd[@]}" --stream -nr 'include "recovery-list"; snapshot_lines' |
                LC_ALL=C sort -S 16M -T "$OV_BACKUP_TMP" -t $'\t' -k1,1nr -k2,2r -k3,3 |
                cut -f4- | "${jq_cmd[@]}" -nce 'include "recovery-list"; sorted_page'
            ;;
        find) "${jq_cmd[@]}" --stream -nce 'include "recovery-list"; search_page' ;;
        dates)
            "${jq_cmd[@]}" --stream -nc 'include "recovery-list";
                [fromstream(1|truncate_stream(inputs)) | snapshot_info | {id,time,hostname}]'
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
    local action=$1 offset page_size snapshot path pattern
    local -a args ids
    page_size=$(jq -er '.page_size // 50 | select(type=="number" and floor==. and .>=1 and .<=100)' <<<"$OV_PARAMS") ||
        ov_fail invalid_parameter 'The page size must be an integer between 1 and 100.'
    offset=$(jq -er '.offset // 0 | select(type=="number" and floor==. and .>=0 and .<=2147483647)' <<<"$OV_PARAMS") ||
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
            ov_recovery_query files ls "$snapshot" -- "$path"
            ;;
        snapshots) ov_recovery_query snapshots snapshots ;;
        find)
            IFS= read -r -d '' pattern < <(jq -j '.pattern|select(type=="string" and length>0 and index("\u0000")==null)|.,"\u0000"' <<<"$OV_PARAMS") ||
                ov_fail invalid_parameter 'Enter a filename or Restic search pattern.'
            args=(find)
            if jq -e 'has("snapshot")' >/dev/null <<<"$OV_PARAMS"; then
                snapshot=$(ov_param snapshot); ov_backup_snapshot "$snapshot"; args+=(--snapshot "$snapshot")
            fi
            ov_recovery_query find "${args[@]}" -- "$pattern"
            mapfile -t ids < <(jq -r '[.items[].snapshot]|unique[]' "$OV_BACKUP_TMP/page")
            if (("${#ids[@]}")); then
                mv -T -- "$OV_BACKUP_TMP/page" "$OV_BACKUP_TMP/matches"
                ov_recovery_query dates snapshots -- "${ids[@]}"
                jq -L "${BASH_SOURCE[0]%/*}" -ce --argjson limit "$page_size" --argjson offset "$offset" \
                    --slurpfile dates "$OV_BACKUP_TMP/page" 'include "recovery-list"; date_results($dates[0])' \
                    "$OV_BACKUP_TMP/matches" >"$OV_BACKUP_TMP/dated" ||
                    ov_fail invalid_output 'The matching snapshots changed while searching. Run the search again.'
                mv -T -- "$OV_BACKUP_TMP/dated" "$OV_BACKUP_TMP/page"
            fi
            ;;
    esac
    # Never send a fragment or turn a parse failure into a successful result.
    jq -ce '{ok:true,data:.}' "$OV_BACKUP_TMP/page" ||
        ov_fail invalid_output 'The backup engine returned an incomplete recovery page.'
}
