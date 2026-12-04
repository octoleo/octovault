#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# shellcheck disable=SC1091,SC2034,SC2317
set -Eeuo pipefail
project=$(cd -- "$(dirname -- "$0")/.." && pwd)
source "$project/lib/octovault/common.sh"
source "$project/lib/octovault/vault.sh"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
OV_UID=$(id -u); OV_HOME="$work/home"; OV_ROOT="$work/state"; OV_OP=vault.rename
install -d -m 0700 "$OV_HOME" "$OV_ROOT"
old="$OV_HOME/Personal.tomb"; new="$OV_HOME/Confidential"; key="$OV_HOME/key"
printf 'container fixture\n' > "$old"; touch "$key"
identity=$(stat -c %i "$old")
ov_save vaults fixture "$(jq -n --arg old "$old" --arg key "$key" --arg mount "$OV_HOME/mounts/fixture" \
    '{name:"Personal",created_by_octovault:true,file:$old,key_file:$key,mountpoint:$mount,execution_scope:"personal"}')"
ov_save plans linked "$(jq -n --arg old "$old" '{vault_id:"fixture",vault_mode:"closed-container",sources:[$old]}')"
ov_save plans mixed "$(jq -n --arg old "$old" '{sources:[$old,"/other"],excludes:[$old,"*.bak"]}')"

ov_vault_status() { printf '%s\n' "$1"; }
ov_resource_lock() { :; }
ov_vault_attached() { return "${attached:-1}"; }
ov_as_user() {
    if [[ ${interruption:-} == before && $1 == mv ]]; then exit 9; fi
    "$@"
    if [[ ${interruption:-} == after && $1 == mv ]]; then exit 9; fi
}
rename_to() {
    OV_PARAMS=$(jq -n --arg filename "$1" '{id:"fixture",filename:$filename}')
    ov_vault_dispatch
}
reject() {
    if (rename_to "$1") >"$work/result"; then
        echo 'Unexpected successful rename' >&2; exit 1
    fi
    jq -e --arg code "$2" '.error.code==$code' "$work/result" >/dev/null
}
for name in ../away . .. 'with/slash' $'trailing\n'; do reject "$name" invalid_name; done
touch "$new"; reject Confidential exists; rm -- "$new"
ln -s "$OV_HOME/missing" "$new"; reject Confidential exists; rm -- "$new"
attached=0; reject Confidential busy; attached=2; reject Confidential state_unknown; unset attached
OV_EXECUTION_SCOPE=personal; reject Confidential admin_required; unset OV_EXECUTION_SCOPE
[[ -f $old && ! -e $new ]]

# Cancellation on either side of the single non-clobbering file rename.
interruption=before
if (rename_to Confidential) >/dev/null; then exit 1; fi
unset interruption; ov_vault_finish_rename
[[ -f $old && ! -e $new && ! -e $OV_ROOT/.rename-pending ]]
interruption=after
if (rename_to Confidential) >/dev/null; then exit 1; fi
unset interruption; ov_vault_finish_rename
[[ ! -e $old && -f $new && $(stat -c %i "$new") == "$identity" ]]
jq -e --arg new "$new" --arg key "$key" --arg mount "$OV_HOME/mounts/fixture" \
    '.id=="fixture" and .name=="Confidential" and .file==$new and .key_file==$key and .mountpoint==$mount' "$OV_ROOT/vaults/fixture.json" >/dev/null
jq -e --arg new "$new" '.sources==[$new] and .vault_id=="fixture"' "$OV_ROOT/plans/linked.json" >/dev/null
jq -e --arg new "$new" '.sources==[$new,"/other"] and .excludes==[$new,"*.bak"]' "$OV_ROOT/plans/mixed.json" >/dev/null
ov_load vaults fixture; ov_save vaults fixture "$(jq '.name="Custom display label"' <<< "$OV_RECORD")"
rename_to 'Annual report.bin' > "$work/result"
jq -e --arg file "$OV_HOME/Annual report.bin" '.ok and .data.file==$file and .data.name=="Custom display label"' "$work/result" >/dev/null
rename_to 'Annual report.bin' > "$work/result"
jq -e '.ok' "$work/result" >/dev/null
[[ ! -e $new && -f $OV_HOME/Annual\ report.bin && ! -e $OV_ROOT/.rename-pending ]]
printf 'ok - exact filenames, closed-only rename, backup references and interruption recovery\n'
