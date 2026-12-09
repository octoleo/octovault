#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -Eeuo pipefail
project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
source "$project/lib/octovault/common.sh"
source "$project/lib/octovault/vault.sh"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mountpoint="$work/Vault data"
mkdir -- "$mountpoint"
record=$(jq -cn --arg mount "$mountpoint" '{mountpoint:$mount}')
ov_as_user() { "$@"; }
ov_vault_is_exposed() { return 0; }
status() { ov_vault_script_status "$mountpoint"; }
change() { ov_vault_install_scripts "$record" "$1"; }
[[ $(status | jq -r .exec_hook_state) == missing ]]

# An external path may contain shell syntax. Only the script's bytes and
# executable mode cross into the vault. The selection is never evaluated.
external="$work/\$(test) script"
cat > "$external" <<'SCRIPT'
#!/bin/sh
printf '%s\n' "$@" > "$2/$1.log"
SCRIPT
request=$(jq -cn --arg path "$external" '{open:$path,close:$path}')
change "$request"
[[ $(status | jq -r .exec_hook_state) == managed ]]
opening=$(status | jq -r .native_scripts.open)
chmod 0600 "$opening"
jq -e --arg directory "$(basename -- "$(dirname -- "$opening")")" \
    '.exec_hook_state=="invalid" and .native_script_folder==$directory' <<< "$(status)" >/dev/null
chmod 0700 "$opening"
rm -- "$external"
"$mountpoint/exec-hooks" open "$mountpoint"
"$mountpoint/exec-hooks" close "$mountpoint" label /dev/loop42 /dev/mapper/test
[[ $(cat "$mountpoint/close.log") == "$(printf '%s\n' close "$mountpoint" label /dev/loop42 /dev/mapper/test)" ]]

# The directory can be relocated; nothing in the dispatcher points back to
# the manager, original script or old mountpoint.
mv -- "$mountpoint" "$work/new mount"
mountpoint="$work/new mount"
record=$(jq -cn --arg mount "$mountpoint" '{mountpoint:$mount}')
"$mountpoint/exec-hooks" open "$mountpoint"
[[ $(cat "$mountpoint/open.log") == "$(printf '%s\n' open "$mountpoint")" ]]
old=$(status | jq -r .native_scripts.close)
if (change '{"open":"/missing","close":""}') >/dev/null 2>&1; then exit 1; fi
[[ $(status | jq -r .native_scripts.close) == "$old" && -x $old ]]
change '{"open":""}'
[[ $(status | jq -r .native_scripts.open) == '' && -x $(status | jq -r .native_scripts.close) ]]
change '{"close":""}'
[[ ! -e $mountpoint/exec-hooks && $(status | jq -r .exec_hook_state) == missing ]]

printf '#!/bin/sh\nexit 0\n' > "$mountpoint/exec-hooks"
chmod 0700 "$mountpoint/exec-hooks"
[[ $(status | jq -r .exec_hook_state) == executable ]]
if (change "$request") >/dev/null 2>&1; then exit 1; fi
[[ $(cat "$mountpoint/exec-hooks") == $'#!/bin/sh\nexit 0' ]]
chmod 0600 "$mountpoint/exec-hooks"
[[ $(status | jq -r .exec_hook_state) == non_executable ]]
rm -- "$mountpoint/exec-hooks"
ln -s "$work/outside" "$mountpoint/exec-hooks"
[[ $(status | jq -r .exec_hook_state) == invalid ]]
if (change "$request") >/dev/null 2>&1; then exit 1; fi
[[ ! -e $work/outside ]]

# Closed vaults cannot publish files into the empty mountpoint placeholder.
rm -- "$mountpoint/exec-hooks"
(
    # Exercise vault.update against saved settings from a previous release.
    OV_ROOT="$work/state"
    touch "$work/key"
    printf '#!/bin/sh\nexit 0\n' > "$external"
    record=$(jq -cn --arg key "$work/key" --arg path "$external" --arg mount "$mountpoint" \
        '{name:"Example",file:"/unused",key_file:$key,auth:"key",mountpoint:$mount,open_on:"manual",
          close_on:[],force_close:false,hooks:{open:$path,close:$path,after_close:$path}}')
    ov_save vaults test "$record"
    ov_vault_status() { printf '%s\n' "$1"; }
    OV_PARAMS=$(jq -cn --arg path "$external" '{id:"test",native_scripts:{close:$path}}')
    ov_vault_update >/dev/null
    jq -e --arg path "$external" '.hooks=={open:$path,after_close:$path}' "$OV_ROOT/vaults/test.json" >/dev/null
    OV_PARAMS=$(jq -cn --arg path "$external" '{id:"test",hooks:{open:$path}}')
    ov_vault_update >/dev/null
    jq -e --arg path "$external" '.hooks=={after_close:$path}' "$OV_ROOT/vaults/test.json" >/dev/null
    change '{"open":"","close":""}'
)
ov_vault_is_exposed() { return 1; }
if (change "$request") >/dev/null 2>&1; then exit 1; fi
[[ ! -e $mountpoint/exec-hooks ]]
printf 'ok - portable native scripts, open/close arguments, copy failures, partial updates and custom hook preservation\n'

# An engine error can arrive after detachment. Only the kernel state decides
# whether a close transition and its backup can be published.
(
    OV_ROOT="$work/close-state"; OV_PARAMS='{"id":"fixture"}'; OV_OP=vault.close
    # shellcheck disable=SC2034 # Consumed by the sourced event adapter.
    OV_LIFECYCLE_DIR="$work/event-memory"
    # shellcheck source=lib/octovault/events.sh
    source "$project/lib/octovault/events.sh"
    OV_VAULT_TEMP_DIR="$work/close-hooks"; mkdir -p "$OV_VAULT_TEMP_DIR"
    record='{"id":"fixture","file":"/unused","execution_scope":"system"}'
    ov_save vaults fixture "$record"
    ov_save plans selected '{"vault_id":"fixture","trigger":"vault-close"}'
    ov_save plans other '{"vault_id":"another","trigger":"vault-close"}'
    ov_vault_active_mount() { echo "$work/engine"; }
    ov_vault_engine_mount() { echo "$work/engine"; }
    ov_vault_is_open() { [[ ! -f $work/detached ]]; }
    ov_vault_attached() { return "$fixture_attachment"; }
    ov_vault_unpin() { :; }
    ov_resource_lock() { :; }
    ov_vault_selector() { echo verified-mapper; }
    ov_vault_hook_context() { rm -f -- "$OV_VAULT_TEMP_DIR/hook-error"; }
    ov_vault_tomb() {
        if [[ $native_error == true ]]; then touch "$OV_VAULT_TEMP_DIR/hook-error"; fi
        if [[ $fixture_attachment == 1 ]]; then touch "$work/detached"; fi
        return "$engine_rc"
    }
    ov_vault_status() { printf '{"status":"closed"}\n'; }
    ov_vault_after_close() { echo after >> "$work/transitions"; return "$after_rc"; }
    ov_event_queue_plan() { echo "queued $1" >> "$work/transitions"; }
    for origin in manual sleep; do
        OV_CLOSE_EVENT=; OV_EVENT_RUNNING=0
        if [[ $origin == sleep ]]; then OV_CLOSE_EVENT="$origin"; OV_EVENT_RUNNING=1; fi
        rm -f -- "$work/detached"; : > "$work/transitions"
        fixture_attachment=1; engine_rc=1; native_error=true; after_rc=1
        result=$(ov_vault_dispatch 2>/dev/null)
        jq -e '.ok and .data.status=="closed" and
          [.data.warnings[].code]==["native_close_hook_failed","after_close_hook_failed"]' <<< "$result" >/dev/null
        # A duplicated request for the already closed mount does nothing.
        ov_vault_dispatch >/dev/null 2>&1
        [[ $(cat "$work/transitions") == $'after\nqueued selected' ]]
    done
    rm -f -- "$work/detached"; : > "$work/transitions"
    engine_rc=1; native_error=false; after_rc=0
    result=$(ov_vault_dispatch 2>/dev/null)
    jq -e '.ok and [.data.warnings[].code]==["tomb_close_warning"]' <<< "$result" >/dev/null
    [[ $(cat "$work/transitions") == $'after\nqueued selected' ]]
    rm -f -- "$work/detached"; : > "$work/transitions"
    native_error=true
    for fixture_attachment in 0 2; do
        if result=$(ov_vault_dispatch 2>/dev/null); then exit 1; fi
        if [[ $fixture_attachment == 0 ]]; then code=hook_failed; else code=state_unknown; fi
        jq -e --arg code "$code" '.ok==false and .error.code==$code' <<< "$result" >/dev/null
        [[ ! -s $work/transitions ]]
    done
)
printf 'ok - verified close warning preserves exactly one backup transition for manual and automatic locks\n'
