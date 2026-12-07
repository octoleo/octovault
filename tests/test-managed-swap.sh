#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Exercise the production transaction, journal, systemd masks and retries
# against a kernel fixture. No block devices or live swap are ever modified.
# shellcheck disable=SC1091,SC2034,SC2317
set -Eeuo pipefail
cd "$(dirname "$0")/.."
source lib/octovault/common.sh
source lib/octovault/secure-swap-devices.sh
source lib/octovault/secure-swap-support.sh
source lib/octovault/secure-swap.sh
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
OV_SWAP_STATE_DIR=$work/journal
OV_SWAP_RUNTIME_DIR=$work/run
OV_SWAP_UNIT_DIR=$work/units
OV_EXECUTION_SCOPE=system
OV_PARAMS='{"confirmed":true}'
mkdir "$OV_SWAP_UNIT_DIR"
umask 077

# Trace unexpected invocations and keep system mutation commands inside the fixture.
install() {
    [[ ${*: -1} == "$OV_SWAP_STATE_DIR" || ${*: -1} == "$OV_SWAP_RUNTIME_DIR" ]] || return 1
    mkdir -p "${*: -1}" && chmod 0700 "${*: -1}"
}
systemctl() {
    case "$1" in
        daemon-reload) [[ $# == 1 ]] ;;
        show) [[ $2 == -p && $3 == FragmentPath && $4 == --value ]] ;;
        *) return 1 ;;
    esac
}
findmnt() {
    [[ $1 == --fstab ]] || return 1
    jq -cn --arg w "$work" '{filesystems:[
        {source:($w+"/normal"),fstype:"swap",options:"sw,pri=9"},
        {source:($w+"/inactive"),fstype:"swap",options:"sw,pri=5"}]}'
}
ov_secure_swap_lock() { [[ $1 == shared || $1 == exclusive ]]; }
ov_managed_swap_vaults_closed() { [[ ! -f $work/open ]]; }
ov_managed_swap_boot_id() { cat "$work/boot"; }
ov_swap_identity() { [[ $1 == "$work/"* && -f $1 ]] && cat -- "$1"; }
ov_swap_classify() { [[ $1 == "$work/inactive" ]] && echo unverified; }
ov_swap_entry_path() {
    local entry=$1 p
    p=$(jq -er .path <<<"$entry") || return 1
    [[ -f $p && $p == "$work/"* && $(jq -er .identity <<<"$entry") == "$(cat "$p")" ]] || return 1
    printf '%s\n' "$p"
}
swapon() {
    if [[ $* == '--noheadings --raw --show=NAME' ]]; then
        jq -r 'keys[]' "$work/active"
    else
        [[ $# == 4 && $1 == --priority && $3 == -- && $4 == "$work/"* ]] || return 1
        [[ ${FAIL_RESTORE:-} != "$4" ]] || return 1
        jq -c --arg key "$4" --argjson priority "$2" '.[$key]=$priority' "$work/active" > "$work/new-active"
        mv "$work/new-active" "$work/active"
    fi
}
swapoff() {
    [[ $# == 2 && $1 == -- && $2 == "$work/"* ]] || return 1
    [[ ${FAIL_OFF:-} != "$2" ]] || return 1
    jq -c --arg key "$2" 'del(.[$key])' "$work/active" > "$work/new-active"
    mv "$work/new-active" "$work/active"
}
ov_swap_inventory() {
    jq -c --slurpfile catalog "$work/catalog" '[to_entries[] | . as $x |
        $catalog[0][] | select(.path==$x.key) | .priority=$x.value]' "$work/active"
}
ov_managed_swap_zram() {
    case "$1" in
        add) [[ ! -f $work/no-zram ]] && ov_managed_swap_on "$work/zram" 32767 ;;
        remove) ov_managed_swap_off "$work/zram" ;;
        *) return 1 ;;
    esac
}
ov_secure_swap_needed_packages() { echo '[]'; }
# Dependency installation uses only the running kernel's package, and fails closed.
ov_secure_swap_module_package() { echo linux-modules-fixture; }
modprobe() { [[ -e $work/module ]]; }
modinfo() { return 1; }
apt-cache() { printf '  Candidate: (none)\n'; }
apt-get() {
    printf '%s\n' "$*" >> "$work/apt"
    case " $* " in
        *' update ') return 0 ;;
        *' --no-remove --no-install-recommends install linux-modules-fixture ')
            [[ ! -e $work/apt-error ]] && touch "$work/module" ;;
        *) return 1 ;;
    esac
}
# These hardware-level operations have a separate isolated VM test.
unexpected_device_command() { echo "Unexpected live-device command: ${FUNCNAME[1]}" >&2; exit 88; }
mkswap() { unexpected_device_command; }
zramctl() { unexpected_device_command; }
cryptsetup() { unexpected_device_command; }
dmsetup() { unexpected_device_command; }
udevadm() { unexpected_device_command; }
op() ( "ov_secure_swap_$1"; )
reject() {
    local code=$1 result
    shift
    if result=$("$@"); then printf 'Expected %s, got success: %s\n' "$code" "$result" >&2; exit 1; fi
    jq -e --arg code "$code" '.ok==false and .error.code==$code' <<<"$result" >/dev/null
}
assert_active() {
    local normal=$1 manual=$2 zram=$3
    jq -e --arg w "$work" --argjson n "$normal" --argjson m "$manual" --argjson z "$zram" \
        '(.[$w+"/normal"]==$n and .[$w+"/manual"]==$m and .[$w+"/zram"]==$z and .[$w+"/protected"]==7)' \
        "$work/active" >/dev/null
}
for name in normal manual inactive protected zram; do printf 'identity-%s\n' "$name" > "$work/$name"; done
jq -cn --arg w "$work" '[("normal","manual","inactive","protected","zram") as $n |
    {path:($w+"/"+$n),identity:("identity-"+$n),type:"file",mapper:"",size:4096,used:0,
    security:(if ($n=="protected" or $n=="zram") then "protected" else "unverified" end)}]' > "$work/catalog"
jq -cn --arg w "$work" '{($w+"/normal"):9,($w+"/manual"):3,($w+"/protected"):7}' > "$work/active"
echo initial-boot > "$work/boot"
ln -s /dev/null "$OV_SWAP_UNIT_DIR/hybrid-sleep.target"
admin_mask=$(stat -c '%d:%i' "$OV_SWAP_UNIT_DIR/hybrid-sleep.target")
op status | jq -e --arg p "$work/inactive" '.ok and (.data.managed|not) and
    (.data.secure|not) and (.data.inactive_areas | any(.path==$p))' >/dev/null
token=$(op status | jq -er '.data.plan_token | select(test("^[0-9a-f]{64}$"))')
jq -c 'map(.used=1 | .mapper="new-probe-name")' "$work/catalog" > "$work/new-catalog"
mv "$work/new-catalog" "$work/catalog"
[[ $(op status | jq -er .data.plan_token) == "$token" ]]
# A real priority change after consent invalidates the preview before any package install.
swapon --priority 21 -- "$work/normal"
OV_PARAMS=$(jq -cn --arg token "$token" '{confirmed:true,plan_token:$token}') reject swap_plan_changed op enable
swapon --priority 9 -- "$work/normal"
OV_PARAMS='{}' reject confirmation_required op enable
OV_EXECUTION_SCOPE=personal reject admin_required op enable
touch "$work/open"
reject vault_open op enable
rm "$work/open"
[[ ! -e $work/apt && ! -e $OV_SWAP_STATE_DIR/state.json ]]
touch "$work/apt-error"
reject dependency_failed op enable
rm "$work/apt-error"
[[ ! -e $OV_SWAP_STATE_DIR/state.json ]]
# A failed zram activation rolls back the new masks and retains the sources.
touch "$work/no-zram"
reject swap_setup_failed op enable
rm "$work/no-zram"
assert_active 9 3 null
[[ ! -e $OV_SWAP_STATE_DIR/state.json && ! -L $OV_SWAP_UNIT_DIR/hibernate.target ]]
# If a later source refuses swapoff, restore the one already removed.
FAIL_OFF=$work/normal reject swap_setup_failed op enable
assert_active 9 3 null
[[ ! -e $OV_SWAP_STATE_DIR/state.json ]]
op enable | jq -e --arg p "$work/inactive" '.ok and .data.managed and .data.secure and
    (.data.original_areas | any(.path==$p and .was_active==false))' >/dev/null
op enable | jq -e '.ok and .data.phase=="active"' >/dev/null
assert_active null null 32767
[[ $(readlink "$OV_SWAP_UNIT_DIR/hibernate.target") == /dev/null ]]
touch "$work/open"
reject vault_open op undo
rm "$work/open"
assert_active null null 32767
# A failed undo retains a retryable journal and protects against a new enable.
FAIL_RESTORE=$work/normal reject swap_undo_failed op undo
[[ $(jq -r .phase "$OV_SWAP_STATE_DIR/state.json") == undoing ]]
reject swap_undo_pending op enable
op undo | jq -e '.ok and (.data.managed|not)' >/dev/null
op undo | jq -e '.ok and (.data.managed|not)' >/dev/null
assert_active 9 3 null
jq -e --arg p "$work/inactive" 'has($p)|not' "$work/active" >/dev/null
[[ $(stat -c '%d:%i' "$OV_SWAP_UNIT_DIR/hybrid-sleep.target") == "$admin_mask" ]]
# Boot activation never revives a transient swapfile from the previous boot.
op enable >/dev/null
echo next-boot > "$work/boot"
swapoff -- "$work/zram"
ov_managed_swap_apply next-boot
assert_active null null 32767
# A file at the old path cannot be restored if its identity changed.
echo replaced > "$work/normal"
reject swap_undo_failed op undo
assert_active null null 32767
echo identity-normal > "$work/normal"
op undo >/dev/null
assert_active 9 null null
jq -e --arg p "$work/inactive" '.[$p]==5' "$work/active" >/dev/null
[[ ! -L $OV_SWAP_UNIT_DIR/hibernate.target && ! -e $OV_SWAP_STATE_DIR/state.json ]]
printf 'ok - secure swap confirmation, dependencies, rollback, retry, boot, masks, identity and source priorities\n'
