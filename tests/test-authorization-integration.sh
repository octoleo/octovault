#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Installs the real service and creates real accounts in an explicitly disposable
# systemd machine. Polkit's normal setuid PAM helper verifies every credential.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
mode=${1:-}
if [[ $mode != --disposable-system && $mode != --installed-restore ]]; then
    printf 'Real authorization integration requires --disposable-system and OCTOVAULT_DISPOSABLE_TEST=1; CI runs it in a dedicated machine.\n'
    exit 0
fi
[[ ${OCTOVAULT_DISPOSABLE_TEST:-} == 1 && $EUID == 0 ]] || {
    printf 'Refusing account and system-service changes outside an explicitly disposable root test.\n' >&2
    exit 2
}
[[ $(cat /proc/1/comm) == systemd ]] || { printf 'A real systemd/logind machine is required.\n' >&2; exit 2; }
if [[ $mode == --installed-restore ]]; then
    [[ -n ${AUTOPKGTEST_TMP:-} ]]
    case $(systemd-detect-virt --vm) in qemu|kvm) ;; *) exit 2 ;; esac
fi
for dependency in cc pkg-config jq systemctl systemd-run loginctl useradd chpasswd gdbus; do
    command -v "$dependency" >/dev/null || { printf 'Missing integration dependency: %s\n' "$dependency" >&2; exit 2; }
done
stage='preparing the disposable machine'
work=$(mktemp -d /var/tmp/octovault-authorization.XXXXXXXX)
chmod 0755 "$work"
administrator=ov-auth-admin-$BASHPID
ordinary=ov-auth-user-$BASHPID
other=ov-auth-other-$BASHPID
declare -A inputs outputs units sessions drivers
created_users=()
last='{}'
cleanup() {
    local user unit
    for unit in "${units[@]}"; do systemctl stop "$unit" >/dev/null 2>&1 || true; done
    if [[ -n ${ticket_vault:-} && -n ${ticket_mount:-} ]] && findmnt -rn --mountpoint "$ticket_mount" >/dev/null; then
        jq -cn --arg id "$ticket_vault" '{op:"vault.close",params:{id:$id}}' |
            /usr/libexec/octovault/backend "$(id -u "$other")" >/dev/null || true
    fi
    for user in "${created_users[@]}"; do userdel -r "$user" >/dev/null 2>&1 || true; done
    rm -f /etc/polkit-1/rules.d/00-octovault-authorization-ci.rules
    rm -f /etc/pam.d/octovault-authorization-ci
    rm -rf -- "$work"
}
failed() {
    local status=$? user unit
    printf 'Real authorization integration failed during: %s\n' "$stage" >&2
    jq -c '.response.error // empty | {code,message}' <<< "$last" >&2 || true
    jq -c '{challenges,authentications}' <<< "$last" >&2 || true
    journalctl --no-pager -n 80 -u octovault.service -u polkit.service -u systemd-logind.service >&2 || true
    loginctl show-seat seat0 --property=CanTTY --property=ActiveSession --property=Sessions >&2 || true
    systemctl list-jobs --no-pager >&2 || true
    for unit in "${units[@]}"; do
        systemctl show "$unit" --property=ActiveState --property=SubState --property=Result \
            --property=MainPID --property=ExecMainCode --property=ExecMainStatus >&2 || true
        journalctl --no-pager -n 80 -u "$unit" >&2 || true
    done
    for user in "${created_users[@]}"; do
        if [[ -f $work/$user/client.err ]]; then cat "$work/$user/client.err" >&2; fi
        if [[ -n ${sessions[$user]:-} ]]; then
            loginctl show-session "${sessions[$user]}" --property=Name --property=Class --property=Type \
                --property=Seat --property=Active --property=Remote --property=LockedHint >&2 || true
        fi
    done
    exit "$status"
}
trap cleanup EXIT
trap failed ERR
step() { stage=$1; printf 'Authorization integration: %s\n' "$stage"; }
check() { jq -e "$1" <<< "$last" >/dev/null; }
query() {
    local user=$1 command=$2
    printf '%s\n' "$command" >&"${inputs[$user]}"
    IFS= read -r -t 150 last <&"${outputs[$user]}"
    jq -e 'type=="object" and has("response") and has("challenges")' <<< "$last" >/dev/null
}
expect_locked_inventory() {
    local user=$1 operation prompts
    prompts=$(jq -r .challenges <<< "$last")
    for operation in vault.list vault.get vault.auth-check backup.list backup.history \
        destination.list repository.list migration.list diagnostic.list diagnostic.get system.info access.users; do
        query "$user" "$(jq -cn --arg op "$operation" '{op:$op,params:{}}')"
        check "(.response.ok|not) and (.response|has(\"data\")|not) and .challenges == $prompts"
    done
}
activate_client() {
    local user=$1
    loginctl activate "${sessions[$user]}"
    [[ $(loginctl show-session "${sessions[$user]}" --property=Active --value) == yes ]]
}
start_client() {
    local user=$1 mode=${2:-desktop} input output session active
    local -a session_options=(--property=PAMName=octovault-authorization-ci
        --setenv=XDG_SESSION_CLASS=user --setenv=XDG_SESSION_TYPE=tty --setenv=XDG_SEAT=seat0)
    if [[ $mode == headless ]]; then session_options=(--setenv=OCTOVAULT_AUTH_TEST_HEADLESS=1); fi
    mkfifo -m 0600 "$work/$user/input" "$work/$user/output"
    exec {input}<>"$work/$user/input"
    exec {output}<>"$work/$user/output"
    inputs[$user]=$input; outputs[$user]=$output
    units[$user]=octovault-authorization-$user.service
    local -a launcher=(--pipe) program=("$work/agent" "$administrator" "$work/$user/credentials.json")
    if [[ $mode == guest && $(loginctl show-seat seat0 --property=CanTTY --value) == yes ]]; then
        # A real VM seat requires a virtual terminal. PAM registers the process
        # there first; the agent subsequently speaks through its private FIFOs.
        [[ -c /dev/tty12 ]]
        launcher=(--property=StandardInput=tty --property=TTYPath=/dev/tty12 --property=StandardOutput=journal)
        session_options+=(--setenv=XDG_VTNR=12)
        chown "$user:$user" "$work/$user/input" "$work/$user/output"
        program=(/bin/bash -c 'input=$1; output=$2; shift 2; exec "$@" <"$input" >"$output"'
            _ "$work/$user/input" "$work/$user/output" "${program[@]}")
    fi
    # systemd 255's PAM child retains the Type=exec notification pipe, leaving
    # a working agent in "activating" until its startup timeout kills it.
    # Use simple with the real agent's bounded JSON readiness handshake below;
    # give the whole fixture its own runtime limit, separate from startup.
    systemd-run --quiet --wait --collect "${launcher[@]}" --unit="${units[$user]}" \
        --uid="$user" "${session_options[@]}" --property=Type=simple \
        --property=TimeoutStartSec=30s --property=RuntimeMaxSec=10min --property=TimeoutStopSec=30s \
        --setenv=OCTOVAULT_DISPOSABLE_TEST=1 --setenv=G_DEBUG=fatal-criticals \
        "${program[@]}" \
        <"$work/$user/input" >"$work/$user/output" 2>"$work/$user/client.err" &
    drivers[$user]=$!
    IFS= read -r -t 40 last <&"$output"
    check '.response.ready == true'
    systemctl is-active --quiet "${units[$user]}"
    session=$(jq -r .response.session <<< "$last")
    sessions[$user]=$session
    if [[ $mode == headless ]]; then [[ -z $session ]]; return; fi
    activate_client "$user"
    [[ $(loginctl show-session "$session" --property=Name --value) == "$user" ]]
    [[ $(loginctl show-session "$session" --property=Class --value) == user ]]
    [[ $(loginctl show-session "$session" --property=Type --value) == tty ]]
    [[ $(loginctl show-session "$session" --property=Seat --value) == seat0 ]]
    active=$(loginctl show-session "$session" --property=Active --value)
    [[ $active == yes ]]
    [[ $(loginctl show-session "$session" --property=Remote --value) == no ]]
}
stop_client() {
    local user=$1 descriptor
    systemctl stop "${units[$user]}" 2>/dev/null || true
    wait "${drivers[$user]}" || true
    descriptor=${inputs[$user]}; exec {descriptor}>&-
    descriptor=${outputs[$user]}; exec {descriptor}>&-
    rm -f "$work/$user/input" "$work/$user/output"
}

step 'building the real PAM authentication agent'
read -r -a cflags <<< "$(pkg-config --cflags polkit-agent-1 gio-2.0 json-glib-1.0)"
read -r -a libs <<< "$(pkg-config --libs polkit-agent-1 gio-2.0 json-glib-1.0)"
cc -std=c11 -Wall -Wextra -Werror -Isrc/service "${cflags[@]}" \
    tests/service/authorization_agent.c src/service/client.c -o "$work/agent" "${libs[@]}"
chmod 0755 "$work/agent"
if [[ $mode == --installed-restore ]]; then
    dpkg-query -W -f='Installed package: ${Package} ${Version}\n' octovault
    [[ $(dpkg-query -W -f='${Version}' octovault) == "$(cat VERSION)" ]]
    [[ -x /usr/bin/octovault && -x /usr/libexec/octovault/restore-target ]]
else
    make build/octovaultd build/octovault build/restore-target
    install -Dm 0755 build/restore-target /usr/libexec/octovault/restore-target
    # Only the security-key device exchange is simulated in this disposable image.
    # Enrollment encryption, vault service, passphrase verification and Tomb mounts are real.
    read -r -a fido_cflags <<<"$(pkg-config --cflags json-glib-1.0 libfido2 openssl)"
    read -r -a fido_libs <<<"$(pkg-config --libs json-glib-1.0 libfido2 openssl)"
    cc -std=c11 -Wall -Wextra -Werror "${fido_cflags[@]}" tests/service/fido_fixture.c -o "$work/fido-device" "${fido_libs[@]}"
    install -Dm 0755 "$work/fido-device" /usr/libexec/octovault/fido2
    install -Dm 0755 build/octovaultd /usr/libexec/octovault/daemon
    install -Dm 0755 build/octovault /usr/bin/octovault
    make build/pinentry-octovault build/tomb-mount build/close-window
    install -Dm 0755 build/close-window /usr/libexec/octovault/close-window
    install -Dm 0755 build/pinentry-octovault /usr/bin/pinentry-octovault
    # Docker supplies a private /dev. The runner has loaded loop and the device-mapper crypto target.
    if [[ $(systemd-detect-virt --container || true) == docker ]]; then
        install -d -m 0755 /dev/mapper
        [[ -c /dev/mapper/control ]] || mknod -m 0600 /dev/mapper/control c 10 236
    fi
    [[ -c /dev/loop-control && -c /dev/mapper/control ]]
    install -Dm 0755 build/tomb-mount /usr/libexec/octovault/tomb-mount
    install -Dm 0755 lib/octovault/backend /usr/libexec/octovault/backend
    install -Dm 0755 lib/octovault/priority-backend /usr/libexec/octovault/priority-backend
    install -d /usr/lib/octovault
    install -m 0644 VERSION lib/octovault/*.sh lib/octovault/*.zsh lib/octovault/*.jq lib/octovault/close-apps.py /usr/lib/octovault/
    install -Dm 0644 data/io.vdm.octovault.policy /usr/share/polkit-1/actions/io.vdm.octovault.policy
    install -Dm 0644 data/io.vdm.OctoVault1.conf /usr/share/dbus-1/system.d/io.vdm.OctoVault1.conf
    install -Dm 0644 data/io.vdm.OctoVault1.service /usr/share/dbus-1/system-services/io.vdm.OctoVault1.service
    install -Dm 0644 systemd/octovault.service /etc/systemd/system/octovault.service
fi

step 'creating an administrator and two accounts without sudo privileges'
if [[ $mode == --disposable-system ]]; then [[ $(passwd -S root | awk '{print $2}') == L ]]; fi
admin_password=$(cat /proc/sys/kernel/random/uuid)
for user in "$administrator" "$ordinary" "$other"; do
    useradd --create-home --shell /bin/bash "$user"
    created_users+=("$user")
    user_password=$(cat /proc/sys/kernel/random/uuid)
    [[ $user != "$administrator" ]] || user_password=$admin_password
    printf '%s:%s\n' "$user" "$user_password" | chpasswd
    install -d -o "$user" -g "$user" -m 0700 "$work/$user"
    jq -cn --arg administrator "$admin_password" --arg self "$user_password" \
        '{administrator:$administrator,self:$self}' >"$work/$user/credentials.json"
    chown "$user:$user" "$work/$user/credentials.json"
    chmod 0600 "$work/$user/credentials.json"
    install -d -o "$user" -g "$user" -m 0700 "/home/$user/backups"
done
unset admin_password user_password
[[ " $(id -nG "$ordinary") " != *' sudo '* ]]
[[ " $(id -nG "$other") " != *' sudo '* ]]
# This administrator-owned site rule selects the fixture administrator. It does
# not authorize anything, disable a challenge, or replace polkit/PAM.
cat > /etc/polkit-1/rules.d/00-octovault-authorization-ci.rules <<RULE
polkit.addAdminRule(function(action, subject) {
    if (action.id.indexOf("io.vdm.octovault.") === 0) {
        return ["unix-user:$administrator"];
    }
});
RULE
chmod 0644 /etc/polkit-1/rules.d/00-octovault-authorization-ci.rules
# Root acts as the disposable login manager when starting the fixture. Register
# actual user-class sessions on logind's container seat; seatless service
# sessions are deliberately not considered local desktop sessions by polkit.
# Authentication itself still uses the distribution's unchanged polkit PAM
# stack and its real helper, not this session-registration stack.
cat > /etc/pam.d/octovault-authorization-ci <<'PAM'
account include common-account
session required pam_systemd.so class=user type=tty debug
PAM
chmod 0644 /etc/pam.d/octovault-authorization-ci
systemctl daemon-reload
systemctl restart polkit.service
systemctl reload dbus.service
systemctl start octovault.service
gdbus introspect --system --dest io.vdm.OctoVault1 --object-path /io/vdm/OctoVault1 >/dev/null
step 'checking the real service can drop privileges to an ordinary account'
daemon_pid=$(systemctl show octovault.service --property=MainPID --value)
[[ $(awk '/^Uid:/ {print $2 ":" $3}' "/proc/$daemon_pid/status") == 0:0 ]] || {
    printf 'The privileged service must run with real and effective UID 0.\n' >&2
    exit 1
}
for capability_field in CapPrm CapEff; do
    daemon_capabilities=$(awk -v field="$capability_field:" '$1 == field {print $2}' "/proc/$daemon_pid/status")
    if [[ ! $daemon_capabilities =~ ^[0-9a-f]{1,16}$ ]] || (( (16#$daemon_capabilities & 0x80) == 0 )); then
        printf 'The privileged service lacks CAP_SETUID in %s; it cannot run personal work as its owner.\n' "$capability_field" >&2
        exit 1
    fi
done
if [[ $mode == --installed-restore ]]; then
    # Test the package exactly as installed, including its systemd capability
    # bounding set, while leaving the distro's AppArmor and userns setup intact.
    for capability_field in CapPrm CapEff; do
        daemon_capabilities=$(awk -v field="$capability_field:" '$1 == field {print $2}' "/proc/$daemon_pid/status")
        (( (16#$daemon_capabilities & 0x200000) != 0 ))
    done
    # Only this supplementary group can create the alternate destination.
    usermod -a -G "$other" "$ordinary"
    install -d -m 0770 -o root -g "$other" "$work/group-recovery"
    start_client "$ordinary" guest
    # shellcheck source=tests/installed-personal-restore.sh
    source tests/installed-personal-restore.sh
    test_installed_personal_restore "$ordinary"
    exit 0
fi
step 'starting a real local user login session'
[[ $(loginctl show-seat seat0 --property=CanTTY --value) == no ]] || {
    printf 'This fixture requires the disposable runner\047s non-VT container seat.\n' >&2
    exit 2
}
start_client "$ordinary"
start_client "$other"
activate_client "$ordinary"

step 'showing permissions without prompting and refusing an unapproved operation'
query "$ordinary" '{"op":"access.status","params":{}}'
check '.response.ok and .response.data.available and .response.data.can_request_system and (.response.data.authorized|not) and .challenges == 0'
expect_locked_inventory "$ordinary"
query "$ordinary" "$(jq -cn --arg path "/home/$ordinary/backups" '{op:"destination.save",params:{name:"Unapproved",type:"local",path:$path}}')"
check '(.response.ok|not) and .challenges == 0'

step 'rejecting a wrong password through real PAM'
query "$ordinary" '{"test":"mode","value":"wrong"}'
query "$ordinary" '{"op":"access.unlock","params":{"scope":"system"}}'
check '(.response.ok|not) and .challenges >= 1 and .authentications == 0'

step 'handling authentication cancellation without granting access'
query "$ordinary" '{"test":"mode","value":"cancel"}'
query "$ordinary" '{"op":"access.unlock","params":{"scope":"system"}}'
check '(.response.ok|not) and .authentications == 0'
query "$ordinary" '{"op":"access.status","params":{}}'
check '(.response.data.authorized|not)'
expect_locked_inventory "$ordinary"

step 'keeping one administrator approval when a different login session locks during PAM'
query "$ordinary" '{"test":"mode","value":"wait"}'
prompts=$(jq -r .challenges <<< "$last")
query "$ordinary" '{"op":"access.unlock","params":{"scope":"system"}}'
check ".response.awaiting_approval and .challenges == ($prompts + 1) and .authentications == 0"
loginctl lock-session "${sessions[$other]}"
query "$other" '{"test":"set-locked","value":true}'
check '.response.ok'
query "$ordinary" '{"test":"approve-prompt"}'
check ".response.ok and .response.data.authorized and .response.data.scope == \"system\" and .challenges == ($prompts + 1) and .authentications == 1"
prompts=$(jq -r .challenges <<< "$last")
query "$other" '{"test":"set-locked","value":false}'
check '.response.ok'
# The missing fixture ID produces a distinctive worker result after successful
# authorization, without requiring a loop device in the Polkit/PAM job.
query "$ordinary" '{"op":"vault.open","params":{"id":"missing-integration-vault"}}'
check ".response.error.code == \"not_found\" and .challenges == $prompts and .authentications == 1"
query "$ordinary" "$(jq -cn --arg path "/home/$ordinary/backups" '{op:"destination.save",params:{name:"System authorized destination",type:"local",path:$path}}')"
check ".response.ok and .challenges == $prompts"
system_destination=$(jq -r .response.data.id <<< "$last")
query "$ordinary" "$(jq -cn --arg id "$system_destination" '{op:"destination.test",params:{id:$id}}')"
check ".response.ok and .challenges == $prompts"
query "$ordinary" '{"op":"destination.list","params":{}}'
check ".response.ok and (.response.data | map(.id) | index(\"$system_destination\") != null) and .challenges == $prompts"
[[ -f /var/lib/octovault/users/$(id -u "$ordinary")/destinations/$system_destination.json ]]
[[ ! -e /var/lib/octovault/users/$(id -u "$administrator")/destinations/$system_destination.json ]]

step 'authorizing an application launched by the real systemd user manager'
query "$ordinary" '{"test":"manager-cli","arguments":["--json","access","status"]}'
check ".response.ok and .response.data.available and .response.data.can_request_system and (.response.data.authorized|not) and .challenges == $prompts"
query "$ordinary" "$(jq -cn --arg path "/home/$ordinary/backups" '{test:"manager-cli",arguments:["--json","destination","save","--name","User manager application","--type","local","--path",$path]}')"
check ".response.ok and .challenges == ($prompts + 1)"
prompts=$(jq -r .challenges <<< "$last")

step 'requiring a fresh challenge for recovery disclosure'
query "$ordinary" '{"test":"mode","value":"cancel"}'
query "$ordinary" '{"op":"repository.recovery","params":{"id":"missing-integration-record"}}'
check "(.response.ok|not) and .challenges > $prompts"
query "$ordinary" '{"test":"mode","value":"approve"}'

step 'retaining caller isolation when another account knows a record identifier'
activate_client "$other"
query "$other" '{"op":"access.status","params":{}}'
check '(.response.data.authorized|not) and .challenges == 0'
query "$other" "$(jq -cn --arg id "$system_destination" '{op:"destination.test",params:{id:$id}}')"
check '(.response.ok|not) and .challenges == 0'

step 'granting personal access only after fresh administrator authentication'
activate_client "$ordinary"
query "$ordinary" '{"op":"access.unlock","params":{"scope":"system"}}'
check '.response.ok and .response.data.scope == "system"'
query "$ordinary" '{"op":"access.status","params":{}}'
prompts=$(jq -r .challenges <<< "$last")
query "$ordinary" "$(jq -cn --arg user "$other" '{op:"access.grant",params:{user:$user}}')"
check ".response.ok and .challenges > $prompts"
activate_client "$other"
query "$other" '{"test":"mode","value":"cancel"}'
query "$other" '{"op":"access.status","params":{}}'
check '.response.ok and .response.data.delegated_personal and (.response.data.authorized|not) and .challenges == 0'
query "$other" '{"op":"access.unlock","params":{"scope":"personal"}}'
check '(.response.ok|not) and .challenges > 0'
expect_locked_inventory "$other"
query "$other" '{"test":"mode","value":"approve"}'
query "$other" '{"op":"access.unlock","params":{"scope":"personal"}}'
check '.response.ok and .response.data.scope == "personal" and .response.data.authorized'
personal_prompts=$(jq -r .challenges <<< "$last")
query "$other" "$(jq -cn --arg path "/home/$other/backups" '{op:"destination.save",params:{name:"Personal destination",type:"local",path:$path}}')"
check ".response.ok and .challenges == $personal_prompts"
personal_destination=$(jq -r .response.data.id <<< "$last")
jq -e '.execution_scope == "personal"' "/var/lib/octovault/users/$(id -u "$other")/destinations/$personal_destination.json" >/dev/null
query "$other" "$(jq -cn --arg id "$system_destination" '{op:"destination.test",params:{id:$id}}')"
check "(.response.ok|not) and .challenges == $personal_prompts"
query "$other" '{"op":"access.grant","params":{"user":"root"}}'
check '(.response.ok|not)'

step 'keeping same-user system resources outside a personal authorization grant'
activate_client "$ordinary"
# Changing the administrator access policy revokes every existing grant,
# including the management client's own grant.
query "$ordinary" '{"op":"access.status","params":{}}'
check '(.response.data.authorized|not)'
query "$ordinary" '{"op":"access.unlock","params":{"scope":"system"}}'
check '.response.ok and .response.data.scope == "system"'
query "$ordinary" "$(jq -cn --arg user "$ordinary" '{op:"access.grant",params:{user:$user}}')"
check '.response.ok'
query "$ordinary" '{"op":"access.lock","params":{}}'
query "$ordinary" '{"op":"access.unlock","params":{"scope":"personal"}}'
check '.response.ok and .response.data.scope == "personal"'
query "$ordinary" "$(jq -cn --arg id "$system_destination" '{op:"destination.test",params:{id:$id}}')"
check '(.response.ok|not) and .response.error.code == "admin_required"'
query "$ordinary" "$(jq -cn --arg id "$system_destination" '{op:"destination.save",params:{id:$id,name:"Must not downgrade a system destination"}}')"
check '(.response.ok|not) and .response.error.code == "admin_required"'
jq -e '.execution_scope == "system" and .name == "System authorized destination"' "/var/lib/octovault/users/$(id -u "$ordinary")/destinations/$system_destination.json" >/dev/null
query "$ordinary" '{"op":"access.unlock","params":{"scope":"system"}}'
check '.response.ok and .response.data.scope == "system"'

step 'requiring the owner password to reveal a real personal repository recovery record'
activate_client "$other"
query "$other" '{"op":"access.status","params":{}}'
check '(.response.data.authorized|not) and .response.data.delegated_personal'
query "$other" '{"op":"access.unlock","params":{"scope":"personal"}}'
check '.response.ok and .response.data.scope == "personal"'
query "$other" "$(jq -cn --arg destination "$personal_destination" '{op:"repository.create",params:{name:"Personal integration repository",destination_id:$destination,path:"personal-repository"}}')"
check '.response.ok'
personal_repository=$(jq -r .response.data.id <<< "$last")
query "$other" '{"test":"mode","value":"cancel"}'
prompts=$(jq -r .challenges <<< "$last")
query "$other" "$(jq -cn --arg id "$personal_repository" '{op:"repository.recovery",params:{id:$id}}')"
check "(.response.ok|not) and .challenges > $prompts"
query "$other" '{"test":"mode","value":"approve"}'
previous_auth=$(jq -r .authentications <<< "$last")
query "$other" "$(jq -cn --arg id "$personal_repository" '{op:"repository.recovery",params:{id:$id}}')"
check ".response.ok and (.response.data.RESTIC_PASSWORD | length > 20) and .authentications == ($previous_auth + 1)"
# The synthetic repository secret stays in the private FIFO and shell variable;
# neither raw recovery output nor a password is printed in the CI log.
last='{}'
query "$other" '{"test":"mode","value":"cancel"}'

step 'opening a fresh personal CLI connection still requires application sign-in'
query "$other" '{"test":"mode","value":"approve"}'
prompts=$(jq -r .challenges <<< "$last")
query "$other" "$(jq -cn --arg path "/home/$other/backups" '{test:"cli",arguments:["--json","destination","save","--name","CLI personal destination","--type","local","--path",$path]}')"
check ".response.ok and .challenges == ($prompts + 1)"

step 'creating a genuine personal vault and writing a file before locking it'
vault_secret=$(cat /proc/sys/kernel/random/uuid)
query "$other" "$(jq -cn --arg dir "/home/$other" --arg password "$vault_secret" \
    '{op:"vault.create",params:{name:"Private.tomb",directory:$dir,size_gb:"0.05",swap_policy:"ignore",password:$password}}')"
check '.response.ok'
ticket_vault=$(jq -er .response.data.id <<< "$last")
query "$other" "$(jq -cn --arg id "$ticket_vault" --arg password "$vault_secret" '{op:"vault.open",params:{id:$id,password:$password}}')"
check '.response.ok'
ticket_mount=$(jq -er .response.data.mountpoint <<< "$last")
[[ $ticket_mount == "/home/$other/"* ]]
findmnt -rn --mountpoint "$ticket_mount" >/dev/null
printf 'Data inside a registered OctoVault tomb.\n' > "$work/expected-vault-file"
chmod 0644 "$work/expected-vault-file"
runuser -u "$other" -- cp "$work/expected-vault-file" "$ticket_mount/fixture"
query "$other" "$(jq -cn --arg id "$ticket_vault" '{op:"vault.close",params:{id:$id}}')"
check '.response.ok'
if findmnt -rn --mountpoint "$ticket_mount" >/dev/null; then exit 1; fi
[[ ! -e $ticket_mount/fixture ]]

# shellcheck source=tests/vault-fido-removal.sh
source tests/vault-fido-removal.sh
test_vault_fido_removal "$other" "$ticket_vault" "$ticket_mount"

step 'running a saved personal backup with the dashboard locked and an application PIN enrolled'
source_file="/home/$other/authorization-backup-input"
runuser -u "$other" -- touch "$source_file"
query "$other" "$(jq -cn --arg repo "$personal_repository" --arg source "$source_file" \
    '{op:"backup.save",params:{name:"Existing personal plan",repository_id:$repo,sources:[$source],trigger:"manual"}}')"
check '.response.ok'
plan=$(jq -er .response.data.id <<< "$last")
prompts=$(jq -er .challenges <<< "$last")
query "$other" '{"op":"access.configure","params":{"mode":"pin"}}'
check ".response.ok and .response.data.current_mode == \"admin\" and .challenges == ($prompts + 1)"
challenge=$(jq -er .response.data.challenge <<< "$last")
recovery=$(tr -d '-' </proc/sys/kernel/random/uuid)
pin=69517804
query "$other" "$(jq -cn --arg challenge "$challenge" --arg pin "$pin" --arg code "$recovery" \
    '{op:"access.configure-finish",params:{challenge:$challenge,new_pin:$pin,new_recovery_code:$code}}')"
check '.response.ok'
query "$other" '{"op":"access.status","params":{}}'
check '.response.data.app_mode == "pin" and (.response.data.authorized|not)'
expect_locked_inventory "$other"
for operation in repository.snapshots repository.restore-options repository.files repository.find repository.restore; do
    query "$other" "$(jq -cn --arg id "$personal_repository" --arg op "$operation" \
        '{op:$op,params:{id:$id}}')"
    check '(.response.ok|not) and (.response|has("data")|not)'
done
prompts=$(jq -er .challenges <<< "$last")
query "$other" "$(jq -cn --arg id "$plan" '{op:"task.backup",params:{id:$id}}')"
check ".response.ok and .response.data == {} and .challenges == $prompts"
query "$other" '{"op":"access.status","params":{}}'
check '(.response.data.authorized|not)'
query "$other" "$(jq -cn --arg id "$plan" '{op:"task.backup",params:{id:$id,sources:["/"]}}')"
check '(.response.ok|not)'
expect_locked_inventory "$other"

step 'mounting that vault through its single-use D-Bus ticket while the dashboard remains locked'
query "$other" "$(jq -cn --arg id "$ticket_vault" '{op:"task.prompt",params:{id:$id}}')"
check ".response.ok and (.response.data.ticket|length == 32) and .response.data.auth == \"passphrase\" and (.response.data|has(\"mountpoint\")|not) and .challenges == $prompts"
ticket=$(jq -er .response.data.ticket <<< "$last")
open_task=$(jq -cn --arg ticket "$ticket" --arg password "$vault_secret" '{op:"task.open",params:{ticket:$ticket,password:$password}}')
query "$other" "$open_task"
check ".response.ok and .response.data == {} and .challenges == $prompts"
findmnt -rn --mountpoint "$ticket_mount" >/dev/null
runuser -u "$other" -- cmp "$work/expected-vault-file" "$ticket_mount/fixture"
query "$other" "$open_task"
check '(.response.ok|not) and .response.error.code == "TASK_UNAVAILABLE"'
unset ticket open_task vault_secret
query "$other" '{"op":"access.status","params":{}}'
check '(.response.data.authorized|not) and .response.data.app_mode == "pin"'
expect_locked_inventory "$other"

step 'verifying both application credentials before revealing inventory'
query "$other" '{"op":"access.unlock","params":{"scope":"personal"}}'
check '.response.ok and .response.data.factor_required == "pin" and (.response.data.authorized|not)'
challenge=$(jq -er .response.data.challenge <<< "$last")
expect_locked_inventory "$other"
query "$other" "$(jq -cn --arg challenge "$challenge" --arg pin "$pin" '{op:"access.verify",params:{challenge:$challenge,pin:$pin}}')"
check '.response.ok and .response.data.authorized and .response.data.scope == "personal"'
query "$other" "$(jq -cn --arg id "$plan" '{op:"backup.history",params:{id:$id}}')"
check '.response.ok and .response.data[-1].status == "success"'

step 'requiring a new OctoVault PIN and administrator approval for each recovery disclosure'
reveal=$(jq -cn --arg id "$personal_repository" '{op:"repository.recovery",params:{id:$id}}')
for decision in cancel approve; do
    query "$other" "$(jq -cn --arg mode "$decision" '{test:"mode",value:$mode}')"
    prompts=$(jq -er .challenges <<< "$last")
    previous_auth=$(jq -er .authentications <<< "$last")
    query "$other" "$reveal"
    check '(.response.ok|not) and .response.error.code == "AUTH_ACTION_REQUIRED" and
        .response.data.action == "recovery" and .response.data.factor_required == "pin" and
        (.response.data|has("RESTIC_PASSWORD")|not)'
    check ".challenges == $prompts"
    challenge=$(jq -er .response.data.challenge <<< "$last")
    proof=$(printf '%s' "$pin" | jq -Rsc --arg challenge "$challenge" --argjson request "$reveal" \
        '$request + {action_proof:{challenge:$challenge,pin:.}}')
    query "$other" "$proof"
    if [[ $decision == cancel ]]; then
        check "(.response.ok|not) and .challenges > $prompts and .authentications == $previous_auth"
    else
        check ".response.ok and (.response.data.RESTIC_PASSWORD|length > 20) and .authentications == ($previous_auth + 1)"
    fi
    prompts=$(jq -er .challenges <<< "$last")
    # Even a cancelled operation consumes its proof and cannot prompt PAM twice.
    query "$other" "$proof"
    check "(.response.ok|not) and .challenges == $prompts"
    unset proof
done

query "$other" "$(jq -cn --arg id "$ticket_vault" '{op:"vault.close",params:{id:$id}}')"
check '.response.ok'
if findmnt -rn --mountpoint "$ticket_mount" >/dev/null; then exit 1; fi

step 'preserving the enrolled PIN for personal sign-in and honoring an explicit recovery override'
query "$other" '{"op":"access.configure","params":{"mode":"pin-only","preserve_factors":true,"actions":{"recovery":"none"}}}'
check '.response.ok and .response.data.current_mode == "pin" and .response.data.mode == "none"'
challenge=$(jq -er .response.data.challenge <<< "$last")
query "$other" "$(printf '%s' "$pin" | jq -Rsc --arg challenge "$challenge" \
    '{op:"access.configure-finish",params:{challenge:$challenge,old_pin:.}}')"
check '.response.ok'
prompts=$(jq -er .challenges <<< "$last")
query "$other" '{"op":"access.unlock","params":{"scope":"app"}}'
check ".response.ok and .response.data.factor_required == \"pin-only\" and .challenges == $prompts"
challenge=$(jq -er .response.data.challenge <<< "$last")
query "$other" "$(printf '%s' "$pin" | jq -Rsc --arg challenge "$challenge" \
    '{op:"access.verify",params:{challenge:$challenge,pin:.}}')"
check '.response.ok and .response.data.authorized and .response.data.scope == "personal" and
    .response.data.has_pin and .response.data.actions.recovery == "none"'
query "$other" "$reveal"
check ".response.ok and (.response.data.RESTIC_PASSWORD|length > 20) and .challenges == $prompts"

step 'recovering application access requires fresh administrator approval and the recovery code'
query "$other" '{"op":"access.lock","params":{}}'
query "$other" '{"test":"mode","value":"cancel"}'
query "$other" '{"op":"access.configure","params":{"mode":"none"}}'
check '(.response.ok|not)'
query "$other" '{"test":"mode","value":"approve"}'
query "$other" '{"op":"access.configure","params":{"mode":"none"}}'
check '.response.ok and .response.data.current_mode == "pin-only"'
challenge=$(jq -er .response.data.challenge <<< "$last")
query "$other" "$(jq -cn --arg challenge "$challenge" --arg code "$recovery" \
    '{op:"access.configure-finish",params:{challenge:$challenge,recovery_code:$code}}')"
check '.response.ok'
unset pin recovery challenge
prompts=$(jq -er .challenges <<< "$last")
query "$other" '{"op":"access.unlock","params":{"scope":"app"}}'
check ".response.data.authorized and .response.data.scope == \"personal\" and .challenges == $prompts"
check '.response.data.app_mode == "none" and (.response.data.has_pin|not) and .response.data.actions == {}'
query "$other" "$reveal"
check ".response.ok and (.response.data.RESTIC_PASSWORD|length > 20) and .challenges == $prompts"
unset reveal
query "$other" '{"op":"access.grant","params":{"user":"root"}}'
check '(.response.ok|not)'

step 'revoking an already open personal session immediately'
activate_client "$ordinary"
query "$ordinary" '{"op":"access.unlock","params":{"scope":"system"}}'
check '.response.ok and .response.data.scope == "system"'
query "$ordinary" "$(jq -cn --arg user "$other" '{op:"access.revoke",params:{user:$user}}')"
check '.response.ok'
activate_client "$other"
query "$other" '{"op":"access.status","params":{}}'
check '(.response.data.authorized|not) and (.response.data.delegated_personal|not)'
query "$other" "$(jq -cn --arg id "$personal_destination" '{op:"destination.test",params:{id:$id}}')"
check '(.response.ok|not)'

step 'dropping authorization when the client connection closes'
activate_client "$ordinary"
query "$ordinary" '{"op":"access.status","params":{}}'
check '(.response.data.authorized|not)'
query "$ordinary" '{"op":"access.unlock","params":{"scope":"system"}}'
check '.response.ok and .response.data.authorized'
query "$ordinary" "$(jq -cn --arg user "$ordinary" '{op:"access.revoke",params:{user:$user}}')"
check '.response.ok'
query "$ordinary" '{"op":"access.unlock","params":{"scope":"system"}}'
check '.response.ok and .response.data.authorized'
query "$ordinary" '{"test":"reconnect"}'
query "$ordinary" '{"op":"access.status","params":{}}'
check '(.response.data.authorized|not)'
query "$ordinary" '{"op":"access.unlock","params":{"scope":"system"}}'
check '.response.ok and .response.data.authorized'

step 'revoking access on the real desktop-session lock signal'
loginctl lock-session "${sessions[$ordinary]}"
query "$ordinary" '{"test":"set-locked","value":true}'
check '.response.ok'
query "$ordinary" '{"op":"access.status","params":{}}'
check '(.response.data.authorized|not)'
expect_locked_inventory "$ordinary"
query "$ordinary" '{"test":"set-locked","value":false}'
query "$ordinary" '{"op":"access.status","params":{}}'
check '(.response.data.authorized|not)'
prompts=$(jq -r .challenges <<< "$last")
query "$ordinary" '{"op":"vault.open","params":{"id":"missing-integration-vault"}}'
check "(.response.error.code | endswith(\".AuthorizationRequired\")) and .challenges == $prompts"

step 'rejecting an in-flight approval when the caller locks their own session'
query "$ordinary" '{"test":"mode","value":"wait"}'
query "$ordinary" '{"op":"access.unlock","params":{"scope":"system"}}'
check '.response.awaiting_approval'
loginctl lock-session "${sessions[$ordinary]}"
query "$ordinary" '{"test":"approve-prompt"}'
check '(.response.ok|not) and .response.error.code == "AUTH_REVOKED"'
query "$ordinary" '{"op":"access.status","params":{}}'
check '(.response.data.authorized|not)'

step 'expiring a real sixty-second grant without extending it through status polling'
query "$ordinary" '{"op":"access.unlock","params":{"scope":"system","duration_seconds":60}}'
check '.response.ok and .response.data.authorized'
deadline=$((SECONDS + 70))
while ((SECONDS < deadline)); do
    sleep 5
    query "$ordinary" '{"op":"access.status","params":{}}'
    if jq -e '.response.data.authorized == false' <<< "$last" >/dev/null; then break; fi
done
check '(.response.data.authorized|not)'

step 'keeping manual lock and service restart effective'
query "$ordinary" '{"op":"access.unlock","params":{"scope":"system"}}'
check '.response.ok'
query "$ordinary" '{"op":"access.lock","params":{}}'
check '.response.ok'
query "$ordinary" '{"op":"access.status","params":{}}'
check '(.response.data.authorized|not)'
query "$ordinary" '{"op":"access.unlock","params":{"scope":"system"}}'
check '.response.ok'
systemctl restart octovault.service
query "$ordinary" '{"op":"access.status","params":{}}'
check '(.response.data.authorized|not)'

step 'ending a real login session and checking a new login has no old authorization'
query "$ordinary" '{"op":"access.unlock","params":{"scope":"system"}}'
check '.response.ok'
loginctl terminate-session "${sessions[$ordinary]}"
stop_client "$ordinary"
start_client "$ordinary"
query "$ordinary" '{"op":"access.status","params":{}}'
check '(.response.data.authorized|not) and .challenges == 0'

step 'authenticating every headless operation without creating a reusable lease'
stop_client "$other"
start_client "$other" headless
query "$other" '{"op":"access.status","params":{}}'
check '.response.ok and (.response.data.available|not) and (.response.data.authorized|not) and .challenges == 0'
query "$other" '{"op":"access.unlock","params":{"scope":"system"}}'
check '(.response.ok|not) and .response.error.code == "AUTH_SESSION_UNAVAILABLE" and .challenges == 0'
query "$other" "$(jq -cn --arg path "/home/$other/backups" '{op:"destination.save",params:{name:"Headless first operation",type:"local",path:$path}}')"
check '.response.ok and .challenges == 1 and .authentications == 1'
query "$other" "$(jq -cn --arg path "/home/$other/backups" '{op:"destination.save",params:{name:"Headless second operation",type:"local",path:$path}}')"
check '.response.ok and .challenges == 2 and .authentications == 2'
query "$other" '{"op":"access.status","params":{}}'
check '.response.ok and (.response.data.authorized|not) and .challenges == 2'
printf 'Real Polkit/PAM authorization integration passed: locked root account, wrong password, cancellation, non-sudo administrator approval, repeated operations, caller and resource-scope isolation, delegated personal access, real personal repository and owner recovery authentication, CLI, revocation, reconnect, lock, expiry, service restart, logout and fresh headless authorization.\n'
