#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Install two real packages on a disposable native Ubuntu Actions VM.
set -euo pipefail
export LC_ALL=C
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && $EUID != 0 ]] || {
    echo 'Run this upgrade test as the ordinary user on a disposable GitHub-hosted VM.' >&2
    exit 2
}
[[ $# == 1 && ( $1 == --feed || $1 == --artifact ) ]] || exit 2
mode=$1
# shellcheck source=/dev/null
. /etc/os-release
[[ $ID == ubuntu && $(dpkg --print-architecture) == amd64 ]]
case "$VERSION_ID" in 24.04|26.04) ;; *) exit 2 ;; esac
version=$(cat VERSION)
work=$(mktemp -d "$HOME/octovault-upgrade.XXXXXXXX")
sudo apt-get update --error-on=any
prior=''
if [[ $mode == --feed ]]; then
    registry="${VDM_PACKAGES_URL%/}/api/packages/${GITHUB_REPOSITORY_OWNER,,}/debian"
    apt-cache policy octovault
    test "$(apt-cache policy octovault | awk '/Candidate:/ {print $2}')" = "$version"
    apt-cache madison octovault > "$work/versions"
    mapfile -t versions < <(awk -v uri="$registry" -v suite="$VERSION_CODENAME/main" '$5 == uri && $6 == suite {print $3}' "$work/versions")
    printf '%s\n' "${versions[@]}" | grep -Fx "$version"
    for candidate in "${versions[@]}"; do
        if dpkg --compare-versions "$candidate" lt "$version" &&
           { [[ -z $prior ]] || dpkg --compare-versions "$candidate" gt "$prior"; }; then
            prior=$candidate
        fi
    done
    # A client selects its own suite and downloads the exact attested bytes.
    uri=$(apt-get --print-uris download "octovault=$version" | cut -d"'" -f2)
    [[ $uri == "$registry/"* ]]
    (cd "$work" && apt-get download "octovault=$version" && sha256sum -- *_amd64.deb > downloaded.sha256)
    test "$(cut -d' ' -f1 "$work/downloaded.sha256")" = "$VERIFIED_SHA256"
    sudo apt-get install -y octovault
    test "$(octovault --version)" = "OctoVault $version"
    sudo apt-get remove -y octovault
fi
if [[ -n $prior ]]; then
    sudo apt-get install -y "octovault=$prior"
else
    # Exercise upgrades from the previous stable release, including its existing vault records.
    prior=1.5.6
    case "$VERSION_ID" in
        24.04) hash=d6fc8d0810397bd23e8f7ef392e31b2ac97885c2abcbd0ace67820fe2e83b949 ;;
        26.04) hash=d1a0853fc7eefecfc8fcb0a22b19b7cf180b8f1c4f8ace3ae0401336df6e52d1 ;;
    esac
    asset="octovault_${prior}_ubuntu${VERSION_ID}_amd64.deb"
    curl --fail --silent --show-error --location --retry 3 --proto '=https' --proto-redir '=https' \
        "https://github.com/octoleo/octovault/releases/download/v$prior/$asset" -o "$work/$asset"
    printf '%s  %s\n' "$hash" "$work/$asset" | sha256sum --check
    sudo apt-get install -y "$work/$asset"
fi
dpkg --compare-versions "$prior" lt "$version"
test "$(octovault --version)" = "OctoVault $prior"

# Invoke the packaged worker for this ordinary account. Its records and
# encrypted repository credentials must remain usable across the upgrade.
request() {
    jq -cn --arg op "$1" --argjson params "$2" '{op:$op,params:$params}' |
        sudo /usr/libexec/octovault/backend "$(id -u)" | jq -ec 'if .ok then .data else error(.error.message) end'
}
sudo modprobe dm_mod
sudo modprobe loop
sudo swapoff -a
sudo systemctl start octovault.service
mkdir "$work/backups"
vault=$(request vault.create "$(jq -cn --arg dir "$work" '{name:"Upgrade.tomb",directory:$dir,size_gb:"0.05",password:"Disposable-CI-passphrase",close_on:["sleep","screen-lock"],prompt_after_resume:true,prompt_after_unlock:true}')")
container=$(jq -er .file <<<"$vault")
open=$(jq -c '{id,password:"Disposable-CI-passphrase"}' <<<"$vault")
close=$(jq -c '{id}' <<<"$vault")
mountpoint=$(request vault.open "$open" | jq -er .mountpoint)
printf 'OctoVault upgrade recovery test\n' > "$mountpoint/record"
cp "$mountpoint/record" "$work/before-upgrade"
mountpoint -q "$mountpoint"
destination=$(request destination.save "$(jq -cn --arg path "$work/backups" '{name:"Upgrade",type:"local",path:$path}')" | jq -er .id)
repository=$(request repository.create "$(jq -cn --arg dest "$destination" '{name:"Upgrade",destination_id:$dest,path:"repository"}')" | jq -er .id)
plan=$(request backup.save "$(jq -cn --arg repo "$repository" --arg path "$work/before-upgrade" '{name:"Upgrade",repository_id:$repo,sources:[$path],trigger:"manual"}')" | jq -ec '{id}')
request backup.run "$plan" | jq -e '.status == "success"'

if [[ $mode == --feed ]]; then
    sudo apt-get install -y --only-upgrade octovault
else
    (cd packages && sha256sum --check "SHA256SUMS-ubuntu$VERSION_ID")
    sudo apt-get install -y "$PWD/packages/octovault_${version}_ubuntu${VERSION_ID}_amd64.deb"
fi
test "$(octovault --version)" = "OctoVault $version"
systemctl is-active --quiet octovault.service
test -f /usr/share/applications/io.vdm.OctoVault.desktop
# The upgrade must not masquerade as logout. Exercise the installed
# pre-sleep service without putting the Actions runner to sleep.
test -f /run/octovault-reboot-required
mountpoint -q "$mountpoint"
cmp "$work/before-upgrade" "$mountpoint/record"
sudo systemctl start octovault-sleep.service
if mountpoint -q "$mountpoint"; then echo 'The upgraded vault is still mounted.' >&2; exit 1; fi
devices=$(sudo losetup -j "$container")
test -z "$devices"
request vault.get "$close" | jq -e '.status == "closed" and .open_on == "login" and
    .close_on == ["sleep","screen-lock"] and (has("prompt_after_resume") or has("prompt_after_unlock") | not)'
sudo systemctl start octovault-sleep.service
# Exercise the packaged workers invoked by operation-only requests, using the
# unchanged records created by the old package. The real PAM integration
# separately exercises how the daemon issues and verifies these requests.
task_request() {
    local op=$1 collection=$2 params=$3 id digest
    id=$(jq -er .id <<<"$params")
    digest=$(sudo sha256sum "/var/lib/octovault/users/$(id -u)/$collection/$id.json")
    request "$op" "$(jq -c --arg sha "${digest%% *}" '. + {task_record_sha256:$sha}' <<<"$params")"
}
task_request task.backup-run plans "$plan" | jq -e '.status == "success"'
mountpoint=$(task_request task.vault-open vaults "$open" | jq -er .mountpoint)
cmp "$work/before-upgrade" "$mountpoint/record"
request vault.close "$close" >/dev/null
request repository.restore "$(jq -cn --arg id "$repository" --arg target "$work/restored" \
    '{id:$id,target:$target,restore_scope:"entire",snapshot:"latest",overwrite:"never"}')" >/dev/null
# The system-scope worker creates private, root-owned restore directories.
# Verify the restored file as that worker and check its original ownership and mode.
restored="$work/restored$work/before-upgrade"
sudo cmp "$work/before-upgrade" "$restored"
test "$(stat -c '%u:%g:%a' "$work/before-upgrade")" = "$(sudo stat -c '%u:%g:%a' "$restored")"
printf 'Ubuntu %s amd64: OctoVault %s upgraded to %s (%s); service, vault access and backup restore passed.\n' \
    "$VERSION_ID" "$prior" "$version" "${mode#--}" >> "$GITHUB_STEP_SUMMARY"
