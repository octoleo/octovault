#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Exercise the real desktop generator without starting a user service.
set -euo pipefail
cd "$(dirname "$0")/.."
project=$PWD
generator=/usr/lib/systemd/user-generators/systemd-xdg-autostart-generator
if [[ ! -x $generator ]]; then
    generator=/lib/systemd/user-generators/systemd-xdg-autostart-generator
fi
if [[ ! -x $generator ]]; then
    if [[ ${CI:-} == true ]]; then
        printf 'The systemd XDG autostart generator is required in CI.\n' >&2
        exit 1
    fi
    printf 'skip - systemd XDG autostart generator is unavailable\n'
    exit 0
fi
[[ -x build/octovault-session ]] || {
    printf 'Build octovault-session before running the autostart test.\n' >&2
    exit 1
}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/config" "$work/system/autostart" "$work/data"
desktop="$work/system/autostart/io.vdm.OctoVault.Session.desktop"
cp data/io.vdm.OctoVault.Session.desktop "$desktop"

generate() {
    local output=$1
    mkdir -p "$output/normal" "$output/early" "$output/late"
    env PATH="$project/build:$PATH" XDG_CONFIG_HOME="$work/config" \
        XDG_CONFIG_DIRS="$work/system" XDG_DATA_HOME="$work/data" \
        XDG_DATA_DIRS="$work/data" XDG_CURRENT_DESKTOP=GNOME \
        "$generator" "$output/normal" "$output/early" "$output/late"
}

generate "$work/current"
mapfile -t services < <(find "$work/current" -type f -name '*.service' -print)
[[ ${#services[@]} == 1 ]] || {
    printf 'The shipped desktop entry did not generate exactly one session service.\n' >&2
    exit 1
}
grep -Eq '^ExecStart=.*octovault-session([[:space:]"]|$)' "${services[0]}"
! grep -q '^ExecCondition=' "${services[0]}"
link="$(dirname "${services[0]}")/xdg-desktop-autostart.target.wants/$(basename "${services[0]}")"
[[ -L $link && $(readlink -f "$link") == "${services[0]}" ]]
printf 'ok - desktop entry generates a session service wanted by XDG autostart\n'

# Reproduce the old packaging bug. Older generators suppress phased entries;
# newer versions generate them with a condition excluding GNOME instead.
printf 'X-GNOME-Autostart-Phase=Applications\n' >> "$desktop"
generate "$work/legacy"
mapfile -t legacy < <(find "$work/legacy" -type f -name '*.service' -print)
if [[ ${#legacy[@]} != 0 ]]; then
    [[ ${#legacy[@]} == 1 ]]
    grep -Eq '^ExecCondition=.*/systemd-xdg-autostart-condition "" "GNOME"$' "${legacy[0]}"
    condition="${generator%/user-generators/*}/systemd-xdg-autostart-condition"
    condition_rc=0
    env XDG_CURRENT_DESKTOP=GNOME "$condition" '' GNOME || condition_rc=$?
    [[ $condition_rc == 1 ]]
fi
printf 'ok - legacy GNOME phase reproduces blocked desktop autostart\n'
