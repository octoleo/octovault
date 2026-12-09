#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run as the dedicated test account in a private Xvfb and D-Bus session.
set -euo pipefail

fail() { printf '%s\n' "$*" >&2; exit 1; }
account=octovault-app-test
[[ ${OCTOVAULT_DISPOSABLE_TEST:-} == 1 && $(id -un) == "$account" && $UID != 0 ]] ||
    fail 'This test requires the disposable octovault-app-test account.'
[[ ${DISPLAY:-} =~ ^:[0-9]+(\.0)?$ && -n ${DBUS_SESSION_BUS_ADDRESS:-} &&
   -d ${XDG_RUNTIME_DIR:-} && -O $XDG_RUNTIME_DIR ]] ||
    fail 'This test requires the dedicated home, a private Xvfb display and a session bus.'
python3 - "$DISPLAY" <<'PY'
import os
import pathlib
import pwd
import sys

if pwd.getpwuid(os.getuid()).pw_dir != "/home/octovault-app-test":
    sys.exit("Unexpected home directory for the test account.")
display = sys.argv[1].split(".", 1)[0].encode()
for pid in pathlib.Path("/proc").glob("[0-9]*"):
    try:
        if pid.stat().st_uid == os.getuid() and (pid / "comm").read_text().strip() == "Xvfb":
            if display in (pid / "cmdline").read_bytes().split(b"\0")[1:]:
                break
    except (FileNotFoundError, ProcessLookupError):
        continue
else:
    sys.exit("The display must belong to this account's private Xvfb.")
PY

guard() { /usr/bin/python3 -I /usr/lib/octovault/close-apps.py "$@"; }
guard check firefox chrome chromium ptyxis || fail 'The disposable account must have no existing browser or terminal.'
export XAUTHORITY=${XAUTHORITY:-"$HOME/.Xauthority"}
fixture=$(mktemp -d)
cleanup() {
    local pid
    for pid in $(jobs -pr); do kill "$pid" 2>/dev/null || true; done
    rm -rf -- "$fixture"
}
trap cleanup EXIT
export HOME="$fixture/home" XDG_CONFIG_HOME="$fixture/config" XDG_DATA_HOME="$fixture/data"
export XDG_CACHE_HOME="$fixture/cache" XDG_STATE_HOME="$fixture/state"
export GTK_A11Y=none GSK_RENDERER=cairo GDK_BACKEND=x11 GSETTINGS_BACKEND=memory
export MOZ_ENABLE_WAYLAND=0 MOZ_CRASHREPORTER_DISABLE=1
mkdir -p "$HOME" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$XDG_CACHE_HOME" "$XDG_STATE_HOME"

expect_running() {
    local app=$1 rc=0
    guard check "$app" || rc=$?
    [[ $rc == 1 ]] || fail "The close guard did not identify the real $app application."
}
wait_for_exit() {
    local pid=$1
    for ((i=0; i<15; i++)); do kill -0 "$pid" 2>/dev/null || return 0; sleep 1; done
    fail 'The application survived the successful close guard.'
}

# Some isolated package-test containers install systemd-run without a user
# service manager. Exercise Ptyxis's supported direct-shell path in that case.
terminal_path=$PATH
if command -v systemd-run >/dev/null && ! systemctl --user show-environment >/dev/null 2>&1; then
    terminal_path="$fixture/terminal-bin"
    mkdir "$terminal_path"
    for tool in bash sh env cat id uname readlink; do ln -s "$(command -v "$tool")" "$terminal_path/$tool"; done
fi

{
    printf 'HISTFILE=%q\n' "$HOME/terminal.history"
    printf 'HISTSIZE=50\nHISTFILESIZE=50\nset -o history\n'
    printf 'HISTCONTROL=\nHISTIGNORE=\n'
    printf -v prompt_command 'echo ready >> %q' "$fixture/bash-prompts"
    printf 'PROMPT_COMMAND=%q\n' "$prompt_command"
} > "$fixture/bashrc"
/usr/bin/env PATH="$terminal_path" /usr/bin/ptyxis --standalone --new-window --title OctoVaultTerminalTest \
    -- /bin/bash --rcfile "$fixture/bashrc" -i >"$fixture/ptyxis.log" 2>&1 &
terminal_pid=$!
terminal_window=''
for ((i=0; i<60; i++)); do
    if [[ -s $fixture/bash-prompts ]] &&
       terminal_window=$(xdotool search --onlyvisible --name '^OctoVaultTerminalTest$' 2>/dev/null); then break; fi
    kill -0 "$terminal_pid" 2>/dev/null || break
    sleep 1
done
[[ -n $terminal_window ]] ||
    { cat "$fixture/ptyxis.log" >&2; fail 'Ptyxis did not display the interactive Bash prompt.'; }
printf -v terminal_command 'echo octovault-persisted-history > %q' "$fixture/command-result"
xdotool windowfocus --sync "$terminal_window"
xdotool type --clearmodifiers "$terminal_command"
xdotool key --clearmodifiers Return
for ((i=0; i<30; i++)); do
    if [[ -s $fixture/command-result ]] && [[ $(wc -l < "$fixture/bash-prompts") -ge 2 ]]; then break; fi
    sleep 1
done
[[ -s $fixture/command-result && $(wc -l < "$fixture/bash-prompts") -ge 2 && ! -s $HOME/terminal.history ]] ||
    fail 'Bash did not complete the typed command and return to its prompt with history in memory.'
expect_running ptyxis
guard prepare ptyxis || fail 'The close guard could not close Ptyxis.'
wait_for_exit "$terminal_pid"
wait "$terminal_pid" || true  # Ptyxis may return 143 after its shell flushes.
guard check ptyxis
grep -Fxq "$terminal_command" "$HOME/terminal.history" ||
    fail 'The Bash history entry was missing after closing Ptyxis.'
echo 'Ptyxis closed and its Bash history was saved.'

chromium_profile="$fixture/chromium-profile"
chromium_page="$HOME/chromium-test.html"
mkdir -m 0700 "$chromium_profile" "$chromium_profile/Default"
printf '{"session":{"restore_on_startup":1}}\n' > "$chromium_profile/Default/Preferences"
printf '<title>OctoVaultChromiumCloseTest</title>\n' > "$chromium_page"

# Firefox can leave its legacy WM_NAME at "Mozilla Firefox" even after the tab
# renders. The browser publishes the UTF-8 tab title in _NET_WM_NAME.
visible_browser_tab() {
    local pid=$1 marker=$2 xid title
    while IFS= read -r xid; do
        title=$(xprop -id "$xid" _NET_WM_NAME 2>/dev/null) || continue
        if [[ $title == *"$marker"* ]]; then
            printf '%s\n' "$xid"
            return 0
        fi
    done < <(xdotool search --onlyvisible --pid "$pid" 2>/dev/null)
    return 1
}

# On the second launch, the saved session must supply the URL.
open_chromium() {
    local deadline=$((SECONDS + 120))
    /usr/lib/chromium/chromium --user-data-dir="$chromium_profile" --ozone-platform=x11 \
        --disable-background-networking --disable-component-update --disable-gpu \
        --no-first-run --no-default-browser-check "$@" >> "$fixture/chromium.log" 2>&1 &
    chromium_pid=$!
    while kill -0 "$chromium_pid" 2>/dev/null && ((SECONDS < deadline)); do
        if chromium_window=$(visible_browser_tab "$chromium_pid" OctoVaultChromiumCloseTest); then
            return
        fi
        sleep 1
    done
    cat "$fixture/chromium.log" >&2
    fail 'Chromium did not display the expected page.'
}

close_chromium() {
    expect_running chromium
    guard prepare chromium || fail 'The close guard could not confirm Chromium shutdown.'
    wait_for_exit "$chromium_pid"
    wait "$chromium_pid" || fail 'Chromium did not exit normally.'
    guard check chromium
}
assert_chromium_tab() {
    local visible
    kill -0 "$chromium_pid" 2>/dev/null || fail 'An unselected Chromium process exited.'
    expect_running chromium
    visible=$(visible_browser_tab "$chromium_pid" OctoVaultChromiumCloseTest) ||
        fail 'The test tab disappeared from the unselected Chromium browser.'
    [[ $visible == "$chromium_window" ]] ||
        fail 'The unselected Chromium browser lost its original window or test tab.'
}

open_chromium "file://$chromium_page"

profile="$HOME/firefox-profile"
mkdir "$profile"
printf '<html><title>OctoVaultFirefoxCloseTest</title><body>Window close check</body></html>\n' > "$HOME/page.html"
cat > "$profile/user.js" <<'PREFS'
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("browser.aboutwelcome.enabled", false);
user_pref("datareporting.policy.dataSubmissionPolicyBypassNotification", true);
user_pref("browser.startup.firstrunSkipsHomepage", true);
user_pref("browser.startup.homepage_override.mstone", "ignore");
user_pref("browser.tabs.warnOnClose", false);
PREFS
firefox_url="file://$HOME/page.html"
printf 'user_pref("browser.startup.page", 1);\nuser_pref("browser.startup.homepage", "%s");\n' "$firefox_url" >> "$profile/user.js"
firefox-esr --no-remote --profile "$profile" --new-window "$firefox_url" > "$fixture/firefox.log" 2>&1 &
browser_pid=$!
window=''
for ((i=0; i<120; i++)); do
    window=$(visible_browser_tab "$browser_pid" OctoVaultFirefoxCloseTest) && break
    kill -0 "$browser_pid" 2>/dev/null || break
    sleep 1
done
if [[ -z $window ]]; then
    {
        echo 'Firefox version and final process state on the disposable desktop:'
        firefox-esr --version || true
        ps -u "$UID" -o pid,ppid,state,etimes,comm --forest || true
        echo 'Mapped X11 windows on the private test display:'
        while IFS= read -r xid; do
            xprop -id "$xid" WM_CLASS WM_NAME _NET_WM_NAME _NET_WM_PID || true
        done < <(xdotool search --onlyvisible --name '.+' 2>/dev/null || true)
        echo 'Files created in the disposable Firefox profile:'
        find "$profile" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort
        echo 'Firefox process output:'
        cat "$fixture/firefox.log"
    } >&2
    fail 'Firefox did not render the test page.'
fi
expect_running firefox
assert_chromium_tab
guard check chrome || fail 'Google Chrome was reported running when Firefox and Chromium were open.'
guard prepare chrome || fail 'Checking Google Chrome closure failed.'
expect_running firefox
assert_chromium_tab

guard prepare firefox || fail 'The close guard could not confirm Firefox shutdown.'
wait_for_exit "$browser_pid"
wait "$browser_pid" || fail 'Firefox did not exit normally.'
guard check firefox
assert_chromium_tab
python3 - "$profile/sessionCheckpoints.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    checkpoints = json.load(stream)
for checkpoint in ("quit-application", "sessionstore-final-state-write-complete", "profile-before-change"):
    if checkpoints.get(checkpoint) is not True:
        sys.exit(f"Firefox did not complete {checkpoint}.")
PY
echo 'Firefox closed and saved its profile while Chromium kept its original process and rendered tab.'

guard check chrome || fail 'Chromium alone was matched as Google Chrome.'
guard prepare chrome || fail 'The Google Chrome close guard failed with only Chromium open.'
assert_chromium_tab

close_chromium
python3 - "$chromium_profile/Default" "$chromium_page" <<'PY'
import json
from pathlib import Path
import sqlite3
import sys

profile, page = map(Path, sys.argv[1:])
with (profile / "Preferences").open(encoding="utf-8") as stream:
    if json.load(stream)["profile"]["exit_type"] != "Normal":
        sys.exit("Chromium did not record a normal shutdown.")
with sqlite3.connect((profile / "History").as_uri() + "?mode=ro", uri=True) as history:
    if history.execute("PRAGMA quick_check").fetchone() != ("ok",):
        sys.exit("Chromium's persisted history failed its database integrity check.")
    if not history.execute("SELECT 1 FROM urls WHERE url = ?", (page.as_uri(),)).fetchone():
        sys.exit("Chromium did not persist the visited test page.")
PY
open_chromium
close_chromium
echo 'Chromium recorded a normal shutdown, kept its history and restored the open tab on relaunch.'
