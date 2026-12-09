#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Process trees and timings are isolated. The only real signal goes to the
# disposable processes started by this test.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=lib/octovault/vault.sh
source lib/octovault/vault.sh
[[ -z $(ov_vault_close_app_selection '{}') ]]
[[ $(ov_vault_close_app_selection '{"close_apps":["browsers","terminals"]}') == 'firefox chrome chromium ptyxis' ]]
[[ $(ov_vault_close_app_selection '{"close_apps":["terminals","ptyxis","firefox"]}') == 'firefox ptyxis' ]]
[[ $(ov_vault_close_app_selection '{"close_apps":["chrome","browsers","chromium"]}') == 'firefox chrome chromium' ]]
for app in firefox chrome chromium ptyxis; do
    [[ $(ov_vault_close_app_selection "{\"close_apps\":[\"$app\"]}") == "$app" ]]
done
for invalid in null false '"browsers"' '["all"]' '["terminals","terminals"]'; do
    if ov_vault_close_app_selection "{\"close_apps\":$invalid}" >/dev/null; then exit 1; fi
done
ov_vault_app_guard() { printf '%s\n' "$@" >&2; return 0; }
ov_progress() { :; }
[[ -z $(ov_vault_prepare_close_apps '{}' 2>&1) ]]
[[ $(ov_vault_prepare_close_apps '{"close_apps":["terminals","browsers"]}' 2>&1) == $'prepare\nfirefox\nchrome\nchromium\nptyxis' ]]
[[ $(ov_vault_check_close_apps '{"close_apps":["browsers"]}' 2>&1) == $'check\nfirefox\nchrome\nchromium' ]]

/usr/bin/python3 -I - <<'PY'
import io
import json
import os
import runpy
import signal
import subprocess
import tempfile
import shutil
from contextlib import ExitStack
from dataclasses import replace
from unittest.mock import Mock, patch
from pathlib import Path


guard = runpy.run_path("lib/octovault/close-apps.py")
Process = guard["Process"]
terminal = Process(100, 1, 1000, "ptyxis")
shell = Process(101, 100, 1010, "bash")
firefox = Process(102, 1, 1020, "firefox")
agent = Process(103, 100, 1030, "ptyxis-agent")
editor = Process(104, 101, 1040, "editor")


def exercise(states, group="terminals", previous=(), timeout=4, settle=2, verify=False):
    tick = 0
    signalled = []

    def scan():
        return {p.pid: p for p in states[min(tick, len(states) - 1)]}

    def sleep(seconds):
        nonlocal tick
        tick += seconds
        assert tick <= timeout + settle + 1

    survivors = guard["wait_until_closed"](
        guard["GROUPS"][group], previous=previous, scan=scan,
        send=None if verify else signalled.append, now=lambda: tick, pause=sleep,
        timeout=timeout, settle=settle
    )
    return survivors, signalled, tick


# A real package executable or the running Flatpak's app ID identifies a
# binary named "chrome". Launcher-looking text in a home path is insufficient.
with tempfile.TemporaryDirectory() as work:
    root = Path(work) / "root"
    root.mkdir()
    directory = os.open(work, os.O_RDONLY | os.O_DIRECTORY)
    try:
        classify = lambda path: guard["executable_name"](path, directory)
        for path in ("/opt/google/chrome/chrome", "/opt/google/chrome-beta/chrome",
                     "/opt/google/chrome-unstable/chrome (deleted)"):
            assert classify(path) == "google-chrome"
        for path in ("/usr/lib/chromium/chrome", "/usr/lib64/chromium-browser/chrome",
                     "/snap/chromium/3010/usr/lib/chromium-browser/chrome",
                     "/var/lib/snapd/snap/chromium/3020/usr/lib/chromium-browser/chrome"):
            assert classify(path) == "chromium"
        assert classify("/home/test/opt/google/chrome/chrome") == guard["UNIDENTIFIED_CHROME"]
        for app, name in (("org.chromium.Chromium", "chromium"), ("com.google.Chrome", "google-chrome"),
                          ("other.app", guard["UNIDENTIFIED_CHROME"])):
            (root / ".flatpak-info").write_text("[Application]\nname=" + app + "\n[Instance]\n")
            assert classify("/app/extra/chrome") == name
    finally:
        os.close(directory)

chrome = replace(firefox, executable="google-chrome", pid=110, started=1100)
chromium = replace(firefox, executable="chromium", pid=111, started=1110)
for selected, target, other in (("firefox", firefox, chrome), ("chrome", chrome, chromium),
                                ("chromium", chromium, chrome), ("ptyxis", terminal, firefox)):
    # Launching a separate, unselected browser must not adopt its renderer,
    # background jobs or shutdown evidence when the selected app exits.
    other = replace(other, parent=target.pid)
    other_child = replace(editor, parent=other.pid)
    survivors, sent, _ = exercise([[target, other, other_child], [other, other_child]], group=selected)
    assert not survivors and sent == [target]
    # A previously tracked helper may itself exec or move beneath that browser.
    assert exercise([[other, other_child]], group=selected, previous=[other_child.identity],
                    verify=True)[0] == set()
    with patch.dict(guard["main"].__globals__, snapshot=lambda _names: {other.pid: other}):
        assert guard["main"](["check", selected]) == 0

# Selecting both products must independently request and verify both even if
# one happened to start the other.
nested = replace(chromium, parent=chrome.pid)
assert exercise([[chrome, nested], []], group="browsers")[1] == [chrome, nested]

with ExitStack() as resources:
    for selected, other in (("firefox", chrome), ("chrome", chromium), ("chromium", chrome)):
        requests = guard["ExitRequests"](resources, guard["GROUPS"][selected])
        with patch.dict(requests.request.__globals__, browser_profiles=Mock(side_effect=AssertionError)):
            requests.request(other)
            assert requests.status(set()) == 0
    unknown = replace(chrome, executable=guard["UNIDENTIFIED_CHROME"], catches_int=True)
    for selected in ("chrome", "chromium", "browsers"):
        requests = guard["ExitRequests"](resources, guard["GROUPS"][selected])
        with patch.dict(requests.request.__globals__, request_exit=Mock(side_effect=AssertionError)):
            requests.request(unknown)
            assert requests.status({unknown.identity}) == 3
            assert requests.status(set()) == 4

# Shell and editor must finish even after the terminal parent exits. Never
# send TERM to these children. An unrelated browser remains open.
survivors, signalled, time = exercise([
    [terminal, agent, shell, editor, firefox],
    [replace(shell, parent=1), editor, firefox],
    [replace(editor, parent=1), firefox],
    [firefox],
])
assert not survivors and signalled == [terminal] and time == 5
assert exercise([[terminal, shell, replace(agent, parent=shell.pid)], []])[1] == [terminal]

# A restarted matching process during quiet verification aborts without a
# second signal. A terminal that never quits remains protected on timeout.
assert exercise([[terminal], [], [terminal]])[:2] == ({terminal.identity}, [terminal])
assert exercise([[terminal]]) == ({terminal.identity}, [terminal], 4)
assert exercise([[firefox]], group="browsers")[:2] == ({firefox.identity}, [firefox])

# An orphaned shell from pass one remains a blocker, but after the shell
# exits a recycled PID is a different identity and can run unrelated work.
orphan = replace(shell, parent=1)
assert exercise([[orphan]], previous=[shell.identity], verify=True) == ({shell.identity}, [], 4)
recycled = replace(orphan, started=5000)
assert exercise([[orphan], [recycled]], previous=[shell.identity], verify=True) == (set(), [], 3)

# A detached content process stays protected; it must never receive TERM or a
# native desktop quit of its own after the main browser exits.
renderer = replace(firefox, pid=105, started=1050, primary=False)
assert exercise([[firefox, renderer], [renderer]], group="browsers")[:2] == ({renderer.identity}, [firefox])

# Native delivery alone cannot authorize detach. Stale, incomplete and
# malformed checkpoints do not establish that this Firefox session saved.
with tempfile.TemporaryDirectory() as work, ExitStack() as resources:
    path = Path(work)
    checkpoints = path / "sessionCheckpoints.json"
    good = {key: True for key in guard["FIREFOX_CHECKPOINTS"]}
    checkpoints.write_text(json.dumps(good))
    try:
        guard["Profile"](resources, path, True)
    except ValueError:
        pass
    else:
        raise AssertionError("stale completed session accepted")
    checkpoints.write_text('{"sessionstore-windows-restored":true}')
    profile = guard["Profile"](resources, path, True)
    assert not profile.clean()
    checkpoints.write_text('{"quit-application":true}')
    assert not profile.clean()
    checkpoints.write_text('[]')
    assert not profile.clean()
    checkpoints.write_text(json.dumps(good))
    assert profile.clean()

    prefs = path / "Preferences"
    prefs.write_text('{"profile":{"exit_type":"Crashed"}}')
    chrome_profile = guard["Profile"](resources, path, False)
    assert not chrome_profile.clean()
    prefs.write_text('{"profile":{"exit_type":"SessionEnded"}}')
    assert not chrome_profile.clean()
    prefs.write_text('{"profile":{"exit_type":"Normal"}}')
    assert chrome_profile.clean()

# A second active profile must be verified even when its database is idle.
# The active list cannot redirect verification to an arbitrary directory.
with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    state = root / "Local State"
    state.write_text(json.dumps({"profile": {"last_active_profiles": ["Profile 1", "Default"]}}))
    assert guard["chromium_profile_directories"]({root / "Default"}) == {root / "Default", root / "Profile 1"}
    state.write_text(json.dumps({"profile": {"last_active_profiles": ["../old"]}}))
    try:
        guard["chromium_profile_directories"]({root / "Default"})
    except ValueError:
        pass
    else:
        raise AssertionError("invalid active profile accepted")

# Old ESR and native Wayland: leave the browser running if there is no
# native request. An owner-initiated clean quit within the same grace period
# is accepted; a disappearing process with missing/unclean proof blocks.
with ExitStack() as resources:
    requests = guard["ExitRequests"](resources, guard["ALL_NAMES"])
    profile = Mock()
    profile.clean.return_value = False
    native = Mock(return_value=False)
    send = Mock()
    with patch.dict(requests.request.__globals__, browser_profiles=lambda *args: [profile],
                    firefox_window_quit=native, request_exit=send):
        requests.request(replace(firefox, catches_int=True))
        native.assert_called_once()
        send.assert_not_called()
        assert requests.status({firefox.identity}) == 3
        assert requests.status(set()) == 4
        profile.clean.return_value = True
        assert requests.status(set()) == 0
        assert requests.status({terminal.identity}) == 1
        chrome = replace(firefox, executable="chromium", catches_int=False)
        requests.request(chrome)
        send.assert_not_called()
        requests.request(replace(chrome, catches_int=True))
        send.assert_called_once()
    with patch.dict(requests.request.__globals__, browser_profiles=lambda *args: [],
                    firefox_window_quit=native, request_exit=send):
        requests = guard["ExitRequests"](resources, guard["ALL_NAMES"])
        assert requests.request(firefox) is False
        native.assert_called_once()
        send.assert_called_once()
        assert requests.status(set()) == 4

# A browser launched under a selected terminal is still a terminal descendant.
# Selecting terminals alone must never request or diagnose a separate browser quit.
with ExitStack() as resources:
    terminal_only = guard["ExitRequests"](resources, guard["GROUPS"]["ptyxis"])
    with patch.dict(terminal_only.scan.__globals__, snapshot=lambda _names: {firefox.pid: firefox}):
        terminal_only.scan()
        assert terminal_only.status({firefox.identity}) == 1

# Never allow a PID list alone to clear an unverified browser on the batch
# retry. Verified older children may disappear; a new browser root must then
# get its own future preparation, even when it vanishes during the recheck.
def recheck(state, processes, group="browsers"):
    def wait(_names, *, previous, scan, timeout):
        assert list(previous) == [shell.identity] and timeout == 5
        scan()
        return set()

    with patch("sys.stdin", io.StringIO(json.dumps(state))), patch.dict(
        guard["main"].__globals__, wait_until_closed=wait,
        snapshot=lambda _names: {p.pid: p for p in processes}
    ):
        return guard["main"](["recheck", group])


assert recheck([shell.identity], []) == 4
verified = {"browser_profiles_verified": True, "survivors": [shell.identity]}
assert recheck(verified, []) == 0
assert recheck(verified, [firefox]) == 3
ff_state = {**verified, "applications": ["firefox"]}
assert recheck(ff_state, [chromium], "firefox") == 0
assert recheck(ff_state, [firefox], "firefox") == 3
assert recheck(ff_state, [], "chrome") == 2
assert recheck(verified, [], "chromium") == 2


# Use a real pidfd only against our fixture and reject a stale process identity.
with tempfile.TemporaryDirectory() as work:
    executable = Path(work) / "ptyxis"
    shutil.copy("/usr/bin/sleep", executable)
    child = subprocess.Popen([executable, "30"])
    try:
        selected = guard["inspect_process"](child.pid, os.getuid())
        assert selected.executable == "ptyxis"
        assert guard["inspect_process"](child.pid, os.getuid() + 1) is None
        guard["request_exit"](replace(selected, started=selected.started + 1))
        assert child.poll() is None
        guard["request_exit"](selected)
        assert child.wait(timeout=3) == -signal.SIGTERM
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
# The guarded signal primitive must reject Firefox even if called directly,
# and Chromium without its shutdown handler. Keep each fixture independent.
with tempfile.TemporaryDirectory() as work:
    for name in ("firefox", "chromium"):
        executable = Path(work) / name
        shutil.copy("/usr/bin/sleep", executable)
        child = subprocess.Popen([executable, "30"])
        try:
            proc = guard["inspect_process"](child.pid, os.getuid())
            assert proc.executable == name and proc.primary and not proc.catches_int
            assert not guard["request_exit"](proc) and child.poll() is None
        finally:
            child.terminate()
            child.wait()

PY
printf 'Application-close group, process identity, shell lifetime and quiet-window tests passed.\n'
