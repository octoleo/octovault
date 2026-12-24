#!/usr/bin/python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise the installed session agent and GTK unlock window on a private desktop."""
import json
import os
import signal
import subprocess
import sys
import tempfile
import time

from gi.repository import Gio, GLib


LOGIN = "org.freedesktop.login1"
DESKTOP = "org.gnome.SessionManager"
SERVICE = "io.vdm.OctoVault1"
SESSION = "/org/freedesktop/login1/session/test"
OFFER = "a" * 32
VAULT = "1d2c91f6-a9b1-4b8f-9c86-7347eb1f2163"
PASSWORD = "disposable-input"
PROPERTIES = "org.freedesktop.DBus.Properties"
VAR = GLib.Variant


class Services:
    """Model GNOME readiness, logind lock state and the narrow vault task API."""

    def __init__(self):
        self.bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        self.running = False
        self.locked = False
        self.phase_queried = False
        self.session_queries = 0
        self.logins = self.shortcuts = 0
        self.sleeps = self.resumes = self.opened = self.sent_details = 0
        self.jobs = {}
        self.error = None
        for name in (LOGIN, DESKTOP, SERVICE):
            result = self.bus.call_sync(
                "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                "RequestName", VAR("(su)", (name, 4)), None, Gio.DBusCallFlags.NONE, 3000, None)
            assert result.unpack() == (1,)
        self.register("/org/freedesktop/login1", LOGIN + ".Manager", [
            ("GetSessionByPID", "u", "o"), ("GetSession", "s", "o")])
        self.register(SESSION, PROPERTIES, [("GetAll", "s", "a{sv}")])
        self.register("/org/gnome/SessionManager", DESKTOP, [
            ("RegisterClient", "ss", "o"), ("IsSessionRunning", "", "b")])
        self.register("/io/vdm/OctoVault1", SERVICE, [("Submit", "s", "s"), ("GetJob", "s", "s")])

    def register(self, path, interface, methods):
        xml = f'<node><interface name="{interface}">'
        for name, inputs, output in methods:
            xml += f'<method name="{name}">'
            xml += "".join(f'<arg type="{arg}" direction="in"/>' for arg in inputs)
            xml += f'<arg type="{output}" direction="out"/></method>'
        info = Gio.DBusNodeInfo.new_for_xml(xml + "</interface></node>")
        self.bus.register_object(path, info.interfaces[0], self.dispatch, None, None)

    def dispatch(self, _bus, _sender, _path, _interface, method, args, invocation):
        try:
            reply = self.reply(method, args.unpack())
            invocation.return_value(reply)
        except Exception as error:
            self.error = error
            invocation.return_dbus_error(SERVICE + ".TestFailure", "Unexpected test request")

    def reply(self, method, args):
        if method in ("GetSession", "GetSessionByPID"):
            return VAR("(o)", (SESSION,))
        if method == "GetAll":
            assert args == (LOGIN + ".Session",)
            self.session_queries += 1
            props = {"User": VAR("(uo)", (os.getuid(), "/user")), "Type": VAR("s", "x11"),
                     "Class": VAR("s", "user"), "State": VAR("s", "active"),
                     "Active": VAR("b", True), "LockedHint": VAR("b", self.locked)}
            return VAR("(a{sv})", (props,))
        if method == "RegisterClient":
            return VAR("(o)", ("/org/gnome/SessionManager/Client1",))
        if method == "IsSessionRunning":
            self.phase_queried = True
            return VAR("(b)", (self.running,))
        if method == "Submit":
            request = json.loads(args[0])
            result = self.submit(request["op"], request["params"])
            job = str(len(self.jobs) + 1)
            self.jobs[job] = (request["op"], {"state": "succeeded" if result["ok"] else "failed",
                                              "result": result})
            return VAR("(s)", (job,))
        if method == "GetJob":
            operation, result = self.jobs[args[0]]
            if operation == "task.prompt":
                self.sent_details += 1
            return VAR("(s)", (json.dumps(result),))
        raise AssertionError(method)

    def submit(self, operation, params):
        data = {}
        if operation == "event.session":
            if params["event"] == "login":
                assert self.running and not self.locked, "Login discovery preceded desktop readiness"
                self.logins += 1
                if self.logins == 1:
                    assert not params.get("offers_only")
                    return {"ok": False, "error": {"code": "AUTH_SESSION_UNAVAILABLE",
                                                  "message": "Fixture session is still initializing"}}
                # The first attempt failed transiently. If a lock races the
                # helper's exit, the agent can re-list the interrupted login
                # batch again. It must never repeat login-side effects.
                assert params.get("offers_only") is True
                if self.logins > 2:
                    return {"ok": True, "data": {}}
            elif params["event"] == "sleep":
                self.sleeps += 1
            elif params["event"] == "resume":
                assert not self.locked, "Resume discovery preceded screen unlock"
                self.resumes += 1
            elif params["event"] == "shortcut":
                assert not self.locked and params == {"event": "shortcut", "shortcut_id": VAULT}
                self.shortcuts += 1
            if params["event"] in ("login", "resume", "shortcut"):
                data["unlock_offers"] = [{"offer": OFFER, "key": "e" * 64}]
        elif operation == "task.prompt":
            assert params == {"offer": OFFER}
            assert self.running and not self.locked
            data = {"name": "Fixture vault", "auth": "key", "ticket": "test-ticket"}
        elif operation == "task.open":
            assert params == {"ticket": "test-ticket", "password": PASSWORD}
            self.opened += 1
        else:
            raise AssertionError(f"Unexpected operation {operation}")
        return {"ok": True, "data": data}

    def set_locked(self, value):
        self.locked = value
        args = VAR("(sa{sv}as)", (LOGIN + ".Session", {"LockedHint": VAR("b", value)}, []))
        self.bus.emit_signal(None, SESSION, PROPERTIES, "PropertiesChanged", args)

    def set_running(self):
        self.running = True
        self.bus.emit_signal(None, "/org/gnome/SessionManager", DESKTOP, "SessionRunning", None)

    def prepare_for_sleep(self, value):
        self.bus.emit_signal(None, "/org/freedesktop/login1", LOGIN + ".Manager",
                             "PrepareForSleep", VAR("(b)", (value,)))


def visible_windows():
    result = subprocess.run(["xdotool", "search", "--onlyvisible", "--name",
                             "^OctoVault .*Unlock vault$"], capture_output=True, text=True, check=False)
    if result.returncode not in (0, 1):
        raise RuntimeError(result.stderr)
    return result.stdout.split()


def exercise():
    # This child inherits a dedicated X server and a newly created session bus.
    # Redirect the system bus to the same private daemon before starting the app.
    os.environ["DBUS_SYSTEM_BUS_ADDRESS"] = os.environ["DBUS_SESSION_BUS_ADDRESS"]
    services = Services()
    agent = subprocess.Popen(["octovault-session"], start_new_session=True)
    context = GLib.MainContext.default()

    def until(condition, description, timeout=15):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            while context.pending():
                context.iteration(False)
            if services.error is not None:
                raise services.error
            assert agent.poll() is None, "Session agent exited early"
            if condition():
                return
            time.sleep(0.02)
        raise AssertionError("Timed out waiting for " + description)

    def enter_password(attempt):
        until(lambda: services.sent_details >= attempt and visible_windows(), "standalone vault prompt")
        windows = visible_windows()
        assert len(windows) == 1
        window = windows[0]

        # The GTK client sets focus after it consumes the task details. Repeat
        # a bounded, idempotent input if the first frame was not ready yet.
        next_input = 0

        def submitted():
            nonlocal next_input
            if services.opened >= attempt:
                return True
            if time.monotonic() >= next_input:
                subprocess.run(["xdotool", "windowfocus", "--sync", window,
                                "key", "ctrl+a", "type", PASSWORD], check=True, timeout=3)
                subprocess.run(["xdotool", "key", "Return"], check=True, timeout=3)
                next_input = time.monotonic() + 1
            return False

        until(submitted, "password submitted using the standalone window")
        until(lambda: not visible_windows(), "successful prompt dismissal")

    try:
        until(lambda: services.phase_queried and services.session_queries, "GNOME and logind queries")
        startup_until = time.monotonic() + 0.5
        until(lambda: time.monotonic() >= startup_until, "GNOME startup interval")
        assert not visible_windows() and services.logins == 0
        services.set_running()
        enter_password(1)
        assert services.logins == 2
        services.set_locked(True)
        services.prepare_for_sleep(True)
        until(lambda: services.sleeps == 1, "sleep delivered")
        shortcut = ["octovault-session", "--shortcut", VAULT]
        subprocess.run(shortcut, check=True, timeout=5)
        queries_before_wake = services.session_queries
        services.prepare_for_sleep(False)
        until(lambda: services.session_queries > queries_before_wake, "session state checked on wake")
        assert not visible_windows() and services.resumes == 0
        services.set_locked(False)
        enter_password(2)
        assert services.resumes == 1
        # Opted-in vaults also reopen when the desktop skips its lock screen.
        services.prepare_for_sleep(True)
        until(lambda: services.sleeps == 2, "second sleep delivered")
        services.prepare_for_sleep(False)
        enter_password(3)
        assert services.resumes == 2 and services.shortcuts == 0
        # The previous window must finish exiting before a fresh activation.
        deadline = time.monotonic() + 0.5
        until(lambda: time.monotonic() >= deadline, "previous helper exit")
        subprocess.run(shortcut, check=True, timeout=5)
        until(lambda: services.sent_details == 4 and visible_windows(), "shortcut prompt")
        subprocess.run(shortcut, check=True, timeout=5)
        enter_password(4)
        assert services.shortcuts == 1
        print("ok - desktop-ready login and both locked-screen and no-lock-screen resumes deliver the installed standalone GTK password prompt")
    finally:
        # The process group belongs exclusively to this fixture, including any
        # prompt left open if a test assertion failed.
        try:
            os.killpg(agent.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        agent.wait(timeout=5)


if __name__ == "__main__":
    if sys.argv[1:] == ["--private-child"]:
        exercise()
    elif not sys.argv[1:]:
        with tempfile.TemporaryDirectory() as private_home:
            env = dict(os.environ, HOME=private_home, XDG_RUNTIME_DIR=private_home,
                       XDG_CURRENT_DESKTOP="GNOME", XDG_SESSION_ID="test", GDK_BACKEND="x11",
                       GTK_A11Y="none", GSK_RENDERER="cairo", GIO_USE_VFS="local")
            for name in ("DBUS_SYSTEM_BUS_ADDRESS", "DBUS_SESSION_BUS_ADDRESS", "WAYLAND_DISPLAY",
                         "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "GNUPGHOME"):
                env.pop(name, None)
            result = subprocess.run(["xvfb-run", "-a", "dbus-run-session", "--", sys.executable,
                                     __file__, "--private-child"], env=env, check=False, timeout=100)
            sys.exit(result.returncode)
    else:
        sys.exit("Usage: test-desktop-delivery.py")
