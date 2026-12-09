# SPDX-License-Identifier: Apache-2.0
"""Wait for the selected applications of the calling Unix user to exit before locking."""

import json
import os
import signal
import stat
import subprocess
import sys
import time
from collections import defaultdict, deque
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path


FIREFOX = {"firefox", "firefox-bin", "firefox-esr"}
GOOGLE_CHROME = {"google-chrome", "google-chrome-stable", "google-chrome-beta", "google-chrome-unstable"}
CHROMIUM = {"chromium", "chromium-browser"}
# Both projects ship binaries named "chrome". An unidentified one can block a
# close for either product but must never receive a quit request.
UNIDENTIFIED_CHROME = "chrome"
CHROME_FAMILY = GOOGLE_CHROME | CHROMIUM
BROWSERS = FIREFOX | CHROME_FAMILY | {UNIDENTIFIED_CHROME}
TERMINALS = {"ptyxis", "ptyxis-agent"}
APPLICATIONS = {
    "firefox": FIREFOX, "chrome": GOOGLE_CHROME | {UNIDENTIFIED_CHROME},
    "chromium": CHROMIUM | {UNIDENTIFIED_CHROME}, "ptyxis": TERMINALS,
}
ALIASES = {"browsers": {"firefox", "chrome", "chromium"}, "terminals": {"ptyxis"}}
GROUPS = {**APPLICATIONS, "browsers": BROWSERS, "terminals": TERMINALS}
ALL_NAMES = BROWSERS | TERMINALS


def flatpak_application(directory):
    try:
        fd = os.open("root/.flatpak-info", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
            metadata = stream.read(65537)
    except OSError:
        return None
    if len(metadata) > 65536:
        return None
    section = b""
    for line in metadata.splitlines():
        if line.startswith(b"["):
            section = line.strip()
        elif section == b"[Application]" and line.startswith(b"name="):
            return line[5:].strip()
    return None


def executable_name(path, directory):
    original = Path(path.removesuffix(" (deleted)"))
    if original.name != UNIDENTIFIED_CHROME:
        return original.name
    # These are package installation paths, not substrings of a user's home,
    # argv[0], the browser's desktop file, or a window title.
    parent = original.parent
    if parent.parent == Path("/opt/google") and parent.name in {"chrome", "chrome-beta", "chrome-unstable"}:
        return "google-chrome"
    if parent.parent in {Path("/usr/lib"), Path("/usr/lib64"), Path("/opt")} and parent.name in CHROMIUM:
        return "chromium"
    for snap in (Path("/snap/chromium"), Path("/var/lib/snapd/snap/chromium")):
        if original.is_relative_to(snap):
            return "chromium"
    app = flatpak_application(directory)
    if app in {b"com.google.Chrome", b"com.google.ChromeBeta", b"com.google.ChromeDev"}:
        return "google-chrome"
    if app == b"org.chromium.Chromium":
        return "chromium"
    return UNIDENTIFIED_CHROME


@dataclass(frozen=True)
class Process:
    pid: int
    parent: int
    started: int
    executable: str
    primary: bool = True
    catches_int: bool = False

    @property
    def identity(self):
        return self.pid, self.started


def inspect_process(pid, uid, names=ALL_NAMES):
    # Stat's comm is parenthesized and may contain spaces and right parentheses.
    # Read through a pinned proc directory so PID reuse cannot mix two processes.
    try:
        directory = os.open(f"/proc/{pid}", os.O_RDONLY | os.O_DIRECTORY)
    except (FileNotFoundError, ProcessLookupError):
        return None
    try:
        def read_file(name):
            with os.fdopen(os.open(name, os.O_RDONLY, dir_fd=directory), "rb") as stream:
                return stream.read()

        status = read_file("status").splitlines()
        owner = next(line for line in status if line.startswith(b"Uid:"))
        if int(owner.split()[1]) != uid:
            return None
        stat = read_file("stat")
        comm, fields = stat.rsplit(b") ", 1)
        fields = fields.split()
        if fields[0] in (b"Z", b"X") or int(fields[6]) & 0x00200000:  # PF_KTHREAD
            return None
        try:
            executable = executable_name(os.readlink("exe", dir_fd=directory), directory)
        except PermissionError:
            # Linux restricts exe even to the owner for non-dumpable processes.
            # Inspect the kernel name and argv[0] only; never retain or log arguments.
            name = os.fsdecode(comm.split(b"(", 1)[1])
            executable = name
            if name == UNIDENTIFIED_CHROME:
                executable = executable_name(name, directory)
            else:
                truncated = {item for item in ALL_NAMES if len(item) > 15 and item[:15] == name}
                if truncated & names:
                    with os.fdopen(os.open("cmdline", os.O_RDONLY, dir_fd=directory), "rb") as command:
                        first = command.read(4096).split(b"\0", 1)[0]
                    candidate = os.path.basename(os.fsdecode(first))
                    if candidate in truncated:
                        executable = candidate
                elif len(truncated) == 1:
                    # Only marks an unselected application boundary. Its
                    # arguments and profile are irrelevant to this request.
                    executable = next(iter(truncated))
        primary, catches_int = True, False
        if executable in names and executable in BROWSERS:
            # A reparented renderer is still a blocker. It can never receive an
            # application-level quit request, even if the main process vanished.
            arguments = read_file("cmdline").split(b"\0")[1:]
            primary = not any(arg in {b"-contentproc", b"--type"} or arg.startswith(b"--type=")
                              for arg in arguments)
            mask = next(line.split()[1] for line in status if line.startswith(b"SigCgt:"))
            catches_int = bool(int(mask, 16) & (1 << (signal.SIGINT - 1)))
        return Process(pid, int(fields[1]), int(fields[19]), executable, primary, catches_int)
    except (FileNotFoundError, ProcessLookupError):
        # No exe can also mean a live task lost its executable identity (for
        # example its main thread exited). Only a departed/zombie task is safe
        # to omit from the scan.
        try:
            state = read_file("stat").rsplit(b") ", 1)[1].split()[0]
        except (FileNotFoundError, ProcessLookupError):
            return None
        if state in (b"Z", b"X"):
            return None
        raise
    finally:
        os.close(directory)


def snapshot(names=ALL_NAMES):
    processes = {}
    uid = os.getuid()
    for item in Path("/proc").iterdir():
        if item.name.isdecimal():
            process = inspect_process(int(item.name), uid, names)
            if process:
                processes[process.pid] = process
    return processes


def request_exit(process):
    # Both selection and signalling run under the vault owner's credentials.
    # A pidfd stays bound to the original process even if the PID is reused.
    try:
        descriptor = os.pidfd_open(process.pid)
    except ProcessLookupError:
        return False
    try:
        current = inspect_process(process.pid, os.getuid())
        if not current or current.identity != process.identity or current.executable != process.executable:
            return False
        if current.executable in TERMINALS:
            quit_signal = signal.SIGTERM
        elif current.executable in CHROME_FAMILY and current.primary and current.catches_int:
            # Chromium's installed INT handler calls AttemptExit on the UI
            # thread. TERM can invoke session-ending/forced shutdown instead.
            quit_signal = signal.SIGINT
        else:
            return False
        try:
            signal.pidfd_send_signal(descriptor, quit_signal)
            return True
        except ProcessLookupError:
            return False
    finally:
        os.close(descriptor)


# Firefox writes shutdown milestones and Chromium marks each active profile's
# exit type. Pin the observed profile directory while the browser is alive so
# a stale checkpoint (or a path replaced after close) cannot prove this exit.
FIREFOX_CHECKPOINTS = {"quit-application", "sessionstore-final-state-write-complete", "profile-before-change"}
CHROMIUM_DATABASES = {"History", "Favicons", "Login Data", "Web Data", "Top Sites"}


def file_stamp(info):
    return info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns


def json_file(directory, name, limit):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=directory), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_size > limit:
            raise ValueError("unreadable profile state")
        raw = stream.read(limit + 1)
        if len(raw) > limit or file_stamp(info) != file_stamp(os.fstat(stream.fileno())):
            raise ValueError("unstable profile state")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("invalid profile state")
        return file_stamp(info), data


class Profile:
    def __init__(self, resources, path, firefox):
        self.directory = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
        resources.callback(os.close, self.directory)
        self.firefox = firefox
        self.name = "sessionCheckpoints.json" if firefox else "Preferences"
        self.limit = 65536 if firefox else 32 * 1024 * 1024
        try:
            self.before, state = json_file(self.directory, self.name, self.limit)
            if self.completed(state):
                raise ValueError("previous session still visible")
        except FileNotFoundError:
            self.before = None

    def completed(self, data):
        if self.firefox:
            return all(data.get(key) is True for key in FIREFOX_CHECKPOINTS)
        profile = data.get("profile")
        return isinstance(profile, dict) and profile.get("exit_type") == "Normal"

    def clean(self):
        try:
            after, data = json_file(self.directory, self.name, self.limit)
            return after != self.before and self.completed(data)
        except (OSError, ValueError):
            return False


def chromium_profile_directories(observed):
    # The main process holds profile databases. Its Local State can also name
    # an active window whose profile currently has no open history database.
    directories = set(observed)
    for root in {path.parent for path in observed}:
        descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            _, state = json_file(descriptor, "Local State", 32 * 1024 * 1024)
        finally:
            os.close(descriptor)
        profile = state.get("profile", {})
        if not isinstance(profile, dict):
            raise ValueError("invalid profile registry")
        active = profile.get("last_active_profiles", [])
        if not isinstance(active, list):
            raise ValueError("invalid active profiles")
        for name in active:
            if not isinstance(name, str) or name in {"", ".", ".."} or Path(name).name != name:
                raise ValueError("invalid active profile name")
            directories.add(root / name)
    return directories


def browser_profiles(resources, process):
    firefox = process.executable in FIREFOX
    markers = {".parentlock", "places.sqlite"} if firefox else CHROMIUM_DATABASES
    directories = set()
    for descriptor in Path(f"/proc/{process.pid}/fd").iterdir():
        try:
            target = Path(os.readlink(descriptor))
            if target.name not in markers or not target.is_absolute():
                continue
            # Snap/Flatpak may expose the profile at another path. Resolve it
            # through the live process's mount namespace and confirm the inode.
            path = Path(f"/proc/{process.pid}/root") / target.relative_to("/")
            if os.path.samestat(descriptor.stat(), path.stat()):
                directories.add(path.parent)
        except FileNotFoundError:
            continue
    if not directories or (firefox and len(directories) != 1):
        return []
    if not firefox:
        directories = chromium_profile_directories(directories)
    with ExitStack() as pending:
        profiles = [Profile(pending, path, firefox) for path in sorted(directories)]
        current = inspect_process(process.pid, os.getuid())
        if not current or current.identity != process.identity or current.executable != process.executable:
            return []
        resources.callback(pending.pop_all().close)
        return profiles


def firefox_window_quit(process, timeout):
    # The native requester revalidates this identity, X server, PID, hostname,
    # visible windows and the WM_DELETE_WINDOW protocol before delivery.
    try:
        result = subprocess.run(
            ["/usr/libexec/octovault/close-window", str(process.pid), str(process.started)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=timeout, check=False)
        return result.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def browser_roots(processes, names):
    selected = names & BROWSERS
    return {p.identity for p in processes.values() if p.primary and p.executable in selected}


class ExitRequests:
    def __init__(self, resources, names):
        self.resources = resources
        self.names = names
        self.browsers = {}
        self.current_browsers = set()
        self.deadline = time.monotonic() + 60

    def scan(self):
        processes = snapshot(self.names)
        self.current_browsers = browser_roots(processes, self.names)
        return processes

    def request(self, process):
        if process.executable not in self.names:
            return
        if process.executable == UNIDENTIFIED_CHROME:
            self.browsers[process.identity] = []
            return False
        if process.executable in TERMINALS:
            request_exit(process)
            return
        if not self.browsers.get(process.identity):
            try:
                self.browsers[process.identity] = browser_profiles(self.resources, process)
            except (OSError, ValueError):
                self.browsers[process.identity] = []
        if not self.browsers[process.identity]:
            # A newly started browser may not have opened its profile yet.
            return False
        if process.executable in FIREFOX:
            # Some Firefox builds use the kernel's default TERM action,
            # which exits immediately without saving the browser session.
            remaining = self.deadline - time.monotonic()
            if remaining > 0:
                firefox_window_quit(process, min(6, remaining))
            return True
        return process.catches_int and request_exit(process)

    def status(self, survivors):
        # Once a browser was involved its profile evidence belongs to this
        # attempt. A generic second pass over surviving PIDs cannot certify it.
        if survivors & (self.current_browsers | self.browsers.keys()):
            return 3
        if any(not profiles or not all(profile.clean() for profile in profiles)
               for profiles in self.browsers.values()):
            return 4
        return int(bool(survivors))


def protected_processes(processes, names, tracked):
    matches = {p.pid for p in processes.values() if p.executable in names}
    descendants = defaultdict(list)
    for process in processes.values():
        descendants[process.parent].append(process.pid)
    # Keep observing children even after terminal windows and agents exit and
    # the desktop reparents their shells. A shell may still be flushing history.
    # A different, identifiable application starts its own process tree, even
    # when a browser or terminal launched it. Its children belong to its own
    # selection. A selected app nested further below is still a match.
    excluded = {p.pid for p in processes.values() if p.executable in ALL_NAMES and p.pid not in matches}
    remaining = deque(excluded)
    while remaining:
        for child in descendants[remaining.popleft()]:
            if child not in matches and child not in excluded:
                excluded.add(child)
                remaining.append(child)
    live = matches | {p.pid for p in processes.values() if p.pid not in excluded and p.identity in tracked}
    remaining = deque(live)
    while remaining:
        for child in descendants[remaining.popleft()]:
            if child not in live and child not in excluded:
                live.add(child)
                remaining.append(child)
    return matches, {processes[pid].identity for pid in live}


def has_matching_ancestor(process, processes, matches):
    # A selected browser may have started another independently selected app.
    # Suppress only repeat requests within the same application's own tree.
    products = (FIREFOX, GOOGLE_CHROME, CHROMIUM, TERMINALS)
    own_names = next((product for product in products if process.executable in product), {process.executable})
    parent = process.parent
    visited = set()
    while parent in processes and parent not in visited:
        if processes[parent].executable in ALL_NAMES:
            return parent in matches and processes[parent].executable in own_names
        visited.add(parent)
        parent = processes[parent].parent
    return False


def wait_until_closed(names, *, previous=(), scan=snapshot, send=None, now=time.monotonic,
                      pause=time.sleep, timeout=60, settle=5):
    deadline = now() + timeout
    quiet_since = None
    tracked = set(previous)
    signalled = set()
    while True:
        processes = scan()
        matches, tracked = protected_processes(processes, names, tracked)
        current = now()
        if tracked:
            if quiet_since is not None or current >= deadline:
                return tracked
            if send is not None:
                for pid in sorted(matches):
                    process = processes[pid]
                    if (process.primary and process.identity not in signalled
                            and not has_matching_ancestor(process, processes, matches)):
                        if send(process) is not False:
                            signalled.add(process.identity)
        elif quiet_since is None:
            quiet_since = current
        elif current - quiet_since >= settle:
            return set()
        pause(1)


def main(arguments):
    if len(arguments) < 2 or arguments[0] not in {"prepare", "check", "recheck"}:
        return 2
    if any(group not in GROUPS for group in arguments[1:]):
        return 2
    selected = set().union(*(ALIASES.get(item, {item}) for item in arguments[1:]))
    names = set().union(*(APPLICATIONS[item] for item in selected))
    if arguments[0] == "check":
        return int(any(process.executable in names for process in snapshot(names).values()))
    if arguments[0] == "recheck":
        # Empty, truncated or invalid state cannot authorize a second-pass
        # close. The caller owns the file; no path crosses into this helper.
        previous = json.load(sys.stdin)
        # Bind the survivor list to the exact selection. Legacy temporary
        # receipts apply only to callers still using the original group names.
        if isinstance(previous, dict) and "applications" in previous:
            if previous["applications"] != sorted(selected):
                return 2
        elif not all(item in ALIASES for item in arguments[1:]):
            return 2
        if names & BROWSERS:
            # Only a first pass that verified every browser profile can write
            # this state. It may leave an orphaned helper or shell to wait for.
            if not isinstance(previous, dict) or previous.get("browser_profiles_verified") is not True:
                return 4
        if isinstance(previous, dict):
            previous = previous.get("survivors")
        if (not isinstance(previous, list) or not previous
                or not all(isinstance(pair, list) and len(pair) == 2
                           and all(type(n) is int and n > 0 for n in pair) for pair in previous)):
            return 2
        restarted = set()

        def scan_remaining():
            processes = snapshot(names)
            restarted.update(browser_roots(processes, names))
            return processes

        survivors = wait_until_closed(names, previous=map(tuple, previous), scan=scan_remaining, timeout=5)
        if restarted:
            return 3

    else:
        with ExitStack() as resources:
            requests = ExitRequests(resources, names)
            survivors = wait_until_closed(names, scan=requests.scan, send=requests.request)
            result = requests.status(survivors)
            if result in (3, 4):
                return result
    if survivors:
        state = {"applications": sorted(selected), "survivors": sorted(survivors)}
        if names & BROWSERS:
            state["browser_profiles_verified"] = True
        json.dump(state, sys.stdout)
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError, IndexError, StopIteration):
        # Return a distinct inspection failure without disclosing process data.
        sys.exit(2)
