// SPDX-License-Identifier: Apache-2.0
// Finalize a Restic restore made in a private sibling of a new destination.
// All data operations use the restore account and pinned directory handles.
#include <limits.h>
#include <linux/fs.h>
#include <linux/openat2.h>

static int stage_entry(int parent, const char *name)
{
    struct open_how how = {
        .flags = O_PATH | O_NOFOLLOW | O_CLOEXEC,
        .resolve = RESOLVE_BENEATH | RESOLVE_NO_XDEV | RESOLVE_NO_MAGICLINKS,
    };
    return (int)syscall(SYS_openat2, parent, name, &how, sizeof how);
}

static bool stage_entry_matches(int parent, const char *name, int pinned)
{
    int current = stage_entry(parent, name);
    struct stat before, after;
    bool matches = current >= 0 && !fstat(pinned, &before) && !fstat(current, &after) &&
                   before.st_dev == after.st_dev && before.st_ino == after.st_ino;
    if (current >= 0) close(current);
    return matches;
}

// Walk only entries reached from the private stage descriptor. NO_XDEV rejects
// both ordinary mounts and same-device bind mounts. A symlink is itself an
// entry to unlink, never a path to descend into. Leave ambiguous data in place.
static bool stage_clear(int dir, unsigned depth)
{
    // Entries are restored using Linux pathnames. Bound recursive cleanup even
    // if the stage was subsequently modified using relative directory handles.
    if (depth > PATH_MAX / 2) return false;
    struct stat st;
    if (fstat(dir, &st) != 0) return false;
    if ((st.st_mode & 0700) != 0700) {
        // Restic may have reapplied archived directory permissions. chmod the
        // pinned directory itself, including when it cannot be opened for read.
        char path[64];
        snprintf(path, sizeof path, "/proc/self/fd/%d", dir);
        if (chmod(path, st.st_mode | 0700) != 0) return false;
    }
    int read_fd = openat(dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (read_fd < 0) return false;
    DIR *stream = fdopendir(read_fd);
    if (!stream) { close(read_fd); return false; }
    bool clean = true;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(stream);
        if (!entry) { if (errno) clean = false; break; }
        const char *name = entry->d_name;
        if (!strcmp(name, ".") || !strcmp(name, "..")) continue;
        int child = stage_entry(dir, name);
        if (child < 0) { if (errno != ENOENT) clean = false; continue; }
        struct stat attr;
        bool ok = fstat(child, &attr) == 0;
        bool directory = ok && S_ISDIR(attr.st_mode);
        if (ok && directory) ok = stage_clear(child, depth + 1);
        if (ok) ok = stage_entry_matches(dir, name, child) &&
                     unlinkat(dir, name, directory ? AT_REMOVEDIR : 0) == 0;
        if (!ok) clean = false;
        close(child);
    }
    return closedir(stream) == 0 && clean;
}

static int restore_stage_finish(int container, const char *stage_name, int stage,
                                int destination_parent, const char *destination_name, int rc,
                                volatile sig_atomic_t *cancel_signal)
{
    // The atomic rename is the commit point. A signal before it prevents the
    // commit. Cancellation received after a successful rename cannot undo it.
    sigset_t handled, previous, pending;
    sigemptyset(&handled);
    sigaddset(&handled, SIGTERM);
    sigaddset(&handled, SIGINT);
    sigaddset(&handled, SIGHUP);
    bool blocked = sigprocmask(SIG_BLOCK, &handled, &previous) == 0;
    bool committed = false;
    if (!blocked || sigpending(&pending) != 0) rc = 1;
    else if (*cancel_signal) rc = 128 + *cancel_signal;
    else if (sigismember(&pending, SIGTERM)) rc = 128 + SIGTERM;
    else if (sigismember(&pending, SIGINT)) rc = 128 + SIGINT;
    else if (sigismember(&pending, SIGHUP)) rc = 128 + SIGHUP;
    if (!rc) {
        if (!stage_entry_matches(container, stage_name, stage)) {
            rc = diagnostic(74, "restore destination identity changed");
        } else if (syscall(SYS_renameat2, container, stage_name, destination_parent,
                           destination_name, RENAME_NOREPLACE) == 0) {
            committed = true;
        } else if (errno == EEXIST || errno == ENOTEMPTY) {
            rc = diagnostic(73, "empty restore destination changed");
        } else {
            rc = diagnostic(1, "could not publish verified restore");
        }
    }
    if (blocked) (void)sigprocmask(SIG_SETMASK, &previous, NULL);
    if (committed) return 0;

    fprintf(stderr, "OctoVault: unpublished staged restore\n");
    if (!stage_entry_matches(container, stage_name, stage) || !stage_clear(stage, 0) ||
        !stage_entry_matches(container, stage_name, stage) ||
        unlinkat(container, stage_name, AT_REMOVEDIR) != 0)
        fprintf(stderr, "OctoVault: private restore stage retained\n");
    return rc;
}
