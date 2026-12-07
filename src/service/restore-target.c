// SPDX-License-Identifier: Apache-2.0
// Pin one restore destination under the record owner's credentials. Restic
// receives a private mount of the pinned directory and an unchanged OS identity.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <grp.h>
#include <linux/close_range.h>
#include <pwd.h>
#include <sched.h>
#include <sys/mount.h>
#include <sys/syscall.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>

static int diagnostic(int code, const char *message)
{
    fprintf(stderr, "OctoVault: %s\n", message);
    return code;
}

static int target_error(void)
{
    if (errno == EACCES || errno == EPERM || errno == EROFS)
        return diagnostic(77, "restore destination permission denied");
    return diagnostic(72, "unsafe restore destination");
}

static bool valid_path(const char *path)
{
    if (*path != '/') return false;
    while (*path) {
        path += strspn(path, "/");
        size_t length = strcspn(path, "/");
        if ((length == 1 && !strncmp(path, ".", 1)) ||
            (length == 2 && !strncmp(path, "..", 2))) return false;
        path += length;
    }
    return true;
}

static bool same_directory(int a, int b)
{
    struct stat left, right;
    return a >= 0 && b >= 0 && !fstat(a, &left) && !fstat(b, &right) &&
           left.st_dev == right.st_dev && left.st_ino == right.st_ino;
}

// openat relative to the previous pinned directory at every level. A path
// replacement can never turn a subsequent open or mkdir into a symlink walk.
static int open_directory(const char *path, bool create)
{
    char *copy = strdup(path);
    if (!copy) return -1;
    const int flags = O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    int fd = open("/", flags);
    char *context = NULL;
    for (char *part = strtok_r(copy, "/", &context); fd >= 0 && part;
         part = strtok_r(NULL, "/", &context)) {
        int next = openat(fd, part, flags);
        if (create && next < 0 && errno == ENOENT &&
            (mkdirat(fd, part, 0700) == 0 || errno == EEXIST))
            next = openat(fd, part, flags);
        int error = errno;
        close(fd);
        fd = next;
        errno = error;
    }
    free(copy);
    return fd;
}

static bool at_selected_path(int fd, const char *path)
{
    int selected = open_directory(path, false);
    bool same = same_directory(fd, selected);
    if (selected >= 0) close(selected);
    return same;
}

static int empty_directory(int fd)
{
    int readable = openat(fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (readable < 0) return -1;
    DIR *entries = fdopendir(readable);
    if (!entries) {
        int error = errno;
        close(readable);
        errno = error;
        return -1;
    }
    int empty = 1;
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(entries))) {
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) {
            empty = 0;
            break;
        }
    }
    int error = errno;
    closedir(entries);
    if (!entry && error) {
        errno = error;
        return -1;
    }
    return empty;
}

static int create_stage(int target, char name[64])
{
    unsigned char random[16];
    if (getrandom(random, sizeof random, 0) != sizeof random) return -1;
    strcpy(name, ".octovault-restore.");
    size_t offset = strlen(name);
    for (size_t i = 0; i < sizeof random; i++)
        snprintf(name + offset + 2*i, 3, "%02x", random[i]);
    if (mkdirat(target, name, 0700) < 0) return -1;
    int fd = openat(target, name, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (fd >= 0 && !fstat(fd, &st) && st.st_uid == geteuid() &&
        (st.st_mode & 0777) == 0700 && empty_directory(fd) == 1)
        return fd;
    if (fd >= 0) close(fd);
    errno = ESTALE;
    return -1;
}

static void remove_empty_stage(int target, const char *name, int stage)
{
    int entry = openat(target, name, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (same_directory(entry, stage)) (void)unlinkat(target, name, AT_REMOVEDIR);
    if (entry >= 0) close(entry);
}

// The engine can change permissions within its output. A separate private
// parent also protects the source name used in the final atomic rename.
static void remove_unused_stage(int target, const char *name, int container, int stage)
{
    if (stage >= 0) remove_empty_stage(container, "data", stage);
    if (container >= 0) remove_empty_stage(target, name, container);
}

static bool write_setting(const char *path, const char *value)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t actual = write(fd, value, strlen(value));
    close(fd);
    return actual == (ssize_t)strlen(value);
}

static bool private_mount_namespace(bool personal)
{
    if (unshare(CLONE_NEWNS) != 0) {
        // Unprivileged standalone tests can use their own user namespace.
        // A privileged personal worker must retain the real OS account mappings.
        uid_t uid = getuid();
        gid_t gid = getgid();
        if (personal || uid == 0 || unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0) return false;
        char mapping[64];
        snprintf(mapping, sizeof mapping, "%u %u 1", uid, uid);
        if (!write_setting("/proc/self/uid_map", mapping) ||
            !write_setting("/proc/self/setgroups", "deny")) return false;
        snprintf(mapping, sizeof mapping, "%u %u 1", gid, gid);
        if (!write_setting("/proc/self/gid_map", mapping)) return false;
    }
    return mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == 0;
}

// A proc descriptor is itself a symlink. Recent Restic versions lstat the
// target of top-level files and refuse to restore onto that symlink. Give it
// an actual directory mounted below a pinned, private tmpfs instead. The
// scratch mountpoint exists only in this child's mount namespace.
static int bind_target(int target, const char *path, int container, int stage, const char *name,
                       const char *scratch, const struct passwd *account,
                       char *link, size_t capacity)
{
    if (!private_mount_namespace(account != NULL)) return 76;
    // A mount namespace clone creates new mount objects. Reopen *inside* it,
    // under the requesting account, and compare both references before binding.
    if (account && seteuid(account->pw_uid)) return 77;
    int parent = open_directory(path, false);
    if (!same_directory(parent, target)) return 74;
    int source_fd = parent;
    if (stage >= 0) {
        const int flags = O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
        int private_dir = openat(parent, name, flags);
        if (!same_directory(private_dir, container)) return 74;
        source_fd = openat(private_dir, "data", flags);
        if (!same_directory(source_fd, stage)) return 74;
    }
    if (account && seteuid(0)) return 77;
    if (mount("tmpfs", scratch, "tmpfs", MS_NODEV | MS_NOSUID,
              "mode=0711,size=64k") != 0) return 76;
    int anchor = open(scratch, O_PATH | O_DIRECTORY | O_NOFOLLOW);
    if (anchor < 0 || mkdirat(anchor, "data", 0700) != 0) return 76;
    snprintf(link, capacity, "/proc/self/fd/%d/data", anchor);
    char source[64];
    snprintf(source, sizeof source, "/proc/self/fd/%d", source_fd);
    // Mirror nested mounts for whole-tree and original-location recovery.
    if (mount(source, link, NULL, MS_BIND | MS_REC, NULL) != 0) return 76;
    return 0;
}

static volatile sig_atomic_t cancellation;
static volatile sig_atomic_t worker_pid;

static void cancel_restore(int number)
{
    cancellation = number;
    if (worker_pid > 0) (void)kill((pid_t)worker_pid, number);
}

#include "restore-stage.h"

int main(int argc, char **argv)
{
    // The engine gets standard I/O plus its private bind-mount anchor only.
    // Job locks, privileged state descriptors and other supervisor handles
    // must disappear at exec, including those opened by an invoking shell.
    if (close_range(3, ~0U, CLOSE_RANGE_CLOEXEC) < 0) return 1;
    struct passwd resolved, *account = NULL;
    if (argc > 3 && !strcmp(argv[1], "--as-user")) {
        const struct passwd *entry = getpwnam(argv[2]);
        if (getuid() != 0 || !entry)
            return diagnostic(77, "restore destination permission denied");
        resolved = *entry;
        resolved.pw_name = argv[2];
        char uid[32];
        snprintf(uid, sizeof uid, "%u", resolved.pw_uid);
        if (strcmp(uid, argv[3]))
            return diagnostic(77, "restore destination permission denied");
        account = &resolved;
        argc -= 3;
        argv += 3;
    }
    if (argc < 5 || (strcmp(argv[1], "alternate") && strcmp(argv[1], "original")) ||
        (strcmp(argv[3], "direct") && strcmp(argv[3], "empty"))) return 64;
    bool staged = !strcmp(argv[3], "empty");
    const char *path = argv[2];
    bool allow_root = !strcmp(argv[1], "original") && !strcmp(path, "/") && !staged;
    if (!valid_path(path)) return diagnostic(72, "unsafe restore destination");

    struct sigaction handler = { .sa_handler = cancel_restore };
    sigemptyset(&handler.sa_mask);
    sigaction(SIGTERM, &handler, NULL);
    sigaction(SIGINT, &handler, NULL);
    sigaction(SIGHUP, &handler, NULL);

    // Target lookup, all creation and post-operation checks run under the
    // original account's complete filesystem credential set. The only child
    // step temporarily requiring root is constructing its private mount view.
    if (account && (initgroups(account->pw_name, account->pw_gid) ||
                    setegid(account->pw_gid) || seteuid(account->pw_uid)))
        return diagnostic(77, "restore destination permission denied");
    char *parent_path = NULL;
    const char *directory = path, *leaf = NULL;
    if (staged) {
        parent_path = strdup(path);
        if (!parent_path) return 1;
        size_t last = strlen(parent_path);
        while (last && parent_path[last - 1] == '/') parent_path[--last] = '\0';
        if (!last) return diagnostic(72, "unsafe restore destination");
        char *slash = strrchr(parent_path, '/');
        leaf = slash + 1;
        *slash = '\0';
        directory = *parent_path ? parent_path : "/";
    }
    int target = open_directory(directory, !strcmp(argv[1], "alternate"));
    if (target < 0) return target_error();
    int root = open_directory("/", false);
    if (root < 0 || (!staged && !allow_root && same_directory(target, root)))
        return diagnostic(72, "unsafe restore destination");
    close(root);
    int container = -1, stage = -1;
    char name[64] = "";
    if (staged) {
        struct stat existing;
        if (fstatat(target, leaf, &existing, AT_SYMLINK_NOFOLLOW) == 0)
            return diagnostic(75, "restore destination is occupied");
        if (errno != ENOENT) return target_error();
        container = create_stage(target, name);
        if (container < 0) return target_error();
        if (mkdirat(container, "data", 0700) == 0)
            stage = openat(container, "data", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (stage < 0) {
            int error = errno;
            remove_empty_stage(target, name, container);
            errno = error;
            return target_error();
        }
    }
    if (!at_selected_path(target, directory)) {
        if (staged) remove_unused_stage(target, name, container, stage);
        return diagnostic(74, "restore destination identity changed");
    }

    int output = staged ? stage : target;
    char **command = calloc((size_t)argc + 7, sizeof *command);
    if (!command) {
        if (staged) remove_unused_stage(target, name, container, stage);
        return 1;
    }
    size_t n = 0;
    for (int i = 4; i < argc; i++) command[n++] = argv[i];
    command[n++] = "--target";
    char engine_target[80] = "/";
    command[n++] = engine_target;
    command[n] = NULL;

    // The process is not setuid. Only the production root worker may request
    // impersonation. Create the mountpoint as that supervisor to protect it
    // from the restore account. No payload is written to the host mountpoint.
    if (account && seteuid(0)) {
        if (staged) remove_unused_stage(target, name, container, stage);
        return 1;
    }
    char scratch[] = "/tmp/.octovault-restore-mount.XXXXXX";
    if (!allow_root && !mkdtemp(scratch)) {
        if (account && seteuid(account->pw_uid)) return 1;
        if (staged) remove_unused_stage(target, name, container, stage);
        return diagnostic(76, "cannot establish private restore mount");
    }
    pid_t parent = getpid();
    pid_t child = fork();
    if (child == 0) {
        signal(SIGTERM, SIG_DFL);
        signal(SIGINT, SIG_DFL);
        signal(SIGHUP, SIG_DFL);
        if (!allow_root) {
            int setup = bind_target(target, directory, container, stage, name, scratch, account,
                                    engine_target, sizeof engine_target);
            if (setup) {
                diagnostic(setup, setup == 74 ? "restore destination identity changed" :
                                 setup == 77 ? "restore destination permission denied" :
                                               "cannot establish private restore mount");
                _exit(setup);
            }
        }
        if (account && (setresgid(account->pw_gid, account->pw_gid, account->pw_gid) ||
                        setresuid(account->pw_uid, account->pw_uid, account->pw_uid)))
            _exit(77);
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
            prctl(PR_SET_PDEATHSIG, SIGTERM) || getppid() != parent ||
            fchdir(output) || setenv("PWD", engine_target, 1))
            _exit(1);
        execvp(command[0], command);
        _exit(127);
    }
    worker_pid = child;
    if (child > 0 && cancellation) (void)kill(child, cancellation);
    free(command);
    int status = 0;
    pid_t waited;
    do {
        waited = child < 0 ? -1 : waitpid(child, &status, 0);
    } while (child >= 0 && waited < 0 && errno == EINTR);
    worker_pid = 0;
    if (!allow_root) (void)rmdir(scratch);
    if (account && seteuid(account->pw_uid)) return 1;
    int rc = waited < 0 ? 1 : WIFEXITED(status) ? WEXITSTATUS(status) :
                               WIFSIGNALED(status) ? 128 + WTERMSIG(status) : 1;
    bool changed = !at_selected_path(target, directory);
    if (staged) {
        rc = restore_stage_finish(container, "data", stage, target, leaf, changed ? 74 : rc, &cancellation);
        remove_empty_stage(target, name, container);
        if (rc == 0 && !at_selected_path(stage, path)) changed = true;
    }
    if (changed) return diagnostic(74, "restore destination identity changed");
    return rc;
}
