// SPDX-License-Identifier: Apache-2.0
// Authorize a single mount or unmount requested by Tomb's native hooks.
// This helper has no setuid bit. Its only privileged caller is the worker.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/openat2.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <unistd.h>

static int open_path(int base, const char *path, int flags, unsigned int resolve)
{
    struct open_how how = {
        .flags = O_PATH | O_CLOEXEC | flags,
        .resolve = resolve | RESOLVE_NO_SYMLINKS,
    };
    return (int)syscall(SYS_openat2, base, path, &how, sizeof how);
}

static int relative_path(const char *path)
{
    for (;;) {
        size_t len = strcspn(path, "/");
        if (!len || (len == 1 && path[0] == '.') || (len == 2 && !strncmp(path, "..", 2)))
            return 0;
        if (!path[len]) return 1;
        path += len + 1;
    }
}

static int bind_owner_paths(const char *owner, int vault, const char *source, const char *target)
{
    struct passwd *user = getpwnam(owner);
    struct stat from_stat, to_stat;
    struct statvfs fs;
    char from_path[64], to_path[64];
    if (!user || !relative_path(source) || !relative_path(target)) return 1;

    // The decrypted filesystem lives under a root-only worker directory.
    // Starting from its descriptor, perform both walks and check final access
    // with the owner's real permissions, including supplementary groups/ACLs.
    if (user->pw_uid != 0 && (initgroups(user->pw_name, user->pw_gid) < 0 ||
        setegid(user->pw_gid) < 0 || seteuid(user->pw_uid) < 0)) return 1;
    int home = open(user->pw_dir, O_PATH | O_DIRECTORY | O_CLOEXEC);
    int from = open_path(vault, source, 0, RESOLVE_BENEATH | RESOLVE_NO_XDEV);
    int to = home < 0 ? -1 : open_path(home, target, 0, RESOLVE_BENEATH);
    if (from < 0 || to < 0 || fstat(from, &from_stat) || fstat(to, &to_stat) ||
        !(S_ISDIR(from_stat.st_mode) || S_ISREG(from_stat.st_mode)) ||
        (from_stat.st_mode & S_IFMT) != (to_stat.st_mode & S_IFMT) ||
        faccessat(from, "", R_OK, AT_EMPTY_PATH | AT_EACCESS) ||
        faccessat(to, "", W_OK, AT_EMPTY_PATH | AT_EACCESS) ||
        fstatvfs(from, &fs) || (fs.f_flag & (ST_NODEV | ST_NOSUID)) != (ST_NODEV | ST_NOSUID))
        return 1;

    if (seteuid(0) < 0) return 1;
    snprintf(from_path, sizeof from_path, "/proc/self/fd/%d", from);
    snprintf(to_path, sizeof to_path, "/proc/self/fd/%d", to);
    return mount(from_path, to_path, NULL, MS_BIND, NULL) != 0;
}

static int unbind_mapper_path(int vault, char *target)
{
    struct statx engine, parent, child;
    char *name = strrchr(target, '/');
    if (!name || !name[1] || !relative_path(name + 1) || target[0] != '/') return 1;
    *name++ = '\0';
    int dir = open_path(AT_FDCWD, *target ? target : "/", O_DIRECTORY, 0);
    if (dir < 0 || statx(vault, "", AT_EMPTY_PATH, STATX_MNT_ID, &engine) ||
        statx(dir, "", AT_EMPTY_PATH, STATX_MNT_ID, &parent) ||
        statx(dir, name, AT_SYMLINK_NOFOLLOW, STATX_MNT_ID | STATX_TYPE, &child) ||
        !(engine.stx_mask & parent.stx_mask & child.stx_mask & STATX_MNT_ID) ||
        S_ISLNK(child.stx_mode) || engine.stx_dev_major != child.stx_dev_major ||
        engine.stx_dev_minor != child.stx_dev_minor || child.stx_mnt_id == engine.stx_mnt_id ||
        child.stx_mnt_id == parent.stx_mnt_id) return 1;

    // Pin the parent while allowing the kernel's ordinary busy-mount check.
    // A mounted leaf cannot be renamed; a replacement symlink is never followed.
    char *anchored = NULL;
    if (asprintf(&anchored, "/proc/self/fd/%d/%s", dir, name) < 0) return 1;
    int result = umount2(anchored, UMOUNT_NOFOLLOW);
    free(anchored);
    return result != 0;
}

int main(int argc, char **argv)
{
    if (argc < 4) return 1;
    int vault = open_path(AT_FDCWD, argv[2], O_DIRECTORY, 0);
    if (vault < 0) return 1;
    if (argc == 6 && !strcmp(argv[1], "bind"))
        return bind_owner_paths(argv[3], vault, argv[4], argv[5]);
    if (argc == 4 && !strcmp(argv[1], "unbind"))
        return unbind_mapper_path(vault, argv[3]);
    return 1;
}
