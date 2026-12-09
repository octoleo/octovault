// SPDX-License-Identifier: Apache-2.0
#define _GNU_SOURCE
#include <X11/Xauth.h>
#include <glib.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <xcb/res.h>
#include <xcb/xcb.h>

static gboolean decimal(const char *value, guint64 max, guint64 *out)
{
    if (!value || !g_ascii_isdigit(*value)) return FALSE;
    return g_ascii_string_to_unsigned(value, 10, 1, max, out, NULL);
}

static gboolean same_firefox(int proc, guint64 started)
{
    struct stat owner;
    if (fstat(proc, &owner) || owner.st_uid != getuid()) return FALSE;
    char exe[PATH_MAX];
    ssize_t len = readlinkat(proc, "exe", exe, sizeof(exe) - 1);
    if (len < 1 || len == sizeof(exe) - 1) return FALSE;
    exe[len] = '\0';
    const char *base = strrchr(exe, '/');
    if (!base || !(g_str_equal(base + 1, "firefox") || g_str_equal(base + 1, "firefox-esr")
                    || g_str_equal(base + 1, "firefox-bin"))) return FALSE;
    int fd = openat(proc, "stat", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return FALSE;
    char statbuf[4096];
    ssize_t used = read(fd, statbuf, sizeof(statbuf) - 1);
    close(fd);
    if (used <= 0) return FALSE;
    statbuf[used] = '\0';
    char *end = strrchr(statbuf, ')');
    if (!end || end[1] != ' ') return FALSE;
    g_auto(GStrv) fields = g_strsplit(end + 2, " ", 0);
    guint64 ticks;
    return g_strv_length(fields) >= 20 && decimal(fields[19], G_MAXUINT64, &ticks) && ticks == started;
}

/* Read only this process's display context. The worker itself has no desktop
 * environment. Never use an inherited DISPLAY, a TCP server, or a forwarded
 * authentication cookie. */
static gboolean display_context(int proc, char **number, char **authority)
{
    int fd = openat(proc, "environ", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return FALSE;
    FILE *file = fdopen(fd, "r");
    if (!file) { close(fd); return FALSE; }
    size_t cap = 0;
    g_autofree char *line = NULL;
    g_autofree char *display = NULL;
    while (getdelim(&line, &cap, '\0', file) >= 0) {
        if (!display && g_str_has_prefix(line, "DISPLAY=")) display = g_strdup(line + 8);
        if (!*authority && g_str_has_prefix(line, "XAUTHORITY=")) *authority = g_strdup(line + 11);
    }
    gboolean ok = !ferror(file);
    fclose(file);
    if (!ok || !display || display[0] != ':') return FALSE;
    size_t n = strspn(display + 1, "0123456789");
    if (!n || n > 8) return FALSE;
    const char *suffix = display + 1 + n;
    if (*suffix && (*suffix != '.' || !g_ascii_isdigit(suffix[1])
                    || suffix[1 + strspn(suffix + 1, "0123456789")])) return FALSE;
    *number = g_strndup(display + 1, n);
    if (!*authority) {
        struct passwd *pw = getpwuid(getuid());
        if (pw) *authority = g_build_filename(pw->pw_dir, ".Xauthority", NULL);
    }
    return TRUE;
}

static Xauth *read_cookie(const char *path, const char *number)
{
    if (!path || !g_path_is_absolute(path)) return NULL;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != getuid() || st.st_size > 1024 * 1024) {
        close(fd);
        return NULL;
    }
    FILE *file = fdopen(fd, "rb");
    if (!file) { close(fd); return NULL; }
    char hostname[256] = {0};
    if (gethostname(hostname, sizeof(hostname) - 1)) { fclose(file); return NULL; }
    Xauth *entry;
    const char cookie[] = "MIT-MAGIC-COOKIE-1";
    while ((entry = XauReadAuth(file))) {
        gboolean local = entry->family == FamilyWild || (entry->family == FamilyLocal &&
            entry->address_length == strlen(hostname) && !memcmp(entry->address, hostname, entry->address_length));
        if (local && (entry->number_length == 0 || (entry->number_length == strlen(number) &&
            !memcmp(entry->number, number, entry->number_length))) && entry->name_length == sizeof(cookie) - 1 &&
            !memcmp(entry->name, cookie, sizeof(cookie) - 1) && entry->data_length == 16) break;
        XauDisposeAuth(entry);
    }
    fclose(file);
    return entry;
}

static xcb_connection_t *connect_display(const char *number, const char *authority)
{
    struct sockaddr_un address = { .sun_family = AF_UNIX };
    g_snprintf(address.sun_path, sizeof(address.sun_path), "/tmp/.X11-unix/X%s", number);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return NULL;
    struct ucred peer;
    socklen_t len = sizeof(peer);
    /* Verify the actual connected peer before sending the display's cookie. */
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) ||
        getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) || len != sizeof(peer) ||
        (peer.uid != 0 && peer.uid != getuid())) { close(fd); return NULL; }
    Xauth *cookie = read_cookie(authority, number);
    xcb_auth_info_t auth = {0};
    if (cookie) auth = (xcb_auth_info_t){cookie->name_length, cookie->name, cookie->data_length, cookie->data};
    xcb_connection_t *conn = xcb_connect_to_fd(fd, cookie ? &auth : NULL);
    if (cookie) XauDisposeAuth(cookie);
    return conn;
}

static xcb_atom_t atom(xcb_connection_t *c, const char *name)
{
    g_autofree xcb_intern_atom_reply_t *r = xcb_intern_atom_reply(c,
        xcb_intern_atom(c, TRUE, strlen(name), name), NULL);
    return r ? r->atom : XCB_ATOM_NONE;
}

static xcb_get_property_reply_t *property(xcb_connection_t *c, xcb_window_t w, xcb_atom_t key, xcb_atom_t type)
{
    if (!key) return NULL;
    return xcb_get_property_reply(c, xcb_get_property(c, FALSE, w, key, type, 0, 16384), NULL);
}

static gboolean contains(xcb_get_property_reply_t *r, xcb_atom_t value)
{
    if (!r || r->type != XCB_ATOM_ATOM || r->format != 32 || r->bytes_after) return FALSE;
    const uint32_t *items = xcb_get_property_value(r);
    for (uint32_t i = 0; i < r->value_len; i++) if (items[i] == value) return TRUE;
    return FALSE;
}

static gboolean owned_window(xcb_connection_t *c, xcb_window_t w, uint32_t pid)
{
    /* _NET_WM_PID is supplied by the client. XRes obtains the PID from
     * the local X server for the client that actually owns this resource. */
    xcb_res_client_id_spec_t spec = {w, XCB_RES_CLIENT_ID_MASK_LOCAL_CLIENT_PID};
    g_autofree xcb_res_query_client_ids_reply_t *r = xcb_res_query_client_ids_reply(c,
        xcb_res_query_client_ids(c, 1, &spec), NULL);
    if (!r) return FALSE;
    xcb_res_client_id_value_iterator_t i = xcb_res_query_client_ids_ids_iterator(r);
    return i.rem == 1 && i.data->spec.mask == spec.mask &&
           xcb_res_client_id_value_value_length(i.data) == 1 && xcb_res_client_id_value_value(i.data)[0] == pid;
}

typedef struct {
    xcb_atom_t clients, protocols, del, types, normal, dialog;
} Atoms;

static gboolean scan_screen(xcb_connection_t *c, xcb_window_t root, const Atoms *a,
                            uint32_t pid, xcb_window_t *found)
{
    g_autofree xcb_get_property_reply_t *list = property(c, root, a->clients, XCB_ATOM_WINDOW);
    g_autofree xcb_query_tree_reply_t *tree = NULL;
    const xcb_window_t *windows;
    unsigned count;
    if (list && list->type != XCB_ATOM_NONE) {
        if (list->type != XCB_ATOM_WINDOW || list->format != 32 || list->bytes_after) return FALSE;
        count = list->value_len;
        windows = xcb_get_property_value(list);
    } else {
        /* A bare X server has direct top-level children and no reparenting WM. */
        tree = xcb_query_tree_reply(c, xcb_query_tree(c, root), NULL);
        if (!tree) return FALSE;
        windows = xcb_query_tree_children(tree);
        count = xcb_query_tree_children_length(tree);
    }
    for (unsigned i = 0; i < count; i++) {
        xcb_window_t w = windows[i];
        if (!owned_window(c, w, pid)) continue;
        g_autofree xcb_get_window_attributes_reply_t *attrs = xcb_get_window_attributes_reply(c,
            xcb_get_window_attributes(c, w), NULL);
        if (!attrs) return FALSE;
        if (attrs->override_redirect || (tree && attrs->map_state == XCB_MAP_STATE_UNMAPPED)) continue;
        g_autofree xcb_get_property_reply_t *protocols = property(c, w, a->protocols, XCB_ATOM_ATOM);
        g_autofree xcb_get_property_reply_t *type = property(c, w, a->types, XCB_ATOM_ATOM);
        if (!contains(protocols, a->del) || !contains(type, a->normal) || contains(type, a->dialog) || *found)
            return FALSE;
        *found = w;
    }
    return TRUE;
}

int main(int argc, char **argv)
{
    guint64 pid, started;
    if (getuid() == 0 || getuid() != geteuid() || argc != 3 ||
        !decimal(argv[1], INT_MAX, &pid) || !decimal(argv[2], G_MAXUINT64, &started)) return 1;
    alarm(5);
    g_autofree char *proc_path = g_strdup_printf("/proc/%u", (unsigned)pid);
    int proc = open(proc_path, O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    g_autofree char *number = NULL, *authority = NULL;
    if (proc < 0 || !same_firefox(proc, started) || !display_context(proc, &number, &authority)) return 1;
    xcb_connection_t *c = connect_display(number, authority);
    if (!c || xcb_connection_has_error(c)) return 1;
    Atoms a = {atom(c, "_NET_CLIENT_LIST"), atom(c, "WM_PROTOCOLS"), atom(c, "WM_DELETE_WINDOW"),
               atom(c, "_NET_WM_WINDOW_TYPE"), atom(c, "_NET_WM_WINDOW_TYPE_NORMAL"), atom(c, "_NET_WM_WINDOW_TYPE_DIALOG")};
    if (!a.protocols || !a.del || !a.types || !a.normal) return 1;
    xcb_window_t w = XCB_WINDOW_NONE;
    xcb_screen_iterator_t screens = xcb_setup_roots_iterator(xcb_get_setup(c));
    for (; screens.rem; xcb_screen_next(&screens))
        if (!scan_screen(c, screens.data->root, &a, pid, &w)) return 1;
    if (!w || !same_firefox(proc, started)) return 1;
    /* Keep the last server-side ownership check and the event atomic with
     * respect to destruction/reuse of the XID. Never force-close a window. */
    xcb_grab_server(c);
    gboolean ok = owned_window(c, w, pid);
    if (ok) {
        xcb_client_message_event_t ev = {.response_type = XCB_CLIENT_MESSAGE, .format = 32,
                                        .window = w, .type = a.protocols};
        ev.data.data32[0] = a.del;
        ev.data.data32[1] = XCB_CURRENT_TIME;
        g_autofree xcb_generic_error_t *err = xcb_request_check(c,
            xcb_send_event_checked(c, FALSE, w, XCB_EVENT_MASK_NO_EVENT, (const char *)&ev));
        ok = !err && !xcb_connection_has_error(c);
    }
    xcb_ungrab_server(c);
    xcb_flush(c);
    xcb_disconnect(c);
    close(proc);
    return ok ? 0 : 1;
}
