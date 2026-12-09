// SPDX-License-Identifier: Apache-2.0
/* Compile as "firefox" on a private Xvfb. Assert delivery at the X11 client,
 * including denial for stale PID identity, ambiguous windows and spoofed PID. */
#include <glib.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <xcb/xcb.h>

static xcb_atom_t intern(xcb_connection_t *c, const char *n)
{
    g_autofree xcb_intern_atom_reply_t *r = xcb_intern_atom_reply(c, xcb_intern_atom(c, FALSE, strlen(n), n), NULL);
    g_assert_nonnull(r);
    return r->atom;
}

static xcb_window_t window_new(xcb_connection_t *c, xcb_screen_t *screen, gboolean modal)
{
    xcb_window_t w = xcb_generate_id(c);
    xcb_create_window(c, XCB_COPY_FROM_PARENT, w, screen->root, 0, 0, 50, 50,
                      0, XCB_WINDOW_CLASS_INPUT_OUTPUT, screen->root_visual, 0, NULL);
    xcb_atom_t del = intern(c, "WM_DELETE_WINDOW");
    xcb_atom_t type = intern(c, modal ? "_NET_WM_WINDOW_TYPE_DIALOG" : "_NET_WM_WINDOW_TYPE_NORMAL");
    xcb_change_property(c, XCB_PROP_MODE_REPLACE, w, intern(c, "WM_PROTOCOLS"), XCB_ATOM_ATOM, 32, 1, &del);
    xcb_change_property(c, XCB_PROP_MODE_REPLACE, w, intern(c, "_NET_WM_WINDOW_TYPE"), XCB_ATOM_ATOM, 32, 1, &type);
    xcb_map_window(c, w);
    return w;
}

static char *identity_ticks(pid_t pid, gboolean stale)
{
    g_autofree char *path = g_strdup_printf("/proc/%d/stat", pid);
    g_autofree char *stat = NULL;
    g_assert_true(g_file_get_contents(path, &stat, NULL, NULL));
    g_auto(GStrv) fields = g_strsplit(strrchr(stat, ')') + 2, " ", 0);
    return g_strdup_printf("%" G_GUINT64_FORMAT, g_ascii_strtoull(fields[19], NULL, 10) + stale);
}

int main(int argc, char **argv)
{
    g_assert_cmpint(argc, ==, 3);
    const char *mode = argv[2];
    gboolean expected = g_str_equal(mode, "one") || g_str_equal(mode, "managed");
    gboolean spoof = g_str_equal(mode, "spoof");
    gboolean managed = g_str_equal(mode, "managed") || g_str_equal(mode, "managed-two");
    int pipefd[2];
    pid_t target = getpid();
    if (spoof) {
        g_assert_cmpint(pipe(pipefd), ==, 0);
        target = fork();
        g_assert_cmpint(target, >=, 0);
        if (target == 0) {
            close(pipefd[1]);
            char done;
            (void)read(pipefd[0], &done, 1);
            _exit(0);
        }
        close(pipefd[0]);
    }
    int index = 0;
    xcb_connection_t *c = xcb_connect(NULL, &index);
    g_assert_cmpint(xcb_connection_has_error(c), ==, 0);
    xcb_screen_iterator_t screens = xcb_setup_roots_iterator(xcb_get_setup(c));
    for (int i = 0; i < index; i++) xcb_screen_next(&screens);
    xcb_window_t windows[2] = {window_new(c, screens.data, g_str_equal(mode, "dialog")), XCB_WINDOW_NONE};
    unsigned count = 1;
    if (g_str_equal(mode, "two") || g_str_equal(mode, "managed-two")) {
        windows[count++] = window_new(c, screens.data, FALSE);
    }
    if (spoof) xcb_change_property(c, XCB_PROP_MODE_REPLACE, windows[0], intern(c, "_NET_WM_PID"),
                                   XCB_ATOM_CARDINAL, 32, 1, &target);
    if (managed) xcb_change_property(c, XCB_PROP_MODE_REPLACE, screens.data->root, intern(c, "_NET_CLIENT_LIST"),
                                     XCB_ATOM_WINDOW, 32, count, windows);
    xcb_atom_t protocols = intern(c, "WM_PROTOCOLS"), del = intern(c, "WM_DELETE_WINDOW");
    g_autofree char *name = g_strdup_printf("%d", target);
    g_autofree char *started = identity_ticks(target, g_str_equal(mode, "stale"));
    char *args[] = {argv[1], name, started, NULL};
    int status;
    g_assert_true(g_spawn_sync(NULL, args, NULL, 0, NULL, NULL, NULL, NULL, &status, NULL));
    g_assert_true(WIFEXITED(status));
    g_assert_cmpint(WEXITSTATUS(status), ==, expected ? 0 : 1);
    gboolean received = FALSE;
    xcb_generic_event_t *event;
    while ((event = xcb_poll_for_event(c))) {
        if ((event->response_type & 0x7f) == XCB_CLIENT_MESSAGE) {
            xcb_client_message_event_t *msg = (xcb_client_message_event_t *)event;
            g_assert_cmpuint(msg->window, ==, windows[0]);
            g_assert_cmpuint(msg->type, ==, protocols);
            g_assert_cmpuint(msg->data.data32[0], ==, del);
            received = TRUE;
        }
        free(event);
    }
    g_assert_cmpint(received, ==, expected);
    if (spoof) { close(pipefd[1]); waitpid(target, NULL, 0); }
    if (managed) xcb_delete_property(c, screens.data->root, intern(c, "_NET_CLIENT_LIST"));
    xcb_disconnect(c);
    g_print("ok - %s\n", mode);
    return 0;
}
