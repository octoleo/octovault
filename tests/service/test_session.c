/* SPDX-License-Identifier: Apache-2.0 */
#include <gio/gio.h>
#include <stdarg.h>
#include <json-glib/json-glib.h>
static void test_bus_call(GDBusConnection *, const gchar *, const gchar *, const gchar *, const gchar *, GVariant *, const GVariantType *, GDBusCallFlags, gint, GCancellable *, GAsyncReadyCallback, gpointer);
static GVariant *test_bus_finish(GDBusConnection *, GAsyncResult *, GError **);
static GVariant *test_bus_call_sync(GDBusConnection *, const gchar *, const gchar *, const gchar *, const gchar *, GVariant *, const GVariantType *, GDBusCallFlags, gint, GCancellable *, GError **);
static guint test_timeout_add(guint, GSourceFunc, gpointer);
static GSubprocess *test_start_process(GSubprocessFlags, GError **, const gchar *, ...);
#define g_dbus_connection_call test_bus_call
#define g_dbus_connection_call_finish test_bus_finish
#define g_dbus_connection_call_sync test_bus_call_sync
#define g_timeout_add test_timeout_add
#define g_subprocess_new test_start_process
#define main observer_main
#include "../../src/session/main.c"
#undef main
#undef g_dbus_connection_call
#undef g_dbus_connection_call_finish
#undef g_dbus_connection_call_sync
#undef g_timeout_add
#undef g_subprocess_new
static GPtrArray *events, *launches;
static gboolean hold_requests;
static EventJob *held_job;
static GAsyncReadyCallback held_callback;
static GVariant *next_reply;
static GError *next_error;
static guint poll_delay;
static GSourceFunc scheduled_poll;
static gpointer scheduled_data;
static gboolean spawn_fails;
static guint spawn_attempts, notifications, discovery_only;
static gchar last_body[512];
static GHashTable *last_skip;
static OvPromptExit prompt_status;
typedef struct {
    const gchar *method, *path;
    GVariant *reply;
} SyncCall;
static GQueue sync_calls = G_QUEUE_INIT;
static void expect_sync(const gchar *method, const gchar *path, GVariant *reply) {
    SyncCall *call = g_new0(SyncCall, 1);
    call->method = method; call->path = path;
    call->reply = reply ? g_variant_ref_sink(reply) : NULL;
    g_queue_push_tail(&sync_calls, call);
}
static GVariant *test_bus_call_sync(GDBusConnection *connection, const gchar *name, const gchar *path, const gchar *interface, const gchar *method, GVariant *parameters, const GVariantType *reply_type, GDBusCallFlags flags, gint timeout, GCancellable *cancel, GError **error) {
    (void)connection; (void)interface; (void)reply_type; (void)flags; (void)timeout; (void)cancel; (void)error;
    if (!strcmp(method, "IsSessionRunning")) g_assert_cmpstr(name, ==, ":1.200");
    else if (!strcmp(method, "GetActive")) g_assert_cmpstr(name, ==, "org.gnome.ScreenSaver");
    else g_assert_cmpstr(name, ==, "org.freedesktop.login1");
    SyncCall *call = g_queue_pop_head(&sync_calls);
    g_assert_nonnull(call);
    g_assert_cmpstr(method, ==, call->method); g_assert_cmpstr(path, ==, call->path);
    if (parameters) g_variant_unref(g_variant_ref_sink(parameters));
    GVariant *reply = call->reply; g_free(call); return reply;
}
static void test_bus_call(GDBusConnection *connection, const gchar *name, const gchar *path, const gchar *interface, const gchar *method, GVariant *parameters, const GVariantType *reply_type, GDBusCallFlags flags, gint timeout, GCancellable *cancel, GAsyncReadyCallback callback, gpointer data) {
    (void)connection; (void)name; (void)path; (void)interface; (void)reply_type;
    (void)flags; (void)timeout; (void)cancel;
    g_variant_ref_sink(parameters);
    if (g_str_equal(method, "Notify")) {
        const gchar *body;
        g_variant_get_child(parameters, 4, "&s", &body);
        g_strlcpy(last_body, body, sizeof(last_body));
        notifications++; g_assert_null(callback); g_assert_null(data); g_variant_unref(parameters); return;
    }
    if (g_str_equal(method, "Submit")) {
        const gchar *document;
        g_variant_get(parameters, "(&s)", &document);
        JsonParser *parser = json_parser_new();
        g_assert_true(json_parser_load_from_data(parser, document, -1, NULL));
        JsonObject *request = json_node_get_object(json_parser_get_root(parser));
        g_hash_table_remove_all(last_skip);
        JsonNode *skip = json_object_get_member(request, "offer_skip");
        if (skip) {
            JsonArray *keys = json_node_get_array(skip);
            for (guint i = 0; i < json_array_get_length(keys); i++) {
                const gchar *key = json_array_get_string_element(keys, i);
                g_assert_true(valid_ref(key)); g_assert_true(g_hash_table_add(last_skip, g_strdup(key)));
            }
        }
        JsonObject *params = json_object_get_object_member(request, "params");
        if (g_str_equal(json_object_get_string_member(params, "event"), "token")) {
            g_assert_cmpstr(json_object_get_string_member(params, "token_id"), ==, ((EventJob *)data)->uuid);
            g_assert_false(json_object_has_member(params, "drive_uuid"));
        }
        if (json_object_get_boolean_member_with_default(params, "offers_only", FALSE)) discovery_only++;
        g_ptr_array_add(events, g_strdup(json_object_get_string_member(params, "event")));
        g_object_unref(parser);
    } else g_assert_cmpstr(method, ==, "GetJob");
    g_variant_unref(parameters);
    if (hold_requests) {
        g_assert_null(held_job);
        held_job = data; held_callback = callback;
    } else event_job_free(data);
}
static GVariant *test_bus_finish(GDBusConnection *connection, GAsyncResult *result, GError **error) {
    (void)connection; (void)result;
    if (next_error) g_propagate_error(error, g_steal_pointer(&next_error));
    return g_steal_pointer(&next_reply);
}
static guint test_timeout_add(guint delay, GSourceFunc callback, gpointer data) {
    g_assert_null(scheduled_poll);
    poll_delay = delay; scheduled_poll = callback; scheduled_data = data;
    return 1;
}
static void respond_with_error(GVariant *reply, GError *error) {
    EventJob *job = held_job;
    GAsyncReadyCallback callback = held_callback;
    g_assert_nonnull(job); g_assert_nonnull(callback);
    held_job = NULL; held_callback = NULL;
    next_reply = reply ? g_variant_ref_sink(reply) : NULL;
    next_error = error;
    callback(NULL, NULL, job);
    g_assert_null(next_reply); g_assert_null(next_error);
}
static void respond(GVariant *reply, const gchar *error_name) {
    respond_with_error(reply, error_name ? g_dbus_error_new_for_dbus_error(error_name, "Test service error") : NULL);
}
static void run_poll(void) {
    GSourceFunc callback = scheduled_poll;
    gpointer data = scheduled_data;
    g_assert_nonnull(callback);
    scheduled_poll = NULL; scheduled_data = NULL;
    g_assert_cmpint(callback(data), ==, G_SOURCE_REMOVE);
}
static GSubprocess *test_start_process(GSubprocessFlags flags, GError **error, const gchar *program, ...) {
    g_assert_cmpstr(program, ==, "/usr/libexec/octovault/unlock-prompt");
    va_list args;
    va_start(args, program);
    g_assert_cmpstr(va_arg(args, const gchar *), ==, "--offer");
    const gchar *offer = va_arg(args, const gchar *);
    g_assert_cmpuint(strlen(offer), ==, 32);
    g_assert_null(va_arg(args, const gchar *));
    va_end(args);
    spawn_attempts++;
    if (spawn_fails) {
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_FAILED, "Test launch failure");
        return NULL;
    }
    g_ptr_array_add(launches, g_strdup(offer));
    g_autofree gchar *status = g_strdup_printf("%d", prompt_status);
    return g_subprocess_new(flags, error, "/bin/sh", "-c", "exit \"$1\"", "prompt", status, NULL);
}
static void finish_prompts(void) {
    while (unlock_prompt) g_main_context_iteration(NULL, TRUE);
}
static void properties(gboolean active, gboolean locked) {
    GVariantBuilder builder; g_variant_builder_init(&builder, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&builder, "{sv}", "State", g_variant_new_string(active ? "active" : "online"));
    g_variant_builder_add(&builder, "{sv}", "Active", g_variant_new_boolean(active));
    g_variant_builder_add(&builder, "{sv}", "LockedHint", g_variant_new_boolean(locked));
    GVariant *value = g_variant_ref_sink(g_variant_builder_end(&builder)); session_properties(value); g_variant_unref(value);
}
static void screen(gboolean locked) {
    GVariant *value = g_variant_ref_sink(g_variant_new("(b)", locked)); lock_signal(NULL, NULL, NULL, NULL, NULL, value, NULL); g_variant_unref(value);
}
static void reset(void) {
    finish_prompts();
    g_assert_null(held_job); g_assert_null(scheduled_poll); g_assert_cmpuint(pending_jobs, ==, 0);
    g_assert_true(g_queue_is_empty(&sync_calls));
    g_clear_pointer(&login_session_path, g_free);
    g_clear_pointer(&bound_graphical_path, g_free);
    g_clear_pointer(&display_user_path, g_free);
    g_clear_pointer(&gnome_owner, g_free);
    session_known = desktop_active = session_state_active = screensaver_locked = login_offered = FALSE;
    was_locked = unlock_due = resume_pending = preparing_transition = exiting = gnome_expected = screen_check_pending = FALSE;
    gnome_ready = TRUE;
    if (retry_source) { g_source_remove(retry_source); retry_source = 0; }
    retry_delay = 1; prompt_status = OV_PROMPT_OPENED; notifications = discovery_only = 0;
    retry_screen_lock = FALSE;
    lock_notice = offer_notice = (DesktopNotice){0};
    last_body[0] = 0;
    g_assert_cmpuint(pending_login_events, ==, 0);
    g_hash_table_remove_all(finished_unlock_keys); g_hash_table_remove_all(finished_login_keys); g_hash_table_remove_all(retry_events);
    logind_locked = TRUE; desktop_generation = pending_jobs = 0;
    idle_pending = hold_requests = FALSE; poll_delay = 0;
    spawn_fails = FALSE; spawn_attempts = 0;
    g_hash_table_remove_all(pending_unlock_ids); g_ptr_array_set_size(events, 0); g_ptr_array_set_size(launches, 0);
}
static void add_offer(const gchar *ref) {
    EventJob job = {.event = "login", .desktop_generation = desktop_generation};
    queue_offer(&job, ref, ref);
}
static void run_retry(void) {
    g_assert_cmpuint(retry_source, !=, 0);
    g_source_remove(retry_source);
    retry_discovery(NULL);
}
static void security_key_arrivals(void) {
    reset();
    const gchar *pgp = "{\"id\":\"pgp-D2760001240102010006000000010000\"}";
    const gchar *usb = "{\"id\":\"usb-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}";
    g_autofree gchar *single = g_strdup_printf("[%s]", pgp);
    g_autofree gchar *both = g_strdup_printf("[%s,%s]", pgp, usb);
    g_autofree gchar *reordered = g_strdup_printf("[%s,%s]", usb, pgp);
    card_scan(single);
    g_assert_cmpuint(events->len, ==, 1);
    g_assert_cmpstr(g_ptr_array_index(events, 0), ==, "token");
    card_scan(both);
    card_scan("[{\"id\":\"invalid\"}]");
    card_scan(reordered);
    g_assert_cmpuint(events->len, ==, 2);
    card_scan(single);
    g_assert_cmpuint(events->len, ==, 2);
    card_scan(both);
    g_assert_cmpuint(events->len, ==, 3);
    g_clear_pointer(&card_identities, g_hash_table_unref);
}

static void login_waits_for_desktop(void) {
    reset(); properties(FALSE, TRUE); properties(TRUE, TRUE); g_assert_cmpuint(events->len, ==, 0);
    properties(TRUE, FALSE); properties(TRUE, FALSE); g_assert_cmpuint(events->len, ==, 1);
    g_assert_cmpstr(g_ptr_array_index(events, 0), ==, "login");
}
static void lock_sources_are_deduplicated(void) {
    reset(); properties(TRUE, FALSE); screen(TRUE); properties(TRUE, TRUE);
    g_assert_cmpuint(events->len, ==, 2); g_assert_cmpstr(g_ptr_array_index(events, 1), ==, "screen-lock");
    screen(FALSE); g_assert_cmpuint(events->len, ==, 2);
    properties(TRUE, FALSE); screen(FALSE); g_assert_cmpuint(events->len, ==, 3);
    g_assert_cmpstr(g_ptr_array_index(events, 2), ==, "screen-unlock");
}
static void requests_wait_and_launch_once(void) {
    reset(); properties(TRUE, FALSE); screen(TRUE); properties(TRUE, TRUE);
    add_offer("853a3a3a293944f5a6f98c4fcadabfa3"); launch_pending_unlocks();
    g_assert_cmpuint(launches->len, ==, 0);
    properties(TRUE, FALSE); screen(FALSE); launch_pending_unlocks();
    g_assert_cmpuint(launches->len, ==, 1); g_assert_cmpstr(g_ptr_array_index(launches, 0), ==, "853a3a3a293944f5a6f98c4fcadabfa3");
    screen(TRUE); g_assert_cmpuint(g_hash_table_size(pending_unlock_ids), ==, 0);
}
static void multiple_offers_use_separate_dialogs(void) {
    reset(); properties(TRUE, FALSE);
    add_offer("11111111111111111111111111111111");
    add_offer("22222222222222222222222222222222");
    launch_pending_unlocks();
    g_assert_cmpuint(launches->len, ==, 1);
    launch_pending_unlocks();
    g_assert_cmpuint(launches->len, ==, 1);
    finish_prompts();
    g_assert_cmpuint(launches->len, ==, 2);
    g_assert_cmpstr(g_ptr_array_index(launches, 0), !=, g_ptr_array_index(launches, 1));
    g_assert_cmpuint(g_hash_table_size(pending_unlock_ids), ==, 0);
}
static void resume_waits_for_unlock(void) {
    reset(); properties(TRUE, FALSE); screen(TRUE); properties(TRUE, TRUE);
    resume_pending = TRUE; desktop_state_changed(); g_assert_cmpuint(events->len, ==, 2);
    properties(TRUE, FALSE); screen(FALSE); g_assert_cmpuint(events->len, ==, 4);
    g_assert_cmpstr(g_ptr_array_index(events, 2), ==, "screen-unlock");
    g_assert_cmpstr(g_ptr_array_index(events, 3), ==, "resume");
}
static void primary_display_checks_owner(void) {
    GVariantBuilder builder;
    g_variant_builder_init(&builder, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&builder, "{sv}", "UID", g_variant_new_uint32((guint32)getuid()));
    g_variant_builder_add(&builder, "{sv}", "Display", g_variant_new("(so)", "c1", "/org/freedesktop/login1/session/c1"));
    GVariant *value = g_variant_ref_sink(g_variant_builder_end(&builder));
    gchar *path = primary_display_path(value);
    g_assert_cmpstr(path, ==, "/org/freedesktop/login1/session/c1"); g_free(path); g_variant_unref(value);
    g_variant_builder_init(&builder, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&builder, "{sv}", "UID", g_variant_new_uint32((guint32)getuid() + 1));
    g_variant_builder_add(&builder, "{sv}", "Display", g_variant_new("(so)", "c1", "/org/freedesktop/login1/session/c1"));
    value = g_variant_ref_sink(g_variant_builder_end(&builder));
    g_assert_null(primary_display_path(value)); g_variant_unref(value);
}
static GVariant *session_reply(const gchar *type, const gchar *class, guint32 uid, gboolean active, gboolean locked) {
    GVariantBuilder builder; g_variant_builder_init(&builder, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&builder, "{sv}", "User", g_variant_new("(uo)", uid, "/org/freedesktop/login1/user/test"));
    g_variant_builder_add(&builder, "{sv}", "Type", g_variant_new_string(type));
    g_variant_builder_add(&builder, "{sv}", "Class", g_variant_new_string(class));
    g_variant_builder_add(&builder, "{sv}", "State", g_variant_new_string(active ? "active" : "online"));
    g_variant_builder_add(&builder, "{sv}", "Active", g_variant_new_boolean(active));
    g_variant_builder_add(&builder, "{sv}", "LockedHint", g_variant_new_boolean(locked));
    return g_variant_new("(a{sv})", &builder);
}
static GVariant *display_reply(guint32 uid, const gchar *id, const gchar *path) {
    GVariantBuilder builder; g_variant_builder_init(&builder, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&builder, "{sv}", "UID", g_variant_new_uint32(uid));
    g_variant_builder_add(&builder, "{sv}", "Display", g_variant_new("(so)", id, path));
    return g_variant_new("(a{sv})", &builder);
}
static void expect_manager_session(void) {
    expect_sync("GetSessionByPID", "/org/freedesktop/login1", g_variant_new("(o)", "/org/freedesktop/login1/session/manager"));
    expect_sync("GetAll", "/org/freedesktop/login1/session/manager", session_reply("unspecified", "manager", getuid(), TRUE, FALSE));
    expect_sync("GetUserByPID", "/org/freedesktop/login1", g_variant_new("(o)", "/org/freedesktop/login1/user/test"));
}
static void manager_session_follows_graphical_display(void) {
    reset(); hold_requests = TRUE;
    expect_manager_session();
    expect_sync("GetAll", "/org/freedesktop/login1/user/test", display_reply(getuid(), "desktop", "/org/freedesktop/login1/session/desktop"));
    expect_sync("GetAll", "/org/freedesktop/login1/session/desktop", session_reply("wayland", "user", getuid(), TRUE, FALSE));
    g_assert_cmpint(refresh_session_state(NULL), ==, G_SOURCE_CONTINUE);
    g_assert_true(g_queue_is_empty(&sync_calls));
    g_assert_cmpstr(login_session_path, ==, "/org/freedesktop/login1/session/desktop");
    g_assert_cmpuint(events->len, ==, 1); g_assert_cmpstr(g_ptr_array_index(events, 0), ==, "login");
    g_assert_cmpuint(launches->len, ==, 0);
    respond(g_variant_new("(s)", "login-job"), NULL);
    respond(g_variant_new("(s)", "{\"state\":\"succeeded\",\"result\":{\"data\":{\"unlock_requests\":[\"853a3a3a293944f5a6f98c4fcadabfa3\"]}}}"), NULL);
    g_assert_cmpuint(launches->len, ==, 1); g_assert_cmpstr(g_ptr_array_index(launches, 0), ==, "853a3a3a293944f5a6f98c4fcadabfa3");
    expect_sync("GetAll", "/org/freedesktop/login1/session/desktop", session_reply("wayland", "user", getuid(), TRUE, FALSE));
    refresh_session_state(NULL);
    g_assert_true(g_queue_is_empty(&sync_calls)); g_assert_cmpuint(events->len, ==, 1); g_assert_cmpuint(launches->len, ==, 1);
}
static void display_discovery_waits_and_checks_owner(void) {
    reset();
    expect_manager_session();
    expect_sync("GetAll", "/org/freedesktop/login1/user/test", display_reply(getuid(), "", "/"));
    refresh_session_state(NULL);
    g_assert_false(session_known); g_assert_null(login_session_path); g_assert_cmpuint(events->len, ==, 0);
    expect_manager_session();
    expect_sync("GetAll", "/org/freedesktop/login1/user/test", display_reply(getuid() + 1, "other", "/org/freedesktop/login1/session/other"));
    refresh_session_state(NULL);
    g_assert_false(session_known); g_assert_null(login_session_path); g_assert_cmpuint(events->len, ==, 0);
    expect_manager_session();
    expect_sync("GetAll", "/org/freedesktop/login1/user/test", display_reply(getuid(), "other", "/org/freedesktop/login1/session/other"));
    expect_sync("GetAll", "/org/freedesktop/login1/session/other", session_reply("wayland", "user", getuid() + 1, TRUE, FALSE));
    refresh_session_state(NULL);
    g_assert_false(session_known); g_assert_null(login_session_path); g_assert_cmpuint(events->len, ==, 0);
    g_assert_true(g_queue_is_empty(&sync_calls));
}
static void direct_graphical_session_waits_for_unlock(void) {
    reset();
    expect_sync("GetSessionByPID", "/org/freedesktop/login1", g_variant_new("(o)", "/org/freedesktop/login1/session/desktop"));
    expect_sync("GetAll", "/org/freedesktop/login1/session/desktop", session_reply("x11", "user", getuid(), TRUE, TRUE));
    refresh_session_state(NULL);
    g_assert_true(session_known); g_assert_cmpuint(events->len, ==, 0);
    expect_sync("GetAll", "/org/freedesktop/login1/session/desktop", session_reply("x11", "user", getuid(), TRUE, FALSE));
    refresh_session_state(NULL);
    g_assert_cmpuint(events->len, ==, 1); g_assert_cmpstr(g_ptr_array_index(events, 0), ==, "login");
    g_assert_true(g_queue_is_empty(&sync_calls));
}
static void login_submission_failure_retries(void) {
    reset(); hold_requests = TRUE;
    properties(TRUE, FALSE); properties(TRUE, FALSE);
    g_assert_cmpuint(events->len, ==, 1);
    g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "*event login was not accepted*");
    respond(NULL, "org.freedesktop.DBus.Error.ServiceUnknown"); g_test_assert_expected_messages();
    g_assert_true(login_offered); g_assert_cmpuint(g_hash_table_size(retry_events), ==, 1);
    g_assert_cmpuint(pending_jobs, ==, 0);
    run_retry();
    g_assert_cmpuint(events->len, ==, 2);
    g_assert_cmpstr(g_ptr_array_index(events, 1), ==, "login");
    respond(g_variant_new("(s)", "retried-login-job"), NULL);
    respond(g_variant_new("(s)", "{\"state\":\"succeeded\",\"result\":{\"data\":{\"unlock_requests\":[\"853a3a3a293944f5a6f98c4fcadabfa3\"]}}}"), NULL);
    g_assert_true(login_offered); g_assert_cmpuint(launches->len, ==, 1);
    properties(TRUE, FALSE); g_assert_cmpuint(events->len, ==, 2); g_assert_cmpuint(launches->len, ==, 1);
}
static void failed_prompt_launch_retries(void) {
    reset(); properties(TRUE, FALSE);
    add_offer("853a3a3a293944f5a6f98c4fcadabfa3");
    spawn_fails = TRUE;
    g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "*Could not display the vault unlock prompt*");
    launch_pending_unlocks(); g_test_assert_expected_messages();
    g_assert_cmpuint(launches->len, ==, 0); g_assert_cmpuint(spawn_attempts, ==, 1);
    spawn_fails = FALSE; hold_requests = TRUE; run_retry();
    respond(g_variant_new("(s)", "renewed"), NULL);
    respond(g_variant_new("(s)", "{\"state\":\"succeeded\",\"result\":{\"data\":{\"unlock_requests\":[\"853a3a3a293944f5a6f98c4fcadabfa3\"]}}}"), NULL);
    properties(TRUE, FALSE); properties(TRUE, FALSE);
    g_assert_cmpuint(launches->len, ==, 1); g_assert_cmpuint(spawn_attempts, ==, 2);
}
static void delayed_login_job_keeps_unlock_offer(void) {
    reset(); hold_requests = TRUE; properties(TRUE, FALSE);
    respond(g_variant_new("(s)", "slow-login-job"), NULL);
    held_job->deadline = g_get_monotonic_time() - G_TIME_SPAN_SECOND;
    respond(g_variant_new("(s)", "{\"state\":\"queued\"}"), NULL);
    g_assert_cmpuint(pending_jobs, ==, 1); g_assert_cmpuint(poll_delay, ==, 1000);
    properties(TRUE, FALSE); g_assert_cmpuint(events->len, ==, 1);
    run_poll();
    g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "*Could not obtain OctoVault event status*");
    respond_with_error(NULL, g_error_new_literal(G_IO_ERROR, G_IO_ERROR_TIMED_OUT, "Timeout reached"));
    g_test_assert_expected_messages();
    g_assert_cmpuint(pending_jobs, ==, 1);
    g_assert_cmpstr(((EventJob *)scheduled_data)->id, ==, "slow-login-job");
    properties(TRUE, FALSE); g_assert_cmpuint(events->len, ==, 1);
    run_poll();
    g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "*Could not obtain OctoVault event status*");
    respond(NULL, "org.freedesktop.DBus.Error.NoReply"); g_test_assert_expected_messages();
    g_assert_cmpuint(pending_jobs, ==, 1); g_assert_cmpuint(launches->len, ==, 0);
    run_poll();
    respond(g_variant_new("(s)", "{\"state\":\"succeeded\",\"result\":{\"data\":{\"unlock_requests\":[\"853a3a3a293944f5a6f98c4fcadabfa3\"]}}}"), NULL);
    g_assert_cmpuint(pending_jobs, ==, 0); g_assert_null(scheduled_poll);
    properties(TRUE, FALSE);
    g_assert_cmpuint(events->len, ==, 1); g_assert_cmpuint(launches->len, ==, 1);
    g_assert_cmpstr(g_ptr_array_index(launches, 0), ==, "853a3a3a293944f5a6f98c4fcadabfa3");
}
static void idle_jobs_are_coalesced_until_completion(void) {
    reset(); hold_requests = TRUE;
    submit_event("idle", NULL, 60, FALSE, FALSE);
    submit_event("idle", NULL, 90, FALSE, FALSE);
    g_assert_cmpuint(events->len, ==, 1); g_assert_cmpuint(pending_jobs, ==, 1);
    g_assert_true(idle_pending);
    respond(g_variant_new("(s)", "idle-job"), NULL);
    held_job->deadline = g_get_monotonic_time() - G_TIME_SPAN_SECOND;
    respond(g_variant_new("(s)", "{\"state\":\"queued\"}"), NULL);
    g_assert_true(idle_pending); g_assert_cmpuint(pending_jobs, ==, 1);
    g_assert_cmpuint(poll_delay, ==, 1000);
    g_assert_cmpstr(((EventJob *)scheduled_data)->id, ==, "idle-job");
    submit_event("idle", NULL, 120, FALSE, FALSE);
    g_assert_cmpuint(events->len, ==, 1);
    run_poll(); respond(g_variant_new("(s)", "{\"state\":\"running\"}"), NULL);
    g_assert_true(idle_pending); g_assert_cmpuint(pending_jobs, ==, 1);
    run_poll(); respond(g_variant_new("(s)", "{\"state\":\"succeeded\"}"), NULL);
    g_assert_false(idle_pending); g_assert_cmpuint(pending_jobs, ==, 0);
    submit_event("idle", NULL, 150, FALSE, FALSE);
    g_assert_cmpuint(events->len, ==, 2);
    respond(g_variant_new("(s)", "next-idle-job"), NULL);
    respond(g_variant_new("(s)", "{\"state\":\"cancelled\"}"), NULL);
    g_assert_false(idle_pending); g_assert_cmpuint(pending_jobs, ==, 0);
}
static void idle_errors_allow_retry(void) {
    reset(); hold_requests = TRUE;
    submit_event("idle", NULL, 60, FALSE, FALSE);
    g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "*was not accepted*");
    respond(NULL, "io.vdm.OctoVault1.Busy"); g_test_assert_expected_messages();
    g_assert_false(idle_pending); g_assert_cmpuint(pending_jobs, ==, 0);
    const gchar *errors[] = { "io.vdm.OctoVault1.NotFound", "org.freedesktop.DBus.Error.ServiceUnknown" };
    for (guint i = 0; i < G_N_ELEMENTS(errors); i++) {
        submit_event("idle", NULL, 90, FALSE, FALSE);
        respond(g_variant_new("(s)", "expired-or-restarted-job"), NULL);
        g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "*Could not obtain OctoVault event status*");
        respond(NULL, errors[i]); g_test_assert_expected_messages();
        g_assert_false(idle_pending); g_assert_cmpuint(pending_jobs, ==, 0);
    }
    submit_event("idle", NULL, 120, FALSE, FALSE);
    respond(g_variant_new("(s)", "failed-idle-job"), NULL);
    respond(g_variant_new("(s)", "{\"state\":\"failed\"}"), NULL);
    g_assert_false(idle_pending); g_assert_cmpuint(pending_jobs, ==, 0);
    g_assert_cmpuint(events->len, ==, 4);
}
static void idle_status_timeouts_keep_tracking(void) {
    reset(); hold_requests = TRUE;
    submit_event("idle", NULL, 60, FALSE, FALSE);
    respond(g_variant_new("(s)", "slow-idle-job"), NULL);
    held_job->deadline = g_get_monotonic_time() - G_TIME_SPAN_SECOND;
    GError *errors[] = {
        g_error_new_literal(G_IO_ERROR, G_IO_ERROR_TIMED_OUT, "Timeout reached"),
        g_dbus_error_new_for_dbus_error("org.freedesktop.DBus.Error.NoReply", "No reply"),
        g_dbus_error_new_for_dbus_error("org.freedesktop.DBus.Error.Timeout", "Timeout"),
        g_dbus_error_new_for_dbus_error("org.freedesktop.DBus.Error.TimedOut", "Timed out")
    };
    for (guint i = 0; i < G_N_ELEMENTS(errors); i++) {
        g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "*Could not obtain OctoVault event status*");
        respond_with_error(NULL, errors[i]); g_test_assert_expected_messages();
        g_assert_true(idle_pending); g_assert_cmpuint(pending_jobs, ==, 1);
        g_assert_cmpstr(((EventJob *)scheduled_data)->id, ==, "slow-idle-job");
        submit_event("idle", NULL, 90, FALSE, FALSE);
        g_assert_cmpuint(events->len, ==, 1);
        run_poll();
    }
    respond(g_variant_new("(s)", "{\"state\":\"succeeded\"}"), NULL);
    g_assert_false(idle_pending); g_assert_cmpuint(pending_jobs, ==, 0);
}
static void event_deadlines_still_release_shutdown(void) {
    reset(); hold_requests = TRUE;
    int descriptors[2]; g_assert_cmpint(pipe(descriptors), ==, 0);
    inhibitor_fd = descriptors[0]; inhibitor_generation++;
    submit_event("sleep", NULL, 0, TRUE, FALSE);
    respond(g_variant_new("(s)", "sleep-job"), NULL);
    held_job->deadline = g_get_monotonic_time() - G_TIME_SPAN_SECOND;
    g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "*event sleep is still running*");
    respond(g_variant_new("(s)", "{\"state\":\"running\"}"), NULL);
    g_test_assert_expected_messages();
    g_assert_cmpint(inhibitor_fd, ==, -1); close(descriptors[1]);
    g_assert_cmpuint(pending_jobs, ==, 0); g_assert_null(scheduled_poll);

    submit_event("idle", NULL, 60, FALSE, FALSE);
    respond(g_variant_new("(s)", "idle-job"), NULL);
    held_job->deadline = g_get_monotonic_time() - G_TIME_SPAN_SECOND;
    loop = g_main_loop_new(NULL, FALSE); exiting = TRUE;
    g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "*Could not obtain OctoVault event status*");
    g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "*event idle is still running*");
    respond_with_error(NULL, g_error_new_literal(G_IO_ERROR, G_IO_ERROR_TIMED_OUT, "Timeout reached"));
    g_test_assert_expected_messages();
    g_assert_false(idle_pending); g_assert_cmpuint(pending_jobs, ==, 0); g_assert_null(scheduled_poll);
    g_main_loop_unref(loop); loop = NULL;

    reset(); hold_requests = TRUE; properties(TRUE, FALSE);
    respond(g_variant_new("(s)", "login-during-exit"), NULL);
    held_job->deadline = g_get_monotonic_time() - G_TIME_SPAN_SECOND;
    loop = g_main_loop_new(NULL, FALSE); exiting = TRUE;
    g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "*event login is still running*");
    respond(g_variant_new("(s)", "{\"state\":\"queued\"}"), NULL);
    g_test_assert_expected_messages();
    g_assert_cmpuint(pending_jobs, ==, 0); g_assert_null(scheduled_poll);
    g_assert_cmpuint(launches->len, ==, 0);
    g_main_loop_unref(loop); loop = NULL;
}
static void gnome_phase_controls_first_offer(void) {
    reset(); gnome_expected = TRUE; gnome_ready = FALSE;
    properties(TRUE, FALSE);
    gnome_vanished(NULL, NULL, NULL);
    g_assert_cmpuint(events->len, ==, 0);
    expect_sync("IsSessionRunning", "/org/gnome/SessionManager", g_variant_new("(b)", FALSE));
    gnome_appeared(NULL, NULL, ":1.200", NULL);
    gnome_running(NULL, ":1.199", NULL, NULL, NULL, NULL, NULL);
    g_assert_cmpuint(events->len, ==, 0);
    expect_sync("GetActive", "/org/gnome/ScreenSaver", g_variant_new("(b)", FALSE));
    gnome_running(NULL, ":1.200", NULL, NULL, NULL, NULL, NULL);
    g_assert_cmpuint(events->len, ==, 1);

    reset(); gnome_ready = FALSE; properties(TRUE, FALSE);
    expect_sync("IsSessionRunning", "/org/gnome/SessionManager", g_variant_new("(b)", TRUE));
    expect_sync("GetActive", "/org/gnome/ScreenSaver", g_variant_new("(b)", FALSE));
    gnome_appeared(NULL, NULL, ":1.200", NULL);
    g_assert_cmpuint(events->len, ==, 1);

    reset(); gnome_ready = FALSE; properties(TRUE, FALSE);
    gnome_vanished(NULL, NULL, NULL);
    g_assert_cmpuint(events->len, ==, 1);
}

static void wake_without_lock_uses_current_desktop_state(void) {
    reset(); properties(TRUE, FALSE); preparing_transition = TRUE;
    login_session_path = g_strdup("/org/freedesktop/login1/session/desktop");
    resume_pending = screen_check_pending = TRUE;
    preparing_transition = FALSE;
    expect_sync("GetActive", "/org/gnome/ScreenSaver", g_variant_new("(b)", FALSE));
    expect_sync("GetAll", login_session_path, session_reply("wayland", "user", getuid(), TRUE, FALSE));
    refresh_session_state(NULL);
    g_assert_cmpuint(events->len, ==, 2);
    g_assert_cmpstr(g_ptr_array_index(events, 1), ==, "resume");
}

static void failed_login_job_retries(void) {
    reset(); hold_requests = TRUE; properties(TRUE, FALSE);
    respond(g_variant_new("(s)", "accepted-job"), NULL);
    respond(g_variant_new("(s)", "{\"state\":\"failed\",\"result\":{\"error\":{\"code\":\"AUTH_SESSION_UNAVAILABLE\"}}}"), NULL);
    g_assert_cmpuint(notifications, ==, 0);
    for (guint i = 0; i < 12; i++) properties(TRUE, FALSE);
    g_assert_cmpuint(events->len, ==, 1);
    run_retry();
    g_assert_cmpuint(events->len, ==, 2);
    g_assert_cmpuint(discovery_only, ==, 1);
    respond(g_variant_new("(s)", "new-job"), NULL);
    respond(g_variant_new("(s)", "{\"state\":\"failed\",\"result\":{\"error\":{\"code\":\"EVENT_ACTION_REQUIRED\"}}}"), NULL);
    g_assert_cmpuint(notifications, ==, 1); g_assert_cmpuint(retry_source, ==, 0);
}

static void interrupted_lock_reconciles_only_while_locked(void) {
    reset(); properties(TRUE, FALSE); hold_requests = TRUE;
    screen(TRUE);
    g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "*screen-lock was not accepted*");
    respond(NULL, "org.freedesktop.DBus.Error.ServiceUnknown"); g_test_assert_expected_messages();
    g_assert_nonnull(strstr(last_body, "manually lock"));
    properties(TRUE, TRUE);
    g_assert_cmpuint(events->len, ==, 3);
    g_assert_cmpstr(g_ptr_array_index(events, 2), ==, "screen-lock");
    respond(g_variant_new("(s)", "restored"), NULL);
    respond(g_variant_new("(s)", "{\"state\":\"succeeded\"}"), NULL);
    properties(TRUE, TRUE);
    g_assert_cmpuint(events->len, ==, 3);
    hold_requests = FALSE; screen(FALSE); properties(TRUE, FALSE);
    hold_requests = TRUE; screen(TRUE);
    respond(g_variant_new("(s)", "lost"), NULL);
    g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "*Could not obtain*screen-lock*");
    respond(NULL, "io.vdm.OctoVault1.NotFound"); g_test_assert_expected_messages();
    g_assert_cmpuint(notifications, ==, 2);
    screen(FALSE);
    g_assert_cmpstr(held_job->event, ==, "screen-unlock");
    respond(g_variant_new("(s)", "offer"), NULL);
    respond(g_variant_new("(s)", "{\"state\":\"succeeded\"}"), NULL);
    g_assert_false(retry_screen_lock);
}

static void interrupted_wake_rediscovers_only_offers(void) {
    reset(); properties(TRUE, FALSE); hold_requests = TRUE;
    submit_event("resume", NULL, 0, FALSE, FALSE);
    respond(g_variant_new("(s)", "before-restart"), NULL);
    g_test_expect_message(NULL, G_LOG_LEVEL_WARNING, "*Could not obtain*resume*");
    respond(NULL, "io.vdm.OctoVault1.NotFound"); g_test_assert_expected_messages();
    run_retry();
    g_assert_cmpuint(discovery_only, ==, 1);
    g_assert_cmpstr(held_job->event, ==, "resume");
    respond(g_variant_new("(s)", "after-restart"), NULL);
    respond(g_variant_new("(s)", "{\"state\":\"succeeded\",\"result\":{\"data\":{\"unlock_requests\":[\"11111111111111111111111111111111\"]}}}"), NULL);
    finish_prompts();
    g_assert_cmpuint(launches->len, ==, 1);
    g_assert_cmpuint(notifications, ==, 0);
}

static void warnings_distinguish_closure_and_offers(void) {
    reset(); properties(TRUE, FALSE);
    EventJob job = {.event = "screen-unlock", .uuid = "private-token"};
    g_test_expect_message(NULL, G_LOG_LEVEL_MESSAGE, "*event=screen-unlock code=AUTH_DENIED*");
    failed_event(&job, "AUTH_DENIED");
    g_test_assert_expected_messages();
    g_assert_nonnull(strstr(last_body, "offer to reopen"));
    g_assert_null(strstr(last_body, "private-token"));
    g_assert_null(strstr(last_body, "backup"));
    job.event = "resume";
    failed_event(&job, "AUTH_DENIED");
    g_assert_cmpuint(notifications, ==, 1);
    failed_event(&job, "EVENT_ACTION_REQUIRED");
    g_assert_cmpuint(notifications, ==, 2);
    job.event = "screen-lock";
    failed_event(&job, "AUTH_DENIED");
    g_assert_nonnull(strstr(last_body, "not confirmed"));
    g_assert_nonnull(strstr(last_body, "manually lock"));
    g_assert_cmpuint(notifications, ==, 3);
    failed_event(&job, "AUTH_DENIED");
    g_assert_cmpuint(notifications, ==, 3);
    job.desktop_generation++;
    failed_event(&job, "AUTH_DENIED");
    g_assert_cmpuint(notifications, ==, 4);
}

static void interrupted_login_preserves_remaining_offer(void) {
    reset(); properties(TRUE, FALSE);
    prompt_status = OV_PROMPT_DISMISSED;
    const gchar *dismissed = "11111111111111111111111111111111";
    const gchar *pending = "22222222222222222222222222222222";
    add_offer(dismissed); launch_pending_unlocks(); finish_prompts();
    add_offer(pending); launch_pending_unlocks();
    screen(TRUE);
    finish_prompts();
    g_assert_true(g_hash_table_contains(retry_events, "login"));
    g_assert_cmpuint(retry_source, ==, 0);
    screen(FALSE);
    run_retry();
    g_assert_cmpstr(g_ptr_array_index(events, events->len-1), ==, "login");
    EventJob job = {.event="login", .desktop_generation=desktop_generation};
    queue_offer(&job, dismissed, "33333333333333333333333333333333");
    queue_offer(&job, pending, "44444444444444444444444444444444");
    launch_pending_unlocks(); finish_prompts();
    g_assert_cmpuint(launches->len, ==, 3);
    g_assert_cmpstr(g_ptr_array_index(launches, 2), ==, "44444444444444444444444444444444");
}

static void wake_tracking_and_renewed_offer(void) {
    reset(); properties(TRUE, FALSE); hold_requests = TRUE;
    submit_event("resume", NULL, 0, FALSE, FALSE);
    respond(g_variant_new("(s)", "wake-job"), NULL);
    held_job->deadline = g_get_monotonic_time() - G_TIME_SPAN_SECOND;
    respond(g_variant_new("(s)", "{\"state\":\"queued\"}"), NULL);
    g_assert_cmpuint(pending_jobs, ==, 1);
    run_poll();
    const gchar *offers = "{\"state\":\"succeeded\",\"result\":{\"data\":{\"unlock_offers\":[{\"key\":\"11111111111111111111111111111111\",\"offer\":\"22222222222222222222222222222222\"}]}}}";
    prompt_status = OV_PROMPT_RETRY;
    respond(g_variant_new("(s)", offers), NULL);
    finish_prompts();
    g_assert_cmpuint(launches->len, ==, 1);
    run_retry(); g_assert_cmpstr(g_ptr_array_index(events, 2), ==, "resume");
    g_assert_cmpuint(g_hash_table_size(last_skip), ==, 0);
    respond(g_variant_new("(s)", "retry-job"), NULL);
    prompt_status = OV_PROMPT_DISMISSED;
    respond(g_variant_new("(s)", offers), NULL);
    /* A second wake/unlock event can finish before the prompt is closed. */
    EventJob simultaneous = {.event="screen-unlock", .desktop_generation=desktop_generation};
    queue_offer(&simultaneous, "11111111111111111111111111111111", "33333333333333333333333333333333");
    finish_prompts();
    queue_offer(&simultaneous, "11111111111111111111111111111111", "44444444444444444444444444444444");
    launch_pending_unlocks();
    g_assert_cmpuint(launches->len, ==, 2); g_assert_cmpuint(retry_source, ==, 0);
    hold_requests = FALSE;
    screen(TRUE); screen(FALSE);
    simultaneous.desktop_generation = desktop_generation;
    queue_offer(&simultaneous, "11111111111111111111111111111111", "55555555555555555555555555555555");
    launch_pending_unlocks(); finish_prompts();
    g_assert_cmpuint(launches->len, ==, 3);
}

static void partial_offer_page_waits_and_continues(void) {
    reset(); hold_requests = TRUE; prompt_status = OV_PROMPT_DISMISSED;
    properties(TRUE, FALSE);
    respond(g_variant_new("(s)", "first-page"), NULL);
    respond(g_variant_new("(s)", "{\"state\":\"succeeded\",\"result\":{\"data\":{\"more_offers\":true,\"unlock_offers\":["
        "{\"key\":\"11111111111111111111111111111111\",\"offer\":\"44444444444444444444444444444444\"},"
        "{\"key\":\"22222222222222222222222222222222\",\"offer\":\"55555555555555555555555555555555\"}]}}}"), NULL);
    g_assert_cmpuint(launches->len, ==, 1);
    g_assert_cmpuint(retry_source, ==, 0);  /* Hold the continuation while the user answers. */
    finish_prompts();
    g_assert_cmpuint(launches->len, ==, 2);
    run_retry();
    g_assert_cmpuint(discovery_only, ==, 1); g_assert_cmpuint(g_hash_table_size(last_skip), ==, 2);
    g_assert_true(g_hash_table_contains(last_skip, "11111111111111111111111111111111"));
    g_assert_true(g_hash_table_contains(last_skip, "22222222222222222222222222222222"));

    /* Tickets held by another job can leave an empty partial page. Back off
     * without treating that as the end of the list or reopening old windows. */
    respond(g_variant_new("(s)", "temporarily-full"), NULL);
    respond(g_variant_new("(s)", "{\"state\":\"succeeded\",\"result\":{\"data\":{\"more_offers\":true,\"unlock_offers\":[]}}}"), NULL);
    g_assert_cmpuint(retry_delay, >, 2); run_retry();
    g_assert_cmpuint(g_hash_table_size(last_skip), ==, 2);
    respond(g_variant_new("(s)", "last-page"), NULL);
    respond(g_variant_new("(s)", "{\"state\":\"succeeded\",\"result\":{\"data\":{\"unlock_offers\":["
        "{\"key\":\"33333333333333333333333333333333\",\"offer\":\"66666666666666666666666666666666\"}]}}}"), NULL);
    finish_prompts();
    g_assert_cmpuint(launches->len, ==, 3); g_assert_cmpuint(retry_source, ==, 0);
}

int main(int argc, char **argv) {
    g_test_init(&argc, &argv, NULL); events = g_ptr_array_new_with_free_func(g_free); launches = g_ptr_array_new_with_free_func(g_free);
    last_skip = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    pending_unlock_ids = g_hash_table_new_full(g_str_hash, g_str_equal, NULL, offer_free);
    finished_unlock_keys = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    finished_login_keys = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    retry_events = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    g_test_add_func("/session/partial-pages-honor-dismissals", partial_offer_page_waits_and_continues);
    g_test_add_func("/session/security-key-arrivals", security_key_arrivals);
    g_test_add_func("/session/gnome-ready-and-fallback", gnome_phase_controls_first_offer);
    g_test_add_func("/session/wake-without-screen-lock", wake_without_lock_uses_current_desktop_state);
    g_test_add_func("/session/accepted-login-transient-result", failed_login_job_retries);
    g_test_add_func("/session/interrupted-lock", interrupted_lock_reconciles_only_while_locked);
    g_test_add_func("/session/interrupted-wake", interrupted_wake_rediscovers_only_offers);
    g_test_add_func("/session/actionable-warnings", warnings_distinguish_closure_and_offers);
    g_test_add_func("/session/interrupted-login-retains-undelivered", interrupted_login_preserves_remaining_offer);
    g_test_add_func("/session/wake-retry-cancel-and-coalesce", wake_tracking_and_renewed_offer);
    g_test_add_func("/session/multiple-offers-one-dialog", multiple_offers_use_separate_dialogs);
    g_test_add_func("/session/login-waits-for-desktop", login_waits_for_desktop);
    g_test_add_func("/session/lock-source-deduplication", lock_sources_are_deduplicated);
    g_test_add_func("/session/unlock-request-gating", requests_wait_and_launch_once);
    g_test_add_func("/session/resume-waits-for-unlock", resume_waits_for_unlock);
    g_test_add_func("/session/user-manager-display", primary_display_checks_owner);
    g_test_add_func("/session/manager-session-graphical-login", manager_session_follows_graphical_display);
    g_test_add_func("/session/display-discovery-ownership", display_discovery_waits_and_checks_owner);
    g_test_add_func("/session/direct-graphical-session", direct_graphical_session_waits_for_unlock);
    g_test_add_func("/session/login-submission-retry", login_submission_failure_retries);
    g_test_add_func("/session/prompt-launch-retry", failed_prompt_launch_retries);
    g_test_add_func("/session/delayed-login-keeps-unlock-offer", delayed_login_job_keeps_unlock_offer);
    g_test_add_func("/session/idle-coalesces-until-completion", idle_jobs_are_coalesced_until_completion);
    g_test_add_func("/session/idle-errors-allow-retry", idle_errors_allow_retry);
    g_test_add_func("/session/idle-status-timeouts-keep-tracking", idle_status_timeouts_keep_tracking);
    g_test_add_func("/session/deadlines-release-shutdown", event_deadlines_still_release_shutdown);
    int status = g_test_run(); g_hash_table_unref(last_skip); g_ptr_array_unref(events); g_ptr_array_unref(launches); g_hash_table_unref(pending_unlock_ids);
    g_hash_table_unref(finished_unlock_keys); g_hash_table_unref(finished_login_keys); g_hash_table_unref(retry_events);
    g_free(login_session_path); g_free(bound_graphical_path); g_free(display_user_path); g_free(gnome_owner); return status;
}
