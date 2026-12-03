/* SPDX-License-Identifier: Apache-2.0 */
#include <gio/gio.h>
#include <json-glib/json-glib.h>
static void test_bus_call(GDBusConnection *, const gchar *, const gchar *, const gchar *, const gchar *, GVariant *, const GVariantType *, GDBusCallFlags, gint, GCancellable *, GAsyncReadyCallback, gpointer);
static GVariant *test_bus_finish(GDBusConnection *, GAsyncResult *, GError **);
static guint test_timeout_add(guint, GSourceFunc, gpointer);
static gboolean test_spawn(const gchar *, gchar **, gchar **, GSpawnFlags, GSpawnChildSetupFunc, gpointer, GPid *, GError **);
#define g_dbus_connection_call test_bus_call
#define g_dbus_connection_call_finish test_bus_finish
#define g_timeout_add test_timeout_add
#define g_spawn_async test_spawn
#define main observer_main
#include "../../src/session/main.c"
#undef main
#undef g_dbus_connection_call
#undef g_dbus_connection_call_finish
#undef g_timeout_add
#undef g_spawn_async
static GPtrArray *events, *launches;
static gboolean hold_requests;
static EventJob *held_job;
static GAsyncReadyCallback held_callback;
static GVariant *next_reply;
static GError *next_error;
static guint poll_delay;
static GSourceFunc scheduled_poll;
static gpointer scheduled_data;
static void test_bus_call(GDBusConnection *connection, const gchar *name, const gchar *path, const gchar *interface, const gchar *method, GVariant *parameters, const GVariantType *reply_type, GDBusCallFlags flags, gint timeout, GCancellable *cancel, GAsyncReadyCallback callback, gpointer data) {
    (void)connection; (void)name; (void)path; (void)interface; (void)reply_type;
    (void)flags; (void)timeout; (void)cancel;
    g_variant_ref_sink(parameters);
    if (g_str_equal(method, "Submit")) {
        const gchar *document;
        g_variant_get(parameters, "(&s)", &document);
        JsonParser *parser = json_parser_new();
        g_assert_true(json_parser_load_from_data(parser, document, -1, NULL));
        JsonObject *params = json_object_get_object_member(json_node_get_object(json_parser_get_root(parser)), "params");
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
static gboolean test_spawn(const gchar *directory, gchar **argv, gchar **environment, GSpawnFlags flags, GSpawnChildSetupFunc setup, gpointer data, GPid *pid, GError **error) {
    (void)directory; (void)environment; (void)flags; (void)setup; (void)data; (void)pid; (void)error;
    g_assert_cmpstr(argv[0], ==, "/usr/bin/octovault-gtk"); g_assert_cmpstr(argv[1], ==, "--unlock");
    g_ptr_array_add(launches, g_strdup(argv[2])); return TRUE;
}
static void properties(gboolean active, gboolean locked) {
    GVariantBuilder builder; g_variant_builder_init(&builder, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&builder, "{sv}", "Active", g_variant_new_boolean(active));
    g_variant_builder_add(&builder, "{sv}", "LockedHint", g_variant_new_boolean(locked));
    GVariant *value = g_variant_ref_sink(g_variant_builder_end(&builder)); session_properties(value); g_variant_unref(value);
}
static void screen(gboolean locked) {
    GVariant *value = g_variant_ref_sink(g_variant_new("(b)", locked)); lock_signal(NULL, NULL, NULL, NULL, NULL, value, NULL); g_variant_unref(value);
}
static void reset(void) {
    g_assert_null(held_job); g_assert_null(scheduled_poll); g_assert_cmpuint(pending_jobs, ==, 0);
    session_known = desktop_active = screensaver_locked = login_offered = was_locked = resume_pending = exiting = FALSE;
    logind_locked = TRUE; desktop_generation = pending_jobs = 0;
    idle_pending = hold_requests = FALSE; poll_delay = 0;
    g_hash_table_remove_all(pending_unlock_ids); g_ptr_array_set_size(events, 0); g_ptr_array_set_size(launches, 0);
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
    g_hash_table_insert(pending_unlock_ids, g_strdup("documents"), NULL); launch_pending_unlocks();
    g_assert_cmpuint(launches->len, ==, 0);
    properties(TRUE, FALSE); screen(FALSE); launch_pending_unlocks();
    g_assert_cmpuint(launches->len, ==, 1); g_assert_cmpstr(g_ptr_array_index(launches, 0), ==, "documents");
    screen(TRUE); g_assert_cmpuint(g_hash_table_size(pending_unlock_ids), ==, 0);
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
}
int main(int argc, char **argv) {
    g_test_init(&argc, &argv, NULL); events = g_ptr_array_new_with_free_func(g_free); launches = g_ptr_array_new_with_free_func(g_free);
    pending_unlock_ids = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    g_test_add_func("/session/login-waits-for-desktop", login_waits_for_desktop);
    g_test_add_func("/session/lock-source-deduplication", lock_sources_are_deduplicated);
    g_test_add_func("/session/unlock-request-gating", requests_wait_and_launch_once);
    g_test_add_func("/session/resume-waits-for-unlock", resume_waits_for_unlock);
    g_test_add_func("/session/user-manager-display", primary_display_checks_owner);
    g_test_add_func("/session/idle-coalesces-until-completion", idle_jobs_are_coalesced_until_completion);
    g_test_add_func("/session/idle-errors-allow-retry", idle_errors_allow_retry);
    g_test_add_func("/session/idle-status-timeouts-keep-tracking", idle_status_timeouts_keep_tracking);
    g_test_add_func("/session/deadlines-release-shutdown", event_deadlines_still_release_shutdown);
    int status = g_test_run(); g_ptr_array_unref(events); g_ptr_array_unref(launches); g_hash_table_unref(pending_unlock_ids); return status;
}
