/* SPDX-License-Identifier: Apache-2.0 */
/* Exercise the real scheduler with subprocess workers, without a D-Bus socket. */
#define _GNU_SOURCE
#include "client.h"
#include <glib/gstdio.h>

static gchar *submitted_id, *submission_error;
static void capture_reply(GDBusMethodInvocation *invocation, GVariant *reply);
static void capture_error(GDBusMethodInvocation *invocation, const gchar *name, const gchar *message);
#define g_dbus_method_invocation_return_value capture_reply
#define g_dbus_method_invocation_return_dbus_error capture_error
#define main octovault_daemon_entrypoint
#ifndef OV_TEST_DAEMON_SOURCE
#define OV_TEST_DAEMON_SOURCE "../../src/service/daemon.c"
#endif
#include OV_TEST_DAEMON_SOURCE
#undef main
#undef g_dbus_method_invocation_return_value
#undef g_dbus_method_invocation_return_dbus_error

static void capture_reply(GDBusMethodInvocation *invocation, GVariant *reply)
{
    (void)invocation;
    g_variant_ref_sink(reply);
    g_variant_get(reply, "(s)", &submitted_id);
    g_variant_unref(reply);
}

static void capture_error(GDBusMethodInvocation *invocation, const gchar *name, const gchar *message)
{
    (void)invocation;
    submission_error = g_strdup_printf("%s: %s", name, message);
}

static gchar *submit_request(const gchar *op, const gchar *params)
{
    g_clear_pointer(&submitted_id, g_free);
    g_clear_pointer(&submission_error, g_free);
    Pending *p = g_new0(Pending, 1);
    /* Only reply transport is mocked. This request enters the real scheduler
     * after authorization; production access checks remain separately tested. */
    p->invocation = (GDBusMethodInvocation *)g_object_new(G_TYPE_OBJECT, NULL);
    p->uid = 1000;
    p->sender = g_strdup(":test.1");
    p->scope = g_strdup("system");
    p->op = g_strdup(op);
    p->request = g_strdup_printf("{\"op\":\"%s\",\"params\":%s}", op, params);
    submit_authorized(p);
    return g_steal_pointer(&submitted_id);
}

static gchar *submit(const gchar *op)
{
    return submit_request(op, "{}");
}

static void dispatch(void)
{
    while (g_main_context_iteration(NULL, FALSE)) {}
}

static gboolean wait_finished(Job *job, guint seconds)
{
    gint64 deadline = g_get_monotonic_time() + seconds * G_TIME_SPAN_SECOND;
    while (!terminal(job) && g_get_monotonic_time() < deadline) {
        dispatch();
        g_usleep(1000);
    }
    dispatch();
    return terminal(job) && g_str_equal(job->state, "succeeded");
}

static gboolean marker(const gchar *name)
{
    gchar *path = g_build_filename(OV_TEST_WORK, name, NULL);
    gboolean found = g_file_test(path, G_FILE_TEST_EXISTS);
    g_free(path);
    return found;
}

static gboolean wait_marker(const gchar *name)
{
    gint64 deadline = g_get_monotonic_time() + 5 * G_TIME_SPAN_SECOND;
    while (!marker(name) && g_get_monotonic_time() < deadline) {
        dispatch();
        g_usleep(1000);
    }
    return marker(name);
}

static void release(const gchar *name)
{
    gchar *path = g_build_filename(OV_TEST_WORK, name, NULL);
    g_assert_true(g_file_set_contents(path, "", 0, NULL));
    g_free(path);
}

static void remove_marker(const gchar *name)
{
    gchar *path = g_build_filename(OV_TEST_WORK, name, NULL);
    g_assert_cmpint(g_unlink(path), ==, 0);
    g_free(path);
}

static void cleanup(void)
{
    /* Always release held workers, including after an expected baseline failure. */
    release("release-inventory");
    release("release-backup");
    release("release-reader-shutdown");
    release("release-unlock");
    release("release-close");
    release("release-check");
    gint64 deadline = g_get_monotonic_time() + 5 * G_TIME_SPAN_SECOND;
    gboolean finished = FALSE;
    while (!finished && g_get_monotonic_time() < deadline) {
        dispatch();
        GHashTableIter iter; gpointer value;
        finished = TRUE;
        g_hash_table_iter_init(&iter, jobs);
        while (g_hash_table_iter_next(&iter, NULL, &value)) {
            if (!terminal(value)) { finished = FALSE; break; }
        }
        if (!finished) g_usleep(1000);
    }
    if (finished) g_hash_table_destroy(jobs);
    else {
        GHashTableIter iter; gpointer value;
        g_hash_table_iter_init(&iter, jobs);
        while (g_hash_table_iter_next(&iter, NULL, &value)) {
            Job *job = value;
            if (!terminal(job) && job->pid > 1) kill(-job->pid, SIGKILL);
        }
    }
    g_clear_pointer(&submitted_id, g_free);
    g_clear_pointer(&submission_error, g_free);
}

#define CHECK(condition, message) do { \
    if (!(condition)) { \
        g_printerr("FAIL: %s%s%s\n", message, submission_error ? ": " : "", submission_error ? submission_error : ""); \
        result = 1; goto done; \
    } \
} while (0)

int main(void)
{
    int result = 0;
    gchar *ids[31] = { NULL };
    gchar *rejected = NULL;
    const gchar *inventories[] = { "vault.list", "destination.list", "repository.list", "backup.list" };
    jobs = g_hash_table_new_full(g_str_hash, g_str_equal, NULL, job_free);
    ids[0] = submit("backup.run");
    CHECK(ids[0] && wait_marker("backup-started"), "backup worker started");
    for (guint i = 1; i < 16; i++) {
        ids[i] = submit(i == 1 ? "repository.recovery" : i == 2 ? "diagnostic.list" : "backup.save");
        CHECK(ids[i], "ordinary operation admitted up to its limit");
    }
    rejected = submit("backup.save");
    CHECK(!rejected && submission_error && g_str_has_prefix(submission_error, OV_INTERFACE ".Busy:"), "seventeenth ordinary operation refused");
    ids[29] = submit("repository.check");
    CHECK(ids[29] && wait_marker("check-started"), "check starts independently of the ordinary queue");
    ids[30] = submit("repository.check");
    CHECK(ids[30] && g_str_equal(((Job *)g_hash_table_lookup(jobs, ids[30]))->state, "queued"), "next check waits for the check worker");
    for (guint i = 0; i < 4; i++) {
        ids[16 + i] = submit(inventories[i]);
        CHECK(ids[16 + i], "inventory admitted while all sixteen ordinary slots are occupied");
        CHECK(wait_marker(inventories[i]), "inventory worker started independently");
    }
    rejected = submit("vault.list");
    CHECK(!rejected && submission_error && g_str_has_prefix(submission_error, OV_INTERFACE ".Busy:"), "fifth inventory worker refused");
    g_clear_pointer(&submission_error, g_free);
    for (guint i = 1; i < 16; i++) {
        Job *job = g_hash_table_lookup(jobs, ids[i]);
        CHECK(g_str_equal(job->state, "queued"), "ordinary operations remain queued behind backup");
    }
    release("release-inventory");
    for (guint i = 16; i < 20; i++) {
        CHECK(wait_finished(g_hash_table_lookup(jobs, ids[i]), 5), "inventory completed while backup remains running");
    }
    Job *backup = g_hash_table_lookup(jobs, ids[0]);
    CHECK(g_str_equal(backup->state, "running"), "inventory did not interrupt backup");
    CHECK(!marker("premature-operation") && !marker("overlapping-writes"), "ordinary queue remains serialized");
    release("release-backup");
    for (guint i = 0; i < 16; i++) {
        CHECK(wait_finished(g_hash_table_lookup(jobs, ids[i]), 5), "ordinary operations complete after backup");
    }
    CHECK(!marker("premature-operation") && !marker("overlapping-writes"), "mutations never overlap");
    CHECK(g_str_equal(((Job *)g_hash_table_lookup(jobs, ids[29]))->state, "running"), "ordinary work finished while check continued");
    release("release-check");
    CHECK(wait_finished(g_hash_table_lookup(jobs, ids[29]), 5) &&
          wait_finished(g_hash_table_lookup(jobs, ids[30]), 5), "check queue drains after its worker finishes");
    /* A live vault reader may hold files inside the mount. A security close
     * must await its exit, and no new readers may slip in while closing. */
    remove_marker("release-inventory");
    remove_marker("vault.list");
    release("hold-reader-shutdown");
    ids[20] = submit("vault.list");
    CHECK(ids[20] && wait_marker("vault.list"), "held reader started before priority close");
    ids[21] = submit("vault.close");
    CHECK(ids[21] && wait_marker("reader-termination-started"), "priority close cancels the live reader");
    CHECK(!marker("close-started"), "priority close waits for reader shutdown");
    rejected = submit("destination.list");
    CHECK(!rejected && submission_error && g_str_has_prefix(submission_error, OV_INTERFACE ".Busy:"), "new inventory refused while priority close is pending");
    g_clear_pointer(&submission_error, g_free);
    release("release-reader-shutdown");
    CHECK(wait_marker("close-started") && !marker("close-before-reader-exit"), "priority close starts only after reader exit");
    Job *reader = g_hash_table_lookup(jobs, ids[20]);
    CHECK(terminal(reader) && g_str_equal(reader->state, "cancelled"), "reader cancellation completed before close");
    rejected = submit("vault.list");
    CHECK(!rejected && submission_error && g_str_has_prefix(submission_error, OV_INTERFACE ".Busy:"), "new inventory refused while priority close is running");
    g_clear_pointer(&submission_error, g_free);
    release("release-close");
    CHECK(wait_finished(g_hash_table_lookup(jobs, ids[21]), 5), "priority close finishes normally");
    release("release-inventory");
    ids[22] = submit("vault.list");
    CHECK(ids[22] && wait_finished(g_hash_table_lookup(jobs, ids[22]), 5), "inventory resumes after priority close");
    /* Startup can send idle or hardware events before the login offer. They
     * and the unlock preflight must complete while the first backup is held. */
    remove_marker("release-backup");
    remove_marker("backup-started");
    remove_marker("release-close");
    remove_marker("close-started");
    ids[23] = submit("backup.run");
    CHECK(ids[23] && wait_marker("backup-started"), "second backup worker started");
    ids[24] = submit("vault.update");
    CHECK(ids[24], "vault settings write admitted to the queue");
    const gchar *const events[] = { "idle", "drive", "token", "resume", "screen-unlock" };
    for (guint i = 0; i < G_N_ELEMENTS(events); i++) {
        g_autofree gchar *params = g_strdup_printf("{\"event\":\"%s\"}", events[i]);
        g_autofree gchar *job_id = submit_request("event.session", params);
        CHECK(job_id && wait_finished(g_hash_table_lookup(jobs, job_id), 5), "desktop observer completed during backup");
    }
    ids[25] = submit_request("event.session", "{\"event\":\"login\"}");
    CHECK(ids[24] && ids[25] && wait_finished(g_hash_table_lookup(jobs, ids[25]), 5), "login prompt completed during manual backup");
    CHECK(marker("event-login") && !marker("vault.update"), "login completed while the settings write stayed queued");
    const gchar *const preflights[] = { "vault.get", "vault.auth-check" };
    for (guint i = 0; i < G_N_ELEMENTS(preflights); i++) {
        g_autofree gchar *job_id = submit(preflights[i]);
        CHECK(job_id && wait_finished(g_hash_table_lookup(jobs, job_id), 5), "vault preflight completed during backup");
    }
    ids[26] = submit("vault.open");
    CHECK(ids[26] && wait_marker("unlock-started"), "vault unlock started during manual backup");
    CHECK(g_str_equal(((Job *)g_hash_table_lookup(jobs, ids[23]))->state, "running"), "unlock did not stop the backup");
    ids[27] = submit("vault.close");
    ids[28] = submit_request("event.session", "{\"event\":\"login\"}");
    CHECK(ids[27] && ids[28], "priority close and subsequent login accepted");
    Job *closing = g_hash_table_lookup(jobs, ids[27]);
    Job *later_login = g_hash_table_lookup(jobs, ids[28]);
    CHECK(g_str_equal(closing->state, "queued") && g_str_equal(later_login->state, "queued"), "priority close waits for active unlock and blocks later login");
    release("release-unlock");
    CHECK(wait_marker("close-started"), "priority close runs after unlock while the independent backup continues");
    CHECK(g_str_equal(((Job *)g_hash_table_lookup(jobs, ids[23]))->state, "running"), "closing a vault must not cancel an unrelated backup");
    CHECK(!marker("vault.update") && g_str_equal(later_login->state, "queued"), "settings changes and later login wait for close");
    release("release-close");
    CHECK(wait_finished(closing, 5) && wait_finished(later_login, 5), "queued login resumes after locking");
    CHECK(!marker("vault.update"), "settings still wait for the independent backup");
    release("release-backup");
    CHECK(wait_finished(g_hash_table_lookup(jobs, ids[23]), 5) && wait_marker("vault.update"), "settings resume after backup");
    g_print("Inventory queue regression passed: bounded readers, concurrent backup and unlock, and priority close ordering.\n");
done:
    g_free(rejected);
    cleanup();
    for (guint i = 0; i < G_N_ELEMENTS(ids); i++) g_free(ids[i]);
    return result;
}
