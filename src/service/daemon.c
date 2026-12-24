/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "client.h"
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <gio/gunixfdlist.h>
#include <sys/resource.h>
#include <sys/prctl.h>
#include <unistd.h>
#include <glib-unix.h>

#ifndef OV_BACKEND_PATH
#define OV_BACKEND_PATH "/usr/libexec/octovault/backend"
#endif
#ifndef OV_PRIORITY_BACKEND_PATH
#ifdef OCTOVAULT_TEST
#define OV_PRIORITY_BACKEND_PATH OV_BACKEND_PATH
#else
#define OV_PRIORITY_BACKEND_PATH "/usr/libexec/octovault/priority-backend"
#endif
#endif
#ifndef OV_ACCESS_STATE_ROOT
#define OV_ACCESS_STATE_ROOT "/var/lib/octovault/users"
#endif
#ifndef OV_VAULT_RECORD_OWNER
#define OV_VAULT_RECORD_OWNER 0
#endif
#define RESULT_TTL 300
#define MAX_JOBS 64
#define MAX_OWNER_JOBS 16
#define MAX_OWNER_INVENTORY_JOBS 4
#define MAX_PROGRESS_LINE 8192

typedef struct {
    gchar *id, *op, *request, *state, *stage, *message;
    gchar offer_nonce[33];
    GHashTable *offer_skip;
    gchar *sender, *scope, *session_path, *display_user_path;
    guint32 uid;
    guint64 policy_revision, sender_revision, session_revision, display_revision;
    gint percent;
    gint64 created, created_at, finished, expires;
    GSubprocess *process;
    GString *output, *errors;
    JsonNode *result;
    gboolean stdin_done, stdout_done, stderr_done, process_done, success, cancelled, overflow, priority;
    gboolean requires_session, one_shot, auth_invalidated, inventory, can_share_backup, task_execution;
    gboolean verified_event_session;
    int secret_handle; /* Descriptor + 1, zero when absent. */
    const gchar *secret_field;
    GPtrArray *cancel_waiters;
    gchar *removal_id, *previous_enrollment;
    gboolean credential_checked;
    guint credential_ready, credential_timeout, kill_timer;
    GPid pid;
} Job;

typedef struct {
    GDBusMethodInvocation *invocation;
    gchar *sender, *request, *op, *id, *method;
    gchar *scope, *session_path, *session_id, *auth_session_path, *auth_action, *availability_reason;
    gchar *display_user_path, *display_session_id, *caller_session_path;
    GHashTable *discovery_changes;
    guint32 uid;
    guint32 pid;
    guint duration;
    guint64 policy_revision, sender_revision, session_revision, display_revision;
    JsonNode *immediate_result;
    gboolean session_active, session_remote, session_user_class, auth_completed, requires_session, one_shot, can_request_system;
    gboolean session_manager_class, resolving_display, watching_sessions, session_changed;
    gboolean counted, task_execution, action_verified;
    int secret_handle;
    const gchar *secret_field;
    gchar *removal_id;
} Pending;

static GHashTable *jobs;
static GMainLoop *loop;
static GDBusConnection *connection;
static gboolean shutting_down, preparing_for_sleep, preparing_for_shutdown;
static gboolean power_close_blocks(Job *j);
static int service_exit_status;
static guint owner_id;
static guint pending_count;
static void access_unwatch_request(Pending *p);
static gboolean access_job_valid(Job *j);
static gboolean access_result_visible(Job *j, Pending *p);
static void access_protect_result(Job *j);
static void task_event_result(Job *j);
static gchar *removal_enrollment(Job *j);
static void reconcile_removal(Job *j);
static const gchar introspection[] =
    "<node><interface name='io.vdm.OctoVault1'>"
    "<method name='Submit'><arg type='s' direction='in'/><arg type='s' direction='out'/></method>"
    "<method name='SubmitPrivate'><arg type='s' direction='in'/><arg type='h' direction='in'/><arg type='s' direction='out'/></method>"
    "<method name='GetJob'><arg type='s' direction='in'/><arg type='s' direction='out'/></method>"
    "<method name='Cancel'><arg type='s' direction='in'/><arg type='b' direction='out'/></method>"
    "<signal name='AccessRevoked'/>"
    "</interface></node>";

static void wipe(gchar *data)
{
    if (!data) return;
    volatile gchar *p = data;
    gsize n = strlen(data);
    while (n--) *p++ = 0;
}

static void close_credential(int *handle)
{
    if (*handle > 0) close(*handle - 1);
    *handle = 0;
}

static void close_job_credential(Job *j)
{
    if (j->credential_ready) { g_source_remove(j->credential_ready); j->credential_ready = 0; }
    if (j->credential_timeout) { g_source_remove(j->credential_timeout); j->credential_timeout = 0; }
    close_credential(&j->secret_handle);
}

static void pending_free(Pending *p)
{
    close_credential(&p->secret_handle);
    g_free(p->removal_id);
    access_unwatch_request(p);
    if (p->counted) pending_count--;
    g_object_unref(p->invocation);
    wipe(p->request);
    g_free(p->scope); g_free(p->session_path); g_free(p->session_id); g_free(p->auth_session_path);
    g_free(p->auth_action); g_free(p->availability_reason);
    g_free(p->display_user_path); g_free(p->display_session_id); g_free(p->caller_session_path);
    if (p->immediate_result) json_node_unref(p->immediate_result);
    g_free(p->request); g_free(p->sender); g_free(p->op); g_free(p->id); g_free(p->method); g_free(p);
}

static void job_free(gpointer pointer)
{
    Job *j = pointer;
    close_job_credential(j);
    g_free(j->removal_id); g_free(j->previous_enrollment);
    g_clear_pointer(&j->cancel_waiters, g_ptr_array_unref);
    g_clear_pointer(&j->offer_skip, g_hash_table_unref);
    if (j->kill_timer) g_source_remove(j->kill_timer);
    wipe(j->request); g_free(j->request);
    if (j->output) { wipe(j->output->str); g_string_free(j->output, TRUE); }
    if (j->errors) { wipe(j->errors->str); g_string_free(j->errors, TRUE); }
    if (j->result) json_node_unref(j->result);
    g_free(j->sender); g_free(j->scope); g_free(j->session_path); g_free(j->display_user_path);
    g_clear_object(&j->process);
    g_free(j->id); g_free(j->op); g_free(j->state); g_free(j->stage); g_free(j->message); g_free(j);
}

static void dbus_error(Pending *p, const gchar *code, const gchar *message)
{
    gchar *name = g_strconcat(OV_INTERFACE, ".", code, NULL);
    g_dbus_method_invocation_return_dbus_error(p->invocation, name, message);
    g_free(name); pending_free(p);
}

static JsonNode *failure(const gchar *code, const gchar *message)
{
    JsonBuilder *b = json_builder_new();
    json_builder_begin_object(b);
    json_builder_set_member_name(b, "ok"); json_builder_add_boolean_value(b, FALSE);
    json_builder_set_member_name(b, "error"); json_builder_begin_object(b);
    json_builder_set_member_name(b, "code"); json_builder_add_string_value(b, code);
    json_builder_set_member_name(b, "message"); json_builder_add_string_value(b, message);
    json_builder_end_object(b); json_builder_end_object(b);
    JsonNode *node = json_builder_get_root(b); g_object_unref(b); return node;
}

static gboolean terminal(Job *j) { return j->finished != 0; }
static void start_next(guint32 uid);

static JsonNode *worker_result(GString *output)
{
    g_autoptr(JsonParser) parser = json_parser_new();
    if (!output || !json_parser_load_from_data(parser, output->str, output->len, NULL)) return NULL;
    JsonNode *node = json_parser_get_root(parser);
    if (!JSON_NODE_HOLDS_OBJECT(node)) return NULL;
    JsonNode *ok = json_object_get_member(json_node_get_object(node), "ok");
    return ok && json_node_get_value_type(ok) == G_TYPE_BOOLEAN ? json_node_copy(node) : NULL;
}

static gboolean verified_restore_result(JsonNode *result)
{
    if (!result) return FALSE;
    JsonObject *reply = json_node_get_object(result);
    if (!json_object_get_boolean_member(reply, "ok")) return FALSE;
    JsonNode *data = json_object_get_member(reply, "data");
    if (!data || !JSON_NODE_HOLDS_OBJECT(data)) return FALSE;
    JsonObject *report = json_node_get_object(data);
    JsonNode *verified = json_object_get_member(report, "verified");
    JsonNode *restored = json_object_get_member(report, "restored");
    JsonNode *failed = json_object_get_member(report, "failed");
    JsonNode *status = json_object_get_member(report, "status");
    JsonNode *location = json_object_get_member(report, "location");
    return verified && json_node_get_value_type(verified) == G_TYPE_BOOLEAN && json_node_get_boolean(verified) &&
           restored && json_node_get_value_type(restored) == G_TYPE_INT64 && json_node_get_int(restored) > 0 &&
           failed && json_node_get_value_type(failed) == G_TYPE_INT64 && json_node_get_int(failed) == 0 &&
           status && json_node_get_value_type(status) == G_TYPE_STRING && !strcmp(json_node_get_string(status), "restored") &&
           location && json_node_get_value_type(location) == G_TYPE_STRING && g_path_is_absolute(json_node_get_string(location));
}

static void complete(Job *j)
{
    if (!j->stdin_done || !j->process_done || !j->stdout_done || !j->stderr_done || terminal(j)) return;
    close_job_credential(j);
    /* Queued cancellation or a spawn failure has no stdin callback to scrub it. */
    wipe(j->request); g_clear_pointer(&j->request, g_free);
    if (j->kill_timer) { g_source_remove(j->kill_timer); j->kill_timer = 0; }
    gboolean restore = g_strcmp0(j->op, "repository.restore") == 0;
    if (!j->overflow && (!j->cancelled || (restore && j->success)))
        j->result = worker_result(j->output);
    /* A successful worker can finish publishing and verifying the destination
     * just before a Cancel arrives. Keep its acknowledgement in that case. */
    if (j->cancelled && restore && j->success && verified_restore_result(j->result))
        j->cancelled = FALSE;
    if (j->cancelled) {
        g_clear_pointer(&j->result, json_node_unref);
        j->result = failure("CANCELLED", restore ?
            "Restore cancelled. Check the destination for partially or fully restored files before retrying." :
            "Operation cancelled. Check its state before retrying.");
    } else if (j->overflow) {
        j->result = failure("OUTPUT_LIMIT", "The operation exceeded the safe output limit. Narrow the request.");
    } else if (!j->result) {
        j->result = failure("BACKEND_FAILURE", "The operation did not return a valid result. Check the activity status.");
    } else if (!j->success && json_object_get_boolean_member(json_node_get_object(j->result), "ok")) {
        json_node_unref(j->result);
        j->result = failure("BACKEND_FAILURE", "The operation exited unsuccessfully.");
    }
    if (j->removal_id && j->process && j->cancelled) reconcile_removal(j);
    task_event_result(j);
    access_protect_result(j);
    gboolean ok = json_object_get_boolean_member(json_node_get_object(j->result), "ok");
    g_free(j->state); j->state = g_strdup(j->cancelled ? "cancelled" : ok ? "succeeded" : "failed");
    j->finished = g_get_real_time() / G_USEC_PER_SEC;
    j->expires = g_get_monotonic_time() + RESULT_TTL * G_USEC_PER_SEC;
    if (ok) j->percent = 100;
    if (j->cancel_waiters) {
        for (guint i = 0; i < j->cancel_waiters->len; i++) {
            Pending *p = g_ptr_array_index(j->cancel_waiters, i);
            if (access_result_visible(j, p))
                g_dbus_method_invocation_return_value(p->invocation, g_variant_new("(b)", j->cancelled));
            else
                g_dbus_method_invocation_return_dbus_error(p->invocation, OV_INTERFACE ".NotAuthorized", "Authorization ended.");
        }
        g_clear_pointer(&j->cancel_waiters, g_ptr_array_unref);
    }
    wipe(j->output->str); g_string_truncate(j->output, 0);
    wipe(j->errors->str); g_string_truncate(j->errors, 0);
    start_next(j->uid);
}

static gboolean force_kill(gpointer data)
{
    Job *j = data; j->kill_timer = 0;
    if (!terminal(j) && j->pid > 1) {
        kill(-j->pid, SIGKILL);
        if (!j->process_done) g_subprocess_force_exit(j->process);
    }
    return G_SOURCE_REMOVE;
}

static void stop_process(Job *j)
{
    if (j->pid > 1 && !terminal(j)) {
        kill(-j->pid, SIGTERM);
        if (!j->kill_timer) j->kill_timer = g_timeout_add_seconds(3, force_kill, j);
    }
}

static void progress_line(Job *j, const gchar *line, gsize length)
{
    JsonParser *parser = json_parser_new();
    if (length > 0 && json_parser_load_from_data(parser, line, length, NULL)) {
        JsonNode *root = json_parser_get_root(parser);
        if (JSON_NODE_HOLDS_OBJECT(root)) {
            JsonObject *obj = json_node_get_object(root);
            JsonNode *stage = json_object_get_member(obj, "stage");
            JsonNode *message = json_object_get_member(obj, "message");
            JsonNode *percent = json_object_get_member(obj, "percent");
            if (stage && JSON_NODE_HOLDS_VALUE(stage) && json_node_get_value_type(stage) == G_TYPE_STRING &&
                message && JSON_NODE_HOLDS_VALUE(message) && json_node_get_value_type(message) == G_TYPE_STRING) {
                g_free(j->stage); g_free(j->message);
                j->stage = g_strndup(json_node_get_string(stage), 128);
                j->message = g_strndup(json_node_get_string(message), 1024);
                if (percent && JSON_NODE_HOLDS_VALUE(percent) &&
                    (json_node_get_value_type(percent) == G_TYPE_INT64 || json_node_get_value_type(percent) == G_TYPE_DOUBLE))
                    j->percent = CLAMP((gint) json_node_get_int(percent), -1, 100);
            }
        }
    }
    g_object_unref(parser);
}

static void read_output(GObject *stream, GAsyncResult *result, gpointer data)
{
    Job *j = data;
    gboolean out = G_INPUT_STREAM(stream) == g_subprocess_get_stdout_pipe(j->process);
    GBytes *bytes = g_input_stream_read_bytes_finish(G_INPUT_STREAM(stream), result, NULL);
    gsize n = 0;
    const gchar *buffer = bytes ? g_bytes_get_data(bytes, &n) : NULL;
    if (!n) {
        if (out) j->stdout_done = TRUE;
        else { j->stderr_done = TRUE; if (j->errors->len) progress_line(j, j->errors->str, j->errors->len); }
        if (bytes) g_bytes_unref(bytes);
        complete(j); return;
    }
    if (out) {
        if (j->output->len + n <= OV_RESULT_LIMIT) g_string_append_len(j->output, buffer, n);
        else { j->overflow = TRUE; stop_process(j); }
    } else {
        for (gsize i = 0; i < n; i++) {
            if (buffer[i] == '\n') {
                if (j->errors->len < MAX_PROGRESS_LINE) progress_line(j, j->errors->str, j->errors->len);
                wipe(j->errors->str); g_string_truncate(j->errors, 0);
            } else if (j->errors->len < MAX_PROGRESS_LINE) g_string_append_c(j->errors, buffer[i]);
        }
    }
    g_bytes_unref(bytes);
    g_input_stream_read_bytes_async(G_INPUT_STREAM(stream), 4096, G_PRIORITY_DEFAULT, NULL, read_output, j);
}

static void process_done(GObject *process, GAsyncResult *result, gpointer data)
{
    Job *j = data;
    j->success = g_subprocess_wait_check_finish(G_SUBPROCESS(process), result, NULL);
    j->process_done = TRUE; complete(j);
}

static void stdin_written(GObject *stream, GAsyncResult *result, gpointer data)
{
    Job *j = data;
    g_output_stream_write_all_finish(G_OUTPUT_STREAM(stream), result, NULL, NULL);
    g_output_stream_close(G_OUTPUT_STREAM(stream), NULL, NULL);
    wipe(j->request); g_clear_pointer(&j->request, g_free);
    j->stdin_done = TRUE; complete(j);
}

static void child_setup(gpointer data)
{
    (void) data;
    if (setsid() < 0) _exit(126);
    umask(0077);
}

/* Only read a submitted credential after authorization and queue validation.
 * MSG_DONTWAIT prevents a hostile peer from blocking the service main loop. */
static gboolean job_read_credential(Job *j)
{
    if (!j->secret_field) return TRUE;
    if (!j->secret_handle) return FALSE;
    gchar secret[4096 + 1 + 63 + 1] = {0};
    gsize limit = !strcmp(j->secret_field, "password") ? sizeof(secret)-1 : 63;
    ssize_t n;
    do {
        n = recv(j->secret_handle - 1, secret, limit, MSG_DONTWAIT | MSG_TRUNC);
    } while (n < 0 && errno == EINTR);
    close_credential(&j->secret_handle);
    gboolean ok = n > 0 && (gsize)n <= limit;
    g_autoptr(JsonParser) parser = json_parser_new();
    if (ok && json_parser_load_from_data(parser, j->request, -1, NULL)) {
        JsonNode *root = json_parser_get_root(parser);
        JsonObject *params = json_object_get_object_member(json_node_get_object(root), "params");
        JsonNode *token = json_object_get_member(params, "fido2");
        gboolean enrolling = token && JSON_NODE_HOLDS_OBJECT(token) && !g_strcmp0(j->op, "vault.update");
        gchar *separator = memchr(secret, 0, n);
        if (enrolling) {
            gsize size = separator ? (gsize)(n - (separator - secret) - 1) : 0;
            ok = size && size <= 63 && separator > secret && separator - secret <= 4096 &&
                 g_utf8_validate(secret, separator - secret, NULL) && g_utf8_validate(separator + 1, size, NULL);
            if (ok) json_object_set_string_member(json_node_get_object(token), "pin", separator + 1);
        } else ok = !separator && n <= 4096 && g_utf8_validate(secret, n, NULL);
        if (ok) {
            json_object_set_string_member(params, j->secret_field, secret);
            wipe(j->request); g_free(j->request);
            j->request = ov_json_encode(root, FALSE);
        }
        ov_clear_vault_secrets(params);
    } else ok = FALSE;
    volatile gchar *bytes = secret;
    for (gsize i = 0; i < sizeof(secret); i++) bytes[i] = 0;
    return ok;
}

static void start_job(Job *j);
static gboolean credential_arrived(gint fd, GIOCondition condition, gpointer data)
{
    (void)fd; (void)condition;
    Job *j = data;
    j->credential_ready = 0;
    j->credential_checked = TRUE;
    if (j->credential_timeout) { g_source_remove(j->credential_timeout); j->credential_timeout = 0; }
    start_job(j);
    return G_SOURCE_REMOVE;
}
static gboolean credential_timeout(gpointer data)
{
    Job *j = data;
    j->credential_timeout = 0;
    close_job_credential(j);
    start_job(j);
    return G_SOURCE_REMOVE;
}

static void start_job(Job *j)
{
    if (!access_job_valid(j)) {
        JsonNode *denied = failure("AUTH_REVOKED", "Authorization ended before this queued operation could start. Unlock OctoVault and submit it again.");
        gchar *encoded = ov_json_encode(denied, FALSE);
        g_string_assign(j->output, encoded); g_free(encoded); json_node_unref(denied);
        j->stdin_done = j->process_done = j->stdout_done = j->stderr_done = TRUE;
        complete(j); return;
    }
    if (power_close_blocks(j)) {
        g_string_assign(j->output, "{\"ok\":false,\"error\":{\"code\":\"busy\",\"message\":\"Vaults are being locked for a power transition. Try again when the desktop returns.\"}}");
        j->stdin_done = j->process_done = j->stdout_done = j->stderr_done = TRUE;
        complete(j); return;
    }
    if (j->secret_handle && !j->credential_checked) {
        g_free(j->state); j->state = g_strdup("running");
        j->credential_ready = g_unix_fd_add(j->secret_handle - 1, G_IO_IN | G_IO_HUP | G_IO_ERR,
            credential_arrived, j);
        j->credential_timeout = g_timeout_add_seconds(5, credential_timeout, j);
        return;
    }
    if (j->removal_id) j->previous_enrollment = removal_enrollment(j);
    if (!job_read_credential(j)) {
        g_string_assign(j->output, "{\"ok\":false,\"error\":{\"code\":\"CREDENTIAL_UNAVAILABLE\",\"message\":\"The private vault credential is unavailable. Start a new request.\"}}");
        j->stdin_done = j->process_done = j->stdout_done = j->stderr_done = TRUE;
        complete(j); return;
    }
    g_free(j->state); j->state = g_strdup("running");
    g_free(j->stage); j->stage = g_strdup("starting");
    g_free(j->message); j->message = g_strdup("Starting the operation");
    gchar uid[32]; g_snprintf(uid, sizeof(uid), "%u", j->uid);
    GSubprocessLauncher *launcher = g_subprocess_launcher_new(
        G_SUBPROCESS_FLAGS_STDIN_PIPE | G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_PIPE);
    const gchar *env[] = { "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "LC_ALL=C.UTF-8", NULL };
    g_subprocess_launcher_set_environ(launcher, (gchar **)env);
    if (j->verified_event_session)
        g_subprocess_launcher_setenv(launcher, "OV_EVENT_SESSION_PATH", j->session_path, TRUE);
    g_subprocess_launcher_set_cwd(launcher, "/");
    g_subprocess_launcher_set_child_setup(launcher, child_setup, NULL, NULL);
    j->process = g_subprocess_launcher_spawn(launcher, NULL,
        j->priority ? OV_PRIORITY_BACKEND_PATH : OV_BACKEND_PATH, uid,
        g_str_equal(j->scope, "view") ? "personal" : j->scope, NULL);
    g_object_unref(launcher);
    if (!j->process) {
        j->stdin_done = j->process_done = j->stdout_done = j->stderr_done = TRUE;
        complete(j); return;
    }
    j->pid = (GPid) g_ascii_strtoll(g_subprocess_get_identifier(j->process), NULL, 10);
    GOutputStream *input = g_subprocess_get_stdin_pipe(j->process);
    g_output_stream_write_all_async(input, j->request, strlen(j->request), G_PRIORITY_DEFAULT, NULL, stdin_written, j);
    g_input_stream_read_bytes_async(g_subprocess_get_stdout_pipe(j->process), 4096, G_PRIORITY_DEFAULT, NULL, read_output, j);
    g_input_stream_read_bytes_async(g_subprocess_get_stderr_pipe(j->process), 4096, G_PRIORITY_DEFAULT, NULL, read_output, j);
    g_subprocess_wait_check_async(j->process, NULL, process_done, j);
}

/* Keep one worker available alongside a backup for vault access or desktop
 * observers. They still serialize with one another. The backend checks the
 * backing inode before opening a vault or backing up its container. */
static Job *next_job(guint32 uid)
{
    GHashTableIter iter; gpointer value;
    Job *running = NULL, *next = NULL, *alongside_backup = NULL;
    gboolean inventory_running = FALSE;
    g_hash_table_iter_init(&iter, jobs);
    while (g_hash_table_iter_next(&iter, NULL, &value)) {
        Job *j = value;
        if (j->uid != uid || terminal(j)) continue;
        if (j->inventory) { inventory_running = TRUE; continue; }
        if (g_str_equal(j->op, "repository.check")) continue;
        if (g_str_equal(j->state, "running")) {
            if (running) return NULL;
            running = j;
            continue;
        }
        if (!next || (j->priority && !next->priority) || (j->priority == next->priority && j->created < next->created))
            next = j;
        if (j->can_share_backup && (!alongside_backup || j->created < alongside_backup->created)) alongside_backup = j;
    }
    if (!next) return NULL;
    if (next->priority)
        return inventory_running || (running && !g_str_equal(running->op, "backup.run")) ? NULL : next;
    if (!running) return next;
    if (g_str_equal(running->op, "backup.run")) return alongside_backup;
    if (running->can_share_backup && g_str_equal(next->op, "backup.run")) return next;
    return NULL;
}

static void start_next(guint32 uid)
{
    if (shutting_down) return;
    /* One check at a time per owner. Its worker coordinates with users of the
     * same physical repository, including backups started directly by systemd. */
    GHashTableIter iter; gpointer value;
    Job *check = NULL;
    g_hash_table_iter_init(&iter, jobs);
    while (g_hash_table_iter_next(&iter, NULL, &value)) {
        Job *j = value;
        if (j->uid != uid || terminal(j) || !g_str_equal(j->op, "repository.check")) continue;
        if (g_str_equal(j->state, "running")) { check = NULL; break; }
        if (!check || j->created < check->created) check = j;
    }
    if (check) start_job(check);
    Job *next;
    while (!shutting_down && (next = next_job(uid)) != NULL) start_job(next);
}

static gboolean has_close_policy(guint32 uid, const gchar *event)
{
    gchar *directory = g_strdup_printf("%s/%u/vaults", OV_ACCESS_STATE_ROOT, uid);
    GDir *dir = g_dir_open(directory, 0, NULL);
    gboolean matched = FALSE;
    const gchar *name;
    while (dir && !matched && (name = g_dir_read_name(dir))) {
        if (!g_str_has_suffix(name, ".json")) continue;
        gchar *path = g_build_filename(directory, name, NULL);
        struct stat metadata;
        if (lstat(path, &metadata) == 0 && S_ISREG(metadata.st_mode) && metadata.st_uid == OV_VAULT_RECORD_OWNER &&
            !(metadata.st_mode & 0022) && metadata.st_size <= OV_REQUEST_LIMIT) {
            JsonParser *parser = json_parser_new();
            if (json_parser_load_from_file(parser, path, NULL) && JSON_NODE_HOLDS_OBJECT(json_parser_get_root(parser))) {
                JsonObject *vault = json_node_get_object(json_parser_get_root(parser));
                JsonNode *rules = json_object_get_member(vault, "close_on");
                if (!rules || JSON_NODE_HOLDS_NULL(rules))
                    matched = g_str_equal(event, "shutdown");
                else if (JSON_NODE_HOLDS_ARRAY(rules)) {
                    JsonArray *array = json_node_get_array(rules);
                    for (guint i = 0; i < json_array_get_length(array); i++) {
                        JsonNode *rule = json_array_get_element(array, i);
                        if (JSON_NODE_HOLDS_VALUE(rule) && json_node_get_value_type(rule) == G_TYPE_STRING &&
                            g_str_equal(json_node_get_string(rule), event)) matched = TRUE;
                    }
                }
            }
            g_object_unref(parser);
        }
        g_free(path);
    }
    if (dir) g_dir_close(dir);
    g_free(directory); return matched;
}

/* The machine guard owns every power close. Stop daemon-owned readers just
 * once; the guard separately interrupts scheduled systemd backup workers. */
static gboolean power_close_blocks(Job *j)
{
    return (preparing_for_sleep || preparing_for_shutdown) &&
        (j->inventory || g_str_equal(j->op, "backup.run")) &&
        ((preparing_for_sleep && has_close_policy(j->uid, "sleep")) ||
         (preparing_for_shutdown && has_close_policy(j->uid, "shutdown")));
}

static void update_power_close(const gchar *signal, gboolean preparing)
{
    if (g_str_equal(signal, "PrepareForSleep")) preparing_for_sleep = preparing;
    else preparing_for_shutdown = preparing;
    if (!preparing || !jobs) return;
    GHashTableIter iter; gpointer value;
    g_hash_table_iter_init(&iter, jobs);
    while (g_hash_table_iter_next(&iter, NULL, &value)) {
        Job *j = value;
        if (j->process && !terminal(j) && !j->cancelled && power_close_blocks(j)) {
            j->cancelled = TRUE;
            stop_process(j);
        }
    }
}
static void classify_vault_job(Job *j)
{
    static const gchar *const vault_ops[] = { "vault.open", "vault.get", "vault.auth-check", NULL };
    static const gchar *const observers[] = { "login", "resume", "screen-unlock", "drive", "token", "shortcut", "idle",
                                              "sleep", "shutdown", NULL };
    j->priority = g_str_equal(j->op, "vault.close");
    j->can_share_backup = g_strv_contains(vault_ops, j->op);
    if (!g_str_equal(j->op, "event.session")) return;
    JsonParser *parser = json_parser_new();
    if (json_parser_load_from_data(parser, j->request, -1, NULL)) {
        JsonObject *object = json_node_get_object(json_parser_get_root(parser));
        JsonNode *nonce = json_object_get_member(object, "offer_nonce");
        if (nonce && json_node_get_value_type(nonce) == G_TYPE_STRING) {
            const gchar *value = json_node_get_string(nonce);
            if (strlen(value) == 32 && strspn(value, "0123456789abcdef") == 32)
                g_strlcpy(j->offer_nonce, value, sizeof(j->offer_nonce));
        }
        JsonNode *skip = json_object_get_member(object, "offer_skip");
        if (*j->offer_nonce && skip && JSON_NODE_HOLDS_ARRAY(skip)) {
            JsonArray *keys = json_node_get_array(skip);
            j->offer_skip = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
            for (guint i = 0; i < json_array_get_length(keys); i++) {
                JsonNode *item = json_array_get_element(keys, i);
                if (json_node_get_value_type(item) != G_TYPE_STRING) continue;
                const gchar *key = json_node_get_string(item);
                if (strlen(key) == 32 && strspn(key, "0123456789abcdef") == 32)
                    g_hash_table_add(j->offer_skip, g_strdup(key));
            }
        }
        JsonObject *params = json_object_get_object_member(object, "params");
        JsonNode *node = json_object_get_member(params, "event");
        if (node && JSON_NODE_HOLDS_VALUE(node) && json_node_get_value_type(node) == G_TYPE_STRING) {
            const gchar *event = json_node_get_string(node);
            j->can_share_backup = g_strv_contains(observers, event);
            /* System units own sleep and shutdown. A desktop notification of
             * either transition must not independently interrupt backups. */
            j->priority = (g_str_equal(event, "screen-lock") || g_str_equal(event, "logout")) &&
                          has_close_policy(j->uid, event);
        }
    }
    g_object_unref(parser);
}

static gboolean inventory_read(const gchar *op)
{
    return g_str_equal(op, "vault.list") || g_str_equal(op, "destination.list") ||
        g_str_equal(op, "repository.list") || g_str_equal(op, "backup.list") ||
        g_str_equal(op, "activity.list") || g_str_equal(op, "activity.archives") || g_str_equal(op, "activity.read");
}

static void submit_authorized(Pending *p)
{
    if (shutting_down) { dbus_error(p, "Unavailable", "The service is stopping."); return; }
    gboolean inventory = inventory_read(p->op);
    guint count = 0;
    GHashTableIter iter; gpointer value;
    g_hash_table_iter_init(&iter, jobs);
    while (g_hash_table_iter_next(&iter, NULL, &value)) {
        Job *j = value;
        if (j->uid != p->uid || terminal(j)) continue;
        if (inventory && j->priority) {
            dbus_error(p, "Busy", "Vault locking is in progress. Refresh when it finishes."); return;
        }
        if (j->inventory == inventory &&
            g_str_equal(j->op, "repository.check") == g_str_equal(p->op, "repository.check")) count++;
    }
    if (count >= (inventory ? MAX_OWNER_INVENTORY_JOBS : MAX_OWNER_JOBS)) {
        dbus_error(p, "Busy", inventory ?
            "Inventory requests are already running. Wait briefly, then refresh." :
            "The operation queue is full. Wait for a running operation to finish, then try again.");
        return;
    }
    if (g_hash_table_size(jobs) >= MAX_JOBS) {
        Job *oldest = NULL;
        g_hash_table_iter_init(&iter, jobs);
        while (g_hash_table_iter_next(&iter, NULL, &value)) {
            Job *candidate = value;
            if (terminal(candidate) && (!oldest || candidate->finished < oldest->finished)) oldest = candidate;
        }
        if (oldest) g_hash_table_remove(jobs, oldest->id);
    }
    if (g_hash_table_size(jobs) >= MAX_JOBS) {
        dbus_error(p, "Busy", "The service has reached its job limit. Wait for a running operation to finish, then try again."); return;
    }
    Job *j = g_new0(Job, 1);
    j->id = g_uuid_string_random(); j->uid = p->uid; j->op = g_strdup(p->op);
    j->sender = g_strdup(p->sender); j->scope = g_strdup(p->scope ? p->scope : "personal");
    j->session_path = g_strdup(p->session_path); j->requires_session = p->requires_session;
    /* Only an actual local login verified by logind can identify the session
     * returning from a close. A manager's path alone is insufficient. */
    j->verified_event_session = g_str_equal(p->op, "event.session") && p->session_active &&
        p->session_user_class && !p->session_remote && p->session_path &&
        g_str_has_prefix(p->session_path, "/org/freedesktop/login1/session/") &&
        g_variant_is_object_path(p->session_path);
    j->display_user_path = g_strdup(p->display_user_path); j->display_revision = p->display_revision;
    j->one_shot = p->one_shot;
    j->task_execution = p->task_execution;
    if (!p->immediate_result) {
        j->removal_id = g_steal_pointer(&p->removal_id);
        j->secret_field = p->secret_field; j->secret_handle = p->secret_handle;
        p->secret_handle = 0;
    }
    j->policy_revision = p->policy_revision; j->sender_revision = p->sender_revision; j->session_revision = p->session_revision;
    j->request = g_steal_pointer(&p->request); j->state = g_strdup("queued"); j->inventory = inventory;
    classify_vault_job(j);
    j->stage = g_strdup("queued");
    j->message = g_strdup(g_str_equal(j->op, "repository.check") ?
        "Queued for a repository check" : "Waiting to start");
    j->percent = -1;
    j->created = g_get_monotonic_time(); j->created_at = g_get_real_time() / G_USEC_PER_SEC;
    j->output = g_string_new(NULL); j->errors = g_string_new(NULL);
    g_hash_table_insert(jobs, j->id, j);
    g_dbus_method_invocation_return_value(p->invocation, g_variant_new("(s)", j->id));
    if (p->immediate_result) {
        j->result = g_steal_pointer(&p->immediate_result);
        gboolean ok = json_object_get_boolean_member(json_node_get_object(j->result), "ok");
        g_free(j->state); j->state = g_strdup(ok ? "succeeded" : "failed");
        j->finished = g_get_real_time() / G_USEC_PER_SEC;
        j->expires = g_get_monotonic_time() + RESULT_TTL * G_USEC_PER_SEC;
        j->percent = ok ? 100 : 0;
        wipe(j->request); g_clear_pointer(&j->request, g_free);
        pending_free(p); return;
    }
    if (j->priority) {
        /* Inventory can hold files inside a vault; finish cancelling readers
         * before start_next permits the priority worker to unmount it. */
        g_hash_table_iter_init(&iter, jobs);
        while (g_hash_table_iter_next(&iter, NULL, &value)) {
            Job *running = value;
            if (running->uid == j->uid && !terminal(running) && running->process &&
                running->inventory) {
                running->cancelled = TRUE;
                stop_process(running);
            }
        }
    }
    /* Saved inventory has its own bounded workers; long backups keep their
     * serialized operation queue without blocking dashboard reads. */
    if (j->inventory) start_job(j);
    else start_next(j->uid);
    pending_free(p);
}

#include "access.c"

/* Read the authoritative owner namespace immediately before the worker runs
 * and after its process and output have finished. An empty value is a
 * verified absence. NULL means the state could not be established. */
static gchar *removal_enrollment(Job *j)
{
    g_autoptr(JsonObject) record = task_record(j->uid, "vaults", j->removal_id, NULL);
    if (!record || (g_strcmp0(j->scope, "system") && strcmp(access_string(record, "execution_scope"), "personal"))) return NULL;
    JsonNode *enrollment = json_object_get_member(record, "fido2");
    if (!enrollment || JSON_NODE_HOLDS_NULL(enrollment)) return g_strdup("");
    if (!JSON_NODE_HOLDS_OBJECT(enrollment)) return NULL;
    g_autofree gchar *encoded = json_to_string(enrollment, FALSE);
    g_autoptr(GChecksum) checksum = g_checksum_new(G_CHECKSUM_SHA256);
    const gchar *generation = access_string(record, "fido2_generation");
    g_checksum_update(checksum, (const guchar *)generation, strlen(generation) + 1);
    g_checksum_update(checksum, (const guchar *)encoded, strlen(encoded));
    return g_strdup(g_checksum_get_string(checksum));
}

static void reconcile_removal(Job *j)
{
    g_autofree gchar *current = removal_enrollment(j);
    if (current && j->previous_enrollment && !strcmp(current, j->previous_enrollment)) return;
    j->cancelled = FALSE;
    json_node_unref(j->result);
    if (current && !*current && j->previous_enrollment && *j->previous_enrollment) {
        JsonObject *data = json_object_new();
        json_object_set_boolean_member(data, "removed", TRUE);
        j->result = access_success(data);
    } else {
        j->result = failure("REMOVAL_STATE_UNKNOWN", "The final security key enrollment could not be confirmed. Refresh the vault settings.");
    }
}


static void authorize(Pending *p)
{
    if (g_str_equal(p->op, "event.handle")) { dbus_error(p, "NotAuthorized", "Internal events cannot be submitted over D-Bus."); return; }
#ifdef OCTOVAULT_TEST
    p->scope = g_strdup("system");
    submit_authorized(p); return;
#endif
    access_authorize(p);
}

static gchar *serialize_job(Job *j, gboolean reveal_result)
{
    if (!reveal_result) {
        JsonObject *reply = json_object_new();
        json_object_set_string_member(reply, "state", "failed");
        json_object_set_member(reply, "result", failure("AUTH_REVOKED", "Authorization ended before this result could be viewed."));
        JsonNode *node = json_node_new(JSON_NODE_OBJECT);
        json_node_take_object(node, reply);
        gchar *json = ov_json_encode(node, FALSE);
        json_node_unref(node);
        return json;
    }
    JsonBuilder *b = json_builder_new();
    json_builder_begin_object(b);
#define STRING_FIELD(key, val) json_builder_set_member_name(b, key); json_builder_add_string_value(b, val)
    STRING_FIELD("id", j->id); STRING_FIELD("op", j->op); STRING_FIELD("state", j->state);
    json_builder_set_member_name(b, "created_at"); json_builder_add_int_value(b, j->created_at);
    if (j->finished) { json_builder_set_member_name(b, "finished_at"); json_builder_add_int_value(b, j->finished); }
    json_builder_set_member_name(b, "progress"); json_builder_begin_object(b);
    gboolean restricted = j->task_execution || g_str_equal(j->op, "event.session");
    STRING_FIELD("stage", restricted ? j->state : j->stage);
    STRING_FIELD("message", restricted ? "Processing configured operation" : j->message);
    json_builder_set_member_name(b, "percent"); json_builder_add_int_value(b, j->percent);
    json_builder_end_object(b);
    if (j->result) {
        json_builder_set_member_name(b, "result");
        json_builder_add_value(b, json_node_copy(j->result));
    }
    json_builder_end_object(b);
#undef STRING_FIELD
    JsonNode *root = json_builder_get_root(b); gchar *json = ov_json_encode(root, FALSE);
    json_node_unref(root); g_object_unref(b); return json;
}

/* A recovery disclosure belongs to one successful read. Once the reply
 * owns a copy, drop the job instead of retaining secrets for later polls. */
static gchar *poll_job(Job *j, gboolean visible)
{
    access_protect_result(j);
    gchar *json = serialize_job(j, visible);
    if (visible && terminal(j) && g_str_equal(j->op, "repository.recovery") &&
        g_str_equal(j->state, "succeeded"))
        g_hash_table_remove(jobs, j->id);
    return json;
}

static void uid_done(GObject *bus, GAsyncResult *result, gpointer data)
{
    Pending *p = data;
    GVariant *reply = g_dbus_connection_call_finish(G_DBUS_CONNECTION(bus), result, NULL);
    if (!reply) { dbus_error(p, "NotAuthorized", "The calling identity could not be verified."); return; }
    g_variant_get(reply, "(u)", &p->uid); g_variant_unref(reply);
    if (g_str_equal(p->method, "Submit") || g_str_equal(p->method, "SubmitPrivate")) { authorize(p); return; }
    Job *j = g_hash_table_lookup(jobs, p->id);
    if (j && terminal(j) && g_get_monotonic_time() >= j->expires) {
        g_hash_table_remove(jobs, p->id); j = NULL;
    }
    gboolean poll = g_str_equal(p->method, "GetJob");
    gboolean visible = j && j->uid == p->uid && access_result_visible(j, p);
    if (!visible && (!j || j->uid != p->uid || !poll || g_strcmp0(j->sender, p->sender))) {
        dbus_error(p, "NotFound", "This job is not available or has expired."); return;
    }
    if (poll) {
        gchar *json = poll_job(j, visible);
        g_dbus_method_invocation_return_value(p->invocation, g_variant_new("(s)", json));
        wipe(json); g_free(json);
    } else {
        gboolean cancelled = !terminal(j);
        if (cancelled && j->process && (j->removal_id || g_str_equal(j->op, "repository.restore"))) {
            /* The worker might have committed the removal or verified restore
             * before this request. Return the reconciled terminal state. */
            if (!j->cancel_waiters) j->cancel_waiters = g_ptr_array_new_with_free_func((GDestroyNotify)pending_free);
            g_ptr_array_add(j->cancel_waiters, p);
            if (!j->cancelled) { j->cancelled = TRUE; stop_process(j); }
            return;
        }
        if (cancelled) {
            j->cancelled = TRUE;
            if (j->process) stop_process(j);
            else { j->stdin_done = j->process_done = j->stdout_done = j->stderr_done = TRUE; complete(j); }
        }
        g_dbus_method_invocation_return_value(p->invocation, g_variant_new("(b)", cancelled));
    }
    pending_free(p);
}

static gboolean parse_request(Pending *p)
{
    if (strlen(p->request) > OV_REQUEST_LIMIT) return FALSE;
    JsonParser *parser = json_parser_new(); gboolean valid = FALSE;
    if (json_parser_load_from_data(parser, p->request, -1, NULL)) {
        JsonNode *node = json_parser_get_root(parser);
        if (JSON_NODE_HOLDS_OBJECT(node)) {
            JsonObject *obj = json_node_get_object(node);
            JsonNode *op = json_object_get_member(obj, "op"), *params = json_object_get_member(obj, "params");
            if (op && JSON_NODE_HOLDS_VALUE(op) && json_node_get_value_type(op) == G_TYPE_STRING && params && JSON_NODE_HOLDS_OBJECT(params) &&
                ov_session_valid(json_object_get_member(obj, "session"))) {
                const gchar *name = json_node_get_string(op);
                if (strlen(name) <= 64 && g_regex_match_simple("^[a-z]+\\.[a-z][a-z-]*$", name, 0, 0)) {
                    JsonObject *par = json_node_get_object(params);
                    valid = !json_object_has_member(par, "uid") && !json_object_has_member(par, "home") && !json_object_has_member(par, "executable");
                    if (json_object_has_member(par, "force")) {
                        JsonNode *force = json_object_get_member(par, "force");
                        valid = valid && JSON_NODE_HOLDS_VALUE(force) && json_node_get_value_type(force) == G_TYPE_BOOLEAN;
                    }
                    p->secret_field = ov_vault_secret_field(name, par, p->secret_handle != 0);
                    if (p->secret_field) {
                        JsonNode *input = json_object_get_member(par, p->secret_field);
                        valid = valid && p->secret_handle && input && JSON_NODE_HOLDS_VALUE(input) &&
                            json_node_get_value_type(input) == G_TYPE_STRING && !*json_node_get_string(input) &&
                            (strcmp(p->secret_field, "fido2_pin") || !json_object_has_member(par, "password"));
                    } else if (p->secret_handle) valid = FALSE;
                    JsonObject *token = app_key_object(par, "fido2");
                    if (json_object_has_member(par, "fido2_method")) {
                        const gchar *method = access_string(par, "fido2_method");
                        valid = valid && !strcmp(name, "vault.update") && token &&
                            (!strcmp(method, "tomb-key") || !strcmp(method, "passphrase"));
                    }
                    if (!strcmp(name, "vault.update") && token) {
                        valid = valid && json_object_get_size(token) == 1 &&
                            !g_strcmp0(app_key_string(token, "pin"), "");
                    }
                    if (json_object_has_member(obj, "action_proof")) {
                        JsonObject *proof = app_key_object(obj, "action_proof");
                        valid = valid && ov_action_for(name, par) && proof && app_key_string(proof, "challenge");
                        app_factor_wipe_params(proof);
                    }
                    if (valid) {
                        p->op = g_strdup(name);
                        JsonNode *enrollment = json_object_get_member(par, "fido2");
                        if (!strcmp(name, "vault.update") && enrollment && JSON_NODE_HOLDS_NULL(enrollment) &&
                            access_recovery_id(access_string(par, "id")))
                            p->removal_id = g_strdup(access_string(par, "id"));
                    }
                    ov_clear_vault_secrets(par);
                    if (!strcmp(name, "access.verify") || !strcmp(name, "access.configure-finish"))
                        app_factor_wipe_params(par);
                }
            }
        }
    }
    g_object_unref(parser); return valid;
}

static void method_call(GDBusConnection *bus, const gchar *sender, const gchar *path,
                        const gchar *interface, const gchar *method, GVariant *parameters,
                        GDBusMethodInvocation *invocation, gpointer data)
{
    (void) path; (void) interface; (void) data;
    if (pending_count >= MAX_JOBS) {
        g_dbus_method_invocation_return_dbus_error(invocation, OV_INTERFACE ".Busy", "Too many requests are awaiting authorization. Try again shortly.");
        return;
    }
    Pending *p = g_new0(Pending, 1);
    pending_count++; p->counted = TRUE;
    p->invocation = g_object_ref(invocation); p->sender = g_strdup(sender); p->method = g_strdup(method);
    if (g_str_equal(method, "Submit") || g_str_equal(method, "SubmitPrivate")) {
        if (!strcmp(method, "SubmitPrivate")) {
            gint index;
            g_variant_get(parameters, "(sh)", &p->request, &index);
            GUnixFDList *list = g_dbus_message_get_unix_fd_list(g_dbus_method_invocation_get_message(invocation));
            int fd = list && g_unix_fd_list_get_length(list) == 1 && index == 0 ? g_unix_fd_list_get(list, index, NULL) : -1;
            int type, domain; socklen_t size = sizeof(type);
            if (fd < 0 || getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) < 0 || type != SOCK_SEQPACKET ||
                getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &size) < 0 || domain != AF_UNIX) {
                if (fd >= 0) close(fd);
                dbus_error(p, "InvalidRequest", "A private local credential channel is required."); return;
            }
            p->secret_handle = fd + 1;
        } else g_variant_get(parameters, "(s)", &p->request);
        if (!parse_request(p)) { dbus_error(p, "InvalidRequest", "Expected a bounded JSON operation and params object without identity overrides."); return; }
    } else if (g_str_equal(method, "GetJob") || g_str_equal(method, "Cancel")) {
        g_variant_get(parameters, "(s)", &p->id);
        if (strlen(p->id) > 64) { dbus_error(p, "InvalidRequest", "Invalid job identifier."); return; }
    } else { dbus_error(p, "InvalidRequest", "Unknown method."); return; }
    g_dbus_connection_call(bus, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
        "GetConnectionUnixUser", g_variant_new("(s)", sender), G_VARIANT_TYPE("(u)"),
        G_DBUS_CALL_FLAGS_NONE, 5000, NULL, uid_done, p);
}

static gboolean reap(gpointer data)
{
    (void) data;
    gint64 now = g_get_monotonic_time();
    GHashTableIter iter; gpointer value;
    g_hash_table_iter_init(&iter, jobs);
    while (g_hash_table_iter_next(&iter, NULL, &value)) {
        Job *j = value;
        if (terminal(j) && now >= j->expires) g_hash_table_iter_remove(&iter);
    }
    return G_SOURCE_CONTINUE;
}

static void bus_acquired(GDBusConnection *bus, const gchar *name, gpointer data)
{
    (void) name; (void) data;
    connection = g_object_ref(bus);
    access_initialize();
    GDBusNodeInfo *info = g_dbus_node_info_new_for_xml(introspection, NULL);
    static const GDBusInterfaceVTable table = { .method_call = method_call };
    guint registered = g_dbus_connection_register_object(bus, OV_OBJECT_PATH, info->interfaces[0], &table, NULL, NULL, NULL);
    g_dbus_node_info_unref(info);
    if (!registered) { service_exit_status = 1; g_printerr("Unable to register the service interface.\n"); g_main_loop_quit(loop); }
}

static void name_lost(GDBusConnection *bus, const gchar *name, gpointer data)
{
    (void) bus; (void) name; (void) data;
    service_exit_status = 1;
    g_printerr("OctoVault could not own its D-Bus service name.\n"); g_main_loop_quit(loop);
}

static gboolean quit_loop(gpointer data) { g_main_loop_quit(data); return G_SOURCE_REMOVE; }
static gboolean shutdown_service(gpointer data)
{
    (void) data;
    if (shutting_down) return G_SOURCE_CONTINUE;
    shutting_down = TRUE;
    GHashTableIter iter; gpointer value;
    g_hash_table_iter_init(&iter, jobs);
    while (g_hash_table_iter_next(&iter, NULL, &value)) {
        Job *j = value;
        if (!terminal(j) && j->process) { j->cancelled = TRUE; stop_process(j); }
    }
    g_timeout_add_seconds(4, quit_loop, loop); return G_SOURCE_CONTINUE;
}

int main(void)
{
    const struct rlimit no_core = { 0, 0 };
    (void)setrlimit(RLIMIT_CORE, &no_core);
    (void)prctl(PR_SET_DUMPABLE, 0);
    /* An early worker exit must fail its job, not terminate the D-Bus service. */
    signal(SIGPIPE, SIG_IGN);
#ifndef OCTOVAULT_TEST
    if (geteuid() != 0) { g_printerr("octovaultd must be started by the system service.\n"); return 1; }
#endif
    umask(0077);
    jobs = g_hash_table_new_full(g_str_hash, g_str_equal, NULL, job_free);
    loop = g_main_loop_new(NULL, FALSE);
    g_unix_signal_add(SIGTERM, shutdown_service, NULL); g_unix_signal_add(SIGINT, shutdown_service, NULL);
    g_timeout_add_seconds(30, reap, NULL);
#ifdef OCTOVAULT_TEST
    GBusType bus_type = G_BUS_TYPE_SESSION;
#else
    GBusType bus_type = G_BUS_TYPE_SYSTEM;
#endif
    owner_id = g_bus_own_name(bus_type, OV_BUS_NAME, G_BUS_NAME_OWNER_FLAGS_NONE, bus_acquired, NULL, name_lost, NULL, NULL);
    g_main_loop_run(loop);
    g_bus_unown_name(owner_id);
    GHashTableIter iter; gpointer value;
    g_hash_table_iter_init(&iter, jobs);
    while (g_hash_table_iter_next(&iter, NULL, &value)) {
        Job *j = value;
        if (!terminal(j) && j->pid > 1) kill(-j->pid, SIGKILL);
    }
    /* The process exits here: asynchronous callbacks cannot outlive its address space. */
    access_shutdown();
    g_clear_object(&connection); g_main_loop_unref(loop);
    g_hash_table_destroy(jobs);
    return service_exit_status;
}
