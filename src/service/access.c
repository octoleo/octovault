/* SPDX-License-Identifier: Apache-2.0 */
/* Included by daemon.c. Authorization belongs to the service. */
#include "security-policy.h"
#include "access-store.c"
#include "access-recovery.c"

typedef struct {
    guint32 uid;
    gchar *scope, *session_path, *session_id, *display_user_path, *profile_fingerprint;
    gint64 expires, expires_at;
    guint64 policy_revision, sender_revision, session_revision, display_revision;
} AccessLease;
static GHashTable *access_leases, *access_sender_revisions, *access_session_revisions;
static GHashTable *access_display_identities;
static guint64 access_policy_revision = 1;
static GList *access_pending_requests;
#define MAX_DISCOVERY_CHANGES 64
static GFileMonitor *access_monitor;
static guint access_subscriptions[6];
static guint access_expiry_timer;
static gboolean app_factor_has_challenge(const gchar *sender);
static void app_factor_revoke_sender(const gchar *sender);
static void app_factor_revoke_session(const gchar *path);
static void app_factor_revoke_all(void);
static void task_invalidate(const gchar *session, const gchar *sender);
static const gchar *app_factor_mode(JsonObject *store, guint32 uid);
static gchar *app_factor_fingerprint(JsonObject *store, guint32 uid);
static const gchar *access_managed_operations[] = {
    "vault.create", "vault.import", "vault.open", "vault.close", "vault.update", "vault.rename", "vault.resize",
    "vault.passwd", "vault.setkey", "vault.key-export", "vault.index", "vault.search", "vault.remove",
    "migration.add", "migration.recover", "destination.save", "destination.test", "destination.remove",
    "repository.create", "repository.import", "repository.check", "repository.restore", "repository.forget",
    "repository.prune", "repository.password", "repository.copy", "repository.remove", "repository.recovery",
    "repository.snapshots", "repository.restore-options", "repository.files", "repository.find", "repository.diff", "repository.stats",
    "backup.save", "backup.run", "backup.remove", "schedule.sync", "activity.archive", NULL
};
static const gchar *access_system_operations[] = {
    "system.secure-swap-enable", "system.secure-swap-undo", NULL
};
static const gchar *access_read_operations[] = {
    "vault.list", "vault.get", "vault.auth-check", "destination.list", "destination.get",
    "repository.list", "repository.get", "backup.list", "backup.get", "backup.history", "migration.list",
    "diagnostic.list", "diagnostic.get", "activity.list", "activity.archives", "activity.read", "system.info", "system.secure-swap-status", NULL
};
static gboolean access_contains(const gchar *op, const gchar *const *list)
{
    for (guint i = 0; list[i]; i++) if (g_str_equal(op, list[i])) return TRUE;
    return FALSE;
}
static gboolean config_read(const gchar *op)
{
    return access_contains(op, access_read_operations);
}
static void access_lease_free(gpointer data)
{
    AccessLease *lease = data;
    g_free(lease->scope); g_free(lease->session_path); g_free(lease->session_id);
    g_free(lease->display_user_path); g_free(lease->profile_fingerprint); g_free(lease);
}
static void access_runtime_init(void)
{
    if (access_leases) return;
    access_leases = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, access_lease_free);
    access_sender_revisions = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    access_session_revisions = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    access_display_identities = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, (GDestroyNotify)g_variant_unref);
}
static guint64 access_revision(GHashTable *table, const gchar *key)
{
    guint64 *revision = table && key ? g_hash_table_lookup(table, key) : NULL;
    return revision ? *revision : 0;
}
static void access_bump(GHashTable *table, const gchar *key)
{
    if (!key) return;
    guint64 *revision = g_new(guint64, 1);
    *revision = access_revision(table, key) + 1;
    g_hash_table_replace(table, g_strdup(key), revision);
}
static AccessLease *access_lease_for(const gchar *sender, guint32 uid)
{
    if (connection && (!access_monitor || g_file_monitor_is_cancelled(access_monitor))) return NULL;
    AccessLease *lease = access_leases && sender ? g_hash_table_lookup(access_leases, sender) : NULL;
    if (!lease || lease->uid != uid || lease->expires <= g_get_monotonic_time() ||
        lease->policy_revision != access_policy_revision ||
        lease->sender_revision != access_revision(access_sender_revisions, sender) ||
        lease->session_revision != access_revision(access_session_revisions, lease->session_path) ||
        lease->display_revision != access_revision(access_session_revisions, lease->display_user_path)) return NULL;
    GError *error = NULL;
    JsonObject *store = access_store_load(&error);
    const gchar *mode = store ? app_factor_mode(store, uid) : NULL;
    g_autofree gchar *fingerprint = mode ? app_factor_fingerprint(store, uid) : NULL;
    gboolean entitled = mode && !g_strcmp0(fingerprint, lease->profile_fingerprint) && (g_str_equal(lease->scope, "system") ||
        (g_str_equal(lease->scope, "view") && !ov_mode_admin(mode)) ||
        (g_str_equal(lease->scope, "personal") && access_store_granted(store, uid)));
    if (store) json_object_unref(store);
    g_clear_error(&error);
    return entitled ? lease : NULL;
}
static gboolean access_job_valid(Job *j)
{
    if (j->auth_invalidated && (j->requires_session || j->one_shot)) return FALSE;
    if (j->one_shot) return j->policy_revision == access_policy_revision &&
        j->sender_revision == access_revision(access_sender_revisions, j->sender) &&
        j->session_revision == access_revision(access_session_revisions, j->session_path) &&
        j->display_revision == access_revision(access_session_revisions, j->display_user_path);
    if (!j->requires_session) return TRUE;
    AccessLease *lease = access_lease_for(j->sender, j->uid);
    return lease && g_str_equal(lease->scope, j->scope) && !g_strcmp0(lease->session_path, j->session_path) &&
        j->policy_revision == access_policy_revision &&
        j->sender_revision == access_revision(access_sender_revisions, j->sender) &&
        j->session_revision == access_revision(access_session_revisions, j->session_path) &&
        j->display_revision == access_revision(access_session_revisions, j->display_user_path);
}
static gboolean access_result_visible(Job *j, Pending *p)
{
    if (j->uid != p->uid) return FALSE;
    if (!g_strcmp0(j->sender, p->sender) && access_job_valid(j)) return TRUE;
    /* A later CLI invocation may administer known long-running backup jobs
     * after obtaining its own matching management lease. */
    static const gchar *const manageable[] = {
        "backup.run", "repository.check", "repository.prune", "repository.restore", "repository.copy", NULL
    };
    if (!j->requires_session || j->one_shot || j->task_execution || !access_contains(j->op, manageable)) return FALSE;
    AccessLease *lease = access_lease_for(p->sender, p->uid);
    return lease && (!strcmp(lease->scope, "system") ||
        (!strcmp(lease->scope, "personal") && !strcmp(j->scope, "personal")));
}
static void access_protect_result(Job *j)
{
    if (j->result && (j->requires_session || j->one_shot) && g_str_equal(j->op, "repository.recovery") && !access_job_valid(j)) {
        json_node_unref(j->result);
        j->result = failure("AUTH_REVOKED", "Authorization ended. Request recovery information again after unlocking OctoVault.");
    }
}
static void access_clear_recovery(void)
{
    if (!jobs) return;
    GHashTableIter iter; gpointer value;
    g_hash_table_iter_init(&iter, jobs);
    while (g_hash_table_iter_next(&iter, NULL, &value)) access_protect_result(value);
}
static gboolean access_pending_current(Pending *p);

/* A live token interaction belongs to its authorizing session. Other running
 * backups, mounts already opened, and saved close policies remain independent. */
static void access_cancel_private_operations(void)
{
    for (GList *item = access_pending_requests; item; item = item->next) {
        Pending *p = item->data;
        if (p->secret_handle && !access_pending_current(p)) close_credential(&p->secret_handle);
    }
    if (!jobs) return;
    GHashTableIter iter; gpointer value;
    g_hash_table_iter_init(&iter, jobs);
    while (g_hash_table_iter_next(&iter, NULL, &value)) {
        Job *j = value;
        if (!j->secret_field || terminal(j) || j->cancelled || access_job_valid(j)) continue;
        j->cancelled = TRUE;
        if (j->process) stop_process(j);
        else {
            j->stdin_done = j->process_done = j->stdout_done = j->stderr_done = TRUE;
            complete(j);
        }
    }
}

static void access_notify_revoked(const gchar *sender)
{
    if (connection)
        g_dbus_connection_emit_signal(connection, sender, OV_OBJECT_PATH, OV_INTERFACE, "AccessRevoked", NULL, NULL);
}
static void access_invalidate_sender(const gchar *sender, gboolean notify)
{
    gboolean had_challenge = app_factor_has_challenge(sender);
    app_factor_revoke_sender(sender);
    task_invalidate(NULL, sender);
    access_bump(access_sender_revisions, sender);
    gboolean had_lease = g_hash_table_remove(access_leases, sender);
    if (notify && (had_lease || had_challenge)) access_notify_revoked(sender);
    if (jobs) {
        GHashTableIter iter; gpointer value; g_hash_table_iter_init(&iter, jobs);
        while (g_hash_table_iter_next(&iter, NULL, &value)) {
            Job *j = value; if (!g_strcmp0(j->sender, sender)) j->auth_invalidated = TRUE;
        }
    }
    access_cancel_private_operations();
    access_clear_recovery();
}
static void access_revoke_sender(const gchar *sender)
{
    access_invalidate_sender(sender, TRUE);
}
static void access_watch_request(Pending *p)
{
    if (!p->watching_sessions) {
        access_pending_requests = g_list_prepend(access_pending_requests, p);
        p->watching_sessions = TRUE;
    }
}
static void access_unwatch_request(Pending *p)
{
    if (p->watching_sessions) {
        access_pending_requests = g_list_remove(access_pending_requests, p);
        p->watching_sessions = FALSE;
    }
    g_clear_pointer(&p->discovery_changes, g_hash_table_unref);
}
static void access_revoke_session(const gchar *path)
{
    app_factor_revoke_session(path);
    task_invalidate(path, NULL);
    g_hash_table_remove(access_display_identities, path);
    for (GList *item = access_pending_requests; item; item = item->next) {
        Pending *p = item->data;
        if (!g_strcmp0(path, p->caller_session_path) || !g_strcmp0(path, p->auth_session_path) ||
            !g_strcmp0(path, p->display_user_path)) p->session_changed = TRUE;
        else if (!p->auth_action && !p->session_changed) {
            /* GetSessionByPID and GetUserByPID are asynchronous. Remember
             * transitions until the corresponding identities are known. */
            if (!p->discovery_changes)
                p->discovery_changes = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
            if (!g_hash_table_contains(p->discovery_changes, path)) {
                if (g_hash_table_size(p->discovery_changes) >= MAX_DISCOVERY_CHANGES) p->session_changed = TRUE;
                else g_hash_table_add(p->discovery_changes, g_strdup(path));
            }
        }
    }
    if (g_hash_table_contains(access_session_revisions, path)) access_bump(access_session_revisions, path);
    GHashTableIter iter; gpointer sender, value;
    g_hash_table_iter_init(&iter, access_leases);
    while (g_hash_table_iter_next(&iter, &sender, &value)) {
        AccessLease *lease = value;
        if (!g_strcmp0(lease->session_path, path) || !g_strcmp0(lease->display_user_path, path)) {
            access_notify_revoked(sender);
            g_hash_table_iter_remove(&iter);
        }
    }
    if (jobs) {
        g_hash_table_iter_init(&iter, jobs);
        while (g_hash_table_iter_next(&iter, NULL, &value)) {
            Job *j = value;
            if (!g_strcmp0(j->session_path, path) || !g_strcmp0(j->display_user_path, path)) j->auth_invalidated = TRUE;
        }
    }
    access_cancel_private_operations();
    access_clear_recovery();
}
static void access_revoke_all(void)
{
    access_policy_revision++;
    app_factor_revoke_all();
    task_invalidate(NULL, NULL);
    GHashTableIter iter; gpointer sender;
    g_hash_table_iter_init(&iter, access_leases);
    while (g_hash_table_iter_next(&iter, &sender, NULL)) access_notify_revoked(sender);
    g_hash_table_remove_all(access_leases);
    g_hash_table_remove_all(access_display_identities);
    access_cancel_private_operations();
    access_clear_recovery();
}
static JsonNode *access_success(JsonObject *data)
{
    JsonObject *root = json_object_new();
    json_object_set_boolean_member(root, "ok", TRUE);
    json_object_set_object_member(root, "data", data);
    JsonNode *node = json_node_new(JSON_NODE_OBJECT); json_node_take_object(node, root);
    return node;
}
static void access_reply(Pending *p, JsonNode *result)
{
    p->immediate_result = result;
    submit_authorized(p);
}
static JsonObject *access_params(Pending *p)
{
    JsonParser *parser = json_parser_new(); JsonObject *params = NULL;
    if (json_parser_load_from_data(parser, p->request, -1, NULL))
        params = json_object_ref(json_object_get_object_member(json_node_get_object(json_parser_get_root(parser)), "params"));
    g_object_unref(parser); return params;
}
static const gchar *access_string(JsonObject *object, const gchar *key)
{
    JsonNode *node = object ? json_object_get_member(object, key) : NULL;
    return node && JSON_NODE_HOLDS_VALUE(node) && json_node_get_value_type(node) == G_TYPE_STRING ? json_node_get_string(node) : "";
}
static void access_error(Pending *p, const gchar *code, const gchar *message)
{
    if (!g_strcmp0(p->op, "event.session")) {
        /* No worker starts on denial. Keep a timestamped journal entry even
         * for an old observer. Never log caller-supplied strings or paths. */
        static const gchar *const events[] = { "login", "logout", "screen-lock", "screen-unlock",
            "sleep", "resume", "shutdown", "drive", "token", "shortcut", "idle", NULL };
        g_autoptr(JsonObject) params = access_params(p);
        const gchar *event = access_string(params, "event");
        g_message("Desktop authorization failed event=%s code=%s", g_strv_contains(events, event) ? event : "unknown", code);
    }
    access_reply(p, failure(code, message));
}
static gboolean access_pending_current(Pending *p)
{
    if (p->discovery_changes &&
        ((p->caller_session_path && g_hash_table_contains(p->discovery_changes, p->caller_session_path)) ||
         (p->auth_session_path && g_hash_table_contains(p->discovery_changes, p->auth_session_path)) ||
         (p->display_user_path && g_hash_table_contains(p->discovery_changes, p->display_user_path)))) return FALSE;
    return !p->session_changed && g_hash_table_contains(access_sender_revisions, p->sender) &&
        p->policy_revision == access_policy_revision &&
        p->sender_revision == access_revision(access_sender_revisions, p->sender) &&
        (!p->display_user_path || (g_hash_table_contains(access_session_revisions, p->display_user_path) &&
         p->display_revision == access_revision(access_session_revisions, p->display_user_path))) &&
        (!p->auth_session_path || (g_hash_table_contains(access_session_revisions, p->auth_session_path) &&
         p->session_revision == access_revision(access_session_revisions, p->auth_session_path)));
}

#include "app-factors.c"

static JsonObject *access_status_data(Pending *p, JsonObject *store)
{
    const gchar *mode = app_factor_mode(store, p->uid);
    AccessLease *lease = p->session_active ? access_lease_for(p->sender, p->uid) : NULL;
    if (lease && g_strcmp0(lease->session_path, p->session_path)) lease = NULL;
    JsonObject *data = json_object_new();
    json_object_set_boolean_member(data, "authorized", lease != NULL);
    json_object_set_string_member(data, "app_mode", mode ? mode : "unavailable");
    app_factor_status(data, store, p->uid);
    json_object_set_string_member(data, "scope", lease ? lease->scope : "none");
    if (lease) json_object_set_int_member(data, "expires_at", lease->expires_at);
    else json_object_set_null_member(data, "expires_at");
    json_object_set_boolean_member(data, "delegated_personal", access_store_granted(store, p->uid));
    json_object_set_boolean_member(data, "available", mode && p->session_active);
    json_object_set_string_member(data, "reason", !mode ? "Application access settings could not be verified." :
        p->availability_reason ? p->availability_reason : "");
    json_object_set_boolean_member(data, "can_request_system", p->session_active && p->can_request_system);
    json_object_set_int_member(data, "max_duration_seconds", access_store_duration(store));
    JsonArray *capabilities = json_array_new();
    if (lease) {
        for (guint i = 0; access_read_operations[i]; i++) json_array_add_string_element(capabilities, access_read_operations[i]);
        if (strcmp(lease->scope, "view"))
            for (guint i = 0; access_managed_operations[i]; i++) json_array_add_string_element(capabilities, access_managed_operations[i]);
        json_array_add_string_element(capabilities, "access.configure");
        if (g_str_equal(lease->scope, "system")) {
            for (guint i = 0; access_system_operations[i]; i++)
                json_array_add_string_element(capabilities, access_system_operations[i]);
            json_array_add_string_element(capabilities, "access.list");
            json_array_add_string_element(capabilities, "access.users");
            json_array_add_string_element(capabilities, "access.grant");
            json_array_add_string_element(capabilities, "access.revoke");
        }
    }
    json_object_set_array_member(data, "capabilities", capabilities);
    return data;
}
static void access_send_status(Pending *p)
{
    GError *error = NULL;
    JsonObject *store = access_store_load(&error);
    if (!store) { g_clear_error(&error); access_error(p, "ACCESS_STORAGE_ERROR", "The administrator access settings could not be read safely."); return; }
    JsonObject *status = access_status_data(p, store);
    json_object_unref(store); access_reply(p, access_success(status));
}
static void access_session_ready(Pending *p);
static void access_resolve_session(Pending *p);
static gboolean task_operation(const gchar *op);
static void task_prepare(Pending *p);

static const gchar *access_polkit_failure(gboolean current, gboolean dismissed, gboolean challenge,
                                         GError *error, const gchar **message)
{
    g_autofree gchar *remote = error ? g_dbus_error_get_remote_error(error) : NULL;
    if (dismissed || g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED) ||
        (remote && g_str_has_suffix(remote, ".Cancelled"))) {
        *message = "Authentication was cancelled. No authorization was retained.";
        return "AUTH_CANCELLED";
    }
    if (!current) {
        *message = "Authorization ended because the session or access policy changed.";
        return "AUTH_REVOKED";
    }
    if (error && (g_strrstr(error->message, "No authentication agent found") ||
                  (remote && g_str_has_suffix(remote, ".NoAuthenticationAgent")))) {
        *message = "The desktop authentication agent is unavailable. Start your desktop's PolicyKit agent and try again.";
        return "AUTH_AGENT_UNAVAILABLE";
    }
    if (error && !g_error_matches(error, G_DBUS_ERROR, G_DBUS_ERROR_ACCESS_DENIED) &&
        !g_error_matches(error, G_DBUS_ERROR, G_DBUS_ERROR_AUTH_FAILED) &&
        !(remote && g_str_has_suffix(remote, ".NotAuthorized"))) {
        *message = "The system authorization service could not complete authentication.";
        return "AUTH_SERVICE_UNAVAILABLE";
    }
    if (!error && challenge) {
        *message = "Authentication was not completed. Unlock OctoVault when you are ready to authenticate.";
        return "AUTH_REQUIRED";
    }
    *message = "Authentication was not authorized.";
    return "AUTH_DENIED";
}

static void access_polkit_done(GObject *bus, GAsyncResult *result, gpointer user_data)
{
    Pending *p = user_data;
    GError *error = NULL;
    GVariant *reply = g_dbus_connection_call_finish(G_DBUS_CONNECTION(bus), result, &error);
    gboolean authorized = FALSE, challenge = FALSE, dismissed = FALSE;
    if (reply) {
        GVariant *details = NULL; const gchar *dismissal = NULL;
        g_variant_get(reply, "((bb@a{ss}))", &authorized, &challenge, &details);
        if (g_variant_lookup(details, "polkit.dismissed", "&s", &dismissal)) dismissed = g_str_equal(dismissal, "true");
        g_variant_unref(details); g_variant_unref(reply);
    }
    if (!strcmp(p->op, "access.status")) {
        p->can_request_system = authorized || challenge;
        if (error && !p->availability_reason) p->availability_reason = g_strdup("The system authorization service is unavailable.");
        g_clear_error(&error); access_send_status(p); return;
    }
    gboolean current = access_pending_current(p);
    if (!authorized || !current) {
        const gchar *message;
        const gchar *code = access_polkit_failure(current, dismissed, challenge, error, &message);
        g_clear_error(&error); access_error(p, code, message); return;
    }
    g_clear_error(&error); p->auth_completed = TRUE;
    access_resolve_session(p);
}
static void access_check_polkit(Pending *p, const gchar *action, gboolean interactive)
{
    g_free(p->auth_action); p->auth_action = g_strdup(action);
    if (!p->auth_session_path) p->auth_session_path = g_strdup(p->session_path);
    GVariantBuilder subject, details;
    g_variant_builder_init(&subject, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&subject, "{sv}", "name", g_variant_new_string(p->sender));
    g_variant_builder_init(&details, G_VARIANT_TYPE("a{ss}"));
    g_dbus_connection_call(connection, "org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority",
        "org.freedesktop.PolicyKit1.Authority", "CheckAuthorization",
        g_variant_new("((s@a{sv})s@a{ss}us)", "system-bus-name", g_variant_builder_end(&subject),
            action, g_variant_builder_end(&details), interactive ? 1u : 0u, ""),
        G_VARIANT_TYPE("((bba{ss}))"), G_DBUS_CALL_FLAGS_NONE, interactive ? 180000 : 5000, NULL, access_polkit_done, p);
}
static void access_revoke_failed_sender(Pending *p)
{
    /* A lookup started before a new lease cannot revoke that lease on failure. */
    if (g_hash_table_contains(access_sender_revisions, p->sender) &&
        p->sender_revision == access_revision(access_sender_revisions, p->sender)) access_revoke_sender(p->sender);
}
static void access_session_failed(Pending *p, const gchar *message)
{
    p->session_active = FALSE;
    g_free(p->availability_reason); p->availability_reason = g_strdup(message);
    access_revoke_failed_sender(p);
    if (!strcmp(p->op, "access.status") || !strcmp(p->op, "access.lock")) access_send_status(p);
    else access_error(p, "AUTH_SESSION_UNAVAILABLE", message);
}
/* Headless/SSH callers retain explicit per-operation PolicyKit authorization.
 * They never receive a reusable lease; a locked local desktop cannot use this. */
static void access_one_shot(Pending *p)
{
    gboolean configured_task = !strcmp(p->op, "task.open") || !strcmp(p->op, "task.backup");
    if (!configured_task && !config_read(p->op) && !access_contains(p->op, access_managed_operations) && !access_contains(p->op, access_system_operations)) {
        access_session_failed(p, "Reusable authorization requires an active, unlocked local login session."); return;
    }
    if (!configured_task) {
        JsonObject *store = access_store_load(NULL);
        const gchar *mode = store ? app_factor_mode(store, p->uid) : NULL;
        g_autoptr(JsonObject) params = access_params(p);
        const gchar *action = ov_action_for(p->op, params);
        const gchar *rule = mode && action ? app_factor_action_mode(store, p->uid, action) : mode;
        gboolean allowed = mode && rule && !ov_mode_pin(mode) && !ov_mode_key(mode) &&
            !ov_mode_pin(rule) && !ov_mode_key(rule);
        if (store) json_object_unref(store);
        if (!allowed) {
            access_error(p, "AUTH_SESSION_UNAVAILABLE", "Complete your application authentication in an active local session."); return;
        }
    }
    p->one_shot = TRUE;
    if (!access_pending_current(p)) { access_error(p, "AUTH_REVOKED", "Authorization ended before the operation could start."); return; }
    if (!p->auth_completed) {
        p->session_revision = access_revision(access_session_revisions, p->session_path);
        access_check_polkit(p, !strcmp(p->op, "repository.recovery") ? "io.vdm.octovault.recovery" : "io.vdm.octovault.manage", TRUE);
        return;
    }
    if (configured_task) { task_prepare(p); return; }
    g_free(p->scope); p->scope = g_strdup("system"); submit_authorized(p);
}
static gboolean access_closing_event(Pending *p)
{
    if (strcmp(p->op, "event.session")) return FALSE;
    JsonObject *params = access_params(p); const gchar *event = access_string(params, "event");
    gboolean closing = !strcmp(event, "logout") || !strcmp(event, "shutdown") || !strcmp(event, "screen-lock") || !strcmp(event, "sleep");
    if (params) json_object_unref(params);
    return closing;
}
static gboolean access_session_properties(Pending *p, GVariant *properties)
{
    p->session_active = FALSE;
    GVariant *user = g_variant_lookup_value(properties, "User", G_VARIANT_TYPE("(uo)"));
    const gchar *id = NULL, *state = NULL, *session_class = NULL;
    gboolean active = FALSE, locked = TRUE; guint32 uid = G_MAXUINT32;
    if (user) { const gchar *path; g_variant_get(user, "(u&o)", &uid, &path); g_variant_unref(user); }
    gboolean valid = uid == p->uid && g_variant_lookup(properties, "Id", "&s", &id) && id && *id &&
        g_variant_lookup(properties, "Active", "b", &active) &&
        g_variant_lookup(properties, "LockedHint", "b", &locked) &&
        g_variant_lookup(properties, "State", "&s", &state) &&
        g_variant_lookup(properties, "Remote", "b", &p->session_remote) &&
        g_variant_lookup(properties, "Class", "&s", &session_class);
    /* A lingering user manager is active even after its desktop logs out.
     * Only genuine user login classes can hold reusable authorization. */
    p->session_user_class = session_class && (!strcmp(session_class, "user") ||
        !strcmp(session_class, "user-early") || !strcmp(session_class, "user-light"));
    p->session_manager_class = session_class && (!strcmp(session_class, "manager") || !strcmp(session_class, "manager-early"));
    gboolean closing_event = valid && access_closing_event(p);
    if (!valid || ((!active || locked || strcmp(state, "active")) && !closing_event)) return FALSE;
    g_free(p->session_id); p->session_id = g_strdup(id); p->session_active = TRUE;
    return TRUE;
}
static gboolean access_session_reusable(Pending *p)
{
    return p->session_active && !p->session_remote && p->session_user_class;
}
static gboolean access_can_resolve_display(Pending *p)
{
    return p->session_active && p->session_manager_class && !p->session_remote && !p->resolving_display;
}
static void access_resolve_display(Pending *p);
static void access_properties_done(GObject *bus, GAsyncResult *result, gpointer user_data)
{
    Pending *p = user_data;
    GVariant *reply = g_dbus_connection_call_finish(G_DBUS_CONNECTION(bus), result, NULL), *properties = NULL;
    gboolean valid = FALSE;
    if (reply) { g_variant_get(reply, "(@a{sv})", &properties); valid = access_session_properties(p, properties); g_variant_unref(properties); g_variant_unref(reply); }
    if (!valid) {
        if (p->resolving_display && access_closing_event(p)) { access_session_ready(p); return; }
        access_session_failed(p, "OctoVault authorization requires your active, unlocked login session."); return;
    }
    /* Saved-policy closing events remain useful when the very lock/sleep
     * transition they report invalidates in-flight authorization requests. */
    if (!access_pending_current(p) && !access_closing_event(p)) {
        access_error(p, "AUTH_REVOKED", "Your login session changed during authentication. Unlock OctoVault again."); return;
    }
    if (access_can_resolve_display(p)) { access_resolve_display(p); return; }
    if ((p->auth_session_path && g_strcmp0(p->auth_session_path, p->session_path)) ||
        (p->resolving_display && (g_strcmp0(p->display_session_id, p->session_id) || !access_session_reusable(p)))) {
        access_session_failed(p, "The application's primary login session is no longer available. Unlock OctoVault again from your active desktop."); return;
    }
    if (!access_session_reusable(p)) { access_one_shot(p); return; }
    access_session_ready(p);
}
static void access_load_session_properties(Pending *p, const gchar *path)
{
    g_free(p->session_path); p->session_path = g_strdup(path);
    if (!g_hash_table_contains(access_session_revisions, path))
        g_hash_table_insert(access_session_revisions, g_strdup(path), g_new0(guint64, 1));
    /* Resolve a provisional manager path before authentication, then keep
     * the actual login session and its revision fixed across authentication. */
    if (!p->auth_session_path || (!p->auth_action && !p->auth_completed)) {
        g_free(p->auth_session_path); p->auth_session_path = g_strdup(path);
        p->session_revision = access_revision(access_session_revisions, path);
    }
    g_dbus_connection_call(connection, "org.freedesktop.login1", path, "org.freedesktop.DBus.Properties", "GetAll",
        g_variant_new("(s)", "org.freedesktop.login1.Session"), G_VARIANT_TYPE("(a{sv})"), G_DBUS_CALL_FLAGS_NONE,
        5000, NULL, access_properties_done, p);
}
static gboolean access_display_properties(Pending *p, GVariant *properties, gchar **session, gchar **id)
{
    guint32 uid;
    if (!g_variant_lookup(properties, "UID", "u", &uid) || uid != p->uid) return FALSE;
    GVariant *display = g_variant_lookup_value(properties, "Display", G_VARIANT_TYPE("(so)"));
    if (!display) return FALSE;
    const gchar *display_id, *display_path;
    g_variant_get(display, "(&s&o)", &display_id, &display_path);
    gboolean valid = *display_id && g_str_has_prefix(display_path, "/org/freedesktop/login1/session/");
    if (valid) { *session = g_strdup(display_path); *id = g_strdup(display_id); }
    g_variant_unref(display); return valid;
}
static void access_display_unavailable(Pending *p)
{
    if (p->auth_completed && p->display_session_id) {
        access_session_failed(p, "The primary desktop session ended during authentication."); return;
    }
    access_one_shot(p);
}
/* logind re-announces User.Display when other sessions start and stop. Compare
 * with its verified GetAll reply, including both session ID and object path. */
static gboolean access_user_identity_differs(GVariant *known, GVariant *properties)
{
    const gchar *keys[] = { "UID", "Display", NULL };
    for (guint i = 0; keys[i]; i++) {
        g_autoptr(GVariant) reported = g_variant_lookup_value(properties, keys[i], NULL);
        if (!reported) continue;
        g_autoptr(GVariant) previous = known ? g_variant_lookup_value(known, keys[i], NULL) : NULL;
        if (!previous || !g_variant_equal(previous, reported)) return TRUE;
    }
    return FALSE;
}
static void access_remember_display(Pending *p, GVariant *properties)
{
    if (!access_pending_current(p)) return;
    GVariant *known = g_hash_table_lookup(access_display_identities, p->display_user_path);
    if (!known)
        g_hash_table_insert(access_display_identities, g_strdup(p->display_user_path), g_variant_ref(properties));
    else if (access_user_identity_differs(known, properties))
        access_revoke_session(p->display_user_path);
}
static void access_display_properties_done(GObject *bus, GAsyncResult *result, gpointer user_data)
{
    Pending *p = user_data;
    GVariant *reply = g_dbus_connection_call_finish(G_DBUS_CONNECTION(bus), result, NULL), *properties = NULL;
    gchar *session = NULL, *id = NULL; gboolean valid = FALSE, owner_verified = FALSE;
    if (reply) {
        guint32 uid;
        g_variant_get(reply, "(@a{sv})", &properties);
        owner_verified = g_variant_lookup(properties, "UID", "u", &uid) && uid == p->uid;
        valid = access_display_properties(p, properties, &session, &id);
        if (valid) access_remember_display(p, properties);
        g_variant_unref(properties); g_variant_unref(reply);
    }
    if (!owner_verified) { access_session_failed(p, "The application's logind user identity could not be verified."); return; }
    if (!access_pending_current(p) && !access_closing_event(p)) {
        g_free(session); g_free(id); access_error(p, "AUTH_REVOKED", "Your primary desktop session changed while the request was pending."); return;
    }
    /* The desktop observer is a user service. Its saved-policy logout close
     * remains safe after logind clears Display, without granting a lease. */
    if (!valid && owner_verified && access_closing_event(p) && !p->session_remote) { access_session_ready(p); return; }
    if (!valid) { access_display_unavailable(p); return; }
    if (p->auth_action && p->display_session_id && strcmp(p->display_session_id, id)) {
        g_free(session); g_free(id); access_error(p, "AUTH_REVOKED", "Your primary desktop session changed during authentication."); return;
    }
    g_free(p->display_session_id); p->display_session_id = id; p->resolving_display = TRUE;
    access_load_session_properties(p, session); g_free(session);
}
static void access_display_user_done(GObject *bus, GAsyncResult *result, gpointer user_data)
{
    Pending *p = user_data;
    GError *error = NULL;
    GVariant *reply = g_dbus_connection_call_finish(G_DBUS_CONNECTION(bus), result, &error);
    if (!reply) {
        gchar *remote = error ? g_dbus_error_get_remote_error(error) : NULL;
        gboolean no_owner = remote && g_str_has_suffix(remote, ".NoUserForPID");
        g_free(remote); g_clear_error(&error);
        if (no_owner) access_display_unavailable(p);
        else access_session_failed(p, "The application's logind user identity is unavailable.");
        return;
    }
    const gchar *path; g_variant_get(reply, "(&o)", &path);
    if (p->display_user_path && strcmp(p->display_user_path, path)) {
        g_variant_unref(reply); access_error(p, "AUTH_REVOKED", "The login owner changed during authentication."); return;
    }
    if (!p->display_user_path) {
        p->display_user_path = g_strdup(path);
        if (!g_hash_table_contains(access_session_revisions, path))
            g_hash_table_insert(access_session_revisions, g_strdup(path), g_new0(guint64, 1));
        p->display_revision = access_revision(access_session_revisions, path);
    }
    g_dbus_connection_call(connection, "org.freedesktop.login1", path, "org.freedesktop.DBus.Properties", "GetAll",
        g_variant_new("(s)", "org.freedesktop.login1.User"), G_VARIANT_TYPE("(a{sv})"), G_DBUS_CALL_FLAGS_NONE,
        5000, NULL, access_display_properties_done, p);
    g_variant_unref(reply);
}
static void access_resolve_display(Pending *p)
{
    /* Verify ownership of the caller's systemd user scope before consulting
     * its primary display. Direct remote sessions never take this path. */
    g_dbus_connection_call(connection, "org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "GetUserByPID",
        g_variant_new("(u)", p->pid), G_VARIANT_TYPE("(o)"), G_DBUS_CALL_FLAGS_NONE, 5000, NULL, access_display_user_done, p);
}
static void access_session_path_done(GObject *bus, GAsyncResult *result, gpointer user_data)
{
    Pending *p = user_data;
    GError *error = NULL;
    GVariant *reply = g_dbus_connection_call_finish(G_DBUS_CONNECTION(bus), result, &error);
    if (!reply) {
        gchar *remote = error ? g_dbus_error_get_remote_error(error) : NULL;
        gboolean no_session = remote && g_str_has_suffix(remote, ".NoSessionForPID");
        g_free(remote); g_clear_error(&error);
        if (no_session && p->caller_session_path) access_session_failed(p, "Login session ended.");
        else if (no_session) access_resolve_display(p);
        else access_session_failed(p, "The calling application is not attached to a login session recognized by logind.");
        return;
    }
    const gchar *path; g_variant_get(reply, "(&o)", &path);
    if (p->auth_action && g_strcmp0(p->caller_session_path, path)) {
        g_variant_unref(reply); access_session_failed(p, "Login session changed."); return;
    }
    if (!p->caller_session_path) p->caller_session_path = g_strdup(path);
    access_load_session_properties(p, path); g_variant_unref(reply);
}

/* Only the packaged session observer consumes automatic unlock offers.
 * Its individual vault operations still undergo their own authorization. */
static gboolean access_session_observer(guint32 pid)
{
    gchar exe[64];
    g_snprintf(exe, sizeof(exe), "/proc/%u/exe", pid);
    struct stat installed, running;
    return stat("/usr/bin/octovault-session", &installed) == 0 &&
        S_ISREG(installed.st_mode) && installed.st_uid == 0 && !(installed.st_mode & 0022) &&
        stat(exe, &running) == 0 && installed.st_dev == running.st_dev && installed.st_ino == running.st_ino;
}
static void access_pid_done(GObject *bus, GAsyncResult *result, gpointer user_data)
{
    Pending *p = user_data;
    GVariant *reply = g_dbus_connection_call_finish(G_DBUS_CONNECTION(bus), result, NULL);
    if (!reply) { access_session_failed(p, "The calling application has disconnected."); return; }
    g_variant_get(reply, "(u)", &p->pid); g_variant_unref(reply);
    if (!strcmp(p->op, "event.session") && !access_session_observer(p->pid)) {
        access_error(p, "AUTH_DENIED", "Desktop events belong to the OctoVault session observer.");
        return;
    }
    g_dbus_connection_call(connection, "org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "GetSessionByPID",
        g_variant_new("(u)", p->pid), G_VARIANT_TYPE("(o)"), G_DBUS_CALL_FLAGS_NONE, 5000, NULL, access_session_path_done, p);
}
static void access_resolve_session(Pending *p)
{
    access_watch_request(p);
    p->resolving_display = FALSE;
    g_dbus_connection_call(connection, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetConnectionUnixProcessID",
        g_variant_new("(s)", p->sender), G_VARIANT_TYPE("(u)"), G_DBUS_CALL_FLAGS_NONE, 5000, NULL, access_pid_done, p);
}
static void access_create_lease(Pending *p, const gchar *scope, JsonObject *store)
{
    /* A renewed lease must never resurrect queued work or retained recovery
     * results from its predecessor, even if expiry was not polled yet. */
    access_invalidate_sender(p->sender, FALSE);
    AccessLease *lease = g_new0(AccessLease, 1);
    lease->profile_fingerprint = store ? app_factor_fingerprint(store, p->uid) : NULL;
    lease->uid = p->uid; lease->scope = g_strdup(scope); lease->session_path = g_strdup(p->session_path); lease->session_id = g_strdup(p->session_id);
    lease->expires = g_get_monotonic_time() + (gint64)p->duration * G_USEC_PER_SEC;
    lease->expires_at = g_get_real_time() / G_USEC_PER_SEC + p->duration;
    lease->policy_revision = access_policy_revision;
    lease->sender_revision = access_revision(access_sender_revisions, p->sender);
    lease->session_revision = access_revision(access_session_revisions, p->session_path);
    lease->display_user_path = g_strdup(p->display_user_path); lease->display_revision = p->display_revision;
    g_hash_table_replace(access_leases, g_strdup(p->sender), lease);
}

/* An action proof is single-use and tied to the authenticated session, scope
 * and the exact submitted operation. Never forward it to a worker. */
static gboolean access_action_check(Pending *p, JsonObject *store, const gchar *required_polkit)
{
    g_autoptr(JsonParser) parser = json_parser_new();
    if (!json_parser_load_from_data(parser, p->request, -1, NULL)) {
        access_error(p, "INVALID_REQUEST", "Cannot read the action request.");
        return FALSE;
    }
    JsonNode *root = json_parser_get_root(parser);
    JsonObject *request = json_node_get_object(root);
    JsonObject *params = app_key_object(request, "params");
    const gchar *action = ov_action_for(p->op, params);
    const gchar *mode = action ? app_factor_action_mode(store, p->uid, action) : "none";
    gboolean submitted = json_object_has_member(request, "action_proof");
    if (!mode || (submitted && !(ov_mode_pin(mode) || ov_mode_key(mode)))) {
        access_error(p, "AUTH_DENIED", "The action or its security settings changed. Start again.");
        return FALSE;
    }
    if (!p->action_verified && (ov_mode_pin(mode) || ov_mode_key(mode))) {
        /* The service alone chooses the rule. The credential channel contains
         * no routing information, only secret values for the selected action. */
        g_autoptr(JsonObject) proof = NULL;
        if (submitted) {
            JsonObject *input = app_key_object(request, "action_proof");
            if (!input) {
                access_error(p, "AUTH_DENIED", "Invalid action proof.");
                return FALSE;
            }
            proof = json_object_ref(input);
            json_object_remove_member(request, "action_proof");
        }
        gchar *clean = ov_json_encode(root, FALSE);
        wipe(p->request); g_free(p->request); p->request = clean;
        g_autofree gchar *binding = g_compute_checksum_for_string(G_CHECKSUM_SHA256, clean, -1);
        if (!proof) {
            JsonNode *reply = app_factor_action_begin(p, store, action, binding);
            JsonObject *result = json_node_get_object(reply);
            if (json_object_get_boolean_member(result, "ok")) {
                JsonObject *error = json_object_new();
                json_object_set_string_member(error, "code", "AUTH_ACTION_REQUIRED");
                json_object_set_string_member(error, "message", "Authenticate again to approve this action.");
                json_object_set_boolean_member(result, "ok", FALSE);
                json_object_set_object_member(result, "error", error);
            }
            access_reply(p, reply);
            return FALSE;
        }
        g_autoptr(GError) error = NULL;
        p->action_verified = app_factor_action_verify(p, store, proof, action, binding, &error);
        app_factor_wipe_params(proof);
        if (!p->action_verified) {
            access_error(p, "AUTH_FACTOR_DENIED", error ? error->message : "Authentication failed.");
            return FALSE;
        }
    }
    if (!required_polkit && ov_mode_admin(mode)) {
        required_polkit = "io.vdm.octovault.manage";
        if (!strcmp(action, "recovery")) {
            /* Preserve the original personal recovery policy for accounts
             * without a configured profile. Explicit admin rules use admin. */
            required_polkit = !strcmp(p->scope, "personal") && !app_factor_profile(store, p->uid)
                ? "io.vdm.octovault.personal-recovery" : "io.vdm.octovault.recovery";
        }
    }
    if (required_polkit && !p->auth_completed) {
        access_check_polkit(p, required_polkit, TRUE);
        return FALSE;
    }
    return TRUE;
}

static void access_require_lease(Pending *p, JsonObject *store)
{
    AccessLease *lease = access_lease_for(p->sender, p->uid);
    if (!lease || g_strcmp0(lease->session_path, p->session_path)) {
        AccessLease *old = g_hash_table_lookup(access_leases, p->sender);
        gboolean expired = old && old->expires <= g_get_monotonic_time();
        dbus_error(p, expired ? "AuthorizationExpired" : "AuthorizationRequired",
            expired ? "Your OctoVault authorization expired. Unlock the application to continue." : "Unlock OctoVault before starting this operation.");
        return;
    }
    g_free(p->scope); p->scope = g_strdup(lease->scope); p->requires_session = TRUE;
    p->policy_revision = lease->policy_revision; p->sender_revision = lease->sender_revision; p->session_revision = lease->session_revision;
    g_free(p->display_user_path); p->display_user_path = g_strdup(lease->display_user_path);
    p->display_revision = lease->display_revision;
    if (!strcmp(lease->scope, "view") && !config_read(p->op)) {
        access_error(p, "admin_required", "Authorize management before changing this configuration."); return;
    }
    if (access_contains(p->op, access_system_operations) && strcmp(p->scope, "system")) {
        access_error(p, "admin_required", "Changing swap for this computer requires management authorization."); return;
    }
    if (!strcmp(p->op, "repository.recovery") && !strcmp(p->scope, "personal")) {
        JsonObject *params = access_params(p);
        gboolean allowed = access_personal_recovery_allowed(p->uid, access_string(params, "id"));
        if (params) json_object_unref(params);
        if (!allowed) {
            access_error(p, "admin_required", "Personal recovery requires a repository and destination created with your personal access. Unlock system administration for a system resource."); return;
        }
    }
    if (access_action_check(p, store, NULL)) submit_authorized(p);
}
static void access_finish_unlock(Pending *p, JsonObject *store, const gchar *scope)
{
    access_create_lease(p, scope, store);
    p->sender_revision = access_revision(access_sender_revisions, p->sender);
    p->scope = g_strdup(scope);
    p->requires_session = TRUE;
    p->can_request_system = p->auth_completed || !strcmp(scope, "system");
    g_message("Application access granted for UID %u with %s scope.", p->uid, scope);
    access_reply(p, access_success(access_status_data(p, store)));
}

static void access_unlock_application(Pending *p, JsonObject *store)
{
    const gchar *mode = app_factor_mode(store, p->uid);
    if (!mode) {
        access_error(p, "ACCESS_STORAGE_ERROR", "The application access settings could not be verified.");
        return;
    }
    JsonObject *params = access_params(p);
    const gchar *requested = access_string(params, "scope");
    gboolean personal = access_store_granted(store, p->uid);
    gboolean ask_admin = ov_mode_admin(mode) || !strcmp(requested, "system");
    const gchar *scope = requested;
    if (!*scope || !strcmp(scope, "app"))
        scope = ask_admin ? "system" : personal ? "personal" : "view";
    else if (strcmp(scope, "personal") && strcmp(scope, "system")) {
        json_object_unref(params);
        access_error(p, "INVALID_ACCESS_REQUEST", "Choose application, system, or personal access.");
        return;
    }
    p->duration = access_store_duration(store);
    JsonNode *duration = json_object_get_member(params, "duration_seconds");
    if (duration) {
        if (!JSON_NODE_HOLDS_VALUE(duration) || json_node_get_value_type(duration) != G_TYPE_INT64 ||
            json_node_get_int(duration) < 60 || json_node_get_int(duration) > (gint64)p->duration) {
            json_object_unref(params);
            access_error(p, "INVALID_ACCESS_REQUEST", "Choose a duration between one minute and the administrator limit.");
            return;
        }
        p->duration = (guint)json_node_get_int(duration);
    }
    if (!strcmp(scope, "personal") && !personal) {
        access_error(p, "PERSONAL_ACCESS_REQUIRED", "An administrator has not granted personal access to this account.");
    } else if (ask_admin && !p->auth_completed) {
        access_check_polkit(p, "io.vdm.octovault.session", TRUE);
    } else if (ov_mode_pin(mode) || ov_mode_key(mode)) {
        p->one_shot = TRUE;
        access_reply(p, app_factor_begin(p, store, scope));
    } else {
        access_finish_unlock(p, store, scope);
    }
    json_object_unref(params);
}

#include "standalone.c"

static void access_session_ready(Pending *p)
{
    if (!strcmp(p->op, "access.status")) { access_check_polkit(p, "io.vdm.octovault.session", FALSE); return; }
    if (!strcmp(p->op, "access.lock")) { access_send_status(p); return; }
    if (task_operation(p->op)) { task_prepare(p); return; }
    if (!strcmp(p->op, "event.session")) {
        p->one_shot = !access_closing_event(p);
        p->scope = g_strdup("personal"); submit_authorized(p); return;
    }
    GError *error = NULL;
    JsonObject *store = access_store_load(&error);
    if (!store) { g_clear_error(&error); access_error(p, "ACCESS_STORAGE_ERROR", "The administrator access settings could not be read safely."); return; }
    if (!strcmp(p->op, "access.unlock")) {
        access_unlock_application(p, store);
        json_object_unref(store);
        return;
    }
    if (!strcmp(p->op, "access.verify")) {
        JsonObject *params = access_params(p);
        p->duration = access_store_duration(store);
        gchar *scope = app_factor_verify(p, store, params, &error);
        app_factor_wipe_params(params);
        json_object_unref(params);
        if (scope && (!strcmp(scope, "system") || !strcmp(scope, "view") ||
                      (!strcmp(scope, "personal") && access_store_granted(store, p->uid)))) {
            access_finish_unlock(p, store, scope);
        } else {
            access_error(p, "AUTH_FACTOR_DENIED", error ? error->message : "Application authentication failed.");
        }
        g_clear_error(&error);
        g_free(scope);
        json_object_unref(store);
        return;
    }
    if (!strcmp(p->op, "access.configure") || !strcmp(p->op, "access.configure-finish")) {
        gboolean begin = !strcmp(p->op, "access.configure");
        if (begin && !p->auth_completed) {
            json_object_unref(store);
            access_check_polkit(p, "io.vdm.octovault.configure", TRUE);
            return;
        }
        gboolean changed = FALSE;
        JsonObject *params = access_params(p);
        if (begin) p->one_shot = TRUE;
        JsonNode *result = begin ? app_factor_configure_begin(p, store, params) :
            app_factor_configure_finish(p, store, params, &changed);
        app_factor_wipe_params(params);
        json_object_unref(params);
        json_object_unref(store);
        if (changed) {
            g_message("Application authentication policy changed for UID %u.", p->uid);
            access_revoke_all();
        }
        access_reply(p, result);
        return;
    }
    if (!strcmp(p->op, "access.users") || !strcmp(p->op, "access.list") || !strcmp(p->op, "access.grant") || !strcmp(p->op, "access.revoke")) {
        AccessLease *lease = access_lease_for(p->sender, p->uid);
        if (!lease || strcmp(lease->scope, "system") || g_strcmp0(lease->session_path, p->session_path)) {
            json_object_unref(store); dbus_error(p, "AuthorizationRequired", "Unlock system administration before managing account access."); return;
        }
        if (!strcmp(p->op, "access.list") || !strcmp(p->op, "access.users")) {
            JsonObject *result = json_object_new();
            if (!strcmp(p->op, "access.users")) {
                json_object_set_array_member(result, "users", access_store_users(store));
            } else {
                json_object_set_array_member(result, "grants", json_array_ref(json_object_get_array_member(store, "grants")));
                json_object_set_int_member(result, "max_duration_seconds", access_store_duration(store));
            }
            p->requires_session = TRUE;
            p->scope = g_strdup("system");
            json_object_unref(store); access_reply(p, access_success(result)); return;
        }
        g_free(p->scope); p->scope = g_strdup("system");
        if (!access_action_check(p, store, "io.vdm.octovault.delegate")) {
            json_object_unref(store); return;
        }
        JsonObject *params = access_params(p); const gchar *user = access_string(params, "user");
        gboolean grant = !strcmp(p->op, "access.grant");
        if (!access_store_change(store, user, grant, p->uid, &error) || !access_store_save(store, &error)) {
            g_clear_error(&error); json_object_unref(params); json_object_unref(store);
            access_error(p, "ACCESS_STORAGE_ERROR", "Access settings were not changed. Select an eligible local account and check that the access policy can be saved safely."); return;
        }
        JsonObject *result = json_object_new(); json_object_set_string_member(result, "user", user);
        json_object_set_boolean_member(result, "delegated_personal", grant);
        json_object_set_string_member(result, "message", grant ? "Personal access granted. Unlock OctoVault again to continue administration." : "Personal access revoked. Future personal backups are blocked; already running operations may finish.");
        json_object_unref(params); json_object_unref(store); access_revoke_all();
        access_reply(p, access_success(result)); return;
    }
    access_require_lease(p, store); json_object_unref(store);
}
static void access_begin_request(Pending *p)
{
    access_runtime_init();
    if (!g_hash_table_contains(access_sender_revisions, p->sender))
        g_hash_table_insert(access_sender_revisions, g_strdup(p->sender), g_new0(guint64, 1));
    if (!strcmp(p->op, "access.lock")) {
        access_revoke_sender(p->sender);
    } else if (!strcmp(p->op, "access.unlock")) {
        AccessLease *old = g_hash_table_lookup(access_leases, p->sender);
        /* Expiry is immediate, even between timer ticks. Invalidate the old
         * generation before binding a fresh authentication to this sender.
         * Like a renewal, this mustn't notify the caller to dismiss its new
         * unlock dialog. Independent session locks and revocations still do. */
        if (old && old->expires <= g_get_monotonic_time())
            access_invalidate_sender(p->sender, FALSE);
    }
    p->policy_revision = access_policy_revision;
    p->sender_revision = access_revision(access_sender_revisions, p->sender);
}

static void access_authorize(Pending *p)
{
    access_begin_request(p);
    if (!strcmp(p->op, "access.lock")) { access_resolve_session(p); return; }
    if (connection && (!access_monitor || g_file_monitor_is_cancelled(access_monitor)) && strcmp(p->op, "event.session")) {
        access_revoke_all();
        access_error(p, "ACCESS_STORAGE_ERROR", "The service cannot monitor administrator access settings safely. Restart the OctoVault service after repairing its state directory."); return;
    }
    static const gchar *const access_ops[] = { "access.status", "access.unlock", "access.verify", "access.configure",
        "access.configure-finish", "access.users", "access.list", "access.grant", "access.revoke", "event.session", NULL };
    if (!config_read(p->op) && !access_contains(p->op, access_managed_operations) &&
        !access_contains(p->op, access_system_operations) && !access_contains(p->op, access_ops) && !task_operation(p->op)) {
        access_error(p, "UNSUPPORTED_OPERATION", "This operation is not supported by the authorization policy."); return;
    }
    access_resolve_session(p);
}
static void access_signal(GDBusConnection *bus, const gchar *sender, const gchar *path,
                          const gchar *interface, const gchar *signal, GVariant *parameters, gpointer data)
{
    (void)bus; (void)sender; (void)data;
    if (!strcmp(interface, "org.freedesktop.DBus")) {
        const gchar *name, *old, *current; g_variant_get(parameters, "(&s&s&s)", &name, &old, &current);
        if (*old && strcmp(old, current) && !strcmp(name, "org.freedesktop.login1"))
            preparing_for_sleep = preparing_for_shutdown = FALSE;
        if (*old && strcmp(old, current) && (!strcmp(name, "org.freedesktop.login1") || !strcmp(name, "org.freedesktop.PolicyKit1"))) access_revoke_all();
        if (*old && !*current && *name == ':' && g_hash_table_contains(access_sender_revisions, name)) {
            access_revoke_sender(name); g_hash_table_remove(access_sender_revisions, name);
        }
        return;
    }
    if (!strcmp(interface, "org.freedesktop.PolicyKit1.Authority") && !strcmp(signal, "Changed")) {
        /* Polkit 125+ reports session-list changes with reason 1. logind
         * tells us which session changed. Untyped or unknown reasons may
         * indicate a policy change and must still end authorization. */
        guint16 reason = 0;
        if (g_variant_is_of_type(parameters, G_VARIANT_TYPE("(q)")))
            g_variant_get(parameters, "(q)", &reason);
        if (reason != 1) access_revoke_all();
        return;
    }
    if (!strcmp(signal, "SessionRemoved")) {
        const gchar *id, *session; g_variant_get(parameters, "(&s&o)", &id, &session); access_revoke_session(session);
        g_hash_table_remove(access_session_revisions, session); return;
    }
    if (!strcmp(signal, "UserRemoved")) {
        guint32 uid; const gchar *user_path; g_variant_get(parameters, "(u&o)", &uid, &user_path);
        access_revoke_session(user_path); g_hash_table_remove(access_session_revisions, user_path); return;
    }
    if (!strcmp(signal, "PrepareForSleep") || !strcmp(signal, "PrepareForShutdown")) {
        gboolean preparing;
        g_variant_get(parameters, "(b)", &preparing);
        update_power_close(signal, preparing);
        if (preparing) access_revoke_all();
        return;
    }
    if (!strcmp(signal, "Lock")) { access_revoke_session(path); return; }
    if (!strcmp(signal, "PropertiesChanged")) {
        const gchar *changed_interface; GVariant *changed, *invalidated;
        g_variant_get(parameters, "(&s@a{sv}@as)", &changed_interface, &changed, &invalidated);
        if (!strcmp(changed_interface, "org.freedesktop.login1.Session")) {
            gboolean active, locked, revoke = FALSE; const gchar *state;
            if (g_variant_lookup(changed, "Active", "b", &active) && !active) revoke = TRUE;
            if (g_variant_lookup(changed, "LockedHint", "b", &locked) && locked) revoke = TRUE;
            if (g_variant_lookup(changed, "State", "&s", &state) && strcmp(state, "active")) revoke = TRUE;
            const gchar *identity_keys[] = { "User", "Id", "Remote", "Class", NULL };
            for (guint i = 0; identity_keys[i]; i++) {
                GVariant *value = g_variant_lookup_value(changed, identity_keys[i], NULL);
                if (value) { revoke = TRUE; g_variant_unref(value); }
            }
            GVariantIter iter; const gchar *key; g_variant_iter_init(&iter, invalidated);
            while (g_variant_iter_next(&iter, "&s", &key))
                if (!strcmp(key, "Active") || !strcmp(key, "LockedHint") || !strcmp(key, "State") || !strcmp(key, "User") || !strcmp(key, "Id") || !strcmp(key, "Remote") || !strcmp(key, "Class")) revoke = TRUE;
            if (revoke) access_revoke_session(path);
        }
        if (!strcmp(changed_interface, "org.freedesktop.login1.User")) {
            GVariant *known = g_hash_table_lookup(access_display_identities, path);
            gboolean revoke = access_user_identity_differs(known, changed);
            GVariantIter iter; const gchar *key; g_variant_iter_init(&iter, invalidated);
            while (g_variant_iter_next(&iter, "&s", &key))
                if (!strcmp(key, "UID") || !strcmp(key, "Display")) revoke = TRUE;
            if (revoke) access_revoke_session(path);
        }
        g_variant_unref(changed); g_variant_unref(invalidated);
    }
}
static void access_policy_changed(GFileMonitor *monitor, GFile *file, GFile *other, GFileMonitorEvent event, gpointer data)
{
    (void)monitor; (void)event; (void)data;
    gchar *path = file ? g_file_get_path(file) : NULL, *other_path = other ? g_file_get_path(other) : NULL;
    if (!g_strcmp0(path, OV_ACCESS_PATH) || !g_strcmp0(other_path, OV_ACCESS_PATH)) access_revoke_all();
    g_free(path); g_free(other_path);
}
static gboolean access_expire_leases(gpointer unused)
{
    (void)unused;
    gint64 now = g_get_monotonic_time();
    gboolean expired = FALSE;
    GHashTableIter iter; gpointer sender, value;
    g_hash_table_iter_init(&iter, access_leases);
    while (g_hash_table_iter_next(&iter, &sender, &value)) {
        AccessLease *lease = value;
        if (lease->expires > now) continue;
        access_bump(access_sender_revisions, sender);
        app_factor_revoke_sender(sender);
        access_notify_revoked(sender);
        g_hash_table_iter_remove(&iter);
        expired = TRUE;
    }
    if (expired) { access_cancel_private_operations(); access_clear_recovery(); }
    return G_SOURCE_CONTINUE;
}
static void access_initialize(void)
{
    access_runtime_init();
    access_expiry_timer = g_timeout_add_seconds(1, access_expire_leases, NULL);
    access_subscriptions[0] = g_dbus_connection_signal_subscribe(connection, "org.freedesktop.DBus", "org.freedesktop.DBus",
        "NameOwnerChanged", "/org/freedesktop/DBus", NULL, G_DBUS_SIGNAL_FLAGS_NONE, access_signal, NULL, NULL);
    access_subscriptions[1] = g_dbus_connection_signal_subscribe(connection, "org.freedesktop.login1", "org.freedesktop.DBus.Properties",
        "PropertiesChanged", NULL, "org.freedesktop.login1.Session", G_DBUS_SIGNAL_FLAGS_NONE, access_signal, NULL, NULL);
    access_subscriptions[2] = g_dbus_connection_signal_subscribe(connection, "org.freedesktop.login1", "org.freedesktop.login1.Manager",
        NULL, "/org/freedesktop/login1", NULL, G_DBUS_SIGNAL_FLAGS_NONE, access_signal, NULL, NULL);
    /* The service can be activated after logind's initial signal. Subscribe
     * first and take a snapshot before accepting the first job. */
    g_autoptr(GVariant) reply = g_dbus_connection_call_sync(connection, "org.freedesktop.login1",
        "/org/freedesktop/login1", "org.freedesktop.DBus.Properties", "GetAll",
        g_variant_new("(s)", "org.freedesktop.login1.Manager"), G_VARIANT_TYPE("(a{sv})"),
        G_DBUS_CALL_FLAGS_NO_AUTO_START, 1500, NULL, NULL);
    if (reply) {
        g_autoptr(GVariant) props = g_variant_get_child_value(reply, 0);
        g_variant_lookup(props, "PreparingForSleep", "b", &preparing_for_sleep);
        g_variant_lookup(props, "PreparingForShutdown", "b", &preparing_for_shutdown);
    }
    access_subscriptions[3] = g_dbus_connection_signal_subscribe(connection, "org.freedesktop.login1", "org.freedesktop.login1.Session",
        "Lock", NULL, NULL, G_DBUS_SIGNAL_FLAGS_NONE, access_signal, NULL, NULL);
    access_subscriptions[4] = g_dbus_connection_signal_subscribe(connection, "org.freedesktop.PolicyKit1", "org.freedesktop.PolicyKit1.Authority",
        "Changed", "/org/freedesktop/PolicyKit1/Authority", NULL, G_DBUS_SIGNAL_FLAGS_NONE, access_signal, NULL, NULL);
    access_subscriptions[5] = g_dbus_connection_signal_subscribe(connection, "org.freedesktop.login1", "org.freedesktop.DBus.Properties",
        "PropertiesChanged", NULL, "org.freedesktop.login1.User", G_DBUS_SIGNAL_FLAGS_NONE, access_signal, NULL, NULL);
    gchar *directory = g_path_get_dirname(OV_ACCESS_PATH); GFile *parent = g_file_new_for_path(directory);
    access_monitor = g_file_monitor_directory(parent, G_FILE_MONITOR_WATCH_MOVES, NULL, NULL);
    if (access_monitor) g_signal_connect(access_monitor, "changed", G_CALLBACK(access_policy_changed), NULL);
    g_object_unref(parent); g_free(directory);
}
static void access_shutdown(void)
{
    if (access_expiry_timer) { g_source_remove(access_expiry_timer); access_expiry_timer = 0; }
    task_invalidate(NULL, NULL);
    app_factor_revoke_all();
    while (access_pending_requests) access_unwatch_request(access_pending_requests->data);
    if (access_monitor) { g_file_monitor_cancel(access_monitor); g_clear_object(&access_monitor); }
    for (guint i = 0; i < G_N_ELEMENTS(access_subscriptions); i++)
        if (access_subscriptions[i]) g_dbus_connection_signal_unsubscribe(connection, access_subscriptions[i]);
    g_clear_pointer(&access_leases, g_hash_table_destroy);
    g_clear_pointer(&access_sender_revisions, g_hash_table_destroy);
    g_clear_pointer(&access_session_revisions, g_hash_table_destroy);
    g_clear_pointer(&access_display_identities, g_hash_table_destroy);
}
