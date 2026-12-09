/* SPDX-License-Identifier: Apache-2.0 */
/* A desktop offer is an expiring reference, never authority to mount. Once
 * the operation's policy succeeds, its ticket belongs to one bus sender. */
#include <sys/random.h>

typedef struct {
    guint32 uid;
    guint64 policy_revision, session_revision, sender_revision, display_revision;
    gchar *session, *display, *id, *sender, *offer_owner, *fingerprint;
    gint64 expires;
    gboolean system;
} TaskTicket;

#define MAX_OWNER_TASK_TICKETS 256
#define MAX_TASK_TICKETS 4096
typedef enum { TASK_ISSUE_DONE, TASK_ISSUE_CLAIMED, TASK_ISSUE_BUSY } TaskIssueState;
static GHashTable *task_tickets;

static gboolean task_operation(const gchar *op)
{
    return g_str_equal(op, "task.prompt") || g_str_equal(op, "task.open") || g_str_equal(op, "task.backup");
}

static void task_ticket_free(gpointer data)
{
    TaskTicket *ticket = data;
    g_free(ticket->session); g_free(ticket->display); g_free(ticket->id); g_free(ticket->sender);
    g_free(ticket->offer_owner); g_free(ticket->fingerprint); g_free(ticket);
}

static gboolean task_ticket_expired(gpointer key, gpointer value, gpointer unused)
{
    (void)key; (void)unused;
    TaskTicket *t = value;
    return t->expires <= g_get_monotonic_time() || t->policy_revision != access_policy_revision ||
        t->session_revision != access_revision(access_session_revisions, t->session) ||
        (t->display && t->display_revision != access_revision(access_session_revisions, t->display)) ||
        (t->sender && t->sender_revision != access_revision(access_sender_revisions, t->sender));
}

static void task_invalidate(const gchar *session, const gchar *sender)
{
    if (!task_tickets) return;
    GHashTableIter iter; gpointer value;
    g_hash_table_iter_init(&iter, task_tickets);
    while (g_hash_table_iter_next(&iter, NULL, &value)) {
        TaskTicket *t = value;
        if ((!session && !sender) || (session && (!g_strcmp0(session, t->session) || !g_strcmp0(session, t->display))) ||
            (sender && (!g_strcmp0(sender, t->sender) || !g_strcmp0(sender, t->offer_owner)))) g_hash_table_iter_remove(&iter);
    }
}

static gchar *task_ticket_id(void)
{
    guint8 random[16];
    gsize offset = 0;
    while (offset < sizeof(random)) {
        ssize_t n = getrandom(random + offset, sizeof(random) - offset, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return NULL;
        offset += n;
    }
    gchar *token = g_malloc(33);
    for (guint i = 0; i < sizeof(random); i++)
        g_snprintf(token + 2*i, 3, "%02x", random[i]);
    return token;
}

static gchar *task_issue(guint32 uid, const gchar *session, guint64 revision, const gchar *display,
                         guint64 display_revision, const gchar *id, const gchar *sender, const gchar *fingerprint,
                         gboolean system, TaskIssueState *state)
{
    if (state) *state = TASK_ISSUE_DONE;
    if (!session || !access_recovery_id(id)) return NULL;
    if (!task_tickets) task_tickets = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, task_ticket_free);
    g_hash_table_foreach_remove(task_tickets, task_ticket_expired, NULL);
    GHashTableIter iter; gpointer key, value;
    guint count = 0;
    g_hash_table_iter_init(&iter, task_tickets);
    while (g_hash_table_iter_next(&iter, &key, &value)) {
        TaskTicket *t = value;
        if (t->uid != uid) continue;
        count++;
        if (!sender && !t->sender && g_str_equal(t->id, id) && g_str_equal(t->session, session)) {
            if (!t->offer_owner) return g_strdup(key);
            if (state) *state = TASK_ISSUE_CLAIMED;
            return NULL;
        }
    }
    /* An offer always needs a separate, sender-bound operation ticket. */
    guint reserve = sender ? 0 : 1;
    if (count >= MAX_OWNER_TASK_TICKETS - reserve || g_hash_table_size(task_tickets) >= MAX_TASK_TICKETS - reserve) {
        if (state) *state = TASK_ISSUE_BUSY;
        return NULL;
    }
    gchar *token = task_ticket_id();
    if (!token) {
        if (state) *state = TASK_ISSUE_BUSY;
        return NULL;
    }
    TaskTicket *t = g_new0(TaskTicket, 1);
    t->uid = uid; t->session = g_strdup(session); t->id = g_strdup(id); t->sender = g_strdup(sender);
    t->display = g_strdup(display); t->display_revision = display_revision;
    t->policy_revision = access_policy_revision; t->session_revision = revision;
    t->sender_revision = sender ? access_revision(access_sender_revisions, sender) : 0;
    t->fingerprint = g_strdup(fingerprint); t->system = system;
    t->expires = g_get_monotonic_time() + 5 * 60 * G_USEC_PER_SEC;
    g_hash_table_insert(task_tickets, g_strdup(token), t);
    return token;
}

static TaskTicket *task_lookup(const gchar *ref, Pending *p, gboolean claimed)
{
    if (!task_tickets || !ref || strlen(ref) != 32 || !p->session_path) return NULL;
    TaskTicket *t = g_hash_table_lookup(task_tickets, ref);
    if (!t || t->uid != p->uid || g_strcmp0(t->session, p->session_path) ||
        task_ticket_expired(NULL, t, NULL) || (t->offer_owner && g_strcmp0(t->offer_owner, p->sender)) ||
        (claimed ? g_strcmp0(t->sender, p->sender) != 0 : t->sender != NULL))
        return NULL;
    return t;
}

static JsonObject *task_record(guint32 uid, const gchar *collection, const gchar *id, gchar **digest)
{
    int root = access_recovery_open_root();
    if (root < 0) return NULL;
    gchar owner_id[32];
    g_snprintf(owner_id, sizeof(owner_id), "%u", uid);
    int owner = access_recovery_open_private(root, owner_id);
    close(root);
    if (owner < 0) return NULL;
    int directory = access_recovery_open_private(owner, collection);
    close(owner);
    if (directory < 0) return NULL;
    JsonObject *record = access_read_record(directory, id, uid, digest);
    close(directory);
    return record;
}

static gboolean task_arguments(JsonObject *params, const gchar *op)
{
    if (!params) return FALSE;
    const gboolean prompt = g_str_equal(op, "task.prompt"), open = g_str_equal(op, "task.open");
    const gboolean id = json_object_has_member(params, "id");
    const gchar *ref = id ? "id" : prompt ? "offer" : "ticket";
    if (!access_recovery_id(access_string(params, ref)) || (!id && !open && !prompt)) return FALSE;
    GList *names = json_object_get_members(params);
    gboolean valid = TRUE;
    for (GList *s = names; valid && s; s = s->next) {
        gchar *name = s->data;
        JsonNode *value = json_object_get_member(params, name);
        if (g_str_equal(name, ref)) continue;
        if (id && !prompt && g_str_equal(name, "system")) valid = json_node_get_value_type(value) == G_TYPE_BOOLEAN;
        else if (open && (g_str_equal(name, "password") || g_str_equal(name, "fido2_pin") ||
                          g_str_equal(name, "fido2_credential") || g_str_equal(name, "fido2_generation")))
            valid = JSON_NODE_HOLDS_VALUE(value) && json_node_get_value_type(value) == G_TYPE_STRING;
        else valid = FALSE;
    }
    g_list_free(names);
    return valid;
}

static void task_run(Pending *p, const gchar *id, const gchar *digest, gboolean backup, gboolean system, JsonObject *params)
{
    JsonParser *parser = json_parser_new();
    if (!json_parser_load_from_data(parser, p->request, -1, NULL)) {
        g_object_unref(parser); access_error(p, "INVALID_TASK", "The operation request is invalid."); return;
    }
    JsonNode *root = json_parser_get_root(parser);
    JsonObject *request = json_node_get_object(root), *fixed = json_object_new();
    json_object_set_string_member(fixed, "id", id);
    if (!backup && json_object_has_member(params, "password"))
        json_object_set_string_member(fixed, "password", access_string(params, "password"));
    if (p->secret_field && !strcmp(p->secret_field, "fido2_pin")) {
        json_object_set_string_member(fixed, "fido2_pin", "");
        json_object_set_string_member(fixed, "fido2_credential", access_string(params, "fido2_credential"));
        json_object_set_string_member(fixed, "fido2_generation", access_string(params, "fido2_generation"));
    }
    g_free(p->op); p->op = g_strdup(backup ? "backup.run" : "vault.open");
    json_object_set_string_member(request, "op", backup ? "task.backup-run" : "task.vault-open");
    json_object_set_string_member(fixed, "task_record_sha256", digest);
    JsonObject *original = json_object_get_object_member(request, "params");
    ov_clear_vault_secrets(original);
    json_object_set_object_member(request, "params", fixed);
    wipe(p->request); g_free(p->request); p->request = ov_json_encode(root, FALSE);
    ov_clear_vault_secrets(fixed);
    g_object_unref(parser);
    p->one_shot = TRUE; p->task_execution = TRUE;
    g_free(p->scope); p->scope = g_strdup(system ? "system" : "personal");
    submit_authorized(p);
}

static void task_params_free(JsonObject **params)
{
    if (!*params) return;
    ov_clear_vault_secrets(*params);
    json_object_unref(*params);
}

static void task_prepare(Pending *p)
{
    JsonObject *params __attribute__((cleanup(task_params_free))) = access_params(p);
    if (!task_arguments(params, p->op)) {
        access_error(p, "INVALID_TASK", "Use a single saved operation without configuration overrides."); return;
    }
    gboolean prompt = g_str_equal(p->op, "task.prompt"), backup = g_str_equal(p->op, "task.backup");
    gboolean local = access_session_reusable(p);
    const gchar *offer = access_string(params, "offer"), *ticket = access_string(params, "ticket");
    if ((!local && (prompt || *ticket || !p->auth_completed)) || !access_pending_current(p)) {
        access_error(p, "AUTH_SESSION_UNAVAILABLE", "This operation needs an active, unlocked login session."); return;
    }
    TaskTicket *t = NULL;
    if (*offer || *ticket) {
        t = task_lookup(*offer ? offer : ticket, p, *ticket != 0);
        if (!t) { access_error(p, *offer ? "TASK_OFFER_EXPIRED" : "TASK_UNAVAILABLE", "This unlock request has expired."); return; }
    }
    g_autofree gchar *id = g_strdup(t ? t->id : access_string(params, "id"));
    g_autofree gchar *digest = NULL;
    g_autoptr(JsonObject) record = task_record(p->uid, backup ? "plans" : "vaults", id, &digest);
    g_autoptr(JsonObject) store = access_store_load(NULL);
    if (!store) { access_error(p, "ACCESS_STORAGE_ERROR", "The access policy is unavailable."); return; }
    gboolean personal = record && local && access_store_granted(store, p->uid) &&
        !strcmp(access_string(record, "execution_scope"), "personal");
    gboolean system = !personal || json_object_get_boolean_member_with_default(params, "system", FALSE);
    if (*ticket && t->system != system) {
        access_error(p, "TASK_UNAVAILABLE", "The saved permissions changed. Request a new unlock."); return;
    }
    if (system && !*ticket && !p->auth_completed) {
        access_check_polkit(p, "io.vdm.octovault.manage", TRUE); return;
    }
    if (!record) { access_error(p, "TASK_RECORD_UNAVAILABLE", "The saved operation is unavailable."); return; }
    JsonNode *enrollment = json_object_get_member(record, "fido2");
    JsonObject *fido = enrollment && JSON_NODE_HOLDS_OBJECT(enrollment) ? json_node_get_object(enrollment) : NULL;
    const gchar *credential = access_string(fido, "credential");
    const gchar *generation = access_string(record, "fido2_generation");
    if (!*generation) generation = credential;
    if (prompt || *ticket) {
        if (*ticket && g_strcmp0(digest, t->fingerprint)) {
            g_hash_table_remove(task_tickets, ticket);
            access_error(p, "TASK_UNAVAILABLE", "The vault configuration changed. Request a new unlock."); return;
        }
        if (prompt) {
            /* Re-presenting the same offer can request a fresh credential
             * attempt on this connection. Every attempt rechecks policy and
             * receives a different single-use mount ticket. */
            g_autofree gchar *token = task_issue(p->uid, p->session_path, p->session_revision, p->display_user_path,
                p->display_revision, id, p->sender, digest, system, NULL);
            if (!token) { access_error(p, "TASK_BUSY", "Unlock requests are busy. Try again later."); return; }
            if (*offer) {
                /* Issuing the ticket purges expired offers. Recheck before claiming. */
                t = task_lookup(offer, p, FALSE);
                if (!t) {
                    g_hash_table_remove(task_tickets, token);
                    access_error(p, "TASK_OFFER_EXPIRED", "This unlock request has expired."); return;
                }
                if (!t->offer_owner) t->offer_owner = g_strdup(p->sender);
            }
            JsonObject *data = json_object_new();
            json_object_set_string_member(data, "ticket", token);
            json_object_set_string_member(data, "name", access_string(record, "name"));
            json_object_set_string_member(data, "auth", !strcmp(access_string(record, "auth"), "gpg") ? "gpg" : "passphrase");
            if (*credential) {
                json_object_set_string_member(data, "fido2_credential", credential);
                json_object_set_string_member(data, "fido2_generation", generation);
            }
            p->one_shot = TRUE; p->immediate_result = access_success(data);
            submit_authorized(p); return;
        }
        g_hash_table_remove(task_tickets, ticket);
    }
    if (p->secret_field && !strcmp(p->secret_field, "fido2_pin") && (!*credential ||
        strcmp(credential, access_string(params, "fido2_credential")) ||
        strcmp(generation, access_string(params, "fido2_generation")))) {
        access_error(p, "TASK_CREDENTIAL_DENIED", "The enrolled security key changed. Request a fresh unlock."); return;
    }
    task_run(p, id, digest, backup, system, params);
}

/* The optional observer nonce changes each time the desktop observer starts.
 * Its keyed label survives a service restart or offer expiration. It grants
 * no authority and reveals no saved identifier. Only the initiating observer
 * can read this job. */
static JsonNode *task_event_offers(Job *j, JsonObject *result)
{
    JsonObject *data = json_object_get_object_member(result, "data");
    JsonNode *requests = data ? json_object_get_member(data, "unlock_requests") : NULL;
    gboolean more = FALSE;
    g_autoptr(JsonArray) references = json_array_new();
    g_autoptr(JsonArray) labeled = json_array_new();
    if (requests && JSON_NODE_HOLDS_ARRAY(requests)) {
        JsonArray *ids = json_node_get_array(requests);
        if (json_array_get_length(ids) && (!access_job_valid(j) || !j->session_path))
            return failure("EVENT_RETRY", "Request the offers again from the active desktop.");
        for (guint i = 0; i < json_array_get_length(ids); i++) {
            JsonNode *item = json_array_get_element(ids, i);
            if (json_node_get_value_type(item) != G_TYPE_STRING) continue;
            const gchar *id = json_node_get_string(item);
            g_autofree gchar *key = NULL;
            if (*j->offer_nonce) {
                g_autofree gchar *identity = g_strdup_printf("%u/%s/%s", j->uid, j->session_path, id);
                key = g_compute_hmac_for_string(G_CHECKSUM_SHA256,
                    (const guchar *)j->offer_nonce, strlen(j->offer_nonce), identity, -1);
                key[32] = 0;
                if (j->offer_skip && g_hash_table_contains(j->offer_skip, key)) continue;
            }
            TaskIssueState state;
            g_autofree gchar *offer = task_issue(j->uid, j->session_path, j->session_revision, j->display_user_path,
                j->display_revision, id, NULL, NULL, FALSE, &state);
            if (!offer) {
                if (state != TASK_ISSUE_DONE) more = TRUE;
                /* Capacity and entropy are shared by the rest of the page. */
                if (state == TASK_ISSUE_BUSY) break;
                continue;
            }
            json_array_add_string_element(references, offer);
            if (key) {
                JsonObject *pair = json_object_new();
                json_object_set_string_member(pair, "key", key);
                json_object_set_string_member(pair, "offer", offer);
                json_array_add_object_element(labeled, pair);
            }
        }
    }
    JsonObject *out = json_object_new();
    json_object_set_array_member(out, "unlock_requests", g_steal_pointer(&references));
    if (*j->offer_nonce) {
        json_object_set_array_member(out, "unlock_offers", g_steal_pointer(&labeled));
        if (more) json_object_set_boolean_member(out, "more_offers", TRUE);
    }
    return access_success(out);
}

/* Do not publish backend paths, diagnostics, or account inventory in
 * observer results. A transient condition must still be distinguishable. */
static JsonNode *task_event_failure(JsonObject *result)
{
    JsonObject *err = json_object_get_object_member(result, "error");
    const gchar *code = access_string(err, "code");
    static const gchar *const transient[] = {
        "AUTH_REVOKED", "CANCELLED", "busy", "BACKEND_FAILURE", "missing_drive", NULL
    };
    if (g_strv_contains(transient, code))
        return failure("EVENT_RETRY", "The desktop or service is not ready. Request the event again.");
    return failure("EVENT_ACTION_REQUIRED", "The saved desktop event did not complete. Check OctoVault activity.");
}

static void task_event_result(Job *j)
{
    if (!j->result || !JSON_NODE_HOLDS_OBJECT(j->result)) return;
    JsonObject *result = json_node_get_object(j->result);
    gboolean ok = json_object_get_boolean_member_with_default(result, "ok", FALSE);
    if (j->task_execution) {
        JsonNode *replacement;
        if (ok) replacement = access_success(json_object_new());
        else {
            JsonNode *err_node = json_object_get_member(result, "error");
            JsonObject *err = err_node && JSON_NODE_HOLDS_OBJECT(err_node) ? json_node_get_object(err_node) : NULL;
            const gchar *code = access_string(err, "code");
            const gchar *message = "The operation did not complete. Unlock OctoVault to review its activity.";
            if (g_str_equal(code, "unlock_failed")) message = "The vault could not be unlocked. Check its credential and try again.";
            else if (g_str_equal(code, "swap_policy_required")) message = "Open OctoVault and choose this vault's swap policy before unlocking it.";
            else if (g_str_equal(code, "secure_swap_required")) message = "This vault requires verified secure swap. Check the system swap settings in OctoVault.";
            static const gchar *const key_errors[] = { "pin_invalid", "pin_blocked", "pin_not_set", "wrong_key",
                "unsupported_device", "device_missing", "multiple_devices", "cancelled", "fido2_denied", NULL };
            gboolean key_error = g_strv_contains(key_errors, code);
            if (key_error) message = "The security key did not approve this unlock. Check the key and its PIN, or use the original Tomb passphrase.";
            if (g_str_equal(code, "AUTH_REVOKED") || g_str_equal(code, "task_changed") || g_str_equal(code, "busy"))
                replacement = failure("TASK_RETRY", "Request a fresh unlock from the active desktop.");
            else
                replacement = failure(g_str_equal(code, "unlock_failed") || key_error ? "TASK_CREDENTIAL_DENIED" : "TASK_FAILED", message);
        }
        json_node_unref(j->result); j->result = replacement;
    } else if (g_str_equal(j->op, "event.session")) {
        JsonNode *replacement = ok ? task_event_offers(j, result) : task_event_failure(result);
        g_clear_pointer(&j->offer_skip, g_hash_table_unref);
        json_node_unref(j->result); j->result = replacement;
    }
}
