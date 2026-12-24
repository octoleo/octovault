/* OctoVault desktop event agent. SPDX-License-Identifier: Apache-2.0 */
#include "../service/client.h"
#include <gio/gio.h>
#include <gio/gunixfdlist.h>
#include <glib-unix.h>
#include <json-glib/json-glib.h>
#include <signal.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define SERVICE "io.vdm.OctoVault1"
#define OBJECT "/io/vdm/OctoVault1"
#define INTERFACE "io.vdm.OctoVault1"

static GMainLoop *loop;
static GDBusConnection *system_bus;
static GDBusConnection *session_bus;
static GVolumeMonitor *volumes;
static int inhibitor_fd = -1;
static guint64 inhibitor_generation;
static gboolean exiting;
static gboolean card_pending;
static guint card_timeout_id;
static GHashTable *card_identities;
static gchar *session_client;
static guint pending_jobs;
static gboolean idle_pending, shortcut_pending;
static gchar *login_session_path, *bound_graphical_path, *display_user_path;
static gboolean session_known, desktop_active, logind_locked = TRUE, screensaver_locked;
static gboolean login_offered, was_locked, unlock_due, resume_pending, preparing_transition;
static gboolean retry_screen_lock;
static gboolean session_state_active, gnome_expected, gnome_ready = TRUE, screen_check_pending;
static gchar *gnome_owner;
static gchar offer_nonce[33];
typedef struct {
    gchar *key, *ref, *event, *uuid;
    guint64 generation;
} UnlockOffer;
static UnlockOffer *active_offer;
static GHashTable *finished_unlock_keys, *finished_login_keys, *retry_events;
static guint pending_login_events;
static guint retry_source, retry_delay = 1;
static guint64 desktop_generation;
static GHashTable *pending_unlock_ids;
static GSubprocess *unlock_prompt;

typedef struct {
    gchar *id;
    gchar *event;
    gchar *uuid;
    gboolean fresh_trigger;
    gint64 deadline;
    gboolean release_inhibitor;
    guint64 inhibitor_generation;
    gboolean end_session;
    guint64 desktop_generation;
} EventJob;

static gboolean observer_replaced(void) {
    struct stat running, installed;
    return stat("/proc/self/exe", &running) == 0 && stat("/usr/bin/octovault-session", &installed) == 0 &&
        (running.st_dev != installed.st_dev || running.st_ino != installed.st_ino);
}

typedef struct {
    gchar code[48];
    gint64 when;
    guint64 generation;
} DesktopNotice;
static DesktopNotice lock_notice, offer_notice;

static void notify_failure(EventJob *job, const gchar *code) {
    const gchar *event = job->event;
    gboolean protection = g_str_equal(event, "screen-lock") || g_str_equal(event, "logout");
    gboolean replaced = g_str_equal(code, "AUTH_DENIED") && observer_replaced();
    if (g_str_equal(event, "idle")) return;
    /* A fresh lock must always be reported, even if the preceding wake also
     * failed. Overlapping unlock/resume offers can share one warning. */
    DesktopNotice *notice = protection ? &lock_notice : &offer_notice;
    gint64 now = g_get_monotonic_time();
    if (g_str_equal(notice->code, code) && (protection ? notice->generation == job->desktop_generation :
        (replaced || now - notice->when < 60 * G_TIME_SPAN_SECOND))) return;
    g_strlcpy(notice->code, code, sizeof(notice->code));
    notice->when = now;
    notice->generation = job->desktop_generation;

    const gchar *action;
    if (protection) action = g_str_equal(event, "logout") ?
        "Automatic locking at sign-out was not confirmed." : "Automatic locking when the screen locked was not confirmed.";
    else if (g_str_equal(event, "login")) action = "Could not offer to unlock vaults at sign-in.";
    else if (g_str_equal(event, "screen-unlock")) action = "Could not offer to reopen vaults after screen unlock.";
    else if (g_str_equal(event, "resume")) action = "Could not offer to reopen vaults after waking.";
    else if (g_str_equal(event, "sleep")) action = "Could not report sleep to OctoVault. The system checks vaults separately.";
    else if (g_str_equal(event, "shutdown")) action = "Could not report shutdown to OctoVault.";
    else if (g_str_equal(event, "drive")) action = "Could not process the drive connection.";
    else if (g_str_equal(event, "shortcut")) action = "Could not request a vault unlock.";
    else action = "Could not process the security token connection.";
    g_autofree gchar *body = g_strconcat(action,
        protection ? " Check and manually lock any open vaults." : "",
        replaced ? " Desktop automation is unavailable after the update. Restart your computer." :
        protection ? "" : " Open OctoVault to review the event and retry manually.", NULL);
    GVariantBuilder hints;
    const gchar *actions[] = { NULL };
    g_variant_builder_init(&hints, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&hints, "{sv}", "urgency", g_variant_new_byte(protection ? 2 : 1));
    g_dbus_connection_call(session_bus, "org.freedesktop.Notifications", "/org/freedesktop/Notifications",
        "org.freedesktop.Notifications", "Notify",
        g_variant_new("(susss^asa{sv}i)", "OctoVault", 0u, "io.vdm.OctoVault",
                      "OctoVault needs attention", body, actions, &hints, 10000),
        NULL, G_DBUS_CALL_FLAGS_NONE, 3000, NULL, NULL, NULL);
}

static void release_inhibitor(void) {
    if (inhibitor_fd >= 0) { close(inhibitor_fd); inhibitor_fd = -1; }
}

static void acquire_inhibitor(void) {
    GError *error = NULL;
    GUnixFDList *fds = NULL;
    GVariant *result;
    gint handle;
    if (inhibitor_fd >= 0 || exiting) return;
    result = g_dbus_connection_call_with_unix_fd_list_sync(system_bus,
        "org.freedesktop.login1", "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager", "Inhibit",
        g_variant_new("(ssss)", "sleep:shutdown", "OctoVault",
                      "Close configured encrypted vaults before leaving the session", "delay"),
        G_VARIANT_TYPE("(h)"), G_DBUS_CALL_FLAGS_NONE, 3000, NULL, &fds, NULL, &error);
    if (result) {
        g_variant_get(result, "(h)", &handle);
        inhibitor_fd = g_unix_fd_list_get(fds, handle, &error);
        if (inhibitor_fd >= 0) inhibitor_generation++;
        g_variant_unref(result);
    }
    if (error) {
        g_warning("Desktop delay inhibitor is unavailable: %s", error->message);
        g_error_free(error);
    }
    g_clear_object(&fds);
}

static void end_session_response(void) {
    if (!session_client || !session_bus) return;
    g_dbus_connection_call(session_bus, "org.gnome.SessionManager", session_client,
        "org.gnome.SessionManager.ClientPrivate", "EndSessionResponse",
        g_variant_new("(bs)", TRUE, ""), NULL, G_DBUS_CALL_FLAGS_NONE,
        3000, NULL, NULL, NULL);
}

static void event_job_free(EventJob *job) {
    if (job->release_inhibitor && job->inhibitor_generation == inhibitor_generation) release_inhibitor();
    if (job->end_session) end_session_response();
    if (g_str_equal(job->event, "idle")) idle_pending = FALSE;
    if (g_str_equal(job->event, "shortcut")) shortcut_pending = FALSE;
    if (g_str_equal(job->event, "login") && job->desktop_generation == desktop_generation) pending_login_events--;
    g_free(job->id); g_free(job->event); g_free(job->uuid); g_free(job);
    if (pending_jobs > 0) pending_jobs--;
    if (exiting && pending_jobs == 0) g_main_loop_quit(loop);
}

static gboolean poll_job(gpointer data);
static void launch_pending_unlocks(void);

static gboolean desktop_ready(void);
static void submit_event(const gchar *event, const gchar *uuid, guint64 idle,
                         gboolean release_after, gboolean end_session);

static void submit_desktop_event(const gchar *event, const gchar *uuid, guint64 idle,
                                 gboolean release_after, gboolean end_session, gboolean offers_only);

static gboolean unlock_event(const gchar *event) {
    return g_str_equal(event, "login") || g_str_equal(event, "resume") ||
           g_str_equal(event, "screen-unlock") || g_str_equal(event, "drive") ||
           g_str_equal(event, "token") || g_str_equal(event, "shortcut");
}

static void offer_free(gpointer data) {
    UnlockOffer *offer = data;
    g_free(offer->key); g_free(offer->ref); g_free(offer->event); g_free(offer->uuid); g_free(offer);
}

static gboolean ready_for_discovery(void) {
    return desktop_ready() && !unlock_prompt && g_hash_table_size(pending_unlock_ids) == 0;
}

static gboolean retry_discovery(gpointer unused) {
    (void)unused;
    retry_source = 0;
    if (!ready_for_discovery()) return G_SOURCE_REMOVE;
    GHashTableIter iter;
    gpointer key;
    g_hash_table_iter_init(&iter, retry_events);
    while (g_hash_table_iter_next(&iter, &key, NULL)) {
        gchar **parts = g_strsplit(key, ":", 2);
        g_hash_table_iter_remove(&iter);
        submit_desktop_event(parts[0], parts[1], 0, FALSE, FALSE, TRUE);
        g_strfreev(parts);
    }
    return G_SOURCE_REMOVE;
}

static void arm_retry(void) {
    if (!retry_source && ready_for_discovery() && g_hash_table_size(retry_events)) {
        retry_source = g_timeout_add_seconds(retry_delay, retry_discovery, NULL);
        retry_delay = MIN(30, retry_delay * 2);
    }
}

static void retry_event(const gchar *event, const gchar *uuid, guint64 generation) {
    /* A shortcut belongs to the current keystroke. Never replay it later. */
    if (exiting || !unlock_event(event) || generation != desktop_generation || g_str_equal(event, "shortcut")) return;
    g_hash_table_add(retry_events, uuid ? g_strconcat(event, ":", uuid, NULL) : g_strdup(event));
    arm_retry();
}

static gboolean valid_ref(const gchar *ref) {
    return ref && strlen(ref) == 32 && strspn(ref, "0123456789abcdef") == 32;
}

static void queue_offer(EventJob *job, const gchar *key, const gchar *ref) {
    if (!valid_ref(ref) || !key || (strlen(key) != 32 && strlen(key) != 64) ||
        strspn(key, "0123456789abcdef") != strlen(key) ||
        (!job->fresh_trigger && g_hash_table_contains(finished_unlock_keys, key)) ||
        (g_str_equal(job->event, "login") && g_hash_table_contains(finished_login_keys, key))) return;
    gboolean active = active_offer && active_offer->generation == job->desktop_generation && g_str_equal(active_offer->key, key);
    UnlockOffer *existing = active ? active_offer : g_hash_table_lookup(pending_unlock_ids, key);
    if (existing) {
        if (g_str_equal(job->event, "login") && !g_str_equal(existing->event, "login")) {
            g_free(existing->event); existing->event = g_strdup("login");
            g_clear_pointer(&existing->uuid, g_free);
        }
        if (!active) { g_free(existing->ref); existing->ref = g_strdup(ref); }
        return;
    }
    UnlockOffer *offer = g_new0(UnlockOffer, 1);
    offer->key = g_strdup(key); offer->ref = g_strdup(ref);
    offer->event = g_strdup(job->event); offer->uuid = g_strdup(job->uuid); offer->generation = job->desktop_generation;
    g_hash_table_replace(pending_unlock_ids, offer->key, offer);
}

static void receive_offers(EventJob *job, JsonObject *payload) {
    if (job->desktop_generation != desktop_generation || !payload) return;
    JsonNode *items = json_object_get_member(payload, "unlock_offers");
    gboolean keyed = items != NULL;
    if (!items) items = json_object_get_member(payload, "unlock_requests");
    if (!items || !JSON_NODE_HOLDS_ARRAY(items)) return;
    JsonArray *array = json_node_get_array(items);
    for (guint i = 0; i < json_array_get_length(array); i++) {
        JsonNode *item = json_array_get_element(array, i);
        if (keyed && JSON_NODE_HOLDS_OBJECT(item)) {
            JsonObject *obj = json_node_get_object(item);
            queue_offer(job, json_object_get_string_member_with_default(obj, "key", ""),
                        json_object_get_string_member_with_default(obj, "offer", ""));
        } else if (!keyed && json_node_get_value_type(item) == G_TYPE_STRING) {
            const gchar *ref = json_node_get_string(item);
            queue_offer(job, ref, ref);
        }
    }
    launch_pending_unlocks();
    if (json_object_get_boolean_member_with_default(payload, "more_offers", FALSE))
        retry_event(job->event, job->uuid, job->desktop_generation);
}

static void failed_event(EventJob *job, const gchar *code) {
    static const gchar *const temporary[] = {
        "AUTH_SESSION_UNAVAILABLE", "AUTH_REVOKED", "AUTH_SERVICE_UNAVAILABLE", "EVENT_RETRY",
        "EVENT_FAILED", "CANCELLED", "SERVICE_UNAVAILABLE", NULL
    };
    gboolean retry = g_strv_contains(temporary, code);
    if (!retry && !g_str_equal(code, "AUTH_DENIED") && !g_str_equal(code, "EVENT_ACTION_REQUIRED"))
        code = "EVENT_ERROR";
    g_message("Desktop operation failed event=%s code=%s", job->event, code);
    if (unlock_event(job->event)) {
        if (job->desktop_generation != desktop_generation || exiting) return;
        if (retry) {
            retry_event(job->event, job->uuid, job->desktop_generation);
            return;
        }
    } else if (g_str_equal(job->event, "screen-lock") && job->desktop_generation == desktop_generation &&
               (logind_locked || screensaver_locked) && !exiting && retry) {
        /* Reconcile on the next desktop state refresh, only while locked.
         * Never replay a missed lock after the owner has returned. */
        retry_screen_lock = TRUE;
    }
    notify_failure(job, code);
}

static void poll_finished(GObject *source, GAsyncResult *async, gpointer data) {
    EventJob *job = data;
    GError *error = NULL;
    GVariant *reply = g_dbus_connection_call_finish(G_DBUS_CONNECTION(source), async, &error);
    gboolean finished = FALSE;
    gboolean idle = g_str_equal(job->event, "idle");
    gboolean keep_tracking = idle || g_str_equal(job->event, "screen-lock") ||
        (unlock_event(job->event) && job->desktop_generation == desktop_generation);
    if (reply) {
        const gchar *document;
        JsonParser *parser = json_parser_new();
        g_variant_get(reply, "(&s)", &document);
        if (json_parser_load_from_data(parser, document, -1, NULL)) {
            JsonNode *root = json_parser_get_root(parser);
            if (JSON_NODE_HOLDS_OBJECT(root)) {
                JsonObject *object = json_node_get_object(root);
                const gchar *status = json_object_get_string_member_with_default(object, "status", "");
                const gchar *state = json_object_get_string_member_with_default(object, "state", "");
                JsonNode *result_node = json_object_get_member(object, "result");
                JsonObject *result = result_node && JSON_NODE_HOLDS_OBJECT(result_node) ? json_node_get_object(result_node) : NULL;
                if (g_str_equal(state, "failed") || g_str_equal(state, "cancelled")) {
                    JsonNode *problem = result ? json_object_get_member(result, "error") : NULL;
                    failed_event(job, problem && JSON_NODE_HOLDS_OBJECT(problem) ?
                        json_object_get_string_member_with_default(json_node_get_object(problem), "code", "") : "");
                }
                if (g_str_equal(state, "succeeded") && result && unlock_event(job->event)) {
                    JsonNode *payload = json_object_get_member(result, "data");
                    if (payload && JSON_NODE_HOLDS_OBJECT(payload)) receive_offers(job, json_node_get_object(payload));
                }
                finished = g_str_equal(status, "completed") || g_str_equal(status, "failed") ||
                           g_str_equal(status, "cancelled") || g_str_equal(status, "done") ||
                           g_str_equal(state, "succeeded") || g_str_equal(state, "completed") || g_str_equal(state, "failed") ||
                           g_str_equal(state, "cancelled") || g_str_equal(state, "done");
            }
        }
        g_object_unref(parser); g_variant_unref(reply);
    } else {
        g_warning("Could not obtain OctoVault event status for %s.", job->event);
        /* A status timeout does not cancel the job whose ID we already have. */
        finished = !(keep_tracking && (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT) ||
            g_error_matches(error, G_DBUS_ERROR, G_DBUS_ERROR_NO_REPLY) ||
            g_error_matches(error, G_DBUS_ERROR, G_DBUS_ERROR_TIMEOUT) ||
            g_error_matches(error, G_DBUS_ERROR, G_DBUS_ERROR_TIMED_OUT)));
        if (finished) failed_event(job, "SERVICE_UNAVAILABLE");
        g_error_free(error);
    }
    /* Keep known discovery/idle jobs through slow backups: forgetting them can
     * duplicate idle work or lose the only login unlock offer. Logout still
     * has its bounded wait. */
    if (finished || (unlock_event(job->event) && job->desktop_generation != desktop_generation) || ((!keep_tracking || exiting) && g_get_monotonic_time() >= job->deadline)) {
        if (!finished) g_warning("OctoVault desktop event %s is still running; the system guard determines sleep eligibility.", job->event);
        event_job_free(job);
    } else g_timeout_add(keep_tracking ? 1000 : 150, poll_job, job);
}

static gboolean poll_job(gpointer data) {
    EventJob *job = data;
    g_dbus_connection_call(system_bus, SERVICE, OBJECT, INTERFACE, "GetJob",
        g_variant_new("(s)", job->id), G_VARIANT_TYPE("(s)"), G_DBUS_CALL_FLAGS_NONE,
        3000, NULL, poll_finished, job);
    return G_SOURCE_REMOVE;
}

static void event_submitted(GObject *source, GAsyncResult *async, gpointer data) {
    EventJob *job = data;
    GError *error = NULL;
    GVariant *reply = g_dbus_connection_call_finish(G_DBUS_CONNECTION(source), async, &error);
    if (!reply) {
        g_warning("OctoVault event %s was not accepted.", job->event);
        failed_event(job, "SERVICE_UNAVAILABLE");
        g_error_free(error); event_job_free(job); return;
    }
    g_variant_get(reply, "(s)", &job->id);
    g_variant_unref(reply);
    poll_job(job);
}

/* Continue a partially delivered event without allocating another ticket for
 * a window already shown, waiting, or explicitly dismissed. Only the opaque
 * per-observer keys are sent to the daemon. */
static void add_handled_offers(JsonBuilder *builder, const gchar *event) {
    g_autoptr(GHashTable) keys = g_hash_table_new(g_str_hash, g_str_equal);
    GHashTable *sets[] = { pending_unlock_ids, finished_unlock_keys, finished_login_keys };
    guint n = g_str_equal(event, "login") ? G_N_ELEMENTS(sets) : G_N_ELEMENTS(sets) - 1;
    GHashTableIter iter;
    gpointer key;
    for (guint i = 0; i < n; i++) {
        g_hash_table_iter_init(&iter, sets[i]);
        while (g_hash_table_iter_next(&iter, &key, NULL)) if (valid_ref(key)) g_hash_table_add(keys, key);
    }
    if (active_offer && active_offer->generation == desktop_generation && valid_ref(active_offer->key))
        g_hash_table_add(keys, active_offer->key);
    if (!g_hash_table_size(keys)) return;
    json_builder_set_member_name(builder, "offer_skip"); json_builder_begin_array(builder);
    g_hash_table_iter_init(&iter, keys);
    while (g_hash_table_iter_next(&iter, &key, NULL)) json_builder_add_string_value(builder, key);
    json_builder_end_array(builder);
}

static void submit_desktop_event(const gchar *event, const gchar *uuid, guint64 idle,
                                 gboolean release_after, gboolean end_session, gboolean offers_only) {
    if (g_str_equal(event, "login")) pending_login_events++;
    if (g_str_equal(event, "idle")) {
        if (idle_pending) return;
        idle_pending = TRUE;
    }
    JsonBuilder *builder = json_builder_new();
    JsonGenerator *generator = json_generator_new();
    JsonNode *root;
    gchar *document;
    EventJob *job = g_new0(EventJob, 1);
    job->event = g_strdup(event);
    /* A fresh press or reinsertion is independent of an earlier dismissal. */
    job->fresh_trigger = !offers_only && (g_str_equal(event, "shortcut") || g_str_equal(event, "token"));
    job->uuid = g_strdup(uuid);
    job->deadline = g_get_monotonic_time() + 30 * G_TIME_SPAN_SECOND;
    job->release_inhibitor = release_after;
    job->inhibitor_generation = inhibitor_generation;
    job->end_session = end_session;
    job->desktop_generation = desktop_generation;
    json_builder_begin_object(builder);
    json_builder_set_member_name(builder, "op"); json_builder_add_string_value(builder, "event.session");
    json_builder_set_member_name(builder, "offer_nonce"); json_builder_add_string_value(builder, offer_nonce);
    if (offers_only) add_handled_offers(builder, event);
    json_builder_set_member_name(builder, "params"); json_builder_begin_object(builder);
    json_builder_set_member_name(builder, "event"); json_builder_add_string_value(builder, event);
    if (offers_only) {
        json_builder_set_member_name(builder, "offers_only"); json_builder_add_boolean_value(builder, TRUE);
    }
    if (uuid) {
        const char *field = g_str_equal(event, "token") ? "token_id" :
                            g_str_equal(event, "shortcut") ? "shortcut_id" : "drive_uuid";
        json_builder_set_member_name(builder, field);
        json_builder_add_string_value(builder, uuid);
    }
    if (g_str_equal(event, "idle")) {
        json_builder_set_member_name(builder, "idle_seconds"); json_builder_add_int_value(builder, (gint64)idle);
    }
    json_builder_end_object(builder); json_builder_end_object(builder);
    root = json_builder_get_root(builder);
    json_generator_set_root(generator, root);
    document = json_generator_to_data(generator, NULL);
    pending_jobs++;
    g_dbus_connection_call(system_bus, SERVICE, OBJECT, INTERFACE, "Submit",
        g_variant_new("(s)", document), G_VARIANT_TYPE("(s)"), G_DBUS_CALL_FLAGS_NONE,
        5000, NULL, event_submitted, job);
    g_free(document); json_node_free(root); g_object_unref(generator); g_object_unref(builder);
}

static void submit_event(const gchar *event, const gchar *uuid, guint64 idle,
                         gboolean release_after, gboolean end_session) {
    submit_desktop_event(event, uuid, idle, release_after, end_session, FALSE);
}

/* Unlock offers belong to an active, unlocked desktop. Both logind and the
 * screen saver can report a transition; keeping their state avoids racing one
 * signal against the other and showing a prompt over the lock screen. */
static gboolean desktop_ready(void) {
    return session_known && desktop_active && session_state_active && gnome_ready && !screen_check_pending && !preparing_transition &&
           !logind_locked && !screensaver_locked && !exiting;
}

/* GNOME launches a short-lived client. Only the existing desktop observer
 * requests an offer, subject to the same session and vault checks as login. */
#define SESSION_NAME "io.vdm.OctoVault.Session"
#define SESSION_PATH "/io/vdm/OctoVault/Session"

static void shortcut_requested(GDBusConnection *connection, const gchar *sender, const gchar *path,
                               const gchar *interface, const gchar *signal, GVariant *args, gpointer data)
{
    (void)connection; (void)sender; (void)path; (void)interface; (void)signal; (void)data;
    if (!g_variant_is_of_type(args, G_VARIANT_TYPE("(s)")) || shortcut_pending || !ready_for_discovery()) return;
    const gchar *id;
    g_variant_get(args, "(&s)", &id);
    if (!g_uuid_string_is_valid(id)) return;
    shortcut_pending = TRUE;
    submit_event("shortcut", id, 0, FALSE, FALSE);
}

static int request_shortcut(const char *id)
{
    if (!g_uuid_string_is_valid(id)) return 2;
    g_autoptr(GDBusConnection) bus = g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, NULL);
    return bus && g_dbus_connection_emit_signal(bus, SESSION_NAME, SESSION_PATH, SESSION_NAME,
        "Shortcut", g_variant_new("(s)", id), NULL) && g_dbus_connection_flush_sync(bus, NULL, NULL) ? 0 : 1;
}

static void unlock_prompt_finished(GObject *source, GAsyncResult *result, gpointer unused) {
    (void)unused;
    gboolean waited = g_subprocess_wait_finish(G_SUBPROCESS(source), result, NULL);
    gint status = waited && g_subprocess_get_if_exited(G_SUBPROCESS(source)) ? g_subprocess_get_exit_status(G_SUBPROCESS(source)) : -1;
    if (active_offer->generation == desktop_generation && !exiting) {
        if (status == OV_PROMPT_OPENED || status == OV_PROMPT_DISMISSED || status == OV_PROMPT_ACTION_REQUIRED) {
            /* Successful, explicitly dismissed, or a permanent error shown to the user. */
            g_hash_table_add(finished_unlock_keys, g_strdup(active_offer->key));
            /* A relock can interrupt a different vault in the same login
             * batch. Re-listing that batch must respect earlier decisions. */
            g_hash_table_add(finished_login_keys, g_strdup(active_offer->key));
            if (!g_hash_table_size(retry_events)) retry_delay = 1;
        } else {
            /* The service can replace an expired reference. A new discovery
             * also checks whether the vault mounted before a helper crashed. */
            retry_event(active_offer->event, active_offer->uuid, active_offer->generation);
        }
    }
    g_clear_pointer(&active_offer, offer_free);
    g_clear_object(&unlock_prompt);
    launch_pending_unlocks();
    arm_retry();
}

static void launch_pending_unlocks(void) {
    if (!desktop_ready() || unlock_prompt) return;
    GHashTableIter iter;
    gpointer value;
    g_hash_table_iter_init(&iter, pending_unlock_ids);
    if (!g_hash_table_iter_next(&iter, NULL, &value)) return;
    UnlockOffer *offer = value;
    GError *error = NULL;
    unlock_prompt = g_subprocess_new(G_SUBPROCESS_FLAGS_NONE, &error,
        "/usr/libexec/octovault/unlock-prompt", "--offer", offer->ref, NULL);
    if (unlock_prompt) {
        g_hash_table_iter_steal(&iter);
        active_offer = offer;
        g_subprocess_wait_async(unlock_prompt, NULL, unlock_prompt_finished, NULL);
    } else {
        g_warning("Could not display the vault unlock prompt: %s", error->message);
        g_error_free(error);
        retry_event(offer->event, offer->uuid, offer->generation);
        g_hash_table_iter_remove(&iter);
        arm_retry();
        /* Other pending offers retain their place until the next dispatch. */
    }
}

static void invalidate_offers(void) {
    /* Tickets are session-bound. Carry the unfinished login discovery across
     * a temporary lock or sleep, then obtain fresh offers after returning. */
    gboolean carry_login = pending_login_events || g_hash_table_contains(retry_events, "login") ||
        (active_offer && g_str_equal(active_offer->event, "login"));
    GHashTableIter iter;
    gpointer value;
    g_hash_table_iter_init(&iter, pending_unlock_ids);
    while (!carry_login && g_hash_table_iter_next(&iter, NULL, &value))
        carry_login = g_str_equal(((UnlockOffer *)value)->event, "login");
    pending_login_events = 0;
    retry_screen_lock = FALSE;
    desktop_generation++;
    g_hash_table_remove_all(pending_unlock_ids);
    g_hash_table_remove_all(finished_unlock_keys);
    g_hash_table_remove_all(retry_events);
    if (carry_login) g_hash_table_add(retry_events, g_strdup("login"));
    if (retry_source) { g_source_remove(retry_source); retry_source = 0; }
    retry_delay = 1;
    if (unlock_prompt) g_subprocess_force_exit(unlock_prompt);
}

static void desktop_state_changed(void) {
    gboolean locked = logind_locked || screensaver_locked;
    if (!locked) retry_screen_lock = FALSE;
    if (locked && !was_locked && login_offered) {
        invalidate_offers();
        submit_event("screen-lock", NULL, 0, FALSE, FALSE);
    } else if (retry_screen_lock && session_known && !preparing_transition && !exiting) {
        retry_screen_lock = FALSE;
        submit_event("screen-lock", NULL, 0, FALSE, FALSE);
    }
    if (was_locked && !locked && login_offered) unlock_due = TRUE;
    was_locked = locked;
    if (!desktop_ready()) {
        if (unlock_prompt) g_subprocess_force_exit(unlock_prompt);
        return;
    }
    if (!login_offered) {
        login_offered = TRUE;
        submit_event("login", NULL, 0, FALSE, FALSE);
    } else if (unlock_due) submit_event("screen-unlock", NULL, 0, FALSE, FALSE);
    unlock_due = FALSE;
    if (resume_pending) {
        resume_pending = FALSE;
        submit_event("resume", NULL, 0, FALSE, FALSE);
    }
    arm_retry();
    launch_pending_unlocks();
}

static void session_properties(GVariant *properties) {
    gboolean active, locked;
    const gchar *state;
    if (g_variant_lookup(properties, "Active", "b", &active)) {
        if (desktop_active && !active && !was_locked) invalidate_offers();
        desktop_active = active;
    }
    if (g_variant_lookup(properties, "LockedHint", "b", &locked)) logind_locked = locked;
    if (g_variant_lookup(properties, "State", "&s", &state)) session_state_active = g_str_equal(state, "active");
    session_known = TRUE;
    desktop_state_changed();
}

static gboolean refresh_session_state(gpointer data);

static void logind_properties_changed(GDBusConnection *connection, const gchar *sender,
                                     const gchar *path, const gchar *interface,
                                     const gchar *signal, GVariant *parameters, gpointer data) {
    const gchar *changed;
    GVariant *properties, *invalidated;
    (void)connection; (void)sender; (void)interface; (void)signal; (void)data;
    if (!login_session_path || strcmp(path, login_session_path)) return;
    g_variant_get(parameters, "(&s@a{sv}@as)", &changed, &properties, &invalidated);
    if (!strcmp(changed, "org.freedesktop.login1.Session")) {
        GVariantIter iter;
        const gchar *name;
        gboolean reread = FALSE;
        g_variant_iter_init(&iter, invalidated);
        while (g_variant_iter_next(&iter, "&s", &name))
            if (!strcmp(name, "Active") || !strcmp(name, "LockedHint") || !strcmp(name, "State")) reread = TRUE;
        if (reread) refresh_session_state(NULL);
        else session_properties(properties);
    }
    g_variant_unref(properties); g_variant_unref(invalidated);
}

static gchar *primary_display_path(GVariant *properties) {
    guint32 uid;
    if (!g_variant_lookup(properties, "UID", "u", &uid) || uid != (guint32)getuid()) return NULL;
    GVariant *display = g_variant_lookup_value(properties, "Display", G_VARIANT_TYPE("(so)"));
    if (!display) return NULL;
    const gchar *id, *path;
    g_variant_get(display, "(&s&o)", &id, &path);
    gchar *result = *id && g_str_has_prefix(path, "/org/freedesktop/login1/session/") ? g_strdup(path) : NULL;
    g_variant_unref(display);
    return result;
}

static gboolean graphical_session_properties(GVariant *properties) {
    guint32 uid;
    const gchar *user_path, *type, *class;
    return g_variant_lookup(properties, "User", "(u&o)", &uid, &user_path) &&
        uid == (guint32)getuid() &&
        g_variant_lookup(properties, "Type", "&s", &type) &&
        (g_str_equal(type, "wayland") || g_str_equal(type, "x11")) &&
        g_variant_lookup(properties, "Class", "&s", &class) &&
        (g_str_equal(class, "user") || g_str_has_prefix(class, "user-"));
}

static gboolean refresh_graphical_session(void) {
    if (!login_session_path) return FALSE;
    GVariant *reply = g_dbus_connection_call_sync(system_bus, "org.freedesktop.login1", login_session_path,
        "org.freedesktop.DBus.Properties", "GetAll", g_variant_new("(s)", "org.freedesktop.login1.Session"),
        G_VARIANT_TYPE("(a{sv})"), G_DBUS_CALL_FLAGS_NONE, 1500, NULL, NULL);
    if (reply) {
        GVariant *properties;
        g_variant_get(reply, "(@a{sv})", &properties);
        gboolean graphical = graphical_session_properties(properties);
        if (graphical) {
            if (g_strcmp0(bound_graphical_path, login_session_path)) {
                if (bound_graphical_path) {
                    invalidate_offers();
                    g_hash_table_remove_all(retry_events);
                    g_hash_table_remove_all(finished_login_keys);
                    login_offered = was_locked = unlock_due = resume_pending = FALSE;
                }
                g_free(bound_graphical_path);
                bound_graphical_path = g_strdup(login_session_path);
            }
            session_properties(properties);
        }
        g_variant_unref(properties); g_variant_unref(reply);
        if (graphical) return TRUE;
    }
    /* A logind restart or query timeout does not establish that the person
     * locked their screen. Pause while resolving identity again, retaining
     * the current delivery and dismissal state until its session is known. */
    if (unlock_prompt) g_subprocess_force_exit(unlock_prompt);
    session_known = desktop_active = session_state_active = FALSE;
    logind_locked = TRUE;
    g_clear_pointer(&login_session_path, g_free);
    return FALSE;
}

/* GNOME announces the running phase after its desktop components start.
 * Subscribe before querying to cover observers started either side of it.
 * logind remains authoritative for the active user and screen lock. */
static void query_gnome_phase(void) {
    if (!gnome_owner || gnome_ready) return;
    GError *error = NULL;
    GVariant *reply = g_dbus_connection_call_sync(session_bus, gnome_owner, "/org/gnome/SessionManager",
        "org.gnome.SessionManager", "IsSessionRunning", NULL, G_VARIANT_TYPE("(b)"),
        G_DBUS_CALL_FLAGS_NO_AUTO_START, 1500, NULL, &error);
    if (reply) { g_variant_get(reply, "(b)", &gnome_ready); g_variant_unref(reply); }
    else if (g_error_matches(error, G_DBUS_ERROR, G_DBUS_ERROR_UNKNOWN_METHOD)) gnome_ready = TRUE;
    g_clear_error(&error);
}

static void refresh_screen_lock(void);

static void gnome_running(GDBusConnection *bus, const gchar *sender, const gchar *path,
    const gchar *interface, const gchar *signal, GVariant *args, gpointer data) {
    (void)bus; (void)path; (void)interface; (void)signal; (void)args; (void)data;
    if (g_strcmp0(sender, gnome_owner)) return;
    gnome_ready = TRUE;
    screen_check_pending = TRUE;
    refresh_screen_lock();
    if (!session_known) refresh_session_state(NULL);
    else desktop_state_changed();
}

static void gnome_appeared(GDBusConnection *bus, const gchar *name, const gchar *owner, gpointer data) {
    (void)bus; (void)name; (void)data;
    g_free(gnome_owner); gnome_owner = g_strdup(owner);
    gnome_ready = FALSE;
    query_gnome_phase();
    if (gnome_ready) refresh_screen_lock();
    desktop_state_changed();
}

static void gnome_vanished(GDBusConnection *bus, const gchar *name, gpointer data) {
    (void)bus; (void)name; (void)data;
    g_clear_pointer(&gnome_owner, g_free);
    gnome_ready = !gnome_expected;
    desktop_state_changed();
}

static void refresh_screen_lock(void) {
    GError *error = NULL;
    GVariant *reply = g_dbus_connection_call_sync(session_bus, "org.gnome.ScreenSaver", "/org/gnome/ScreenSaver",
        "org.gnome.ScreenSaver", "GetActive", NULL, G_VARIANT_TYPE("(b)"),
        G_DBUS_CALL_FLAGS_NO_AUTO_START, 1500, NULL, &error);
    if (reply) {
        g_variant_get(reply, "(b)", &screensaver_locked);
        g_variant_unref(reply);
        screen_check_pending = FALSE;
    } else {
        /* A desktop without GNOME's screensaver uses logind. For a screen
         * service that is temporarily busy, wait for its state or signal. */
        screen_check_pending = !(g_error_matches(error, G_DBUS_ERROR, G_DBUS_ERROR_SERVICE_UNKNOWN) ||
                                 g_error_matches(error, G_DBUS_ERROR, G_DBUS_ERROR_NAME_HAS_NO_OWNER) ||
                                 g_error_matches(error, G_DBUS_ERROR, G_DBUS_ERROR_UNKNOWN_INTERFACE) ||
                                 g_error_matches(error, G_DBUS_ERROR, G_DBUS_ERROR_UNKNOWN_OBJECT) ||
                                 g_error_matches(error, G_DBUS_ERROR, G_DBUS_ERROR_UNKNOWN_METHOD));
        if (!screen_check_pending) screensaver_locked = FALSE;
    }
    g_clear_error(&error);
}

static gboolean refresh_session_state(gpointer data) {
    GVariant *reply;
    (void)data;
    if (exiting) return G_SOURCE_REMOVE;
    query_gnome_phase();
    if (screen_check_pending) refresh_screen_lock();
    if (!login_session_path) {
        reply = g_dbus_connection_call_sync(system_bus, "org.freedesktop.login1", "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager", "GetSessionByPID", g_variant_new("(u)", (guint32)getpid()),
            G_VARIANT_TYPE("(o)"), G_DBUS_CALL_FLAGS_NONE, 1500, NULL, NULL);
        if (reply) { g_variant_get(reply, "(o)", &login_session_path); g_variant_unref(reply); }
    }
    if (refresh_graphical_session()) return G_SOURCE_CONTINUE;
    if (!login_session_path) {
        /* XDG autostart is often launched by the systemd user manager rather
         * than inside a graphical session. Newer logind also registers the
         * manager itself as a session, so a successful PID lookup is not
         * sufficient. Follow that user's primary graphical display. */
        reply = g_dbus_connection_call_sync(system_bus, "org.freedesktop.login1", "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager", "GetUserByPID", g_variant_new("(u)", (guint32)getpid()),
            G_VARIANT_TYPE("(o)"), G_DBUS_CALL_FLAGS_NONE, 1500, NULL, NULL);
        if (reply) {
            gchar *path;
            g_variant_get(reply, "(o)", &path); g_variant_unref(reply);
            g_free(display_user_path); display_user_path = g_strdup(path);
            reply = g_dbus_connection_call_sync(system_bus, "org.freedesktop.login1", path,
                "org.freedesktop.DBus.Properties", "GetAll", g_variant_new("(s)", "org.freedesktop.login1.User"),
                G_VARIANT_TYPE("(a{sv})"), G_DBUS_CALL_FLAGS_NONE, 1500, NULL, NULL);
            g_free(path);
            if (reply) {
                GVariant *properties;
                g_variant_get(reply, "(@a{sv})", &properties);
                login_session_path = primary_display_path(properties);
                g_variant_unref(properties); g_variant_unref(reply);
            }
        }
    }
    refresh_graphical_session();
    return G_SOURCE_CONTINUE;
}

/* systemd can start the observer outside the graphical session. A newly
 * registered primary display wakes discovery immediately in that case. */
static void display_changed(GDBusConnection *bus, const gchar *sender, const gchar *path, const gchar *interface,
                            const gchar *signal, GVariant *args, gpointer data) {
    (void)bus; (void)sender; (void)interface; (void)signal; (void)data;
    if (!display_user_path || strcmp(path, display_user_path)) return;
    const gchar *changed;
    g_autoptr(GVariant) props = NULL, missing = NULL;
    g_variant_get(args, "(&s@a{sv}@as)", &changed, &props, &missing);
    const gchar *id, *next;
    gboolean refresh = g_variant_lookup(props, "Display", "(&s&o)", &id, &next) && g_strcmp0(next, login_session_path);
    GVariantIter iter;
    const gchar *name;
    g_variant_iter_init(&iter, missing);
    while (g_variant_iter_next(&iter, "&s", &name)) if (!strcmp(name, "Display")) refresh = TRUE;
    if (refresh && !strcmp(changed, "org.freedesktop.login1.User")) {
        g_clear_pointer(&login_session_path, g_free);
        refresh_session_state(NULL);
    }
}

static void login_signal(GDBusConnection *connection, const gchar *sender, const gchar *path,
                         const gchar *interface, const gchar *signal, GVariant *parameters,
                         gpointer user_data) {
    gboolean preparing;
    (void)connection; (void)sender; (void)path; (void)interface; (void)user_data;
    g_variant_get(parameters, "(b)", &preparing);
    preparing_transition = preparing;
    if (preparing) {
        invalidate_offers();
        submit_event(g_str_equal(signal, "PrepareForSleep") ? "sleep" : "shutdown", NULL, 0, TRUE, FALSE);
    }
    else {
        /* The previous transition may finish after resume. Give the next
         * inhibitor a distinct generation so stale job completion cannot close it. */
        release_inhibitor();
        acquire_inhibitor();
        if (g_str_equal(signal, "PrepareForSleep")) {
            resume_pending = TRUE;
            screen_check_pending = TRUE;
            refresh_session_state(NULL);
        }
    }
}

static void lock_signal(GDBusConnection *connection, const gchar *sender, const gchar *path,
                        const gchar *interface, const gchar *signal, GVariant *parameters,
                        gpointer user_data) {
    gboolean active;
    (void)connection; (void)sender; (void)path; (void)interface; (void)signal; (void)user_data;
    g_variant_get(parameters, "(b)", &active);
    screensaver_locked = active;
    screen_check_pending = FALSE;
    desktop_state_changed();
}

static void mount_added(GVolumeMonitor *monitor, GMount *mount, gpointer user_data) {
    gchar *uuid = g_mount_get_uuid(mount);
    GVolume *volume;
    (void)monitor; (void)user_data;
    if (!uuid && (volume = g_mount_get_volume(mount))) {
        uuid = g_volume_get_identifier(volume, G_VOLUME_IDENTIFIER_KIND_UUID);
        g_object_unref(volume);
    }
    if (uuid && *uuid) submit_event("drive", uuid, 0, FALSE, FALSE);
    g_free(uuid);
}

static gboolean idle_tick(gpointer data) {
    GVariant *reply;
    guint64 milliseconds = 0;
    (void)data;
    if (exiting) return G_SOURCE_REMOVE;
    reply = g_dbus_connection_call_sync(session_bus, "org.gnome.Mutter.IdleMonitor",
        "/org/gnome/Mutter/IdleMonitor/Core", "org.gnome.Mutter.IdleMonitor", "GetIdletime",
        NULL, G_VARIANT_TYPE("(t)"), G_DBUS_CALL_FLAGS_NONE, 1500, NULL, NULL);
    if (reply) {
        g_variant_get(reply, "(t)", &milliseconds); g_variant_unref(reply);
        submit_event("idle", NULL, milliseconds / 1000, FALSE, FALSE);
    }
    return G_SOURCE_CONTINUE;
}

/* Keep the previous set on a failed scan. Order changes are not insertions. */
static void card_scan(const gchar *output) {
    g_autoptr(JsonParser) parser = json_parser_new();
    if (!json_parser_load_from_data(parser, output, -1, NULL)) return;
    JsonNode *root = json_parser_get_root(parser);
    if (!root || !JSON_NODE_HOLDS_ARRAY(root)) return;
    JsonArray *devices = json_node_get_array(root);
    g_autoptr(GHashTable) current = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    for (guint i = 0; i < json_array_get_length(devices); i++) {
        JsonNode *item = json_array_get_element(devices, i);
        if (!JSON_NODE_HOLDS_OBJECT(item)) return;
        const gchar *id = json_object_get_string_member_with_default(json_node_get_object(item), "id", "");
        if (!g_regex_match_simple("^(pgp-[0-9A-F]{32}|usb-[0-9a-f]{64})\\z", id, 0, 0)) return;
        g_hash_table_add(current, g_strdup(id));
    }
    GHashTableIter iter;
    gpointer id;
    g_hash_table_iter_init(&iter, current);
    while (g_hash_table_iter_next(&iter, &id, NULL)) {
        if (!card_identities || !g_hash_table_contains(card_identities, id))
            submit_event("token", id, 0, FALSE, FALSE);
    }
    g_clear_pointer(&card_identities, g_hash_table_unref);
    card_identities = g_steal_pointer(&current);
}

static void card_finished(GObject *source, GAsyncResult *async, gpointer data) {
    g_autofree gchar *output = NULL;
    (void)data;
    if (card_timeout_id) { g_source_remove(card_timeout_id); card_timeout_id = 0; }
    if (g_subprocess_communicate_utf8_finish(G_SUBPROCESS(source), async, &output, NULL, NULL) &&
        g_subprocess_get_successful(G_SUBPROCESS(source)) && output && !exiting)
        card_scan(output);
    card_pending = FALSE; g_object_unref(source);
}

static gboolean card_timeout(gpointer data) {
    card_timeout_id = 0;
    g_subprocess_force_exit(G_SUBPROCESS(data));
    return G_SOURCE_REMOVE;
}

static gboolean card_tick(gpointer data) {
    GSubprocess *process;
    (void)data;
    if (exiting) return G_SOURCE_REMOVE;
    if (card_pending) return G_SOURCE_CONTINUE;
    process = g_subprocess_new(G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_SILENCE,
        NULL, "/usr/libexec/octovault/key-devices", NULL);
    if (process) {
        card_pending = TRUE;
        card_timeout_id = g_timeout_add_seconds_full(G_PRIORITY_DEFAULT, 6, card_timeout,
                                                     g_object_ref(process), g_object_unref);
        g_subprocess_communicate_utf8_async(process, NULL, NULL, card_finished, NULL);
    }
    return G_SOURCE_CONTINUE;
}

static gboolean terminate_agent(gpointer data) {
    (void)data;
    if (!exiting) {
        exiting = TRUE;
        submit_event("logout", NULL, 0, TRUE, FALSE);
    }
    return G_SOURCE_REMOVE;
}

static void session_signal(GDBusConnection *connection, const gchar *sender, const gchar *path,
                           const gchar *interface, const gchar *signal, GVariant *parameters,
                           gpointer user_data) {
    (void)connection; (void)sender; (void)path; (void)interface; (void)parameters; (void)user_data;
    if (g_str_equal(signal, "QueryEndSession")) end_session_response();
    else if (g_str_equal(signal, "EndSession")) {
        exiting = TRUE;
        submit_event("logout", NULL, 0, TRUE, TRUE);
    } else if (g_str_equal(signal, "Stop")) terminate_agent(NULL);
}

int main(int argc, char **argv) {
    GError *error = NULL;
    GVariant *reply;
    GList *mounts;
    if (argc == 3 && !strcmp(argv[1], "--shortcut")) return request_shortcut(argv[2]);
    if (argc != 1) return 2;
    system_bus = g_bus_get_sync(G_BUS_TYPE_SYSTEM, NULL, &error);
    if (!system_bus) { g_printerr("OctoVault: %s\n", error->message); g_error_free(error); return 1; }
    session_bus = g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, &error);
    if (!session_bus) { g_printerr("OctoVault: %s\n", error->message); g_error_free(error); g_object_unref(system_bus); return 1; }
    /* One agent per desktop user, including when launched again from a terminal. */
    reply = g_dbus_connection_call_sync(session_bus, "org.freedesktop.DBus", "/org/freedesktop/DBus",
        "org.freedesktop.DBus", "RequestName", g_variant_new("(su)", "io.vdm.OctoVault.Session", 4u),
        G_VARIANT_TYPE("(u)"), G_DBUS_CALL_FLAGS_NONE, 3000, NULL, &error);
    if (!reply) { g_printerr("OctoVault: %s\n", error->message); g_error_free(error); return 1; }
    guint name_result; g_variant_get(reply, "(u)", &name_result); g_variant_unref(reply);
    if (name_result != 1) return 0;
    loop = g_main_loop_new(NULL, FALSE);
    gchar *nonce = g_uuid_string_random();
    guint pos = 0;
    for (const gchar *c = nonce; *c; c++) if (*c != '-') offer_nonce[pos++] = *c;
    g_free(nonce);
    pending_unlock_ids = g_hash_table_new_full(g_str_hash, g_str_equal, NULL, offer_free);
    finished_unlock_keys = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    finished_login_keys = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    retry_events = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    g_dbus_connection_signal_subscribe(system_bus, "org.freedesktop.login1", "org.freedesktop.DBus.Properties",
        "PropertiesChanged", NULL, "org.freedesktop.login1.Session", G_DBUS_SIGNAL_FLAGS_NONE,
        logind_properties_changed, NULL, NULL);
    g_dbus_connection_signal_subscribe(system_bus, "org.freedesktop.login1", "org.freedesktop.DBus.Properties",
        "PropertiesChanged", NULL, "org.freedesktop.login1.User", G_DBUS_SIGNAL_FLAGS_NONE, display_changed, NULL, NULL);
    g_dbus_connection_signal_subscribe(system_bus, "org.freedesktop.login1", "org.freedesktop.login1.Manager",
        "PrepareForSleep", "/org/freedesktop/login1", NULL, G_DBUS_SIGNAL_FLAGS_NONE, login_signal, NULL, NULL);
    g_dbus_connection_signal_subscribe(system_bus, "org.freedesktop.login1", "org.freedesktop.login1.Manager",
        "PrepareForShutdown", "/org/freedesktop/login1", NULL, G_DBUS_SIGNAL_FLAGS_NONE, login_signal, NULL, NULL);
    g_dbus_connection_signal_subscribe(session_bus, NULL, SESSION_NAME, "Shortcut", SESSION_PATH, NULL,
        G_DBUS_SIGNAL_FLAGS_NONE, shortcut_requested, NULL, NULL);
    g_dbus_connection_signal_subscribe(session_bus, "org.gnome.ScreenSaver", "org.gnome.ScreenSaver",
        "ActiveChanged", "/org/gnome/ScreenSaver", NULL, G_DBUS_SIGNAL_FLAGS_NONE, lock_signal, NULL, NULL);
    const gchar *desktop = g_getenv("XDG_CURRENT_DESKTOP");
    gchar **desktops = g_strsplit(desktop ? desktop : "", ":", -1);
    for (guint i = 0; desktops[i]; i++)
        if (!g_ascii_strcasecmp(desktops[i], "GNOME")) gnome_expected = TRUE;
    g_strfreev(desktops);
    /* Wait for the first name-watch result even on other desktops. If no
     * GNOME manager exists there, the verified graphical login is sufficient. */
    gnome_ready = FALSE;
    g_dbus_connection_signal_subscribe(session_bus, "org.gnome.SessionManager", "org.gnome.SessionManager",
        "SessionRunning", "/org/gnome/SessionManager", NULL, G_DBUS_SIGNAL_FLAGS_NONE, gnome_running, NULL, NULL);
    guint gnome_watch = g_bus_watch_name_on_connection(session_bus, "org.gnome.SessionManager",
        G_BUS_NAME_WATCHER_FLAGS_NONE, gnome_appeared, gnome_vanished, NULL, NULL);
    screen_check_pending = TRUE;
    reply = g_dbus_connection_call_sync(session_bus, "org.gnome.SessionManager", "/org/gnome/SessionManager",
        "org.gnome.SessionManager", "RegisterClient", g_variant_new("(ss)", "io.vdm.OctoVault.Session", ""),
        G_VARIANT_TYPE("(o)"), G_DBUS_CALL_FLAGS_NONE, 3000, NULL, NULL);
    if (reply) {
        g_variant_get(reply, "(o)", &session_client); g_variant_unref(reply);
        g_dbus_connection_signal_subscribe(session_bus, "org.gnome.SessionManager", "org.gnome.SessionManager.ClientPrivate",
            NULL, session_client, NULL, G_DBUS_SIGNAL_FLAGS_NONE, session_signal, NULL, NULL);
    }
    g_unix_signal_add(SIGTERM, terminate_agent, NULL);
    g_unix_signal_add(SIGINT, terminate_agent, NULL);
    acquire_inhibitor();
    volumes = g_volume_monitor_get();
    g_signal_connect(volumes, "mount-added", G_CALLBACK(mount_added), NULL);
    refresh_session_state(NULL);
    g_timeout_add_seconds(5, refresh_session_state, NULL);
    mounts = g_volume_monitor_get_mounts(volumes);
    for (GList *item = mounts; item; item = item->next) mount_added(volumes, G_MOUNT(item->data), NULL);
    g_list_free_full(mounts, g_object_unref);
    idle_tick(NULL); card_tick(NULL);
    g_timeout_add_seconds(30, idle_tick, NULL);
    g_timeout_add_seconds(15, card_tick, NULL);
    g_main_loop_run(loop);
    release_inhibitor();
    g_bus_unwatch_name(gnome_watch); g_free(gnome_owner);
    if (retry_source) g_source_remove(retry_source);
    g_clear_pointer(&card_identities, g_hash_table_unref);
    g_free(session_client); g_free(login_session_path); g_free(bound_graphical_path); g_free(display_user_path);
    if (unlock_prompt) g_subprocess_force_exit(unlock_prompt);
    g_clear_object(&unlock_prompt);
    g_clear_pointer(&active_offer, offer_free);
    g_hash_table_unref(pending_unlock_ids); g_hash_table_unref(finished_unlock_keys); g_hash_table_unref(finished_login_keys); g_hash_table_unref(retry_events);
    g_object_unref(volumes); g_object_unref(session_bus); g_object_unref(system_bus);
    g_main_loop_unref(loop);
    return 0;
}
