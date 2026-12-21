/* SPDX-License-Identifier: Apache-2.0 */
/* Included by access.c. All calls run on the daemon's main context. */
#include "app-key.h"
#include "security-policy.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#define APP_FACTOR_LIFETIME (180 * G_USEC_PER_SEC)
#define APP_FACTOR_PENDING_MAX 128
#define APP_PIN_N ((guint64)1 << 15)
#define APP_PIN_BYTES 32
#define APP_PIN_KDF "scrypt-32768-8-3-v1"

/* Clear each mutable JSON-GLib string before releasing a parsed request. */
static void app_factor_wipe_params(JsonObject *params)
{
    const gchar *const fields[] = {"pin", "old_pin", "new_pin", "recovery_code", "new_recovery_code", NULL};
    for (guint i = 0; fields[i]; i++) {
        const gchar *value = app_key_string(params, fields[i]);
        if (value) OPENSSL_cleanse((gpointer)value, strlen(value));
    }
}

enum { APP_NEED_PIN = 1, APP_NEED_KEY = 2 };

static guint app_factor_bits(const gchar *mode)
{
    return (ov_mode_pin(mode) ? APP_NEED_PIN : 0) | (ov_mode_key(mode) ? APP_NEED_KEY : 0);
}

/* A configuration request may require different factors from the login.
 * Preserve the historical wire names when the sets coincide. */
static const gchar *app_factor_prompt_mode(guint bits, const gchar *preferred)
{
    if (bits == app_factor_bits(preferred)) return preferred;
    if (bits == (APP_NEED_PIN | APP_NEED_KEY)) return "pin-key";
    if (bits == APP_NEED_PIN) return "pin-only";
    if (bits == APP_NEED_KEY) return "key-only";
    return "none";
}

static gboolean app_factor_pin_valid(const gchar *pin)
{
    if (!pin) return FALSE;
    gsize length = strlen(pin);
    return length >= 6 && length <= 12 && strspn(pin, "0123456789") == length;
}

static gboolean app_factor_pin_hash(const gchar *pin, const guchar *salt, guchar out[APP_PIN_BYTES])
{
    return app_factor_pin_valid(pin) &&
        EVP_PBE_scrypt(pin, strlen(pin), salt, 16, APP_PIN_N, 8, 3, 64 * 1024 * 1024, out, APP_PIN_BYTES) == 1;
}

static gboolean app_factor_decode_valid(JsonObject *profile, const char *name, gsize min, gsize max)
{
    g_autoptr(GBytes) bytes = app_key_decode(app_key_string(profile, name), min, max);
    return bytes != NULL;
}

static JsonObject *app_factor_profile(JsonObject *store, guint32 uid)
{
    g_autofree gchar *account = g_strdup_printf("%u", uid);
    return app_key_object(app_key_object(store, "app_profiles"), account);
}

static JsonObject *app_factor_actions(JsonObject *store, guint32 uid)
{
    return app_key_object(app_factor_profile(store, uid), "actions");
}

static gboolean app_factor_valid_actions(JsonObject *actions)
{
    if (!actions) return FALSE;
    JsonObjectIter iter;
    const gchar *action;
    JsonNode *value;
    json_object_iter_init(&iter, actions);
    while (json_object_iter_next(&iter, &action, &value)) {
        const gchar *mode = app_key_string(actions, action);
        if (!ov_action_valid(action) || !mode || (strcmp(mode, "inherit") && !ov_mode_valid(mode))) return FALSE;
    }
    return TRUE;
}

static const gchar *app_factor_resolve(const gchar *login, JsonObject *actions, const gchar *action)
{
    const gchar *mode = app_key_string(actions, action);
    return mode && strcmp(mode, "inherit") ? mode : login;
}

static guint app_factor_required(const gchar *login, JsonObject *actions)
{
    guint bits = app_factor_bits(login);
    for (guint i = 0; ov_action_ids[i]; i++)
        bits |= app_factor_bits(app_factor_resolve(login, actions, ov_action_ids[i]));
    return bits;
}

/* Match the UID to the actual local account, including the root account. */
static gchar *app_factor_account(guint32 uid)
{
    FILE *file = fopen(OV_ACCESS_PASSWD_PATH, "re");
    if (!file) return NULL;
    gchar *name = NULL;
    struct passwd *account;
    while ((account = fgetpwent(file))) {
        if (account->pw_uid == uid && access_store_name(account->pw_name)) {
            name = g_strdup(account->pw_name);
            break;
        }
    }
    fclose(file);
    return name;
}

/* Old installations have no application profiles. Malformed profiles fail closed. */
static const gchar *app_factor_mode(JsonObject *store, guint32 uid)
{
    if (!store) return NULL;
    if (!json_object_has_member(store, "app_profiles")) return "admin";
    JsonObject *profiles = app_key_object(store, "app_profiles");
    if (!profiles) return NULL;
    g_autofree gchar *account = g_strdup_printf("%u", uid);
    if (!json_object_has_member(profiles, account)) return "admin";
    JsonObject *profile = app_key_object(profiles, account);
    const gchar *mode = app_key_string(profile, "mode");
    g_autofree gchar *name = app_factor_account(uid);
    if (!name || g_strcmp0(name, app_key_string(profile, "user")) || !mode || !ov_mode_valid(mode)) return NULL;
    JsonObject *actions = app_key_object(profile, "actions");
    if (json_object_has_member(profile, "actions") && !app_factor_valid_actions(actions)) return NULL;
    guint needed = app_factor_required(mode, actions);
    if (!needed) return mode;
    if (!app_factor_decode_valid(profile, "recovery_hash", 32, 32)) return NULL;
    if (needed & APP_NEED_PIN) {
        if (g_strcmp0(app_key_string(profile, "kdf"), APP_PIN_KDF) ||
            !app_factor_decode_valid(profile, "salt", 16, 16) ||
            !app_factor_decode_valid(profile, "verifier", APP_PIN_BYTES, APP_PIN_BYTES)) return NULL;
    }
    if ((needed & APP_NEED_KEY) && (!app_factor_decode_valid(profile, "credential", 1, 1024) ||
                                    !app_factor_decode_valid(profile, "public_key", 64, 64))) return NULL;
    return mode;
}

static const gchar *app_factor_action_mode(JsonObject *store, guint32 uid, const gchar *action)
{
    const gchar *login = app_factor_mode(store, uid);
    if (!login || !action || !ov_action_valid(action)) return NULL;
    return app_factor_resolve(login, app_factor_actions(store, uid), action);
}

/* Only the public rule choices leave the service. */
static void app_factor_status(JsonObject *data, JsonObject *store, guint32 uid)
{
    const gchar *login = app_factor_mode(store, uid);
    JsonObject *actions = login ? app_factor_actions(store, uid) : NULL;
    guint needed = login ? app_factor_required(login, actions) : 0;
    json_object_set_boolean_member(data, "has_pin", (needed & APP_NEED_PIN) != 0);
    json_object_set_boolean_member(data, "has_key", (needed & APP_NEED_KEY) != 0);
    json_object_set_object_member(data, "actions", actions ? json_object_ref(actions) : json_object_new());
}

/* Fixed-size rate state lives in a separate private file: ordinary attempts must
 * not modify the access policy revision. A torn/unsafe record fails closed. */
#ifndef OV_APP_RATE_NOW
#define OV_APP_RATE_NOW() g_get_real_time()
#endif
typedef struct { guint64 failures, next_usec; } AppFactorRate;

static int app_factor_open_rate(guint32 uid, AppFactorRate *rate, GError **error)
{
    gboolean missing;
    int directory = access_store_directory(TRUE, &missing, error);
    if (directory < 0) return -1;
    gchar name[64];
    g_snprintf(name, sizeof(name), "app-attempts-%u", uid);
    int fd = openat(directory, name, O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_RDWR, 0600);
    gboolean fresh = fd >= 0;
    if (!fresh && errno == EEXIST)
        fd = openat(directory, name, O_NOFOLLOW | O_CLOEXEC | O_RDWR | O_NONBLOCK);
    struct stat st;
    guint64 encoded[2] = {0, 0};
    gboolean valid = fd >= 0 && !fstat(fd, &st) && access_store_secure_file(&st);
    if (valid && fresh) valid = pwrite(fd, encoded, sizeof(encoded), 0) == (ssize_t)sizeof(encoded) && !fsync(fd) && !fsync(directory);
    else if (valid) valid = st.st_size == (off_t)sizeof(encoded) && pread(fd, encoded, sizeof(encoded), 0) == (ssize_t)sizeof(encoded);
    close(directory);
    rate->failures = GUINT64_FROM_BE(encoded[0]); rate->next_usec = GUINT64_FROM_BE(encoded[1]);
    if (valid && rate->failures <= 32 && rate->next_usec <= G_MAXINT64) return fd;
    if (fd >= 0) close(fd);
    access_store_error(error, "The application authentication attempt counter is unavailable.");
    return -1;
}

static gboolean app_factor_write_rate(int fd, const AppFactorRate *rate, GError **error)
{
    guint64 encoded[] = { GUINT64_TO_BE(rate->failures), GUINT64_TO_BE(rate->next_usec) };
    if (pwrite(fd, encoded, sizeof(encoded), 0) == (ssize_t)sizeof(encoded) && !fsync(fd)) return TRUE;
    access_store_error(error, "The application authentication attempt counter could not be saved.");
    return FALSE;
}

static gboolean app_factor_recovery_hash(const gchar *text, guchar out[32])
{
    if (!text || strlen(text) > 64) return FALSE;
    char normalized[33] = {0};
    gsize n = 0;
    gboolean ok = FALSE;
    for (const gchar *p = text; *p; p++) {
        if (*p == '-' || *p == ' ') continue;
        if (n >= 32 || !g_ascii_isxdigit(*p)) goto done;
        normalized[n++] = g_ascii_toupper(*p);
    }
    unsigned int length = 0;
    ok = n == 32 && EVP_Digest(normalized, n, out, &length, EVP_sha256(), NULL) == 1 && length == 32;
done:
    OPENSSL_cleanse(normalized, sizeof(normalized));
    return ok;
}

typedef struct {
    guint32 uid;
    guint duration;
    guint64 policy_revision, sender_revision, session_revision, display_revision;
    gint64 expires;
    gchar *scope, *mode, *target, *session_path, *display_path;
    gchar *nonce, *new_nonce, *profile_fingerprint;
    gchar *action, *binding;
    JsonObject *actions;
    guint reuse, enroll;
} AppChallenge;

static GHashTable *app_challenges;

static void app_factor_challenge_free(gpointer data)
{
    AppChallenge *c = data;
    if (!c) return;
    g_free(c->scope); g_free(c->mode); g_free(c->target); g_free(c->session_path); g_free(c->display_path);
    g_free(c->action); g_free(c->binding);
    g_clear_pointer(&c->actions, json_object_unref);
    g_free(c->nonce); g_free(c->new_nonce); g_free(c->profile_fingerprint); g_free(c);
}

static gchar *app_factor_fingerprint(JsonObject *store, guint32 uid)
{
    JsonObject *record = app_factor_profile(store, uid);
    if (!record) return g_strdup("default");
    g_autoptr(JsonNode) node = json_node_new(JSON_NODE_OBJECT);
    json_node_set_object(node, record);
    g_autofree gchar *data = json_to_string(node, FALSE);
    return g_compute_checksum_for_string(G_CHECKSUM_SHA256, data, -1);
}

static gboolean app_factor_has_challenge(const gchar *sender)
{
    return app_challenges && sender && g_hash_table_contains(app_challenges, sender);
}

static void app_factor_revoke_sender(const gchar *sender)
{
    if (app_challenges && sender) g_hash_table_remove(app_challenges, sender);
}

static void app_factor_revoke_all(void)
{
    if (!app_challenges) return;
    GHashTableIter iter;
    gpointer sender;
    g_hash_table_iter_init(&iter, app_challenges);
    while (g_hash_table_iter_next(&iter, &sender, NULL)) {
        /* The service separately notifies and revokes existing leases. */
        if (!access_leases || !g_hash_table_contains(access_leases, sender)) access_notify_revoked(sender);
    }
    g_clear_pointer(&app_challenges, g_hash_table_unref);
}

static void app_factor_revoke_session(const gchar *path)
{
    if (!app_challenges || !path) return;
    GHashTableIter iter;
    gpointer sender, value;
    g_hash_table_iter_init(&iter, app_challenges);
    while (g_hash_table_iter_next(&iter, &sender, &value)) {
        AppChallenge *c = value;
        if (g_strcmp0(c->session_path, path) && g_strcmp0(c->display_path, path)) continue;
        AccessLease *lease = access_leases ? g_hash_table_lookup(access_leases, sender) : NULL;
        if (!lease || (g_strcmp0(lease->session_path, path) && g_strcmp0(lease->display_user_path, path)))
            access_notify_revoked(sender);
        g_hash_table_iter_remove(&iter);
    }
}

static gchar *app_factor_nonce(void)
{
    guchar nonce[OV_APP_CHALLENGE_BYTES];
    return RAND_bytes(nonce, sizeof(nonce)) == 1 ? g_base64_encode(nonce, sizeof(nonce)) : NULL;
}

static JsonNode *app_factor_issue(Pending *p, JsonObject *store, AppChallenge *c)
{
    if (!p->sender || !p->session_path) {
        app_factor_challenge_free(c);
        return failure("AUTH_DENIED", "The application access settings or login session are unavailable.");
    }
    if (!app_challenges) app_challenges = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, app_factor_challenge_free);
    gint64 now = g_get_monotonic_time();
    GHashTableIter iter;
    gpointer value;
    g_hash_table_iter_init(&iter, app_challenges);
    while (g_hash_table_iter_next(&iter, NULL, &value)) {
        if (((AppChallenge *)value)->expires <= now) g_hash_table_iter_remove(&iter);
    }
    /* Replacing an earlier prompt is intentional; a revocation signal here
     * would dismiss the new prompt delivered to this same peer. */
    g_hash_table_remove(app_challenges, p->sender);
    if (g_hash_table_size(app_challenges) >= APP_FACTOR_PENDING_MAX) {
        app_factor_challenge_free(c);
        return failure("BUSY", "Too many pending authentication requests. Try again shortly.");
    }
    c->nonce = app_factor_nonce();
    if (c->enroll & APP_NEED_KEY) c->new_nonce = app_factor_nonce();
    if (!c->nonce || ((c->enroll & APP_NEED_KEY) && !c->new_nonce)) {
        app_factor_challenge_free(c); return failure("AUTH_DENIED", "Could not create a fresh authentication challenge.");
    }
    c->uid = p->uid; c->duration = p->duration; c->expires = now + APP_FACTOR_LIFETIME;
    c->policy_revision = p->policy_revision; c->sender_revision = p->sender_revision;
    c->session_revision = p->session_revision; c->display_revision = p->display_revision;
    c->session_path = g_strdup(p->session_path); c->display_path = g_strdup(p->display_user_path);
    c->profile_fingerprint = app_factor_fingerprint(store, p->uid);
    g_hash_table_insert(app_challenges, g_strdup(p->sender), c);
    JsonObject *data = json_object_new();
    json_object_set_boolean_member(data, "authorized", FALSE);
    json_object_set_string_member(data, "challenge", c->nonce);
    json_object_set_int_member(data, "expires_in_seconds", APP_FACTOR_LIFETIME / G_USEC_PER_SEC);
    json_object_set_int_member(data, "expires_monotonic_usec", c->expires);
    if (c->target) {
        json_object_set_string_member(data, "current_mode", c->mode);
        json_object_set_string_member(data, "mode", app_factor_prompt_mode(c->enroll, c->target));
        json_object_set_string_member(data, "app_mode", c->target);
        json_object_set_boolean_member(data, "can_recover", !c->reuse);
    } else json_object_set_string_member(data, "factor_required", c->mode);
    if (c->action) json_object_set_string_member(data, "action", c->action);
    if (ov_mode_key(c->mode))
        json_object_set_string_member(data, "credential", app_key_string(app_factor_profile(store, p->uid), "credential"));
    if (c->new_nonce) json_object_set_string_member(data, "new_key_challenge", c->new_nonce);
    return access_success(data);
}

static JsonNode *app_factor_begin(Pending *p, JsonObject *store, const gchar *scope)
{
    const gchar *mode = app_factor_mode(store, p->uid);
    if (!mode || !app_factor_bits(mode) || !scope)
        return failure("AUTH_DENIED", "No valid application challenge is available.");
    AppChallenge *c = g_new0(AppChallenge, 1);
    c->mode = g_strdup(mode);
    c->scope = g_strdup(scope);
    return app_factor_issue(p, store, c);
}

static JsonNode *app_factor_action_begin(Pending *p, JsonObject *store, const gchar *action, const gchar *binding)
{
    const gchar *mode = app_factor_action_mode(store, p->uid, action);
    if (!mode || !app_factor_bits(mode) || !binding || !*binding || !p->scope)
        return failure("AUTH_DENIED", "No valid action challenge is available.");
    AppChallenge *c = g_new0(AppChallenge, 1);
    c->mode = g_strdup(mode);
    c->scope = g_strdup(p->scope);
    c->action = g_strdup(action);
    c->binding = g_strdup(binding);
    return app_factor_issue(p, store, c);
}

static JsonNode *app_factor_configure_begin(Pending *p, JsonObject *store, JsonObject *params)
{
    const gchar *target = app_key_string(params, "mode");
    if (!target || !ov_mode_valid(target)) return failure("INVALID_REQUEST", "Select a supported application access mode.");
    const gchar *login = app_factor_mode(store, p->uid);
    if (!login) return failure("AUTH_DENIED", "The current application security settings are unavailable.");
    JsonNode *preserve = json_object_get_member(params, "preserve_factors");
    if (preserve && (!JSON_NODE_HOLDS_VALUE(preserve) || json_node_get_value_type(preserve) != G_TYPE_BOOLEAN))
        return failure("INVALID_REQUEST", "Choose whether to keep existing application credentials.");
    gboolean keep = preserve && json_node_get_boolean(preserve);
    JsonObject *previous = app_factor_actions(store, p->uid);
    JsonObject *actions = keep ? previous : NULL;
    if (json_object_has_member(params, "actions")) {
        actions = app_key_object(params, "actions");
        if (!app_factor_valid_actions(actions))
            return failure("INVALID_REQUEST", "Check the selected security actions and authentication methods.");
    }
    guint old = app_factor_required(login, previous);
    guint needed = app_factor_required(target, actions);
    guint reuse = keep ? (old & needed) : 0;
    /* Always prove the current settings rule. Also prove any existing factor
     * being replaced or dropped from a particular action or from login.
     * This prevents downgrading only one rule while keeping its factor active
     * elsewhere. Administrator authorization is enforced in access.c. */
    guint proof = app_factor_bits(app_factor_resolve(login, previous, "security")) |
        (old & ~reuse) | (app_factor_bits(login) & ~app_factor_bits(target));
    if (needed & ~reuse) proof |= old; /* New enrollment also replaces the recovery code. */
    for (guint i = 0; ov_action_ids[i]; i++) {
        const gchar *id = ov_action_ids[i];
        proof |= app_factor_bits(app_factor_resolve(login, previous, id)) &
            ~app_factor_bits(app_factor_resolve(target, actions, id));
    }
    AppChallenge *c = g_new0(AppChallenge, 1);
    c->target = g_strdup(target);
    c->mode = g_strdup(app_factor_prompt_mode(proof, login));
    c->reuse = reuse;
    c->enroll = needed & ~reuse;
    if (actions) {
        c->actions = json_object_new();
        for (guint i = 0; ov_action_ids[i]; i++) {
            const gchar *rule = app_key_string(actions, ov_action_ids[i]);
            if (rule && strcmp(rule, "inherit"))
                json_object_set_string_member(c->actions, ov_action_ids[i], rule);
        }
    }
    return app_factor_issue(p, store, c);
}

/* A matching challenge is consumed before attempting any proof. Another
 * connection cannot consume it, even if it knows the nonce or shares the UID. */
static AppChallenge *app_factor_take(Pending *p, JsonObject *store, JsonObject *params, gboolean configure)
{
    gpointer key = NULL, value = NULL;
    if (!app_challenges || !p->sender || !g_hash_table_lookup_extended(app_challenges, p->sender, &key, &value)) return NULL;
    AppChallenge *c = value;
    if (g_strcmp0(c->nonce, app_key_string(params, "challenge"))) return NULL;
    g_hash_table_steal(app_challenges, key); g_free(key);
    g_autofree gchar *fingerprint = app_factor_fingerprint(store, p->uid);
    if (c->uid != p->uid || c->expires <= g_get_monotonic_time() || (c->target != NULL) != configure ||
        c->sender_revision != p->sender_revision || c->policy_revision != p->policy_revision ||
        c->session_revision != p->session_revision || c->display_revision != p->display_revision ||
        g_strcmp0(c->session_path, p->session_path) || g_strcmp0(c->display_path, p->display_user_path) ||
        !app_factor_mode(store, p->uid) || g_strcmp0(c->profile_fingerprint, fingerprint)) {
        app_factor_challenge_free(c); return NULL;
    }
    return c;
}

static gboolean app_factor_equal(JsonObject *profile, const char *name, const guchar *candidate, gsize size)
{
    g_autoptr(GBytes) stored = app_key_decode(app_key_string(profile, name), size, size);
    return stored && CRYPTO_memcmp(g_bytes_get_data(stored, NULL), candidate, size) == 0;
}

static gboolean app_factor_match(AppChallenge *c, JsonObject *profile, JsonObject *params)
{
    guchar digest[32] = {0};
    gboolean valid = FALSE;
    const gchar *recovery = c->target ? app_key_string(params, "recovery_code") : NULL;
    if (recovery && *recovery) {
        /* Recovery must replace or remove the old credentials and code. */
        valid = !c->reuse && app_factor_recovery_hash(recovery, digest) &&
            app_factor_equal(profile, "recovery_hash", digest, sizeof(digest));
    } else {
        gboolean pin_ok = TRUE, key_ok = TRUE;
        if (ov_mode_pin(c->mode)) {
            g_autoptr(GBytes) salt = app_key_decode(app_key_string(profile, "salt"), 16, 16);
            pin_ok = salt && app_factor_pin_hash(app_key_string(params, c->target ? "old_pin" : "pin"),
                g_bytes_get_data(salt, NULL), digest) && app_factor_equal(profile, "verifier", digest, sizeof(digest));
        }
        if (ov_mode_key(c->mode)) {
            key_ok = app_key_verify(app_key_string(profile, "public_key"), c->nonce,
                                    app_key_object(params, c->target ? "old_assertion" : "assertion"));
        }
        valid = pin_ok && key_ok;
    }
    OPENSSL_cleanse(digest, sizeof(digest));
    return valid;
}

static gboolean app_factor_check(AppChallenge *c, JsonObject *store, JsonObject *params, GError **error)
{
    if (!app_factor_bits(c->mode)) return c->target != NULL;
    JsonObject *profile = app_factor_profile(store, c->uid);
    AppFactorRate rate = {0};
    int fd = app_factor_open_rate(c->uid, &rate, error);
    if (fd < 0) return FALSE;
    guint64 now = OV_APP_RATE_NOW();
    if (rate.next_usec > now) {
        guint64 seconds = (rate.next_usec - now + G_USEC_PER_SEC - 1) / G_USEC_PER_SEC;
        close(fd);
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_BUSY, "Try again in %" G_GUINT64_FORMAT " second%s.", seconds, seconds == 1 ? "" : "s");
        return FALSE;
    }
    gboolean valid = app_factor_match(c, profile, params);
    if (!valid) {
        rate.failures = MIN(rate.failures + 1, 32);
        guint64 seconds = MIN((guint64)1 << MIN(rate.failures - 1, 12), (guint64)3600);
        /* Start the full delay after the verifier, retaining subsecond precision
         * in the root-owned record across requests and daemon restarts. */
        rate.next_usec = OV_APP_RATE_NOW() + seconds * G_USEC_PER_SEC;
    } else { rate.failures = 0; rate.next_usec = 0; }
    gboolean saved = app_factor_write_rate(fd, &rate, error);
    close(fd);
    if (saved && !valid) access_store_error(error, "The application credential was not accepted.");
    return saved && valid;
}

static gchar *app_factor_verify(Pending *p, JsonObject *store, JsonObject *params, GError **error)
{
    AppChallenge *c = app_factor_take(p, store, params, FALSE);
    if (!c || c->action) {
        app_factor_challenge_free(c);
        access_store_error(error, "Authentication expired. Start unlocking OctoVault again.");
        return NULL;
    }
    gchar *scope = NULL;
    if (app_factor_check(c, store, params, error)) {
        scope = g_strdup(c->scope); p->duration = c->duration;
    }
    app_factor_challenge_free(c);
    return scope;
}

/* Action challenges never grant or extend a login lease. Bind each proof to
 * the request and authority that caused the service to issue that challenge. */
static gboolean app_factor_action_verify(Pending *p, JsonObject *store, JsonObject *params,
                                         const gchar *action, const gchar *binding, GError **error)
{
    AppChallenge *c = app_factor_take(p, store, params, FALSE);
    gboolean ok = FALSE;
    if (!c || !c->action || g_strcmp0(c->action, action) || g_strcmp0(c->binding, binding) ||
        g_strcmp0(c->scope, p->scope) || g_strcmp0(c->mode, app_factor_action_mode(store, p->uid, action))) {
        access_store_error(error, "Authorization expired or the requested action changed. Start the action again.");
    } else ok = app_factor_check(c, store, params, error);
    app_factor_challenge_free(c);
    return ok;
}

static gboolean app_factor_new_profile(AppChallenge *c, JsonObject *previous, JsonObject *params, JsonObject *profile)
{
    g_autofree gchar *user = app_factor_account(c->uid);
    if (!user) return FALSE;
    json_object_set_string_member(profile, "user", user);
    json_object_set_string_member(profile, "mode", c->target);
    if (c->actions) json_object_set_object_member(profile, "actions", json_object_ref(c->actions));
    /* Reuse only the fields verified in the current profile. Retired
     * credentials and unrelated request parameters must never be saved. */
    if (c->reuse & APP_NEED_PIN) {
        json_object_set_string_member(profile, "kdf", APP_PIN_KDF);
        json_object_set_string_member(profile, "salt", app_key_string(previous, "salt"));
        json_object_set_string_member(profile, "verifier", app_key_string(previous, "verifier"));
    }
    if (c->reuse & APP_NEED_KEY) {
        json_object_set_string_member(profile, "credential", app_key_string(previous, "credential"));
        json_object_set_string_member(profile, "public_key", app_key_string(previous, "public_key"));
    }
    if (!c->enroll) {
        if (c->reuse) json_object_set_string_member(profile, "recovery_hash", app_key_string(previous, "recovery_hash"));
        return TRUE;
    }
    guchar digest[32] = {0};
    const gchar *new_code = app_key_string(params, "new_recovery_code");
    if (!app_factor_recovery_hash(new_code, digest)) return FALSE;
    app_key_bytes(profile, "recovery_hash", digest, sizeof(digest));
    OPENSSL_cleanse(digest, sizeof(digest));
    if (!g_strcmp0(app_key_string(previous, "recovery_hash"), app_key_string(profile, "recovery_hash"))) return FALSE;
    if (c->enroll & APP_NEED_PIN) {
        guchar salt[16], verifier[APP_PIN_BYTES];
        if (RAND_bytes(salt, sizeof(salt)) != 1 || !app_factor_pin_hash(app_key_string(params, "new_pin"), salt, verifier)) {
            OPENSSL_cleanse(verifier, sizeof(verifier));
            return FALSE;
        }
        json_object_set_string_member(profile, "kdf", APP_PIN_KDF);
        app_key_bytes(profile, "salt", salt, sizeof(salt));
        app_key_bytes(profile, "verifier", verifier, sizeof(verifier));
        OPENSSL_cleanse(verifier, sizeof(verifier));
    }
    if (c->enroll & APP_NEED_KEY) {
        JsonObject *enroll = app_key_object(params, "enrollment");
        const gchar *public_key = app_key_string(enroll, "public_key");
        if (!app_factor_decode_valid(enroll, "credential", 1, 1024) ||
            !app_key_verify(public_key, c->new_nonce, app_key_object(enroll, "assertion"))) return FALSE;
        json_object_set_string_member(profile, "credential", app_key_string(enroll, "credential"));
        json_object_set_string_member(profile, "public_key", public_key);
    }
    return TRUE;
}

static JsonNode *app_factor_configure_finish(Pending *p, JsonObject *store, JsonObject *params, gboolean *changed)
{
    *changed = FALSE;
    AppChallenge *c = app_factor_take(p, store, params, TRUE);
    if (!c) return failure("AUTH_DENIED", "Authentication expired. Start the settings change again.");
    GError *error = NULL;
    g_autoptr(JsonObject) profile = json_object_new();
    JsonNode *result;
    if (!app_factor_check(c, store, params, &error)) {
        result = failure("AUTH_DENIED", error ? error->message : "The existing credential was not accepted.");
    } else if (!app_factor_new_profile(c, app_factor_profile(store, c->uid), params, profile)) {
        result = failure("INVALID_REQUEST", "Check the new PIN or security key enrollment and recovery code.");
    } else {
        JsonObject *profiles = app_key_object(store, "app_profiles");
        if (!profiles) { profiles = json_object_new(); json_object_set_object_member(store, "app_profiles", profiles); }
        g_autofree gchar *account = g_strdup_printf("%u", p->uid);
        json_object_set_object_member(profiles, account, g_steal_pointer(&profile));
        *changed = access_store_save(store, &error);
        result = *changed ? access_success(json_object_new()) : failure("ACCESS_STORAGE_ERROR", error->message);
    }
    g_clear_error(&error);
    app_factor_challenge_free(c);
    return result;
}
