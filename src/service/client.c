/* SPDX-License-Identifier: Apache-2.0 */
#include "client.h"
#include <string.h>
#include <errno.h>
#include <sys/socket.h>
#include <unistd.h>
#include <gio/gunixfdlist.h>

/* Both prompt types use the same fixed messages. Never forward device
 * paths, hardware responses or arbitrary backend text to a session prompt. */
const gchar *ov_fido_error_message(const gchar *code)
{
    static const struct { const char *code, *message; } errors[] = {
        { "device_scan_failed", "Could not list FIDO2 devices. Reconnect your key and try again." },
        { "device_missing", "No FIDO2 device was detected. Connect your security key and try again." },
        { "device_open_failed", "OctoVault could not open the security key as the vault owner. Check device access and try again." },
        { "device_info_failed", "OctoVault could not read the security key’s capabilities. Reconnect the key and try again." },
        { "unsupported_device", "The detected devices do not advertise hmac-secret. Both vault methods need it. Connect a compatible key or use your recovery passphrase." },
        { "multiple_devices", "More than one compatible key is connected. Leave only the intended key connected and try again." },
        { "pin_invalid", "The security key PIN is incorrect. Check it before trying again. Repeated failures can block the key." },
        { "pin_blocked", "The security key PIN is blocked. Use your recovery passphrase. Resetting the key will erase its credentials." },
        { "pin_not_set", "Set a FIDO2 PIN using your security key manager, then register the key here." },
        { "wrong_key", "This is not the registered security key. Connect the original key or use your recovery passphrase." },
        { "invalid_enrollment", "The saved security key registration could not be verified. Use your recovery passphrase." },
        { "fido2_denied", "The security key did not approve this unlock. Check the key and PIN or use your recovery passphrase." },
        { "cancelled", "The security key operation was cancelled or timed out. Your vault is unchanged." }
    };
    for (guint i = 0; i < G_N_ELEMENTS(errors); i++)
        if (!g_strcmp0(code, errors[i].code)) return errors[i].message;
    return NULL;
}

/* Only user-session hints needed by the user's GnuPG agent cross D-Bus.
 * These values are never installed in the privileged worker environment. */
static const struct { const gchar *name; const gchar *environment; } session_fields[] = {
    { "display", "DISPLAY" },
    { "xauthority", "XAUTHORITY" },
    { "wayland_display", "WAYLAND_DISPLAY" },
    { "gpg_tty", "GPG_TTY" },
    { "gnupg_home", "GNUPGHOME" }
};

static gboolean session_text_valid(const gchar *value)
{
    if (!value || !*value || strlen(value) > 4096 || !g_utf8_validate(value, -1, NULL)) return FALSE;
    for (const guchar *p = (const guchar *)value; *p; p++)
        if (*p < 32 || *p == 127) return FALSE;
    return TRUE;
}

gboolean ov_session_valid(JsonNode *session)
{
    if (!session) return TRUE;
    if (!JSON_NODE_HOLDS_OBJECT(session)) return FALSE;
    JsonObject *object = json_node_get_object(session);
    GList *members = json_object_get_members(object);
    gboolean valid = TRUE;
    for (GList *item = members; valid && item; item = item->next) {
        gboolean known = FALSE;
        for (guint i = 0; i < G_N_ELEMENTS(session_fields); i++)
            if (g_str_equal(item->data, session_fields[i].name)) { known = TRUE; break; }
        JsonNode *value = json_object_get_member(object, item->data);
        valid = known && JSON_NODE_HOLDS_VALUE(value) && json_node_get_value_type(value) == G_TYPE_STRING &&
            session_text_valid(json_node_get_string(value));
    }
    g_list_free(members);
    return valid;
}

/* Enrollment changes and hardware-assisted opens transmit their secrets on
 * an anonymous Unix socket. A D-Bus message contains only its file descriptor
 * and a request with an empty secret field. */
const gchar *ov_vault_secret_field(const gchar *operation, JsonObject *params, gboolean private_submission)
{
    if (!operation || !params) return NULL;
    if (!strcmp(operation, "vault.update")) {
        JsonNode *password = json_object_get_member(params, "password");
        if (json_object_has_member(params, "fido2") || (password && JSON_NODE_HOLDS_VALUE(password) &&
            json_node_get_value_type(password) == G_TYPE_STRING && (private_submission || *json_node_get_string(password))))
            return "password";
    }
    if ((!strcmp(operation, "vault.open") || !strcmp(operation, "task.open")) &&
        (json_object_has_member(params, "fido2_pin") || json_object_has_member(params, "fido2_credential") ||
         json_object_has_member(params, "fido2_generation"))) return "fido2_pin";
    return NULL;
}

static JsonObject *request_object(JsonObject *object, const char *field)
{
    JsonNode *node = object ? json_object_get_member(object, field) : NULL;
    return node && JSON_NODE_HOLDS_OBJECT(node) ? json_node_get_object(node) : NULL;
}

void ov_clear_vault_secrets(JsonObject *params)
{
    if (!params) return;
    static const char *const fields[] = {"password", "old_password", "fido2_pin", "pin", NULL};
    for (guint i = 0; fields[i]; i++) {
        JsonObject *source = !strcmp(fields[i], "pin") ? request_object(params, "fido2") : params;
        JsonNode *node = source ? json_object_get_member(source, fields[i]) : NULL;
        if (!node || !JSON_NODE_HOLDS_VALUE(node) || json_node_get_value_type(node) != G_TYPE_STRING) continue;
        const gchar *secret = json_node_get_string(node);
        volatile gchar *bytes = (volatile gchar *)secret;
        for (gsize left = strlen(secret); left; left--) *bytes++ = 0;
    }
}

static void clear_action_pin(JsonObject *object)
{
    JsonObject *proof = request_object(object, "action_proof");
    if (!proof) return;
    const char *pin = json_object_get_string_member_with_default(proof, "pin", "");
    volatile gchar *p = (volatile gchar *)pin;
    for (gsize left = strlen(pin); left; left--) *p++ = 0;
}

gchar *ov_client_prepare_request(const gchar *request, GError **error)
{
    if (!request || strlen(request) > OV_REQUEST_LIMIT) {
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Request exceeds the supported size.");
        return NULL;
    }
    JsonParser *parser = json_parser_new();
    if (!json_parser_load_from_data(parser, request, -1, NULL) ||
        !JSON_NODE_HOLDS_OBJECT(json_parser_get_root(parser))) {
        g_object_unref(parser);
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Request must be a valid JSON object.");
        return NULL;
    }
    JsonNode *root = json_parser_get_root(parser);
    JsonObject *object = json_node_get_object(root);
    /* A pasted request must not silently redirect authentication to another
     * display or keyring. Session hints always come from this client. */
    json_object_remove_member(object, "session");
    JsonObject *session = json_object_new();
    for (guint i = 0; i < G_N_ELEMENTS(session_fields); i++) {
        const gchar *value = g_getenv(session_fields[i].environment);
        if (!value || !*value) continue;
        if (!session_text_valid(value)) {
            g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                "The %s session setting is invalid. Correct it before starting authentication.", session_fields[i].environment);
            clear_action_pin(object); ov_clear_vault_secrets(request_object(object, "params"));
            json_object_unref(session); g_object_unref(parser);
            return NULL;
        }
        json_object_set_string_member(session, session_fields[i].name, value);
    }
    if (json_object_get_size(session)) json_object_set_object_member(object, "session", session);
    else json_object_unref(session);
    gchar *encoded = ov_json_encode(root, FALSE);
    clear_action_pin(object); ov_clear_vault_secrets(request_object(object, "params"));
    g_object_unref(parser);
    if (strlen(encoded) > OV_REQUEST_LIMIT) {
        volatile gchar *p = encoded;
        for (gsize n = strlen(encoded); n; n--) *p++ = 0;
        g_free(encoded);
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Request and session settings exceed the supported size.");
        return NULL;
    }
    return encoded;
}

GDBusConnection *ov_client_connect(GError **error)
{
#ifdef OCTOVAULT_TEST
    return g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, error);
#else
    return g_bus_get_sync(G_BUS_TYPE_SYSTEM, NULL, error);
#endif
}

static GVariant *call(GDBusConnection *bus, const gchar *method, GVariant *parameters,
                      const GVariantType *type, GError **error)
{
    return g_dbus_connection_call_sync(bus, OV_BUS_NAME, OV_OBJECT_PATH, OV_INTERFACE,
                                      method, parameters, type,
                                      G_DBUS_CALL_FLAGS_ALLOW_INTERACTIVE_AUTHORIZATION,
                                      180000, NULL, error);
}

gchar *ov_client_submit(GDBusConnection *bus, const gchar *request, GError **error)
{
    return ov_client_submit_cancellable(bus, request, NULL, error);
}

static GVariant *submit_prepared(GDBusConnection *bus, gchar *prepared, GCancellable *cancellable, GError **error)
{
    g_autoptr(JsonParser) parser = json_parser_new();
    if (!json_parser_load_from_data(parser, prepared, -1, error)) return NULL;
    JsonNode *root = json_parser_get_root(parser);
    JsonObject *object = json_node_get_object(root), *params = request_object(object, "params");
    const gchar *op = json_object_get_string_member_with_default(object, "op", "");
    const gchar *field = ov_vault_secret_field(op, params, FALSE);
    if (!field) {
        clear_action_pin(object); ov_clear_vault_secrets(params);
        return g_dbus_connection_call_sync(bus, OV_BUS_NAME, OV_OBJECT_PATH, OV_INTERFACE,
            "Submit", g_variant_new("(s)", prepared), G_VARIANT_TYPE("(s)"),
            G_DBUS_CALL_FLAGS_ALLOW_INTERACTIVE_AUTHORIZATION, 180000, cancellable, error);
    }
    JsonNode *node = json_object_get_member(params, field);
    const gchar *secret = node && JSON_NODE_HOLDS_VALUE(node) && json_node_get_value_type(node) == G_TYPE_STRING ?
        json_node_get_string(node) : NULL;
    gsize length = secret ? strlen(secret) : 0;
    guint limit = !strcmp(field, "password") ? 4096 : 63;
    JsonObject *enrollment = !strcmp(op, "vault.update") ? request_object(params, "fido2") : NULL;
    const char *pin = enrollment ? json_object_get_string_member_with_default(enrollment, "pin", "") : "";
    gsize pin_length = strlen(pin);
    if (!length || length > limit || (enrollment && (!pin_length || pin_length > 63 ||
        json_object_get_size(enrollment) != 1)) || (!strcmp(field, "fido2_pin") && json_object_has_member(params, "password"))) {
        ov_clear_vault_secrets(params);
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Supply the credentials required for this vault operation.");
        return NULL;
    }
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, pair) < 0) {
        ov_clear_vault_secrets(params);
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_FAILED, "Cannot create a private credential channel.");
        return NULL;
    }
    /* One sequenced packet. A NUL separates the two bounded UTF-8
     * credentials only for enrollment. The D-Bus document has empty fields. */
    gchar *private_value = g_malloc(length + 1 + pin_length);
    memcpy(private_value, secret, length);
    if (enrollment) {
        private_value[length++] = 0;
        memcpy(private_value + length, pin, pin_length);
        length += pin_length;
    }
    volatile gchar *original = (volatile gchar *)prepared;
    for (gsize left = strlen(prepared); left; left--) *original++ = 0;
    ov_clear_vault_secrets(params);
    json_object_set_string_member(params, field, "");
    if (enrollment) json_object_set_string_member(enrollment, "pin", "");
    g_autoptr(GUnixFDList) descriptors = g_unix_fd_list_new();
    int index = g_unix_fd_list_append(descriptors, pair[1], error);
    close(pair[1]);
    GVariant *reply = NULL;
    if (index >= 0) {
        g_autofree gchar *public_request = ov_json_encode(root, FALSE);
        reply = g_dbus_connection_call_with_unix_fd_list_sync(bus, OV_BUS_NAME, OV_OBJECT_PATH, OV_INTERFACE,
            "SubmitPrivate", g_variant_new("(sh)", public_request, index), G_VARIANT_TYPE("(s)"),
            G_DBUS_CALL_FLAGS_ALLOW_INTERACTIVE_AUTHORIZATION, 180000, descriptors, NULL, cancellable, error);
        volatile gchar *p = public_request;
        for (gsize left = strlen(public_request); left; left--) *p++ = 0;
    }
    /* A cancelled authorization never releases the secret. A structured denial
     * may already have closed its socket; its job result carries that error. */
    if (reply && !g_cancellable_is_cancelled(cancellable)) {
        ssize_t n;
        do { n = send(pair[0], private_value, length, MSG_NOSIGNAL); } while (n < 0 && errno == EINTR);
    }
    close(pair[0]);
    clear_action_pin(object);
    volatile gchar *bytes = (volatile gchar *)private_value;
    for (gsize left = length; left; left--) *bytes++ = 0;
    g_free(private_value);
    return reply;
}

gchar *ov_client_submit_cancellable(GDBusConnection *bus, const gchar *request, GCancellable *cancellable, GError **error)
{
    if (cancellable && g_cancellable_set_error_if_cancelled(cancellable, error)) return NULL;
    gchar *prepared = ov_client_prepare_request(request, error);
    if (!prepared) return NULL;
    GVariant *reply = submit_prepared(bus, prepared, cancellable, error);
    volatile gchar *p = prepared;
    for (gsize n = strlen(prepared); n; n--) *p++ = 0;
    g_free(prepared);
    if (!reply) return NULL;
    gchar *id = NULL;
    g_variant_get(reply, "(s)", &id);
    g_variant_unref(reply);
    return id;
}

JsonNode *ov_client_get_job(GDBusConnection *bus, const gchar *id, GError **error)
{
    return ov_client_get_job_cancellable(bus, id, NULL, error);
}

JsonNode *ov_client_get_job_cancellable(GDBusConnection *bus, const gchar *id, GCancellable *cancellable, GError **error)
{
    GVariant *reply = g_dbus_connection_call_sync(bus, OV_BUS_NAME, OV_OBJECT_PATH, OV_INTERFACE,
        "GetJob", g_variant_new("(s)", id), G_VARIANT_TYPE("(s)"),
        G_DBUS_CALL_FLAGS_NONE, 180000, cancellable, error);
    if (!reply) return NULL;
    const gchar *data;
    g_variant_get(reply, "(&s)", &data);
    JsonParser *parser = json_parser_new();
    JsonNode *result = NULL;
    if (json_parser_load_from_data(parser, data, -1, error))
        result = json_node_copy(json_parser_get_root(parser));
    g_object_unref(parser);
    g_variant_unref(reply);
    return result;
}

gboolean ov_client_cancel(GDBusConnection *bus, const gchar *id, GError **error)
{
    GVariant *reply = call(bus, "Cancel", g_variant_new("(s)", id), G_VARIANT_TYPE("(b)"), error);
    gboolean cancelled = FALSE;
    if (reply) {
        g_variant_get(reply, "(b)", &cancelled);
        g_variant_unref(reply);
    }
    return cancelled;
}

gchar *ov_json_encode(JsonNode *node, gboolean pretty)
{
    JsonGenerator *generator = json_generator_new();
    json_generator_set_root(generator, node);
    json_generator_set_pretty(generator, pretty);
    gchar *result = json_generator_to_data(generator, NULL);
    g_object_unref(generator);
    return result;
}
