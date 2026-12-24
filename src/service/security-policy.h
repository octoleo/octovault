/* SPDX-License-Identifier: Apache-2.0 */
#pragma once

#include <json-glib/json-glib.h>
#include <string.h>

/* Existing "pin" and "key" profiles include administrator authentication.
 * Keep their on-disk meaning unchanged across upgrades. */
static inline gboolean ov_mode_pin(const char *mode)
{
    return !g_strcmp0(mode, "pin") || !g_strcmp0(mode, "pin-only") ||
        !g_strcmp0(mode, "pin-key") || !g_strcmp0(mode, "admin-pin-key");
}

static inline gboolean ov_mode_key(const char *mode)
{
    return !g_strcmp0(mode, "key") || !g_strcmp0(mode, "key-only") ||
        !g_strcmp0(mode, "pin-key") || !g_strcmp0(mode, "admin-pin-key");
}

static inline gboolean ov_mode_admin(const char *mode)
{
    return !g_strcmp0(mode, "admin") || !g_strcmp0(mode, "pin") ||
        !g_strcmp0(mode, "key") || !g_strcmp0(mode, "admin-pin-key");
}

static inline gboolean ov_mode_valid(const char *mode)
{
    return ov_mode_admin(mode) || ov_mode_pin(mode) || ov_mode_key(mode) || !g_strcmp0(mode, "none");
}

static const char *const ov_action_ids[] = {
    "recovery", "credentials", "restore", "delete", "export", "replace", "passphrase", "fido", "security", NULL
};

static inline gboolean ov_action_valid(const char *action)
{
    return action && g_strv_contains(ov_action_ids, action);
}

/* The service derives this from the operation and its parameters. Client
 * code uses the same mapping only to handle an interactive challenge. */
static inline const char *ov_action_for(const char *op, JsonObject *params)
{
    if (!op) return NULL;
    if (!strcmp(op, "repository.recovery")) return "recovery";
    if (!strcmp(op, "repository.password") || !strcmp(op, "repository.remove") || !strcmp(op, "destination.remove")) return "credentials";
    if (!strcmp(op, "destination.save") && params && json_object_has_member(params, "id")) return "credentials";
    if (!strcmp(op, "repository.restore") || !strcmp(op, "repository.copy")) return "restore";
    if (!strcmp(op, "repository.prune")) return "delete";
    if (!strcmp(op, "repository.forget")) {
        JsonNode *dry = params ? json_object_get_member(params, "dry_run") : NULL;
        return !dry || (json_node_get_value_type(dry) == G_TYPE_BOOLEAN && json_node_get_boolean(dry)) ? NULL : "delete";
    }
    if (!strcmp(op, "vault.key-export")) return "export";
    if (!strcmp(op, "vault.setkey")) return "replace";
    if (!strcmp(op, "vault.remove")) return "fido";
    if (!strcmp(op, "vault.passwd")) return "passphrase";
    if (!strcmp(op, "vault.update") && params) {
        if (json_object_has_member(params, "fido2")) return "fido";
        if (json_object_has_member(params, "key_file") || json_object_has_member(params, "auth") ||
            json_object_has_member(params, "recipient") || json_object_has_member(params, "require_token") ||
            json_object_has_member(params, "cipher_file")) return "replace";
    }
    if (!strcmp(op, "access.grant") || !strcmp(op, "access.revoke")) return "security";
    return NULL;
}
