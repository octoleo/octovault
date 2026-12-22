/* SPDX-License-Identifier: Apache-2.0 */
#ifndef OCTOVAULT_CLIENT_H
#define OCTOVAULT_CLIENT_H
#include <gio/gio.h>
#include <json-glib/json-glib.h>
#define OV_BUS_NAME "io.vdm.OctoVault1"
#define OV_OBJECT_PATH "/io/vdm/OctoVault1"
#define OV_INTERFACE "io.vdm.OctoVault1"
#define OV_REQUEST_LIMIT (1024 * 1024)
#define OV_RESULT_LIMIT (4 * 1024 * 1024)
typedef enum {
    OV_PROMPT_OPENED = 0,
    OV_PROMPT_DISMISSED = 10,
    OV_PROMPT_RETRY = 11,
    OV_PROMPT_ACTION_REQUIRED = 12
} OvPromptExit;
const gchar *ov_vault_secret_field(const gchar *operation, JsonObject *params, gboolean private_submission);
void ov_clear_vault_secrets(JsonObject *params);
const gchar *ov_fido_error_message(const gchar *code);
GDBusConnection *ov_client_connect(GError **error);
gchar *ov_client_prepare_request(const gchar *request, GError **error);
gboolean ov_session_valid(JsonNode *session);
gchar *ov_client_submit(GDBusConnection *bus, const gchar *request, GError **error);
gchar *ov_client_submit_cancellable(GDBusConnection *bus, const gchar *request, GCancellable *cancellable, GError **error);
JsonNode *ov_client_get_job(GDBusConnection *bus, const gchar *id, GError **error);
JsonNode *ov_client_get_job_cancellable(GDBusConnection *bus, const gchar *id, GCancellable *cancellable, GError **error);
gboolean ov_client_cancel(GDBusConnection *bus, const gchar *id, GError **error);
gchar *ov_json_encode(JsonNode *node, gboolean pretty);
#endif
