/* SPDX-License-Identifier: Apache-2.0 */
/* Wire values are canonical Base64; authdata is the libfido2 CBOR byte string. */
#pragma once
#include <fido.h>
#include <fido/es256.h>
#include <json-glib/json-glib.h>
#include <string.h>

#define OV_APP_RP "manager.octovault.vdm.io"
#define OV_APP_CHALLENGE_BYTES 32

static inline const gchar *app_key_string(JsonObject *object, const char *name)
{
    JsonNode *node = object ? json_object_get_member(object, name) : NULL;
    return node && JSON_NODE_HOLDS_VALUE(node) && json_node_get_value_type(node) == G_TYPE_STRING
        ? json_node_get_string(node) : NULL;
}

static inline JsonObject *app_key_object(JsonObject *object, const char *name)
{
    JsonNode *node = object ? json_object_get_member(object, name) : NULL;
    return node && JSON_NODE_HOLDS_OBJECT(node) ? json_node_get_object(node) : NULL;
}

static inline GBytes *app_key_decode(const gchar *text, gsize min, gsize max)
{
    if (!text || strlen(text) > ((max + 2) / 3) * 4) return NULL;
    gsize size = 0;
    g_autofree guchar *data = g_base64_decode(text, &size);
    if (size < min || size > max) return NULL;
    g_autofree gchar *canonical = g_base64_encode(data, size);
    return strcmp(text, canonical) ? NULL : g_bytes_new_take(g_steal_pointer(&data), size);
}

static inline void app_key_bytes(JsonObject *out, const char *name, const guchar *data, gsize size)
{
    g_autofree gchar *encoded = g_base64_encode(data, size);
    json_object_set_string_member(out, name, encoded);
}

/* Caller supplies the saved public key, the server's nonce and the untrusted assertion. */
static inline gboolean app_key_verify(const gchar *public_key, const gchar *nonce, JsonObject *proof)
{
    g_autoptr(GBytes) key = app_key_decode(public_key, 64, 64);
    g_autoptr(GBytes) challenge = app_key_decode(nonce, OV_APP_CHALLENGE_BYTES, OV_APP_CHALLENGE_BYTES);
    g_autoptr(GBytes) auth = app_key_decode(app_key_string(proof, "authdata"), 37, 512);
    g_autoptr(GBytes) sig = app_key_decode(app_key_string(proof, "signature"), 8, 128);
    if (!key || !challenge || !auth || !sig) return FALSE;
    static gsize initialized;
    if (g_once_init_enter(&initialized)) {
        fido_init(0);
        g_once_init_leave(&initialized, 1);
    }
    fido_assert_t *assertion = fido_assert_new();
    es256_pk_t *pk = es256_pk_new();
    gboolean ok = assertion && pk &&
        es256_pk_from_ptr(pk, g_bytes_get_data(key, NULL), g_bytes_get_size(key)) == FIDO_OK &&
        fido_assert_set_count(assertion, 1) == FIDO_OK &&
        fido_assert_set_rp(assertion, OV_APP_RP) == FIDO_OK &&
        fido_assert_set_clientdata_hash(assertion, g_bytes_get_data(challenge, NULL), OV_APP_CHALLENGE_BYTES) == FIDO_OK &&
        fido_assert_set_authdata(assertion, 0, g_bytes_get_data(auth, NULL), g_bytes_get_size(auth)) == FIDO_OK &&
        fido_assert_set_sig(assertion, 0, g_bytes_get_data(sig, NULL), g_bytes_get_size(sig)) == FIDO_OK &&
        fido_assert_set_up(assertion, FIDO_OPT_TRUE) == FIDO_OK &&
        fido_assert_set_uv(assertion, FIDO_OPT_TRUE) == FIDO_OK &&
        fido_assert_verify(assertion, 0, COSE_ES256, pk) == FIDO_OK;
    fido_assert_free(&assertion);
    es256_pk_free(&pk);
    return ok;
}
