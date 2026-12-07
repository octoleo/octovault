/* SPDX-License-Identifier: Apache-2.0 */
/* Unprivileged FIDO2 client for OctoVault application access. */
#define _GNU_SOURCE
#include "app-key.h"
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/resource.h>

static fido_dev_t *select_device(const char **message)
{
    const size_t maximum = 32;
    size_t count = 0;
    fido_dev_info_t *devices = fido_dev_info_new(maximum);
    fido_dev_t *chosen = NULL;
    *message = "Connect one FIDO2 security key with a configured device PIN.";
    if (!devices || fido_dev_info_manifest(devices, maximum, &count) != FIDO_OK) goto done;
    for (size_t i = 0; i < count; i++) {
        const fido_dev_info_t *info = fido_dev_info_ptr(devices, i);
        fido_dev_t *dev = fido_dev_new();
        if (!dev) continue;
        fido_dev_set_timeout(dev, 3000);
        if (fido_dev_open(dev, fido_dev_info_path(info)) != FIDO_OK) { fido_dev_free(&dev); continue; }
        if (fido_dev_is_fido2(dev) && fido_dev_has_pin(dev)) {
            if (!chosen) { chosen = dev; continue; }
            fido_dev_close(chosen); fido_dev_free(&chosen);
            fido_dev_close(dev); fido_dev_free(&dev);
            *message = "Connect only the security key you want to use.";
            break;
        }
        fido_dev_close(dev); fido_dev_free(&dev);
    }
done:
    if (devices) fido_dev_info_free(&devices, maximum);
    if (chosen) fido_dev_set_timeout(chosen, 45000);
    return chosen;
}

static JsonObject *sign_challenge(fido_dev_t *dev, const char *pin, const guchar *nonce,
                                  const guchar *id, gsize id_length, int *rc)
{
    fido_assert_t *a = fido_assert_new();
    JsonObject *result = NULL;
    if (!a || fido_assert_set_rp(a, OV_APP_RP) != FIDO_OK ||
        fido_assert_set_clientdata_hash(a, nonce, OV_APP_CHALLENGE_BYTES) != FIDO_OK ||
        fido_assert_allow_cred(a, id, id_length) != FIDO_OK ||
        fido_assert_set_up(a, FIDO_OPT_TRUE) != FIDO_OK || fido_assert_set_uv(a, FIDO_OPT_TRUE) != FIDO_OK) goto done;
    *rc = fido_dev_get_assert(dev, a, pin);
    if (*rc != FIDO_OK || fido_assert_count(a) != 1 || (fido_assert_flags(a, 0) & 0x05) != 0x05) goto done;
    result = json_object_new();
    app_key_bytes(result, "authdata", fido_assert_authdata_ptr(a, 0), fido_assert_authdata_len(a, 0));
    app_key_bytes(result, "signature", fido_assert_sig_ptr(a, 0), fido_assert_sig_len(a, 0));
done:
    fido_assert_free(&a);
    return result;
}

static JsonObject *enroll(fido_dev_t *dev, const char *pin, const guchar *nonce, int *rc)
{
    fido_cred_t *cred = fido_cred_new();
    unsigned char user[32], registration[32];
    JsonObject *result = NULL;
    if (!cred || RAND_bytes(user, sizeof(user)) != 1 || RAND_bytes(registration, sizeof(registration)) != 1 ||
        fido_cred_set_type(cred, COSE_ES256) != FIDO_OK ||
        fido_cred_set_clientdata_hash(cred, registration, sizeof(registration)) != FIDO_OK ||
        fido_cred_set_rp(cred, OV_APP_RP, "OctoVault management") != FIDO_OK ||
        fido_cred_set_user(cred, user, sizeof(user), "manager", "OctoVault management", NULL) != FIDO_OK ||
        fido_cred_set_rk(cred, FIDO_OPT_FALSE) != FIDO_OK || fido_cred_set_uv(cred, FIDO_OPT_TRUE) != FIDO_OK) goto done;
    *rc = fido_dev_make_cred(dev, cred, pin);
    if (*rc != FIDO_OK || !fido_cred_id_len(cred) || fido_cred_id_len(cred) > 1024 || fido_cred_pubkey_len(cred) != 64) goto done;
    JsonObject *proof = sign_challenge(dev, pin, nonce, fido_cred_id_ptr(cred), fido_cred_id_len(cred), rc);
    if (!proof) goto done;
    result = json_object_new();
    app_key_bytes(result, "credential", fido_cred_id_ptr(cred), fido_cred_id_len(cred));
    app_key_bytes(result, "public_key", fido_cred_pubkey_ptr(cred), fido_cred_pubkey_len(cred));
    json_object_set_object_member(result, "assertion", proof);
done:
    fido_cred_free(&cred);
    return result;
}

int main(int argc, char **argv)
{
    struct rlimit limit = {0, 0};
    if (setrlimit(RLIMIT_CORE, &limit) || prctl(PR_SET_DUMPABLE, 0)) return 1;
    if (argc != 2 || (strcmp(argv[1], "assert") && strcmp(argv[1], "enroll"))) return 2;
    char input[8193] = {0};
    size_t length = fread(input, 1, sizeof(input), stdin);
    g_autoptr(JsonParser) parser = json_parser_new();
    g_autoptr(JsonBuilder) builder = json_builder_new();
    JsonObject *request = NULL, *result = NULL;
    const gchar *pin = NULL, *message = "The security key request is invalid.";
    fido_dev_t *device = NULL;
    int rc = FIDO_ERR_INTERNAL;
    g_autoptr(GBytes) challenge = NULL;
    g_autoptr(GBytes) credential = NULL;
    gboolean registration = !strcmp(argv[1], "enroll");
    if (length == sizeof(input) || ferror(stdin) || !json_parser_load_from_data(parser, input, length, NULL) ||
        !JSON_NODE_HOLDS_OBJECT(json_parser_get_root(parser))) goto done;
    request = json_node_get_object(json_parser_get_root(parser));
    pin = app_key_string(request, "pin");
    challenge = app_key_decode(app_key_string(request, "challenge"), 32, 32);
    credential = app_key_decode(app_key_string(request, "credential"), 1, 1024);
    if (!challenge || (!registration && !credential) || !pin || !*pin || strlen(pin) > 63) goto done;
    OPENSSL_cleanse(input, sizeof(input));
    fido_init(0);
    device = select_device(&message);
    if (!device) goto done;
    const guchar *nonce = g_bytes_get_data(challenge, NULL);
    if (registration) result = enroll(device, pin, nonce, &rc);
    else result = sign_challenge(device, pin, nonce, g_bytes_get_data(credential, NULL), g_bytes_get_size(credential), &rc);
    if (!result) {
        switch (rc) {
        case FIDO_ERR_PIN_INVALID: message = "The device PIN is incorrect. Repeated incorrect PINs can block the security key."; break;
        case FIDO_ERR_PIN_BLOCKED: case FIDO_ERR_PIN_AUTH_BLOCKED: message = "The security key PIN is blocked."; break;
        case FIDO_ERR_NO_CREDENTIALS: message = "Connect the security key enrolled for OctoVault management."; break;
        default: message = "The security key did not finish. Check the device and touch it when requested."; break;
        }
    }
done:
    OPENSSL_cleanse(input, sizeof(input));
    if (pin) OPENSSL_cleanse((void *)pin, strlen(pin));
    if (device) { fido_dev_close(device); fido_dev_free(&device); }
    gboolean success = result != NULL;
    json_builder_begin_object(builder);
    if (result) {
        JsonNode *node = json_node_new(JSON_NODE_OBJECT);
        json_node_take_object(node, result);
        json_builder_set_member_name(builder, registration ? "enrollment" : "assertion");
        json_builder_add_value(builder, node);
    } else {
        json_builder_set_member_name(builder, "error"); json_builder_add_string_value(builder, "security_key_failed");
        json_builder_set_member_name(builder, "message"); json_builder_add_string_value(builder, message);
    }
    json_builder_end_object(builder);
    g_autoptr(JsonNode) response = json_builder_get_root(builder);
    g_autofree gchar *json = json_to_string(response, FALSE);
    puts(json);
    return success ? 0 : 1;
}
