/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include <glib/gstdio.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
static gchar *policy_path, *passwd_path;
static gint64 rate_clock, rate_clock_step;

static gint64 test_rate_now(void)
{
    gint64 now = rate_clock;
    rate_clock += rate_clock_step;
    return now;
}

#define OV_APP_RATE_NOW() test_rate_now()
#define OV_ACCESS_PATH policy_path
#define OV_ACCESS_PASSWD_PATH passwd_path
#define main octovault_daemon_entrypoint
#include "../../src/service/daemon.c"
#undef main

static const gchar saved_code[] = "D0D9975004144E159B7B3E6401E93408";
static const gchar new_code[] = "C1C8CCD2F6EA40E99517BF325C220EDA";
static gchar *directory;

static Pending caller(void)
{
    return (Pending){ .uid = 1000, .sender = ":1.12", .session_path = "/session/12",
        .display_user_path = "/user/1000", .session_active = TRUE, .duration = 90,
        .policy_revision = 8, .sender_revision = 7, .session_revision = 6, .display_revision = 5 };
}

static JsonObject *data_of(JsonNode *response)
{
    return app_key_object(json_node_get_object(response), "data");
}

static gchar *issue(Pending *p, JsonObject *store, const char *new_mode)
{
    g_autoptr(JsonObject) params = json_object_new();
    if (new_mode) json_object_set_string_member(params, "mode", new_mode);
    g_autoptr(JsonNode) response = new_mode ? app_factor_configure_begin(p, store, params) : app_factor_begin(p, store, "system");
    g_assert_nonnull(data_of(response));
    g_assert_cmpint(json_object_get_int_member(data_of(response), "expires_in_seconds"), ==, APP_FACTOR_LIFETIME / G_USEC_PER_SEC);
    g_assert_cmpint(json_object_get_int_member(data_of(response), "expires_monotonic_usec"), >, g_get_monotonic_time());
    g_assert_true(app_factor_has_challenge(p->sender));
    return g_strdup(app_key_string(data_of(response), "challenge"));
}

static void challenge_bindings(void)
{
    Pending p = caller();
    g_autoptr(JsonObject) store = access_store_empty();
    g_autoptr(JsonObject) params = json_object_new();
    for (guint i = 0; i != 11; i++) {
        g_autofree gchar *nonce = issue(&p, store, "admin");
        json_object_set_string_member(params, "challenge", nonce);
        Pending other = p;
        switch (i) {
        case 0: other.uid++; break;
        case 1: other.sender = ":1.13"; break;
        case 2: other.session_path = "/session/3"; break;
        case 3: other.display_user_path = "/user/1001"; break;
        case 4: other.policy_revision++; break;
        case 5: other.sender_revision++; break;
        case 6: other.session_revision++; break;
        case 7: other.display_revision++; break;
        case 8: ((AppChallenge *)g_hash_table_lookup(app_challenges, p.sender))->expires = 0; break;
        case 9: app_factor_revoke_session(other.session_path); break;
        default: app_factor_revoke_sender(other.sender); break;
        }
        g_assert_null(app_factor_take(&other, store, params, TRUE));
        if (i == 1) {
            AppChallenge *c = app_factor_take(&p, store, params, TRUE);
            g_assert_nonnull(c); app_factor_challenge_free(c);
        }
        g_assert_null(app_factor_take(&p, store, params, TRUE));
    }
    g_autofree gchar *nonce = issue(&p, store, "admin");
    json_object_set_string_member(params, "challenge", nonce);
    g_assert_null(app_factor_take(&p, store, params, FALSE));
    app_factor_revoke_all();
}

static void memory_hard_pin_and_input(void)
{
    guchar salt[16] = {0}, digest[32], other[32];
    g_assert_true(app_factor_pin_hash("613578", salt, digest));
    g_assert_true(app_factor_pin_hash("813578", salt, other));
    g_assert_cmpint(CRYPTO_memcmp(digest, other, 32), !=, 0);
    salt[1] = 2;
    g_assert_true(app_factor_pin_hash("613578", salt, other));
    g_assert_cmpint(CRYPTO_memcmp(digest, other, 32), !=, 0);
    g_assert_false(app_factor_pin_valid("123"));
    g_assert_false(app_factor_pin_valid("1234567890123"));
    g_assert_false(app_factor_pin_valid("2a8621"));
    g_assert_true(app_factor_recovery_hash(saved_code, digest));
    g_assert_true(app_factor_recovery_hash("d0d9-9750 0414-4e15-9b7b-3e64-01e9-3408", other));
    g_assert_cmpmem(digest, 32, other, 32);
    g_assert_false(app_factor_recovery_hash("", digest));
}

static JsonObject *signed_proof(EVP_PKEY *key, const char *rp, unsigned char flags, const guchar *nonce)
{
    unsigned char auth[2 + 37] = {0x58, 37};
    unsigned int size = 0;
    g_assert_cmpint(EVP_Digest(rp, strlen(rp), auth + 2, &size, EVP_sha256(), NULL), ==, 1);
    auth[34] = flags;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    g_assert_cmpint(EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, key), ==, 1);
    g_assert_cmpint(EVP_DigestSignUpdate(ctx, auth + 2, 37), ==, 1);
    g_assert_cmpint(EVP_DigestSignUpdate(ctx, nonce, 32), ==, 1);
    unsigned char sig[128];
    size_t length = sizeof(sig);
    g_assert_cmpint(EVP_DigestSignFinal(ctx, sig, &length), ==, 1);
    EVP_MD_CTX_free(ctx);
    JsonObject *proof = json_object_new();
    app_key_bytes(proof, "signature", sig, length);
    app_key_bytes(proof, "authdata", auth, sizeof(auth));
    return proof;
}

static void hardware_assertion_semantics(void)
{
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
    g_assert_nonnull(key);
    guchar pub[65], nonce[32];
    size_t len = 0;
    g_assert_cmpint(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof(pub), &len), ==, 1);
    g_assert_cmpuint(len, ==, 65);
    g_assert_cmpuint(pub[0], ==, 4);
    g_assert_cmpint(RAND_bytes(nonce, sizeof(nonce)), ==, 1);
    g_autofree gchar *public_key = g_base64_encode(pub + 1, 64), *challenge = g_base64_encode(nonce, 32);
    g_autoptr(JsonObject) proof = signed_proof(key, OV_APP_RP, 5, nonce);
    g_assert_true(app_key_verify(public_key, challenge, proof));
    g_autofree gchar *different = app_factor_nonce();
    g_assert_false(app_key_verify(public_key, different, proof));
    g_assert_false(app_key_verify("bad", challenge, proof));
    for (guint flags = 0; flags <= 4; flags++) {
        g_autoptr(JsonObject) weak = signed_proof(key, OV_APP_RP, flags, nonce);
        g_assert_false(app_key_verify(public_key, challenge, weak));
    }
    g_autoptr(JsonObject) wrong_rp = signed_proof(key, "other.example", 5, nonce);
    g_assert_false(app_key_verify(public_key, challenge, wrong_rp));
    EVP_PKEY_free(key);
}

static void private_storage_and_recovery(void)
{
    if (geteuid() != 0) { g_test_skip("Root-private policy and throttle records require a root-owned /run."); return; }
    Pending p = caller();
    g_autoptr(JsonObject) store = access_store_empty(), params = json_object_new();
    g_autofree gchar *nonce = issue(&p, store, "pin");
    json_object_set_string_member(params, "challenge", nonce);
    json_object_set_string_member(params, "new_recovery_code", saved_code);
    json_object_set_string_member(params, "new_pin", "829442");
    gboolean changed = FALSE;
    g_autoptr(JsonNode) updated = app_factor_configure_finish(&p, store, params, &changed);
    g_assert_true(changed); g_assert_nonnull(data_of(updated));
    g_assert_cmpstr(app_factor_mode(store, 1000), ==, "pin");
    g_autofree gchar *disk = NULL;
    g_assert_true(g_file_get_contents(policy_path, &disk, NULL, NULL));
    g_assert_null(strstr(disk, "829442")); g_assert_null(strstr(disk, saved_code));
    json_object_set_string_member(params, "pin", "129442");
    g_autofree gchar *attempt = issue(&p, store, NULL);
    json_object_set_string_member(params, "challenge", attempt);
    g_autoptr(GError) error = NULL;
    /* The wrong PIN is submitted just before a second boundary. Simulate a
     * 250-ms verification so the next call tests the entire post-check delay. */
    rate_clock = G_GINT64_CONSTANT(1700000000900000);
    rate_clock_step = 250000;
    g_assert_null(app_factor_verify(&p, store, params, &error));
    g_assert_nonnull(error); g_clear_error(&error);
    const gint64 retry_at = G_GINT64_CONSTANT(1700000002150000);
    rate_clock = retry_at - 1; rate_clock_step = 0;
    g_autofree gchar *retry = issue(&p, store, NULL);
    json_object_set_string_member(params, "challenge", retry);
    json_object_set_string_member(params, "pin", "829442");
    g_assert_null(app_factor_verify(&p, store, params, &error));
    g_assert_error(error, G_IO_ERROR, G_IO_ERROR_BUSY); g_clear_error(&error);
    rate_clock = retry_at;
    g_autofree gchar *last = issue(&p, store, NULL);
    json_object_set_string_member(params, "challenge", last);
    p.duration = 250;
    g_autofree gchar *scope = app_factor_verify(&p, store, params, &error);
    g_assert_cmpstr(scope, ==, "system"); g_assert_cmpuint(p.duration, ==, 90);
    g_assert_null(app_factor_verify(&p, store, params, &error)); g_clear_error(&error);
    g_autofree gchar *recover = issue(&p, store, "pin");
    json_object_set_string_member(params, "challenge", recover);
    json_object_set_string_member(params, "recovery_code", saved_code);
    json_object_set_string_member(params, "new_pin", "381622");
    json_object_set_string_member(params, "new_recovery_code", new_code);
    g_autoptr(JsonNode) replaced = app_factor_configure_finish(&p, store, params, &changed);
    g_assert_true(changed); g_assert_nonnull(data_of(replaced));
    g_autofree gchar *replay = issue(&p, store, "none");
    json_object_set_string_member(params, "challenge", replay);
    g_autoptr(JsonNode) denied = app_factor_configure_finish(&p, store, params, &changed);
    g_assert_false(changed); g_assert_null(data_of(denied));
    g_assert_true(g_file_set_contents(passwd_path, "replacement:x:1000:1000::/home/new:/bin/sh\n", -1, NULL));
    g_assert_null(app_factor_mode(store, 1000));
    app_factor_revoke_all();
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    fido_init(0);
    directory = g_strdup(geteuid() ? "/tmp/ov-factors-XXXXXX" : "/run/ov-factors-XXXXXX");
    g_assert_nonnull(g_mkdtemp(directory));
    policy_path = g_build_filename(directory, "access.json", NULL);
    passwd_path = g_build_filename(directory, "passwd", NULL);
    g_assert_true(g_file_set_contents(passwd_path, "alice:x:1000:1000::/home/alice:/bin/bash\n", -1, NULL));
    g_test_add_func("/app-factors/connection-session-and-replay", challenge_bindings);
    g_test_add_func("/app-factors/pin-and-recovery-format", memory_hard_pin_and_input);
    g_test_add_func("/app-factors/fido-signature-presence-verification-rp", hardware_assertion_semantics);
    g_test_add_func("/app-factors/persistent-rate-and-rotation", private_storage_and_recovery);
    int status = g_test_run();
    g_autofree gchar *rate = g_build_filename(directory, "app-attempts-1000", NULL);
    g_unlink(rate); g_unlink(passwd_path); g_unlink(policy_path); g_rmdir(directory);
    g_free(passwd_path); g_free(policy_path); g_free(directory);
    return status;
}
