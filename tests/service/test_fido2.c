/* SPDX-License-Identifier: Apache-2.0
 * Real libfido2 objects and OpenSSL, with hardware exchanges replaced.
 */
#include <fido.h>
#include <glib.h>
static int token_create(fido_dev_t *, fido_cred_t *, const char *);
static int token_assert(fido_dev_t *, fido_assert_t *, const char *);
#define fido_dev_make_cred token_create
#define fido_dev_get_assert token_assert
static gboolean wrong_id;
static size_t token_id_length(const fido_assert_t *a,size_t i){return wrong_id?4:fido_assert_id_len(a,i);}
static const unsigned char *token_id(const fido_assert_t *a,size_t i){
    static const unsigned char other[]={9,2,3,4};return wrong_id?other:fido_assert_id_ptr(a,i);
}
#define fido_assert_id_len token_id_length
#define fido_assert_id_ptr token_id
#define OCTOVAULT_FIDO_TEST
#include "../../src/service/fido2.c"
static int token_result=FIDO_OK;
static guint exchanges;
static unsigned char flags=5, secret[32]={7};
static gboolean wrong_rp;
static int token_create(fido_dev_t *d,fido_cred_t *c,const char *pin){
    (void)d;exchanges++;g_assert_cmpstr(pin,==,"123456");g_assert_cmpstr(fido_cred_rp_id(c),==,RP);
    if(token_result!=FIDO_OK)return token_result;
    const unsigned char id[]={1,2,3,4};return fido_cred_set_id(c,id,sizeof(id));
}
static int token_assert(fido_dev_t *d,fido_assert_t *a,const char *pin){
    (void)d;exchanges++;g_assert_cmpstr(pin,==,"123456");g_assert_cmpstr(fido_assert_rp_id(a),==,RP);
    if(token_result!=FIDO_OK)return token_result;
    unsigned char data[37]={0};data[32]=flags;
    unsigned int digest_len=0;g_assert_cmpint(EVP_Digest(RP,strlen(RP),data,&digest_len,EVP_sha256(),NULL),==,1);
    if(wrong_rp)data[0]^=1;
    g_assert_cmpint(fido_assert_set_count(a,1),==,FIDO_OK);
    g_assert_cmpint(fido_assert_set_authdata_raw(a,0,data,sizeof(data)),==,FIDO_OK);
    return fido_assert_set_hmac_secret(a,0,secret,sizeof(secret));
}
static void release(Enrollment *e){g_free(e->credential);g_free(e->vault_id);wipe(e,sizeof(*e));}
static void fixture(Enrollment *e, unsigned char key[32])
{
    e->version = 2;
    e->vault_id = g_strdup("documents");
    memset(e->salt, 3, sizeof(e->salt));
    token_result = FIDO_OK;
    flags = 5;
    exchanges = 0;
    g_assert_true(create_credential(NULL, "123456", e));
    g_assert_true(derive(NULL, "123456", e, key));
    g_assert_cmpuint(exchanges, ==, 2);
}

static void round_trip(void)
{
    Enrollment e = {0}, decoded = {0};
    unsigned char key[32], other[32], text[65];
    fixture(&e, key);
    JsonObject *json = serialize(&e);
    g_assert_cmpuint(json_object_get_size(json), ==, 4);
    g_assert_cmpint(json_object_get_int_member(json, "version"), ==, 2);
    g_assert_false(json_object_has_member(json, "ciphertext"));
    g_assert_false(json_object_has_member(json, "password"));
    g_assert_true(parse_enrollment(json, &decoded));
    json_object_unref(json);
    g_assert_true(derive(NULL, "123456", &decoded, other));
    g_assert_cmpmem(key, 32, other, 32);
    g_assert_cmpuint(tomb_secret(other, text), ==, 64);
    g_assert_cmpstr((char *)text, ==, "c3376955c95429a4bca6759d6b796a68d335b5225b8b849a000db7fe3e938bcb");
    for (guint i = 0; i < 3; i++) {
        unsigned char *changed = i == 0 ? decoded.salt : i == 1 ? decoded.credential :
            (unsigned char *)decoded.vault_id;
        changed[0] ^= 1;
        g_assert_true(derive(NULL, "123456", &decoded, other));
        g_assert_cmpint(memcmp(key, other, 32), !=, 0);
        changed[0] ^= 1;
    }
    release(&e);
    release(&decoded);
    wipe(key, sizeof(key));
    wipe(other, sizeof(other));
    wipe(text, sizeof(text));
}

/* Fixed 1.5.3 test enrollment, created independently of the reader with
 * the simulated hmac-secret above. No production legacy writer is needed. */
static void legacy(void)
{
    Enrollment e = {0};
    unsigned char key[32], text[PASSWORD_LIMIT + 1];
    size_t n = 0;
    JsonObject *json = json_object_new();
    json_object_set_int_member(json, "version", 1);
    json_object_set_string_member(json, "vault_id", "documents");
    json_object_set_string_member(json, "credential", "AQIDBA==");
    json_object_set_string_member(json, "salt", "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=");
    json_object_set_string_member(json, "nonce", "BAQEBAQEBAQEBAQE");
    json_object_set_string_member(json, "tag", "l7Cxcx0eeDctc5IqaFh52w==");
    json_object_set_string_member(json, "ciphertext", "NiiWc/HGuWaSaixmO/5044k=");
    g_assert_true(parse_enrollment(json, &e));
    json_object_unref(json);
    token_result = FIDO_OK;
    flags = 5;
    g_assert_true(derive(NULL, "123456", &e, key));
    g_assert_true(open_legacy(&e, key, text, &n));
    g_assert_cmpstr((char *)text, ==, "recovery password");
    g_assert_cmpuint(n, ==, strlen("recovery password"));
    for (guint i = 0; i < 5; i++) {
        unsigned char *changed = i == 0 ? e.tag : i == 1 ? e.ciphertext :
            i == 2 ? e.nonce : i == 3 ? key : (unsigned char *)e.vault_id;
        changed[0] ^= 1;
        memset(text, 0xa5, sizeof(text));
        g_assert_false(open_legacy(&e, key, text, &n));
        g_assert_cmpuint(n, ==, 0);
        for (guint j = 0; j < sizeof(text); j++) g_assert_cmpuint(text[j], ==, 0);
        changed[0] ^= 1;
    }
    e.salt[0] ^= 1;
    g_assert_true(derive(NULL, "123456", &e, key));
    g_assert_false(open_legacy(&e, key, text, &n));
    release(&e);
    wipe(key, sizeof(key));
}

static void pin_presence(void){
    Enrollment e={0};unsigned char key[32];fixture(&e,key);token_result=FIDO_ERR_PIN_INVALID;exchanges=0;
    g_assert_false(derive(NULL,"123456",&e,key));g_assert_cmpstr(failure_code,==,"pin_invalid");g_assert_cmpuint(exchanges,==,1);
    token_result=FIDO_OK;flags=1;g_assert_false(derive(NULL,"123456",&e,key));flags=4;g_assert_false(derive(NULL,"123456",&e,key));
    flags=5;wrong_rp=TRUE;g_assert_false(derive(NULL,"123456",&e,key));wrong_rp=FALSE;
    wrong_id=TRUE;g_assert_false(derive(NULL,"123456",&e,key));wrong_id=FALSE;
    token_result=FIDO_ERR_KEEPALIVE_CANCEL;g_assert_false(derive(NULL,"123456",&e,key));g_assert_cmpstr(failure_code,==,"cancelled");release(&e);wipe(key,32);
}
static void malformed(void)
{
    Enrollment e = {0}, bad = {0};
    unsigned char key[32];
    fixture(&e, key);
    JsonObject *json = serialize(&e);
    json_object_set_int_member(json, "version", 3);
    g_assert_false(parse_enrollment(json, &bad));
    json_object_set_int_member(json, "version", 1);
    g_assert_false(parse_enrollment(json, &bad));
    json_object_set_int_member(json, "version", 2);
    json_object_set_string_member(json, "ciphertext", "invalid");
    g_assert_false(parse_enrollment(json, &bad));
    json_object_remove_member(json, "ciphertext");
    json_object_set_string_member(json, "credential", "!!AA==");
    g_assert_false(parse_enrollment(json, &bad));
    release(&bad);
    json_object_set_string_member(json, "vault_id", "../documents");
    g_assert_false(parse_enrollment(json, &bad));
    release(&bad);
    json_object_unref(json);
    release(&e);
    wipe(key, sizeof(key));
}

int main(int argc,char **argv){
    g_test_init(&argc,&argv,NULL);fido_init(0);(void)open_device;(void)output;(void)wipe_string;
    g_test_add_func("/fido2/round-trip",round_trip);g_test_add_func("/fido2/legacy",legacy);g_test_add_func("/fido2/pin-presence-cancel",pin_presence);g_test_add_func("/fido2/malformed",malformed);return g_test_run();
}
