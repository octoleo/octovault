/* FIDO2 hmac-secret for a Tomb key or passphrase. SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include <fido.h>
#include <fido/err.h>
#include <json-glib/json-glib.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#define RP "io.vdm.octovault"
#define LEGACY_DOMAIN "OctoVault FIDO2 passphrase v1"
#define TOMB_DOMAIN "OctoVault FIDO2 Tomb key v2"
#define INPUT_LIMIT 32768
#define PASSWORD_LIMIT 4096

typedef struct {
    int version;
    unsigned char *credential; size_t credential_len;
    unsigned char salt[32], nonce[12], tag[16], ciphertext[PASSWORD_LIMIT];
    size_t ciphertext_len; char *vault_id;
} Enrollment;
static const char *failure="The FIDO2 operation could not complete.", *failure_code="fido2_failed";
static void wipe(void *p,size_t n){if(p)OPENSSL_cleanse(p,n);}
static void wipe_string(char *p){if(p){wipe(p,strlen(p));g_free(p);}}
static const char *string_member(JsonObject *o,const char *name){JsonNode *n=json_object_get_member(o,name);return n&&JSON_NODE_HOLDS_VALUE(n)&&json_node_get_value_type(n)==G_TYPE_STRING?json_node_get_string(n):NULL;}
static void wipe_member(JsonObject *o,const char *name){const char *s=string_member(o,name);if(s)wipe((void *)s,strlen(s));}
static void output(FILE *stream, JsonObject *o){JsonNode *n=json_node_new(JSON_NODE_OBJECT);json_node_take_object(n,o);JsonGenerator *g=json_generator_new();json_generator_set_root(g,n);char *s=json_generator_to_data(g,NULL);fputs(s,stream);fputc('\n',stream);fflush(stream);wipe_string(s);wipe_member(o,"password");g_object_unref(g);json_node_free(n);}
static gboolean fail(const char *code,const char *message){failure_code=code;failure=message;return FALSE;}
static gboolean valid_id(const char *id){return id&&*id&&strlen(id)<=64&&strspn(id,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")==strlen(id);}
static gboolean decode(JsonObject *o,const char *name,unsigned char **bytes,size_t *length,size_t min,size_t max){
    const char *s=string_member(o,name);if(!s||strlen(s)>max*2+8)return FALSE;
    gsize n=0;guchar *p=g_base64_decode(s,&n);char *canonical=g_base64_encode(p,n);
    gboolean ok=n>=min&&n<=max&&!strcmp(canonical,s);g_free(canonical);if(!ok){g_free(p);return FALSE;}*bytes=p;*length=n;return TRUE;
}
static gboolean decode_fixed(JsonObject *o,const char *name,unsigned char *out,size_t length){unsigned char *p=NULL;size_t n=0;if(!decode(o,name,&p,&n,length,length))return FALSE;memcpy(out,p,n);g_free(p);return TRUE;}
/* The saved format selects the unlock path. Both require the same hardware.
 * For version 2 the worker retains the encrypted Tomb key and only supplies
 * public credential metadata to this unprivileged device helper. */
static gboolean parse_enrollment(JsonObject *o, Enrollment *e)
{
    JsonNode *v = json_object_get_member(o, "version");
    const char *id = string_member(o, "vault_id");
    if (!v || !JSON_NODE_HOLDS_VALUE(v) || json_node_get_value_type(v) != G_TYPE_INT64 || !valid_id(id)) return FALSE;
    gint64 version = json_node_get_int(v);
    if ((version != 1 && version != 2) || json_object_get_size(o) != (version == 1 ? 7u : 4u))
        return FALSE;
    e->version = (int)version;
    e->vault_id = g_strdup(id);
    if (!decode(o, "credential", &e->credential, &e->credential_len, 1, 1024) ||
        !decode_fixed(o, "salt", e->salt, sizeof(e->salt))) return FALSE;
    if (version == 2) return TRUE;
    unsigned char *p = NULL;
    size_t n = 0;
    if (!decode_fixed(o, "nonce", e->nonce, sizeof(e->nonce)) ||
        !decode_fixed(o, "tag", e->tag, sizeof(e->tag)) ||
        !decode(o, "ciphertext", &p, &n, 1, PASSWORD_LIMIT)) return FALSE;
    memcpy(e->ciphertext, p, n);
    e->ciphertext_len = n;
    wipe(p, n);
    g_free(p);
    return TRUE;
}
static void add_bytes(JsonObject *o,const char *name,const void *bytes,size_t n){char *s=g_base64_encode(bytes,n);json_object_set_string_member(o,name,s);g_free(s);}
static JsonObject *serialize(const Enrollment *e)
{
    JsonObject *o = json_object_new();
    json_object_set_int_member(o, "version", e->version);
    json_object_set_string_member(o, "vault_id", e->vault_id);
    add_bytes(o, "credential", e->credential, e->credential_len);
    add_bytes(o, "salt", e->salt, sizeof(e->salt));
    if (e->version == 1) {
        add_bytes(o, "nonce", e->nonce, sizeof(e->nonce));
        add_bytes(o, "tag", e->tag, sizeof(e->tag));
        add_bytes(o, "ciphertext", e->ciphertext, e->ciphertext_len);
    }
    return o;
}
static gboolean fido_error(int rc){switch(rc){
case FIDO_ERR_PIN_INVALID:return fail("pin_invalid","The security key PIN is incorrect. Try again carefully; repeated failures can block the key.");
case FIDO_ERR_PIN_BLOCKED:case FIDO_ERR_PIN_AUTH_BLOCKED:return fail("pin_blocked","The security key PIN is blocked. Use your recovery passphrase.");
case FIDO_ERR_PIN_NOT_SET:return fail("pin_not_set","Set a FIDO2 PIN on your security key before adding it to OctoVault.");
case FIDO_ERR_ACTION_TIMEOUT:case FIDO_ERR_USER_ACTION_TIMEOUT:case FIDO_ERR_KEEPALIVE_CANCEL:return fail("cancelled","The security key operation was cancelled or timed out. Retry or use your recovery passphrase.");
case FIDO_ERR_NO_CREDENTIALS:return fail("wrong_key","This security key does not contain this vault credential. Connect the registered key or use your recovery passphrase.");
default:return fail("fido2_failed","The security key could not complete the operation. Check its connection or use your recovery passphrase.");}}
static fido_dev_t *open_device(void)
{
    fido_dev_info_t *list = fido_dev_info_new(16);
    fido_dev_t *selected = NULL;
    size_t count = 0;
    gboolean inaccessible = FALSE, unreadable = FALSE;
    if (!list || fido_dev_info_manifest(list, 16, &count) != FIDO_OK) {
        fail("device_scan_failed", "Unable to list FIDO2 devices.");
        goto done;
    }
    if (!count) {
        fail("device_missing", "No FIDO2 device was detected.");
        goto done;
    }
    for (size_t i = 0; i < count; i++) {
        const fido_dev_info_t *info = fido_dev_info_ptr(list, i);
        fido_dev_t *d = fido_dev_new();
        fido_cbor_info_t *ci = fido_cbor_info_new();
        if (!info || !d || !ci) {
            fido_dev_free(&d);
            fido_cbor_info_free(&ci);
            fail("device_scan_failed", "Unable to inspect FIDO2 devices.");
            goto reject;
        }
        fido_dev_set_timeout(d, 5000);
        if (fido_dev_open(d, fido_dev_info_path(info)) != FIDO_OK) {
            inaccessible = TRUE;
            fido_dev_free(&d);
            fido_cbor_info_free(&ci);
            continue;
        }
        gboolean supported = FALSE;
        if (fido_dev_get_cbor_info(d, ci) != FIDO_OK) unreadable = TRUE;
        else {
            char **extensions = fido_cbor_info_extensions_ptr(ci);
            for (size_t j = 0; j < fido_cbor_info_extensions_len(ci); j++)
                if (!strcmp(extensions[j], "hmac-secret")) supported = TRUE;
        }
        fido_cbor_info_free(&ci);
        if (supported && !selected) {
            selected = d;
            continue;
        }
        fido_dev_close(d);
        fido_dev_free(&d);
        if (supported) {
            fail("multiple_devices", "Connect only the security key you want to use, then try again.");
            goto reject;
        }
    }
    /* Only a successful capabilities query can establish missing support. */
    if (!selected) {
        if (unreadable) fail("device_info_failed", "Could not read the security key capabilities.");
        else if (inaccessible) fail("device_open_failed", "Could not open the security key as the vault owner.");
        else fail("unsupported_device", "No connected key advertises FIDO2 hmac-secret.");
    } else if (!fido_dev_has_pin(selected)) {
        fail("pin_not_set", "Set a FIDO2 PIN on your security key before adding it to OctoVault.");
        goto reject;
    } else fido_dev_set_timeout(selected, 45000);
    goto done;
reject:
    if (selected) { fido_dev_close(selected); fido_dev_free(&selected); }
done:
    if (list) fido_dev_info_free(&list, 16);
    return selected;
}
static gboolean create_credential(fido_dev_t *d,const char *pin,Enrollment *e){
fido_cred_t *c=fido_cred_new();unsigned char challenge[32],user[32];int rc=FIDO_ERR_INTERNAL;gboolean ok=FALSE;
if(!c||RAND_bytes(challenge,32)!=1||RAND_bytes(user,32)!=1)goto done;
if(fido_cred_set_type(c,COSE_ES256)!=FIDO_OK||fido_cred_set_clientdata_hash(c,challenge,32)!=FIDO_OK||fido_cred_set_rp(c,RP,"OctoVault")!=FIDO_OK||fido_cred_set_user(c,user,32,"octovault","OctoVault",NULL)!=FIDO_OK||fido_cred_set_extensions(c,FIDO_EXT_HMAC_SECRET)!=FIDO_OK||fido_cred_set_rk(c,FIDO_OPT_FALSE)!=FIDO_OK||fido_cred_set_uv(c,FIDO_OPT_TRUE)!=FIDO_OK)goto done;
rc=fido_dev_make_cred(d,c,pin);if(rc!=FIDO_OK)goto done;e->credential_len=fido_cred_id_len(c);if(!e->credential_len||e->credential_len>1024)goto done;e->credential=g_memdup2(fido_cred_id_ptr(c),e->credential_len);ok=TRUE;
done:wipe(challenge,32);wipe(user,32);fido_cred_free(&c);if(!ok)fido_error(rc);return ok;
}
/* With one allow-list entry CTAP permits the device to omit its credential
 * descriptor. The returned secret must still unlock the selected Tomb key
 * or authenticate the legacy GCM envelope. */
static gboolean matches_assertion(const fido_assert_t *a, const Enrollment *e)
{
    if (fido_assert_count(a) != 1 || (fido_assert_flags(a, 0) & 0x05) != 0x05 ||
        fido_assert_hmac_secret_len(a, 0) != 32) return FALSE;
    size_t id_length = fido_assert_id_len(a, 0);
    if (id_length && (id_length != e->credential_len ||
        CRYPTO_memcmp(fido_assert_id_ptr(a, 0), e->credential, id_length))) return FALSE;
    unsigned char rp_hash[32];
    unsigned int length = 0;
    const unsigned char *auth = fido_assert_authdata_raw_ptr(a, 0);
    return auth && fido_assert_authdata_raw_len(a, 0) >= 37 &&
        EVP_Digest(RP, strlen(RP), rp_hash, &length, EVP_sha256(), NULL) == 1 &&
        length == sizeof(rp_hash) && CRYPTO_memcmp(rp_hash, auth, sizeof(rp_hash)) == 0;
}

static gboolean derive(fido_dev_t *d, const char *pin, const Enrollment *e, unsigned char key[32])
{
    fido_assert_t *a = fido_assert_new();
    unsigned char challenge[32];
    int rc = FIDO_ERR_INTERNAL;
    gboolean ok = FALSE;
    EVP_PKEY_CTX *ctx = NULL;
    size_t n = 32;
    /* Some OpenSSL providers replace the previous HKDF info on a second
     * call. Pass the whole context once, including any NUL bytes in the ID. */
    g_autoptr(GString) context = g_string_new(e->version == 1 ? LEGACY_DOMAIN : TOMB_DOMAIN);
    if (e->version == 2) {
        g_string_append_printf(context, ":%s:", e->vault_id);
        g_string_append_len(context, (const char *)e->credential, e->credential_len);
    }

    if (!a || RAND_bytes(challenge, sizeof(challenge)) != 1 ||
        fido_assert_set_rp(a, RP) != FIDO_OK ||
        fido_assert_set_clientdata_hash(a, challenge, sizeof(challenge)) != FIDO_OK ||
        fido_assert_allow_cred(a, e->credential, e->credential_len) != FIDO_OK ||
        fido_assert_set_extensions(a, FIDO_EXT_HMAC_SECRET) != FIDO_OK ||
        fido_assert_set_hmac_salt(a, e->salt, sizeof(e->salt)) != FIDO_OK ||
        fido_assert_set_up(a, FIDO_OPT_TRUE) != FIDO_OK ||
        fido_assert_set_uv(a, FIDO_OPT_TRUE) != FIDO_OK) goto done;
    rc = fido_dev_get_assert(d, a, pin);
    if (rc != FIDO_OK) goto done;
    if (!matches_assertion(a, e)) { rc = FIDO_ERR_INVALID_SIG; goto done; }

    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    if (!ctx || EVP_PKEY_derive_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_hkdf_md(ctx, EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_salt(ctx, e->salt, sizeof(e->salt)) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_key(ctx, fido_assert_hmac_secret_ptr(a, 0), 32) <= 0 ||
        EVP_PKEY_CTX_add1_hkdf_info(ctx, (const unsigned char *)context->str, context->len) <= 0 ||
        EVP_PKEY_derive(ctx, key, &n) <= 0 || n != 32) goto done;
    ok = TRUE;
done:
    EVP_PKEY_CTX_free(ctx);
    wipe(challenge, sizeof(challenge));
    fido_assert_free(&a);
    if (!ok) { wipe(key, 32); fido_error(rc); }
    return ok;
}

/* Preserve the original v1 format. Never release unauthenticated plaintext. */
static gboolean open_legacy(Enrollment *e, const unsigned char key[32], unsigned char *password, size_t *length)
{
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int n = 0, total = 0;
    gboolean ok = FALSE;
    g_autofree char *aad = g_strconcat(LEGACY_DOMAIN, ":", e->vault_id, NULL);
    *length = 0;
    if (e->version != 1 || !c ||
        EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, e->nonce) != 1 ||
        EVP_DecryptUpdate(c, NULL, &n, (const unsigned char *)aad, strlen(aad)) != 1 ||
        EVP_DecryptUpdate(c, password, &total, e->ciphertext, e->ciphertext_len) != 1 ||
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, sizeof(e->tag), e->tag) != 1 ||
        EVP_DecryptFinal_ex(c, password + total, &n) != 1) goto done;
    total += n;
    if (!total || memchr(password, 0, total) || !g_utf8_validate((const char *)password, total, NULL))
        goto done;
    password[total] = 0;
    *length = (size_t)total;
    ok = TRUE;
done:
    if (!ok) wipe(password, PASSWORD_LIMIT + 1);
    EVP_CIPHER_CTX_free(c);
    return ok;
}

/* Only the explicit passphrase method creates a v1 envelope. Its original
 * vault binding, key derivation and encoding must also work with 1.5.3. */
static gboolean protect_passphrase(Enrollment *e, const unsigned char key[32],
                                  const unsigned char *password, size_t length)
{
    if (e->version != 1 || !length || length > PASSWORD_LIMIT ||
        RAND_bytes(e->nonce, sizeof(e->nonce)) != 1) return FALSE;
    g_autofree char *aad = g_strconcat(LEGACY_DOMAIN, ":", e->vault_id, NULL);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int n = 0, total = 0;
    gboolean ok = ctx &&
        EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, e->nonce) == 1 &&
        EVP_EncryptUpdate(ctx, NULL, &n, (const unsigned char *)aad, strlen(aad)) == 1 &&
        EVP_EncryptUpdate(ctx, e->ciphertext, &total, password, length) == 1 &&
        EVP_EncryptFinal_ex(ctx, e->ciphertext + total, &n) == 1 &&
        (size_t)(total + n) == length &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, sizeof(e->tag), e->tag) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (ok) e->ciphertext_len = length;
    return ok;
}

/* Tomb's pinentry input is a single text line. Encode all 256 derived bits
 * without allocating a second string or including a trailing newline. */
static size_t tomb_secret(const unsigned char key[32], unsigned char *password)
{
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < 32; i++) {
        password[2*i] = hex[key[i] >> 4];
        password[2*i + 1] = hex[key[i] & 15];
    }
    password[64] = 0;
    return 64;
}
#ifndef OCTOVAULT_FIDO_TEST
static volatile sig_atomic_t interrupted;
static void interrupt_io(int signo)
{
    (void)signo;
    interrupted = 1;
    close(STDIN_FILENO);
    close(STDOUT_FILENO);
}

static gboolean anonymous_root_pipe(int fd, gboolean output_pipe)
{
    struct stat info;
    char name[64], link[64];
    snprintf(name, sizeof(name), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(name, link, sizeof(link) - 1);
    if (n < 0 || (size_t)n >= sizeof(link) - 1) return FALSE;
    link[n] = 0;
    int flags = fcntl(fd, F_GETFL);
    return flags >= 0 && (flags & O_ACCMODE) == (output_pipe ? O_WRONLY : O_RDONLY) &&
        !fstat(fd, &info) && S_ISFIFO(info.st_mode) && info.st_uid == 0 && g_str_has_prefix(link, "pipe:[");
}

/* Only the privileged backend may start enrollment or opening. Drop its identity before
 * accepting a PIN or touching USB. No worker lock or secret FD travels on. */
static gboolean prepare_worker(const char *owner)
{
    if (getuid() != 0 || geteuid() != 0 || !anonymous_root_pipe(STDIN_FILENO, FALSE) ||
        !anonymous_root_pipe(STDOUT_FILENO, TRUE) || !owner || !*owner ||
        strspn(owner, "0123456789") != strlen(owner)) return FALSE;
    char *end = NULL;
    errno = 0;
    guint64 value = g_ascii_strtoull(owner, &end, 10);
    if (errno || *end || value >= G_MAXUINT32) return FALSE;
    pid_t parent = getppid();
    if (close_range(3, ~0U, 0) != 0 || clearenv() != 0) return FALSE;
    struct passwd *account = getpwuid((uid_t)value);
    if (!account) return FALSE;
    gid_t gid = account->pw_gid;
    /* A restricted root user namespace may prohibit setgroups entirely.
     * An already empty supplementary group list contains no inherited rights. */
    if (initgroups(account->pw_name, gid) < 0 && (errno != EPERM || getgroups(0, NULL) != 0)) return FALSE;
    if (setresgid(gid, gid, gid) < 0 || setresuid((uid_t)value, (uid_t)value, (uid_t)value) < 0) return FALSE;
    return !prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) && !prctl(PR_SET_DUMPABLE, 0) &&
        !prctl(PR_SET_PDEATHSIG, SIGTERM) && getppid() == parent;
}

static gboolean write_secret(const unsigned char *data, size_t length)
{
    size_t sent = 0;
    while (sent < length && !interrupted) {
        ssize_t n = write(STDOUT_FILENO, data + sent, length - sent);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return FALSE;
        sent += (size_t)n;
    }
    return sent == length && !interrupted;
}

int main(int argc, char **argv)
{
    struct rlimit limit = {0,0};
    if (setrlimit(RLIMIT_CORE, &limit) != 0 || prctl(PR_SET_DUMPABLE, 0) != 0) return 1;
    if (argc != 3) return 2;
    gboolean wrapping = !strcmp(argv[1], "enroll-passphrase");
    gboolean enrolling = wrapping || !strcmp(argv[1], "enroll");
    if (!enrolling && strcmp(argv[1], "open")) return 2;
    struct sigaction sig = {.sa_handler = interrupt_io};
    sigemptyset(&sig.sa_mask);
    if (sigaction(SIGTERM, &sig, NULL) || sigaction(SIGINT, &sig, NULL) || signal(SIGPIPE, SIG_IGN) == SIG_ERR) return 1;
    if (!prepare_worker(argv[2])) return 1;
    char input[INPUT_LIMIT + 1] = {0}, pin[64] = {0};
    unsigned char key[32] = {0}, password[PASSWORD_LIMIT + 1] = {0};
    size_t used = 0, password_len = 0;
    gboolean ok = FALSE;
    JsonParser *parser = json_parser_new();
    JsonObject *request = NULL;
    fido_dev_t *device = NULL;
    Enrollment e = {0};
    while (!interrupted && used < sizeof(input)) {
        ssize_t n = read(STDIN_FILENO, input + used, sizeof(input) - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) goto done;
        if (n == 0) break;
        used += (size_t)n;
    }
    if (interrupted || used > INPUT_LIMIT || memchr(input, 0, used) ||
        !json_parser_load_from_data(parser, input, used, NULL) ||
        !JSON_NODE_HOLDS_OBJECT(json_parser_get_root(parser))) {
        fail("invalid_request", "The FIDO2 request is invalid."); goto done;
    }
    request = json_node_get_object(json_parser_get_root(parser));
    const char *supplied = string_member(request, "pin"), *id = string_member(request, "id");
    if (!valid_id(id) || json_object_get_size(request) != (enrolling && !wrapping ? 2u : 3u)) {
        fail("invalid_request", "The FIDO2 request is invalid."); goto done;
    }
    if (!supplied || !*supplied || strlen(supplied) >= sizeof(pin)) {
        fail("pin_required", "Enter the FIDO2 PIN for your security key."); goto done;
    }
    memcpy(pin, supplied, strlen(supplied));
    if (enrolling) {
        e.version = wrapping ? 1 : 2;
        e.vault_id = g_strdup(id);
        if (wrapping) {
            const char *original = string_member(request, "password");
            if (!original || !*original || strlen(original) > PASSWORD_LIMIT || strpbrk(original, "\r\n")) {
                fail("invalid_request", "A valid vault passphrase is required."); goto done;
            }
            password_len = strlen(original);
            memcpy(password, original, password_len);
        }
        if (RAND_bytes(e.salt, sizeof(e.salt)) != 1) goto done;
    } else {
        JsonNode *n = json_object_get_member(request, "enrollment");
        if (!n || !JSON_NODE_HOLDS_OBJECT(n) ||
            !parse_enrollment(json_node_get_object(n), &e) || strcmp(e.vault_id, id)) {
            fail("invalid_enrollment", "The saved enrollment does not match the selected vault."); goto done;
        }
    }
    wipe_member(request, "pin"); wipe_member(request, "password"); wipe(input, sizeof(input));
    g_clear_object(&parser); request = NULL;
    if (interrupted) goto done;
    fido_init(0);
    device = open_device();
    /* A just-connected key can appear before owner permissions are ready.
     * Retry discovery once, never a PIN, touch or credential operation. */
    if (!device && !interrupted && (!strcmp(failure_code, "device_missing") ||
        !strcmp(failure_code, "device_open_failed") || !strcmp(failure_code, "device_info_failed"))) {
        g_usleep(250000);
        if (!interrupted) device = open_device();
    }
    if (!device || interrupted || (enrolling && !create_credential(device, pin, &e)) ||
        interrupted || !derive(device, pin, &e, key) || interrupted) goto done;
    if (e.version == 2) {
        password_len = tomb_secret(key, password);
    } else {
        if (wrapping) {
            if (!protect_passphrase(&e, key, password, password_len)) goto done;
            wipe(password, sizeof(password));
        }
        /* Always return the decrypted result, so enrollment verifies the
         * actual protected copy against the vault before publishing it. */
        if (!open_legacy(&e, key, password, &password_len)) {
            fail("invalid_enrollment", "The security key could not decrypt this enrollment."); goto done;
        }
    }
    /* stdout is exclusively the anonymous secret pipe, even during setup.
     * Only registration metadata, encrypted data and safe errors go to the
     * worker's private status file. */
    if (!interrupted && enrolling) {
        JsonObject *result = json_object_new();
        json_object_set_object_member(result, "enrollment", serialize(&e));
        output(stderr, result);
        if (ferror(stderr)) goto done;
    }
    if (!interrupted) ok = write_secret(password, password_len);
done:
    wipe(input, sizeof(input)); wipe(password, sizeof(password)); wipe(key, sizeof(key)); wipe(pin, sizeof(pin));
    if (request) { wipe_member(request, "pin"); wipe_member(request, "password"); }
    g_clear_object(&parser);
    if (device) { fido_dev_close(device); fido_dev_free(&device); }
    g_free(e.credential); g_free(e.vault_id); wipe(&e, sizeof(e));
    if (!ok && !interrupted) {
        JsonObject *result = json_object_new();
        json_object_set_string_member(result, "error", failure_code);
        json_object_set_string_member(result, "message", failure);
        output(stderr, result);
    }
    return ok ? 0 : 1;
}
#endif
