/* SPDX-License-Identifier: Apache-2.0 */
/* Test-only CTAP transport for disposable Tomb integration tests. The build
 * and Debian packaging never link this translation unit into an installed
 * executable. All framing, identity dropping, KDF and AEAD are production. */
#define _GNU_SOURCE
#include <fido.h>
#include <openssl/evp.h>
#include <string.h>
#include <unistd.h>
static int fixture_manifest(fido_dev_info_t *list,size_t max,size_t *n)
{
    (void)list;
    if (!getuid() || getuid() != geteuid()) return FIDO_ERR_INTERNAL;
    *n = max ? 1 : 0;
    return FIDO_OK;
}
static int fixture_open(fido_dev_t *dev,const char *path)
{ (void)dev; (void)path; return FIDO_OK; }
static int fixture_info(fido_dev_t *dev,fido_cbor_info_t *info)
{ (void)dev; (void)info; return FIDO_OK; }
static char **fixture_extensions(const fido_cbor_info_t *info)
{ (void)info; static char *list[]={"hmac-secret"};return list; }
static size_t fixture_ext_count(const fido_cbor_info_t *info)
{ (void)info;return 1; }
static bool fixture_pin(const fido_dev_t *dev) { (void)dev;return true; }
static const unsigned char fixture_id[]={4,7,2,1,8,6,3,4};
static int fixture_make(fido_dev_t *dev,fido_cred_t *cred,const char *pin)
{
    (void)dev;
    return !pin || strcmp(pin,"123456") ? FIDO_ERR_PIN_INVALID :
        fido_cred_set_id(cred,fixture_id,sizeof(fixture_id));
}
static int fixture_get(fido_dev_t *dev,fido_assert_t *a,const char *pin)
{
    (void)dev;
    if (!pin || strcmp(pin,"123456")) return FIDO_ERR_PIN_INVALID;
    const char *rp=fido_assert_rp_id(a);
    unsigned char data[37]={0},secret[32]={9};unsigned int length;
    if (!rp || EVP_Digest(rp,strlen(rp),data,&length,EVP_sha256(),NULL)!=1) return FIDO_ERR_INTERNAL;
    data[32]=0x05;
    if(fido_assert_set_count(a,1)!=FIDO_OK || fido_assert_set_authdata_raw(a,0,data,sizeof(data))!=FIDO_OK) return FIDO_ERR_INTERNAL;
    return fido_assert_set_hmac_secret(a,0,secret,sizeof(secret));
}
#define fido_dev_info_manifest fixture_manifest
#define fido_dev_open fixture_open
#define fido_dev_get_cbor_info fixture_info
#define fido_cbor_info_extensions_ptr fixture_extensions
#define fido_cbor_info_extensions_len fixture_ext_count
#define fido_dev_has_pin fixture_pin
#define fido_dev_make_cred fixture_make
#define fido_dev_get_assert fixture_get
#include "../../src/service/fido2.c"
