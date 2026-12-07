/* SPDX-License-Identifier: Apache-2.0 */
#define main standalone_unlock_entrypoint
#include "standalone-unlock.c"
#undef main

static void test_credential_bound_request(void)
{
    g_autoptr(JsonObject) details=json_object_new();
    json_object_set_string_member(details,"ticket","single-operation-ticket");
    json_object_set_object_member(details,"fido2",json_object_new());
    g_assert_false(token_available(details));
    json_object_set_string_member(details,"fido2_credential","registered-credential");
    g_autoptr(GError) error=NULL;
    g_assert_null(unlock_params(details,TRUE,"device-pin",&error));
    g_assert_error(error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA);g_clear_error(&error);
    json_object_set_string_member(details,"fido2_generation","registration-version");
    g_assert_true(token_available(details));
    g_assert_null(unlock_params(details,TRUE,"",&error));g_clear_error(&error);
    g_autoptr(JsonObject) token=unlock_params(details,TRUE,"device-pin",&error);
    g_assert_no_error(error);
    g_assert_cmpuint(json_object_get_size(token),==,4);
    g_assert_cmpstr(field(token,"ticket"),==,"single-operation-ticket");
    g_assert_cmpstr(field(token,"fido2_credential"),==,"registered-credential");
    g_assert_cmpstr(field(token,"fido2_generation"),==,"registration-version");
    g_assert_cmpstr(field(token,"fido2_pin"),==,"device-pin");
    g_assert_false(json_object_has_member(token,"password"));
    g_autoptr(JsonObject) recovery=unlock_params(details,FALSE,"manual-passphrase",&error);
    g_assert_no_error(error);
    g_assert_cmpuint(json_object_get_size(recovery),==,2);
    g_assert_cmpstr(field(recovery,"password"),==,"manual-passphrase");
    g_assert_false(json_object_has_member(recovery,"fido2_generation"));
}

int main(int argc,char **argv)
{
    g_test_init(&argc,&argv,NULL);
    g_test_add_func("/standalone-unlock/credential-bound-request",test_credential_bound_request);
    return g_test_run();
}
