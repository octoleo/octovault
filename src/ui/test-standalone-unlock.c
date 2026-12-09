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

static void test_transport_outcomes(void)
{
    g_autoptr(GError) timeout = g_error_new_literal(G_DBUS_ERROR, G_DBUS_ERROR_NO_REPLY, "Timed out");
    g_autoptr(GError) denied = g_error_new_literal(G_DBUS_ERROR, G_DBUS_ERROR_ACCESS_DENIED, "Denied");
    g_autoptr(GError) cancelled = g_error_new_literal(G_IO_ERROR, G_IO_ERROR_CANCELLED, "Cancelled");
    g_autoptr(GError) busy = g_dbus_error_new_for_dbus_error(OV_INTERFACE ".Busy", "Busy");
    g_assert_true(retryable_transport(timeout));
    g_assert_true(retryable_transport(busy));
    g_assert_false(retryable_transport(denied));
    g_assert_false(retryable_transport(cancelled));
}

static void initialize_prompt(Prompt *p)
{
    p->automatic = TRUE;
    p->outcome = OV_PROMPT_DISMISSED;
    p->loop = g_main_loop_new(NULL, FALSE);
    p->cancel = g_cancellable_new();
    show_prompt(p);
}

static void release_prompt(Prompt *p)
{
    gtk_window_destroy(p->window);
    g_object_unref(p->cancel);
    g_main_loop_unref(p->loop);
}

static void test_prompt_outcomes(void)
{
    if (!gtk_init_check()) { g_test_skip("A GTK display is required for prompt transitions"); return; }
    const struct {
        const gchar *code;
        OvPromptExit outcome;
        gboolean closed, credential_retry;
    } cases[] = {
        {"TASK_OFFER_EXPIRED", OV_PROMPT_RETRY, TRUE, FALSE},
        {"AUTH_AGENT_UNAVAILABLE", OV_PROMPT_RETRY, TRUE, FALSE},
        {"AUTH_CANCELLED", OV_PROMPT_DISMISSED, TRUE, FALSE},
        {"TASK_CREDENTIAL_DENIED", OV_PROMPT_DISMISSED, FALSE, TRUE},
        {"TASK_FAILED", OV_PROMPT_ACTION_REQUIRED, FALSE, FALSE}
    };
    for (guint i = 0; i < G_N_ELEMENTS(cases); i++) {
        Prompt p = {0};
        initialize_prompt(&p);
        Request request = { .prompt = &p, .submit = TRUE };
        g_autoptr(GTask) task = g_task_new(NULL, NULL, NULL, NULL);
        g_task_set_task_data(task, &request, NULL);
        g_task_return_new_error(task, G_IO_ERROR, task_error(cases[i].code), "Operation needs attention.");
        completed(NULL, G_ASYNC_RESULT(task), &p);
        g_assert_cmpint(p.outcome, ==, cases[i].outcome);
        g_assert_cmpint(p.closing, ==, cases[i].closed);
        g_assert_cmpint(p.renew, ==, cases[i].credential_retry);
        g_assert_false(p.busy);
        if (!p.closing) close_prompt(NULL, &p);
        release_prompt(&p);
    }
    Prompt p = {0};
    initialize_prompt(&p);
    cancel_clicked(NULL, &p);
    g_assert_cmpint(p.outcome, ==, OV_PROMPT_DISMISSED);
    release_prompt(&p);

    p = (Prompt){0};
    initialize_prompt(&p);
    Request request = { .prompt = &p, .submit = TRUE };
    g_autoptr(GTask) success = g_task_new(NULL, NULL, NULL, NULL);
    g_task_set_task_data(success, &request, NULL);
    g_task_return_pointer(success, json_object_new(), (GDestroyNotify)json_object_unref);
    completed(NULL, G_ASYNC_RESULT(success), &p);
    g_assert_true(p.closing);
    g_assert_cmpint(p.outcome, ==, OV_PROMPT_OPENED);
    release_prompt(&p);
}

int main(int argc,char **argv)
{
    g_test_init(&argc,&argv,NULL);
    g_test_add_func("/standalone-unlock/credential-bound-request",test_credential_bound_request);
    g_test_add_func("/standalone-unlock/delivery-outcomes", test_prompt_outcomes);
    g_test_add_func("/standalone-unlock/transport-outcomes", test_transport_outcomes);
    return g_test_run();
}
