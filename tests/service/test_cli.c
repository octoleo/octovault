/* SPDX-License-Identifier: Apache-2.0 */
#define main octovault_cli_entrypoint
#include "../../src/service/cli.c"
#undef main

static void verified_close_warning_output(void)
{
    if (g_test_subprocess()) {
        g_autoptr(JsonParser) parser = json_parser_new();
        g_assert_true(json_parser_load_from_data(parser,
            "{\"ok\":true,\"data\":{\"status\":\"closed\",\"warnings\":[{\"code\":\"after_close_hook_failed\","
            "\"message\":\"The vault is closed, but its after-lock script failed.\"}]}}", -1, NULL));
        print_response(json_parser_get_root(parser), FALSE);
        print_response(json_parser_get_root(parser), TRUE);
        return;
    }
    g_test_trap_subprocess(NULL, 5 * G_USEC_PER_SEC, 0);
    g_test_trap_assert_passed();
    g_test_trap_assert_stdout("*status: closed*warnings:*The vault is closed, but its after-lock script failed.*"
                              "\"warnings\":[{\"code\":\"after_close_hook_failed\"*");
}

static void typed_options(void)
{
    gchar *args[] = { "backup", "save", "--source", "/path with spaces", "--source", "/etc",
        "--one-file-system", "--no-metered", "--boot-delay-sec", "3600", "--retention", "{\"keep_daily\":7}" };
    GError *error = NULL;
    gchar *encoded = make_request(G_N_ELEMENTS(args), args, &error);
    g_assert_no_error(error); g_assert_nonnull(encoded);
    JsonParser *parser = json_parser_new();
    g_assert_true(json_parser_load_from_data(parser, encoded, -1, &error));
    JsonObject *root = json_node_get_object(json_parser_get_root(parser));
    g_assert_cmpstr(json_object_get_string_member(root, "op"), ==, "backup.save");
    JsonObject *params = json_object_get_object_member(root, "params");
    JsonArray *sources = json_object_get_array_member(params, "sources");
    g_assert_cmpuint(json_array_get_length(sources), ==, 2);
    g_assert_cmpstr(json_array_get_string_element(sources, 0), ==, "/path with spaces");
    g_assert_true(json_object_get_boolean_member(params, "one_file_system"));
    g_assert_false(json_object_get_boolean_member(params, "metered"));
    g_assert_cmpint(json_object_get_int_member(params, "boot_delay_sec"), ==, 3600);
    g_assert_cmpint(json_object_get_int_member(json_object_get_object_member(params, "retention"), "keep_daily"), ==, 7);
    g_object_unref(parser); g_free(encoded);
}

static void secure_swap_confirmation(void)
{
    gchar *args[] = { "system", "secure-swap-enable", "--confirmed" };
    GError *error = NULL;
    gchar *encoded = make_request(G_N_ELEMENTS(args), args, &error);
    g_assert_no_error(error);
    JsonParser *parser = json_parser_new();
    g_assert_true(json_parser_load_from_data(parser, encoded, -1, &error));
    JsonObject *root = json_node_get_object(json_parser_get_root(parser));
    g_assert_cmpstr(json_object_get_string_member(root, "op"), ==, "system.secure-swap-enable");
    JsonObject *params = json_object_get_object_member(root, "params");
    g_assert_true(json_object_get_boolean_member(params, "confirmed"));
    g_object_unref(parser);
    g_free(encoded);
}

static void restore_policy(void)
{
    gchar *args[] = { "repository", "restore", "--overwrite", "if-newer" };
    GError *error = NULL;
    gchar *encoded = make_request(G_N_ELEMENTS(args), args, &error);
    g_assert_no_error(error); g_assert_nonnull(strstr(encoded, "\"overwrite\":\"if-newer\""));
    g_free(encoded);
    args[3] = "true";
    encoded = make_request(G_N_ELEMENTS(args), args, &error);
    g_assert_null(encoded); g_assert_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT); g_clear_error(&error);
}

static void invalid_secret_argument(void)
{
    const gchar *options[] = { "--password", "--fido2-pin", "--fido2_pin", "--fido2-pin=never-print-this" };
    for (guint i = 0; i < G_N_ELEMENTS(options); i++) {
        gchar *args[] = { "vault", "open", (gchar *)options[i], "never-print-this" };
        g_autoptr(GError) error = NULL;
        g_autofree gchar *encoded = make_request(G_N_ELEMENTS(args), args, &error);
        g_assert_null(encoded); g_assert_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
        g_assert_null(strstr(error->message, "never-print-this"));
    }
}

static void private_request_on_stdin(void)
{
    const gchar *inputs[]={
        "{\"op\":\"task.open\",\"params\":{\"ticket\":\"ticket\",\"fido2_pin\":\"private-input\"}}",
        "{\"private-input\":private-input}", ""
    };
    for(guint i=0;i<G_N_ELEMENTS(inputs);i++){
        int fds[2], old=dup(STDIN_FILENO);
        g_assert_cmpint(old,>=,0);g_assert_cmpint(pipe(fds),==,0);
        g_assert_cmpint(write(fds[1],inputs[i],strlen(inputs[i])),==,(ssize_t)strlen(inputs[i]));
        close(fds[1]);g_assert_cmpint(dup2(fds[0],STDIN_FILENO),==,STDIN_FILENO);close(fds[0]);
        if(i==2)interrupted=1;
        g_autoptr(GError) error=NULL;
        g_autofree gchar *encoded=read_request("-",&error);
        interrupted=0;g_assert_cmpint(dup2(old,STDIN_FILENO),==,STDIN_FILENO);close(old);
        if(i==0){g_assert_no_error(error);g_assert_cmpstr(encoded,==,inputs[i]);wipe(encoded);}
        else {
            g_assert_null(encoded);
            if(i==1)g_assert_error(error,G_IO_ERROR,G_IO_ERROR_INVALID_ARGUMENT);
            else g_assert_error(error,G_IO_ERROR,G_IO_ERROR_CANCELLED);
            g_assert_null(strstr(error->message,"private-input"));
        }
    }
}

static void literal_restore_selection(void)
{
    gchar *args[]={"repository","restore","--restore-scope","selection","--literal-path","/a/[report]?.txt",
        "--literal-path","/b/note\n.txt","--location","original","--overwrite","never"};
    g_autoptr(GError) error=NULL;
    g_autofree gchar *encoded=make_request(G_N_ELEMENTS(args),args,&error);g_assert_no_error(error);
    g_autoptr(JsonParser) parser=json_parser_new();
    g_assert_true(json_parser_load_from_data(parser,encoded,-1,&error));
    JsonObject *params=json_object_get_object_member(json_node_get_object(json_parser_get_root(parser)),"params");
    JsonArray *paths=json_object_get_array_member(params,"literal_paths");
    g_assert_cmpuint(json_array_get_length(paths),==,2);
    g_assert_cmpstr(json_array_get_string_element(paths,0),==,args[5]);
    g_assert_cmpstr(json_array_get_string_element(paths,1),==,args[7]);
}

static void numeric_rejection(void)
{
    gchar *args[] = { "vault", "create", "--size-gb", "NaN" };
    GError *error = NULL;
    gchar *encoded = make_request(G_N_ELEMENTS(args), args, &error);
    g_assert_null(encoded); g_assert_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT); g_clear_error(&error);
    args[3] = "1.25";
    encoded = make_request(G_N_ELEMENTS(args), args, &error);
    g_assert_no_error(error); g_assert_nonnull(strstr(encoded, "1.25")); g_free(encoded);
}

static void guided_vault_options(void)
{
    gchar *args[] = { "vault", "create", "--name", "Personal files", "--directory", "/home/person/Vaults",
        "--size-gb", "2.5", "--use-existing-key", "--key-file", "/home/person/existing.key",
        "--close-apps", "firefox", "--close-apps", "ptyxis" };
    GError *error = NULL;
    gchar *encoded = make_request(G_N_ELEMENTS(args), args, &error);
    g_assert_no_error(error);
    JsonParser *parser = json_parser_new();
    g_assert_true(json_parser_load_from_data(parser, encoded, -1, &error));
    JsonObject *params = json_object_get_object_member(json_node_get_object(json_parser_get_root(parser)), "params");
    g_assert_true(json_object_get_boolean_member(params, "use_existing_key"));
    g_assert_cmpstr(json_object_get_string_member(params, "directory"), ==, "/home/person/Vaults");
    g_assert_cmpstr(json_object_get_string_member(params, "key_file"), ==, "/home/person/existing.key");
    JsonArray *apps = json_object_get_array_member(params, "close_apps");
    g_assert_cmpuint(json_array_get_length(apps), ==, 2);
    g_assert_cmpstr(json_array_get_string_element(apps, 0), ==, "firefox");
    g_assert_cmpstr(json_array_get_string_element(apps, 1), ==, "ptyxis");
    g_assert_false(json_object_has_member(params, "password"));
    g_free(encoded);
    args[8] = "--no-use-existing-key";
    encoded = make_request(G_N_ELEMENTS(args), args, &error);
    g_assert_no_error(error);
    g_assert_true(json_parser_load_from_data(parser, encoded, -1, &error));
    params = json_object_get_object_member(json_node_get_object(json_parser_get_root(parser)), "params");
    g_assert_false(json_object_get_boolean_member(params, "use_existing_key"));
    g_object_unref(parser);
    g_free(encoded);
}

static void yubikey_and_diagnostic_options(void)
{
    gchar *args[] = { "vault", "auth-check", "--recipient", "1111111111111111111111111111111111111111!", "--require-token" };
    GError *error = NULL;
    gchar *encoded = make_request(G_N_ELEMENTS(args), args, &error);
    g_assert_no_error(error);
    JsonParser *parser = json_parser_new();
    g_assert_true(json_parser_load_from_data(parser, encoded, -1, &error));
    JsonObject *root = json_node_get_object(json_parser_get_root(parser));
    g_assert_cmpstr(json_object_get_string_member(root, "op"), ==, "vault.auth-check");
    g_assert_true(json_object_get_boolean_member(json_object_get_object_member(root, "params"), "require_token"));
    g_free(encoded);
    gchar *diagnostic[] = { "diagnostic", "get", "--id", "failure-id" };
    encoded = make_request(G_N_ELEMENTS(diagnostic), diagnostic, &error);
    g_assert_no_error(error);
    g_assert_true(json_parser_load_from_data(parser, encoded, -1, &error));
    root = json_node_get_object(json_parser_get_root(parser));
    g_assert_cmpstr(json_object_get_string_member(root, "op"), ==, "diagnostic.get");
    g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(root, "params"), "id"), ==, "failure-id");
    g_object_unref(parser); g_free(encoded);
}

static void decimal_capacity(void)
{
    gchar *args[] = { "vault", "create", "--size-gb", "0.05" };
    GError *error = NULL;
    gchar *encoded = make_request(G_N_ELEMENTS(args), args, &error);
    g_assert_no_error(error);
    JsonParser *parser = json_parser_new();
    g_assert_true(json_parser_load_from_data(parser, encoded, -1, &error));
    JsonObject *params = json_object_get_object_member(json_node_get_object(json_parser_get_root(parser)), "params");
    g_assert_cmpstr(json_object_get_string_member(params, "size_gb"), ==, "0.05");
    g_object_unref(parser); g_free(encoded);
}

static void access_options(void)
{
    gchar *args[] = { "access", "grant", "--user", "ordinary-user" };
    GError *error = NULL;
    gchar *encoded = make_request(G_N_ELEMENTS(args), args, &error);
    g_assert_no_error(error);
    JsonParser *parser = json_parser_new();
    g_assert_true(json_parser_load_from_data(parser, encoded, -1, &error));
    JsonObject *root = json_node_get_object(json_parser_get_root(parser));
    g_assert_cmpstr(json_object_get_string_member(root, "op"), ==, "access.grant");
    g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(root, "params"), "user"), ==, "ordinary-user");
    g_object_unref(parser); g_free(encoded);
}

static void application_security_options(void)
{
    const gchar *modes[] = { "admin", "pin", "key", "admin-pin-key", "pin-only", "key-only", "pin-key", "none" };
    for (guint i = 0; i < G_N_ELEMENTS(modes); i++) {
        gchar *args[] = { "access", "configure", "--mode", (gchar *)modes[i], "--actions",
            "{\"recovery\":\"pin-key\",\"restore\":\"inherit\",\"delete\":\"none\",\"export\":\"admin-pin-key\"}" };
        g_autoptr(GError) error = NULL;
        g_autofree gchar *encoded = make_request(G_N_ELEMENTS(args), args, &error);
        g_assert_no_error(error);
        g_autoptr(JsonParser) parser = json_parser_new();
        g_assert_true(json_parser_load_from_data(parser, encoded, -1, &error));
        JsonObject *body = json_node_get_object(json_parser_get_root(parser));
        JsonObject *params = object_field(body, "params");
        JsonObject *actions = object_field(params, "actions");
        g_assert_cmpstr(string_field(body, "op"), ==, "access.configure");
        g_assert_cmpstr(string_field(params, "mode"), ==, modes[i]);
        g_assert_true(json_object_get_boolean_member(params, "preserve_factors"));
        g_assert_cmpstr(string_field(actions, "recovery"), ==, "pin-key");
        g_assert_cmpstr(string_field(actions, "restore"), ==, "inherit");
        g_assert_cmpstr(string_field(actions, "delete"), ==, "none");
        g_assert_cmpstr(string_field(actions, "export"), ==, "admin-pin-key");
    }
    gchar *recover[] = { "access", "configure", "--mode", "admin", "--use-recovery-code" };
    g_autoptr(GError) error = NULL;
    g_autofree gchar *encoded = make_request(G_N_ELEMENTS(recover), recover, &error);
    g_assert_no_error(error);
    g_assert_nonnull(strstr(encoded, "\"preserve_factors\":false"));
    g_assert_null(strstr(encoded, "recovery_code"));
    const gchar *invalid[] = { "{\"invalid\":\"none\"}", "{\"recovery\":true}", "{\"restore\":\"noprompt\"}",
                              "[]", "", "{not-json}" };
    for (guint i = 0; i < G_N_ELEMENTS(invalid); i++) {
        gchar *args[] = { "access", "configure", "--mode", "none", "--actions", (gchar *)invalid[i] };
        g_assert_null(make_request(G_N_ELEMENTS(args), args, &error));
        g_assert_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
        g_clear_error(&error);
    }
}

static void application_proof_challenges(void)
{
    g_autoptr(GError) error = NULL;
    g_autoptr(JsonParser) parser = json_parser_new();
    g_assert_true(json_parser_load_from_data(parser,
        "{\"ok\":false,\"error\":{\"code\":\"AUTH_ACTION_REQUIRED\"},"
        "\"data\":{\"factor_required\":\"none\",\"challenge\":\"test\",\"action\":\"recovery\"}}", -1, &error));
    JsonObject *result = json_node_get_object(json_parser_get_root(parser));
    JsonObject *challenge = object_field(result, "data");
    g_assert_true(action_challenge(result, "recovery"));
    g_assert_false(action_challenge(result, "restore"));
    json_object_set_boolean_member(result, "ok", TRUE);
    g_assert_false(action_challenge(result, "recovery"));
    json_object_set_boolean_member(result, "ok", FALSE);
    json_object_set_string_member(object_field(result, "error"), "code", "AUTH_DENIED");
    g_assert_false(action_challenge(result, "recovery"));
    g_assert_null(command_proof_request(challenge, FALSE, FALSE, &error));
    g_assert_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
    g_clear_error(&error);
    json_object_set_string_member(challenge, "factor_required", "key-only");
    g_assert_null(command_proof_request(challenge, FALSE, FALSE, &error));
    g_assert_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
    g_clear_error(&error);
    json_object_set_string_member(challenge, "current_mode", "admin");
    json_object_set_string_member(challenge, "mode", "none");
    g_autofree gchar *reply = command_proof_request(challenge, TRUE, FALSE, &error);
    g_assert_no_error(error);
    g_assert_nonnull(strstr(reply, "\"op\":\"access.configure-finish\""));
    g_assert_nonnull(strstr(reply, "\"challenge\":\"test\""));
    g_assert_null(command_proof_request(challenge, TRUE, TRUE, &error));
    g_assert_error(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED);
}

static void vault_enrollment_options(void)
{
    g_autoptr(JsonObject) params = json_object_new();
    g_autoptr(GError) error = NULL;
    json_object_set_string_member(params, "id", "test");
    json_object_set_string_member(params, "password", "test-secret");
    json_object_set_string_member(params, "fido2_pin", "test-pin");
    vault_update_options(params, TRUE, &error);
    g_assert_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
    g_clear_error(&error);
    vault_update_options(params, FALSE, &error);
    g_assert_no_error(error);
    g_assert_cmpstr(string_field(object_field(params, "fido2"), "pin"), ==, "test-pin");
    g_assert_false(json_object_has_member(params, "fido2_pin"));
    g_assert_cmpstr(ov_action_for("vault.update", params), ==, "fido");
    g_assert_false(json_object_has_member(params, "fido2_method"));
    clear_command_secrets(object_field(params, "fido2"));
    g_assert_cmpstr(string_field(object_field(params, "fido2"), "pin"), ==, "");
    json_object_remove_member(params, "fido2");
    json_object_set_string_member(params, "fido2_method", "passphrase");
    vault_update_options(params, TRUE, &error);
    g_assert_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
    g_clear_error(&error);
    const char *methods[] = { "passphrase", "tomb-key" };
    for (guint i = 0; i < G_N_ELEMENTS(methods); i++) {
        json_object_set_string_member(params, "fido2_method", methods[i]);
        json_object_set_string_member(params, "fido2_pin", "test-pin");
        vault_update_options(params, FALSE, &error);
        g_assert_no_error(error);
        g_assert_cmpstr(string_field(params, "fido2_method"), ==, methods[i]);
        g_assert_cmpstr(string_field(params, "password"), ==, "test-secret");
        g_assert_cmpstr(string_field(object_field(params, "fido2"), "pin"), ==, "test-pin");
        g_assert_cmpstr(ov_action_for("vault.update", params), ==, "fido");
        clear_command_secrets(object_field(params, "fido2"));
        json_object_remove_member(params, "fido2");
    }
    json_object_remove_member(params, "fido2_method");
    vault_update_options(params, TRUE, &error);
    g_assert_no_error(error);
    g_assert_true(JSON_NODE_HOLDS_NULL(json_object_get_member(params, "fido2")));
    g_assert_cmpstr(ov_action_for("vault.update", params), ==, "fido");
    gchar *unsafe[] = { "vault", "update", "--id", "test", "--fido2", "{\"pin\":\"never-print-this\"}" };
    g_assert_null(make_request(G_N_ELEMENTS(unsafe), unsafe, &error));
    g_assert_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
    g_assert_null(strstr(error->message, "never-print-this"));
}

static void authorization_retry_policy(void)
{
    const gchar *retry[] = { OV_INTERFACE ".AuthorizationRequired", OV_INTERFACE ".AuthorizationExpired" };
    const gchar *deny[] = { OV_INTERFACE ".NotAuthorized", OV_INTERFACE ".Cancelled", "org.freedesktop.DBus.Error.ServiceUnknown", "other.service.AuthorizationRequired" };
    for (guint i = 0; i < G_N_ELEMENTS(retry); i++) {
        GError *error = g_dbus_error_new_for_dbus_error(retry[i], "Authorization is needed.");
        g_assert_true(authorization_required(error)); g_error_free(error);
    }
    for (guint i = 0; i < G_N_ELEMENTS(deny); i++) {
        GError *error = g_dbus_error_new_for_dbus_error(deny[i], "The request was refused.");
        g_assert_false(authorization_required(error)); g_error_free(error);
    }
    GError *local = g_error_new_literal(G_IO_ERROR, G_IO_ERROR_FAILED, "AuthorizationRequired");
    g_assert_false(authorization_required(local)); g_error_free(local);
    g_assert_false(authorization_required(NULL));
}

static void client_session_context(void)
{
    const gchar *names[] = { "DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "GPG_TTY", "GNUPGHOME" };
    gchar *saved[G_N_ELEMENTS(names)];
    for (guint i = 0; i < G_N_ELEMENTS(names); i++) { saved[i] = g_strdup(g_getenv(names[i])); g_unsetenv(names[i]); }
    GError *error = NULL;
    const gchar *request = "{\"op\":\"vault.auth-check\",\"params\":{\"recipient\":\"fingerprint\"},\"session\":{\"display\":\"untrusted:99\",\"PATH\":\"/untrusted\"}}";
    gchar *encoded = ov_client_prepare_request(request, &error);
    g_assert_no_error(error); g_assert_nonnull(encoded);
    JsonParser *parser = json_parser_new();
    g_assert_true(json_parser_load_from_data(parser, encoded, -1, &error));
    JsonObject *root = json_node_get_object(json_parser_get_root(parser));
    g_assert_false(json_object_has_member(root, "session"));
    g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(root, "params"), "recipient"), ==, "fingerprint");
    g_free(encoded);

    g_setenv("DISPLAY", ":1", TRUE);
    g_setenv("XAUTHORITY", "/run/user/1000/gdm/Xauthority", TRUE);
    g_setenv("WAYLAND_DISPLAY", "wayland-0", TRUE);
    g_setenv("GPG_TTY", "/dev/pts/3", TRUE);
    g_setenv("GNUPGHOME", "/home/person/Private keyring", TRUE);
    encoded = ov_client_prepare_request(request, &error);
    g_assert_no_error(error);
    g_assert_true(json_parser_load_from_data(parser, encoded, -1, &error));
    root = json_node_get_object(json_parser_get_root(parser));
    JsonObject *session = json_object_get_object_member(root, "session");
    g_assert_cmpuint(json_object_get_size(session), ==, 5);
    g_assert_cmpstr(json_object_get_string_member(session, "display"), ==, ":1");
    g_assert_cmpstr(json_object_get_string_member(session, "xauthority"), ==, "/run/user/1000/gdm/Xauthority");
    g_assert_cmpstr(json_object_get_string_member(session, "wayland_display"), ==, "wayland-0");
    g_assert_cmpstr(json_object_get_string_member(session, "gpg_tty"), ==, "/dev/pts/3");
    g_assert_cmpstr(json_object_get_string_member(session, "gnupg_home"), ==, "/home/person/Private keyring");
    g_assert_true(ov_session_valid(json_object_get_member(root, "session")));
    g_assert_null(strstr(encoded, "untrusted"));
    g_free(encoded);

    g_setenv("DISPLAY", ":1\nnever-print-this", TRUE);
    encoded = ov_client_prepare_request(request, &error);
    g_assert_null(encoded); g_assert_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
    g_assert_null(strstr(error->message, "never-print-this")); g_clear_error(&error);
    encoded = ov_client_prepare_request("[]", &error);
    g_assert_null(encoded); g_assert_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT); g_clear_error(&error);
    g_object_unref(parser);
    for (guint i = 0; i < G_N_ELEMENTS(names); i++) {
        if (saved[i]) g_setenv(names[i], saved[i], TRUE); else g_unsetenv(names[i]);
        g_free(saved[i]);
    }
}

static void terminal_result_visibility(void)
{
    JsonObject *job = json_object_new(); GError *error = NULL;
    json_object_set_string_member(job, "state", "running");
    g_assert_false(completed_without_result(job, &error)); g_assert_no_error(error);
    const gchar *states[] = { "succeeded", "failed", "cancelled" };
    for (guint i = 0; i < G_N_ELEMENTS(states); i++) {
        json_object_set_string_member(job, "state", states[i]);
        g_assert_true(completed_without_result(job, &error));
        g_assert_error(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED); g_clear_error(&error);
    }
    json_object_unref(job);
}

static void headless_authorization_route(void)
{
    JsonObject *status = json_object_new();
    json_object_set_boolean_member(status, "available", FALSE);
    g_assert_false(status_requires_lease(status));
    json_object_set_boolean_member(status, "available", TRUE);
    g_assert_true(status_requires_lease(status));
    json_object_unref(status);
}

static void cancelled_submission(void)
{
    GError *error = NULL;
    interrupted = 1;
    g_assert_null(submit_command(NULL, "{\"op\":\"vault.open\",\"params\":{}}", &error));
    g_assert_error(error, G_IO_ERROR, G_IO_ERROR_CANCELLED); g_clear_error(&error);
    interrupted = 0;
    GCancellable *cancel = g_cancellable_new(); g_cancellable_cancel(cancel);
    g_assert_null(ov_client_submit_cancellable(NULL, "{}", cancel, &error));
    g_assert_error(error, G_IO_ERROR, G_IO_ERROR_CANCELLED); g_clear_error(&error); g_object_unref(cancel);
}

static void signal_cancels_pending_authorization(void)
{
    GCancellable *cancel = g_cancellable_new();
    interrupted = 0; g_atomic_int_set(&cancellation_monitor_stop, 0);
    GThread *thread = g_thread_new("test-auth-cancel", monitor_cancellation, cancel);
    signal_handler(SIGINT);
    gint64 deadline = g_get_monotonic_time() + G_USEC_PER_SEC;
    while (!g_cancellable_is_cancelled(cancel) && g_get_monotonic_time() < deadline) g_usleep(1000);
    g_atomic_int_set(&cancellation_monitor_stop, 1); g_thread_join(thread);
    g_assert_true(g_cancellable_is_cancelled(cancel));
    interrupted = 0; g_object_unref(cancel);
}

static void saved_task_routing(void)
{
    g_autofree gchar *request = g_strdup("{\"op\":\"vault.open\",\"params\":{\"id\":\"work\",\"password\":\"sample\"}}");
    g_assert_true(route_saved_task(&request, FALSE));
    g_assert_nonnull(strstr(request, "\"task.open\""));
    g_assert_nonnull(strstr(request, "\"password\":\"sample\""));
    g_free(request);
    request = g_strdup("{\"op\":\"backup.run\",\"params\":{\"id\":\"daily\"}}");
    g_assert_true(route_saved_task(&request, TRUE));
    g_assert_nonnull(strstr(request, "\"task.backup\""));
    g_assert_nonnull(strstr(request, "\"system\":true"));
    g_free(request);
    request = g_strdup("{\"op\":\"vault.open\",\"params\":{\"id\":\"work\",\"swap_policy\":\"secure\"}}");
    g_assert_false(route_saved_task(&request, FALSE));
    g_assert_false(dashboard_read(request));
    g_assert_true(dashboard_read("{\"op\":\"backup.history\"}"));
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/cli/private-request-stdin",private_request_on_stdin);
    g_test_add_func("/cli/literal-restore-selection",literal_restore_selection);
    g_test_add_func("/cli/saved-task-routing", saved_task_routing);
    g_test_add_func("/cli/typed-options", typed_options);
    g_test_add_func("/cli/verified-close-warning-output", verified_close_warning_output);
    g_test_add_func("/cli/secure-swap-confirmation", secure_swap_confirmation);
    g_test_add_func("/cli/restore-policy", restore_policy);
    g_test_add_func("/cli/secret-argv-rejection", invalid_secret_argument);
    g_test_add_func("/cli/numeric-validation", numeric_rejection);
    g_test_add_func("/cli/guided-vault-options", guided_vault_options);
    g_test_add_func("/cli/yubikey-and-diagnostic-options", yubikey_and_diagnostic_options);
    g_test_add_func("/cli/decimal-capacity", decimal_capacity);
    g_test_add_func("/cli/access-options", access_options);
    g_test_add_func("/cli/application-security-options", application_security_options);
    g_test_add_func("/cli/application-proof-challenges", application_proof_challenges);
    g_test_add_func("/cli/vault-enrollment-options", vault_enrollment_options);
    g_test_add_func("/cli/authorization-retry-policy", authorization_retry_policy);
    g_test_add_func("/client/session-context", client_session_context);
    g_test_add_func("/cli/terminal-result-visibility", terminal_result_visibility);
    g_test_add_func("/cli/headless-authorization-route", headless_authorization_route);
    g_test_add_func("/cli/cancelled-submission", cancelled_submission);
    g_test_add_func("/cli/signal-cancels-authorization", signal_cancels_pending_authorization);
    return g_test_run();
}
