/* SPDX-License-Identifier: Apache-2.0 */
/* Native GTK regression coverage for the settings, unlock and recovery dialogs. */
static GtkWindow *security_test_window(GtkWindow *parent)
{
    GListModel *windows = gtk_window_get_toplevels();
    for (guint i = 0; i < g_list_model_get_n_items(windows); i++) {
        GtkWindow *candidate = g_list_model_get_item(windows, i);
        if (gtk_window_get_transient_for(candidate) == parent) return candidate;
        g_object_unref(candidate);
    }
    return NULL;
}

static void test_application_security(void)
{
    if (!g_getenv("OCTOVAULT_NATIVE_AUTH_TEST")) {
        g_test_skip("Run under Xvfb for the native application security dialogs.");
        return;
    }
    if (!g_test_subprocess()) {
        g_test_trap_subprocess(NULL, 20 * G_USEC_PER_SEC, 0);
        g_test_trap_assert_passed();
        return;
    }
    gtk_init();
    adw_init();
    App app = {0};
    app.window = GTK_WINDOW(gtk_window_new());
    app.access_state = json_object_new();
    json_object_set_boolean_member(app.access_state, "authorized", FALSE);

    security_settings_open(&app);
    g_assert_null(security_test_window(app.window));
    json_object_set_boolean_member(app.access_state, "authorized", TRUE);
    json_object_set_string_member(app.access_state, "app_mode", "key");
    security_settings_open(&app);
    GtkWindow *settings = security_test_window(app.window);
    g_assert_nonnull(settings);
    GtkDropDown *choices = g_object_get_data(G_OBJECT(settings), "security-modes");
    g_assert_cmpuint(g_list_model_get_n_items(gtk_drop_down_get_model(choices)), ==, 4);
    g_assert_cmpstr(security_modes[gtk_drop_down_get_selected(choices)], ==, "key");
    gtk_window_destroy(settings);
    g_object_unref(settings);

    g_autoptr(JsonObject) challenge = json_object_new();
    json_object_set_string_member(challenge, "challenge", "test-service-nonce");
    json_object_set_string_member(challenge, "current_mode", "admin");
    json_object_set_string_member(challenge, "mode", "pin");
    security_configure_result(&app, challenge);
    GtkWindow *window = security_test_window(app.window);
    g_assert_nonnull(window);
    SecurityForm *form = g_object_get_data(G_OBJECT(window), "security-form");
    g_assert_cmpint(form->step, ==, SECURITY_REPLACEMENT);
    gtk_editable_set_text(GTK_EDITABLE(form->secret), "123456");
    gtk_editable_set_text(GTK_EDITABLE(form->confirm), "654321");
    security_submit(NULL, form);
    g_assert_cmpint(form->step, ==, SECURITY_REPLACEMENT);
    g_assert_null(json_object_get_member(form->reply, "new_pin"));
    gtk_editable_set_text(GTK_EDITABLE(form->confirm), "123456");
    security_submit(NULL, form);
    g_assert_cmpint(form->step, ==, SECURITY_SAVE_CODE);
    g_assert_cmpstr(str(form->reply, "new_pin"), ==, "123456");
    const char *code = str(form->reply, "new_recovery_code");
    g_assert_cmpuint(strlen(code), ==, 32);
    g_assert_cmpuint(strspn(code, "0123456789ABCDEF"), ==, 32);
    g_assert_false(gtk_check_button_get_active(form->saved));
    security_submit(NULL, form);
    g_assert_cmpint(form->step, ==, SECURITY_SAVE_CODE);
    g_assert_null(app.active);
    g_assert_false(app.access_busy);
    gtk_window_destroy(window);
    g_object_unref(window);

    json_object_set_boolean_member(app.access_state, "authorized", FALSE);
    json_object_set_string_member(challenge, "factor_required", "key");
    security_prompt_open(&app, challenge);
    window = security_test_window(app.window);
    g_assert_nonnull(window);
    form = g_object_get_data(G_OBJECT(window), "security-form");
    g_assert_cmpint(form->step, ==, SECURITY_LOGIN);
    g_assert_true(GTK_IS_PASSWORD_ENTRY(form->secret));
    g_assert_null(form->confirm);
    g_assert_true(GPOINTER_TO_INT(g_object_get_data(G_OBJECT(window), "app-unlock-dialog")));
    gtk_window_destroy(window);
    g_object_unref(window);

    json_object_set_string_member(challenge, "current_mode", "key");
    json_object_set_string_member(challenge, "mode", "admin");
    security_configure_result(&app, challenge);
    window = security_test_window(app.window);
    g_assert_nonnull(window);
    form = g_object_get_data(G_OBJECT(window), "security-form");
    g_assert_cmpint(form->step, ==, SECURITY_CURRENT);
    g_assert_true(gtk_check_button_get_active(form->alternative));
    gtk_editable_set_text(GTK_EDITABLE(form->secret), "test-offline-recovery-code");
    security_submit(NULL, form);
    g_assert_cmpint(form->step, ==, SECURITY_CONFIRM);
    g_assert_cmpstr(str(form->reply, "recovery_code"), ==, "test-offline-recovery-code");
    g_assert_false(access_authorized(&app));
    gtk_window_destroy(window);
    g_object_unref(window);
    gtk_window_destroy(app.window);
    json_object_unref(app.access_state);
}
