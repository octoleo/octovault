/* SPDX-License-Identifier: Apache-2.0 */
static void assert_shortcut_value(GSettings *item, const char *field, const char *expected)
{
    g_autofree char *actual = g_settings_get_string(item, field);
    g_assert_cmpstr(actual, ==, expected);
}

static void test_native_vault_shortcut(void)
{
    if (!g_getenv("OCTOVAULT_NATIVE_AUTH_TEST") || !g_getenv("GSETTINGS_SCHEMA_DIR") ||
        g_strcmp0(g_getenv("GSETTINGS_BACKEND"), "memory")) {
        g_test_skip("Requires a native display and isolated shortcut settings.");
        return;
    }
    if (!g_test_subprocess()) {
        g_test_trap_subprocess(NULL, 20 * G_USEC_PER_SEC, 0);
        g_test_trap_assert_passed();
        return;
    }
    g_setenv("XDG_CURRENT_DESKTOP", "GNOME", TRUE);
    gtk_init();
    const char *id = "e1adc020-b4aa-49de-8261-ad856c412dab";
    const char *other = "bedfe01a-9d6c-4be6-96b5-48732867ab57";
    const char *existing[] = {OV_BINDING_ROOT "custom0/", NULL};
    g_autoptr(GSettings) media = ov_settings(OV_MEDIA, NULL);
    g_autoptr(GSettings) user = ov_settings(OV_BINDING, existing[0]);
    g_assert_nonnull(media);
    g_assert_nonnull(user);
    g_assert_true(g_settings_set_string(user, "name", "Existing shortcut"));
    g_assert_true(g_settings_set_string(user, "command", "/usr/bin/true"));
    g_assert_true(g_settings_set_string(user, "binding", "<Control><Alt>j"));
    g_assert_true(g_settings_set_strv(media, OV_PATHS, existing));
    g_assert_nonnull(shortcut_error(id, "<Shift>j"));
    g_assert_nonnull(shortcut_error(id, "<Alt><Control>o"));
    g_assert_nonnull(shortcut_error(id, "<Control><Alt>j"));

    g_assert_null(shortcut_error(id, "<Control><Alt>k"));
    g_assert_true(ov_shortcut_apply(id, "<Control><Alt>k"));
    g_autofree char *path = ov_shortcut_path(id);
    g_autoptr(GSettings) item = ov_settings(OV_BINDING, path);
    g_assert_nonnull(item);
    assert_shortcut_value(item, "name", "OctoVault");
    assert_shortcut_value(item, "command", "/usr/bin/octovault-session --shortcut e1adc020-b4aa-49de-8261-ad856c412dab");
    g_assert_null(shortcut_error(id, "<Control><Alt>k"));
    g_assert_nonnull(shortcut_error(other, "<Control><Alt>k"));

    g_assert_true(ov_shortcut_apply(id, "<Control><Alt>m"));
    g_auto(GStrv) rebound = g_settings_get_strv(media, OV_PATHS);
    g_assert_cmpuint(g_strv_length(rebound), ==, 2);
    g_assert_cmpstr(rebound[1], ==, path);
    assert_shortcut_value(item, "binding", "<Control><Alt>m");
    g_assert_null(shortcut_error(other, "<Control><Alt>k"));
    g_assert_true(ov_shortcut_apply(id, NULL));
    g_auto(GStrv) remaining = g_settings_get_strv(media, OV_PATHS);
    g_assert_cmpuint(g_strv_length(remaining), ==, 1);
    g_assert_cmpstr(remaining[0], ==, existing[0]);
    assert_shortcut_value(item, "binding", "");
    assert_shortcut_value(item, "command", "");
    assert_shortcut_value(item, "name", "");
    assert_shortcut_value(user, "binding", "<Control><Alt>j");
    assert_shortcut_value(user, "command", "/usr/bin/true");
    assert_shortcut_value(user, "name", "Existing shortcut");
}
