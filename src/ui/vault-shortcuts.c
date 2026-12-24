/* SPDX-License-Identifier: Apache-2.0 */
static gboolean same_shortcut(const char *text, guint key, GdkModifierType modifiers)
{
    GdkModifierType other_modifiers;
    guint other;
    return gtk_accelerator_parse(text, &other, &other_modifiers) &&
           other == key && other_modifiers == modifiers;
}

static gboolean desktop_shortcut_used(GSettings *settings, guint key, GdkModifierType modifiers)
{
    GSettingsSchema *schema = NULL;
    g_object_get(settings, "settings-schema", &schema, NULL);
    g_auto(GStrv) keys = g_settings_schema_list_keys(schema);
    g_settings_schema_unref(schema);
    for (guint i = 0; keys[i]; i++) {
        if (!strcmp(keys[i], OV_PATHS)) continue;
        g_autoptr(GVariant) entry = g_settings_get_value(settings, keys[i]);
        if (g_variant_is_of_type(entry, G_VARIANT_TYPE_STRING_ARRAY)) {
            GVariantIter iter;
            const char *text;
            g_variant_iter_init(&iter, entry);
            while (g_variant_iter_next(&iter, "&s", &text))
                if (same_shortcut(text, key, modifiers)) return TRUE;
        }
    }
    return FALSE;
}

static const char *shortcut_error(const char *id, const char *binding)
{
    guint key;
    GdkModifierType mods;
    if (!gtk_accelerator_parse(binding, &key, &mods) || !gtk_accelerator_valid(key, mods) ||
        !(mods & (GDK_CONTROL_MASK | GDK_ALT_MASK | GDK_SUPER_MASK | GDK_META_MASK | GDK_HYPER_MASK)))
        return "Choose a shortcut with Ctrl, Alt or Super and another key.";

    const char *conflict = "This shortcut is already in use. Choose another combination.";
    g_autoptr(GSettings) media = ov_settings(OV_MEDIA, NULL);
    g_autofree char *own = ov_shortcut_path(id);
    g_autoptr(GSettings) item = ov_settings(OV_BINDING, own);
    if (!media || !item || !g_settings_is_writable(media, OV_PATHS) ||
        !g_settings_is_writable(item, "binding") || !g_settings_is_writable(item, "command") ||
        !g_settings_is_writable(item, "name"))
        return "GNOME custom shortcuts are unavailable on this desktop.";
    g_auto(GStrv) paths = g_settings_get_strv(media, OV_PATHS);
    for (guint i = 0; paths[i]; i++) {
        if (!strcmp(paths[i], own) || !g_str_has_prefix(paths[i], "/") ||
            !g_str_has_suffix(paths[i], "/") || strstr(paths[i], "//")) continue;
        g_autoptr(GSettings) other = ov_settings(OV_BINDING, paths[i]);
        g_autofree char *existing = g_settings_get_string(other, "binding");
        if (same_shortcut(existing, key, mods)) return conflict;
    }
    const char *schemas[] = {OV_MEDIA, "org.gnome.desktop.wm.keybindings", "org.gnome.shell.keybindings",
        "org.gnome.mutter.keybindings", "org.gnome.mutter.wayland.keybindings"};
    for (guint i = 0; i < G_N_ELEMENTS(schemas); i++) {
        g_autoptr(GSettings) settings = ov_settings(schemas[i], NULL);
        if (settings && desktop_shortcut_used(settings, key, mods)) return conflict;
    }
    return NULL;
}

static void show_shortcut(GtkWidget *button, const char *binding)
{
    guint key;
    GdkModifierType mods;
    g_autofree char *text = *binding && gtk_accelerator_parse(binding, &key, &mods) ?
        gtk_accelerator_get_label(key, mods) : g_strdup("Record shortcut…");
    gtk_button_set_label(GTK_BUTTON(button), text);
    g_object_set_data_full(G_OBJECT(button), "binding", g_strdup(binding), g_free);
}

static gboolean shortcut_pressed(GtkEventControllerKey *controller, guint key, guint code,
                                 GdkModifierType state, gpointer data)
{
    (void)code;
    Form *form = data;
    GtkWidget *window = gtk_event_controller_get_widget(GTK_EVENT_CONTROLLER(controller));
    if (key == GDK_KEY_Escape) {
        gtk_window_destroy(GTK_WINDOW(window));
        return TRUE;
    }
    GdkModifierType mods = state & gtk_accelerator_get_default_mod_mask();
    key = gdk_keyval_to_lower(key);
    if (!gtk_accelerator_valid(key, mods)) return TRUE;
    g_autofree char *binding = gtk_accelerator_name(key, mods);
    const char *error = shortcut_error(str(form->original, "id"), binding);
    if (error) {
        gtk_label_set_text(GTK_LABEL(gtk_window_get_child(GTK_WINDOW(window))), error);
        return TRUE;
    }
    show_shortcut(find_field(form, "shortcut")->widget, binding);
    gtk_window_destroy(GTK_WINDOW(window));
    return TRUE;
}

static void record_shortcut(GtkButton *button, gpointer data)
{
    (void)button;
    Form *form = data;
    GtkWindow *window = GTK_WINDOW(gtk_window_new());
    gtk_window_set_title(window, "Record keyboard shortcut");
    gtk_window_set_transient_for(window, form->window);
    gtk_window_set_destroy_with_parent(window, TRUE);
    gtk_window_set_modal(window, TRUE);
    GtkWidget *message = label("Press your shortcut now. Use Ctrl, Alt or Super with another key. Press Esc to cancel.", NULL);
    margin(message, 24);
    gtk_window_set_default_size(window, 380, -1);
    gtk_window_set_child(window, message);
    GtkEventController *keys = gtk_event_controller_key_new();
    g_signal_connect(keys, "key-pressed", G_CALLBACK(shortcut_pressed), form);
    gtk_widget_add_controller(GTK_WIDGET(window), keys);
    gtk_window_present(window);
}
