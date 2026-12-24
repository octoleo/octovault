/* SPDX-License-Identifier: Apache-2.0 */
/* Prompt selection is independent of vault and application authentication. */
static gboolean valid_fingerprint(const char *value);

static void populate_keys(Form *form, JsonArray *devices)
{
    Field *field = find_field(form, "token_id");
    if (!field) return;
    GtkDropDown *dropdown = GTK_DROP_DOWN(field->widget);
    g_autofree char *previous = g_strdup(selected_value(form, "token_id"));
    Field *recipient = find_field(form, "recipient");
    g_autofree char *fingerprint = NULL;
    if (!*previous && recipient && !strcmp(selected_value(form, "auth"), "token")) {
        fingerprint = g_strdup(gtk_editable_get_text(GTK_EDITABLE(recipient->widget)));
        g_strstrip(fingerprint);
        if (g_str_has_suffix(fingerprint, "!")) fingerprint[strlen(fingerprint) - 1] = 0;
        if (!valid_fingerprint(fingerprint)) g_clear_pointer(&fingerprint, g_free);
    }

    g_autoptr(GtkStringList) labels = gtk_string_list_new(NULL);
    gtk_string_list_append(labels, "Select a security key…");
    g_ptr_array_set_size(field->values, 0);
    g_ptr_array_add(field->values, g_strdup(""));
    guint selected = 0, match = 0, matches = 0;
    for (guint i = 0; i < json_array_get_length(devices); i++) {
        JsonNode *item = json_array_get_element(devices, i);
        if (!JSON_NODE_HOLDS_OBJECT(item)) continue;
        JsonObject *device = json_node_get_object(item);
        const char *id = str(device, "id"), *name = str(device, "label");
        if (!*name || !g_regex_match_simple("^(pgp-[0-9A-F]{32}|usb-[0-9a-f]{64})\\z", id, 0, 0)) continue;
        guint index = field->values->len;
        gtk_string_list_append(labels, name);
        g_ptr_array_add(field->values, g_strdup(id));
        if (!strcmp(previous, id)) selected = index;
        if (fingerprint && g_str_has_prefix(id, "pgp-") &&
            !g_ascii_strcasecmp(fingerprint, str(device, "fingerprint"))) {
            match = index;
            matches++;
        }
    }
    gboolean found = field->values->len > 1;
    if (*previous && !selected) {
        selected = field->values->len;
        gtk_string_list_append(labels, "Selected key (disconnected)");
        g_ptr_array_add(field->values, g_strdup(previous));
    } else if (matches == 1) {
        selected = match;
    }
    /* Do not expose the transient first row as a change of selection. */
    g_object_freeze_notify(G_OBJECT(dropdown));
    gtk_drop_down_set_model(dropdown, G_LIST_MODEL(labels));
    gtk_drop_down_set_selected(dropdown, selected);
    g_object_thaw_notify(G_OBJECT(dropdown));
    if (field->hint) gtk_label_set_text(field->hint,
        !found ? "No identifiable key found. Connect an OpenPGP card or a USB FIDO key with a unique serial number." :
        matches > 1 ? "Several cards share this encryption key. Choose the card that should show the unlock prompt." :
        "Connecting the selected key shows the prompt. The vault still requires its usual credentials.");
}

static void key_scan_finished(GObject *source, GAsyncResult *result, gpointer data)
{
    g_autoptr(GtkWidget) picker = data;
    g_autofree char *output = NULL;
    gboolean completed = g_subprocess_communicate_utf8_finish(G_SUBPROCESS(source), result, &output, NULL, NULL);
    /* A closed dialog can disappear during detection. Only retain the button. */
    GtkRoot *root = gtk_widget_get_root(picker);
    if (!root) return;
    Form *form = g_object_get_data(G_OBJECT(root), "form");
    if (!form || form->dismissed || GTK_ROOT(form->window) != root) return;
    Field *field = find_field(form, "token_id");
    if (!field || field->picker != picker) return;
    gtk_widget_set_sensitive(picker, TRUE);
    if (form->submitted || !gtk_widget_get_visible(GTK_WIDGET(root))) return;

    g_autoptr(JsonParser) parser = json_parser_new();
    if (completed && g_subprocess_get_successful(G_SUBPROCESS(source)) && output &&
        json_parser_load_from_data(parser, output, -1, NULL)) {
        JsonNode *node = json_parser_get_root(parser);
        if (node && JSON_NODE_HOLDS_ARRAY(node)) {
            populate_keys(form, json_node_get_array(node));
            return;
        }
    }
    gtk_label_set_text(field->hint, "Could not detect security keys. Check the connection and try again.");
}

static void detect_keys(GtkButton *button, gpointer data)
{
    Form *form = data;
    Field *field = find_field(form, "token_id");
    if (!field || !gtk_widget_get_sensitive(GTK_WIDGET(button))) return;
    g_autoptr(GSubprocess) process = g_subprocess_new(
        G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_SILENCE, NULL,
        "/usr/bin/timeout", "--kill-after=1", "6", "/usr/libexec/octovault/key-devices", NULL);
    if (!process) {
        gtk_label_set_text(field->hint, "Could not start security key detection. Check the OctoVault installation.");
        return;
    }
    gtk_label_set_text(field->hint, "Looking for connected security keys…");
    gtk_widget_set_sensitive(GTK_WIDGET(button), FALSE);
    g_subprocess_communicate_utf8_async(process, NULL, NULL, key_scan_finished, g_object_ref(button));
}
