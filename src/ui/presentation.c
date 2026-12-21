/* SPDX-License-Identifier: Apache-2.0
 * Shared visual vocabulary. Action identifiers and records remain owned by
 * the existing callbacks. No routing depends on an icon or a visible label.
 */
static GtkWidget *ui_icon(const char *name, const char *tone)
{
  GtkWidget *image = gtk_image_new_from_icon_name(name);
  gtk_widget_set_valign(image, GTK_ALIGN_CENTER);
  if (tone) {
    gtk_image_set_pixel_size(GTK_IMAGE(image), 20);
    gtk_widget_add_css_class(image, "ov-tile");
    gtk_widget_add_css_class(image, tone);
  }
  return image;
}

static void ui_button_icon(GtkWidget *button, const char *icon)
{
  const char *title = gtk_button_get_label(GTK_BUTTON(button));
  if (!title || !icon) return;
  AdwButtonContent *content = ADW_BUTTON_CONTENT(adw_button_content_new());
  adw_button_content_set_label(content, title);
  adw_button_content_set_icon_name(content, icon);
  adw_button_content_set_use_underline(content, gtk_button_get_use_underline(GTK_BUTTON(button)));
  gtk_widget_set_halign(GTK_WIDGET(content),
      gtk_widget_has_css_class(button, "flat") ? GTK_ALIGN_START : GTK_ALIGN_CENTER);
  gtk_button_set_child(GTK_BUTTON(button), GTK_WIDGET(content));
}

/* Native tests inspect the actual visible caption for both button layouts. */
static const char *ui_button_label(GtkButton *button)
{
  GtkWidget *child = gtk_button_get_child(button);
  return ADW_IS_BUTTON_CONTENT(child) ? adw_button_content_get_label(ADW_BUTTON_CONTENT(child))
                                      : gtk_button_get_label(button);
}

static const char *ui_action_icon(const char *operation)
{
  static const struct { const char *op, *icon; } icons[] = {
    {"vault.create", "list-add-symbolic"}, {"vault.import", "folder-open-symbolic"},
    {"vault.update", "preferences-system-symbolic"}, {"vault.open", "changes-allow-symbolic"},
    {"vault.close", "changes-prevent-symbolic"}, {"vault.rename", "document-edit-symbolic"},
    {"vault.passwd", "dialog-password-symbolic"}, {"vault.setkey", "security-high-symbolic"},
    {"vault.key-export", "document-save-as-symbolic"}, {"vault.resize", "drive-harddisk-symbolic"},
    {"vault.index", "view-list-symbolic"}, {"vault.search", "edit-find-symbolic"},
    {"ui.browse-vault", "folder-open-symbolic"}, {"ui.fido-enroll", "media-removable-symbolic"},
    {"ui.fido-remove", "media-eject-symbolic"}, {"migration.add", "security-high-symbolic"},
    {"migration.list", "folder-documents-symbolic"}, {"migration.recover", "document-revert-symbolic"},
    {"ui.backup-setup", "folder-new-symbolic"}, {"backup.run", "media-playback-start-symbolic"},
    {"backup.save", "document-edit-symbolic"}, {"backup.history", "document-open-recent-symbolic"},
    {"destination.test", "network-transmit-receive-symbolic"}, {"destination.save", "network-server-symbolic"},
    {"ui.restore-snapshots", "document-revert-symbolic"}, {"ui.restore-find", "edit-find-symbolic"},
    {"ui.restore-browse", "folder-open-symbolic"}, {"ui.restore-entire", "document-revert-symbolic"},
    {"repository.check", "object-select-symbolic"}, {"repository.diff", "view-dual-symbolic"},
    {"repository.stats", "drive-harddisk-symbolic"}, {"repository.import", "folder-open-symbolic"},
    {"repository.recovery", "security-high-symbolic"}, {"repository.password", "dialog-password-symbolic"},
    {"repository.forget", "document-open-recent-symbolic"}, {"repository.prune", "edit-clear-all-symbolic"},
    {"repository.copy", "edit-copy-symbolic"}, {"repository.restore", "document-revert-symbolic"},
    {"system.secure-swap-status", "drive-harddisk-system-symbolic"}, {"schedule.sync", "view-refresh-symbolic"},
    {"diagnostic.list", "view-list-symbolic"}, {"diagnostic.get", "document-properties-symbolic"}
  };
  for (guint i = 0; i < G_N_ELEMENTS(icons); i++)
    if (!strcmp(operation, icons[i].op)) return icons[i].icon;
  return g_str_has_suffix(operation, ".remove") ? "list-remove-symbolic" : "dialog-information-symbolic";
}
