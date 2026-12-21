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
    {"system.secure-swap-enable", "security-high-symbolic"}, {"system.secure-swap-undo", "edit-undo-symbolic"},
    {"system.secure-swap-status", "drive-harddisk-system-symbolic"}, {"schedule.sync", "view-refresh-symbolic"},
    {"diagnostic.list", "view-list-symbolic"}, {"diagnostic.get", "document-properties-symbolic"}
  };
  for (guint i = 0; i < G_N_ELEMENTS(icons); i++)
    if (!strcmp(operation, icons[i].op)) return icons[i].icon;
  return g_str_has_suffix(operation, ".remove") ? "list-remove-symbolic" : "dialog-information-symbolic";
}

#define UI_ASSETS "/io/vdm/OctoVault/desktop/"

static void ui_update_palette(AdwStyleManager *style, GParamSpec *property, GtkCssProvider *css)
{
  (void)property;
  /* Use the desktop's own high-contrast rules, including focus indicators. */
  if (adw_style_manager_get_high_contrast(style)) {
    gtk_css_provider_load_from_string(css, "");
    return;
  }
  gtk_css_provider_load_from_resource(css, adw_style_manager_get_dark(style) ?
                                     UI_ASSETS "dark.css" : UI_ASSETS "light.css");
}

static void ui_install_palette(GtkWidget *window)
{
  GdkDisplay *display = gtk_widget_get_display(window);
  if (g_object_get_data(G_OBJECT(display), "ov-palette") ||
      !g_resources_get_info(UI_ASSETS "common.css", 0, NULL, NULL, NULL)) return;
  GtkCssProvider *css = gtk_css_provider_new();
  AdwStyleManager *style = adw_style_manager_get_default();
  ui_update_palette(style, NULL, css);
  gtk_style_context_add_provider_for_display(display, GTK_STYLE_PROVIDER(css),
                                             GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
  g_signal_connect_object(style, "notify::dark", G_CALLBACK(ui_update_palette), css, 0);
  g_signal_connect_object(style, "notify::high-contrast", G_CALLBACK(ui_update_palette), css, 0);
  g_object_set_data_full(G_OBJECT(display), "ov-palette", css, g_object_unref);
}

static GtkWidget *ui_lion(int size)
{
  GtkWidget *image = g_resources_get_info(UI_ASSETS "lion.png", 0, NULL, NULL, NULL) ?
      gtk_image_new_from_resource(UI_ASSETS "lion.png") : gtk_image_new_from_icon_name("io.vdm.OctoVault");
  gtk_image_set_pixel_size(GTK_IMAGE(image), size);
  gtk_widget_set_valign(image, GTK_ALIGN_CENTER);
  return image;
}

/* One scalable backdrop for the overview and the application lock screen. */
static void ui_wave(GtkDrawingArea *area, cairo_t *cr, int width, int height, gpointer data)
{
  (void)area;
  if (!width || !height || adw_style_manager_get_high_contrast(adw_style_manager_get_default())) return;
  gboolean full = GPOINTER_TO_INT(data);
  cairo_scale(cr, width / 830., height / 144.);
  cairo_pattern_t *ink = cairo_pattern_create_linear(0, 0, 830, 0);
  cairo_pattern_add_color_stop_rgba(ink, 0, .26, .56, .98, full ? .38 : 0);
  cairo_pattern_add_color_stop_rgba(ink, .40, .26, .56, .98, full ? .28 : 0);
  cairo_pattern_add_color_stop_rgba(ink, .66, .20, .88, .84, .48);
  cairo_pattern_add_color_stop_rgba(ink, 1, .26, .56, .98, .46);
  cairo_set_source(cr, ink);
  cairo_set_line_width(cr, .75);
  for (int i = 0; i < 42; i++) {
    double t = i / 41.;
    cairo_move_to(cr, 0, 24 + 109*t);
    cairo_curve_to(cr, 200, 210*t, 294, 240 - 186*t, 438, 114 - 30*t);
    cairo_curve_to(cr, 582, -12 + 126*t, 560, -56 + 183*t, 695, 62 + 28*t);
    cairo_curve_to(cr, 830, 180 - 127*t, 842, 161 - 201*t, 930, 91 - 148*t);
    cairo_stroke(cr);
  }
  cairo_pattern_destroy(ink);
}

/* Size the banner at its allocated width. GtkOverlay otherwise asks the
 * wrapped labels for their height at minimum width, even in a wide window. */
static gboolean ui_banner_bounds(GtkOverlay *overlay, GtkWidget *child, GdkRectangle *bounds, gpointer data)
{
  (void)child;
  (void)data;
  *bounds = (GdkRectangle){ 0, 0, gtk_widget_get_width(GTK_WIDGET(overlay)),
                           gtk_widget_get_height(GTK_WIDGET(overlay)) };
  return TRUE;
}

static GtkWidget *ui_backdrop(GtkWidget *child, gboolean full)
{
  GtkWidget *overlay = gtk_overlay_new();
  GtkWidget *wave = gtk_drawing_area_new();
  gtk_widget_set_overflow(overlay, GTK_OVERFLOW_HIDDEN);
  gtk_widget_set_can_target(wave, FALSE);
  gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(wave), ui_wave, GINT_TO_POINTER(full), NULL);
  gtk_overlay_set_child(GTK_OVERLAY(overlay), wave);
  gtk_overlay_add_overlay(GTK_OVERLAY(overlay), child);
  gtk_overlay_set_measure_overlay(GTK_OVERLAY(overlay), child, TRUE);
  if (!full) g_signal_connect(overlay, "get-child-position", G_CALLBACK(ui_banner_bounds), NULL);
  return overlay;
}

static gboolean ui_orientation(GBinding *binding, const GValue *from, GValue *to, gpointer unused)
{
  (void)binding;
  (void)unused;
  g_value_set_enum(to, g_value_get_boolean(from) ? GTK_ORIENTATION_VERTICAL : GTK_ORIENTATION_HORIZONTAL);
  return TRUE;
}

/* Rows follow the same breakpoint as the sidebar, without destroying focused
 * controls or re-running any service requests on resize. */
static GtkBox *ui_adaptive_row(App *app, int gap)
{
  GtkBox *row = GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL, gap));
  if (app->split)
    g_object_bind_property_full(app->split, "collapsed", row, "orientation",
        G_BINDING_SYNC_CREATE, ui_orientation, NULL, NULL, NULL);
  return row;
}
