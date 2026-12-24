/* SPDX-License-Identifier: Apache-2.0 */
/* Included by main.c. All authority comes from the service's challenge on the
 * existing bus connection. A key helper only talks to the user's hardware. */
#include <errno.h>
#include <sys/random.h>

typedef enum {
  SECURITY_LOGIN, SECURITY_CURRENT, SECURITY_REPLACEMENT, SECURITY_SAVE_CODE, SECURITY_CONFIRM
} SecurityStep;

typedef struct {
  App *app;
  GtkWindow *window;
  GtkBox *fields;
  GtkLabel *error;
  GtkWidget *submit, *secret, *confirm, *key_pin;
  GtkCheckButton *alternative, *saved;
  JsonObject *challenge, *reply;
  GSubprocess *key_process;
  GCancellable *key_cancel;
  guint generation, expiry;
  SecurityStep step;
  Operation *action;
} SecurityForm;

static const char *const security_modes[] = {
  "admin", "pin", "key", "admin-pin-key", "pin-only", "key-only", "pin-key", "none"
};
static const char *const security_titles[] = {
  "Administrator password", "Administrator password + OctoVault PIN",
  "Administrator password + security key", "Administrator password + OctoVault PIN + security key",
  "OctoVault PIN", "Security key", "OctoVault PIN + security key", "No application prompt", NULL
};
G_STATIC_ASSERT(G_N_ELEMENTS(security_titles) == G_N_ELEMENTS(security_modes) + 1);

static gint security_mode_index(const char *mode) {
  for (guint i = 0; i < G_N_ELEMENTS(security_modes); i++)
    if (g_str_equal(mode, security_modes[i])) return (gint)i;
  return -1;
}

static gboolean security_has_factor(const char *mode) {
  return ov_mode_key(mode) || ov_mode_pin(mode);
}

static void security_clear_secrets(JsonObject *object) {
  const char *const secrets[] = {"pin", "old_pin", "new_pin", "recovery_code", "new_recovery_code"};
  for (guint i = 0; i < G_N_ELEMENTS(secrets); i++) {
    if (json_object_has_member(object, secrets[i]))
      wipe((char *)str(object, secrets[i]));
  }
}

static void security_abort_key(SecurityForm *form) {
  if (form->key_cancel) g_cancellable_cancel(form->key_cancel);
  if (form->key_process) g_subprocess_force_exit(form->key_process);
}

/* serialize_request always returns a compact object. Prepending the proof
 * avoids deserializing a second copy of confidential operation parameters. */
static char *security_proof_request(const char *request, JsonObject *proof) {
  g_autoptr(JsonNode) node = json_node_new(JSON_NODE_OBJECT);
  json_node_set_object(node, proof);
  g_autofree char *encoded = ov_json_encode(node, FALSE);
  char *result = g_strdup_printf("{\"action_proof\":%s,%s", encoded, request + 1);
  wipe(encoded);
  return result;
}

/* A challenge does not grant a session. Resume exactly the operation that
 * produced it, retaining the existing job row, form and restore callbacks. */
static void security_action_finish(SecurityForm *form, JsonObject *proof) {
  Operation *job = g_steal_pointer(&form->action);
  if (!job) return;
  GTask *task = g_task_new(NULL, NULL, operation_done, job);
  g_task_set_task_data(task, job, NULL);
  job->security_action = NULL; /* At most one challenge per submission. */
  if (proof && job->access_generation == job->app->access_generation &&
      access_authorized(job->app) && !g_atomic_int_get(&job->cancelled)) {
    char *request = security_proof_request(job->request, proof);
    wipe(job->request);
    g_free(job->request);
    job->request = request;
    g_clear_pointer(&job->id, g_free);
    g_task_run_in_thread(task, operation_thread);
  } else {
    wipe(job->request);
    g_clear_pointer(&job->request, g_free);
    g_atomic_int_set(&job->cancelled, TRUE);
    g_task_return_new_error(task, G_IO_ERROR, G_IO_ERROR_CANCELLED,
                            "Authorization cancelled or expired. The action did not run.");
  }
  g_object_unref(task);
}

static void security_form_free(gpointer data) {
  SecurityForm *form = data;
  security_abort_key(form);
  security_action_finish(form, NULL);
  if (form->expiry) g_source_remove(form->expiry);
  g_clear_object(&form->key_process);
  g_clear_object(&form->key_cancel);
  security_clear_secrets(form->reply);
  json_object_unref(form->reply);
  json_object_unref(form->challenge);
  g_free(form);
}

static void security_unmap(GtkWidget *widget, gpointer data) {
  (void)widget;
  /* Minimising can unmap a still-live window. Keep the service deadline in
   * effect; revocation destroys the window and releases its pending proof. */
  security_abort_key(data);
}

static void security_notice(SecurityForm *form, const char *message) {
  gtk_label_set_text(form->error, message);
  gtk_widget_set_visible(GTK_WIDGET(form->error), *message != '\0');
#if GTK_CHECK_VERSION(4, 14, 0)
  if (*message)
    gtk_accessible_announce(GTK_ACCESSIBLE(form->window), message,
                            GTK_ACCESSIBLE_ANNOUNCEMENT_PRIORITY_MEDIUM);
#endif
}

static gboolean security_expire(gpointer data) {
  SecurityForm *form = data;
  form->expiry = 0;
  App *app = form->app;
  security_clear_secrets(form->reply);
  if (form->generation == app->access_generation) {
    g_free(app->access_notice);
    app->access_notice = g_strdup(form->action ?
      "Authorization expired. Start the action again." : form->step == SECURITY_LOGIN ?
      "The authentication request expired. Unlock OctoVault to try again." :
      "The application access change expired before saving. Your previous setting still applies.");
    access_update_header(app);
  }
  security_action_finish(form, NULL);
  gtk_window_destroy(form->window);
  return G_SOURCE_REMOVE;
}

static void security_submit(GtkButton *button, gpointer data);
static void security_render(SecurityForm *form);

static gboolean security_dispatch(App *app, const char *operation, JsonObject *params,
                                   const char *title) {
  if (app->access_busy) return FALSE;
  app->access_busy = TRUE;
  Operation *job = start_operation(app, operation, params, title, -1, FALSE);
  if (!job) {
    app->access_busy = FALSE;
    access_update_header(app);
  }
  return job != NULL;
}

static GtkBox *security_buttons(GtkWindow *window, GtkBox *root) {
  gtk_box_append(root, gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));
  GtkBox *buttons = GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8));
  gtk_widget_set_halign(GTK_WIDGET(buttons), GTK_ALIGN_END);
  GtkWidget *cancel = gtk_button_new_with_mnemonic("_Cancel");
  g_signal_connect(cancel, "clicked", G_CALLBACK(close_window), window);
  gtk_box_append(buttons, cancel);
  gtk_box_append(root, GTK_WIDGET(buttons));
  return buttons;
}

static GtkWidget *security_input(GtkBox *box, const char *caption) {
  GtkWidget *entry = gtk_password_entry_new();
  gtk_password_entry_set_show_peek_icon(GTK_PASSWORD_ENTRY(entry), TRUE);
  g_object_set(entry, "activates-default", TRUE, NULL);
  GtkWidget *name = gtk_label_new_with_mnemonic(caption);
  gtk_widget_add_css_class(name, "heading");
  gtk_label_set_xalign(GTK_LABEL(name), 0);
  gtk_label_set_mnemonic_widget(GTK_LABEL(name), entry);
  gtk_box_append(box, name);
  gtk_box_append(box, entry);
  return entry;
}

typedef struct {
  App *app;
  GtkDropDown *login;
  GtkCheckButton *replace;
  GtkWidget *warning;
  AdwComboRow *rules[G_N_ELEMENTS(ov_action_ids) - 1];
} SecuritySettings;

/* Use the same symbol and wording in a rule and its one-time prompt. */
typedef struct {
  const char *id, *title, *icon, *tone;
} SecurityAction;

static SecurityAction security_action_display(const char *id) {
  static const SecurityAction actions[] = {
    {"recovery", "Reveal backup recovery information", "view-reveal-symbolic", "teal"},
    {"credentials", "Edit backup credentials or remove storage", "network-server-symbolic", "blue"},
    {"restore", "Restore files or copy a snapshot", "document-revert-symbolic", "blue"},
    {"delete", "Manually delete snapshots or prune data", "edit-delete-symbolic", "amber"},
    {"export", "Export a vault key", "document-send-symbolic", "violet"},
    {"replace", "Replace a vault key", "view-refresh-symbolic", "violet"},
    {"passphrase", "Change a vault passphrase", "dialog-password-symbolic", "violet"},
    {"fido", "Manage vault security keys or unregister a vault", "drive-removable-media-symbolic", "violet"},
    {"security", "Change security settings or personal access", "security-high-symbolic", "teal"}
  };
  for (guint i = 0; i < G_N_ELEMENTS(actions); i++)
    if (!strcmp(actions[i].id, id)) return actions[i];
  return (SecurityAction){id, id, "security-high-symbolic", "teal"};
}

static void security_settings_changed(GObject *source, GParamSpec *property, gpointer data) {
  (void)source; (void)property;
  SecuritySettings *settings = g_object_get_data(G_OBJECT(data), "security-settings");
  guint login = gtk_drop_down_get_selected(settings->login);
  if (login >= G_N_ELEMENTS(security_modes)) return;
  gboolean warn = !strcmp(security_modes[login], "none");
  gboolean needs_factor = security_has_factor(security_modes[login]);
  for (guint i = 0; ov_action_ids[i]; i++) {
    guint index = adw_combo_row_get_selected(settings->rules[i]);
    if (index && index <= G_N_ELEMENTS(security_modes)) {
      warn |= !strcmp(security_modes[index - 1], "none");
      needs_factor |= security_has_factor(security_modes[index - 1]);
    }
  }
  gtk_widget_set_visible(settings->warning, warn);
  gtk_widget_set_sensitive(GTK_WIDGET(settings->replace), needs_factor);
}

static JsonObject *security_settings_parameters(SecuritySettings *settings) {
  guint selected = gtk_drop_down_get_selected(settings->login);
  if (selected >= G_N_ELEMENTS(security_modes)) return NULL;
  g_autoptr(JsonObject) rules = json_object_new();
  for (guint i = 0; ov_action_ids[i]; i++) {
    guint index = adw_combo_row_get_selected(settings->rules[i]);
    if (index > G_N_ELEMENTS(security_modes)) return NULL;
    json_object_set_string_member(rules, ov_action_ids[i], index ? security_modes[index - 1] : "inherit");
  }
  JsonObject *params = json_object_new();
  json_object_set_string_member(params, "mode", security_modes[selected]);
  json_object_set_boolean_member(params, "preserve_factors", !gtk_check_button_get_active(settings->replace));
  json_object_set_object_member(params, "actions", g_steal_pointer(&rules));
  return params;
}

static void security_settings_continue(GtkButton *button, gpointer data) {
  GtkWindow *window = data;
  SecuritySettings *settings = g_object_get_data(G_OBJECT(window), "security-settings");
  App *app = settings->app;
  (void)button;
  if (!access_authorized(app)) return;
  g_autoptr(JsonObject) params = security_settings_parameters(settings);
  if (params && security_dispatch(app, "access.configure", params, "Authorize application security changes"))
    gtk_window_destroy(window);
}

static void security_settings_open(App *app) {
  if (!access_authorized(app) || app->access_busy) return;
  GtkWindow *window = dialog_window(app, "Application security", 680, 690);
  SecuritySettings *settings = g_new0(SecuritySettings, 1);
  settings->app = app;
  g_object_set_data_full(G_OBJECT(window), "security-settings", settings, g_free);
  GtkBox *root = GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL, 12));
  margin(GTK_WIDGET(root), 20);
  GtkWidget *scroll = gtk_scrolled_window_new();
  gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
  gtk_widget_set_vexpand(scroll, TRUE);
  GtkBox *body = GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL, 16));
  margin(GTK_WIDGET(body), 4);
  gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), GTK_WIDGET(body));
  gtk_box_append(root, scroll);

  GtkBox *opening = GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12));
  gtk_widget_add_css_class(GTK_WIDGET(opening), "ov-panel");
  gtk_box_append(opening, ui_icon("changes-prevent-symbolic", "teal"));
  GtkBox *method = GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL, 6));
  gtk_widget_set_hexpand(GTK_WIDGET(method), TRUE);
  gtk_box_append(opening, GTK_WIDGET(method));
  gtk_box_append(body, GTK_WIDGET(opening));
  GtkWidget *name = gtk_label_new_with_mnemonic("_Open OctoVault with");
  gtk_widget_add_css_class(name, "heading");
  gtk_label_set_xalign(GTK_LABEL(name), 0);
  gtk_box_append(method, name);
  settings->login = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(security_titles));
  gtk_label_set_mnemonic_widget(GTK_LABEL(name), GTK_WIDGET(settings->login));
  gint current = security_mode_index(str(app->access_state, "app_mode"));
  gtk_drop_down_set_selected(settings->login, current >= 0 ? (guint)current : 0);
  gtk_box_append(method, GTK_WIDGET(settings->login));

  g_autoptr(GtkStringList) options = gtk_string_list_new(NULL);
  gtk_string_list_append(options, "Same as opening OctoVault");
  for (guint i = 0; security_titles[i]; i++)
    gtk_string_list_append(options, !strcmp(security_modes[i], "none") ? "No extra prompt" : security_titles[i]);
  JsonNode *node = json_object_get_member(app->access_state, "actions");
  JsonObject *rules = node && JSON_NODE_HOLDS_OBJECT(node) ? json_node_get_object(node) : NULL;
  AdwPreferencesGroup *group = ADW_PREFERENCES_GROUP(adw_preferences_group_new());
  adw_preferences_group_set_title(group, "Authenticate again");
  adw_preferences_group_set_description(group,
    "Each action can repeat your opening method, use a different method or skip the extra prompt. "
    "Linux permissions and vault unlock requirements still apply. Scheduled backups run as usual.");
  gtk_box_append(body, GTK_WIDGET(group));
  for (guint i = 0; ov_action_ids[i]; i++) {
    const char *id = ov_action_ids[i];
    SecurityAction action = security_action_display(id);
    AdwComboRow *row = ADW_COMBO_ROW(adw_combo_row_new());
    settings->rules[i] = row;
    adw_action_row_add_prefix(ADW_ACTION_ROW(row), ui_icon(action.icon, action.tone));
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), action.title);
    /* Attaching the model selects the first (inherited) option immediately. */
    adw_combo_row_set_use_subtitle(row, TRUE);
    adw_combo_row_set_model(row, G_LIST_MODEL(options));
    gint selected = security_mode_index(str(rules, id));
    adw_combo_row_set_selected(row, (guint)(selected + 1));
    adw_preferences_group_add(group, GTK_WIDGET(row));
  }
  settings->replace = GTK_CHECK_BUTTON(gtk_check_button_new_with_label("Replace the enrolled application PIN or security key"));
  gtk_widget_set_visible(GTK_WIDGET(settings->replace),
    boolean(app->access_state, "has_pin") || boolean(app->access_state, "has_key"));
  gtk_box_append(body, GTK_WIDGET(settings->replace));
  settings->warning = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
  gtk_box_append(GTK_BOX(settings->warning), ui_icon("dialog-warning-symbolic", "amber"));
  GtkWidget *warning = label("With no prompt, anyone using this unlocked desktop can perform the selected actions within your permissions.", "warning");
  gtk_widget_set_hexpand(warning, TRUE);
  gtk_box_append(GTK_BOX(settings->warning), warning);
  gtk_box_append(root, settings->warning);
  append_text(root, "Saving requires administrator approval and locks OctoVault. You will be asked to set up any new PIN or key before saving.", "dim-label");
  for (guint i = 0; ov_action_ids[i]; i++)
    g_signal_connect_object(settings->rules[i], "notify::selected", G_CALLBACK(security_settings_changed), window, 0);
  g_signal_connect_object(settings->login, "notify::selected", G_CALLBACK(security_settings_changed), window, 0);
  security_settings_changed(NULL, NULL, window);
  GtkBox *buttons = security_buttons(window, root);
  GtkWidget *next = gtk_button_new_with_mnemonic("_Continue");
  ui_button_icon(next, "go-next-symbolic");
  gtk_widget_add_css_class(next, "suggested-action");
  gtk_box_append(buttons, next);
  g_signal_connect(next, "clicked", G_CALLBACK(security_settings_continue), window);
  gtk_window_set_default_widget(window, next);
  gtk_window_set_child(window, GTK_WIDGET(root));
  gtk_window_present(window);
}

static void security_begin_recovery(GtkButton *button, gpointer data) {
  (void)button;
  SecurityForm *form = data;
  JsonObject *params = json_object_new();
  json_object_set_string_member(params, "mode", "admin");
  if (security_dispatch(form->app, "access.configure", params, "Authorize application recovery"))
    gtk_window_destroy(form->window);
  json_object_unref(params);
}

static const char *security_step_mode(SecurityForm *form) {
  switch (form->step) {
    case SECURITY_LOGIN: return str(form->challenge, "factor_required");
    case SECURITY_CURRENT: return str(form->challenge, "current_mode");
    default: return str(form->challenge, "mode");
  }
}

static gboolean security_code_generate(char output[33]) {
  guint8 bytes[16];
  gsize used = 0;
  while (used < sizeof(bytes)) {
    ssize_t amount = getrandom(bytes + used, sizeof(bytes) - used, 0);
    if (amount < 0 && errno == EINTR) continue;
    if (amount <= 0) break;
    used += (gsize)amount;
  }
  static const char hex[] = "0123456789ABCDEF";
  for (gsize i = 0; i < used; i++) {
    output[i * 2] = hex[bytes[i] >> 4];
    output[i * 2 + 1] = hex[bytes[i] & 15];
  }
  output[used * 2] = '\0';
  volatile guint8 *erase = bytes;
  for (gsize i = 0; i < used; i++) erase[i] = 0;
  if (used != sizeof(bytes)) { wipe(output); return FALSE; }
  return TRUE;
}

static void security_after_current(SecurityForm *form) {
  form->step = security_has_factor(str(form->challenge, "mode")) ?
    SECURITY_REPLACEMENT : SECURITY_CONFIRM;
  security_render(form);
}

static void security_after_new(SecurityForm *form) {
  char code[33];
  if (!security_code_generate(code)) {
    security_notice(form, "Could not generate a recovery code. Cancel and try again.");
    return;
  }
  json_object_set_string_member(form->reply, "new_recovery_code", code);
  wipe(code);
  form->step = SECURITY_SAVE_CODE;
  security_render(form);
}

static void security_send_proof(SecurityForm *form) {
  if (form->action) {
    security_action_finish(form, form->reply);
    gtk_window_destroy(form->window);
    return;
  }
  gboolean login = form->step == SECURITY_LOGIN;
  if (security_dispatch(form->app, login ? "access.verify" : "access.configure-finish",
                        form->reply, login ? "Unlock OctoVault" : "Save application access"))
    gtk_window_destroy(form->window);
}

static void security_recovery_toggled(GtkCheckButton *check, gpointer data) {
  SecurityForm *form = data;
  GtkWidget *name = gtk_widget_get_prev_sibling(form->secret);
  gboolean recovery = gtk_check_button_get_active(check);
  gtk_editable_set_text(GTK_EDITABLE(form->secret), "");
  if (form->key_pin) {
    gtk_editable_set_text(GTK_EDITABLE(form->key_pin), "");
    gtk_widget_set_visible(gtk_widget_get_prev_sibling(form->key_pin), !recovery);
    gtk_widget_set_visible(form->key_pin, !recovery);
    g_object_set(form->secret, "activates-default", recovery, NULL);
  }
  gtk_label_set_text_with_mnemonic(GTK_LABEL(name), recovery ? "_Recovery code" :
      ov_mode_pin(security_step_mode(form)) ? "Current OctoVault _PIN" : "Current security _key PIN");
  gtk_widget_grab_focus(form->secret);
}

static void security_copy_code(GtkButton *button, gpointer data) {
  SecurityForm *form = data;
  copy_private_text(form->app, str(form->reply, "new_recovery_code"));
  gtk_button_set_label(button, "Copied — save it outside this computer");
}

static void security_focus_confirm(GtkPasswordEntry *entry, gpointer data) {
  (void)entry;
  if (gtk_widget_get_visible(GTK_WIDGET(data))) gtk_widget_grab_focus(GTK_WIDGET(data));
}

static void security_render(SecurityForm *form) {
  if (form->secret) gtk_editable_set_text(GTK_EDITABLE(form->secret), "");
  if (form->confirm) gtk_editable_set_text(GTK_EDITABLE(form->confirm), "");
  if (form->key_pin) gtk_editable_set_text(GTK_EDITABLE(form->key_pin), "");
  GtkWidget *child;
  while ((child = gtk_widget_get_first_child(GTK_WIDGET(form->fields))))
    gtk_box_remove(form->fields, child);
  form->secret = form->confirm = form->key_pin = NULL;
  form->alternative = form->saved = NULL;
  security_notice(form, "");
  const char *mode = security_step_mode(form);
  gboolean key = ov_mode_key(mode), pin = ov_mode_pin(mode);
  const char *action = "_Continue";
  switch (form->step) {
    case SECURITY_LOGIN:
      if (form->action) {
        SecurityAction display = security_action_display(form->action->security_action);
        form_heading(form->fields, display.icon, display.tone, display.title, form->action->title);
      } else {
        form_heading(form->fields, "changes-prevent-symbolic", "teal", "Application access", NULL);
      }
      if (key) append_text(form->fields, "Connect your enrolled security key. Touch it when it flashes.", NULL);
      form->secret = security_input(form->fields, pin ? "OctoVault _PIN" : "Security _key PIN");
      if (!form->action) {
        GtkWidget *recover = gtk_button_new_with_label("Recover application access…");
        ui_button_icon(recover, "document-revert-symbolic");
        gtk_widget_set_halign(recover, GTK_ALIGN_START);
        gtk_widget_add_css_class(recover, "flat");
        g_signal_connect(recover, "clicked", G_CALLBACK(security_begin_recovery), form);
        gtk_box_append(form->fields, recover);
      }
      action = form->action ? "_Authorize" : "_Unlock";
      break;
    case SECURITY_CURRENT:
      form_heading(form->fields, "security-high-symbolic", "teal", "Verify your access", NULL);
      append_text(form->fields, "Verify your current application credentials to change these settings.", NULL);
      if (key) append_text(form->fields, "Connect your enrolled security key and touch it when prompted.", NULL);
      if (json_object_get_boolean_member_with_default(form->challenge, "can_recover", TRUE)) {
        form->alternative = GTK_CHECK_BUTTON(gtk_check_button_new_with_label("Use my recovery code"));
        gtk_box_append(form->fields, GTK_WIDGET(form->alternative));
      }
      form->secret = security_input(form->fields, pin ? "Current OctoVault _PIN" : "Current security _key PIN");
      if (form->alternative)
        g_signal_connect(form->alternative, "toggled", G_CALLBACK(security_recovery_toggled), form);
      break;
    case SECURITY_REPLACEMENT:
      form_heading(form->fields, "dialog-password-symbolic", "violet", "Set up application access", NULL);
      if (pin) append_text(form->fields, "Choose an application PIN with 6 to 12 digits.", NULL);
      if (key) append_text(form->fields, "Connect the security key to enroll. Touch it when prompted for registration and verification.", NULL);
      form->secret = security_input(form->fields, pin ? "New OctoVault _PIN" : "Security _key PIN");
      if (pin) {
        form->confirm = security_input(form->fields, "_Confirm new PIN");
        g_object_set(form->secret, "activates-default", FALSE, NULL);
        g_signal_connect(form->secret, "activate", G_CALLBACK(security_focus_confirm), form->confirm);
      }
      break;
    case SECURITY_SAVE_CODE: {
      form_heading(form->fields, "security-high-symbolic", "teal", "Save your application recovery code", NULL);
      append_text(form->fields, "Keep this code in a safe place. With administrator approval it lets you replace a lost application PIN or security key.", NULL);
      const char *code = str(form->reply, "new_recovery_code");
      char display[40];
      g_snprintf(display, sizeof(display), "%.4s-%.4s-%.4s-%.4s-%.4s-%.4s-%.4s-%.4s",
                 code, code+4, code+8, code+12, code+16, code+20, code+24, code+28);
      GtkWidget *printed = label(display, "monospace");
      gtk_widget_add_css_class(printed, "ov-panel");
      gtk_label_set_xalign(GTK_LABEL(printed), 0.5f);
      gtk_box_append(form->fields, printed);
      GtkWidget *copy = gtk_button_new_with_label("Copy recovery code");
      ui_button_icon(copy, "edit-copy-symbolic");
      gtk_widget_set_halign(copy, GTK_ALIGN_START);
      g_signal_connect(copy, "clicked", G_CALLBACK(security_copy_code), form);
      gtk_box_append(form->fields, copy);
      wipe(display);
      form->saved = GTK_CHECK_BUTTON(gtk_check_button_new_with_label("I have saved this recovery code"));
      gtk_box_append(form->fields, GTK_WIDGET(form->saved));
      action = "_Save";
      break;
    }
    case SECURITY_CONFIRM: {
      const char *login = str(form->challenge, "app_mode");
      gint index = security_mode_index(*login ? login : mode);
      form_heading(form->fields, "changes-prevent-symbolic", "teal", "Opening method",
                   index >= 0 ? security_titles[index] : "Unknown method");
      append_text(form->fields, "Saving applies your security settings and locks OctoVault. Open vaults and scheduled backups stay active.", NULL);
      action = "_Save";
      break;
    }
  }
  if (form->secret && pin && key) {
    form->key_pin = security_input(form->fields, "Security _key PIN");
    GtkWidget *previous = form->confirm ? form->confirm : form->secret;
    g_object_set(previous, "activates-default", FALSE, NULL);
    g_signal_connect(previous, "activate", G_CALLBACK(security_focus_confirm), form->key_pin);
  }
  gtk_button_set_label(GTK_BUTTON(form->submit), action);
  gtk_button_set_use_underline(GTK_BUTTON(form->submit), TRUE);
  ui_button_icon(form->submit, form->step == SECURITY_LOGIN ? "changes-allow-symbolic" :
      form->step == SECURITY_SAVE_CODE || form->step == SECURITY_CONFIRM ? "changes-prevent-symbolic" :
      "go-next-symbolic");
  gtk_widget_grab_focus(form->secret ? form->secret : form->saved ? GTK_WIDGET(form->saved) : form->submit);
}

typedef struct {
  GWeakRef window;
  char *input;
  gboolean enroll;
  guint timeout;
} SecurityKeyCall;

static gboolean security_key_timeout(gpointer data) {
  SecurityKeyCall *call = data;
  call->timeout = 0;
  GtkWindow *window = g_weak_ref_get(&call->window);
  if (window) {
    SecurityForm *form = g_object_get_data(G_OBJECT(window), "security-form");
    if (form) security_abort_key(form);
    g_object_unref(window);
  }
  return G_SOURCE_REMOVE;
}

static void security_key_done(GObject *source, GAsyncResult *result, gpointer data) {
  SecurityKeyCall *call = data;
  GError *error = NULL;
  char *output = NULL;
  gboolean communicated = g_subprocess_communicate_utf8_finish(G_SUBPROCESS(source), result,
                                                                &output, NULL, &error);
  if (call->timeout) g_source_remove(call->timeout);
  GtkWindow *window = g_weak_ref_get(&call->window);
  SecurityForm *form = window ? g_object_get_data(G_OBJECT(window), "security-form") : NULL;
  if (form) {
    g_clear_object(&form->key_process);
    g_clear_object(&form->key_cancel);
  }
  if (form && gtk_widget_get_visible(GTK_WIDGET(window)) &&
      form->generation == form->app->access_generation) {
    gtk_widget_set_sensitive(GTK_WIDGET(form->fields), TRUE);
    gtk_widget_set_sensitive(form->submit, TRUE);
    g_autoptr(JsonNode) parsed = communicated && output ? parse_json(output, NULL) : NULL;
    JsonObject *reply = parsed && JSON_NODE_HOLDS_OBJECT(parsed) ? json_node_get_object(parsed) : NULL;
    const char *member = call->enroll ? "enrollment" : "assertion";
    JsonNode *proof = reply ? json_object_get_member(reply, member) : NULL;
    if (communicated && g_subprocess_get_successful(G_SUBPROCESS(source)) &&
        proof && JSON_NODE_HOLDS_OBJECT(proof)) {
      const char *destination = call->enroll ? "enrollment" :
        form->step == SECURITY_CURRENT ? "old_assertion" : "assertion";
      json_object_set_member(form->reply, destination, json_node_copy(proof));
      if (call->enroll) security_after_new(form);
      else if (form->step == SECURITY_LOGIN) security_send_proof(form);
      else security_after_current(form);
    } else {
      const char *message = str(reply, "message");
      security_notice(form, *message ? message :
        "Security key verification failed or timed out. Check your key and try again.");
    }
  }
  if (window) g_object_unref(window);
  g_weak_ref_clear(&call->window);
  wipe(output);
  g_free(output);
  wipe(call->input);
  g_free(call->input);
  g_free(call);
  g_clear_error(&error);
}

static void security_use_key(SecurityForm *form, const char *pin) {
  gboolean enroll = form->step == SECURITY_REPLACEMENT;
  const char *challenge = str(form->challenge, enroll ? "new_key_challenge" : "challenge");
  const char *credential = str(form->challenge, "credential");
  if (!*challenge || (!enroll && !*credential)) {
    security_notice(form, "OctoVault could not verify this request. Cancel and try again.");
    return;
  }
  GError *error = NULL;
  form->key_process = g_subprocess_new(G_SUBPROCESS_FLAGS_STDIN_PIPE |
                                       G_SUBPROCESS_FLAGS_STDOUT_PIPE |
                                       G_SUBPROCESS_FLAGS_STDERR_SILENCE,
                                       &error, "/usr/libexec/octovault/app-key",
                                       enroll ? "enroll" : "assert", NULL);
  if (!form->key_process) {
    security_notice(form, "The application security key helper is unavailable. Check the OctoVault installation.");
    g_clear_error(&error);
    return;
  }
  JsonObject *request = json_object_new();
  json_object_set_string_member(request, "pin", pin);
  json_object_set_string_member(request, "challenge", challenge);
  if (!enroll) json_object_set_string_member(request, "credential", credential);
  g_autoptr(JsonNode) node = json_node_new(JSON_NODE_OBJECT);
  json_node_take_object(node, request);
  SecurityKeyCall *call = g_new0(SecurityKeyCall, 1);
  call->input = ov_json_encode(node, FALSE);
  call->enroll = enroll;
  g_weak_ref_init(&call->window, form->window);
  security_clear_secrets(request);
  gtk_editable_set_text(GTK_EDITABLE(form->secret), "");
  if (form->key_pin) gtk_editable_set_text(GTK_EDITABLE(form->key_pin), "");
  if (form->confirm) gtk_editable_set_text(GTK_EDITABLE(form->confirm), "");
  gtk_widget_set_sensitive(GTK_WIDGET(form->fields), FALSE);
  gtk_widget_set_sensitive(form->submit, FALSE);
  security_notice(form, "Touch your security key when it flashes.");
  form->key_cancel = g_cancellable_new();
  call->timeout = g_timeout_add_seconds(120, security_key_timeout, call);
  g_subprocess_communicate_utf8_async(form->key_process, call->input, form->key_cancel,
                                      security_key_done, call);
}

static void security_submit(GtkButton *button, gpointer data) {
  (void)button;
  SecurityForm *form = data;
  if (form->key_process || form->app->access_busy) return;
  if (form->generation != form->app->access_generation) {
    gtk_window_destroy(form->window);
    return;
  }
  if (form->step == SECURITY_SAVE_CODE || form->step == SECURITY_CONFIRM) {
    if (form->saved && !gtk_check_button_get_active(form->saved)) {
      security_notice(form, "Save the recovery code and confirm before continuing.");
      return;
    }
    security_send_proof(form);
    return;
  }

  const char *value = gtk_editable_get_text(GTK_EDITABLE(form->secret));
  if (!*value) {
    security_notice(form, "Enter the requested credential to continue.");
    gtk_widget_grab_focus(form->secret);
    return;
  }
  if (form->alternative && gtk_check_button_get_active(form->alternative)) {
    gsize digits = 0;
    gboolean valid = strlen(value) <= 64;
    for (const char *p = value; valid && *p; p++) {
      if (g_ascii_isxdigit(*p)) digits++;
      else if (*p != ' ' && *p != '-') valid = FALSE;
    }
    if (!valid || digits != 32) {
      security_notice(form, "Enter the 32-character recovery code. Spaces and hyphens are accepted.");
      return;
    }
    json_object_set_string_member(form->reply, "recovery_code", value);
    security_after_current(form);
    return;
  }
  if (!ov_mode_pin(security_step_mode(form))) {
    security_use_key(form, value);
    return;
  }
  gsize len = strlen(value);
  if (len < 6 || len > 12 || strspn(value, "0123456789") != len) {
    security_notice(form, "Enter an OctoVault PIN of 6 to 12 digits.");
    return;
  }
  if (form->step == SECURITY_REPLACEMENT &&
      strcmp(value, gtk_editable_get_text(GTK_EDITABLE(form->confirm)))) {
    security_notice(form, "The new PIN entries differ. Enter the same PIN twice.");
    return;
  }
  const char *key_value = form->key_pin ? gtk_editable_get_text(GTK_EDITABLE(form->key_pin)) : NULL;
  if (key_value && !*key_value) {
    security_notice(form, "Enter the security key PIN as well as your OctoVault PIN.");
    gtk_widget_grab_focus(form->key_pin);
    return;
  }
  const char *field = form->step == SECURITY_REPLACEMENT ? "new_pin" :
                      form->step == SECURITY_LOGIN ? "pin" : "old_pin";
  wipe((char *)str(form->reply, field));
  json_object_set_string_member(form->reply, field, value);
  if (key_value) {
    security_use_key(form, key_value);
  } else if (form->step == SECURITY_REPLACEMENT) {
    security_after_new(form);
  } else if (form->step == SECURITY_LOGIN) {
    gtk_editable_set_text(GTK_EDITABLE(form->secret), "");
    security_send_proof(form);
  } else {
    security_after_current(form);
  }
}

static gboolean security_form_open(App *app, JsonObject *challenge, gboolean login, Operation *action) {
  const char *current = str(challenge, login ? "factor_required" : "current_mode");
  const char *mode = str(challenge, "mode");
  if (!*str(challenge, "challenge") || security_mode_index(current) < 0 ||
      (login && !security_has_factor(current)) || (!login && security_mode_index(mode) < 0)) {
    if (!action) error_window(app, "Application access", "The service returned an invalid authentication request.");
    return FALSE;
  }
  SecurityForm *form = g_new0(SecurityForm, 1);
  form->app = app;
  form->action = action;
  form->generation = app->access_generation;
  gint64 deadline = json_object_get_int_member_with_default(challenge, "expires_monotonic_usec", 0);
  if (deadline > 0) {
    gint64 left_ms = (deadline - g_get_monotonic_time()) / 1000;
    form->expiry = g_timeout_add((guint)CLAMP(left_ms, 1, G_MAXUINT), security_expire, form);
  }
  form->challenge = json_object_ref(challenge);
  form->reply = json_object_new();
  json_object_set_string_member(form->reply, "challenge", str(challenge, "challenge"));
  form->window = dialog_window(app, action ? "Authorize action" :
                               login ? "Unlock OctoVault" : "Change application security", 480, 1);
  if (action && action->recovery_window && gtk_widget_get_visible(GTK_WIDGET(action->recovery_window)))
    gtk_window_set_transient_for(form->window, action->recovery_window);
  if (!access_authorized(app))
    g_object_set_data(G_OBJECT(form->window), "app-unlock-dialog", GINT_TO_POINTER(1));
  g_object_set_data_full(G_OBJECT(form->window), "security-form", form, security_form_free);
  g_signal_connect(form->window, "unmap", G_CALLBACK(security_unmap), form);
  GtkBox *root = GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL, 14));
  margin(GTK_WIDGET(root), 20);
  form->fields = GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL, 8));
  gtk_widget_add_css_class(GTK_WIDGET(form->fields), "ov-panel");
  gtk_widget_set_vexpand(GTK_WIDGET(form->fields), TRUE);
  gtk_widget_set_valign(GTK_WIDGET(form->fields), GTK_ALIGN_CENTER);
  gtk_box_append(root, GTK_WIDGET(form->fields));
  form->error = GTK_LABEL(label("", NULL));
  gtk_label_set_selectable(form->error, FALSE);
  gtk_box_append(root, GTK_WIDGET(form->error));
  GtkBox *buttons = security_buttons(form->window, root);
  form->submit = gtk_button_new();
  gtk_widget_add_css_class(form->submit, "suggested-action");
  g_signal_connect(form->submit, "clicked", G_CALLBACK(security_submit), form);
  gtk_box_append(buttons, form->submit);
  gtk_window_set_default_widget(form->window, form->submit);
  gtk_window_set_child(form->window, GTK_WIDGET(root));
  if (login) form->step = SECURITY_LOGIN;
  else if (security_has_factor(current)) form->step = SECURITY_CURRENT;
  else form->step = security_has_factor(mode) ? SECURITY_REPLACEMENT : SECURITY_CONFIRM;
  security_render(form);
  if (!login && !access_authorized(app) && form->alternative)
    gtk_check_button_set_active(form->alternative, TRUE);
  gtk_window_present(form->window);
  return TRUE;
}

static gboolean security_action_open(Operation *operation, JsonObject *challenge) {
  if (!operation->security_action || strcmp(str(challenge, "action"), operation->security_action) ||
      json_object_get_int_member_with_default(challenge, "expires_monotonic_usec", 0) <= g_get_monotonic_time())
    return FALSE;
  return security_form_open(operation->app, challenge, TRUE, operation);
}

static void security_prompt_open(App *app, JsonObject *data) {
  security_form_open(app, data, TRUE, NULL);
}

static void security_configure_result(App *app, JsonObject *data) {
  security_form_open(app, data, FALSE, NULL);
}
