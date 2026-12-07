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
  GtkWidget *submit, *secret, *confirm;
  GtkCheckButton *alternative, *saved;
  JsonObject *challenge, *reply;
  GSubprocess *key_process;
  GCancellable *key_cancel;
  guint generation, expiry;
  SecurityStep step;
} SecurityForm;

static const char *const security_modes[] = {"admin", "pin", "key", "none"};
static const char *const security_titles[] = {
  "Administrator password", "Administrator password + OctoVault PIN",
  "Administrator password + security key", "Open without an application prompt", NULL
};

static gint security_mode_index(const char *mode) {
  for (guint i = 0; i < G_N_ELEMENTS(security_modes); i++)
    if (g_str_equal(mode, security_modes[i])) return (gint)i;
  return -1;
}

static gboolean security_has_factor(const char *mode) {
  return g_str_equal(mode, "key") || g_str_equal(mode, "pin");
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

static void security_form_free(gpointer data) {
  SecurityForm *form = data;
  security_abort_key(form);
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
  SecurityForm *form = data;
  security_abort_key(form);
  if (form->expiry) { g_source_remove(form->expiry); form->expiry = 0; }
  security_clear_secrets(form->reply);
  if (form->secret) gtk_editable_set_text(GTK_EDITABLE(form->secret), "");
  if (form->confirm) gtk_editable_set_text(GTK_EDITABLE(form->confirm), "");
}

static void security_notice(SecurityForm *form, const char *message) {
  gtk_label_set_text(form->error, message);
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
  if (form->generation == app->access_generation) {
    g_free(app->access_notice);
    app->access_notice = g_strdup(form->step == SECURITY_LOGIN ?
      "The authentication request expired. Unlock OctoVault to try again." :
      "The application access change expired before saving. Your previous setting still applies.");
    access_update_header(app);
  }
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
  gtk_label_set_xalign(GTK_LABEL(name), 0);
  gtk_label_set_mnemonic_widget(GTK_LABEL(name), entry);
  gtk_box_append(box, name);
  gtk_box_append(box, entry);
  return entry;
}

static void security_settings_continue(GtkButton *button, gpointer data) {
  GtkWindow *window = data;
  App *app = g_object_get_data(G_OBJECT(window), "security-app");
  GtkDropDown *choices = g_object_get_data(G_OBJECT(window), "security-modes");
  (void)button;
  guint selected = gtk_drop_down_get_selected(choices);
  if (!access_authorized(app) || selected >= G_N_ELEMENTS(security_modes)) return;
  JsonObject *params = json_object_new();
  json_object_set_string_member(params, "mode", security_modes[selected]);
  if (security_dispatch(app, "access.configure", params, "Authorize application access change"))
    gtk_window_destroy(window);
  json_object_unref(params);
}

static void security_settings_open(App *app) {
  if (!access_authorized(app) || app->access_busy) return;
  GtkWindow *window = dialog_window(app, "Application access", 480, 1);
  GtkBox *root = GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL, 14));
  margin(GTK_WIDGET(root), 20);
  GtkWidget *label = gtk_label_new_with_mnemonic("_Open OctoVault with");
  gtk_widget_add_css_class(label, "heading");
  gtk_label_set_xalign(GTK_LABEL(label), 0);
  gtk_box_append(root, label);
  GtkDropDown *choices = GTK_DROP_DOWN(gtk_drop_down_new_from_strings(security_titles));
  gtk_label_set_mnemonic_widget(GTK_LABEL(label), GTK_WIDGET(choices));
  gint current = security_mode_index(str(app->access_state, "app_mode"));
  gtk_drop_down_set_selected(choices, current >= 0 ? (guint)current : 0);
  gtk_box_append(root, GTK_WIDGET(choices));
  append_text(root, "An administrator must approve each change. These settings apply to this account. Vault credentials and scheduled backups are managed separately.", NULL);
  GtkBox *buttons = security_buttons(window, root);
  GtkWidget *next = gtk_button_new_with_mnemonic("_Continue");
  gtk_widget_add_css_class(next, "suggested-action");
  gtk_box_append(buttons, next);
  g_object_set_data(G_OBJECT(window), "security-app", app);
  g_object_set_data(G_OBJECT(window), "security-modes", choices);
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
  gtk_label_set_text_with_mnemonic(GTK_LABEL(name), recovery ? "_Recovery code" :
      g_str_equal(security_step_mode(form), "key") ? "Current security _key PIN" : "Current OctoVault _PIN");
  gtk_widget_grab_focus(form->secret);
}

static void security_copy_code(GtkButton *button, gpointer data) {
  SecurityForm *form = data;
  Recovery recovery = {.app = form->app, .window = form->window,
                       .text = (char *)str(form->reply, "new_recovery_code")};
  copy_recovery(button, &recovery);
}

static void security_focus_confirm(GtkPasswordEntry *entry, gpointer data) {
  (void)entry;
  gtk_widget_grab_focus(GTK_WIDGET(data));
}

static void security_render(SecurityForm *form) {
  if (form->secret) gtk_editable_set_text(GTK_EDITABLE(form->secret), "");
  if (form->confirm) gtk_editable_set_text(GTK_EDITABLE(form->confirm), "");
  GtkWidget *child;
  while ((child = gtk_widget_get_first_child(GTK_WIDGET(form->fields))))
    gtk_box_remove(form->fields, child);
  form->secret = form->confirm = NULL;
  form->alternative = form->saved = NULL;
  security_notice(form, "");
  const char *mode = security_step_mode(form);
  gboolean key = g_str_equal(mode, "key");
  const char *action = "_Continue";
  switch (form->step) {
    case SECURITY_LOGIN:
      if (key) append_text(form->fields, "Connect your enrolled security key. Touch it when it flashes.", NULL);
      form->secret = security_input(form->fields, key ? "Security _key PIN" : "OctoVault _PIN");
      {
        GtkWidget *recover = gtk_button_new_with_label("Recover application access…");
        gtk_widget_set_halign(recover, GTK_ALIGN_START);
        gtk_widget_add_css_class(recover, "flat");
        g_signal_connect(recover, "clicked", G_CALLBACK(security_begin_recovery), form);
        gtk_box_append(form->fields, recover);
      }
      action = "_Unlock";
      break;
    case SECURITY_CURRENT:
      append_text(form->fields, "Verify your current application credential to change the policy.", NULL);
      form->alternative = GTK_CHECK_BUTTON(gtk_check_button_new_with_label("Use my recovery code"));
      gtk_box_append(form->fields, GTK_WIDGET(form->alternative));
      form->secret = security_input(form->fields, key ? "Current security _key PIN" : "Current OctoVault _PIN");
      g_signal_connect(form->alternative, "toggled", G_CALLBACK(security_recovery_toggled), form);
      break;
    case SECURITY_REPLACEMENT:
      append_text(form->fields, key ?
        "Connect the security key to enroll. Touch it when prompted for registration and verification." :
        "Choose an application PIN with 6 to 12 digits.", NULL);
      form->secret = security_input(form->fields, key ? "New security _key PIN" : "New OctoVault _PIN");
      if (!key) {
        form->confirm = security_input(form->fields, "_Confirm new PIN");
        g_object_set(form->secret, "activates-default", FALSE, NULL);
        g_signal_connect(form->secret, "activate", G_CALLBACK(security_focus_confirm), form->confirm);
      }
      break;
    case SECURITY_SAVE_CODE: {
      append_text(form->fields, "Save your application recovery code", "heading");
      append_text(form->fields, "Keep this code in a safe place. With administrator approval it lets you replace a lost application PIN or security key.", NULL);
      const char *code = str(form->reply, "new_recovery_code");
      char display[40];
      g_snprintf(display, sizeof(display), "%.4s-%.4s-%.4s-%.4s-%.4s-%.4s-%.4s-%.4s",
                 code, code+4, code+8, code+12, code+16, code+20, code+24, code+28);
      GtkWidget *printed = label(display, "monospace");
      gtk_box_append(form->fields, printed);
      GtkWidget *copy = gtk_button_new_with_label("Copy recovery code");
      gtk_widget_set_halign(copy, GTK_ALIGN_START);
      g_signal_connect(copy, "clicked", G_CALLBACK(security_copy_code), form);
      gtk_box_append(form->fields, copy);
      wipe(display);
      form->saved = GTK_CHECK_BUTTON(gtk_check_button_new_with_label("I have saved this recovery code"));
      gtk_box_append(form->fields, GTK_WIDGET(form->saved));
      action = "_Save";
      break;
    }
    case SECURITY_CONFIRM:
      append_text(form->fields, g_str_equal(mode, "none") ?
        "Anyone using this unlocked desktop account will be able to view its vaults and backups. Privileged changes will still require authorization." :
        "Opening OctoVault will require administrator authentication. This replaces the current application access setting.", NULL);
      action = "_Save";
      break;
  }
  gtk_button_set_label(GTK_BUTTON(form->submit), action);
  gtk_button_set_use_underline(GTK_BUTTON(form->submit), TRUE);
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
  if (g_str_equal(security_step_mode(form), "key")) {
    security_use_key(form, value);
    return;
  }
  gsize len = strlen(value);
  if (len < 6 || len > 12 || strspn(value, "0123456789") != len) {
    security_notice(form, "Enter an OctoVault PIN of 6 to 12 digits.");
    return;
  }
  if (form->step == SECURITY_REPLACEMENT) {
    if (strcmp(value, gtk_editable_get_text(GTK_EDITABLE(form->confirm)))) {
      security_notice(form, "The new PIN entries differ. Enter the same PIN twice.");
      return;
    }
    json_object_set_string_member(form->reply, "new_pin", value);
    security_after_new(form);
  } else if (form->step == SECURITY_LOGIN) {
    json_object_set_string_member(form->reply, "pin", value);
    gtk_editable_set_text(GTK_EDITABLE(form->secret), "");
    security_send_proof(form);
  } else {
    json_object_set_string_member(form->reply, "old_pin", value);
    security_after_current(form);
  }
}

static void security_form_open(App *app, JsonObject *challenge, gboolean login) {
  const char *current = str(challenge, login ? "factor_required" : "current_mode");
  const char *mode = str(challenge, "mode");
  if (!*str(challenge, "challenge") || security_mode_index(current) < 0 ||
      (login && !security_has_factor(current)) || (!login && security_mode_index(mode) < 0)) {
    error_window(app, "Application access", "The service returned an invalid authentication request.");
    return;
  }
  SecurityForm *form = g_new0(SecurityForm, 1);
  form->app = app;
  form->generation = app->access_generation;
  gint64 deadline = json_object_get_int_member_with_default(challenge, "expires_monotonic_usec", 0);
  if (deadline > 0) {
    gint64 left_ms = (deadline - g_get_monotonic_time()) / 1000;
    form->expiry = g_timeout_add((guint)CLAMP(left_ms, 1, G_MAXUINT), security_expire, form);
  }
  form->challenge = json_object_ref(challenge);
  form->reply = json_object_new();
  json_object_set_string_member(form->reply, "challenge", str(challenge, "challenge"));
  form->window = dialog_window(app, login ? "Unlock OctoVault" : "Change application access", 480, 1);
  if (!access_authorized(app))
    g_object_set_data(G_OBJECT(form->window), "app-unlock-dialog", GINT_TO_POINTER(1));
  g_object_set_data_full(G_OBJECT(form->window), "security-form", form, security_form_free);
  g_signal_connect(form->window, "unmap", G_CALLBACK(security_unmap), form);
  GtkBox *root = GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL, 14));
  margin(GTK_WIDGET(root), 20);
  form->fields = GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL, 8));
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
}

static void security_prompt_open(App *app, JsonObject *data) {
  security_form_open(app, data, TRUE);
}

static void security_configure_result(App *app, JsonObject *data) {
  security_form_open(app, data, FALSE);
}
