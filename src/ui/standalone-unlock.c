/* SPDX-License-Identifier: Apache-2.0 */
/* Dedicated operation client. It owns its own D-Bus connection and has no
 * dashboard, inventory, file browser, management settings or access lease. */
#include "../service/client.h"
#include <adwaita.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>

typedef struct {
    GMainLoop *loop;
    GDBusConnection *bus;
    GCancellable *cancel;
    GtkWindow *window;
    GtkLabel *name, *instruction, *message;
    GtkWidget *secret, *recovery, *submit;
    JsonObject *details;
    const gchar *ref;
    gchar *login_path;
    gboolean automatic, busy, renew, closing;
    guint expiry;
    OvPromptExit outcome;
} Prompt;

typedef struct {
    Prompt *prompt;
    gchar *secret;
    gboolean submit, fido;
} Request;

static void clear_text(gchar *text)
{
    if (!text) return;
    volatile gchar *p = text;
    for (gsize n = strlen(text); n; n--) *p++ = 0;
}

static const gchar *field(JsonObject *obj, const gchar *name)
{
    JsonNode *node = obj ? json_object_get_member(obj, name) : NULL;
    return node && json_node_get_value_type(node) == G_TYPE_STRING ? json_node_get_string(node) : "";
}

static void request_free(gpointer data)
{
    Request *r = data;
    clear_text(r->secret); g_free(r->secret); g_free(r);
}

static GIOErrorEnum task_error(const gchar *code)
{
    if (!strcmp(code, "TASK_CREDENTIAL_DENIED")) return G_IO_ERROR_PERMISSION_DENIED;
    if (!strcmp(code, "AUTH_CANCELLED")) return G_IO_ERROR_CANCELLED;
    static const gchar *const retryable[] = {
        "TASK_OFFER_EXPIRED", "TASK_UNAVAILABLE", "TASK_BUSY", "TASK_RETRY", "AUTH_REVOKED", "AUTH_SESSION_UNAVAILABLE",
        "AUTH_SERVICE_UNAVAILABLE", "AUTH_AGENT_UNAVAILABLE", NULL
    };
    return g_strv_contains(retryable, code) ? G_IO_ERROR_WOULD_BLOCK : G_IO_ERROR_FAILED;
}

static gboolean retryable_transport(GError *error)
{
    if (!error) return FALSE;
    if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT) ||
        g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CLOSED) ||
        g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CONNECTION_CLOSED)) return TRUE;
    if (error->domain == G_DBUS_ERROR) {
        switch (error->code) {
        case G_DBUS_ERROR_NO_REPLY: case G_DBUS_ERROR_DISCONNECTED:
        case G_DBUS_ERROR_SERVICE_UNKNOWN: case G_DBUS_ERROR_NAME_HAS_NO_OWNER:
        case G_DBUS_ERROR_TIMEOUT: case G_DBUS_ERROR_TIMED_OUT:
            return TRUE;
        default:
            break;
        }
    }
    g_autofree gchar *remote = g_dbus_error_get_remote_error(error);
    static const gchar *const transient[] = {
        OV_INTERFACE ".Busy", OV_INTERFACE ".Unavailable", OV_INTERFACE ".NotFound", NULL
    };
    return remote && g_strv_contains(transient, remote);
}

static JsonObject *perform(Prompt *p, const gchar *op, JsonObject *params, GError **error)
{
    JsonObject *obj = json_object_new();
    json_object_set_string_member(obj, "op", op);
    json_object_set_object_member(obj, "params", params);
    JsonNode *node = json_node_new(JSON_NODE_OBJECT);
    json_node_take_object(node, obj);
    gchar *encoded = ov_json_encode(node, FALSE);
    if (json_object_has_member(params, "password")) clear_text((gchar *)field(params, "password"));
    if (json_object_has_member(params, "fido2_pin")) clear_text((gchar *)field(params, "fido2_pin"));
    json_node_unref(node);
    g_autofree gchar *job = ov_client_submit_cancellable(p->bus, encoded, p->cancel, error);
    clear_text(encoded); g_free(encoded);
    if (!job) return NULL;
    while (!g_cancellable_set_error_if_cancelled(p->cancel, error)) {
        g_autoptr(JsonNode) reply = ov_client_get_job_cancellable(p->bus, job, p->cancel, error);
        if (!reply) break;
        JsonObject *state = json_node_get_object(reply);
        JsonNode *result_node = json_object_get_member(state, "result");
        if (result_node && JSON_NODE_HOLDS_OBJECT(result_node)) {
            JsonObject *result = json_node_get_object(result_node);
            if (json_object_get_boolean_member_with_default(result, "ok", FALSE)) {
                JsonObject *data = json_object_get_object_member(result, "data");
                if (data) return json_object_ref(data);
            }
            JsonObject *problem = json_object_get_object_member(result, "error");
            const gchar *message = field(problem, "message");
            g_set_error_literal(error, G_IO_ERROR, task_error(field(problem, "code")),
                                *message ? message : "The unlock did not complete.");
            return NULL;
        }
        g_usleep(125000);
    }
    if (g_cancellable_is_cancelled(p->cancel)) {
        /* Submit may already have handed work to the daemon. Cancel using
         * the same sender even though this prompt stopped waiting for it. */
        g_autoptr(GVariant) ignored = g_dbus_connection_call_sync(p->bus, OV_BUS_NAME, OV_OBJECT_PATH,
            OV_INTERFACE, "Cancel", g_variant_new("(s)", job), G_VARIANT_TYPE("(b)"),
            G_DBUS_CALL_FLAGS_NONE, 2000, NULL, NULL);
    }
    return NULL;
}

static gboolean token_available(JsonObject *details)
{
    return *field(details, "fido2_credential") && *field(details, "fido2_generation");
}

/* A ticket binds this one attempt to the saved record. The worker owns the
 * token interaction and clear vault key. This client only supplies the PIN. */
static JsonObject *unlock_params(JsonObject *details, gboolean token, const gchar *secret, GError **error)
{
    const gchar *ticket = field(details, "ticket");
    if (!*ticket || (token && (!token_available(details) || !*secret))) {
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                            "The vault security key request is incomplete. Request a new unlock.");
        return NULL;
    }
    JsonObject *params = json_object_new();
    json_object_set_string_member(params, "ticket", ticket);
    if (token) {
        json_object_set_string_member(params, "fido2_pin", secret);
        json_object_set_string_member(params, "fido2_credential", field(details, "fido2_credential"));
        json_object_set_string_member(params, "fido2_generation", field(details, "fido2_generation"));
    } else if (*secret) {
        json_object_set_string_member(params, "password", secret);
    }
    return params;
}

static void work(GTask *task, gpointer source, gpointer data, GCancellable *cancel)
{
    (void)source; (void)cancel;
    Request *r = data; Prompt *p = r->prompt;
    GError *error = NULL;
    JsonObject *params;
    if (r->submit) {
        params = unlock_params(p->details, r->fido, r->secret, &error);
    } else {
        params = json_object_new();
        json_object_set_string_member(params, p->automatic ? "offer" : "id", p->ref);
    }
    clear_text(r->secret);
    if (!params) { g_task_return_error(task, error); return; }
    JsonObject *response = perform(p, r->submit ? "task.open" : "task.prompt", params, &error);
    if (!response) { g_task_return_error(task, error); return; }
    g_task_return_pointer(task, response, (GDestroyNotify)json_object_unref);
}

static void credentials_changed(GtkCheckButton *check, gpointer data)
{
    (void)check;
    Prompt *p = data;
    gboolean gpg = g_str_equal(field(p->details, "auth"), "gpg");
    gboolean hardware = token_available(p->details) &&
        !gtk_check_button_get_active(GTK_CHECK_BUTTON(p->recovery));
    gtk_label_set_text(p->instruction, gpg ? "Unlock using your OpenPGP key. GnuPG will request its credentials when needed." :
        hardware ? "Enter the security key PIN, then touch the key when it flashes." : "Enter the vault passphrase.");
    gtk_accessible_update_property(GTK_ACCESSIBLE(p->secret), GTK_ACCESSIBLE_PROPERTY_LABEL,
        hardware ? "Security key PIN" : "Vault passphrase", -1);
    gtk_editable_set_text(GTK_EDITABLE(p->secret), "");
    gtk_widget_set_visible(p->secret, !gpg);
    if (!gpg) gtk_widget_grab_focus(p->secret);
}

static void finish_prompt(Prompt *p, OvPromptExit outcome);

static gboolean expire_prompt(gpointer data)
{
    Prompt *p = data;
    p->expiry = 0;
    finish_prompt(p, OV_PROMPT_RETRY);
    return G_SOURCE_REMOVE;
}

static void prompt_message(Prompt *p, const gchar *text)
{
    gtk_label_set_text(p->message, text);
    gtk_widget_set_visible(GTK_WIDGET(p->message), *text != '\0');
}

static void completed(GObject *source, GAsyncResult *async, gpointer data)
{
    (void)source;
    Prompt *p = data; GTask *task = G_TASK(async);
    Request *r = g_task_get_task_data(task); GError *error = NULL;
    JsonObject *result = g_task_propagate_pointer(task, &error);
    p->busy = FALSE;
    if (p->closing) {
        g_clear_pointer(&result, json_object_unref);
        g_clear_error(&error);
        g_main_loop_quit(p->loop);
        return;
    }
    if (!result) {
        if (p->automatic && (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_WOULD_BLOCK) ||
                             retryable_transport(error))) {
            g_clear_error(&error);
            finish_prompt(p, OV_PROMPT_RETRY);
            return;
        }
        if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED)) {
            g_clear_error(&error);
            finish_prompt(p, OV_PROMPT_DISMISSED);
            return;
        }
        prompt_message(p, error->message);
        p->renew = r->submit && g_error_matches(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED);
        g_error_free(error);
        /* Keep a genuine error on screen until it is acknowledged. Retrying a
         * failed credential is always a separate user action with fresh input. */
        if (p->expiry) { g_source_remove(p->expiry); p->expiry = 0; }
        p->outcome = p->renew ? OV_PROMPT_DISMISSED : OV_PROMPT_ACTION_REQUIRED;
        if (p->renew) gtk_button_set_label(GTK_BUTTON(p->submit), "Try again");
        gtk_widget_set_sensitive(p->submit, p->renew);
        gtk_widget_set_sensitive(p->secret, FALSE);
        gtk_widget_set_sensitive(p->recovery, FALSE);
        return;
    }
    if (r->submit) { json_object_unref(result); finish_prompt(p, OV_PROMPT_OPENED); return; }
    g_clear_pointer(&p->details, json_object_unref); p->details = result;
    gtk_button_set_label(GTK_BUTTON(p->submit), "_Unlock");
    gtk_widget_set_sensitive(p->submit, TRUE); gtk_widget_set_sensitive(p->recovery, TRUE);
    gtk_widget_set_sensitive(p->secret, TRUE);
    p->outcome = OV_PROMPT_DISMISSED;
    if (p->expiry) g_source_remove(p->expiry);
    p->expiry = g_timeout_add_seconds(300, expire_prompt, p);
    const gchar *name = field(result, "name");
    gtk_label_set_text(p->name, *name ? name : "Unlock a vault");
    prompt_message(p, "");
    gtk_widget_set_visible(p->submit, TRUE);
    gtk_widget_set_visible(p->recovery, token_available(result));
    credentials_changed(NULL, p);
}

static void start(Prompt *p, gboolean submit)
{
    if (p->busy || p->closing) return;
    if (p->renew) {
        p->renew = FALSE; submit = FALSE;
        gtk_widget_set_sensitive(p->submit, FALSE);
        prompt_message(p, "Checking permission for another unlock attempt…");
    }
    gboolean hardware = submit && token_available(p->details) &&
        !gtk_check_button_get_active(GTK_CHECK_BUTTON(p->recovery));
    const gchar *value = submit ? gtk_editable_get_text(GTK_EDITABLE(p->secret)) : "";
    if (submit && !*value && !g_str_equal(field(p->details, "auth"), "gpg")) {
        gtk_widget_grab_focus(p->secret);
        return;
    }
    Request *r = g_new0(Request, 1);
    r->prompt = p; r->submit = submit; r->fido = hardware; r->secret = g_strdup(value);
    gtk_editable_set_text(GTK_EDITABLE(p->secret), "");
    if (submit) {
        /* Once submitted, the service decides whether the ticket was still
         * valid. Its time limit must not cancel an already authorized mount. */
        if (p->expiry) { g_source_remove(p->expiry); p->expiry = 0; }
        prompt_message(p, hardware ? "Touch your security key when it flashes…" : "Unlocking…");
        gtk_widget_set_sensitive(p->submit, FALSE); gtk_widget_set_sensitive(p->secret, FALSE);
        gtk_widget_set_sensitive(p->recovery, FALSE);
    }
    p->busy = TRUE;
    GTask *task = g_task_new(NULL, p->cancel, completed, p);
    g_task_set_task_data(task, r, request_free); g_task_run_in_thread(task, work); g_object_unref(task);
}

static void submit(GtkWidget *widget, gpointer data) { (void)widget; start(data, TRUE); }

static void finish_prompt(Prompt *p, OvPromptExit outcome)
{
    if (p->closing) return;
    p->closing = TRUE;
    p->outcome = outcome;
    if (p->expiry) { g_source_remove(p->expiry); p->expiry = 0; }
    gtk_editable_set_text(GTK_EDITABLE(p->secret), "");
    gtk_label_set_text(p->name, "Unlock a vault");
    gtk_widget_set_visible(GTK_WIDGET(p->window), FALSE);
    g_cancellable_cancel(p->cancel);
    if (!p->busy) g_main_loop_quit(p->loop);
}

static gboolean close_prompt(GtkWindow *window, gpointer data)
{
    (void)window;
    Prompt *p = data;
    finish_prompt(p, p->outcome);
    return TRUE;
}

static void cancel_clicked(GtkButton *button, gpointer data) { (void)button; close_prompt(NULL, data); }

static void session_signal(GDBusConnection *bus, const gchar *sender, const gchar *path,
    const gchar *iface, const gchar *signal, GVariant *args, gpointer data)
{
    (void)bus; (void)sender; (void)path; (void)iface; (void)signal;
    gboolean active;
    g_variant_get(args, "(b)", &active);
    if (active) finish_prompt(data, OV_PROMPT_RETRY);
}

static void login_changed(GDBusConnection *bus, const gchar *sender, const gchar *path,
    const gchar *iface, const gchar *signal, GVariant *args, gpointer data)
{
    (void)bus; (void)sender; (void)iface; (void)signal;
    Prompt *p = data;
    if (!g_str_has_prefix(path, "/org/freedesktop/login1/session/") ||
        (p->login_path && g_strcmp0(p->login_path, path))) return;
    const gchar *changed_interface;
    GVariant *props, *missing;
    g_variant_get(args, "(&s@a{sv}@as)", &changed_interface, &props, &missing);
    gboolean active, locked;
    const gchar *state;
    if (!strcmp(changed_interface, "org.freedesktop.login1.Session") &&
        ((g_variant_lookup(props, "Active", "b", &active) && !active) ||
         (g_variant_lookup(props, "LockedHint", "b", &locked) && locked) ||
         (g_variant_lookup(props, "State", "&s", &state) && !strcmp(state, "closing")) ||
         g_variant_n_children(missing))) finish_prompt(p, OV_PROMPT_RETRY);
    g_variant_unref(props); g_variant_unref(missing);
}

static void service_changed(GDBusConnection *bus, const gchar *sender, const gchar *path,
    const gchar *iface, const gchar *signal, GVariant *args, gpointer data)
{
    (void)bus; (void)sender; (void)path; (void)iface; (void)signal;
    const gchar *name, *old_owner, *new_owner;
    g_variant_get(args, "(&s&s&s)", &name, &old_owner, &new_owner);
    if (*old_owner && strcmp(old_owner, new_owner)) finish_prompt(data, OV_PROMPT_RETRY);
}

static void show_prompt(Prompt *p)
{
    adw_init();
    p->window = GTK_WINDOW(gtk_window_new());
    gtk_window_set_title(p->window, "OctoVault · Unlock vault");
    gtk_window_set_icon_name(p->window, "io.vdm.OctoVault");
    gtk_window_set_default_size(p->window, 440, -1);
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    gtk_widget_set_margin_start(box, 20); gtk_widget_set_margin_end(box, 20);
    gtk_widget_set_margin_top(box, 20); gtk_widget_set_margin_bottom(box, 20);
    gtk_window_set_child(p->window, box);
    GtkBox *header = GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12));
    GtkWidget *icon = gtk_image_new_from_icon_name("changes-prevent-symbolic");
    gtk_image_set_pixel_size(GTK_IMAGE(icon), 28);
    gtk_widget_add_css_class(icon, "accent");
    gtk_box_append(header, icon);
    GtkBox *titles = GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL, 3));
    p->name = GTK_LABEL(gtk_label_new("Unlock a vault"));
    gtk_label_set_xalign(p->name, 0);
    gtk_label_set_wrap(p->name, TRUE);
    gtk_label_set_wrap_mode(p->name, PANGO_WRAP_WORD_CHAR);
    gtk_widget_add_css_class(GTK_WIDGET(p->name), "title-3");
    gtk_box_append(titles, GTK_WIDGET(p->name));
    GtkWidget *scope = gtk_label_new("Vault access");
    gtk_label_set_xalign(GTK_LABEL(scope), 0);
    gtk_widget_add_css_class(scope, "dim-label");
    gtk_widget_add_css_class(scope, "caption");
    gtk_box_append(titles, scope);
    gtk_box_append(header, GTK_WIDGET(titles));
    gtk_box_append(GTK_BOX(box), GTK_WIDGET(header));

    p->instruction = GTK_LABEL(gtk_label_new("Checking permission to open this vault…"));
    p->message = GTK_LABEL(gtk_label_new(""));
    gtk_widget_set_visible(GTK_WIDGET(p->message), FALSE);
    gtk_label_set_wrap(p->instruction, TRUE); gtk_label_set_wrap(p->message, TRUE);
    gtk_label_set_xalign(p->instruction, 0);
    gtk_label_set_xalign(p->message, 0);
    gtk_label_set_wrap_mode(p->message, PANGO_WRAP_WORD_CHAR);
    gtk_box_append(GTK_BOX(box), GTK_WIDGET(p->instruction));
    p->secret = gtk_password_entry_new(); gtk_password_entry_set_show_peek_icon(GTK_PASSWORD_ENTRY(p->secret), TRUE);
    gtk_box_append(GTK_BOX(box), p->secret);
    p->recovery = gtk_check_button_new_with_label("Use the recovery passphrase instead");
    gtk_box_append(GTK_BOX(box), p->recovery);
    gtk_box_append(GTK_BOX(box), GTK_WIDGET(p->message));
    GtkBox *note = GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10));
    gtk_widget_add_css_class(GTK_WIDGET(note), "card");
    GtkWidget *info = gtk_image_new_from_icon_name("dialog-information-symbolic");
    gtk_widget_set_margin_start(info, 12);
    gtk_box_append(note, info);
    GtkWidget *explanation = gtk_label_new("This prompt opens one vault. OctoVault has separate application access settings.");
    gtk_widget_set_hexpand(explanation, TRUE);
    gtk_label_set_wrap(GTK_LABEL(explanation), TRUE);
    gtk_widget_set_margin_end(explanation, 12);
    gtk_widget_set_margin_top(explanation, 12);
    gtk_widget_set_margin_bottom(explanation, 12);
    gtk_box_append(note, explanation);
    gtk_box_append(GTK_BOX(box), GTK_WIDGET(note));
    gtk_box_append(GTK_BOX(box), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));
    GtkWidget *buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8); gtk_widget_set_halign(buttons, GTK_ALIGN_END);
    GtkWidget *cancel = gtk_button_new_with_label("Cancel");
    p->submit = gtk_button_new_with_mnemonic("_Unlock"); gtk_widget_add_css_class(p->submit, "suggested-action");
    gtk_box_append(GTK_BOX(buttons), cancel); gtk_box_append(GTK_BOX(buttons), p->submit); gtk_box_append(GTK_BOX(box), buttons);
    gtk_widget_set_visible(p->submit, FALSE); gtk_widget_set_visible(p->recovery, FALSE); gtk_widget_set_visible(p->secret, FALSE);
    g_signal_connect(p->recovery, "toggled", G_CALLBACK(credentials_changed), p);
    g_signal_connect(p->secret, "activate", G_CALLBACK(submit), p); g_signal_connect(p->submit, "clicked", G_CALLBACK(submit), p);
    g_signal_connect(cancel, "clicked", G_CALLBACK(cancel_clicked), p); g_signal_connect(p->window, "close-request", G_CALLBACK(close_prompt), p);
    gtk_window_present(p->window);
}

int main(int argc, char **argv)
{
    if (argc != 3 || (strcmp(argv[1], "--offer") && strcmp(argv[1], "--unlock"))) return 2;
    const struct rlimit core = {0,0};
    if (setrlimit(RLIMIT_CORE, &core) || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)) return 1;
    if (!gtk_init_check()) { g_printerr("The desktop display is unavailable.\n"); return OV_PROMPT_RETRY; }
    g_set_application_name("OctoVault");
    Prompt p = { .outcome = OV_PROMPT_DISMISSED };
    p.bus = ov_client_connect(NULL);
    if (!p.bus) { g_printerr("The OctoVault service is unavailable.\n"); return OV_PROMPT_RETRY; }
    p.automatic = !strcmp(argv[1], "--offer"); p.ref = argv[2]; p.loop = g_main_loop_new(NULL, FALSE); p.cancel = g_cancellable_new();
    GDBusConnection *desktop = g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, NULL);
    if (desktop) g_dbus_connection_signal_subscribe(desktop, "org.gnome.ScreenSaver", "org.gnome.ScreenSaver",
        "ActiveChanged", "/org/gnome/ScreenSaver", NULL, 0, session_signal, &p, NULL);
    g_dbus_connection_signal_subscribe(p.bus, "org.freedesktop.login1", "org.freedesktop.login1.Manager",
        "PrepareForSleep", "/org/freedesktop/login1", NULL, 0, session_signal, &p, NULL);
    g_dbus_connection_signal_subscribe(p.bus, "org.freedesktop.login1", "org.freedesktop.DBus.Properties",
        "PropertiesChanged", NULL, "org.freedesktop.login1.Session", 0, login_changed, &p, NULL);
    g_dbus_connection_signal_subscribe(p.bus, "org.freedesktop.DBus", "org.freedesktop.DBus", "NameOwnerChanged",
        "/org/freedesktop/DBus", OV_BUS_NAME, 0, service_changed, &p, NULL);
    /* A GUI started by systemd --user may have no session ID. In that case
     * redact on any session lock transition; the service resolves the actual
     * active login independently when authorizing the operation. */
    const gchar *sid = g_getenv("XDG_SESSION_ID");
    if (sid && *sid) {
        g_autoptr(GVariant) path = g_dbus_connection_call_sync(p.bus, "org.freedesktop.login1", "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager", "GetSession", g_variant_new("(s)", sid), G_VARIANT_TYPE("(o)"),
            G_DBUS_CALL_FLAGS_NONE, 2000, NULL, NULL);
        if (path) g_variant_get(path, "(o)", &p.login_path);
    }
    show_prompt(&p); start(&p, FALSE); g_main_loop_run(p.loop);
    if (p.expiry) g_source_remove(p.expiry);
    gtk_window_destroy(p.window);
    g_clear_pointer(&p.details, json_object_unref);
    g_free(p.login_path);
    g_clear_object(&p.cancel);
    g_clear_object(&desktop);
    g_clear_object(&p.bus);
    g_main_loop_unref(p.loop);
    return p.outcome;
}
