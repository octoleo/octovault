/* SPDX-License-Identifier: Apache-2.0 */
/* Dedicated operation client. It owns its own D-Bus connection and has no
 * dashboard, inventory, file browser, management settings or access lease. */
#include "../service/client.h"
#include <gtk/gtk.h>
#include <signal.h>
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
    gboolean automatic, busy, renew;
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

static JsonObject *perform(Prompt *p, const gchar *op, JsonObject *params, GError **error)
{
    JsonObject *obj = json_object_new();
    json_object_set_string_member(obj, "op", op);
    json_object_set_object_member(obj, "params", params);
    JsonNode *node = json_node_new(JSON_NODE_OBJECT);
    json_node_take_object(node, obj);
    gchar *encoded = ov_json_encode(node, FALSE);
    if (json_object_has_member(params, "password")) clear_text((gchar *)field(params, "password"));
    json_node_unref(node);
    g_autofree gchar *job = ov_client_submit_cancellable(p->bus, encoded, p->cancel, error);
    clear_text(encoded); g_free(encoded);
    if (!job) return NULL;
    while (!g_cancellable_set_error_if_cancelled(p->cancel, error)) {
        g_autoptr(JsonNode) reply = ov_client_get_job(p->bus, job, error);
        if (!reply) return NULL;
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
            GIOErrorEnum err = g_str_equal(field(problem, "code"), "TASK_CREDENTIAL_DENIED") ?
                G_IO_ERROR_PERMISSION_DENIED : G_IO_ERROR_FAILED;
            g_set_error_literal(error, G_IO_ERROR, err, *message ? message : "The unlock did not complete.");
            return NULL;
        }
        g_usleep(125000);
    }
    return NULL;
}

static void child_lifetime(gpointer data)
{
    pid_t parent = GPOINTER_TO_INT(data);
    prctl(PR_SET_PDEATHSIG, SIGTERM);
    if (getppid() != parent) _exit(1);
}

static void stop_child(GCancellable *cancel, gpointer data)
{
    (void)cancel;
    g_subprocess_force_exit(G_SUBPROCESS(data));
}

static gchar *hardware_password(Prompt *p, const gchar *pin, GError **error)
{
    g_autoptr(GSubprocessLauncher) launcher = g_subprocess_launcher_new(
        G_SUBPROCESS_FLAGS_STDIN_PIPE | G_SUBPROCESS_FLAGS_STDOUT_PIPE | G_SUBPROCESS_FLAGS_STDERR_SILENCE);
    g_subprocess_launcher_set_child_setup(launcher, child_lifetime, GINT_TO_POINTER(getpid()), NULL);
    g_autoptr(GSubprocess) child = g_subprocess_launcher_spawn(launcher, error,
        "/usr/libexec/octovault/fido2", "unlock", NULL);
    if (!child) return NULL;
    JsonObject *request = json_object_new();
    json_object_set_string_member(request, "pin", pin);
    json_object_set_member(request, "enrollment", json_node_copy(json_object_get_member(p->details, "fido2")));
    JsonNode *node = json_node_new(JSON_NODE_OBJECT);
    json_node_take_object(node, request);
    gchar *input = ov_json_encode(node, FALSE), *output = NULL;
    clear_text((gchar *)field(request, "pin")); json_node_unref(node);
    gulong handler = g_cancellable_connect(p->cancel, G_CALLBACK(stop_child), child, NULL);
    gboolean done = g_subprocess_communicate_utf8(child, input, p->cancel, &output, NULL, error);
    g_cancellable_disconnect(p->cancel, handler);
    clear_text(input); g_free(input);
    gchar *password = NULL;
    if (done) {
        g_autoptr(JsonParser) parser = json_parser_new();
        JsonObject *result = NULL;
        if (output && json_parser_load_from_data(parser, output, -1, NULL)) {
            JsonNode *root = json_parser_get_root(parser);
            if (JSON_NODE_HOLDS_OBJECT(root)) result = json_node_get_object(root);
        }
        if (g_subprocess_get_successful(child) && *field(result, "password")) {
            password = g_strdup(field(result, "password"));
            clear_text((gchar *)field(result, "password"));
        } else {
            const gchar *message = field(result, "message");
            /* The operation ticket has not been submitted yet; the user can
             * retry the hardware or select the original recovery passphrase. */
            g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                *message ? message : "The security key was unavailable. Use the recovery passphrase or try again.");
        }
    }
    clear_text(output); g_free(output);
    return password;
}

static void work(GTask *task, gpointer source, gpointer data, GCancellable *cancel)
{
    (void)source; (void)cancel;
    Request *r = data; Prompt *p = r->prompt;
    GError *error = NULL;
    JsonObject *params = json_object_new();
    if (r->submit) {
        gchar *password = r->fido ? hardware_password(p, r->secret, &error) : g_strdup(r->secret);
        if (error) { json_object_unref(params); g_task_return_error(task, error); return; }
        json_object_set_string_member(params, "ticket", field(p->details, "ticket"));
        if (password && *password) json_object_set_string_member(params, "password", password);
        clear_text(password); g_free(password);
    } else json_object_set_string_member(params, p->automatic ? "offer" : "id", p->ref);
    clear_text(r->secret);
    JsonObject *response = perform(p, r->submit ? "task.open" : "task.prompt", params, &error);
    if (!response) { g_task_return_error(task, error); return; }
    g_task_return_pointer(task, response, (GDestroyNotify)json_object_unref);
}

static void credentials_changed(GtkCheckButton *check, gpointer data)
{
    (void)check;
    Prompt *p = data;
    gboolean gpg = g_str_equal(field(p->details, "auth"), "gpg");
    gboolean hardware = json_object_has_member(p->details, "fido2") &&
        !gtk_check_button_get_active(GTK_CHECK_BUTTON(p->recovery));
    gtk_label_set_text(p->instruction, gpg ? "Unlock using your OpenPGP key. GnuPG will request its credentials when needed." :
        hardware ? "Enter the security key PIN, then touch the key when it flashes." : "Enter the vault passphrase.");
    gtk_accessible_update_property(GTK_ACCESSIBLE(p->secret), GTK_ACCESSIBLE_PROPERTY_LABEL,
        hardware ? "Security key PIN" : "Vault passphrase", -1);
    gtk_editable_set_text(GTK_EDITABLE(p->secret), "");
    gtk_widget_set_visible(p->secret, !gpg);
    if (!gpg) gtk_widget_grab_focus(p->secret);
}

static gboolean close_prompt(GtkWindow *window, gpointer data);

static gboolean expire_prompt(gpointer data)
{
    close_prompt(NULL, data);
    return G_SOURCE_REMOVE;
}

static void completed(GObject *source, GAsyncResult *async, gpointer data)
{
    (void)source;
    Prompt *p = data; GTask *task = G_TASK(async);
    Request *r = g_task_get_task_data(task); GError *error = NULL;
    JsonObject *result = g_task_propagate_pointer(task, &error);
    p->busy = FALSE;
    if (!result) {
        gtk_label_set_text(p->message, error->message);
        gboolean retry_key = r->submit && r->fido && g_error_matches(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
        p->renew = r->submit && g_error_matches(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED);
        g_error_free(error);
        if (p->renew) gtk_button_set_label(GTK_BUTTON(p->submit), "Try again");
        gtk_widget_set_sensitive(p->submit, retry_key || p->renew);
        gtk_widget_set_sensitive(p->secret, retry_key);
        gtk_widget_set_sensitive(p->recovery, retry_key);
        return;
    }
    if (r->submit) { json_object_unref(result); g_main_loop_quit(p->loop); return; }
    g_clear_pointer(&p->details, json_object_unref); p->details = result;
    gtk_button_set_label(GTK_BUTTON(p->submit), "_Unlock");
    gtk_widget_set_sensitive(p->submit, TRUE); gtk_widget_set_sensitive(p->recovery, TRUE);
    gtk_widget_set_sensitive(p->secret, TRUE);
    g_timeout_add_seconds(300, expire_prompt, p);
    const gchar *name = field(result, "name");
    gtk_label_set_text(p->name, *name ? name : "Unlock a vault");
    gtk_label_set_text(p->message, "");
    gtk_widget_set_visible(p->submit, TRUE);
    gtk_widget_set_visible(p->recovery, json_object_has_member(result, "fido2"));
    credentials_changed(NULL, p);
}

static void start(Prompt *p, gboolean submit)
{
    if (p->busy) return;
    if (p->renew) {
        p->renew = FALSE; submit = FALSE;
        gtk_widget_set_sensitive(p->submit, FALSE);
        gtk_label_set_text(p->message, "Checking permission for another unlock attempt…");
    }
    gboolean hardware = submit && json_object_has_member(p->details, "fido2") &&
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
        gtk_label_set_text(p->message, hardware ? "Touch your security key when it flashes…" : "Unlocking…");
        gtk_widget_set_sensitive(p->submit, FALSE); gtk_widget_set_sensitive(p->secret, FALSE);
        gtk_widget_set_sensitive(p->recovery, FALSE);
    }
    p->busy = TRUE;
    GTask *task = g_task_new(NULL, p->cancel, completed, p);
    g_task_set_task_data(task, r, request_free); g_task_run_in_thread(task, work); g_object_unref(task);
}

static void submit(GtkWidget *widget, gpointer data) { (void)widget; start(data, TRUE); }

static gboolean close_prompt(GtkWindow *window, gpointer data)
{
    (void)window;
    Prompt *p = data;
    gtk_editable_set_text(GTK_EDITABLE(p->secret), "");
    gtk_label_set_text(p->name, "Unlock a vault");
    gtk_widget_set_visible(GTK_WIDGET(p->window), FALSE);
    g_cancellable_cancel(p->cancel); g_main_loop_quit(p->loop);
    return TRUE;
}

static void cancel_clicked(GtkButton *button, gpointer data) { (void)button; close_prompt(NULL, data); }

static void session_signal(GDBusConnection *bus, const gchar *sender, const gchar *path,
    const gchar *iface, const gchar *signal, GVariant *args, gpointer data)
{
    (void)bus; (void)sender; (void)path; (void)iface; (void)signal;
    gboolean active;
    g_variant_get(args, "(b)", &active);
    if (active) close_prompt(NULL, data);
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
         g_variant_n_children(missing))) close_prompt(NULL, data);
    g_variant_unref(props); g_variant_unref(missing);
}

static void service_changed(GDBusConnection *bus, const gchar *sender, const gchar *path,
    const gchar *iface, const gchar *signal, GVariant *args, gpointer data)
{
    (void)bus; (void)sender; (void)path; (void)iface; (void)signal;
    const gchar *name, *old_owner, *new_owner;
    g_variant_get(args, "(&s&s&s)", &name, &old_owner, &new_owner);
    if (*old_owner && strcmp(old_owner, new_owner)) close_prompt(NULL, data);
}

static void show_prompt(Prompt *p)
{
    p->window = GTK_WINDOW(gtk_window_new());
    gtk_window_set_title(p->window, "OctoVault · Unlock vault");
    gtk_window_set_icon_name(p->window, "io.vdm.OctoVault");
    gtk_window_set_default_size(p->window, 380, -1);
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_margin_start(box, 20); gtk_widget_set_margin_end(box, 20);
    gtk_widget_set_margin_top(box, 20); gtk_widget_set_margin_bottom(box, 20);
    gtk_window_set_child(p->window, box);
    p->name = GTK_LABEL(gtk_label_new("Unlock a vault"));
    gtk_label_set_wrap(p->name, TRUE); gtk_widget_add_css_class(GTK_WIDGET(p->name), "title-3");
    p->instruction = GTK_LABEL(gtk_label_new("Checking permission to open this vault…"));
    p->message = GTK_LABEL(gtk_label_new(""));
    gtk_label_set_wrap(p->instruction, TRUE); gtk_label_set_wrap(p->message, TRUE);
    gtk_box_append(GTK_BOX(box), GTK_WIDGET(p->name)); gtk_box_append(GTK_BOX(box), GTK_WIDGET(p->instruction));
    p->secret = gtk_password_entry_new(); gtk_password_entry_set_show_peek_icon(GTK_PASSWORD_ENTRY(p->secret), TRUE);
    gtk_box_append(GTK_BOX(box), p->secret);
    p->recovery = gtk_check_button_new_with_label("Use the recovery passphrase instead");
    gtk_box_append(GTK_BOX(box), p->recovery); gtk_box_append(GTK_BOX(box), GTK_WIDGET(p->message));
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
    gtk_init(); g_set_application_name("OctoVault");
    Prompt p = {0};
    p.bus = ov_client_connect(NULL);
    if (!p.bus) { g_printerr("The OctoVault service is unavailable.\n"); return 1; }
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
    /* A cancel during a long Polkit/GPG operation must release the unique bus
     * connection immediately. Process exit also terminates a live FIDO child. */
    return 0;
}
