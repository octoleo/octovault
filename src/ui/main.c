/* OctoVault — native GNOME application.
 * Copyright (C) 2026 Vast Development Method. Apache-2.0.
 * All operations go through the same authorized D-Bus service as the CLI.
 * Neither credentials nor privileged commands are passed on a command line.
 */
#include <adwaita.h>
#include <json-glib/json-glib.h>
#include <glib/gstdio.h>
#include <math.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/prctl.h>
#include <unistd.h>
#include <errno.h>
#include "../service/client.h"
#include "../service/security-policy.h"
#include "../service/desktop-shortcut.h"

#define BUS_NAME "io.vdm.OctoVault1"
#define BUS_PATH "/io/vdm/OctoVault1"
#define BUS_IFACE "io.vdm.OctoVault1"
#ifndef OCTOVAULT_VERSION
#define OCTOVAULT_VERSION "1.0.0"
#endif

typedef enum { ACTIVITY_CURRENT, ACTIVITY_ARCHIVES, ACTIVITY_ARCHIVED } ActivityView;
typedef struct App App;
typedef struct Operation Operation;
typedef struct Form Form;
typedef struct BackupSetup BackupSetup;
typedef struct { const char *key, *label, *kind, *options, *hint; gboolean required; } Spec;
typedef struct { const Spec *spec; GtkWidget *widget, *row, *picker, *detect_key, *choose_key; GtkLabel *name, *hint; GPtrArray *values; gboolean context_visible; } Field;
struct App {
  AdwApplication *application;
  GDBusConnection *service_bus;
  GMutex service_bus_mutex;
  GtkWindow *window;
  GtkStack *pages;
  AdwOverlaySplitView *split;
  GtkLabel *lock_message;
  GtkWidget *unlock_button;
  gboolean dashboard_visible, preview_instance;
  guint content_generation;
  GdkClipboard *clipboard;
  GdkContentProvider *clipboard_content;
  guint clipboard_timer;
  GCancellable *folder_requests;
  GtkBox *body;
  GtkBox *jobs;
  GtkWidget *refresh;
  GtkToggleButton *navigation[6];
  JsonNode *collections[4];
  GHashTable *vault_monitors;
  GHashTable *expanded_vault_cards;
  guint vault_monitor_refresh;
  gboolean collection_pending[4], collection_failed[4], collection_refresh_again[4];
  GPtrArray *activity;
  ActivityView activity_view;
  char *activity_archive, *activity_archive_date, *activity_error;
  JsonNode *activity_records;
  Operation *activity_request;
  guint activity_offset, activity_revision;
  char *page;
  char *screenshot;
  gboolean screenshot_create, screenshot_protect, screenshot_menu, screenshot_vault, screenshot_unlock, screenshot_lock;
  gboolean screenshot_backup, screenshot_backup_files, screenshot_destination, screenshot_advanced;
  GtkWindow *screenshot_window;
  GtkWindow *keyboard_test_window;
  guint keyboard_activations;
  GQueue *pending_unlocks;
  gboolean automatic_prompt;
  char *shared_password, *shared_key, *current_unlock;
  GHashTable *shared_vaults;
  const char *unlock_requested_scope; /* A literal, valid for the current batch. */
  JsonObject *priority_lock;
  Operation *active, *backup;
  GList *repository_checks; /* Visible check rows; the service schedules their jobs. */
  Operation *policy_save;
  gboolean policy_saved;
  BackupSetup *backup_setup;
  gboolean smoke;
  gboolean show_notifications;
  guint preferred_theme;
  JsonObject *access_state;
  GtkLabel *access_label, *access_hint;
  GtkWidget *access_button;
  GtkWindow *access_window,*snapshot_window;
  gboolean access_status_pending, access_busy, access_startup_pending;
  gboolean access_startup_attempted, access_background_launch, access_started;
  gboolean access_open_users;
  guint access_timer;
  guint access_generation;
  guint access_poll_ticks;
  char *access_notice;
};
struct Operation {
  App *app;
  const char *security_action;
  char *op, *request, *id, *title, *record_id, *stage;
  GtkWindow *setup_window, *recovery_window;
  gboolean recovery_action;
  char *restore_parent;
  GtkWidget *row;
  GtkProgressBar *progress;
  GMutex mutex;
  gint cancelled;
  gint64 submitted_at;
  gint collection;
  guint activity_revision;
  gboolean background, reveal, acknowledge;
  guint access_generation, content_generation;
};
struct Form {
  App *app;
  GtkWindow *window;
  GtkLabel *error;
  GtkLabel *guidance, *location_preview;
  char *suggested_relative;
  char *operation;
  JsonObject *base;
  JsonObject *original;
  GPtrArray *fields;
  GtkCheckButton *advanced;
  gboolean acknowledge;
  gboolean automatic;
  gboolean submitted, guided_backup, access_blocked, needs_system;
  GtkWidget *authorize, *submit, *content, *scroll, *swap_review;
  gboolean compact;
  gboolean dismissed;
};

typedef struct { App *app; char *operation, *title; JsonObject *record; } Action;
static const char *collection_names[] = { "vault", "destination", "repository", "backup" };
static const char *collection_labels[] = { "vaults", "destinations", "repositories", "backup plans" };
static void render_page(App *app);
static void refresh_all(App *app);
static void refresh_collection(App *app,gint collection);
static void activity_refresh(App *app);
static void activity_clear(App *app);
static gboolean activity_read_operation(const char *op);
static void activity_loaded(Operation *operation, JsonNode *payload, const GError *error);
static void activity_select(App *app, ActivityView view, const char *id, const char *created, guint offset);
static Form *open_form(App *app, const char *operation, const char *title, JsonObject *record);
static Operation *start_operation(App *app, const char *op, JsonObject *params, const char *title, gint collection, gboolean acknowledge);
static void result_window(App *app, const char *title, JsonNode *node, gboolean reveal, gboolean acknowledge);
static gboolean recovery_snapshot(const char *id);
static void snapshots_window(App *app, const char *repository, JsonNode *node);
static Operation *request_snapshot_page(App *app,const char *repository,guint offset);
static void import_destination_saved(Operation *operation,JsonNode *payload);
static void recover_imported_repository(App *app,JsonObject *repository);
static void import_destinations_loaded(App *app,JsonArray *records);
static gboolean recovery_action(App *app,const char *op,JsonObject *record);
static gboolean recovery_result(Operation *o,JsonNode *payload,JsonObject *failure,const GError *error);
static void migrations_window(App *app, const char *vault, JsonNode *node);
static void vault_created_window(App *app,JsonObject *record);
static void migration_result_window(App *app,const char*vault,JsonObject *record);
static GtkWidget *action_button(App*app,const char*title,const char*operation,JsonObject*record,const char*css);
static GtkBox *form_heading(GtkBox *parent,const char *icon,const char *tone,
                            const char *title,const char *subtitle);
static void diagnostics_window(App *app,JsonNode *node);
static gboolean unlock_registered(App *app, const char *id);
static gboolean drain_unlocks(gpointer data);
static void wipe(char *text);
static void open_backup_setup(App*app);
static gboolean backup_setup_handle_result(App*app,const char*operation,JsonNode*payload,const GError*error);
static void backup_setup_form_closed(App*app,const char*operation,gboolean submitted);
static void backup_setup_recovery_closed(App*app,gboolean saved);
static void access_request_status(App *app,gboolean startup);
static void access_update_header(App *app);
static void access_revoked(App *app);
static void security_prompt_open(App *app,JsonObject *data);
static void security_configure_result(App *app,JsonObject *data);
static void security_settings_open(App *app);
static gboolean security_action_open(Operation *operation, JsonObject *challenge);
static gboolean access_can(App *app,const char *operation);
static gboolean access_require(App *app,const char *operation);
static void access_authorize_clicked(GtkButton *button,gpointer data);
static void access_manage_clicked(GtkButton *button,gpointer data);
static gboolean access_handle_result(Operation *operation,JsonNode *payload,JsonObject *failure,GError *error);
static void update_form_visibility(GObject *object,GParamSpec *pspec,gpointer data);
static void clear_shared_unlock(App *app);
static gboolean prepare_token_open(Form *form,JsonObject *params);
static const char *vault_fido_generation(JsonObject *record);
static JsonObject *registered_vault(App *app,const char *id);
static gboolean has_fido(JsonObject *record);
static gboolean same_vault_key(JsonObject *a,JsonObject *b);
static void clear_form_secrets(Form *form);
static JsonNode *lookup(JsonObject *record,const char *key);

static const char *str(JsonObject *o, const char *key) {
  if (!o || !json_object_has_member(o, key)) return "";
  JsonNode *n = json_object_get_member(o, key);
  return n && JSON_NODE_HOLDS_VALUE(n) && json_node_get_value_type(n) == G_TYPE_STRING ? json_node_get_string(n) : "";
}
static char *format_backup_run_time(const char *value) {
  GDateTime *instant=value&&*value?g_date_time_new_from_iso8601(value,NULL):NULL;
  if(!instant)return g_strdup("Unknown time");
  GDateTime *local=g_date_time_to_local(instant);
  char *formatted=local?g_date_time_format(local,"%d %b %Y, %H:%M"):NULL;
  if(local)g_date_time_unref(local);
  g_date_time_unref(instant);
  return formatted?formatted:g_strdup("Unknown time");
}
static gboolean boolean(JsonObject *o, const char *key) {
  if (!o || !json_object_has_member(o, key)) return FALSE;
  JsonNode *n = json_object_get_member(o,key);
  return n && JSON_NODE_HOLDS_VALUE(n) && json_node_get_value_type(n) == G_TYPE_BOOLEAN && json_node_get_boolean(n);
}
static gboolean access_expired(App *app){
  JsonObject *state=app->access_state;
  if(!state||!json_object_has_member(state,"expires_at"))return FALSE;
  JsonNode *expiry=json_object_get_member(state,"expires_at");
  return JSON_NODE_HOLDS_VALUE(expiry)&&json_node_get_value_type(expiry)==G_TYPE_INT64&&
      json_node_get_int(expiry)>0&&json_node_get_int(expiry)<=g_get_real_time()/G_USEC_PER_SEC;
}
static gboolean access_authorized(App *app){return boolean(app->access_state,"authorized")&&!access_expired(app);}
static gboolean access_system(App *app){return access_authorized(app)&&!strcmp(str(app->access_state,"scope"),"system");}
static const char *access_startup_scope(App *app){
  if(app->access_startup_attempted||app->access_background_launch||access_authorized(app)||!boolean(app->access_state,"available"))return NULL;
  return "app";
}
static gboolean dashboard_allowed(App *app){
  return app->smoke||access_authorized(app);
}
static const char *form_permission(const char *operation){
  return !strcmp(operation,"ui.fido-enroll")||!strcmp(operation,"ui.fido-remove")?"vault.update":operation;
}
static gboolean changes_system_swap(const char *operation){
  return !strcmp(operation,"system.secure-swap-enable")||!strcmp(operation,"system.secure-swap-undo");
}
static gboolean access_can(App *app,const char *operation){
  if(app->smoke||!strcmp(operation,"access.status")||!strcmp(operation,"access.unlock")||!strcmp(operation,"access.lock"))return TRUE;
  if(!access_authorized(app)||!app->access_state||!json_object_has_member(app->access_state,"capabilities"))return FALSE;
  JsonNode *node=json_object_get_member(app->access_state,"capabilities");
  if(!JSON_NODE_HOLDS_ARRAY(node))return FALSE;
  JsonArray *capabilities=json_node_get_array(node);
  for(guint i=0;i<json_array_get_length(capabilities);i++){
    JsonNode *capability=json_array_get_element(capabilities,i);
    if(JSON_NODE_HOLDS_VALUE(capability)&&json_node_get_value_type(capability)==G_TYPE_STRING&&
        !strcmp(json_node_get_string(capability),operation))return TRUE;
  }
  return FALSE;
}
static gboolean access_record_requires_system(App *app,const char *operation,JsonObject *record){
  if(app->smoke||access_system(app)||!*str(record,"id"))return FALSE;
  const char *metadata[]={"vault.get","destination.get","repository.get","backup.get","backup.history","migration.list",NULL};
  for(guint i=0;metadata[i];i++)if(!strcmp(operation,metadata[i]))return FALSE;
  gint collection=g_str_has_prefix(operation,"vault.")||g_str_has_prefix(operation,"migration.")?0:
    g_str_has_prefix(operation,"destination.")?1:g_str_has_prefix(operation,"repository.")?2:g_str_has_prefix(operation,"backup.")?3:-1;
  if(collection<0)return FALSE;
  const char *scope=str(record,"execution_scope");
  if(*scope)return strcmp(scope,"personal")!=0;
  if(app->collections[collection]&&JSON_NODE_HOLDS_ARRAY(app->collections[collection])){
    JsonArray *items=json_node_get_array(app->collections[collection]);
    for(guint i=0;i<json_array_get_length(items);i++){
      JsonNode *item=json_array_get_element(items,i);
      if(!JSON_NODE_HOLDS_OBJECT(item))continue;
      JsonObject *candidate=json_node_get_object(item);
      if(!strcmp(str(candidate,"id"),str(record,"id")))
        return strcmp(str(candidate,"execution_scope"),"personal")!=0;
    }
  }
  /* A plan, creation or fresh import can deliver the repository ID before inventory.
   * The service checks the saved scope before every recovery operation. Let it
   * decide unknown references; a cached legacy row above still means system. */
  static const char *const recovery_operations[]={"repository.recovery","repository.snapshots","repository.files",
    "repository.find","repository.restore-options","repository.restore",NULL};
  return !g_strv_contains(recovery_operations,operation);
}
static const char *access_prompt_scope(App *app,gboolean needs_system){
  return needs_system||!access_can(app,"vault.open")?"system":"personal";
}
static const char *access_error_message(const char *code){
  if(!g_ascii_strcasecmp(code,"AUTH_EXPIRED")||!g_ascii_strcasecmp(code,"authorization_expired")||g_str_has_suffix(code,".AuthorizationExpired"))return "Management authorization expired.";
  if(!g_ascii_strcasecmp(code,"AUTH_CANCELLED")||!g_ascii_strcasecmp(code,"authorization_cancelled")||!g_ascii_strcasecmp(code,"cancelled"))return "Request cancelled.";
  if(!g_ascii_strcasecmp(code,"AUTH_AGENT_UNAVAILABLE")||!g_ascii_strcasecmp(code,"authentication_agent_unavailable"))return "Desktop authentication agent unavailable.";
  if(!g_ascii_strcasecmp(code,"AUTH_DENIED")||!g_ascii_strcasecmp(code,"authorization_denied")||!g_ascii_strcasecmp(code,"NotAuthorized"))return "Management authorization denied.";
  if(!g_ascii_strcasecmp(code,"AUTH_REQUIRED")||!g_ascii_strcasecmp(code,"authorization_required")||g_str_has_suffix(code,".AuthorizationRequired"))return "Management authorization required.";
  if(!strcmp(code,"AUTH_SERVICE_UNAVAILABLE"))return "The PolicyKit service is unavailable.";
  if(!strcmp(code,"AUTH_SESSION_UNAVAILABLE"))return "An active, unlocked local desktop session is required.";
  if(!strcmp(code,"AUTH_REVOKED"))return "Session authorization ended.";
  if(!strcmp(code,"PERSONAL_ACCESS_REQUIRED"))return "Personal access has not been granted.";
  if(!strcmp(code,"PERSONAL_OPERATION_DENIED")||!strcmp(code,"admin_required"))return "This action requires management authorization.";
  return NULL;
}
static const char *access_unavailable_reason(App *app){
  if(*str(app->access_state,"reason"))return str(app->access_state,"reason");
  return "Authorization requires an active, unlocked local desktop session. Sign in locally, then refresh.";
}
static gboolean openpgp_auth(const char *auth){return !strcmp(auth,"gpg")||!strcmp(auth,"token");}
static void normalize_vault_auth(JsonObject *params){
  const char *auth=str(params,"auth");
  if(!*auth)return;
  gboolean token=!strcmp(auth,"token");
  json_object_set_boolean_member(params,"require_token",token);
  if(token)json_object_set_string_member(params,"auth","gpg");
}
/* Leave credential settings out of a routine vault edit. The service checks
 * key changes separately, and an old form must not overwrite a newer key. */
static void omit_unchanged_key_settings(JsonObject *params,JsonObject *original){
  const char *fields[]={"key_file","auth","recipient","cipher_file"};
  for(guint i=0;i<G_N_ELEMENTS(fields);i++){
    const char *key=fields[i];
    if(json_object_has_member(params,key)&&!strcmp(str(params,key),str(original,key)))
      json_object_remove_member(params,key);
  }
  if(json_object_has_member(params,"require_token")&&boolean(params,"require_token")==boolean(original,"require_token"))
    json_object_remove_member(params,"require_token");
}
/* The size control displays three decimal places. Send that exact decimal
 * representation, rather than JSON-GLib's binary floating-point expansion. */
static void set_decimal_size(JsonNode *node,double value){
  char text[G_ASCII_DTOSTR_BUF_SIZE];g_ascii_formatd(text,sizeof text,"%.3f",value);
  json_node_set_string(node,text);
}
static double decimal_size(JsonObject *params){
  JsonNode *node=params&&json_object_has_member(params,"size_gb")?json_object_get_member(params,"size_gb"):NULL;
  if(!node||!JSON_NODE_HOLDS_VALUE(node))return 0;
  if(json_node_get_value_type(node)==G_TYPE_DOUBLE||json_node_get_value_type(node)==G_TYPE_INT64)return json_node_get_double(node);
  if(json_node_get_value_type(node)!=G_TYPE_STRING)return 0;
  char *end=NULL;double value=g_ascii_strtod(json_node_get_string(node),&end);
  return end&&!*end?value:0;
}
static char *humanize(const char *key) {
  char *s = g_strdup(key ? key : "");
  for (char *p = s; *p; p++) if (*p == '_' || *p == '-') *p = ' ';
  if (*s) *s = g_ascii_toupper(*s);
  return s;
}
static char *node_text(JsonNode *n) {
  if (!n || JSON_NODE_HOLDS_NULL(n)) return g_strdup("—");
  if (JSON_NODE_HOLDS_VALUE(n)) {
    GType t = json_node_get_value_type(n);
    if (t == G_TYPE_STRING) return g_strdup(json_node_get_string(n));
    if (t == G_TYPE_BOOLEAN) return g_strdup(json_node_get_boolean(n) ? "Yes" : "No");
    if (t == G_TYPE_DOUBLE) {char value[G_ASCII_DTOSTR_BUF_SIZE];return g_strdup(g_ascii_dtostr(value,sizeof value,json_node_get_double(n)));}
    return g_strdup_printf("%" G_GINT64_FORMAT, json_node_get_int(n));
  }
  if (JSON_NODE_HOLDS_ARRAY(n)) {
    GString *s = g_string_new(NULL);
    JsonArray *a = json_node_get_array(n);
    for (guint i = 0; i < json_array_get_length(a); i++) {
      char *v = node_text(json_array_get_element(a,i));
      if (i) g_string_append(s, "\n");
      g_string_append(s,v); g_free(v);
    }
    return g_string_free(s,FALSE);
  }
  return g_strdup("Details");
}
static JsonObject *copy_object(JsonObject *o) {
  JsonObject *out = json_object_new();
  if (o) {
    GList *keys = json_object_get_members(o);
    for (GList *l=keys;l;l=l->next) json_object_set_member(out,l->data,json_node_copy(json_object_get_member(o,l->data)));
    g_list_free(keys);
  }
  return out;
}
static char *serialize_request(const char *op, JsonObject *params) {
  JsonObject *root = json_object_new();
  json_object_set_string_member(root,"op",op);
  json_object_set_object_member(root,"params",json_object_ref(params));
  JsonNode *n=json_node_new(JSON_NODE_OBJECT); json_node_take_object(n,root);
  char *s=json_to_string(n,FALSE); json_node_free(n); return s;
}
static void margin(GtkWidget *w, int n) {
  gtk_widget_set_margin_top(w,n); gtk_widget_set_margin_bottom(w,n);
  gtk_widget_set_margin_start(w,n); gtk_widget_set_margin_end(w,n);
}
static char *preferences_path(void){return g_build_filename(g_get_user_config_dir(),"octovault","desktop.ini",NULL);}
static void save_preferences(App *app){
  char *path=preferences_path(),*directory=g_path_get_dirname(path);
  if(g_mkdir_with_parents(directory,0700)==0){
    GKeyFile *settings=g_key_file_new();g_key_file_set_integer(settings,"Desktop","theme",(gint)app->preferred_theme);g_key_file_set_boolean(settings,"Desktop","notifications",app->show_notifications);
    if(g_key_file_save_to_file(settings,path,NULL))g_chmod(path,0600);
    g_key_file_unref(settings);
  }
  g_free(path);g_free(directory);
}
static void load_preferences(App *app){
  char *path=preferences_path();GKeyFile *settings=g_key_file_new();
  if(g_key_file_load_from_file(settings,path,G_KEY_FILE_NONE,NULL)){
    gint theme=g_key_file_get_integer(settings,"Desktop","theme",NULL);app->preferred_theme=(guint)CLAMP(theme,0,2);
    if(g_key_file_has_key(settings,"Desktop","notifications",NULL))app->show_notifications=g_key_file_get_boolean(settings,"Desktop","notifications",NULL);
  }
  g_key_file_unref(settings);g_free(path);
}
static GtkWidget *label(const char *text, const char *css) {
  GtkWidget *w=gtk_label_new(text); gtk_label_set_xalign(GTK_LABEL(w),0);
  gtk_label_set_wrap(GTK_LABEL(w),TRUE);
  gtk_label_set_wrap_mode(GTK_LABEL(w),PANGO_WRAP_WORD_CHAR);
  if(css) gtk_widget_add_css_class(w,css);
  return w;
}
static void append_text(GtkBox *box,const char *text,const char *css) { gtk_box_append(box,label(text,css)); }
#include "presentation.c"
static GtkWindow *dialog_window(App *app,const char *title,int width,int height) {
  GtkWindow *w=GTK_WINDOW(gtk_window_new()); gtk_window_set_title(w,title);
  gtk_widget_add_css_class(GTK_WIDGET(w),"ov-dialog");
  gtk_window_set_transient_for(w,app->window); gtk_window_set_modal(w,TRUE);
  gtk_window_set_default_size(w,width,height); return w;
}
static void close_window(GtkButton *b,gpointer data) { (void)b; Form *form=g_object_get_data(G_OBJECT(data),"form");if(form){form->dismissed=TRUE;clear_form_secrets(form);if(!form->submitted)clear_shared_unlock(form->app);}gtk_window_destroy(GTK_WINDOW(data)); }
static void notify(App *app,const char *title,const char *body) {
  if(!app->show_notifications || app->smoke || !access_authorized(app)) return;
  GNotification *n=g_notification_new(title); g_notification_set_body(n,body);
  g_application_send_notification(G_APPLICATION(app->application),"operation",n); g_object_unref(n);
}
static void add_activity(App *app,const char *message) {
  if(!dashboard_allowed(app)||!app->activity)return;
  GDateTime *now=g_date_time_new_now_local(); char *time=g_date_time_format(now,"%H:%M:%S");
  g_ptr_array_insert(app->activity,0,g_strdup_printf("%s  %s",time,message));
  if(app->activity->len>100) g_ptr_array_remove_index(app->activity,100);
  g_free(time);g_date_time_unref(now);
}
static void operation_free(Operation *o) {
  if(o->recovery_window)g_object_remove_weak_pointer(G_OBJECT(o->recovery_window),(gpointer *)&o->recovery_window);
  g_free(o->restore_parent);
  g_free(o->op);wipe(o->request);g_free(o->request);g_free(o->id);g_free(o->title);g_free(o->record_id);g_free(o->stage);g_clear_object(&o->row);g_clear_object(&o->setup_window);g_mutex_clear(&o->mutex);g_free(o);
}
/* Only an unlock, its authorization or a priority lock can accompany a backup. */
static gboolean foreground_available(App *app,const char *op){
  if(!strcmp(op,"access.lock")||!strcmp(op,"repository.check"))return TRUE;
  if(app->priority_lock)return FALSE;
  if(app->backup&&!strcmp(op,"vault.close"))return TRUE;
  if(app->active)return FALSE;
  return !app->backup||!strcmp(op,"vault.open")||!strcmp(op,"access.unlock");
}
static gboolean repository_check_pending(App *app,const char *id){
  for(GList *item=app->repository_checks;item;item=item->next){
    Operation *check=item->data;
    if(!g_strcmp0(check->record_id,id))return TRUE;
  }
  return FALSE;
}
typedef struct { GtkProgressBar *bar; char *message; double percent; } Progress;
static gboolean show_progress(gpointer data) {
  Progress *p=data;
  if(!g_object_get_data(G_OBJECT(p->bar),"cancelling")){
    gtk_progress_bar_set_text(p->bar,p->message);
    if(p->percent>=0) gtk_progress_bar_set_fraction(p->bar,CLAMP(p->percent/100.,0.,1.));
    else gtk_progress_bar_pulse(p->bar);
  }
  g_object_unref(p->bar);g_free(p->message);g_free(p);return G_SOURCE_REMOVE;
}
static JsonNode *parse_json(const char *s,GError **error) {
  JsonParser *p=json_parser_new();
  if(!json_parser_load_from_data(p,s,-1,error)){g_object_unref(p);return NULL;}
  JsonNode *n=json_node_copy(json_parser_get_root(p));g_object_unref(p);return n;
}
static GVariant *bus_call(GDBusConnection *bus,const char *method,GVariant *args,GError **error) {
  return g_dbus_connection_call_sync(bus,BUS_NAME,BUS_PATH,BUS_IFACE,method,args,NULL,
        G_DBUS_CALL_FLAGS_ALLOW_INTERACTIVE_AUTHORIZATION,180000,NULL,error);
}
/* Authorization is bound to this connection's unique sender. Keep one owned
 * reference between jobs instead of depending on GLib's shared-bus cache. */
static void authorization_signal(GDBusConnection *bus,const char *sender,const char *path,
    const char *interface,const char *signal,GVariant *parameters,gpointer data){
  (void)bus;(void)sender;(void)path;(void)interface;
  if(!strcmp(signal,"NameOwnerChanged")){
    const char *name,*previous,*current;g_variant_get(parameters,"(&s&s&s)",&name,&previous,&current);
    if(!*previous||!strcmp(previous,current))return;
  }
  access_revoked(data);
}
static void service_closed(GDBusConnection *bus,gboolean vanished,GError *error,gpointer data){
  (void)bus;(void)vanished;(void)error;access_revoked(data);
}
static GDBusConnection *app_service_bus(App *app,GError **error){
  g_mutex_lock(&app->service_bus_mutex);
  if(app->service_bus&&g_dbus_connection_is_closed(app->service_bus))g_clear_object(&app->service_bus);
  if(!app->service_bus){
    app->service_bus=ov_client_connect(error);
    if(app->service_bus){
      /* Signal subscriptions use GTK's default context, also for a connection
       * first acquired by a worker. Install before submitting any operation. */
      g_dbus_connection_signal_subscribe(app->service_bus,BUS_NAME,BUS_IFACE,"AccessRevoked",BUS_PATH,
          NULL,G_DBUS_SIGNAL_FLAGS_NONE,authorization_signal,app,NULL);
      g_dbus_connection_signal_subscribe(app->service_bus,"org.freedesktop.DBus","org.freedesktop.DBus","NameOwnerChanged",
          "/org/freedesktop/DBus",BUS_NAME,G_DBUS_SIGNAL_FLAGS_NONE,authorization_signal,app,NULL);
      g_signal_connect(app->service_bus,"closed",G_CALLBACK(service_closed),app);
    }
  }
  GDBusConnection *bus=app->service_bus?g_object_ref(app->service_bus):NULL;
  g_mutex_unlock(&app->service_bus_mutex);return bus;
}
static void operation_thread(GTask *task,gpointer source,gpointer data,GCancellable *cancel) {
  (void)source;(void)cancel;
  Operation *o=data;GError *error=NULL;
  GDBusConnection *bus=app_service_bus(o->app,&error);
  if(!bus){g_task_return_error(task,error);return;}
  char *id=ov_client_submit(bus,o->request,&error);
  /* Only actions which can receive an immediate proof challenge need to
   * keep their request until the first job reply. Never retain a proof. */
  if(!id || !o->security_action){wipe(o->request);g_clear_pointer(&o->request,g_free);}
  if(!id){g_object_unref(bus);g_task_return_error(task,error);return;}
  g_mutex_lock(&o->mutex);o->id=id;g_mutex_unlock(&o->mutex);
  GVariant *reply=NULL;
  gboolean sent_cancel=FALSE;
  for(;;){
    if(g_atomic_int_get(&o->cancelled)&&!sent_cancel){
      reply=bus_call(bus,"Cancel",g_variant_new("(s)",o->id),&error);
      if(!reply)goto failed;
      g_variant_unref(reply);sent_cancel=TRUE;
    }
    reply=bus_call(bus,"GetJob",g_variant_new("(s)",o->id),&error);
    if(!reply)goto failed;
    const char *s;g_variant_get(reply,"(&s)",&s);JsonNode *n=parse_json(s,&error);g_variant_unref(reply);
    if(!n)goto failed;
    if(!JSON_NODE_HOLDS_OBJECT(n)){json_node_free(n);g_set_error_literal(&error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA,"The service returned an invalid job response.");goto failed;}
    JsonObject *job=json_node_get_object(n);const char *state=str(job,"state");
    if(o->request && strcmp(state,"failed")){
      wipe(o->request);g_clear_pointer(&o->request,g_free);
    }
    if(!o->background&&!g_atomic_int_get(&o->cancelled)&&json_object_has_member(job,"progress")){
      JsonNode *pn=json_object_get_member(job,"progress");
      if(JSON_NODE_HOLDS_OBJECT(pn)){
        JsonObject *po=json_node_get_object(pn);Progress *p=g_new0(Progress,1);p->bar=g_object_ref(o->progress);
        g_free(o->stage);o->stage=g_strdup(str(po,"stage"));
        if(!strcmp(o->op,"repository.check")){
          gint64 seconds=(g_get_monotonic_time()-o->submitted_at)/G_USEC_PER_SEC;
          p->message=g_strdup_printf("%s · %" G_GINT64_FORMAT ":%02" G_GINT64_FORMAT " elapsed",str(po,"message"),seconds/60,seconds%60);
        }else p->message=g_strdup(str(po,"message"));
        p->percent=-1;
        if(json_object_has_member(po,"percent")){JsonNode *v=json_object_get_member(po,"percent");if(JSON_NODE_HOLDS_VALUE(v)&&json_node_get_value_type(v)!=G_TYPE_STRING)p->percent=json_node_get_double(v);}
        /* Always dispatch GTK updates on the UI loop. An idle source cannot
         * invoke the callback inline on the polling thread. */
        g_idle_add_full(G_PRIORITY_DEFAULT,show_progress,p,NULL);
      }
    }
    if(!strcmp(state,"succeeded")||!strcmp(state,"failed")||!strcmp(state,"cancelled")){
      JsonNode *result=json_object_has_member(job,"result")?json_object_get_member(job,"result"):NULL;
      if(result&&!JSON_NODE_HOLDS_NULL(result))g_task_return_pointer(task,json_node_copy(result),(GDestroyNotify)json_node_free);
      else g_task_return_new_error(task,G_IO_ERROR,!strcmp(state,"cancelled")?G_IO_ERROR_CANCELLED:G_IO_ERROR_FAILED,"%s",!strcmp(state,"cancelled")?"Operation cancelled. Any retained migration files remain available for recovery.":"The operation ended without a result. Check the system service journal.");
      json_node_free(n);g_object_unref(bus);return;
    }
    json_node_free(n);g_usleep(250000);
  }
failed:
  g_object_unref(bus);g_task_return_error(task,error);
}
static void error_window(App *app,const char *title,const char *message) {
  GtkWindow *w=dialog_window(app,title,540,240);
  GtkBox *box=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,18));margin(GTK_WIDGET(box),24);
  append_text(box,title,"title-2");append_text(box,message,NULL);
  GtkWidget *close=gtk_button_new_with_mnemonic("_Close");gtk_widget_set_halign(close,GTK_ALIGN_END);
  g_signal_connect(close,"clicked",G_CALLBACK(close_window),w);gtk_box_append(box,close);
  gtk_window_set_child(w,GTK_WIDGET(box));gtk_window_present(w);
}
static void access_update_header(App *app){
  if(!app->access_label)return;
  gboolean authorized=access_authorized(app);
  gtk_label_set_text(app->access_label,access_system(app)?"Management authorized":
      !strcmp(str(app->access_state,"scope"),"personal")?"Personal access":authorized?"Application unlocked":"Locked");
  gtk_widget_set_sensitive(app->access_button,authorized);
  const char *hint=access_system(app)?"System management is authorized for this session.":
      !strcmp(str(app->access_state,"scope"),"personal")?"Personal management is authorized for this session.":
      "System changes require administrator authorization.";
  if(app->lock_message){
    gtk_label_set_text(app->lock_message,app->access_notice?app->access_notice:
        app->access_busy?"Waiting for authentication…":
        app->policy_saved?"Application access settings saved. Unlock OctoVault to continue.":
        app->access_state&&!boolean(app->access_state,"available")?access_unavailable_reason(app):
        "Unlock OctoVault to view vaults and backups.");
    gtk_widget_set_sensitive(app->unlock_button,!app->access_busy);
  }
  char *timed_hint=NULL;
  if(authorized&&json_object_has_member(app->access_state,"expires_at")){
    JsonNode *expiry=json_object_get_member(app->access_state,"expires_at");
    if(JSON_NODE_HOLDS_VALUE(expiry)&&json_node_get_value_type(expiry)==G_TYPE_INT64){
      GDateTime *until=g_date_time_new_from_unix_local(json_node_get_int(expiry));
      if(until){char *time=g_date_time_format(until,"%H:%M");timed_hint=g_strdup_printf("%s Authorization ends at %s or when this desktop session ends.",hint,time);g_free(time);g_date_time_unref(until);}
    }
  }
  gtk_label_set_text(app->access_hint,app->access_notice?app->access_notice:timed_hint?timed_hint:hint);g_free(timed_hint);
  if(!authorized&&!app->smoke)clear_shared_unlock(app);
  GListModel *windows=gtk_window_get_toplevels();
  for(guint i=0;i<g_list_model_get_n_items(windows);i++){
    GtkWindow *window=g_list_model_get_item(windows,i);Form *form=g_object_get_data(G_OBJECT(window),"form");
    if(form&&form->app==app&&form->authorize){
      update_form_visibility(NULL,NULL,form);
      const char *permission=form_permission(form->operation);
      gboolean needs_system=(form->needs_system&&!access_system(app))||access_record_requires_system(app,permission,form->original);
      gboolean permitted=access_can(app,permission)&&!needs_system;
      if(!permitted&&!app->smoke){
        clear_form_secrets(form);
        gtk_button_set_label(GTK_BUTTON(form->authorize),!strcmp(access_prompt_scope(app,needs_system),"system")?"Authorize management":"Start personal access");
      }
      gtk_widget_set_visible(form->authorize,!permitted);gtk_widget_set_sensitive(form->authorize,app->access_state&&!app->access_busy);
      if(!strcmp(permission,"vault.open")||changes_system_swap(permission)){
        if(!strcmp(permission,"vault.open"))gtk_widget_set_sensitive(form->content,permitted);
        gtk_widget_set_sensitive(form->submit,permitted&&!app->access_busy&&!form->submitted);
      }
      if(permitted&&form->access_blocked){form->access_blocked=FALSE;gtk_label_set_text(form->error,"");}
    }
    g_object_unref(window);
  }
}
static void forget_clipboard(App *app){
  if(app->clipboard_timer){g_source_remove(app->clipboard_timer);app->clipboard_timer=0;}
  if(app->clipboard&&app->clipboard_content&&gdk_clipboard_get_content(app->clipboard)==app->clipboard_content)
    gdk_clipboard_set_content(app->clipboard,NULL);
  g_clear_object(&app->clipboard_content);g_clear_object(&app->clipboard);
}
static gboolean expire_clipboard(gpointer data){
  App *app=data;app->clipboard_timer=0;forget_clipboard(app);return G_SOURCE_REMOVE;
}
static void copy_private_text(App *app,const char *text){
  forget_clipboard(app);
  GdkClipboard *clipboard=gtk_widget_get_clipboard(GTK_WIDGET(app->window));
  g_set_object(&app->clipboard,clipboard);gdk_clipboard_set_text(clipboard,text);
  g_set_object(&app->clipboard_content,gdk_clipboard_get_content(clipboard));
  app->clipboard_timer=g_timeout_add_seconds(60,expire_clipboard,app);
}
static void dismiss_access_windows(App *app){
  if(!app->window)return;
  GListModel *windows=gtk_window_get_toplevels();
  GPtrArray *snapshot=g_ptr_array_new_with_free_func(g_object_unref);
  for(guint i=0;i<g_list_model_get_n_items(windows);i++){
    GtkWindow *window=g_list_model_get_item(windows,i);
    GtkWindow *parent=gtk_window_get_transient_for(window);
    while(parent&&parent!=app->window)parent=gtk_window_get_transient_for(parent);
    if(parent)g_ptr_array_add(snapshot,window);else g_object_unref(window);
  }
  /* File choosers and recovery windows can be transient for another dialog. */
  app->backup_setup=NULL;
#if ADW_CHECK_VERSION(1, 5, 0)
  if(ADW_IS_APPLICATION_WINDOW(app->window)){
    AdwDialog *dialog=adw_application_window_get_visible_dialog(ADW_APPLICATION_WINDOW(app->window));
    if(dialog)adw_dialog_force_close(dialog);
  }
#endif
  for(guint i=snapshot->len;i>0;i--){
    GtkWindow *window=g_ptr_array_index(snapshot,i-1);
    Form *form=g_object_get_data(G_OBJECT(window),"form");
    if(form&&!form->dismissed){
      form->dismissed=TRUE;form->guided_backup=FALSE;clear_form_secrets(form);

    }
    gtk_window_destroy(window);
  }
  g_ptr_array_unref(snapshot);
}
static void forget_dashboard(App *app){
  app->content_generation++;
  app->access_generation++;app->access_busy=FALSE;app->access_status_pending=FALSE;
  if(app->pages)gtk_stack_set_visible_child_name(app->pages,"locked");
  if(app->vault_monitor_refresh){g_source_remove(app->vault_monitor_refresh);app->vault_monitor_refresh=0;}
  g_clear_pointer(&app->vault_monitors,g_hash_table_unref);
  g_clear_pointer(&app->expanded_vault_cards,g_hash_table_unref);
  for(guint i=0;i<G_N_ELEMENTS(app->collections);i++){
    g_clear_pointer(&app->collections[i],json_node_free);
    app->collection_pending[i]=app->collection_failed[i]=app->collection_refresh_again[i]=FALSE;
  }
  if(app->activity)g_ptr_array_set_size(app->activity,0);
  activity_clear(app);
  if(app->pending_unlocks)g_queue_clear_full(app->pending_unlocks,g_free);
  clear_shared_unlock(app);g_clear_pointer(&app->current_unlock,g_free);
  app->automatic_prompt=FALSE;app->unlock_requested_scope=NULL;app->access_open_users=FALSE;
  g_clear_pointer(&app->priority_lock,json_object_unref);
  GList *inflight=g_steal_pointer(&app->repository_checks);
  if(app->active)inflight=g_list_prepend(inflight,app->active);
  if(app->backup)inflight=g_list_prepend(inflight,app->backup);
  for(GList *item=inflight;item;item=item->next){
    Operation *operation=item->data;
    if(operation->row&&gtk_widget_get_parent(operation->row)==GTK_WIDGET(app->jobs))
      gtk_box_remove(app->jobs,operation->row);
    g_clear_object(&operation->setup_window);
  }
  g_list_free(inflight);
  app->active=app->backup=NULL;
  dismiss_access_windows(app);
  forget_clipboard(app);
  if(app->folder_requests)g_cancellable_cancel(app->folder_requests);
  g_clear_object(&app->folder_requests);
  if(app->application&&!app->preview_instance)g_application_withdraw_notification(G_APPLICATION(app->application),"operation");
  if(app->body){
    GtkWidget *child;
    while((child=gtk_widget_get_first_child(GTK_WIDGET(app->body))))gtk_box_remove(app->body,child);
    gtk_toggle_button_set_active(app->navigation[0],TRUE);
  }
}
static void display_access(App *app){
  gboolean visible=dashboard_allowed(app);
  if(!app->pages||visible==app->dashboard_visible)return;
  app->dashboard_visible=visible;
  if(!visible){forget_dashboard(app);return;}
  gtk_stack_set_visible_child_name(app->pages,"dashboard");
  render_page(app);refresh_all(app);
}
static void access_apply(App *app,JsonObject *state){
  if(app->access_state)json_object_unref(app->access_state);
  app->access_state=copy_object(state);if(!access_authorized(app))clear_shared_unlock(app);if(access_authorized(app))g_clear_pointer(&app->access_notice,g_free);display_access(app);access_update_header(app);
}
static void access_revoked(App *app){
  app->access_generation++;
  app->access_startup_pending=FALSE;app->access_startup_attempted=TRUE;
  app->access_busy=FALSE;app->access_status_pending=FALSE;
  g_clear_pointer(&app->access_notice,g_free);
  JsonObject *state=json_object_new();
  json_object_set_boolean_member(state,"available",TRUE);
  json_object_set_boolean_member(state,"authorized",FALSE);
  if(!app->dashboard_visible){dismiss_access_windows(app);forget_clipboard(app);}
  access_apply(app,state);json_object_unref(state);
}
static gboolean invalidate_operation_access(Operation *operation){
  App *app=operation->app;
  if(operation->access_generation!=app->access_generation)return FALSE;
  app->access_generation++;
  JsonObject *state=copy_object(app->access_state);
  json_object_set_boolean_member(state,"authorized",FALSE);json_object_set_string_member(state,"scope","none");
  access_apply(app,state);json_object_unref(state);return TRUE;
}
static void access_request_unlock(App *app,const char *scope){
  if(app->access_busy||access_system(app)||(!strcmp(scope,"personal")&&access_authorized(app)))return;
  if(!foreground_available(app,"access.unlock")){error_window(app,"Operation in progress","Finish the current operation before authorizing.");return;}
  app->access_status_pending=FALSE;app->access_busy=TRUE;app->access_startup_attempted=TRUE;app->access_generation++;access_update_header(app);
  JsonObject *params=json_object_new();json_object_set_string_member(params,"scope",scope);
  start_operation(app,"access.unlock",params,!strcmp(scope,"app")?"Unlock OctoVault":!strcmp(scope,"system")?"Authorize management":"Start personal access",-1,FALSE);json_object_unref(params);
}
static void access_authorize_clicked(GtkButton *button,gpointer data){
  (void)button;Form *form=data;App *app=form->app;
  const char *permission=form_permission(form->operation);
  access_request_unlock(app,access_prompt_scope(app,form->needs_system||access_record_requires_system(app,permission,form->original)));
}
static void access_header_clicked(GtkButton *button,gpointer data){
  (void)button;App *app=data;
  if(!access_authorized(app)){
    app->access_background_launch=FALSE;
    if(app->access_state&&boolean(app->access_state,"available"))access_request_unlock(app,"app");
    else{app->access_startup_attempted=FALSE;access_request_status(app,TRUE);}
    return;
  }
  access_revoked(app);app->access_busy=TRUE;access_update_header(app);JsonObject *params=json_object_new();
  start_operation(app,"access.lock",params,"End authorization",-1,FALSE);json_object_unref(params);
}
static void access_gate_authorize(GtkButton *button,gpointer data){
  App *app=data;GtkRoot *root=gtk_widget_get_root(GTK_WIDGET(button));
  gboolean needs_system=GPOINTER_TO_INT(g_object_get_data(G_OBJECT(button),"needs-system"));
  if(GTK_IS_WINDOW(root))gtk_window_destroy(GTK_WINDOW(root));
  access_request_unlock(app,access_prompt_scope(app,needs_system));
}
static gboolean access_require(App *app,const char *operation){
  if(access_can(app,operation))return TRUE;
  if(!dashboard_allowed(app))return FALSE;
  access_update_header(app);
  GtkWindow *window=dialog_window(app,"Authorization required",560,1);
  GtkBox *box=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,16));margin(GTK_WIDGET(box),24);
  form_heading(box,"changes-prevent-symbolic","amber",
               access_expired(app)?"Authorization expired":"Authorization required",NULL);
  append_text(box,access_authorized(app)?"This action needs management authorization. Personal access covers only your own supported vault and backup operations.":"Administrator authorization is required for this action.",NULL);
  GtkBox *buttons=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,10));gtk_widget_set_halign(GTK_WIDGET(buttons),GTK_ALIGN_END);
  GtkWidget *close=gtk_button_new_with_label("Cancel");g_signal_connect(close,"clicked",G_CALLBACK(close_window),window);gtk_box_append(buttons,close);
  GtkWidget *authorize=gtk_button_new_with_label("Authorize");
  ui_button_icon(authorize,"changes-allow-symbolic");
  g_object_set_data(G_OBJECT(authorize),"needs-system",GINT_TO_POINTER(access_authorized(app)||!strcmp(operation,"access.grant")));
  gtk_widget_add_css_class(authorize,"suggested-action");g_signal_connect(authorize,"clicked",G_CALLBACK(access_gate_authorize),app);gtk_box_append(buttons,authorize);gtk_box_append(box,GTK_WIDGET(buttons));
  gtk_window_set_child(window,GTK_WIDGET(box));gtk_window_present(window);return FALSE;
}
static void access_request_status(App *app,gboolean startup){
  if(app->smoke||app->preview_instance)return;
  if(startup)app->access_startup_pending=TRUE;
  if(app->access_status_pending||app->access_busy)return;
  app->access_status_pending=TRUE;JsonObject *params=json_object_new();
  start_operation(app,"access.status",params,"Check authorization",-2,FALSE);json_object_unref(params);
}
static gboolean access_poll(gpointer data){
  App *app=data;
  if(app->dashboard_visible&&access_expired(app))access_revoked(app);
  access_update_header(app);
  if(++app->access_poll_ticks>=30){app->access_poll_ticks=0;access_request_status(app,FALSE);}
  if(app->access_poll_ticks%10==0&&app->activity_view==ACTIVITY_CURRENT&&!app->activity_offset)
    activity_refresh(app);
  return G_SOURCE_CONTINUE;
}
static void access_load_users(App *app){
  JsonObject *params=json_object_new();start_operation(app,"access.users",params,"Manage personal access",-1,FALSE);json_object_unref(params);
}
static void access_manage_clicked(GtkButton *button,gpointer data){
  (void)button;App *app=data;
  if(!access_system(app)){app->access_open_users=TRUE;access_request_unlock(app,"system");return;}
  access_load_users(app);
}
typedef struct {App *app;GtkWindow *window;char *user;gboolean granted;} AccessAccount;
static void access_account_free(gpointer data,GClosure *closure){(void)closure;AccessAccount *account=data;g_free(account->user);g_free(account);}
static void access_change_confirmed(GtkButton *button,gpointer data){
  (void)button;AccessAccount *account=data;App *app=account->app;
  if(!access_system(app)){error_window(app,"Management authorization expired","Authorize management again before changing another account's access.");return;}
  JsonObject *params=json_object_new();json_object_set_string_member(params,"user",account->user);
  start_operation(app,account->granted?"access.revoke":"access.grant",params,account->granted?"Revoke personal access":"Grant personal access",-1,FALSE);
  json_object_unref(params);gtk_window_destroy(account->window);
}
static void access_change_clicked(GtkButton *button,gpointer data){
  (void)button;AccessAccount *selected=data;GtkWindow *window=dialog_window(selected->app,selected->granted?"Revoke personal access":"Grant personal access",580,1);
  GtkBox *box=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,16));margin(GTK_WIDGET(box),24);
  g_autofree char *heading=g_strdup_printf("%s personal access for %s?",selected->granted?"Revoke":"Grant",selected->user);
  form_heading(box,"avatar-default-symbolic",selected->granted?"amber":"teal",heading,NULL);
  append_text(box,selected->granted?"This removes the account's delegated access to manage its own vaults and backups. It does not delete data or close currently open vaults.":"This account will be able to manage its own supported vaults and backups without an administrator password for each operation. System-wide management remains restricted.",NULL);
  append_text(box,"Changing a persistent access grant requires a fresh administrator confirmation.","dim-label");
  GtkBox *buttons=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,10));gtk_widget_set_halign(GTK_WIDGET(buttons),GTK_ALIGN_END);
  GtkWidget *cancel=gtk_button_new_with_label("Cancel");g_signal_connect(cancel,"clicked",G_CALLBACK(close_window),window);gtk_box_append(buttons,cancel);
  GtkWidget *confirm=gtk_button_new_with_label(selected->granted?"Revoke access":"Grant access");gtk_widget_add_css_class(confirm,selected->granted?"destructive-action":"suggested-action");
  ui_button_icon(confirm,selected->granted?"list-remove-symbolic":"list-add-symbolic");
  AccessAccount *account=g_new0(AccessAccount,1);account->app=selected->app;account->window=window;account->user=g_strdup(selected->user);account->granted=selected->granted;
  g_signal_connect_data(confirm,"clicked",G_CALLBACK(access_change_confirmed),account,access_account_free,0);gtk_box_append(buttons,confirm);gtk_box_append(box,GTK_WIDGET(buttons));
  gtk_window_set_child(window,GTK_WIDGET(box));gtk_window_present(window);
}
static void access_users_window(App *app,JsonObject *payload){
  JsonNode *node=payload&&json_object_has_member(payload,"users")?json_object_get_member(payload,"users"):NULL;
  if(!node||!JSON_NODE_HOLDS_ARRAY(node)){error_window(app,"Accounts unavailable","The service did not return a valid local account list.");return;}
  if(app->access_window){g_object_remove_weak_pointer(G_OBJECT(app->access_window),(gpointer *)&app->access_window);gtk_window_destroy(app->access_window);app->access_window=NULL;}
  GtkWindow *window=dialog_window(app,"Manage personal access",680,-1);app->access_window=window;g_object_add_weak_pointer(G_OBJECT(window),(gpointer *)&app->access_window);
  GtkBox *root=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,16));margin(GTK_WIDGET(root),24);
  form_heading(root,"system-users-symbolic","blue","Personal access",
      "Choose a local account verified by the system service. Personal access covers that account's own data. It does not make the account an administrator.");
  GtkWidget *scroll=gtk_scrolled_window_new();
  gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),GTK_POLICY_NEVER,GTK_POLICY_AUTOMATIC);
  gtk_scrolled_window_set_max_content_height(GTK_SCROLLED_WINDOW(scroll),340);
  gtk_scrolled_window_set_propagate_natural_height(GTK_SCROLLED_WINDOW(scroll),TRUE);
  gtk_widget_set_vexpand(scroll,TRUE);
  GtkBox *list=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,0));
  gtk_widget_set_valign(GTK_WIDGET(list),GTK_ALIGN_START);
  gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll),GTK_WIDGET(list));
  gtk_box_append(root,scroll);
  JsonArray *users=json_node_get_array(node);
  if(!json_array_get_length(users))append_text(list,"No eligible local accounts were found.","ov-panel");
  else gtk_widget_add_css_class(GTK_WIDGET(list),"ov-group");
  for(guint i=0;i<json_array_get_length(users);i++){
    JsonNode *item=json_array_get_element(users,i);if(!JSON_NODE_HOLDS_OBJECT(item))continue;JsonObject *user=json_node_get_object(item);if(!*str(user,"user"))continue;
    gboolean granted=boolean(user,"delegated_personal");
    GtkBox *row=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,12));
    gtk_widget_add_css_class(GTK_WIDGET(row),"ov-row");
    gtk_box_append(row,ui_icon("avatar-default-symbolic",granted?"teal":"violet"));
    GtkBox *description=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,4));
    gtk_widget_set_hexpand(GTK_WIDGET(description),TRUE);
    char *name=*str(user,"display_name")?g_strdup_printf("%s (%s)",str(user,"display_name"),str(user,"user")):g_strdup(str(user,"user"));append_text(description,name,"heading");g_free(name);
    append_text(description,granted?"Personal access granted":"No personal access grant",granted?"success":"dim-label");
    gtk_box_append(row,GTK_WIDGET(description));
    GtkWidget *change=gtk_button_new_with_label(granted?"Revoke…":"Grant access…");gtk_widget_set_valign(change,GTK_ALIGN_CENTER);gtk_widget_set_sensitive(change,access_system(app));
    ui_button_icon(change,granted?"list-remove-symbolic":"list-add-symbolic");
    AccessAccount *account=g_new0(AccessAccount,1);account->app=app;account->user=g_strdup(str(user,"user"));account->granted=granted;g_signal_connect_data(change,"clicked",G_CALLBACK(access_change_clicked),account,access_account_free,0);gtk_box_append(row,change);gtk_box_append(list,GTK_WIDGET(row));
  }
  append_text(root,"Changing a persistent access grant requires a fresh administrator confirmation.","dim-label");
  GtkWidget *close=gtk_button_new_with_label("Close");gtk_widget_set_halign(close,GTK_ALIGN_END);g_signal_connect(close,"clicked",G_CALLBACK(close_window),window);gtk_box_append(root,close);gtk_window_set_child(window,GTK_WIDGET(root));gtk_window_present(window);
}
static gboolean access_handle_result(Operation *operation,JsonNode *payload,JsonObject *failure,GError *error){
  if(!g_str_has_prefix(operation->op,"access."))return FALSE;
  App *app=operation->app;gboolean status=!strcmp(operation->op,"access.status");
  if(operation->access_generation!=app->access_generation)return TRUE;
  if(status)app->access_status_pending=FALSE;else app->access_busy=FALSE;
  if(error){
    char *remote=g_dbus_error_get_remote_error(error);const char *code=*str(failure,"code")?str(failure,"code"):remote?remote:"";
    const char *message=access_error_message(code);if(!message)message=error->message;
    g_free(app->access_notice);app->access_notice=g_strdup(message);
    if(status||!strcmp(operation->op,"access.lock")||!strcmp(code,"AUTH_REVOKED")||!strcmp(code,"AUTH_SESSION_UNAVAILABLE")||g_str_has_suffix(code,".AuthorizationRequired")||g_str_has_suffix(code,".AuthorizationExpired")){
      JsonObject *state=copy_object(app->access_state);json_object_set_boolean_member(state,"authorized",FALSE);json_object_set_string_member(state,"scope","none");json_object_set_boolean_member(state,"available",!status);access_apply(app,state);json_object_unref(state);
    }
    app->access_startup_pending=FALSE;app->access_open_users=FALSE;
    if(!status){
      if(app->pending_unlocks)g_queue_clear_full(app->pending_unlocks,g_free);
      clear_shared_unlock(app);add_activity(app,message);
      if(dashboard_allowed(app))error_window(app,"Authorization needs attention",message);
    }
    g_free(remote);if(!status)access_request_status(app,FALSE);
  }else if(payload&&JSON_NODE_HOLDS_OBJECT(payload)){
    JsonObject *data=json_node_get_object(payload);
    if(!strcmp(operation->op,"access.configure")){security_configure_result(app,data);return TRUE;}
    if(!strcmp(operation->op,"access.unlock")&&!boolean(data,"authorized")&&*str(data,"factor_required")){
      access_update_header(app);security_prompt_open(app,data);return TRUE;
    }
    if(status||!strcmp(operation->op,"access.unlock")||!strcmp(operation->op,"access.verify")||!strcmp(operation->op,"access.lock")){
      access_apply(app,data);

      if(app->access_open_users&&access_system(app)){app->access_open_users=FALSE;access_load_users(app);}
    }else if(!strcmp(operation->op,"access.users"))access_users_window(app,data);
    else if(!strcmp(operation->op,"access.grant")||!strcmp(operation->op,"access.revoke")){
      const char *message=*str(data,"message")?str(data,"message"):"Personal access changed. Authorize again to continue administration.";
      add_activity(app,message);app->access_generation++;
      JsonObject *state=copy_object(app->access_state);json_object_set_boolean_member(state,"authorized",FALSE);json_object_set_string_member(state,"scope","none");access_apply(app,state);json_object_unref(state);
      g_free(app->access_notice);app->access_notice=g_strdup(message);access_request_status(app,FALSE);
    }
  }
  access_update_header(app);
  if(status&&app->access_startup_pending){
    app->access_startup_pending=FALSE;
    const char *scope=access_startup_scope(app);
    if(scope){app->access_startup_attempted=TRUE;access_request_unlock(app,scope);}
  }
  return TRUE;
}
/* Copy only the backend's explicit nonsecret fields, never the original
 * secret-bearing request or raw engine output. */
static char *operation_error_details(Operation *operation,JsonObject *error){
  GString *details=g_string_new(NULL);
  const char *stage=*str(error,"stage")?str(error,"stage"):operation->stage;
  if(*str(error,"code"))g_string_append_printf(details,"Error: %s\n",str(error,"code"));
  if(stage&&*stage)g_string_append_printf(details,"Stage: %s\n",stage);
  if(operation->id&&*operation->id)g_string_append_printf(details,"Job: %s\n",operation->id);
  if(*str(error,"diagnostic_id"))g_string_append_printf(details,"Report: %s\n",str(error,"diagnostic_id"));
  if(*str(error,"diagnostic_file"))g_string_append_printf(details,"Report file: %s\n",str(error,"diagnostic_file"));
  JsonNode *retained=error&&json_object_has_member(error,"retained_paths")?json_object_get_member(error,"retained_paths"):NULL;
  if(retained&&JSON_NODE_HOLDS_ARRAY(retained)){
    JsonArray *paths=json_node_get_array(retained);
    for(guint i=0;i<json_array_get_length(paths);i++){
      JsonNode *path=json_array_get_element(paths,i);
      if(JSON_NODE_HOLDS_VALUE(path)&&json_node_get_value_type(path)==G_TYPE_STRING)
        g_string_append_printf(details,"Retained file: %s\n",json_node_get_string(path));
    }
  }
  return g_string_free(details,FALSE);
}
static void copy_error_details(GtkButton *button,gpointer data){
  App *app=g_object_get_data(G_OBJECT(button),"octovault-owner");
  if(app&&dashboard_allowed(app))copy_private_text(app,data);
}
static void operation_error_window(Operation *operation,const char *message,JsonObject *error){
  GtkWindow *window=dialog_window(operation->app,operation->title,620,360);
  if(operation->setup_window)gtk_window_set_transient_for(window,operation->setup_window);
  GtkBox *box=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,18));margin(GTK_WIDGET(box),24);
  append_text(box,"The operation needs attention","title-2");append_text(box,message,NULL);
  if(!strcmp(str(error,"code"),"secure_swap_required")||!strcmp(str(error,"code"),"swap_plan_changed")){
    GtkWidget *review=action_button(operation->app,"Review system swap…","system.secure-swap-status",NULL,NULL);
    g_signal_connect_swapped(review,"clicked",G_CALLBACK(gtk_window_destroy),window);
    gtk_box_append(box,review);
  }
  if(g_str_has_prefix(operation->op,"migration.")){
    append_text(box,"Folder protection has not been confirmed. Keep any .octovault-staging-… folder: it may contain the retained original files. Open Folder protection & recovery to inspect the exact paths and continue safely.",NULL);
    if(operation->record_id&&*operation->record_id){JsonObject*p=json_object_new();json_object_set_string_member(p,"id",operation->record_id);gtk_box_append(box,action_button(operation->app,"Folder protection & recovery","migration.list",p,NULL));json_object_unref(p);}
  }
  char *details=operation_error_details(operation,error);
  if(*details){
    GtkWidget *expander=gtk_expander_new("Technical details");GtkWidget *text=label(details,"monospace");
    gtk_label_set_selectable(GTK_LABEL(text),TRUE);gtk_label_set_wrap_mode(GTK_LABEL(text),PANGO_WRAP_WORD_CHAR);gtk_expander_set_child(GTK_EXPANDER(expander),text);gtk_box_append(box,expander);
    GtkWidget *copy=gtk_button_new_with_label("Copy diagnostic report");gtk_widget_set_halign(copy,GTK_ALIGN_START);
    char *report=g_strdup_printf("%s\n%s\n\n%s",operation->title,message,details);
    g_object_set_data_full(G_OBJECT(copy),"diagnostic-report",report,g_free);
    g_object_set_data(G_OBJECT(copy),"octovault-owner",operation->app);
    g_signal_connect(copy,"clicked",G_CALLBACK(copy_error_details),report);gtk_box_append(box,copy);
  }
  g_free(details);
  GtkWidget *close=gtk_button_new_with_mnemonic("_Close");gtk_widget_set_halign(close,GTK_ALIGN_END);
  g_signal_connect(close,"clicked",G_CALLBACK(close_window),window);gtk_box_append(box,close);
  gtk_window_set_child(window,GTK_WIDGET(box));gtk_window_present(window);
}
static const char *swap_area_plan(JsonObject *area,gboolean restore,gboolean boot_only){
  if(restore)return boot_only?"Restore startup configuration":"Restore previous configuration";
  const char *security=str(area,"security");
  if(!strcmp(security,"protected"))return boot_only?"Keep protected swap at boot":"Keep protected swap";
  if(!strcmp(security,"plain-partition"))return boot_only?"Use encrypted swap on this partition at boot":"Use encrypted swap on this partition";
  if(!strcmp(security,"unverified")&&!strcmp(str(area,"type"),"file"))
    return boot_only?"Keep this swap file off at boot":"Turn off this swap file";
  return "Cannot set up secure swap with this device";
}
static gint64 swap_bytes(JsonObject *record,const char *field){
  JsonNode *value=lookup(record,field);
  return value&&JSON_NODE_HOLDS_VALUE(value)&&json_node_get_value_type(value)==G_TYPE_INT64?json_node_get_int(value):-1;
}
static void append_swap_plan(GtkBox *box,JsonObject *status,gboolean restore){
  const char *groups[]={restore?"original_areas":"areas","inactive_areas"};
  guint64 disabled_file_bytes=0;
  for(guint group=0;group<(restore?1u:2u);group++){
    JsonNode *areas=lookup(status,groups[group]);
    if(!areas||!JSON_NODE_HOLDS_ARRAY(areas))continue;
    JsonArray *entries=json_node_get_array(areas);
    if(!json_array_get_length(entries)){
      if(!group)append_text(box,restore?"No previous swap areas.":"No active swap areas.",NULL);
      continue;
    }
    if(group)append_text(box,"Currently inactive swap configured at boot","heading");
    for(guint i=0;i<json_array_get_length(entries);i++){
      JsonNode *node=json_array_get_element(entries,i);
      if(!JSON_NODE_HOLDS_OBJECT(node))continue;
      JsonObject *area=json_node_get_object(node);
      gint64 size=swap_bytes(area,"size");
      gboolean boot_only=group||(restore&&json_object_has_member(area,"was_active")&&!boolean(area,"was_active"));
      char *capacity=size>=0?g_format_size_full((guint64)size,G_FORMAT_SIZE_IEC_UNITS):g_strdup("size unavailable");
      char *line=g_strdup_printf("%s (%s) — %s",str(area,"path"),capacity,swap_area_plan(area,restore,boot_only));
      append_text(box,line,"ov-panel");g_free(line);g_free(capacity);
      if(!restore&&!boot_only&&size>0&&!strcmp(str(area,"type"),"file")&&!strcmp(str(area,"security"),"unverified"))
        disabled_file_bytes+=(guint64)size;
    }
  }
  if(restore)return;
  if(disabled_file_bytes){
    char *capacity=g_format_size_full(disabled_file_bytes,G_FORMAT_SIZE_IEC_UNITS);
    char *line=g_strdup_printf("OctoVault will turn off %s of active disk-backed swap.",capacity);
    append_text(box,line,NULL);g_free(line);g_free(capacity);
  }
  gint64 zram=swap_bytes(status,"projected_zram_bytes");
  if(zram>0){
    char *capacity=g_format_size_full((guint64)zram,G_FORMAT_SIZE_IEC_UNITS);
    char *line=g_strdup_printf("The new RAM-only swap can hold up to %s before compression. Its physical memory use depends on how well the data compresses.",capacity);
    append_text(box,line,NULL);g_free(line);g_free(capacity);
  }
  JsonNode *packages=lookup(status,"needed_packages");
  if(packages&&JSON_NODE_HOLDS_ARRAY(packages)&&json_array_get_length(json_node_get_array(packages))){
    char *list=node_text(packages);
    append_text(box,"Ubuntu packages to install","heading");append_text(box,list,NULL);g_free(list);
  }
}
static gboolean has_swap_plan_token(JsonObject *status){
  const char *token=str(status,"plan_token");
  return strlen(token)==64&&strspn(token,"0123456789abcdef")==64;
}
static void secure_swap_status_window(App *app,JsonNode *payload){
  if(!payload||!JSON_NODE_HOLDS_OBJECT(payload)){
    error_window(app,"System swap","OctoVault could not read the system swap status.");
    return;
  }
  JsonObject *status=json_node_get_object(payload);
  gboolean managed=boolean(status,"managed"),secure=boolean(status,"secure");
  GtkWindow *window=dialog_window(app,"System swap",560,1);
  GtkBox *box=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,16));margin(GTK_WIDGET(box),24);
  form_heading(box,"drive-harddisk-system-symbolic","blue",
               managed?"OctoVault manages system swap":"System swap is managed outside OctoVault",NULL);
  GtkBox *summary=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,12));
  gtk_widget_add_css_class(GTK_WIDGET(summary),"ov-panel");
  gtk_box_append(summary,ui_icon(secure?"security-high-symbolic":"dialog-warning-symbolic",secure?"teal":"amber"));
  append_text(summary,secure?"This computer passes the secure swap check.":"OctoVault could not verify every active swap area. Vaults requiring secure swap will stay locked.",NULL);
  gtk_box_append(box,GTK_WIDGET(summary));
  if(managed&&(!strcmp(str(status,"phase"),"enabling")||!strcmp(str(status,"phase"),"undoing")))
    append_text(box,"A previous change was interrupted. Choose Undo secure swap setup to restore the saved configuration.","warning");
  GtkBox *buttons=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8));
  gtk_widget_set_halign(GTK_WIDGET(buttons),GTK_ALIGN_END);
  GtkWidget *close=gtk_button_new_with_mnemonic("_Close");
  g_signal_connect(close,"clicked",G_CALLBACK(close_window),window);gtk_box_append(buttons,close);
  GtkWidget *action=action_button(app,managed?"Undo secure swap setup…":"Set up secure swap…",
      managed?"system.secure-swap-undo":"system.secure-swap-enable",status,NULL);
  if(!has_swap_plan_token(status)){
    gtk_widget_set_sensitive(action,FALSE);
    append_text(box,"A verified change plan is unavailable. Reopen system swap to check again.","warning");
  }
  g_signal_connect_swapped(action,"clicked",G_CALLBACK(gtk_window_destroy),window);
  gtk_box_append(buttons,action);gtk_box_append(box,GTK_WIDGET(buttons));
  gtk_window_set_child(window,GTK_WIDGET(box));gtk_window_present(window);
}
static void finish_creation_form(Operation *operation,const char *error){
  if(!operation->setup_window)return;
  Form *form=g_object_get_data(G_OBJECT(operation->setup_window),"form");
  if(error&&form){form->submitted=FALSE;gtk_label_set_text(form->error,error);gtk_window_present(operation->setup_window);}
  else gtk_window_destroy(operation->setup_window);
}
static gboolean useful_result(const char *op) {
  return strstr(op,".get")||strstr(op,".snapshots")||strstr(op,".files")||strstr(op,".find")||strstr(op,".diff")||strstr(op,".stats")||strstr(op,".history")||strstr(op,".search")||strstr(op,".recovery")||strstr(op,".forget")||strstr(op,".check")||strstr(op,".test")||!strcmp(op,"migration.list");
}
static gboolean collection_refresh_begin(App *app,guint collection) {
  if(app->collection_pending[collection]){
    app->collection_refresh_again[collection]=TRUE;
    return FALSE;
  }
  app->collection_pending[collection]=TRUE;
  app->collection_failed[collection]=FALSE;
  return TRUE;
}
/* Directory events also cover atomic replacement of bind-hooks and exec-hooks.
 * Share one refresh across a burst of events from all unlocked vaults. */
static gboolean refresh_changed_vaults(gpointer data) {
  App *app=data;
  app->vault_monitor_refresh=0;
  refresh_collection(app,0);
  return G_SOURCE_REMOVE;
}

static void vault_directory_changed(GFileMonitor *monitor,GFile *file,GFile *other,
                                   GFileMonitorEvent event,gpointer data) {
  (void)other;
  App *app=data;
  if(!dashboard_allowed(app)||event==G_FILE_MONITOR_EVENT_PRE_UNMOUNT)return;
  if(event==G_FILE_MONITOR_EVENT_CHANGED||event==G_FILE_MONITOR_EVENT_CHANGES_DONE_HINT||
     event==G_FILE_MONITOR_EVENT_ATTRIBUTE_CHANGED){
    char *name=g_file_get_basename(file);
    gboolean metadata=g_object_get_data(G_OBJECT(monitor),"script-directory")||
      g_strcmp0(name,"bind-hooks")==0||g_strcmp0(name,"exec-hooks")==0;
    g_free(name);
    if(!metadata)return;
  }
  if(!app->vault_monitor_refresh)
    app->vault_monitor_refresh=g_timeout_add(400,refresh_changed_vaults,app);
}

static void watch_vault_directory(App *app,GHashTable *current,const char *path,gboolean scripts) {
  GFileMonitor *monitor=app->vault_monitors?g_hash_table_lookup(app->vault_monitors,path):NULL;
  if(monitor&&!g_file_monitor_is_cancelled(monitor))g_object_ref(monitor);
  else{
    GFile *directory=g_file_new_for_path(path);
    monitor=g_file_monitor_directory(directory,G_FILE_MONITOR_WATCH_MOUNTS,NULL,NULL);
    g_object_unref(directory);
    if(!monitor)return;
    g_object_set_data(G_OBJECT(monitor),"script-directory",GINT_TO_POINTER(scripts));
    g_signal_connect(monitor,"changed",G_CALLBACK(vault_directory_changed),app);
    /* Cover a change between the service's snapshot and installation of the watch. */
    if(!app->vault_monitor_refresh)app->vault_monitor_refresh=g_timeout_add(400,refresh_changed_vaults,app);
  }
  g_hash_table_replace(current,g_strdup(path),monitor);
}

static void watch_open_vaults(App *app,JsonArray *records) {
  GHashTable *current=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,g_object_unref);
  for(guint i=0;i<json_array_get_length(records);i++){
    JsonNode *node=json_array_get_element(records,i);
    if(!JSON_NODE_HOLDS_OBJECT(node))continue;
    JsonObject *record=json_node_get_object(node);
    const char *path=str(record,"mountpoint");
    if(!g_path_is_absolute(path))continue;
    GFileMonitor *monitor=app->vault_monitors?g_hash_table_lookup(app->vault_monitors,path):NULL;
    if(strcmp(str(record,"status"),"open")){
      /* A writer holds the inventory lock. Keep the existing watch until
       * the service can verify whether the vault actually closed. */
      if(monitor&&!strcmp(str(record,"status_reason"),"operation_in_progress")){
        g_hash_table_replace(current,g_strdup(path),g_object_ref(monitor));
        if(!app->vault_monitor_refresh)
          app->vault_monitor_refresh=g_timeout_add_seconds(3,refresh_changed_vaults,app);
      }
      continue;
    }
    watch_vault_directory(app,current,path,FALSE);
    const char *folder=str(record,"native_script_folder");
    if(!g_str_has_prefix(folder,"scripts.")||strchr(folder,'/'))continue;
    char *parent=g_build_filename(path,".octovault",NULL);
    if(!g_file_test(parent,G_FILE_TEST_IS_SYMLINK)&&g_file_test(parent,G_FILE_TEST_IS_DIR)){
      watch_vault_directory(app,current,parent,TRUE);
      char *directory=g_build_filename(parent,folder,NULL);
      if(!g_file_test(directory,G_FILE_TEST_IS_SYMLINK)&&g_file_test(directory,G_FILE_TEST_IS_DIR))
        watch_vault_directory(app,current,directory,TRUE);
      g_free(directory);
    }
    g_free(parent);
  }
  g_clear_pointer(&app->vault_monitors,g_hash_table_unref);
  app->vault_monitors=current;
}

static void collection_refresh_complete(App *app,guint collection,JsonNode *payload,GError **error) {
  app->collection_pending[collection]=FALSE;
  if(!*error&&(!payload||!JSON_NODE_HOLDS_ARRAY(payload)))
    g_set_error_literal(error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA,"The service did not return a valid saved-record list.");
  app->collection_failed[collection]=*error!=NULL;
  if(*error)return;
  JsonNode *loaded=json_node_copy(payload);
  g_clear_pointer(&app->collections[collection],json_node_free);
  app->collections[collection]=loaded;
  if(collection==0&&app->window&&!app->smoke)watch_open_vaults(app,json_node_get_array(loaded));
  if(collection==1&&app->window)import_destinations_loaded(app,json_node_get_array(loaded));
}
static char *vault_close_warning_message(JsonNode *payload) {
  if(!payload || !JSON_NODE_HOLDS_OBJECT(payload))return NULL;
  JsonNode *warnings=json_object_get_member(json_node_get_object(payload),"warnings");
  if(!warnings || !JSON_NODE_HOLDS_ARRAY(warnings))return NULL;
  JsonArray *array=json_node_get_array(warnings);
  GString *message=g_string_new(NULL);
  for(guint i=0;i<json_array_get_length(array);i++){
    JsonNode *warning=json_array_get_element(array,i);
    if(!warning || !JSON_NODE_HOLDS_OBJECT(warning))continue;
    const char *detail=str(json_node_get_object(warning),"message");
    if(!*detail)continue;
    if(message->len)g_string_append_c(message,'\n');
    g_string_append(message,detail);
  }
  if(!message->len){g_string_free(message,TRUE);return NULL;}
  return g_string_free(message,FALSE);
}

static void operation_done(GObject *source,GAsyncResult *result,gpointer data) {
  (void)source;Operation *o=data;App *app=o->app;GError *error=NULL;
  JsonNode *response=g_task_propagate_pointer(G_TASK(result),&error);
  JsonNode *payload=NULL;
  JsonObject *failure=NULL;
  if(response&&JSON_NODE_HOLDS_OBJECT(response)){
    JsonObject *root=json_node_get_object(response);
    if(!boolean(root,"ok")){
      const char *message="The operation could not be completed.";
      if(json_object_has_member(root,"error")&&JSON_NODE_HOLDS_OBJECT(json_object_get_member(root,"error"))){failure=json_object_get_object_member(root,"error");message=str(failure,"message");}
      g_set_error_literal(&error,G_IO_ERROR,G_IO_ERROR_FAILED,*message?message:"The operation could not be completed.");
    }else if(json_object_has_member(root,"data"))payload=json_object_get_member(root,"data");
  }else if(response)g_set_error_literal(&error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA,"The service returned an invalid operation response.");
  gboolean auth_operation=g_str_has_prefix(o->op,"access.");
  if(!strcmp(o->op,"access.configure-finish")){
    /* Saving revokes the lease before the receipt arrives. Only acknowledge
     * the outstanding save; a newer sign-in owns its own UI and authority. */
    if(app->policy_save!=o)goto discard;
    app->policy_save=NULL;
    if(!error&&payload&&JSON_NODE_HOLDS_OBJECT(payload)){
      if(o->access_generation==app->access_generation)access_revoked(app);
      if(!access_authorized(app)&&!app->access_busy){
        app->policy_saved=TRUE;access_update_header(app);access_request_status(app,FALSE);
      }
      goto discard;
    }
  }
  if(auth_operation ? o->access_generation!=app->access_generation :
      (!dashboard_allowed(app)||o->content_generation!=app->content_generation))
    goto discard;
  if(o->security_action && o->request && !strcmp(str(failure,"code"),"AUTH_ACTION_REQUIRED") &&
     o->access_generation==app->access_generation && access_authorized(app) && !g_atomic_int_get(&o->cancelled)){
    JsonNode *challenge=json_object_get_member(json_node_get_object(response),"data");
    if(challenge && JSON_NODE_HOLDS_OBJECT(challenge) && security_action_open(o,json_node_get_object(challenge))){
      g_clear_error(&error);json_node_free(response);return;
    }
  }
  if(o->collection>=0)collection_refresh_complete(app,o->collection,payload,&error);
  if(error&&o->setup_window&&!strcmp(str(failure,"code"),"swap_policy_required")){
    Form *form=g_object_get_data(G_OBJECT(o->setup_window),"form");
    if(form){
      json_object_set_boolean_member(form->original,"swap_active",TRUE);
      json_object_set_string_member(form->original,"swap_policy","ask");
      update_form_visibility(NULL,NULL,form);
    }
  }
  if(error&&!strcmp(o->op,"vault.open")){
    if(!o->setup_window&&app->shared_password&&!g_queue_find_custom(app->pending_unlocks,o->record_id,(GCompareFunc)g_strcmp0))g_queue_push_head(app->pending_unlocks,g_strdup(o->record_id));
    clear_shared_unlock(app);
  }
  if(error&&!g_str_has_prefix(o->op,"access.")){
    char *remote=g_dbus_error_get_remote_error(error);
    const char *code=*str(failure,"code")?str(failure,"code"):remote?remote:"";
    const char *message=access_error_message(code);
    const char *key_error=ov_fido_error_message(code);
    if(!message&&key_error&&(!strcmp(o->op,"vault.update")||!strcmp(o->op,"vault.open"))){
      g_clear_error(&error);
      g_set_error_literal(&error,G_IO_ERROR,G_IO_ERROR_FAILED,key_error);
    }
    if(message){
      g_clear_error(&error);g_set_error_literal(&error,G_IO_ERROR,G_IO_ERROR_PERMISSION_DENIED,message);
      gboolean lease_ended=g_str_has_suffix(code,".AuthorizationRequired")||g_str_has_suffix(code,".AuthorizationExpired")||
        !strcmp(code,"AUTH_EXPIRED")||!strcmp(code,"AUTH_REVOKED")||!strcmp(code,"AUTH_SESSION_UNAVAILABLE");
      if(lease_ended?invalidate_operation_access(o):o->access_generation==app->access_generation){
        g_free(app->access_notice);app->access_notice=g_strdup(message);
      }
      if(o->setup_window){Form *form=g_object_get_data(G_OBJECT(o->setup_window),"form");if(form){form->needs_system=changes_system_swap(o->op)||!strcmp(code,"PERSONAL_OPERATION_DENIED")||!strcmp(code,"admin_required");form->access_blocked=lease_ended||form->needs_system;}}
    }
    g_free(remote);
  }
  if(!auth_operation&&(!dashboard_allowed(app)||o->content_generation!=app->content_generation))goto discard;
  if(activity_read_operation(o->op)){
    activity_loaded(o,payload,error);
    goto discard;
  }
  if(!o->background){
    if(app->backup==o)app->backup=NULL;else if(app->active==o)app->active=NULL;
    else app->repository_checks=g_list_remove(app->repository_checks,o);
    gtk_box_remove(app->jobs,o->row);
  }
  if(error&&o->setup_window&&changes_system_swap(o->op)&&!strcmp(str(failure,"code"),"swap_plan_changed")){
    gtk_window_destroy(o->setup_window);g_clear_object(&o->setup_window);
  }else{
    if(!error&&!strcmp(o->op,"destination.save"))import_destination_saved(o,payload);
    finish_creation_form(o,error?error->message:NULL);
  }
  gboolean access=access_handle_result(o,payload,failure,error);
  gboolean recovery=!access&&recovery_result(o,payload,failure,error);
  gboolean guided=!access&&!recovery&&!o->background&&!(error&&o->setup_window)&&backup_setup_handle_result(app,o->op,payload,error);
  if(access||recovery){g_clear_error(&error);}
  else if(guided){if(!error)refresh_all(app);g_clear_error(&error);}
  else if(error){
    if(o->background){
      char *message=g_strdup_printf("Could not refresh %s: %s",collection_labels[o->collection],error->message);
      add_activity(app,message);g_free(message);render_page(app);
    }else{
      char *details=operation_error_details(o,failure);char *activity=g_strdup_printf("%s\n%s",error->message,details);
      add_activity(app,activity);g_free(activity);g_free(details);
      if(!strcmp(o->op,"repository.check"))notify(app,o->title,error->message);
      else if(!app->priority_lock||strcmp(o->op,"backup.run")){operation_error_window(o,error->message,failure);notify(app,"Operation needs attention",error->message);}
      refresh_all(app);
    }
    g_clear_error(&error);
  }else if(o->background){
    render_page(app);
    if(o->collection==0)g_idle_add(drain_unlocks,app);
  }else{
    if(!strcmp(o->op,"vault.remove")||!strcmp(o->op,"vault.create")||
       !strcmp(o->op,"vault.import")||!strcmp(o->op,"vault.update")){
      JsonObject *record=payload&&JSON_NODE_HOLDS_OBJECT(payload)?json_node_get_object(payload):NULL;
      const char *id=!strcmp(o->op,"vault.remove")?o->record_id:str(record,"id");
      const char *binding=!strcmp(str(record,"open_on"),"shortcut")?str(record,"shortcut"):NULL;
      if(!ov_shortcut_apply(id,binding))
        error_window(app,"Check the keyboard shortcut","The vault change was saved, but GNOME could not update the shortcut. Check Keyboard settings and save the vault settings again.");
    }
    char *message=!strcmp(o->op,"vault.close")?vault_close_warning_message(payload):NULL;
    const char *notification=message?"Vault locked with a warning":"OctoVault";
    if(!message){
      if((!strcmp(o->op,"migration.add")||!strcmp(o->op,"migration.recover"))&&payload&&JSON_NODE_HOLDS_OBJECT(payload))message=g_strdup(!strcmp(str(json_node_get_object(payload),"stage"),"rolled_back")?"Original files restored. These files are not protected by the vault.":"Files protected in the encrypted vault.");
      else if(!strcmp(o->op,"activity.archive")&&payload&&JSON_NODE_HOLDS_OBJECT(payload)){
        JsonObject *archived=json_node_get_object(payload);
        message=g_strdup(boolean(archived,"archived")?"Current activity archived.":"There are no completed operations to archive.");
        if(!g_strcmp0(app->page,"Activity"))activity_select(app,ACTIVITY_CURRENT,NULL,NULL,0);
      }else message=g_strdup_printf("%s completed",o->title);
    }
    add_activity(app,message);notify(app,notification,message);g_free(message);
    if(payload&&(!strcmp(o->op,"repository.create")||!strcmp(o->op,"repository.password"))){
      const char *id=JSON_NODE_HOLDS_OBJECT(payload)?str(json_node_get_object(payload),"id"):"";
      if(!*id)id=o->record_id;
      if(id&&*id){JsonObject *p=json_object_new();json_object_set_string_member(p,"id",id);start_operation(app,"repository.recovery",p,"Save your recovery information",-1,TRUE);json_object_unref(p);}
      else error_window(app,"Save your recovery information","The repository was created, but recovery information was not returned. Open its Recovery information action before relying on this backup.");
    }
    else if(!strcmp(o->op,"repository.import")&&payload&&JSON_NODE_HOLDS_OBJECT(payload))
      recover_imported_repository(app,json_node_get_object(payload));
    else if(!strcmp(o->op,"vault.create")&&payload&&JSON_NODE_HOLDS_OBJECT(payload))vault_created_window(app,json_node_get_object(payload));
    else if((!strcmp(o->op,"migration.add")||!strcmp(o->op,"migration.recover"))&&payload&&JSON_NODE_HOLDS_OBJECT(payload))migration_result_window(app,o->record_id,json_node_get_object(payload));
    else if(o->reveal&&payload)result_window(app,"Save your recovery information",payload,TRUE,o->acknowledge);
    else if(!strcmp(o->op,"repository.snapshots")&&payload)snapshots_window(app,o->record_id,payload);
    else if(!strcmp(o->op,"migration.list")&&payload)migrations_window(app,o->record_id,payload);
    else if(!strcmp(o->op,"system.secure-swap-status")||changes_system_swap(o->op))secure_swap_status_window(app,payload);
    else if(!strcmp(o->op,"diagnostic.list")&&payload)diagnostics_window(app,payload);
    else if(strcmp(o->op,"repository.check")&&useful_result(o->op)&&payload)result_window(app,o->title,payload,FALSE,FALSE);
    refresh_all(app);
  }
  if(response)json_node_free(response);
  gint collection=o->collection;
  operation_free(o);
  access_update_header(app);
  if(collection>=0&&app->collection_refresh_again[collection]){
    app->collection_refresh_again[collection]=FALSE;
    refresh_collection(app,collection);
  }
  if(app->priority_lock&&!app->active&&!app->backup){JsonObject*params=g_steal_pointer(&app->priority_lock);start_operation(app,"vault.close",params,"Lock vault",-1,FALSE);json_object_unref(params);}
  g_idle_add(drain_unlocks,app);return;
discard:
  if(response)json_node_free(response);
  g_clear_error(&error);
  operation_free(o);
}
static void cancel_job(GtkButton *button,gpointer data) {
  Operation *o=data;
  g_atomic_int_set(&o->cancelled,1);gtk_widget_set_sensitive(GTK_WIDGET(button),FALSE);
  g_object_set_data(G_OBJECT(o->progress),"cancelling",GINT_TO_POINTER(1));
  gtk_progress_bar_set_text(o->progress,"Cancelling…");
}
static void show_job(Operation *o){
  o->row=g_object_ref_sink(gtk_box_new(GTK_ORIENTATION_VERTICAL,8));margin(o->row,8);
  GtkBox *header=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,12));
  gtk_box_append(header,ui_icon(ui_action_icon(o->op),"blue"));
  GtkWidget *title=label(o->title,"heading");gtk_widget_set_hexpand(title,TRUE);gtk_box_append(header,title);
  GtkWidget *cancel=gtk_button_new_with_label("Cancel operation");gtk_box_append(header,cancel);
  g_signal_connect(cancel,"clicked",G_CALLBACK(cancel_job),o);
  gtk_box_append(GTK_BOX(o->row),GTK_WIDGET(header));
  o->progress=GTK_PROGRESS_BAR(gtk_progress_bar_new());gtk_progress_bar_set_show_text(o->progress,TRUE);
  gtk_progress_bar_set_text(o->progress,!strcmp(o->op,"repository.check")?"Submitting repository check…":"");
  gtk_box_append(GTK_BOX(o->row),GTK_WIDGET(o->progress));
  gtk_box_append(o->app->jobs,o->row);
}
static Operation *start_operation(App *app,const char *op,JsonObject *params,const char *title,gint collection,gboolean acknowledge) {
  gboolean auth_operation=g_str_has_prefix(op,"access.");
  if(!auth_operation&&!dashboard_allowed(app))return NULL;
  gboolean background=collection>=0||auth_operation||activity_read_operation(op);
  gboolean check=!strcmp(op,"repository.check");
  if(collection>=0&&!collection_refresh_begin(app,collection))return NULL;
  if(!background&&access_record_requires_system(app,op,params)){access_require(app,"access.grant");return NULL;}
  if(!background&&!g_str_has_prefix(op,"access.")&&!access_require(app,op))return NULL;
  if(check&&repository_check_pending(app,str(params,"id"))){
    error_window(app,"Repository check in progress","This repository already has a queued or running check.");return NULL;
  }
  if(!background&&!foreground_available(app,op)){
    error_window(app,"Operation in progress","Finish or cancel the current operation first.");return NULL;
  }
  if(app->backup&&!strcmp(op,"vault.close")){
    app->priority_lock=copy_object(params);g_atomic_int_set(&app->backup->cancelled,1);
    gtk_progress_bar_set_text(app->backup->progress,"Stopping the backup before locking the vault…");return NULL;
  }
  /* Preview jobs can exercise local priority/cancellation logic, but never contact the daemon. */
  if(app->preview_instance)return NULL;
  Operation *o=g_new0(Operation,1);o->app=app;o->op=g_strdup(op);o->title=g_strdup(title);o->collection=collection;
  o->access_generation=app->access_generation;o->content_generation=app->content_generation;
  if(auth_operation&&strcmp(op,"access.status")){
    app->policy_save=!strcmp(op,"access.configure-finish")?o:NULL;
    app->policy_saved=FALSE;
  }
  o->background=background;o->record_id=g_strdup(str(params,"id"));o->request=serialize_request(op,params);o->acknowledge=acknowledge;
  o->security_action=ov_action_for(op,params);
  o->reveal=!strcmp(op,"repository.recovery");g_mutex_init(&o->mutex);
  if(!o->background){
    if(check){
      o->submitted_at=g_get_monotonic_time();
      app->repository_checks=g_list_prepend(app->repository_checks,o);
    }else if(!strcmp(op,"backup.run"))app->backup=o;
    else app->active=o;
    show_job(o);add_activity(app,title);
  }
  access_update_header(app);
  if(collection>=0||check)render_page(app);
  GTask *task=g_task_new(NULL,NULL,operation_done,o);g_task_set_task_data(task,o,NULL);g_task_run_in_thread(task,operation_thread);g_object_unref(task);
  return o;
}
static void refresh_collection(App *app,gint collection) {
  char *op=g_strconcat(collection_names[collection],".list",NULL);
  JsonObject *params=json_object_new();
  start_operation(app,op,params,"Refresh",collection,FALSE);
  json_object_unref(params);g_free(op);
}
static void refresh_all(App *app) {
  if(app->smoke||app->preview_instance||!access_authorized(app))return;
  activity_refresh(app);
  for(gint i=0;i<4;i++)refresh_collection(app,i);
}
static void refresh_clicked(GtkButton *b,gpointer data){
  (void)b;App *app=data;
  if(!g_strcmp0(app->page,"Activity"))activity_refresh(app);
  else refresh_all(app);
  access_request_status(app,FALSE);
}

static gboolean string_array_has(JsonNode*n,const char*s){if(!n||!JSON_NODE_HOLDS_ARRAY(n))return FALSE;JsonArray*a=json_node_get_array(n);for(guint i=0;i<json_array_get_length(a);i++){JsonNode*v=json_array_get_element(a,i);if(JSON_NODE_HOLDS_VALUE(v)&&json_node_get_value_type(v)==G_TYPE_STRING&&!strcmp(json_node_get_string(v),s))return TRUE;}return FALSE;}

typedef struct { const char *id, *name, *legacy_group; } CloseApplication;
static const CloseApplication close_applications[] = {
  {"firefox", "Firefox", "browsers"}, {"chrome", "Google Chrome", "browsers"},
  {"chromium", "Chromium", "browsers"}, {"ptyxis", "Ptyxis terminal", "terminals"}
};

static gboolean close_application_selected(JsonNode *saved, const CloseApplication *app)
{
  return string_array_has(saved, app->id) || string_array_has(saved, app->legacy_group);
}

static char *close_application_names(JsonNode *saved)
{
  GString *names = g_string_new(NULL);
  for (guint i = 0; i < G_N_ELEMENTS(close_applications); i++) {
    const CloseApplication *app = &close_applications[i];
    if (!close_application_selected(saved, app)) continue;
    if (names->len) g_string_append(names, ", ");
    g_string_append(names, app->name);
  }
  return g_string_free(names, FALSE);
}

/* Human-readable data display. Backend dictionaries are never shown as JSON. */
static void detail_nodes(GtkBox *box,const char *name,JsonNode *node,int depth) {
  if(depth>5)return;
  if (!g_strcmp0(name, "close_apps") && JSON_NODE_HOLDS_ARRAY(node)) {
    g_autofree char *names = close_application_names(node);
    append_text(box, "Applications to close before locking", "heading");
    append_text(box, *names ? names : "None", NULL);
    return;
  }
  if(JSON_NODE_HOLDS_OBJECT(node)){
    JsonObject *object=json_node_get_object(node);GList *members=json_object_get_members(object);
    if(name&&*name){char *h=humanize(name);append_text(box,h,"heading");g_free(h);}
    for(GList *l=members;l;l=l->next){
      const char *key=l->data;
      if(!strcmp(key,"fido2")||!strcmp(key,"fido2_generation")||!strcmp(key,"fido2_credential")||!strcmp(key,"credential_id")||!strcmp(key,"credentials")||!strcmp(key,"schema_version"))continue;
      detail_nodes(box,key,json_object_get_member(object,key),depth+1);
    }g_list_free(members);
  }else if(JSON_NODE_HOLDS_ARRAY(node)){
    JsonArray *a=json_node_get_array(node);if(name&&*name){char *h=humanize(name);append_text(box,h,"heading");g_free(h);}
    if(!json_array_get_length(a))append_text(box,"None", "dim-label");
    for(guint i=0;i<json_array_get_length(a);i++){
      JsonNode *n=json_array_get_element(a,i);detail_nodes(box,JSON_NODE_HOLDS_OBJECT(n)?NULL:"",n,depth+1);
      if(JSON_NODE_HOLDS_OBJECT(n)&&i+1<json_array_get_length(a))gtk_box_append(box,gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));
    }
  }else{
    char *value=node_text(node);char *h=humanize(name);char *text=(name&&*name)?g_strdup_printf("%s: %s",h,value):g_strdup(value);
    GtkWidget *w=label(text,NULL);gtk_label_set_selectable(GTK_LABEL(w),TRUE);gtk_box_append(box,w);g_free(text);g_free(h);g_free(value);
  }
}
typedef struct { App*app; GtkWindow *window; char *text; gboolean acknowledge; gboolean copied, notified; GtkWidget *ack, *view, *copy, *toggle; guint expiry; } Recovery;
static void wipe(char *text){if(text){gsize len=strlen(text);volatile char *p=(volatile char*)text;while(len--)*p++=0;}}
static void recovery_notify(Recovery*r,gboolean saved){if(!r->notified){r->notified=TRUE;backup_setup_recovery_closed(r->app,saved);}}
static void recovery_free(gpointer data){Recovery *r=data;recovery_notify(r,FALSE);if(r->expiry)g_source_remove(r->expiry);wipe(r->text);g_free(r->text);g_free(r);}
static gboolean expire_recovery(gpointer data){
  Recovery*r=data;r->expiry=0;r->acknowledge=FALSE;wipe(r->text);g_clear_pointer(&r->text,g_free);
  gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(r->view)),"This recovery display has expired. Open Recovery information again to reveal the credentials.",-1);
  gtk_widget_set_visible(r->view,TRUE);gtk_widget_set_sensitive(r->copy,FALSE);gtk_widget_set_sensitive(r->toggle,FALSE);
  if(r->ack)gtk_widget_set_sensitive(r->ack,FALSE);
  recovery_notify(r,FALSE);
  return G_SOURCE_REMOVE;
}
static void copy_recovery(GtkButton *b,gpointer data){
  Recovery *r=data;
  if(!r->text||!gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(r->toggle)))return;
  copy_private_text(r->app,r->text);
  r->copied=TRUE;gtk_button_set_label(b,"Copied — save it outside this computer");
  if(r->ack)gtk_widget_set_sensitive(r->ack,TRUE);
}
static void recovery_flatten(GString *s,const char *key,JsonNode *n){
  if(JSON_NODE_HOLDS_OBJECT(n)){JsonObject *o=json_node_get_object(n);GList *keys=json_object_get_members(o);for(GList*l=keys;l;l=l->next)recovery_flatten(s,l->data,json_object_get_member(o,l->data));g_list_free(keys);}
  else{char *value=node_text(n);g_string_append_printf(s,"%s: %s\n",key?key:"Value",value);wipe(value);g_free(value);}
}
static gboolean reveal_close(GtkWindow *w,gpointer data){
  Recovery *r=data;if(r->acknowledge&&!gtk_check_button_get_active(GTK_CHECK_BUTTON(r->ack))){gtk_widget_grab_focus(r->ack);return TRUE;}recovery_notify(r,r->acknowledge&&r->ack&&gtk_check_button_get_active(GTK_CHECK_BUTTON(r->ack)));(void)w;return FALSE;
}
static void reveal_done(GtkButton *b,gpointer data){(void)b;Recovery*r=data;if(!r->acknowledge||gtk_check_button_get_active(GTK_CHECK_BUTTON(r->ack))){recovery_notify(r,r->acknowledge&&r->ack&&gtk_check_button_get_active(GTK_CHECK_BUTTON(r->ack)));gtk_window_destroy(r->window);}}
static void reveal_toggle(GtkToggleButton *button,gpointer data){
  Recovery *r=data;
  gboolean shown=r->text&&gtk_toggle_button_get_active(button);
  gtk_widget_set_visible(r->view,shown);
  gtk_widget_set_sensitive(r->copy,shown);
}
static void result_window(App *app,const char *title,JsonNode *node,gboolean reveal,gboolean acknowledge){
  GtkWindow *w=dialog_window(app,title,720,620);GtkBox *root=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,14));margin(GTK_WIDGET(root),24);
  GtkBox *heading=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,12));
  gtk_box_append(heading,ui_icon(reveal?"security-high-symbolic":"document-properties-symbolic",reveal?"amber":"blue"));
  append_text(heading,title,"title-2");
  gtk_box_append(root,GTK_WIDGET(heading));
  GtkWidget *scroll=gtk_scrolled_window_new();gtk_widget_set_vexpand(scroll,TRUE);
  GtkBox *content=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,10));
  gtk_widget_add_css_class(GTK_WIDGET(content),"ov-panel");
  gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll),GTK_WIDGET(content));gtk_box_append(root,scroll);
  if(reveal){
    Recovery *r=g_new0(Recovery,1);r->app=app;r->window=w;r->acknowledge=acknowledge;
    GString *s=g_string_new("OctoVault repository recovery\nKeep this record in a secure password manager outside this computer.\n\n");recovery_flatten(s,NULL,node);
    g_string_append(s,"\nUse the saved repository connection and password to recover your backup on a replacement computer. Restore any required SSH key, verify the server host fingerprint, or configure the S3 access credentials before connecting.\n");
    r->text=g_string_free(s,FALSE);g_object_set_data_full(G_OBJECT(w),"recovery",r,recovery_free);
    append_text(content,"Save this complete recovery record in your password manager. OctoVault stores its credentials encrypted. A machine-bound credential file cannot recover your backup on another computer.",NULL);
    GtkWidget *toggle=gtk_toggle_button_new_with_mnemonic("_Reveal recovery information");r->toggle=toggle;ui_button_icon(toggle,"view-reveal-symbolic");gtk_box_append(content,toggle);
    GtkWidget *text=gtk_text_view_new();gtk_text_view_set_editable(GTK_TEXT_VIEW(text),FALSE);gtk_text_view_set_monospace(GTK_TEXT_VIEW(text),TRUE);gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(text),GTK_WRAP_WORD_CHAR);
    r->view=text;gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(text)),r->text,-1);gtk_widget_set_visible(text,FALSE);gtk_box_append(content,text);g_signal_connect(toggle,"toggled",G_CALLBACK(reveal_toggle),r);
    GtkWidget *copy=gtk_button_new_with_mnemonic("_Copy complete recovery record");r->copy=copy;ui_button_icon(copy,"edit-copy-symbolic");gtk_widget_set_sensitive(copy,FALSE);gtk_box_append(root,copy);g_signal_connect(copy,"clicked",G_CALLBACK(copy_recovery),r);
    append_text(root,"This display expires after five minutes. Clipboard clearing is attempted after one minute. Clipboard history applications may retain copied text.","dim-label");
    r->expiry=g_timeout_add_seconds(300,expire_recovery,r);
    if(acknowledge){r->ack=gtk_check_button_new_with_mnemonic("I have _saved the complete recovery record outside this computer");gtk_box_append(root,r->ack);}
    GtkWidget *done=gtk_button_new_with_mnemonic("_Done");gtk_widget_set_halign(done,GTK_ALIGN_END);gtk_box_append(root,done);g_signal_connect(done,"clicked",G_CALLBACK(reveal_done),r);g_signal_connect(w,"close-request",G_CALLBACK(reveal_close),r);
  }else{detail_nodes(content,NULL,node,0);GtkWidget *close=gtk_button_new_with_mnemonic("_Close");gtk_widget_set_halign(close,GTK_ALIGN_END);gtk_box_append(root,close);g_signal_connect(close,"clicked",G_CALLBACK(close_window),w);}
  gtk_window_set_child(w,GTK_WIDGET(root));gtk_window_present(w);
}
static void diagnostics_window(App *app,JsonNode *node){
  if(!JSON_NODE_HOLDS_ARRAY(node)){error_window(app,"Saved diagnostic reports","The service returned an invalid report list.");return;}
  GtkWindow *window=dialog_window(app,"Saved diagnostic reports",760,640);
  GtkBox *root=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,16));margin(GTK_WIDGET(root),24);
  append_text(root,"Saved diagnostic reports","title-2");
  append_text(root,"Failure summaries remain available after closing OctoVault. They contain the failed step and retained file locations, never passwords, PINs or key contents.","dim-label");
  GtkWidget *scroll=gtk_scrolled_window_new();gtk_widget_set_vexpand(scroll,TRUE);
  GtkBox *reports=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,20));gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll),GTK_WIDGET(reports));gtk_box_append(root,scroll);
  JsonArray *items=json_node_get_array(node);
  if(!json_array_get_length(items))append_text(reports,"No saved failures.","dim-label");
  for(guint i=0;i<json_array_get_length(items);i++){
    JsonNode *item=json_array_get_element(items,i);if(!JSON_NODE_HOLDS_OBJECT(item))continue;
    JsonObject *record=json_node_get_object(item);
    JsonNode *error_node=json_object_has_member(record,"error")?json_object_get_member(record,"error"):NULL;
    if(!error_node||!JSON_NODE_HOLDS_OBJECT(error_node))continue;
    JsonObject *error=json_node_get_object(error_node);Operation operation={0};
    char *heading=g_strdup_printf("%s · %s",str(record,"created_at"),str(record,"operation"));
    GtkBox *panel=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,12));
    gtk_widget_add_css_class(GTK_WIDGET(panel),"ov-panel");
    gtk_box_append(reports,GTK_WIDGET(panel));
    append_text(panel,heading,"heading");
    append_text(panel,str(error,"message"),NULL);
    char *details=operation_error_details(&operation,error);GtkWidget *text=label(details,"monospace");gtk_label_set_selectable(GTK_LABEL(text),TRUE);gtk_label_set_wrap_mode(GTK_LABEL(text),PANGO_WRAP_WORD_CHAR);gtk_box_append(panel,text);
    GtkWidget *copy=gtk_button_new_with_label("Copy diagnostic report");gtk_widget_set_halign(copy,GTK_ALIGN_START);
    char *report=g_strdup_printf("%s\n%s\n\n%s",heading,str(error,"message"),details);g_object_set_data(G_OBJECT(copy),"octovault-owner",app);g_object_set_data_full(G_OBJECT(copy),"diagnostic-report",report,g_free);g_signal_connect(copy,"clicked",G_CALLBACK(copy_error_details),report);ui_button_icon(copy,"edit-copy-symbolic");gtk_box_append(panel,copy);
    g_free(heading);g_free(details);
  }
  GtkWidget *close=gtk_button_new_with_mnemonic("_Close");gtk_widget_set_halign(close,GTK_ALIGN_END);g_signal_connect(close,"clicked",G_CALLBACK(close_window),window);gtk_box_append(root,close);
  gtk_window_set_child(window,GTK_WIDGET(root));gtk_window_present(window);
}

#define S(k,l,t,o,h,r) {k,l,t,o,h,r}
#define END {NULL,NULL,NULL,NULL,NULL,FALSE}
#define VAULT_SWAP_SETTING S("swap_policy","When system _swap is active","choice","ask|secure|ignore|disable","Require secure swap to verify this computer before using the vault. Configure system swap in Settings.",FALSE)
#define VAULT_PROMPT_SETTINGS \
 S("open_on","_Offer to unlock","choice","login|manual|drive|token|screen-unlock|resume|shortcut","Select one trigger. You can always unlock this vault manually.",FALSE), \
 S("drive_uuid","Key drive _UUID","text",NULL,"Choose the drive that will trigger an unlock prompt.",TRUE), \
 S("token_id","_Security key","key-picker",NULL,"This key triggers the prompt. Unlocking still requires the vault’s credentials.",TRUE), \
 S("shortcut","_Keyboard shortcut","shortcut",NULL,"Press the shortcut anywhere on your unlocked GNOME desktop.",TRUE)
#define VAULT_LOCK_SETTINGS \
 S("close_on","_Lock automatically","flags","screen-lock|logout|sleep|shutdown",NULL,FALSE), \
 S("close_apps","_Applications to close before locking this vault","flags","firefox|chrome|chromium|ptyxis","Save your work first. This includes windows outside the vault. You may need to quit Firefox manually before the vault can lock.",FALSE), \
 S("force_close","Allow _force closing processes that keep this vault busy","boolean",NULL,"Force closing can discard unsaved work in processes using the vault.",FALSE)
static const Spec vault_create[]={
 S("name","Vault file _name","text",NULL,"The encrypted file uses exactly this name, including any extension you enter.",TRUE),
 S("directory","_Folder for the encrypted vault file","folder",NULL,"The encrypted container stays here when locked and unlocked. This is separate from the folders you want to protect.",TRUE),
 S("size_gb","Size in _gigabytes","number","10","Space reserved for the encrypted container. Choose enough room for the files you plan to protect.",TRUE),
 S("auth","_Unlock method","choice","key|token|gpg|image|text",NULL,TRUE),
 S("_shared_key","Use the key from another _vault","reference","0","Optional. The same key and its passphrase will unlock both vaults.",FALSE),
 S("use_existing_key","Reuse an existing _vault key file","boolean",NULL,"Leave unchecked for a new vault, including when you already own a YubiKey. Enable only to reuse an encrypted Tomb key file or carrier.",FALSE),
 S("key_file","_Existing key or carrier","file",NULL,"Choose the encrypted key file, image, or text file that already contains your vault key.",TRUE),
 S("image_source","_Choose an image","file",NULL,"Choose a JPEG or BMP. OctoVault hides a new encrypted key in a private copy; your original image stays unchanged.",TRUE),
 S("recipient","OpenPGP _encryption key","text",NULL,"Select the key that will protect this vault. OctoVault tests encryption and unlocking before creating any vault files.",TRUE),
 S("cipher_file","Text cipher _file (optional)","file",NULL,"Only needed if your existing text carrier uses a custom word list. Otherwise leave this blank.",FALSE),
 VAULT_SWAP_SETTING,
 S("password","_Passphrase","password",NULL,"Remember this passphrase for recovery. FIDO2 can protect a separate copy of the Tomb key without saving your passphrase.",TRUE),
 S("_confirm_password","_Confirm passphrase","password",NULL,NULL,TRUE),
 VAULT_PROMPT_SETTINGS,
 VAULT_LOCK_SETTINGS,END};
static const Spec vault_import[]={
 S("name","_Display name","text",NULL,"A label shown in OctoVault. This does not rename the existing container or its files.",TRUE),S("file","_Existing encrypted vault","file",NULL,"Choose the existing encrypted vault file to register.",TRUE),
 S("auth","_How to unlock","choice","key|token|gpg|image|text","Select the method used by the existing key or carrier below.",TRUE),
 S("key_file","_Existing key or carrier","file",NULL,"Select its encrypted key file, image, or text carrier. Importing never generates a replacement key.",TRUE),
 S("recipient","OpenPGP _encryption key","text",NULL,"Software OpenPGP keys and compatible YubiKeys are supported.",FALSE),
 S("cipher_file","Text cipher _file (optional)","file",NULL,"Choose the original cipher for a custom text carrier; otherwise leave blank.",FALSE),
 VAULT_PROMPT_SETTINGS,
 VAULT_SWAP_SETTING,
 VAULT_LOCK_SETTINGS,
 S("trust_native_hooks","Trust _scripts stored inside this vault","boolean",NULL,"Allows executable hooks from the vault to run as your account. Leave disabled for untrusted imported vaults.",FALSE),END};
static const Spec vault_settings[]={
 S("name","_Display name","text",NULL,"Changing this label does not rename the encrypted container or your protected folders.",TRUE),
 S("auth","_Authentication","choice","key|token|gpg|image|text","Select the method used by the existing key or carrier below.",TRUE),
 S("key_file","_Key file or image/text carrier","file",NULL,"Select an existing compatible key. Use Replace key to change the vault's encryption key.",TRUE),
 S("recipient","OpenPGP _recipient","text",NULL,NULL,FALSE),S("cipher_file","Text cipher _file","file",NULL,"Leave blank to use OctoVault's included word-list cipher. Existing text keys need their original cipher.",FALSE),
 VAULT_PROMPT_SETTINGS,
 VAULT_SWAP_SETTING,
 VAULT_LOCK_SETTINGS,
 S("trust_native_hooks","Trust _scripts stored inside this vault","boolean",NULL,"Allows the vault's own executable hooks to run as your account. Enable only for a vault whose scripts you trust.",FALSE),
 S("native_scripts.open","After _opening script","file",NULL,"Choose a script to copy inside this vault. Tomb runs it on the next unlock. Clear this field to remove it.",FALSE),
 S("native_scripts.close","Before _closing script","file",NULL,"Choose a script to copy inside this vault. Tomb runs it before unmounting. Clear this field to remove it.",FALSE),
 S("hooks.after_close","After confirmed _lock script","file",NULL,"Runs only after the vault has been verified closed.",FALSE),END};
#undef VAULT_LOCK_SETTINGS
#undef VAULT_PROMPT_SETTINGS
#undef VAULT_SWAP_SETTING
#define VAULT_SWAP_PROMPT S("swap_policy","System _swap is active","choice","secure|ignore|disable","Require secure swap to check every active area. If verification fails, configure system swap in Settings. Ignoring the check can expose vault data. Disabling swap turns it off for everyone.",TRUE)
static const Spec vault_open[]={
 VAULT_SWAP_PROMPT,
 S("password","Key _passphrase","password",NULL,"Enter the passphrase for this vault, then press Enter to unlock.",FALSE),S("_fido_pin","Security key _PIN","password",NULL,"Connect your FIDO2 key. After Unlock, touch it when it flashes.",FALSE),S("_use_passphrase","Use the recovery _passphrase instead","boolean",NULL,NULL,FALSE),S("_unlock_shared","Also unlock other vaults using this _key","boolean",NULL,"Uses this entry for the named vaults during this unlock sequence only.",FALSE),S("_unlock_remaining","Use this passphrase for the _remaining vaults","boolean",NULL,"Select only when those vaults use the same passphrase. A failed unlock returns to its own prompt.",FALSE),END};
static const Spec fido_enroll[]={
 S("fido2_method","Protection _method","choice","tomb-key|passphrase","Independent Tomb key keeps a separate key without saving your passphrase. Encrypted passphrase stores a hardware-protected copy of your passphrase and requires registration again after a passphrase change.",TRUE),
 S("password","Current vault _passphrase","password",NULL,"Your original key and passphrase remain available for recovery.",TRUE),
 S("_fido_pin","FIDO2 security key _PIN","password",NULL,"Both methods require hmac-secret. Enter the device PIN and touch the key whenever it flashes.",TRUE),END};
static const Spec fido_remove[]={S("password","Original Tomb key _passphrase","password",NULL,
  "OctoVault verifies this passphrase against the vault’s Tomb key before removing the registration.",TRUE),END};
static const Spec vault_close[]={S("force","_Force close busy applications","boolean",NULL,"May discard unsaved work. Leave disabled for a graceful lock.",FALSE),END};
static const Spec vault_rename[]={S("filename","New Tomb file _name","text",NULL,"The file stays in its current folder. Type the complete filename, including any extension you want.",TRUE),END};
static const Spec vault_resize[]={S("size_gb","New size in _gigabytes","number","20","The vault must be closed. Shrinking is not supported.",TRUE),S("password","Key _passphrase","password",NULL,NULL,FALSE),END};
static const Spec vault_passwd[]={S("old_password","_Current passphrase","password",NULL,NULL,TRUE),S("password","_New passphrase","password",NULL,NULL,TRUE),S("_confirm_password","_Confirm new passphrase","password",NULL,NULL,TRUE),END};
static const Spec vault_setkey[]={S("new_key_file","_Replacement key file","file",NULL,NULL,TRUE),S("old_password","Current key _passphrase","password",NULL,NULL,FALSE),S("password","Replacement key p_assphrase","password",NULL,NULL,FALSE),END};
static const Spec vault_export[]={S("format","_Export format","choice","key|image|text|qr",NULL,TRUE),S("output","_Output file","save",NULL,"For an image export, choose an existing JPEG carrier. Keep exported key material secure.",TRUE),S("cipher_file","Text cipher _file","file",NULL,"Leave blank to use OctoVault's included word-list cipher. Keep this word list with your recovery material.",FALSE),S("password","Key _passphrase","password",NULL,NULL,FALSE),END};
static const Spec vault_search[]={S("query","_Search text","text",NULL,NULL,TRUE),END};
static const Spec migration_add[]={
 VAULT_SWAP_PROMPT,
 S("source","_Folder or file to protect","path",NULL,"Choose its current location inside your home folder, for example /home/you/Documents. Close applications using it first.",TRUE),
 S("relative","_Name inside the encrypted vault","text",NULL,"Usually keep the suggested name. You can use a subfolder, such as Work/Documents; this does not rename the original location.",TRUE),
 S("password","Key _passphrase for verification","password",NULL,"OctoVault locks and unlocks the vault once to check that the protected files return to their original location.",FALSE),END};
static const Spec migration_recover[]={VAULT_SWAP_PROMPT,S("password","Key _passphrase","password",NULL,NULL,FALSE),END};
#undef VAULT_SWAP_PROMPT
static const Spec destination_fields[]={
 S("name","_Destination name","text",NULL,NULL,TRUE),S("type","_Store backups on","choice","local|sftp|s3|rest",NULL,TRUE),
 S("endpoint","S3 or REST _endpoint","text",NULL,"Use HTTPS for remote destinations.",FALSE),S("region","S3 _region","text",NULL,NULL,FALSE),S("bucket","S3 _bucket","text",NULL,NULL,FALSE),
 S("access_key","S3 access key _ID","password",NULL,NULL,FALSE),S("secret_key","S3 secret access _key","password",NULL,NULL,FALSE),
 S("host","SSH _host","text",NULL,NULL,FALSE),S("port","SSH _port","integer","22",NULL,FALSE),S("user","SSH _username","text",NULL,NULL,FALSE),
 S("host_fingerprint","SSH host _fingerprint","text",NULL,"Verify the SHA256: fingerprint with the server administrator before connecting.",FALSE),
 S("ssh_private_key","SSH _private key","secret-file",NULL,"Paste or load the private key. It is stored as an encrypted service credential.",FALSE),S("ssh_passphrase","SSH key pass_phrase","password",NULL,NULL,FALSE),
 S("path","_Backup folder","destination-path",NULL,"Choose a folder on a local or removable drive.",FALSE),
 S("rest_username","REST user_name","text",NULL,NULL,FALSE),S("rest_password","REST _password","password",NULL,NULL,FALSE),END};
static const Spec repository_fields[]={S("name","Repository _name","text",NULL,NULL,TRUE),S("destination_id","_Destination","reference","1",NULL,TRUE),S("path","Repository _path or prefix","text",NULL,"Location within the selected destination. Use a separate path for independent backup credentials.",FALSE),END};
static const Spec repository_import[]={S("name","Repository _name","text",NULL,NULL,TRUE),S("destination_id","_Destination","reference","1",NULL,TRUE),S("path","Repository _path or prefix","text",NULL,"Relative to the selected destination. Leave blank if it is the repository folder itself.",FALSE),S("password","Repository _password","password",NULL,NULL,TRUE),END};
static const Spec repository_check[]={S("read_data","_Read and verify all stored data","boolean",NULL,"Full verification may download a large amount of data.",FALSE),END};
static const Spec repository_diff[]={S("snapshot_a","_Earlier snapshot","text",NULL,NULL,TRUE),S("snapshot_b","_Later snapshot","text","latest",NULL,TRUE),END};
static const Spec repository_forget[]={S("keep_daily","Keep _daily snapshots","integer","7",NULL,FALSE),S("keep_weekly","Keep _weekly snapshots","integer","4",NULL,FALSE),S("keep_monthly","Keep _monthly snapshots","integer","12",NULL,FALSE),S("dry_run","_Preview only","boolean","true","Keep enabled to review the selection before removing snapshots.",FALSE),END};
static const Spec repository_password[]={S("password","_New repository password","password",NULL,"Leave blank to generate a strong random password. Save the new recovery record externally.",FALSE),S("_confirm_password","_Confirm new password","password",NULL,NULL,FALSE),END};
static const Spec repository_copy[]={S("target_id","_Target repository","reference","2",NULL,TRUE),S("snapshot","_Snapshot","text","latest",NULL,TRUE),END};
static const Spec plan_fields[]={
 S("name","Backup plan _name","text",NULL,NULL,TRUE),S("repository_id","_Repository","reference","2",NULL,TRUE),
 S("sources","_Files and folders","paths",NULL,"Choose the paths to back up. You can include vault mount points, folders mounted from a vault, and ordinary files together.",TRUE),
 S("trigger","_Run backup","choice","manual|calendar|boot|idle|vault-open|vault-close|drive",NULL,TRUE),
 S("vault_id","Linked _vault","reference","0","Choose the vault to watch.",FALSE),
 S("vault_mode","Vault backup _mode","choice","none|open-files|closed-container","Leave this at Selected files for a vault event. Choose Closed encrypted container only to back up the vault file itself.",FALSE),
 S("calendar","_How often","schedule","daily|hourly|weekly|monthly",NULL,FALSE),
 S("_calendar_expression","Custom calendar _schedule","text",NULL,"Optional: enter a systemd calendar expression, such as Mon..Fri 20:00. Leave blank to use the frequency selected above.",FALSE),
 S("boot_delay_sec","Seconds after _boot","integer","3600",NULL,FALSE),S("idle_sec","Idle _seconds","integer","900",NULL,FALSE),S("drive_uuid","Trigger drive _UUID","text",NULL,NULL,FALSE),
 S("excludes","_Exclude patterns","lines",NULL,"One pattern per line.",FALSE),S("one_file_system","Stay on each source _filesystem","boolean",NULL,NULL,FALSE),
 S("on_battery","Allow running on _battery power","boolean",NULL,NULL,FALSE),S("metered","Allow _metered connections","boolean",NULL,NULL,FALSE),
 S("retention.keep_daily","Keep _daily snapshots","integer","0","All zero keeps every snapshot. Nonzero retention removes older snapshots after successful backups.",FALSE),S("retention.keep_weekly","Keep _weekly snapshots","integer","0",NULL,FALSE),S("retention.keep_monthly","Keep _monthly snapshots","integer","0",NULL,FALSE),END};
static const Spec swap_consent[]={
 S("confirmed","I _approve this change for everyone on this computer","boolean",NULL,NULL,TRUE),END};
static const Spec empty_fields[]={END};
#undef S
#undef END
static const Spec *specifications(const char *op){
 if(changes_system_swap(op))return swap_consent;
 if(!strcmp(op,"vault.create"))return vault_create;
 if(!strcmp(op,"vault.import"))return vault_import;
 if(!strcmp(op,"vault.update"))return vault_settings;
 if(!strcmp(op,"vault.open"))return vault_open;
 if(!strcmp(op,"ui.fido-enroll"))return fido_enroll;
 if(!strcmp(op,"ui.fido-remove"))return fido_remove;
 if(!strcmp(op,"vault.close"))return vault_close;
 if(!strcmp(op,"vault.rename"))return vault_rename;
 if(!strcmp(op,"vault.resize"))return vault_resize;
 if(!strcmp(op,"vault.passwd"))return vault_passwd;
 if(!strcmp(op,"vault.setkey"))return vault_setkey;
 if(!strcmp(op,"vault.key-export"))return vault_export;
 if(!strcmp(op,"vault.search"))return vault_search;
 if(!strcmp(op,"migration.add"))return migration_add;
 if(!strcmp(op,"migration.recover"))return migration_recover;
 if(!strcmp(op,"destination.save"))return destination_fields;
 if(!strcmp(op,"repository.create"))return repository_fields;
 if(!strcmp(op,"repository.import"))return repository_import;
 if(!strcmp(op,"repository.check"))return repository_check;
 if(!strcmp(op,"repository.diff"))return repository_diff;
 if(!strcmp(op,"repository.forget"))return repository_forget;
 if(!strcmp(op,"repository.password"))return repository_password;
 if(!strcmp(op,"repository.copy"))return repository_copy;
 if(!strcmp(op,"backup.save"))return plan_fields;
 return empty_fields;
}
static JsonNode *lookup(JsonObject *record,const char *key){
  const char *dot=strchr(key,'.');
  if(!record)return NULL;
  if(!dot)return json_object_has_member(record,key)?json_object_get_member(record,key):NULL;
  char *parent=g_strndup(key,dot-key);JsonNode *n=json_object_has_member(record,parent)?json_object_get_member(record,parent):NULL;g_free(parent);
  return n&&JSON_NODE_HOLDS_OBJECT(n)?lookup(json_node_get_object(n),dot+1):NULL;
}
static void set_nested(JsonObject *record,const char *key,JsonNode *value){
  const char *dot=strchr(key,'.');
  if(!dot){json_object_set_member(record,key,value);return;}
  char *parent=g_strndup(key,dot-key);
  if(!json_object_has_member(record,parent))json_object_set_object_member(record,parent,json_object_new());
  set_nested(json_object_get_object_member(record,parent),dot+1,value);g_free(parent);
}
static gboolean advanced_field(const char*operation,const char*key);
static gboolean vault_automation_field(const char *key)
{
  return !strcmp(key,"open_on") || !strcmp(key,"drive_uuid") || !strcmp(key,"close_on") ||
         !strcmp(key,"close_apps") || !strcmp(key,"force_close") ||
         !strcmp(key,"token_id") || !strcmp(key,"shortcut");
}
static const char *selected_value(Form *form,const char *key){
  for(guint i=0;i<form->fields->len;i++){
    Field*f=g_ptr_array_index(form->fields,i);
    if(!strcmp(f->spec->key,key)&&GTK_IS_DROP_DOWN(f->widget)){
      if(strcmp(form->operation,"backup.save")&&!vault_automation_field(key)&&form->advanced&&!gtk_check_button_get_active(form->advanced)&&advanced_field(form->operation,key)){
        JsonNode*n=lookup(form->original,key);if(n&&JSON_NODE_HOLDS_VALUE(n)&&json_node_get_value_type(n)==G_TYPE_STRING)return json_node_get_string(n);
        return f->values->len?g_ptr_array_index(f->values,0):"";
      }
      guint n=gtk_drop_down_get_selected(GTK_DROP_DOWN(f->widget));
      return n<f->values->len?g_ptr_array_index(f->values,n):"";
    }
  }
  return "";
}
static Field *find_field(Form *form,const char *key){
  for(guint i=0;i<form->fields->len;i++){Field*f=g_ptr_array_index(form->fields,i);if(!strcmp(f->spec->key,key))return f;}
  return NULL;
}
static gboolean advanced_field(const char*operation,const char*key){
  if(!strcmp(operation,"migration.add"))return !strcmp(key,"relative");
  if(!strcmp(key,"swap_policy"))return !strcmp(operation,"vault.create")||!strcmp(operation,"vault.import")||!strcmp(operation,"vault.update");
  if(g_str_has_prefix(operation,"vault.")){
    if(vault_automation_field(key)||!strcmp(key,"trust_native_hooks")||g_str_has_prefix(key,"hooks.")||g_str_has_prefix(key,"native_scripts."))return TRUE;
    if(!strcmp(key,"cipher_file"))return TRUE;
    if(!strcmp(operation,"vault.close")&&!strcmp(key,"force"))return TRUE;
  }
  if(!strcmp(operation,"destination.save"))return !strcmp(key,"port")||!strcmp(key,"region");
  if(!strcmp(operation,"repository.create"))return !strcmp(key,"path");
  if(!strcmp(operation,"repository.check"))return !strcmp(key,"read_data");
  if(!strcmp(operation,"repository.password"))return !strcmp(key,"password")||!strcmp(key,"_confirm_password");
  if(!strcmp(operation,"backup.save"))return !strcmp(key,"_calendar_expression")||!strcmp(key,"excludes")||!strcmp(key,"one_file_system")||!strcmp(key,"vault_mode")||!strcmp(key,"on_battery")||!strcmp(key,"metered")||g_str_has_prefix(key,"retention.");
  return FALSE;
}
static JsonNode *field_default(const Spec*spec){
  JsonNode*n=json_node_new(JSON_NODE_VALUE);const char*value=spec->options?spec->options:"";
  if(!strcmp(spec->kind,"boolean"))json_node_set_boolean(n,!strcmp(value,"true"));
  else if(!strcmp(spec->kind,"integer"))json_node_set_int(n,g_ascii_strtoll(value,NULL,10));
  else if(!strcmp(spec->kind,"number"))json_node_set_double(n,g_ascii_strtod(value,NULL));
  else if(!strcmp(spec->kind,"flags")||!strcmp(spec->kind,"lines")||!strcmp(spec->kind,"paths")){
    JsonArray*a=json_array_new();if(!strcmp(spec->kind,"flags")){char**parts=g_strsplit(value,"|",-1);for(guint i=0;parts[i];i++)if(!strcmp(parts[i],"shutdown"))json_array_add_string_element(a,parts[i]);g_strfreev(parts);}
    json_node_free(n);n=json_node_new(JSON_NODE_ARRAY);json_node_take_array(n,a);
  }else if(!strcmp(spec->kind,"choice")||!strcmp(spec->kind,"schedule")){char**parts=g_strsplit(value,"|",2);json_node_set_string(n,parts[0]?parts[0]:"");g_strfreev(parts);}
  else json_node_set_string(n,!strcmp(spec->kind,"password")||!strcmp(spec->kind,"reference")?"":value);
  return n;
}
static JsonNode *hidden_advanced_value(Form*form,const Spec*spec){
  if(!g_strcmp0(form->operation,"migration.add")&&!strcmp(spec->key,"relative")){
    JsonNode*n=json_node_new(JSON_NODE_VALUE);Field*field=find_field(form,"relative");
    json_node_set_string(n,gtk_editable_get_text(GTK_EDITABLE(field->widget)));return n;
  }
  JsonNode*original=strcmp(spec->kind,"password")?lookup(form->original,spec->key):NULL;
  return original?json_node_copy(original):field_default(spec);
}
static gboolean vault_needs_swap_choice(JsonObject *record){
  const char *policy=str(record,"swap_policy");
  return boolean(record,"swap_active")&&(!*policy||!strcmp(policy,"ask"));
}
/* These rules also define which fields may be sent to the service. Hidden
 * values from an earlier selection must never influence vault creation. */
static gboolean vault_create_field_visible(const char *key,const char *auth,gboolean existing){
  if(!strcmp(key,"key_file"))return existing;
  if(!strcmp(key,"image_source"))return !existing&&!strcmp(auth,"image");
  if(!strcmp(key,"recipient"))return !existing&&openpgp_auth(auth);
  if(!strcmp(key,"cipher_file"))return existing&&!strcmp(auth,"text");
  if(!strcmp(key,"password"))return !openpgp_auth(auth);
  if(!strcmp(key,"_confirm_password"))return !existing&&!openpgp_auth(auth);
  return TRUE;
}
static const char *vault_create_guidance(const char *auth,gboolean existing){
  if(existing){
    if(!strcmp(auth,"token"))return "Choose an existing encrypted vault key file, and connect the security key that unlocks it. This file is separate from the OpenPGP key stored on your YubiKey. OctoVault verifies it before creating the new vault.";
    if(!strcmp(auth,"gpg"))return "Choose your existing OpenPGP-encrypted vault key file. GnuPG asks for the private key's passphrase when needed. OctoVault verifies it before creating the new vault.";
    if(!strcmp(auth,"image"))return "Choose the image that already contains your encrypted vault key, then enter its passphrase. An ordinary image without a hidden key cannot unlock a vault.";
    if(!strcmp(auth,"text"))return "Choose the text file that already contains your encrypted vault key, then enter its passphrase. An ordinary text document cannot unlock a vault.";
    return "Choose your existing encrypted vault key and enter its passphrase. OctoVault remembers the key's location; it never saves the passphrase.";
  }
  if(!strcmp(auth,"image"))return "OctoVault generates the key automatically, protects it with your passphrase, and hides it in a copy of your chosen image. The carrier is saved privately and its location remembered.";
  if(!strcmp(auth,"text"))return "OctoVault generates the key automatically, protects it with your passphrase, and creates a text carrier. The carrier is saved privately and its location remembered.";
  if(!strcmp(auth,"token"))return "Connect your YubiKey and choose Detect security key. OctoVault checks its existing OpenPGP encryption key and asks for PIN or touch before creating your vault. It generates the vault key file automatically; it does not reset or reconfigure your YubiKey.";
  if(!strcmp(auth,"gpg"))return "Choose your software OpenPGP encryption key. OctoVault tests that it can encrypt and unlock a short challenge, then generates the vault key file automatically. GnuPG asks for your private-key passphrase when needed.";
  return "OctoVault creates and remembers the encrypted key file. Enter its passphrase to unlock. After creation, you can add a FIDO2 security key while keeping this passphrase for recovery.";
}
static void update_location_preview(GtkEditable *editable,gpointer data){
  (void)editable;Form*f=data;if(!f->location_preview)return;
  Field*name=find_field(f,"name"),*directory=find_field(f,"directory");
  const char*n=gtk_editable_get_text(GTK_EDITABLE(name->widget)),*d=gtk_editable_get_text(GTK_EDITABLE(directory->widget));
  char*path=g_build_filename(d,n,NULL);char*message=*n&&*d?g_strdup_printf("Encrypted container: %s",path):g_strdup("Choose a file name and storage folder to see the full container path.");
  gtk_label_set_text(f->location_preview,message);g_free(message);g_free(path);
}
/* Keep the usual case to one path choice without overwriting a custom
 * destination once the user has edited it. The preview describes both layers. */
static void update_protection_preview(GtkEditable *editable,gpointer data){
  (void)editable;Form*f=data;Field*source=find_field(f,"source"),*relative=find_field(f,"relative");
  const char*path=gtk_editable_get_text(GTK_EDITABLE(source->widget));
  const char*destination=gtk_editable_get_text(GTK_EDITABLE(relative->widget));
  if(editable==GTK_EDITABLE(source->widget)&&(!*destination||!g_strcmp0(destination,f->suggested_relative))){
    char*name=*path?g_path_get_basename(path):g_strdup("");
    if(!strcmp(name,".")||!strcmp(name,"/"))name[0]='\0';
    g_free(f->suggested_relative);f->suggested_relative=g_strdup(name);
    gtk_editable_set_text(GTK_EDITABLE(relative->widget),name);g_free(name);
    destination=gtk_editable_get_text(GTK_EDITABLE(relative->widget));
  }
  if(!f->location_preview)return;
  char*message=*path&&*destination?g_strdup_printf("Inside this vault: %s\nWhile unlocked: protected data appears at %s\nWhile locked: %s shows its separate placeholder.",destination,path,path):g_strdup("Choose a folder or file to see where its protected data will appear.");
  gtk_label_set_text(f->location_preview,message);g_free(message);
}
#include "vault-shortcuts.c"
#include "key-picker.c"

static void update_form_visibility(GObject *object,GParamSpec *pspec,gpointer data){
  (void)object;(void)pspec;Form*form=data;
  const char*type=selected_value(form,"type"),*auth=selected_value(form,"auth");
  const char*trigger=selected_value(form,"trigger"),*open=selected_value(form,"open_on");
  const char*mode=selected_value(form,"vault_mode"),*format=selected_value(form,"format");
  if(!strcmp(trigger,"vault-close")&&!strcmp(mode,"open-files")){
    /* A lock event backs up the selected paths while the vault is locked. */
    Field *field=find_field(form,"vault_mode");
    gtk_drop_down_set_selected(GTK_DROP_DOWN(field->widget),0);
    mode=selected_value(form,"vault_mode");
  }
  Field*existing_field=find_field(form,"use_existing_key");
  gboolean existing=existing_field&&gtk_check_button_get_active(GTK_CHECK_BUTTON(existing_field->widget));
  for(guint i=0;i<form->fields->len;i++){
    Field*f=g_ptr_array_index(form->fields,i);const char*k=f->spec->key;gboolean visible=TRUE;
    if(!strcmp(form->operation,"destination.save")){
      if(!strcmp(k,"endpoint"))visible=!strcmp(type,"s3")||!strcmp(type,"rest");
      else if(!strcmp(k,"region")||!strcmp(k,"bucket")||!strcmp(k,"access_key")||!strcmp(k,"secret_key"))visible=!strcmp(type,"s3");
      else if(!strcmp(k,"host")||!strcmp(k,"port")||!strcmp(k,"user")||!strcmp(k,"host_fingerprint")||g_str_has_prefix(k,"ssh_"))visible=!strcmp(type,"sftp");
      else if(g_str_has_prefix(k,"rest_"))visible=!strcmp(type,"rest");
      if(!strcmp(k,"path")){
        gtk_label_set_text_with_mnemonic(f->name,!strcmp(type,"local")?"_Backup folder":!strcmp(type,"sftp")?"_Server folder":"_Folder prefix (optional)");
        gtk_label_set_text(f->hint,!strcmp(type,"local")?"Choose a folder on a local or mounted removable drive.":!strcmp(type,"sftp")?"Enter the folder on your SSH server where backups will be stored.":"Leave blank to use the selected destination directly, or enter a folder prefix.");
        if(f->picker)gtk_widget_set_visible(f->picker,!strcmp(type,"local"));
      }
    }
    if(*auth){
      if(!strcmp(k,"recipient"))visible=openpgp_auth(auth);
      if(!strcmp(k,"cipher_file"))visible=!strcmp(auth,"text");
      if(!strcmp(k,"password")||!strcmp(k,"_confirm_password"))visible=!openpgp_auth(auth);
    }
    if(!strcmp(form->operation,"vault.create"))visible=vault_create_field_visible(k,auth,existing);
    if(*format&&!strcmp(k,"cipher_file"))visible=!strcmp(format,"text");
    if (!strcmp(k,"token_id")) visible = !strcmp(open,"token");
    if (!strcmp(k,"shortcut")) visible = !strcmp(open,"shortcut");
    if (!strcmp(k,"open_on")) {
      const char *hint = !strcmp(open,"screen-unlock") ? "Only if OctoVault locked this vault when the screen locked." :
                         !strcmp(open,"resume") ? "Only if OctoVault locked this vault for sleep. The prompt waits for an unlocked desktop." :
                         f->spec->hint;
      gtk_label_set_text(f->hint,hint);
    }
    if(*open&&!strcmp(k,"drive_uuid"))visible=!strcmp(open,"drive");
    if(!strcmp(form->operation,"backup.save")){
      if(!strcmp(k,"calendar")||!strcmp(k,"_calendar_expression"))visible=!strcmp(trigger,"calendar");
      if(!strcmp(k,"boot_delay_sec"))visible=!strcmp(trigger,"boot");
      if(!strcmp(k,"idle_sec"))visible=!strcmp(trigger,"idle");
      if(!strcmp(k,"drive_uuid"))visible=!strcmp(trigger,"drive");
      if(!strcmp(k,"vault_id")){
        gboolean on_open=!strcmp(trigger,"vault-open"),on_close=!strcmp(trigger,"vault-close");
        visible=strcmp(mode,"none")!=0||on_open||on_close;
        gtk_label_set_text(f->hint,on_open?"The backup starts when this vault opens and stops if it locks.":
                            on_close?"The backup starts when this vault locks and stops if it reopens.":
                            "Choose the vault to watch.");
      }
      if(!strcmp(k,"sources"))visible=strcmp(mode,"closed-container")!=0;
    }
    if(!strcmp(form->operation,"vault.open")){
      Field *fallback=find_field(form,"_use_passphrase");gboolean enrolled=has_fido(form->original),recovery=fallback&&gtk_check_button_get_active(GTK_CHECK_BUTTON(fallback->widget));
      if(!strcmp(k,"password"))visible=!openpgp_auth(str(form->original,"auth"))&&(!enrolled||recovery);
      if(!strcmp(k,"_fido_pin"))visible=enrolled&&!recovery;
      if(!strcmp(k,"_use_passphrase"))visible=enrolled;
      if(!visible&&(!strcmp(k,"password")||!strcmp(k,"_fido_pin"))&&gtk_widget_get_visible(f->row))
        gtk_editable_set_text(GTK_EDITABLE(f->widget),"");
      if(!strcmp(k,"_unlock_shared")||!strcmp(k,"_unlock_remaining")){
        GString *names=g_string_new(NULL);JsonNode *collection=form->app->collections[0];
        if((!enrolled||recovery)&&!openpgp_auth(str(form->original,"auth"))&&collection&&JSON_NODE_HOLDS_ARRAY(collection)){
          JsonArray *vaults=json_node_get_array(collection);
          for(guint j=0;j<json_array_get_length(vaults);j++){JsonNode *node=json_array_get_element(vaults,j);if(!JSON_NODE_HOLDS_OBJECT(node))continue;JsonObject *record=json_node_get_object(node);if(strcmp(str(record,"id"),str(form->original,"id"))&&strcmp(str(record,"status"),"open")&&!openpgp_auth(str(record,"auth"))&&(!strcmp(k,"_unlock_shared")?same_vault_key(record,form->original):(form->app->pending_unlocks&&g_queue_find_custom(form->app->pending_unlocks,str(record,"id"),(GCompareFunc)g_strcmp0)!=NULL))){if(names->len)g_string_append(names,", ");g_string_append(names,str(record,"name"));}}
        }
        visible=names->len>0;if(visible){char *hint=g_strdup_printf("Also opens: %s. This entry is kept only until this unlock sequence ends.",names->str);gtk_label_set_text(f->hint,hint);g_free(hint);}g_string_free(names,TRUE);
      }
    }
    if(!strcmp(k,"swap_policy")&&!advanced_field(form->operation,k))
      visible=vault_needs_swap_choice(form->original)&&strcmp(str(form->original,"action"),"rollback");
    if(g_str_has_prefix(k,"native_scripts.")){
      const char *state=str(form->original,"exec_hook_state");
      visible=!strcmp(state,"missing")||!strcmp(state,"managed");
    }
    f->context_visible=visible;
    if(advanced_field(form->operation,k)&&form->advanced&&!gtk_check_button_get_active(form->advanced))visible=FALSE;
    gtk_widget_set_visible(f->row,visible);
    if(!strcmp(k,"force")||!strcmp(k,"force_close")){
      gboolean personal=access_authorized(form->app)&&!access_system(form->app);
      gtk_widget_set_sensitive(f->widget,!personal);gtk_widget_set_tooltip_text(f->widget,personal?"Force locking requires management authorization because it can terminate processes.":NULL);
    }
    if(!strcmp(k,"recipient")){
      if(f->detect_key)gtk_widget_set_visible(f->detect_key,!strcmp(auth,"token"));
      if(f->choose_key)gtk_widget_set_visible(f->choose_key,strcmp(auth,"token")!=0);
      gtk_label_set_text_with_mnemonic(f->name,!strcmp(auth,"token")?"Security key _encryption fingerprint":"OpenPGP _encryption key");
    }
  }
  if(form->swap_review){
    const char *policy=selected_value(form,"swap_policy");
    gboolean show=!strcmp(form->operation,"vault.create")?(!strcmp(policy,"ask")||!strcmp(policy,"secure")):
      boolean(form->original,"swap_active")&&(!strcmp(str(form->original,"swap_policy"),"secure")||
      (vault_needs_swap_choice(form->original)&&!strcmp(policy,"secure")));
    gtk_widget_set_visible(form->swap_review,show);
  }
  if(form->guidance)gtk_label_set_text(form->guidance,vault_create_guidance(auth,existing));
  if(form->compact&&form->content&&form->scroll){int minimum=0,natural=0;gtk_widget_measure(form->content,GTK_ORIENTATION_VERTICAL,480,&minimum,&natural,NULL,NULL);gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(form->scroll),MIN(MAX(minimum,natural),500));}
}
static void field_free(gpointer data){Field*f=data;if(f->values)g_ptr_array_unref(f->values);g_free(f);}
static void form_free(gpointer data){
  Form *f=data;
  if(f->guided_backup)backup_setup_form_closed(f->app,f->operation,f->submitted);
  if(f->automatic)f->app->automatic_prompt=FALSE;
  if(!strcmp(f->operation,"vault.open")&&!g_strcmp0(f->app->current_unlock,str(f->original,"id"))){
    g_clear_pointer(&f->app->current_unlock,g_free);g_idle_add(drain_unlocks,f->app);
  }
  g_free(f->operation);json_object_unref(f->base);json_object_unref(f->original);
  g_ptr_array_unref(f->fields);g_free(f->suggested_relative);g_free(f);
}
static char *field_text(Field *f){
  if(GTK_IS_TEXT_VIEW(f->widget)){GtkTextBuffer *b=gtk_text_view_get_buffer(GTK_TEXT_VIEW(f->widget));GtkTextIter start,end;gtk_text_buffer_get_bounds(b,&start,&end);return gtk_text_buffer_get_text(b,&start,&end,FALSE);}
  return g_strdup(gtk_editable_get_text(GTK_EDITABLE(f->widget)));
}
#include "file-picker.c"
#include "folder-launcher.c"

/* Public-key discovery is deliberately unprivileged and read-only. GnuPG's
 * colon protocol is used rather than parsing translated terminal output. */
typedef struct { char *fingerprint, *identity; } GpgKey;
typedef struct {
  GtkWidget *entry, *row;
  GtkWindow *parent;
  GSubprocess *process;
  GCancellable *cancel;
  guint timeout;
  gboolean detect, timed_out;
  char *card_fingerprint;
} GpgLookup;
static void gpg_key_free(gpointer data){GpgKey*k=data;g_free(k->fingerprint);g_free(k->identity);g_free(k);}
static gboolean valid_fingerprint(const char *value){
  gsize length=strlen(value);gboolean nonzero=FALSE;
  if(length!=40&&length!=64)return FALSE;
  for(gsize i=0;i<length;i++){if(!g_ascii_isxdigit(value[i]))return FALSE;if(value[i]!='0')nonzero=TRUE;}
  return nonzero;
}
static char *card_encryption_fingerprint(const char *output){
  char **lines=g_strsplit(output,"\n",-1),*fingerprint=NULL;
  for(guint i=0;lines[i];i++)if(g_str_has_prefix(lines[i],"fpr:")){
    char **parts=g_strsplit(lines[i],":",-1);
    /* OpenPGP slots are signing, encryption, then authentication. */
    if(g_strv_length(parts)>=4&&valid_fingerprint(parts[2]))fingerprint=g_ascii_strup(parts[2],-1);
    g_strfreev(parts);break;
  }
  g_strfreev(lines);return fingerprint;
}
static GPtrArray *parse_encryption_keys(const char *output){
  GPtrArray *keys=g_ptr_array_new_with_free_func(gpg_key_free);char **lines=g_strsplit(output,"\n",-1);
  char *identity=g_strdup("OpenPGP encryption key");gboolean usable=FALSE,primary_usable=TRUE;GpgKey *pending_identity=NULL;
  gint64 now=g_get_real_time()/G_USEC_PER_SEC;
  for(guint i=0;lines[i];i++){
    char **fields=g_strsplit(lines[i],":",-1);guint length=g_strv_length(fields);
    if(length>11&&(!strcmp(fields[0],"pub")||!strcmp(fields[0],"sub"))){
      gboolean primary=!strcmp(fields[0],"pub");
      gboolean available=(!*fields[1]||!strchr("redi",fields[1][0]))&&!strchr(fields[11],'D');
      gint64 expires=*fields[6]?g_ascii_strtoll(fields[6],NULL,10):0;
      if(expires&&expires<=now)available=FALSE;
      if(primary){primary_usable=available;g_free(identity);identity=g_strdup("OpenPGP encryption key");pending_identity=NULL;}
      usable=available&&primary_usable&&(strchr(fields[11],'e')||strchr(fields[11],'E'));
    }else if(length>9&&!strcmp(fields[0],"fpr")){
      if(usable&&valid_fingerprint(fields[9])){
        GpgKey*k=g_new0(GpgKey,1);k->fingerprint=g_ascii_strup(fields[9],-1);k->identity=g_strdup(identity);g_ptr_array_add(keys,k);pending_identity=k;
      }
      usable=FALSE;
    }else if(length>9&&!strcmp(fields[0],"uid")&&(!*fields[1]||!strchr("red",fields[1][0]))){
      g_free(identity);identity=g_utf8_make_valid(fields[9],-1);
      if(pending_identity){g_free(pending_identity->identity);pending_identity->identity=g_strdup(identity);pending_identity=NULL;}
    }
    g_strfreev(fields);
  }
  g_strfreev(lines);g_free(identity);return keys;
}
static void gpg_lookup_free(GpgLookup *lookup){
  if(lookup->timeout)g_source_remove(lookup->timeout);
  gtk_widget_set_sensitive(lookup->row,TRUE);
  g_clear_object(&lookup->process);g_clear_object(&lookup->cancel);g_object_unref(lookup->entry);g_object_unref(lookup->row);g_object_unref(lookup->parent);g_free(lookup->card_fingerprint);g_free(lookup);
}
static void gpg_message(GpgLookup *lookup,const char *message){
  if(gtk_widget_get_visible(GTK_WIDGET(lookup->parent))){GtkAlertDialog*dialog=gtk_alert_dialog_new("%s",message);gtk_alert_dialog_show(dialog,lookup->parent);g_object_unref(dialog);}
}
static gboolean gpg_timeout(gpointer data){GpgLookup*lookup=data;lookup->timeout=0;lookup->timed_out=TRUE;g_subprocess_force_exit(lookup->process);g_cancellable_cancel(lookup->cancel);return G_SOURCE_REMOVE;}
typedef struct { GtkWidget *entry; GtkWindow *window; char *recipient; } GpgChoice;
static void gpg_choice_free(gpointer data,GClosure*closure){(void)closure;GpgChoice*choice=data;g_object_unref(choice->entry);g_free(choice->recipient);g_free(choice);}
static void gpg_choice_clicked(GtkButton*button,gpointer data){(void)button;GpgChoice*choice=data;gtk_editable_set_text(GTK_EDITABLE(choice->entry),choice->recipient);gtk_window_destroy(choice->window);}
static void gpg_choose_result(GpgLookup *lookup,GPtrArray *keys){
  GtkWindow*w=GTK_WINDOW(gtk_window_new());gtk_window_set_title(w,"Choose an OpenPGP recipient");gtk_window_set_transient_for(w,lookup->parent);gtk_window_set_destroy_with_parent(w,TRUE);gtk_window_set_modal(w,TRUE);gtk_window_set_default_size(w,650,500);
  GtkBox*box=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,12));margin(GTK_WIDGET(box),24);append_text(box,"Choose an encryption key","title-2");append_text(box,"These usable public keys are already in your personal GnuPG keyring. Use Detect security key to match a connected hardware token.","dim-label");
  GtkWidget*scroll=gtk_scrolled_window_new();gtk_widget_set_vexpand(scroll,TRUE);GtkBox*list=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,12));gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll),GTK_WIDGET(list));gtk_box_append(box,scroll);
  for(guint i=0;i<keys->len&&i<256;i++){
    GpgKey*key=g_ptr_array_index(keys,i);GtkBox*row=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,6));margin(GTK_WIDGET(row),12);gtk_widget_add_css_class(GTK_WIDGET(row),"card");gtk_box_append(list,GTK_WIDGET(row));append_text(row,key->identity,"heading");GtkWidget*fingerprint=label(key->fingerprint,"monospace");gtk_label_set_selectable(GTK_LABEL(fingerprint),TRUE);gtk_box_append(row,fingerprint);
    GtkWidget*button=gtk_button_new_with_label("Use this key");gtk_widget_set_halign(button,GTK_ALIGN_START);gtk_box_append(row,button);GpgChoice*choice=g_new0(GpgChoice,1);choice->entry=g_object_ref(lookup->entry);choice->window=w;choice->recipient=g_strdup(key->fingerprint);g_signal_connect_data(button,"clicked",G_CALLBACK(gpg_choice_clicked),choice,gpg_choice_free,0);
  }
  if(keys->len>256)append_text(box,"Only the first 256 keys are displayed. You can enter any full fingerprint directly in the recipient field.","dim-label");
  GtkWidget*close=gtk_button_new_with_label("Cancel");gtk_widget_set_halign(close,GTK_ALIGN_END);g_signal_connect(close,"clicked",G_CALLBACK(close_window),w);gtk_box_append(box,close);gtk_window_set_child(w,GTK_WIDGET(box));gtk_window_present(w);
}
static void gpg_lookup_launch(GpgLookup *lookup,gboolean card);
static void gpg_lookup_finished(GObject *source,GAsyncResult *result,gpointer data){
  GpgLookup*lookup=data;char*output=NULL;GError*error=NULL;
  gboolean completed=g_subprocess_communicate_utf8_finish(G_SUBPROCESS(source),result,&output,NULL,&error);
  if(lookup->timeout){g_source_remove(lookup->timeout);lookup->timeout=0;}
  if(!gtk_widget_get_visible(GTK_WIDGET(lookup->parent))){g_free(output);g_clear_error(&error);gpg_lookup_free(lookup);return;}
  if(!completed||!g_subprocess_get_successful(G_SUBPROCESS(source))||!output||strlen(output)>1048576){
    gpg_message(lookup,lookup->timed_out?"The security key or GnuPG keyring did not respond within 12 seconds. Check the connection and try again.":lookup->detect&&!lookup->card_fingerprint?"No usable OpenPGP security key was found. Connect a key with an existing OpenPGP encryption key and check that its OpenPGP application is enabled.":"The public key could not be read. Import the matching public key into your personal GnuPG keyring, then try again. This action does not initialize or reset a security key.");
    g_free(output);g_clear_error(&error);gpg_lookup_free(lookup);return;
  }
  if(lookup->detect&&!lookup->card_fingerprint){
    lookup->card_fingerprint=card_encryption_fingerprint(output);g_free(output);
    if(!lookup->card_fingerprint){gpg_message(lookup,"The connected OpenPGP card has no encryption key in its encryption slot. Set up or restore its OpenPGP encryption key using your security-key management software, then detect it again. OctoVault will not modify or reset the card.");gpg_lookup_free(lookup);return;}
    gpg_lookup_launch(lookup,FALSE);return;
  }
  GPtrArray*keys=parse_encryption_keys(output);g_free(output);
  if(lookup->detect){
    gboolean matched=FALSE;for(guint i=0;i<keys->len;i++){GpgKey*key=g_ptr_array_index(keys,i);if(!strcmp(key->fingerprint,lookup->card_fingerprint)){matched=TRUE;break;}}
    if(matched){char*recipient=g_strconcat(lookup->card_fingerprint,"!",NULL);gtk_editable_set_text(GTK_EDITABLE(lookup->entry),recipient);g_free(recipient);gpg_message(lookup,"Security key selected. When you create the vault, OctoVault will verify that this key can unlock it before allocating files. Respond to GnuPG's PIN or touch prompt when requested.");}
    else gpg_message(lookup,"The security key is connected, but its matching usable public encryption key is missing from your GnuPG keyring. Import that public key into your account, then detect the security key again. No private key needs to be exported from the device.");
  }else if(keys->len)gpg_choose_result(lookup,keys);
  else gpg_message(lookup,"No usable public encryption keys are available in your GnuPG keyring. Import your public key using your OpenPGP key manager, then choose it here. Revoked, expired and disabled keys are excluded.");
  g_ptr_array_unref(keys);gpg_lookup_free(lookup);
}
static void gpg_lookup_launch(GpgLookup *lookup,gboolean card){
  g_clear_object(&lookup->process);g_clear_object(&lookup->cancel);lookup->cancel=g_cancellable_new();GError*error=NULL;
  const char *card_args[]={"/usr/bin/gpg","--no-options","--batch","--no-tty","--with-colons","--card-status",NULL};
  const char *list_args[]={"/usr/bin/gpg","--no-options","--batch","--no-tty","--with-colons","--with-fingerprint","--with-subkey-fingerprint","--list-keys",lookup->card_fingerprint,NULL};
  lookup->process=g_subprocess_newv(card?card_args:list_args,G_SUBPROCESS_FLAGS_STDOUT_PIPE|G_SUBPROCESS_FLAGS_STDERR_SILENCE,&error);
  if(!lookup->process){gpg_message(lookup,"GnuPG could not start. Install the OctoVault package dependencies and try again.");g_clear_error(&error);gpg_lookup_free(lookup);return;}
  lookup->timeout=g_timeout_add_seconds(12,gpg_timeout,lookup);g_subprocess_communicate_utf8_async(lookup->process,NULL,lookup->cancel,gpg_lookup_finished,lookup);
}
static void choose_gpg(GtkButton*button,gpointer data){
  Field*field=data;GpgLookup*lookup=g_new0(GpgLookup,1);lookup->entry=g_object_ref(field->widget);lookup->row=g_object_ref(field->row);lookup->parent=g_object_ref(GTK_WINDOW(gtk_widget_get_root(GTK_WIDGET(button))));lookup->detect=GPOINTER_TO_INT(g_object_get_data(G_OBJECT(button),"detect-token"));gtk_widget_set_sensitive(field->row,FALSE);gpg_lookup_launch(lookup,lookup->detect);
}
typedef struct { GtkWidget *entry; GtkWindow *window; char *uuid; } DriveChoice;
static void drive_choice_free(gpointer data,GClosure*closure){(void)closure;DriveChoice*choice=data;g_object_unref(choice->entry);g_free(choice->uuid);g_free(choice);}
static void drive_choice_clicked(GtkButton*button,gpointer data){(void)button;DriveChoice*choice=data;gtk_editable_set_text(GTK_EDITABLE(choice->entry),choice->uuid);gtk_window_destroy(choice->window);}
static void choose_drive(GtkButton*button,gpointer data){
  Field*field=data;GtkWindow*parent=GTK_WINDOW(gtk_widget_get_root(GTK_WIDGET(button)));
  GtkWindow*window=GTK_WINDOW(gtk_window_new());gtk_window_set_title(window,"Choose a drive");gtk_window_set_transient_for(window,parent);gtk_window_set_destroy_with_parent(window,TRUE);gtk_window_set_modal(window,TRUE);gtk_window_set_default_size(window,620,480);
  GtkBox*box=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,14));margin(GTK_WIDGET(box),24);append_text(box,"Choose a mounted drive","title-2");append_text(box,"OctoVault remembers the filesystem's stable identity, so the drive can be recognized when it mounts again.","dim-label");
  GtkWidget*scroll=gtk_scrolled_window_new();gtk_widget_set_vexpand(scroll,TRUE);gtk_box_append(box,scroll);GtkBox*list=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,12));gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll),GTK_WIDGET(list));
  /* GVolumeMonitor supplies the desktop's current local mount inventory. No
   * root helper, network request, mounting or filesystem scanning is done. */
  GVolumeMonitor*monitor=g_volume_monitor_get();GList*mounts=g_volume_monitor_get_mounts(monitor);guint count=0;
  for(GList*item=mounts;item;item=item->next){
    GMount*mount=G_MOUNT(item->data);GFile*root=g_mount_get_root(mount);char*path=g_file_get_path(root);char*uuid=g_mount_get_uuid(mount);
    if(!uuid||!*uuid){GVolume*volume=g_mount_get_volume(mount);g_free(uuid);uuid=volume?g_volume_get_uuid(volume):NULL;g_clear_object(&volume);}
    if(path&&uuid&&*uuid){
      char*name=g_mount_get_name(mount);GtkBox*row=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,6));margin(GTK_WIDGET(row),12);gtk_widget_add_css_class(GTK_WIDGET(row),"card");gtk_box_append(list,GTK_WIDGET(row));append_text(row,name,"heading");append_text(row,path,NULL);append_text(row,uuid,"dim-label");
      GtkWidget*use=gtk_button_new_with_label("Use this drive");gtk_widget_set_halign(use,GTK_ALIGN_START);gtk_box_append(row,use);DriveChoice*choice=g_new0(DriveChoice,1);choice->entry=g_object_ref(field->widget);choice->window=window;choice->uuid=g_strdup(uuid);g_signal_connect_data(use,"clicked",G_CALLBACK(drive_choice_clicked),choice,drive_choice_free,0);g_free(name);count++;
    }
    g_free(path);g_free(uuid);g_object_unref(root);
  }
  g_list_free_full(mounts,g_object_unref);g_object_unref(monitor);
  if(!count)append_text(list,"No mounted local drives with a filesystem UUID are available. Connect and mount your drive in Files, then reopen this chooser. You can also enter a known filesystem UUID directly.",NULL);
  GtkWidget*close=gtk_button_new_with_label("Cancel");gtk_widget_set_halign(close,GTK_ALIGN_END);gtk_box_append(box,close);g_signal_connect(close,"clicked",G_CALLBACK(close_window),window);gtk_window_set_child(window,GTK_WIDGET(box));gtk_window_present(window);
}
static char *choice_label(const char *s){
  if(!strcmp(s,"ask"))return g_strdup("Ask at the first unlock with active swap");
  if(!strcmp(s,"secure"))return g_strdup("Require verified secure swap");
  if(!strcmp(s,"ignore"))return g_strdup("Keep swap enabled (Tomb -f)");
  if(!strcmp(s,"disable"))return g_strdup("Disable system swap and leave it off");
  if(!strcmp(s,"resume"))return g_strdup("Resume protection and verify files");
  if(!strcmp(s,"rollback"))return g_strdup("Restore the original location");
  if(!strcmp(s,"key"))return g_strdup("Passphrase (encrypted key file)");
  if(!strcmp(s,"gpg"))return g_strdup("Software OpenPGP key");
  if(!strcmp(s,"image"))return g_strdup("Key hidden in an image");
  if(!strcmp(s,"text"))return g_strdup("Key hidden in text");
  if(!strcmp(s,"s3"))return g_strdup("S3-compatible object storage");
  if(!strcmp(s,"sftp"))return g_strdup("SSH / SFTP server");
  if(!strcmp(s,"rest"))return g_strdup("REST backup server");
  if(!strcmp(s,"local"))return g_strdup("Local or removable drive");
  if(!strcmp(s,"login"))return g_strdup("After desktop login");
  if(!strcmp(s,"boot"))return g_strdup("After computer startup");
  if(!strcmp(s,"calendar"))return g_strdup("Calendar schedule");
  if(!strcmp(s,"daily"))return g_strdup("Every day");
  if(!strcmp(s,"hourly"))return g_strdup("Every hour");
  if(!strcmp(s,"weekly"))return g_strdup("Every week");
  if(!strcmp(s,"monthly"))return g_strdup("Every month");
  if(!strcmp(s,"manual"))return g_strdup("Only when I choose");
  if(!strcmp(s,"idle"))return g_strdup("When the computer is idle");
  if(!strcmp(s,"drive"))return g_strdup("When the selected drive appears");
  if(!strcmp(s,"token"))return g_strdup("When the security key appears");
  for (guint i = 0; i < G_N_ELEMENTS(close_applications); i++)
    if (!strcmp(s, close_applications[i].id)) return g_strdup(close_applications[i].name);
  if(!strcmp(s,"screen-lock"))return g_strdup("Screen locks");
  if(!strcmp(s,"sleep"))return g_strdup("Suspend or hibernate");
  if(!strcmp(s,"shutdown"))return g_strdup("Computer shuts down");
  if(!strcmp(s,"logout"))return g_strdup("Desktop session ends");
  if(!strcmp(s,"vault-open"))return g_strdup("After the linked vault opens");
  if(!strcmp(s,"vault-close"))return g_strdup("After the linked vault locks");
  if(!strcmp(s,"open-files"))return g_strdup("Selected files while the vault is open");
  if(!strcmp(s,"closed-container"))return g_strdup("Closed encrypted container");
  return humanize(s);
}
static char *field_choice_label(const Spec *spec, const char *option){
  if(!strcmp(spec->key,"open_on")){
    if(!strcmp(option,"resume"))return g_strdup("After waking from sleep");
    if(!strcmp(option,"screen-unlock"))return g_strdup("After screen unlock");
    if(!strcmp(option,"shortcut"))return g_strdup("When I press a keyboard shortcut");
    if(!strcmp(option,"token"))return g_strdup("When the selected security key appears");
  }
  if(!strcmp(spec->key,"fido2_method"))
    return g_strdup(!strcmp(option,"tomb-key")?"Independent Tomb key (recommended)":"Encrypted passphrase");
  if(!strcmp(spec->key,"vault_mode")&&!strcmp(option,"none"))return g_strdup("Selected files");
  if(!strcmp(spec->key,"auth")&&!strcmp(option,"token"))return g_strdup("OpenPGP security key");
  return choice_label(option);
}
static void size_changed(GtkSpinButton*spin,gpointer data){
  long double requested=(long double)gtk_spin_button_get_value(spin)*1000000000.0L/1048576.0L;
  guint64 mib=(guint64)requested;if((long double)mib<requested)mib++;
  char*text=g_strdup_printf("Allocated container: %.6f GB (%" G_GUINT64_FORMAT " MiB). Filesystem overhead reduces usable space.",(double)mib*1048576.0/1000000000.0,mib);
  gtk_label_set_text(GTK_LABEL(data),text);g_free(text);
}
static void form_entry_activated(GtkWidget *entry,gpointer data){
  (void)entry;Form *form=data;if(form->submit&&gtk_widget_is_sensitive(form->submit))g_signal_emit_by_name(form->submit,"clicked");
}
static Field *create_field(Form*form,const Spec*spec,JsonObject*record){
  Field*f=g_new0(Field,1);f->spec=spec;JsonNode*existing=lookup(record,spec->key);char *initial=existing?node_text(existing):g_strdup(spec->options?spec->options:"");
  if(!strcmp(spec->key,"filename")&&!strcmp(form->operation,"vault.rename")&&*str(record,"file")){g_free(initial);initial=g_path_get_basename(str(record,"file"));}
  if(g_str_has_prefix(spec->key,"native_scripts.")&&!*initial){
    const char *old_key=!strcmp(spec->key,"native_scripts.open")?"hooks.open":"hooks.close";
    JsonNode *old_path=lookup(record,old_key);
    if(old_path&&JSON_NODE_HOLDS_VALUE(old_path)&&json_node_get_value_type(old_path)==G_TYPE_STRING){g_free(initial);initial=node_text(old_path);}
  }
  if(!strcmp(spec->key,"auth")&&!strcmp(initial,"gpg")&&boolean(record,"require_token")){g_free(initial);initial=g_strdup("token");}
  GtkBox*row=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,5));f->row=GTK_WIDGET(row);
  GtkWidget*name=gtk_label_new_with_mnemonic(spec->label);f->name=GTK_LABEL(name);gtk_label_set_xalign(GTK_LABEL(name),0);gtk_label_set_wrap(f->name,TRUE);gtk_widget_add_css_class(name,"heading");gtk_box_append(row,name);
  const char *kind=spec->kind;
  if(!strcmp(kind,"boolean")){f->widget=gtk_check_button_new_with_mnemonic(spec->label);gtk_widget_set_visible(name,FALSE);gtk_check_button_set_active(GTK_CHECK_BUTTON(f->widget),existing?json_node_get_boolean(existing):spec->options&&!strcmp(spec->options,"true"));gtk_box_append(row,f->widget);}
  else if(!strcmp(kind,"flags")){
    /* Keep each choice a direct child in the same order as its saved value. */
    f->widget=gtk_grid_new();
    gtk_grid_set_column_homogeneous(GTK_GRID(f->widget),TRUE);
    gtk_grid_set_column_spacing(GTK_GRID(f->widget),12);
    gtk_grid_set_row_spacing(GTK_GRID(f->widget),4);
    f->values=g_ptr_array_new_with_free_func(g_free);
    g_auto(GStrv) options=g_strsplit(spec->options,"|",-1);
    for(guint i=0;options[i];i++){
      g_autofree char *text=choice_label(options[i]);
      GtkWidget *button=gtk_check_button_new_with_label(text);
      gtk_check_button_set_active(GTK_CHECK_BUTTON(button),existing?string_array_has(existing,options[i]):!strcmp(options[i],"shutdown"));
      gtk_grid_attach(GTK_GRID(f->widget),button,i%2,i/2,1,1);
      g_ptr_array_add(f->values,g_strdup(options[i]));
    }
    gtk_box_append(row,f->widget);
  }else if(!strcmp(kind,"key-picker")){
    GtkStringList *model=gtk_string_list_new(NULL);
    f->values=g_ptr_array_new_with_free_func(g_free);
    gtk_string_list_append(model,"Select a security key…");
    g_ptr_array_add(f->values,g_strdup(""));
    if(*initial){
      g_autofree char *saved=g_strdup_printf("Saved %s …%s",g_str_has_prefix(initial,"pgp-")?"OpenPGP card":"USB key",
                                             initial+(strlen(initial)>8?strlen(initial)-8:0));
      gtk_string_list_append(model,saved);
      g_ptr_array_add(f->values,g_strdup(initial));
    }
    f->widget=gtk_drop_down_new(G_LIST_MODEL(model),NULL);
    gtk_drop_down_set_selected(GTK_DROP_DOWN(f->widget),*initial?1:0);
    gtk_box_append(row,f->widget);
    f->picker=gtk_button_new_with_label("Detect connected keys…");
    gtk_widget_set_halign(f->picker,GTK_ALIGN_START);
    g_signal_connect(f->picker,"clicked",G_CALLBACK(detect_keys),form);
    gtk_box_append(row,f->picker);
  }else if(!strcmp(kind,"shortcut")){
    f->widget=gtk_button_new();
    show_shortcut(f->widget,initial);
    g_signal_connect(f->widget,"clicked",G_CALLBACK(record_shortcut),form);
    gtk_box_append(row,f->widget);
  }else if(!strcmp(kind,"choice")||!strcmp(kind,"schedule")||!strcmp(kind,"reference")){
    GtkStringList*model=gtk_string_list_new(NULL);f->values=g_ptr_array_new_with_free_func(g_free);guint selected=0;
    if(!strcmp(kind,"reference")){
      gtk_string_list_append(model,spec->required?"Select…":"None");g_ptr_array_add(f->values,g_strdup(""));
      guint index=(guint)atoi(spec->options);JsonNode*n=form->app->collections[index];
      if(n&&JSON_NODE_HOLDS_ARRAY(n)){JsonArray*a=json_node_get_array(n);for(guint i=0;i<json_array_get_length(a);i++){JsonNode*item=json_array_get_element(a,i);if(!JSON_NODE_HOLDS_OBJECT(item))continue;JsonObject*o=json_node_get_object(item);gtk_string_list_append(model,str(o,"name"));g_ptr_array_add(f->values,g_strdup(str(o,"id")));if(existing&&!strcmp(initial,str(o,"id")))selected=f->values->len-1;}}
    }else{gboolean matched=FALSE;char**options=g_strsplit(spec->options,"|",-1);for(guint i=0;options[i];i++){char*t=field_choice_label(spec,options[i]);gtk_string_list_append(model,t);g_free(t);g_ptr_array_add(f->values,g_strdup(options[i]));if(existing&&!strcmp(initial,options[i])){selected=i;matched=TRUE;}}g_strfreev(options);if(!strcmp(kind,"schedule")&&existing&&*initial&&!matched){char*t=g_strdup_printf("Custom: %s",initial);gtk_string_list_append(model,t);g_free(t);g_ptr_array_add(f->values,g_strdup(initial));selected=f->values->len-1;}}
    f->widget=gtk_drop_down_new(G_LIST_MODEL(model),NULL);gtk_drop_down_set_selected(GTK_DROP_DOWN(f->widget),selected);gtk_box_append(row,f->widget);
  }else if(!strcmp(kind,"number")||!strcmp(kind,"integer")){
    f->widget=gtk_spin_button_new_with_range(!strcmp(kind,"number")?0.001:0,100000000, !strcmp(kind,"number")?0.1:1);gtk_spin_button_set_digits(GTK_SPIN_BUTTON(f->widget),!strcmp(kind,"number")?3:0);gtk_spin_button_set_value(GTK_SPIN_BUTTON(f->widget),g_ascii_strtod(initial,NULL));gtk_box_append(row,f->widget);
  }else if(!strcmp(kind,"lines")||!strcmp(kind,"paths")||!strcmp(kind,"secret-file")){
    f->widget=gtk_text_view_new();gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(f->widget),GTK_WRAP_WORD_CHAR);gtk_text_view_set_monospace(GTK_TEXT_VIEW(f->widget),TRUE);gtk_widget_set_size_request(f->widget,-1,90);
    if(existing)gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(f->widget)),initial,-1);
    GtkWidget*scroll=gtk_scrolled_window_new();gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(scroll),90);gtk_scrolled_window_set_max_content_height(GTK_SCROLLED_WINDOW(scroll),160);gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll),f->widget);gtk_widget_add_css_class(scroll,"frame");gtk_box_append(row,scroll);
    if(!strcmp(kind,"secret-file")){
      GtkWidget *button=gtk_button_new_with_label("Load private key…");
      gtk_widget_set_tooltip_text(button,"Load private key…");
      ui_button_icon(button,"document-open-symbolic");
      gtk_widget_set_halign(button,GTK_ALIGN_START);
      gtk_box_append(row,button);
      g_signal_connect(button,"clicked",G_CALLBACK(choose_file),f);
    }
    if(!strcmp(kind,"paths")){
      GtkBox *buttons=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8));
      gtk_box_append(row,GTK_WIDGET(buttons));
      GtkWidget *files=gtk_button_new_with_label("Add files…");
      gtk_widget_set_tooltip_text(files,"Add files…");
      ui_button_icon(files,"document-new-symbolic");
      gtk_box_append(buttons,files);
      g_signal_connect(files,"clicked",G_CALLBACK(choose_file),f);
      GtkWidget *folders=gtk_button_new_with_label("Add folders…");
      gtk_widget_set_tooltip_text(folders,"Add folders…");
      ui_button_icon(folders,"folder-new-symbolic");
      g_object_set_data(G_OBJECT(folders),"choose-folder",GINT_TO_POINTER(1));
      gtk_box_append(buttons,folders);
      g_signal_connect(folders,"clicked",G_CALLBACK(choose_file),f);
    }
  }else{
    f->widget=!strcmp(kind,"password")?gtk_password_entry_new():gtk_entry_new();
    if(!strcmp(kind,"password")){gtk_password_entry_set_show_peek_icon(GTK_PASSWORD_ENTRY(f->widget),TRUE);g_object_set(f->widget,"activates-default",FALSE,NULL);}
    else {gtk_entry_set_activates_default(GTK_ENTRY(f->widget),FALSE);gtk_editable_set_text(GTK_EDITABLE(f->widget),!existing&&!strcmp(spec->key,"directory")?g_get_home_dir():initial);}
    g_signal_connect(f->widget,"activate",G_CALLBACK(form_entry_activated),form);
    GtkBox*line=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8));gtk_widget_set_hexpand(f->widget,TRUE);gtk_box_append(line,f->widget);gtk_box_append(row,GTK_WIDGET(line));
    if(!strcmp(spec->key,"recipient")){
      GtkBox*controls=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8));gtk_box_append(row,GTK_WIDGET(controls));
      GtkWidget*detect=gtk_button_new_with_label("Detect security key");f->detect_key=detect;g_object_set_data(G_OBJECT(detect),"detect-token",GINT_TO_POINTER(1));g_signal_connect(detect,"clicked",G_CALLBACK(choose_gpg),f);gtk_box_append(controls,detect);
      GtkWidget*choose=gtk_button_new_with_label("Choose OpenPGP recipient…");f->choose_key=choose;g_signal_connect(choose,"clicked",G_CALLBACK(choose_gpg),f);gtk_box_append(controls,choose);
      ui_button_icon(detect,"dialog-password-symbolic");
      ui_button_icon(choose,"avatar-default-symbolic");
    }
    if(!strcmp(spec->key,"drive_uuid")){GtkWidget*choose=gtk_button_new_with_label("Choose drive…");ui_button_icon(choose,"drive-harddisk-symbolic");g_signal_connect(choose,"clicked",G_CALLBACK(choose_drive),f);gtk_box_append(row,choose);}
    if(!strcmp(kind,"destination-path")){GtkWidget*b=gtk_button_new_from_icon_name("folder-open-symbolic");f->picker=b;gtk_widget_set_tooltip_text(b,"Choose a backup folder");gtk_accessible_update_property(GTK_ACCESSIBLE(b),GTK_ACCESSIBLE_PROPERTY_LABEL,"Choose a backup folder",-1);g_object_set_data(G_OBJECT(b),"choose-folder",GINT_TO_POINTER(1));gtk_box_append(line,b);g_signal_connect(b,"clicked",G_CALLBACK(choose_file),f);}
    if(!strcmp(kind,"file")||!strcmp(kind,"folder")||!strcmp(kind,"path")||!strcmp(kind,"save")){
      const char *description=!strcmp(kind,"folder")?"Choose a folder":"Choose a file";
      /* Adwaita uses the same open-folder glyph for document-open and folder-open. */
      const char *icon=!strcmp(kind,"folder")?"folder-open-symbolic":
                       !strcmp(kind,"save")?"document-save-as-symbolic":"text-x-generic-symbolic";
      GtkWidget *b=gtk_button_new_from_icon_name(icon);
      gtk_widget_set_tooltip_text(b,description);
      gtk_accessible_update_property(GTK_ACCESSIBLE(b),GTK_ACCESSIBLE_PROPERTY_LABEL,description,-1);
      gtk_box_append(line,b);
      g_signal_connect(b,"clicked",G_CALLBACK(choose_file),f);
      if(!strcmp(kind,"path")){
        b=gtk_button_new_from_icon_name("folder-open-symbolic");
        gtk_widget_set_tooltip_text(b,"Choose a folder");
        gtk_accessible_update_property(GTK_ACCESSIBLE(b),GTK_ACCESSIBLE_PROPERTY_LABEL,"Choose a folder",-1);
        g_object_set_data(G_OBJECT(b),"choose-folder",GINT_TO_POINTER(1));
        gtk_box_append(line,b);
        g_signal_connect(b,"clicked",G_CALLBACK(choose_file),f);
      }
    }
  }
  gtk_label_set_mnemonic_widget(GTK_LABEL(name),f->widget);
  char*accessible=g_strdup(spec->label);for(char*p=accessible;*p;p++)if(*p=='_')memmove(p,p+1,strlen(p));
  gtk_accessible_update_property(GTK_ACCESSIBLE(f->widget),GTK_ACCESSIBLE_PROPERTY_LABEL,accessible,-1);g_free(accessible);
  if(spec->hint){f->hint=GTK_LABEL(label(spec->hint,"dim-label"));gtk_widget_add_css_class(GTK_WIDGET(f->hint),"caption");gtk_box_append(row,GTK_WIDGET(f->hint));}
  if(!strcmp(spec->key,"size_gb")){GtkWidget*actual=label("","dim-label");gtk_box_append(row,actual);g_signal_connect(f->widget,"value-changed",G_CALLBACK(size_changed),actual);size_changed(GTK_SPIN_BUTTON(f->widget),actual);}
  g_free(initial);g_ptr_array_add(form->fields,f);return f;
}
static const char *vault_filename_error(const char *name){
  if(!*name)return "Give your vault a name.";
  if(!strcmp(name,".")||!strcmp(name,"..")||strchr(name,'/'))return "Use a vault name without folder separators.";
  for(const char*p=name;*p;p++)if(g_ascii_iscntrl(*p))return "The vault name cannot contain control characters.";
  if(g_utf8_strlen(name,-1)>200)return "Use a vault name of up to 200 characters.";
  return NULL;
}
static const char *vault_creation_error(JsonObject *params){
  const char*directory=str(params,"directory"),*auth=str(params,"auth");
  const char*error=vault_filename_error(str(params,"name"));
  if(error)return error;
  if(!*directory||!g_path_is_absolute(directory))return "Choose a storage folder for the encrypted vault file.";
  if(!g_file_test(directory,G_FILE_TEST_IS_DIR))return "The selected folder is unavailable. Choose an existing folder or connect its drive.";
  double size=decimal_size(params);
  if(!isfinite(size)||size<=0)return "Choose a vault size greater than zero.";
  if(size*1000000000.0/1048576.0<=9||size*1000000000.0/1048576.0>2147483647.0)return "Choose a vault size of at least 0.010 GB and within the supported capacity.";
  if(boolean(params,"use_existing_key")){
    if(!*str(params,"key_file"))return "Choose your existing encrypted key or carrier.";
    if(!g_file_test(str(params,"key_file"),G_FILE_TEST_IS_REGULAR))return "The selected key or carrier is unavailable. Choose an existing file.";
  }else{
    if(!strcmp(auth,"image")&&(!*str(params,"image_source")||!g_file_test(str(params,"image_source"),G_FILE_TEST_IS_REGULAR)))return "Choose an existing JPEG or BMP image to carry your new key.";
    if(openpgp_auth(auth)&&!*str(params,"recipient"))return boolean(params,"require_token")?"Connect your YubiKey and choose Detect security key.":"Choose the OpenPGP encryption key that will protect this vault.";
  }
  if(!openpgp_auth(auth)&&!*str(params,"password"))return "Enter the passphrase that protects your vault key.";
  return NULL;
}
static const char *destination_setup_error(JsonObject*params,JsonObject*original){
  const char*type=str(params,"type");gboolean existing=*str(original,"id")&&!strcmp(type,str(original,"type"));
  if(!strcmp(type,"local")&&!g_path_is_absolute(str(params,"path")))return "Choose a backup folder on your computer or a mounted drive.";
  if((!strcmp(type,"s3")||!strcmp(type,"rest"))&&!*str(params,"endpoint"))return "Enter the HTTPS address supplied by your storage provider.";
  if(!strcmp(type,"s3")){
    if(!*str(params,"bucket"))return "Enter your S3 bucket name.";
    if(!existing&&(!*str(params,"access_key")||!*str(params,"secret_key")))return "Enter both the access key ID and secret access key for your S3 storage.";
  }
  if(!strcmp(type,"sftp")){
    if(!*str(params,"host"))return "Enter your SSH server's hostname or IP address.";
    if(!*str(params,"user"))return "Enter the username used to connect to your SSH server.";
    if(!*str(params,"path"))return "Enter the server folder that will hold your backups.";
    if(!*str(params,"host_fingerprint"))return "Enter the server's verified SHA256 host-key fingerprint. Ask your server administrator for it.";
    if(!existing&&!*str(params,"ssh_private_key"))return "Load or paste the SSH private key used for this server.";
  }
  return NULL;
}
static JsonObject *form_parameters(Form*f,gboolean*accepted){
  JsonObject*params=copy_object(f->base);gboolean valid=TRUE;
  gboolean backup_plan=!strcmp(f->operation,"backup.save");
  for(guint i=0;i<f->fields->len;i++){
    Field*field=g_ptr_array_index(f->fields,i);const Spec*s=field->spec;JsonNode*n=json_node_new(JSON_NODE_VALUE);
    if(s->key[0]=='_'){json_node_free(n);continue;}
    if(g_str_has_prefix(s->key,"native_scripts.")){
      if(!gtk_widget_get_visible(field->row)){json_node_free(n);continue;}
      const char *event=s->key+strlen("native_scripts.");
      JsonNode *original=lookup(f->original,s->key);
      const char *saved=original&&JSON_NODE_HOLDS_VALUE(original)?json_node_get_string(original):"";
      char *value=field_text(field);
      JsonNode *legacy=lookup(f->original,!strcmp(event,"open")?"hooks.open":"hooks.close");
      gboolean migrate=!*saved&&legacy&&JSON_NODE_HOLDS_VALUE(legacy)&&json_node_get_value_type(legacy)==G_TYPE_STRING&&*json_node_get_string(legacy);
      if(migrate||g_strcmp0(value,saved)){
        json_node_set_string(n,value);set_nested(params,s->key,n);
      }else json_node_free(n);
      g_free(value);continue;
    }
    /* Keep edited automation choices when the section is folded. An option
     * made inapplicable by its parent control still follows the rules below. */
    gboolean keep_choice = backup_plan || (g_str_has_prefix(f->operation,"vault.") && vault_automation_field(s->key));
    if(!gtk_widget_get_visible(field->row)&&!(keep_choice&&field->context_visible)){
      json_node_free(n);
      if (backup_plan&&!strcmp(s->key,"vault_id"))
        json_object_set_string_member(params,"vault_id","");
      else if(field->context_visible&&advanced_field(f->operation,s->key))set_nested(params,s->key,hidden_advanced_value(f,s));
      continue;
    }
    if(!strcmp(s->kind,"boolean")){
      gboolean checked=gtk_check_button_get_active(GTK_CHECK_BUTTON(field->widget));
      if(s->required&&!checked){
        gtk_label_set_text(f->error,"Confirm the system-wide change before continuing.");
        gtk_widget_grab_focus(field->widget);valid=FALSE;json_node_free(n);break;
      }
      json_node_set_boolean(n,checked);
    }
    else if(!strcmp(s->kind,"number")){
      double value=gtk_spin_button_get_value(GTK_SPIN_BUTTON(field->widget));
      if(!strcmp(s->key,"size_gb"))set_decimal_size(n,value);else json_node_set_double(n,value);
    }
    else if(!strcmp(s->kind,"integer"))json_node_set_int(n,(gint64)gtk_spin_button_get_value(GTK_SPIN_BUTTON(field->widget)));
    else if(!strcmp(s->kind,"flags")){
      JsonArray*a=json_array_new();guint j=0;for(GtkWidget*w=gtk_widget_get_first_child(field->widget);w;w=gtk_widget_get_next_sibling(w),j++)if(gtk_check_button_get_active(GTK_CHECK_BUTTON(w)))json_array_add_string_element(a,g_ptr_array_index(field->values,j));json_node_free(n);n=json_node_new(JSON_NODE_ARRAY);json_node_take_array(n,a);
    }else{
      char*value=NULL;
      if(GTK_IS_DROP_DOWN(field->widget)){guint selected=gtk_drop_down_get_selected(GTK_DROP_DOWN(field->widget));value=g_strdup(selected<field->values->len?g_ptr_array_index(field->values,selected):"");}
      else if(!strcmp(s->kind,"shortcut"))value=g_strdup(g_object_get_data(G_OBJECT(field->widget),"binding"));
      else value=field_text(field);
      if(!*value&&!strcmp(s->key,"mountpoint")){g_free(value);json_node_free(n);continue;}
      if(s->required&&!*value){char*caption=g_strdup(s->label);for(char*p=caption;*p;p++)if(*p=='_')memmove(p,p+1,strlen(p));char*msg=g_strdup_printf("Please complete %s.",caption);gtk_label_set_text(f->error,msg);g_free(msg);g_free(caption);gtk_widget_grab_focus(field->widget);valid=FALSE;wipe(value);g_free(value);json_node_free(n);break;}
      if(!strcmp(s->kind,"lines")||!strcmp(s->kind,"paths")){
        JsonArray*a=json_array_new();char**lines=g_strsplit(value,"\n",-1);for(guint j=0;lines[j];j++){if(*lines[j])json_array_add_string_element(a,lines[j]);}g_strfreev(lines);json_node_free(n);n=json_node_new(JSON_NODE_ARRAY);json_node_take_array(n,a);
      }else json_node_set_string(n,value);
      wipe(value);g_free(value);
    }
    set_nested(params,s->key,n);
  }
  if(valid&&!strcmp(str(params,"open_on"),"shortcut")){
    const char *problem=shortcut_error(str(f->original,"id"),str(params,"shortcut"));
    if(problem){gtk_label_set_text(f->error,problem);valid=FALSE;}
  }
  if(valid){
    Field*custom_schedule=find_field(f,"_calendar_expression");
    if(custom_schedule&&custom_schedule->context_visible){char*value=field_text(custom_schedule);if(*value)json_object_set_string_member(params,"calendar",value);g_free(value);}
    for(guint i=0;i<f->fields->len;i++){
      Field*field=g_ptr_array_index(f->fields,i);
      if(!strcmp(field->spec->key,"_confirm_password")&&gtk_widget_get_visible(field->row)){
        char*confirmation=field_text(field);
        if(strcmp(confirmation,str(params,"password"))){gtk_label_set_text(f->error,"The password confirmation does not match.");gtk_widget_grab_focus(field->widget);valid=FALSE;}
        wipe(confirmation);g_free(confirmation);
      }
    }
    if(!strcmp(f->operation,"backup.save")&&(!strcmp(str(params,"trigger"),"vault-open")||!strcmp(str(params,"trigger"),"vault-close")||(*str(params,"vault_mode")&&strcmp(str(params,"vault_mode"),"none")))&&!*str(params,"vault_id")){
      gtk_label_set_text(f->error,"Choose the vault to watch in Linked vault.");valid=FALSE;
    }
    if(!strcmp(f->operation,"backup.save")&&!strcmp(str(params,"vault_mode"),"closed-container")){
      const char*id=str(params,"vault_id");JsonArray*sources=json_array_new();JsonNode*collection=f->app->collections[0];
      if(collection&&JSON_NODE_HOLDS_ARRAY(collection)){
        JsonArray*vaults=json_node_get_array(collection);
        for(guint i=0;i<json_array_get_length(vaults);i++){JsonNode*v=json_array_get_element(vaults,i);if(JSON_NODE_HOLDS_OBJECT(v)&&!strcmp(str(json_node_get_object(v),"id"),id))json_array_add_string_element(sources,str(json_node_get_object(v),"file"));}
      }
      json_object_set_array_member(params,"sources",sources);
      if(!*id){gtk_label_set_text(f->error,"Select the vault whose encrypted container should be backed up.");valid=FALSE;}
      else if(!strcmp(str(params,"trigger"),"vault-open")){
        gtk_label_set_text(f->error,"An open vault's container is still changing. Choose Selected files to back up when it opens, or run the container backup after it locks.");valid=FALSE;
      }
    }
    if(g_str_has_prefix(f->operation,"vault."))normalize_vault_auth(params);
    if(!strcmp(f->operation,"vault.update")){
      omit_unchanged_key_settings(params,f->original);
      if(has_fido(f->original)&&(json_object_has_member(params,"key_file")||
         json_object_has_member(params,"auth")||json_object_has_member(params,"cipher_file"))){
        gtk_label_set_text(f->error,"Use Remove FIDO2 security key in the vault menu before changing the key file or unlock method. You can enroll the security key again afterwards.");
        valid=FALSE;
      }
    }
    if(!strcmp(f->operation,"vault.rename")){const char*error=vault_filename_error(str(params,"filename"));if(error){gtk_label_set_text(f->error,error);valid=FALSE;}}
    if(!strcmp(f->operation,"vault.create")){const char*error=vault_creation_error(params);if(error){gtk_label_set_text(f->error,error);valid=FALSE;}}
    if(!strcmp(f->operation,"destination.save")){const char*error=destination_setup_error(params,f->original);if(error){gtk_label_set_text(f->error,error);valid=FALSE;}}
  }
  if(valid&&!strcmp(f->operation,"vault.open")&&has_fido(f->original)){
    Field *fallback=find_field(f,"_use_passphrase");
    if(fallback&&!gtk_check_button_get_active(GTK_CHECK_BUTTON(fallback->widget)))valid=prepare_token_open(f,params);
  }
  *accepted=valid;return params;
}
static void clear_form_secrets(Form *form){
  for(guint i=0;i<form->fields->len;i++){Field*field=g_ptr_array_index(form->fields,i);if(!strcmp(field->spec->kind,"password"))gtk_editable_set_text(GTK_EDITABLE(field->widget),"");else if(!strcmp(field->spec->kind,"secret-file"))gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(field->widget)),"",-1);}
}
#include "unlock-flow.c"
static void submit_form(GtkButton*button,gpointer data){
  (void)button;Form*f=data;
  const char *permission=form_permission(f->operation);
  if(f->submitted)return;
  if(!access_can(f->app,permission)||(f->needs_system&&!access_system(f->app))||access_record_requires_system(f->app,permission,f->original)){f->access_blocked=TRUE;gtk_label_set_text(f->error,"Authorization is required to continue. Your entries have been kept; choose Authorize below.");gtk_widget_set_visible(f->authorize,TRUE);access_update_header(f->app);return;}
  gboolean valid;JsonObject*params=form_parameters(f,&valid);
  if(valid&&!foreground_available(f->app,permission)){gtk_label_set_text(f->error,"Finish or cancel the current operation first.");valid=FALSE;}
  if(valid){
    if(!strcmp(f->operation,"ui.fido-enroll"))fido_enroll_submit(f,params);
    else run_form_operation(f,params,permission);
  }else if(!strcmp(f->operation,"ui.fido-remove")||json_object_has_member(params,"fido2_pin"))clear_form_secrets(f);
  wipe((char *)str(params,"fido2_pin"));
  if(json_object_has_member(params,"password"))wipe((char *)str(params,"password"));
  json_object_unref(params);
}
static void review_vault_swap(GtkButton *button,gpointer data){
  (void)button;Form *form=data;
  if(!foreground_available(form->app,"system.secure-swap-status")){
    error_window(form->app,"Operation in progress","Finish the current operation before reviewing system swap.");return;
  }
  clear_form_secrets(form);clear_shared_unlock(form->app);
  JsonObject *params=json_object_new();
  start_operation(form->app,"system.secure-swap-status",params,"Review system swap",-1,FALSE);json_object_unref(params);
}
static void add_import_destination(GtkButton *button,gpointer data){
  (void)button;Form *import=data;
  Form *destination=open_form(import->app,"destination.save","Add recovery destination",NULL);
  if(destination){
    gtk_window_set_transient_for(destination->window,import->window);
    gtk_window_set_destroy_with_parent(destination->window,TRUE);
  }
}
static void import_destination_choice(Form *form,JsonObject *record,gboolean select){
  Field *field=find_field(form,"destination_id");const char *id=str(record,"id");
  if(!field||!*id)return;
  guint index;
  if(!g_ptr_array_find_with_equal_func(field->values,id,g_str_equal,&index)){
    index=field->values->len;g_ptr_array_add(field->values,g_strdup(id));
    GtkStringList *model=GTK_STRING_LIST(gtk_drop_down_get_model(GTK_DROP_DOWN(field->widget)));
    gtk_string_list_append(model,str(record,"name"));
  }
  if(select)gtk_drop_down_set_selected(GTK_DROP_DOWN(field->widget),index);
}
static void import_destination_saved(Operation *operation,JsonNode *payload){
  if(!operation->setup_window||!payload||!JSON_NODE_HOLDS_OBJECT(payload))return;
  GtkWindow *parent=gtk_window_get_transient_for(operation->setup_window);
  Form *import=parent?g_object_get_data(G_OBJECT(parent),"form"):NULL;
  if(import&&!import->dismissed&&!strcmp(import->operation,"repository.import"))
    import_destination_choice(import,json_node_get_object(payload),TRUE);
}
static void import_destinations_loaded(App *app,JsonArray *records){
  GListModel *windows=gtk_window_get_toplevels();
  for(guint i=0;i<g_list_model_get_n_items(windows);i++){
    g_autoptr(GtkWindow) window=g_list_model_get_item(windows,i);
    Form *form=g_object_get_data(G_OBJECT(window),"form");
    if(!form||form->app!=app||strcmp(form->operation,"repository.import"))continue;
    for(guint j=0;j<json_array_get_length(records);j++){
      JsonNode *item=json_array_get_element(records,j);
      if(JSON_NODE_HOLDS_OBJECT(item))import_destination_choice(form,json_node_get_object(item),FALSE);
    }
  }
}
static GtkBox *form_heading(GtkBox *parent,const char *icon,const char *tone,
                            const char *title,const char *subtitle){
  GtkBox *header=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,12));
  gtk_box_append(header,ui_icon(icon,tone));
  GtkBox *text=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,2));
  gtk_widget_set_hexpand(GTK_WIDGET(text),TRUE);
  gtk_widget_set_valign(GTK_WIDGET(text),GTK_ALIGN_CENTER);
  append_text(text,title,"title-2");
  if(subtitle&&*subtitle)append_text(text,subtitle,"dim-label");
  gtk_box_append(header,GTK_WIDGET(text));
  gtk_box_append(parent,GTK_WIDGET(header));
  return header;
}

/* A section title belongs to its first field, so Advanced options and the
 * destination selector hide the title together with the controls. */
static void form_section(Field *field,const char *title,const char *icon){
  GtkBox *heading=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8));
  gtk_widget_set_margin_top(GTK_WIDGET(heading),8);
  gtk_widget_set_margin_bottom(GTK_WIDGET(heading),4);
  gtk_box_append(heading,ui_icon(icon,NULL));
  append_text(heading,title,"title-4");
  gtk_box_prepend(GTK_BOX(field->row),GTK_WIDGET(heading));
  gtk_box_prepend(GTK_BOX(field->row),gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));
}

/* Only pair adjacent fields with the same visibility. Folder paths and other
 * long entries keep the full row. No layout decision sets a field's visibility. */
static gboolean form_pair(const Spec *field){
  const char *key=field->key,*next=field[1].key;
  if(!next)return FALSE;
  return (!strcmp(key,"name")&&(!strcmp(next,"type")||!strcmp(next,"repository_id")))||
         (!strcmp(key,"keep_weekly")&&!strcmp(next,"keep_monthly"))||
         (!strcmp(key,"retention.keep_weekly")&&!strcmp(next,"retention.keep_monthly"))||
         (!strcmp(key,"access_key")&&!strcmp(next,"secret_key"))||
         (!strcmp(key,"rest_username")&&!strcmp(next,"rest_password"))||
         (!strcmp(key,"snapshot_a")&&!strcmp(next,"snapshot_b"));
}

static Form *open_form(App*app,const char*operation,const char*title,JsonObject*record){
  if(!dashboard_allowed(app))return NULL;
  if(recovery_action(app,operation,record))return NULL;
  const char *permission=form_permission(operation);
  /* These forms let the user review the action while authorization is pending. */
  gboolean removing_fido=!strcmp(operation,"ui.fido-remove");
  if(removing_fido&&(!has_fido(record)||!*vault_fido_generation(record))){
    error_window(app,"Security key registration unavailable","Refresh the vault list and review its current security key registration.");return NULL;
  }
  gboolean swap_change=changes_system_swap(operation);
  if(swap_change&&!has_swap_plan_token(record)){
    error_window(app,title,"Review the current system swap plan before making changes.");
    return NULL;
  }
  if(strcmp(operation,"vault.open")&&!swap_change){
    if(access_record_requires_system(app,permission,record)){access_require(app,"access.grant");return NULL;}
    if(!access_require(app,permission))return NULL;
  }
  gboolean authorizing_unlock=!strcmp(operation,"vault.open")&&app->active&&!strcmp(app->active->op,"access.unlock")&&!app->priority_lock;
  if(!authorizing_unlock&&!foreground_available(app,permission)){error_window(app,"Operation in progress","Finish or cancel the current operation first.");return NULL;}
  Form*f=g_new0(Form,1);f->app=app;f->operation=g_strdup(operation);f->base=json_object_new();f->original=copy_object(record);f->fields=g_ptr_array_new_with_free_func(field_free);f->acknowledge=!strcmp(operation,"repository.create");f->automatic=app->automatic_prompt&&!strcmp(operation,"vault.open");
  if (!strcmp(operation, "vault.update") && lookup(record, "close_apps")) {
    /* Basic and Advanced editing use the same saved, expanded selection. */
    JsonNode *saved = lookup(record, "close_apps");
    JsonArray *apps = json_array_new();
    for (guint i = 0; i < G_N_ELEMENTS(close_applications); i++)
      if (close_application_selected(saved, &close_applications[i]))
        json_array_add_string_element(apps, close_applications[i].id);
    json_object_set_array_member(f->original, "close_apps", apps);
    record = f->original;
  }
  if(removing_fido){
    json_object_set_null_member(f->base,"fido2");
    json_object_set_string_member(f->base,"fido2_generation",vault_fido_generation(record));
  }
  f->needs_system=swap_change;
  if(swap_change)json_object_set_string_member(f->base,"plan_token",str(record,"plan_token"));
  if(record&&*str(record,"id")){
    json_object_set_string_member(f->base,"id",str(record,"id"));
    if(!strcmp(operation,"vault.open")&&!app->current_unlock)app->current_unlock=g_strdup(str(record,"id"));
  }
  if(!strcmp(operation,"migration.recover")){
    json_object_set_string_member(f->base,"migration_id",str(record,"migration_id"));
    json_object_set_string_member(f->base,"action",str(record,"action"));
  }
  gboolean creating=!strcmp(operation,"vault.create");
  const Spec *spec=specifications(operation);
  gboolean compact=spec!=vault_create&&spec!=vault_import&&spec!=vault_settings&&
                   spec!=destination_fields&&spec!=plan_fields&&spec!=repository_import&&
                   spec!=migration_add;
  GtkWindow*w=dialog_window(app,title,compact?540:720,compact?1:640);f->window=w;g_object_set_data_full(G_OBJECT(w),"form",f,form_free);g_signal_connect(w,"close-request",G_CALLBACK(form_close_requested),f);
  GtkBox *root=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,12));
  margin(GTK_WIDGET(root),20);
  const char *tone=removing_fido||strstr(operation,".remove")||!strcmp(operation,"repository.prune")?"amber":
                   !strcmp(operation,"vault.open")?"violet":creating||!strcmp(operation,"migration.add")?"teal":"blue";
  GtkBox *header=form_heading(root,ui_action_icon(operation),tone,title,record?str(record,"name"):NULL);
  if(f->automatic&&app->pending_unlocks&&!g_queue_is_empty(app->pending_unlocks)){char *remaining=g_strdup_printf("%u more vault%s waiting to unlock",g_queue_get_length(app->pending_unlocks),g_queue_get_length(app->pending_unlocks)==1?"":"s");append_text(root,remaining,"dim-label");g_free(remaining);}
  gboolean has_advanced=FALSE;
  for(guint i=0;spec[i].key;i++)if(advanced_field(operation,spec[i].key))has_advanced=TRUE;
  if(has_advanced){
    f->advanced=GTK_CHECK_BUTTON(gtk_check_button_new_with_mnemonic("_Advanced options"));
    gtk_widget_set_tooltip_text(GTK_WIDGET(f->advanced),!strcmp(operation,"backup.save")?
      "Show or hide optional settings. Your choices are kept.":
      g_str_has_prefix(operation,"vault.") ? "Show or hide advanced options. Your automation choices are kept." :
      "Show optional technical settings. Basic mode uses defaults for new items and keeps saved settings when editing.");
    gtk_box_append(header,GTK_WIDGET(f->advanced));g_signal_connect(f->advanced,"notify::active",G_CALLBACK(update_form_visibility),f);
  }
  GtkWidget *scroll=gtk_scrolled_window_new();
  gtk_widget_set_vexpand(scroll,!compact);
  gtk_scrolled_window_set_propagate_natural_height(GTK_SCROLLED_WINDOW(scroll),TRUE);
  gtk_scrolled_window_set_max_content_height(GTK_SCROLLED_WINDOW(scroll),compact?500:560);
  GtkBox *content=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,12));
  gtk_widget_set_valign(GTK_WIDGET(content),GTK_ALIGN_START);
  gtk_widget_set_margin_end(GTK_WIDGET(content),6);
  gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),GTK_POLICY_NEVER,GTK_POLICY_AUTOMATIC);
  gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll),GTK_WIDGET(content));
  gtk_box_append(root,scroll);
  f->content=GTK_WIDGET(content);f->scroll=scroll;f->compact=compact;
  if(creating||!strcmp(operation,"vault.open")){
    f->swap_review=gtk_box_new(GTK_ORIENTATION_VERTICAL,6);
    GtkBox *review=GTK_BOX(f->swap_review);
    gtk_widget_add_css_class(f->swap_review,"ov-panel");
    append_text(review,"Review system swap before entering a vault passphrase or PIN. You can set it up here or in Settings → Manage system swap, then return here to enter your credentials.",NULL);
    GtkWidget *button=gtk_button_new_with_label("Review system swap…");gtk_widget_set_halign(button,GTK_ALIGN_START);
    ui_button_icon(button,"security-high-symbolic");
    g_signal_connect(button,"clicked",G_CALLBACK(review_vault_swap),f);gtk_box_append(review,button);
    gtk_box_append(content,f->swap_review);
  }
  if(!strcmp(operation,"repository.import"))append_text(content,"Choose the storage location of an existing Restic repository. OctoVault verifies the repository password before opening its snapshots.",NULL);
  else if(!strcmp(operation,"destination.remove")||!strcmp(operation,"repository.remove"))
    append_text(content,"Save your recovery information outside this computer first. Removing this registration deletes its unused local credentials. Backup data stays where it is.",NULL);
  else if(strstr(operation,".remove"))append_text(content,"This removes the registration and its managed automation. Your encrypted container or remote backup data will remain intact.",NULL);
  else if(!strcmp(operation,"system.secure-swap-enable")){
    append_text(content,"OctoVault will prefer compressed RAM and use fresh encryption keys for eligible swap partitions. If your only disk swap is a file that must be turned off, compressed RAM will be the only swap available.",NULL);
    append_text(content,"Swap areas on this computer","heading");append_swap_plan(content,record,FALSE);
    append_text(content,"This configuration persists across restarts. Hibernation is unavailable while it is active. Data written to plaintext swap before setup may still be recoverable.","dim-label");
  }
  else if(!strcmp(operation,"system.secure-swap-undo")){
    append_text(content,"Close any open vaults first. OctoVault will restore the previous swap areas and remove its managed swap. If the previous swap was unencrypted, sensitive data could be written to disk again. Shared Ubuntu packages installed during setup stay installed.",NULL);
    append_text(content,"Previous swap areas","heading");append_swap_plan(content,record,TRUE);
  }
  else if(!strcmp(operation,"vault.rename"))append_text(content,str(record,"file"),"dim-label");
  else if(creating)append_text(content,"Create an empty encrypted file. Then unlock it and choose Protect a folder or file to move your data into it.",NULL);
  else if(!strcmp(operation,"vault.update")){
    const char *state=str(record,"exec_hook_state");
    if(strcmp(str(record,"status"),"open"))append_text(content,"Unlock the vault to configure the scripts that Tomb runs on open and close.","dim-label");
    else if(!strcmp(state,"executable")||!strcmp(state,"non_executable")||!strcmp(state,"invalid"))
      append_text(content,"This vault has a custom exec-hooks file. Edit it inside the vault to change its native lifecycle behavior.","dim-label");
    else if(lookup(record,"hooks.open")||lookup(record,"hooks.close"))
      append_text(content,"Review your previously configured scripts in Advanced options. Save them there to copy them into the vault, and enable Trust scripts to let Tomb run them.","dim-label");
  }
  else if(!strcmp(operation,"migration.add")){
    append_text(content,"Your files move into this vault and stay available at their original location while unlocked. Locking reveals an empty placeholder; anything added there while locked stays outside the vault.",NULL);
    append_text(content,"OctoVault verifies the move automatically. Close applications using these files before continuing.","dim-label");
  }
  else if(!strcmp(operation,"migration.recover")){
    append_text(content,!strcmp(str(record,"action"),"rollback")?"Return the retained original files to their original location.":"Finish protecting these files and restore access at their original location.",NULL);
    if(*str(record,"source"))append_text(content,str(record,"source"),"heading");
  }
  else if(!strcmp(operation,"repository.create"))append_text(content,"A strong random repository password will be generated. After creation, save the complete recovery record in your password manager.",NULL);
  else if(!strcmp(operation,"repository.password"))append_text(content,"OctoVault can generate a new repository password. To enter your own, choose Advanced options. Save the new recovery record after the change.",NULL);
  else if(!strcmp(operation,"repository.check"))append_text(content,"Check the repository for errors. Advanced options let you verify all stored data, which may require a large download.",NULL);
  else if(!strcmp(operation,"repository.prune"))append_text(content,"Pruning permanently removes data no longer referenced by retained snapshots. Other jobs for this repository must finish first.",NULL);
  else if(!strcmp(operation,"repository.recovery"))append_text(content,"This reveals repository access credentials. Continue only when you can save or inspect them privately.",NULL);
  else if(!strcmp(operation,"destination.save"))append_text(content,"Fill the connection settings for the selected destination type. When editing, empty secret fields keep the existing encrypted credentials.",NULL);
  else if (!strcmp(operation, "vault.close")) {
    g_autofree char *names = close_application_names(lookup(record, "close_apps"));
    if (*names) {
      append_text(content, "Save your work before locking. OctoVault will ask the following applications in your account to quit, including windows outside this vault.", NULL);
      append_text(content, names, "heading");
    } else {
      append_text(content, "Lock this vault to hide its protected files. Close applications using those files first.", NULL);
    }
  }
  else if(removing_fido){
    append_text(content,"Remove this vault’s FIDO2 security key?","heading");
    append_text(content,"Removal deletes the current security key enrollment and its protected copy. Your Tomb key file and passphrase will still open the vault. Earlier backups may retain the old enrollment.",NULL);
  }
  else if(!strcmp(operation,"ui.fido-enroll")){
    if(has_fido(record)){
      append_text(content,legacy_fido(record)?"Current method · Encrypted passphrase":"Current method · Independent Tomb key","heading");
      append_text(content,"Choose a new method or register another device. OctoVault replaces the current registration only after checking the new one against this vault. Earlier backups may retain the previous registration.",NULL);
    }
  }
  else if(!strcmp(operation,"vault.passwd"))append_text(content,"Changing the passphrase protects this key file again. Earlier copies still work with their old passphrase. Use Replace key if a copy may have been compromised. Vaults sharing this key file will need the new passphrase.",NULL);
  else if(!strcmp(operation,"vault.setkey"))append_text(content,"This replaces the key that opens this vault and removes its FIDO2 enrollment. Save the new key securely. Enroll your security key again after the change.",NULL);
  else if(!strcmp(operation,"vault.open")&&record&&!strcmp(str(record,"auth"),"gpg"))append_text(content,"GnuPG will ask for your software OpenPGP key's passphrase or your security key's PIN when needed. OctoVault remembers the vault key's location and does not save your passphrase or PIN.",NULL);
  else if(spec==empty_fields)append_text(content,"Continue to run this operation. Its progress and result will appear in OctoVault.",NULL);
  GtkGrid *fields=GTK_GRID(gtk_grid_new());
  gtk_grid_set_row_spacing(fields,12);
  gtk_grid_set_column_spacing(fields,14);
  gtk_grid_set_column_homogeneous(fields,TRUE);
  gtk_box_append(content,GTK_WIDGET(fields));
  if(!compact)gtk_widget_add_css_class(GTK_WIDGET(fields),"ov-panel");
  int row=0,column=0;
  for(guint i=0;spec[i].key;i++){
    if(!strcmp(operation,"vault.open")&&record&&openpgp_auth(str(record,"auth"))&&!strcmp(spec[i].key,"password"))continue;
    if(!strcmp(operation,"migration.recover")&&!strcmp(spec[i].key,"password")&&(!strcmp(str(record,"action"),"rollback")||openpgp_auth(str(record,"auth"))))continue;
    if(creating&&!strcmp(spec[i].key,"open_on")){
      GtkWidget *guide=label("Unlocking opens the container as a folder managed by OctoVault. Browse files opens that folder. Protected folders also appear at their original locations; no mount path or custom script is needed.","dim-label");
      gtk_grid_attach(fields,guide,0,row++,2,1);
    }
    Field *field=create_field(f,&spec[i],swap_change?NULL:record);
    const char *key=spec[i].key;
    int span=column||form_pair(&spec[i])?1:2;
    gtk_grid_attach(fields,field->row,column,row,span,1);
    column+=span;
    if(column==2){column=0;row++;}
    if(!strcmp(key,"auth"))form_section(field,"Keys and access","dialog-password-symbolic");
    else if(!strcmp(key,"open_on"))form_section(field,"Unlocking","changes-allow-symbolic");
    else if(!strcmp(key,"close_on"))form_section(field,"Automatic locking","changes-prevent-symbolic");
    else if(!strcmp(key,"trust_native_hooks"))form_section(field,"Scripts and trust","utilities-terminal-symbolic");
    else if(!strcmp(key,"trigger"))form_section(field,"Schedule","alarm-symbolic");
    else if(!strcmp(key,"excludes"))form_section(field,"Backup options","preferences-system-symbolic");
    else if(!strcmp(key,"retention.keep_daily"))form_section(field,"Retention","document-open-recent-symbolic");
    else if(!strcmp(key,"ssh_private_key"))form_section(field,"SSH credentials","dialog-password-symbolic");
    if(!strcmp(operation,"repository.import")&&!strcmp(spec[i].key,"destination_id")){
      GtkWidget *add=gtk_button_new_with_label("Add destination…");gtk_widget_set_halign(add,GTK_ALIGN_START);
      g_signal_connect(add,"clicked",G_CALLBACK(add_import_destination),f);gtk_box_append(GTK_BOX(field->row),add);
    }
    if(creating&&!strcmp(key,"directory")){f->location_preview=GTK_LABEL(label("","accent"));gtk_box_append(GTK_BOX(field->row),GTK_WIDGET(f->location_preview));}
    if(creating&&!strcmp(key,"auth")){f->guidance=GTK_LABEL(label("","dim-label"));gtk_box_append(GTK_BOX(field->row),GTK_WIDGET(f->guidance));}
  }
  if(!strcmp(operation,"migration.add")){f->location_preview=GTK_LABEL(label("","dim-label"));gtk_label_set_selectable(f->location_preview,TRUE);gtk_box_append(content,GTK_WIDGET(f->location_preview));g_signal_connect(find_field(f,"source")->widget,"changed",G_CALLBACK(update_protection_preview),f);g_signal_connect(find_field(f,"relative")->widget,"changed",G_CALLBACK(update_protection_preview),f);update_protection_preview(GTK_EDITABLE(find_field(f,"source")->widget),f);}
  for(guint i=0;i<f->fields->len;i++){Field*field=g_ptr_array_index(f->fields,i);if(!strcmp(field->spec->key,"_shared_key"))g_signal_connect(field->widget,"notify::selected",G_CALLBACK(shared_key_selected),f);if(!strcmp(field->spec->key,"_use_passphrase"))g_signal_connect(field->widget,"notify::active",G_CALLBACK(update_form_visibility),f);if(GTK_IS_DROP_DOWN(field->widget))g_signal_connect(field->widget,"notify::selected",G_CALLBACK(update_form_visibility),f);if(!strcmp(field->spec->key,"use_existing_key"))g_signal_connect(field->widget,"notify::active",G_CALLBACK(update_form_visibility),f);if(creating&&(!strcmp(field->spec->key,"name")||!strcmp(field->spec->key,"directory")))g_signal_connect(field->widget,"changed",G_CALLBACK(update_location_preview),f);}
  update_form_visibility(NULL,NULL,f);
  if(creating)update_location_preview(NULL,f);
  f->error=GTK_LABEL(label("","error"));gtk_box_append(root,GTK_WIDGET(f->error));
  f->authorize=gtk_button_new_with_label("Authorize");gtk_widget_set_halign(f->authorize,GTK_ALIGN_START);gtk_widget_set_visible(f->authorize,FALSE);g_signal_connect(f->authorize,"clicked",G_CALLBACK(access_authorize_clicked),f);gtk_box_append(root,f->authorize);
  gtk_box_append(root,gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));
  GtkBox*buttons=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,10));gtk_widget_set_halign(GTK_WIDGET(buttons),GTK_ALIGN_END);gtk_box_append(root,GTK_WIDGET(buttons));
  if(f->automatic){GtkWidget *stop=gtk_button_new_with_label("Cancel remaining");gtk_box_append(buttons,stop);g_signal_connect(stop,"clicked",G_CALLBACK(cancel_remaining_unlocks),f);}
  GtkWidget*cancel=gtk_button_new_with_mnemonic(f->automatic?"_Skip":"_Cancel");gtk_box_append(buttons,cancel);g_signal_connect(cancel,"clicked",G_CALLBACK(close_window),w);
  GtkWidget*submit=gtk_button_new_with_mnemonic(!strcmp(operation,"repository.import")?"_Connect and view snapshots":creating?"_Create empty vault":!strcmp(operation,"vault.update")?"_Save":!strcmp(operation,"migration.add")?"_Protect":!strcmp(operation,"migration.recover")?(!strcmp(str(record,"action"),"rollback")?"_Restore original location":"_Resume protection"):!strcmp(operation,"vault.open")?"_Unlock":!strcmp(operation,"vault.close")?"_Lock":removing_fido?"_Remove security key":!strcmp(operation,"ui.fido-enroll")?"_Register key":!strcmp(operation,"vault.rename")?"_Save":"_Continue");gtk_widget_add_css_class(submit,removing_fido||strstr(operation,".remove")||!strcmp(operation,"repository.prune")?"destructive-action":"suggested-action");gtk_box_append(buttons,submit);g_signal_connect(submit,"clicked",G_CALLBACK(submit_form),f);f->submit=submit;gtk_window_set_default_widget(w,submit);
  gtk_window_set_child(w,GTK_WIDGET(root));gtk_window_present(w);
  if(swap_change){
    gtk_button_set_label(GTK_BUTTON(submit),!strcmp(operation,"system.secure-swap-enable")?"Set up secure swap":"Restore previous swap");
  }
  if(swap_change||!strcmp(operation,"vault.open")){
    access_update_header(app);
    if(gtk_widget_get_visible(f->authorize)){gtk_widget_grab_focus(f->authorize);return f;}
  }
  if(f->swap_review&&gtk_widget_get_visible(f->swap_review)&&(creating||vault_needs_swap_choice(record))){
    gtk_widget_grab_focus(gtk_widget_get_last_child(f->swap_review));return f;
  }
  for(guint i=0;i<f->fields->len;i++){Field *field=g_ptr_array_index(f->fields,i);if(gtk_widget_get_visible(field->row)&&!strcmp(field->spec->kind,"password")){gtk_widget_grab_focus(field->widget);break;}}
  return f;
}

static void action_free(gpointer data,GClosure*closure){(void)closure;Action*a=data;g_free(a->operation);g_free(a->title);if(a->record)json_object_unref(a->record);g_free(a);}
#include "backup-setup.c"
static void vault_folder_opened(GObject*source,GAsyncResult*result,gpointer data){
  (void)source;App*app=data;GError*error=NULL;
  if(!g_task_propagate_boolean(G_TASK(result),&error)&&error&&dashboard_allowed(app)&&!g_error_matches(error,G_IO_ERROR,G_IO_ERROR_CANCELLED))error_window(app,"Could not open the vault folder",error->message);
  g_clear_error(&error);
}
static JsonArray *vault_protected_locations(JsonObject*record){
  JsonNode*n=record&&json_object_has_member(record,"protected_locations")?json_object_get_member(record,"protected_locations"):NULL;
  return n&&JSON_NODE_HOLDS_ARRAY(n)?json_node_get_array(n):NULL;
}
static gint vault_has_contents(JsonObject *record){
  JsonNode *n=record&&json_object_has_member(record,"has_contents")?json_object_get_member(record,"has_contents"):NULL;
  return n&&JSON_NODE_HOLDS_VALUE(n)&&json_node_get_value_type(n)==G_TYPE_BOOLEAN?json_node_get_boolean(n):-1;
}
static gboolean vault_status_unknown(JsonObject *record){return !strcmp(str(record,"status"),"unknown");}
static const char *vault_status_notice(JsonObject *record){
  if(!vault_status_unknown(record))return NULL;
  if(!strcmp(str(record,"status_reason"),"operation_in_progress"))return "Vault status is being updated.";
  return "Vault status unavailable.";
}
static char *vault_browse_path(JsonObject*record){
  JsonArray*locations=vault_protected_locations(record);
  if(!strcmp(str(record,"status"),"open")&&locations&&json_array_get_length(locations)==1){
    JsonNode*n=json_array_get_element(locations,0);
    if(JSON_NODE_HOLDS_OBJECT(n)){
      JsonObject*location=json_node_get_object(n);const char*source=str(location,"source");
      if(boolean(location,"active")&&g_path_is_absolute(source)){
        if(g_file_test(source,G_FILE_TEST_IS_DIR))return g_strdup(source);
        if(g_file_test(source,G_FILE_TEST_IS_REGULAR))return g_path_get_dirname(source);
      }
    }
  }
  return g_strdup(str(record,"mountpoint"));
}
static const char *vault_browse_label(JsonObject*record){
  JsonArray*locations=vault_protected_locations(record);
  if(!locations||!json_array_get_length(locations))return vault_has_contents(record)==TRUE?"Browse files":"Open vault folder";
  for(guint i=0;i<json_array_get_length(locations);i++){
    JsonNode*n=json_array_get_element(locations,i);if(!JSON_NODE_HOLDS_OBJECT(n)||!boolean(json_node_get_object(n),"active"))return "Open vault folder";
  }
  return "Browse files";
}
static void browse_vault(App*app,JsonObject*record){
  if(!dashboard_allowed(app))return;
  char*path=vault_browse_path(record);
  if(strcmp(str(record,"status"),"open")||!g_path_is_absolute(path)||!g_file_test(path,G_FILE_TEST_IS_DIR)){error_window(app,"Vault folder is unavailable","Unlock the vault and refresh its status, then open its folder again.");g_free(path);return;}
  if(!app->folder_requests)app->folder_requests=g_cancellable_new();
  octovault_open_folder_async(path,app->folder_requests,vault_folder_opened,app);g_free(path);
}
static void action_clicked(GtkButton*button,gpointer data){
  Action*a=data;if(!dashboard_allowed(a->app))return;GtkWidget*ancestor=gtk_widget_get_ancestor(GTK_WIDGET(button),GTK_TYPE_POPOVER);if(ancestor)gtk_popover_popdown(GTK_POPOVER(ancestor));
  if(!strcmp(a->operation,"ui.backup-setup")){if(access_require(a->app,"backup.save"))open_backup_setup(a->app);return;}
  if(!strcmp(a->operation,"ui.browse-vault")){browse_vault(a->app,a->record);return;}
  if(!strcmp(a->operation,"vault.open")&&a->app->pending_unlocks&&!g_queue_is_empty(a->app->pending_unlocks)){
    const char *id=str(a->record,"id");
    if(g_strcmp0(a->app->current_unlock,id)&&!g_queue_find_custom(a->app->pending_unlocks,id,(GCompareFunc)g_strcmp0))
      g_queue_push_head(a->app->pending_unlocks,g_strdup(id));
    g_idle_add(drain_unlocks,a->app);return;
  }
  if(!strcmp(a->operation,"diagnostic.list")||!strcmp(a->operation,"diagnostic.get")||!strcmp(a->operation,"migration.list")||!strcmp(a->operation,"vault.get")||!strcmp(a->operation,"system.secure-swap-status")){
    JsonObject*params=json_object_new();if(*str(a->record,"id"))json_object_set_string_member(params,"id",str(a->record,"id"));start_operation(a->app,a->operation,params,a->title,-1,FALSE);json_object_unref(params);return;
  }
  open_form(a->app,a->operation,a->title,a->record);
}
static GtkWidget *action_button(App*app,const char*title,const char*operation,JsonObject*record,const char*css){
  GtkWidget*b=gtk_button_new_with_label(title);if(css)gtk_widget_add_css_class(b,css);
  ui_button_icon(b,ui_action_icon(operation));
  Action*a=g_new0(Action,1);a->app=app;a->operation=g_strdup(operation);a->title=g_strdup(title);a->record=record?copy_object(record):NULL;
  g_signal_connect_data(b,"clicked",G_CALLBACK(action_clicked),a,action_free,0);return b;
}
#define SNAPSHOTS_PER_PAGE 50
static Operation *request_snapshot_page(App *app,const char *repository,guint offset){
  if(!dashboard_allowed(app)||!*repository)return NULL;
  g_autoptr(JsonObject) params=json_object_new();
  json_object_set_string_member(params,"id",repository);
  json_object_set_int_member(params,"page_size",SNAPSHOTS_PER_PAGE);
  json_object_set_int_member(params,"offset",offset);
  return start_operation(app,"repository.snapshots",params,"Load backup snapshots",-1,FALSE);
}
static void recover_imported_repository(App *app,JsonObject *repository){
  const char *id=str(repository,"id");
  if(!*id){error_window(app,"Backup connection incomplete","The service did not return a repository identifier.");return;}
  /* Use the verified registration immediately, including its personal or system
   * scope. The asynchronous repository list may still predate the import. */
  if(!app->collections[2]||!JSON_NODE_HOLDS_ARRAY(app->collections[2])){
    g_clear_pointer(&app->collections[2],json_node_free);
    app->collections[2]=json_node_new(JSON_NODE_ARRAY);
    json_node_take_array(app->collections[2],json_array_new());
  }
  JsonArray *records=json_node_get_array(app->collections[2]);
  for(guint i=0;i<json_array_get_length(records);i++){
    JsonNode *entry=json_array_get_element(records,i);
    if(JSON_NODE_HOLDS_OBJECT(entry)&&!strcmp(str(json_node_get_object(entry),"id"),id)){
      json_array_remove_element(records,i);
      break;
    }
  }
  json_array_add_object_element(records,copy_object(repository));
  request_snapshot_page(app,id,0);
}
static void snapshot_page_clicked(GtkButton *button,gpointer data){
  Operation *job=request_snapshot_page(data,g_object_get_data(G_OBJECT(button),"repository"),
      GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(button),"offset")));
  if(job){
    job->recovery_action=TRUE;
    job->recovery_window=GTK_WINDOW(gtk_widget_get_root(GTK_WIDGET(button)));
    g_object_add_weak_pointer(G_OBJECT(job->recovery_window),(gpointer *)&job->recovery_window);
  }
}
static gboolean snapshot_close_requested(GtkWindow *window,gpointer data){
  App *app=data;
  if(app->active&&app->active->recovery_window==window)g_atomic_int_set(&app->active->cancelled,TRUE);
  return FALSE;
}
static void snapshot_page_button(GtkBox *box,App *app,const char *label_text,const char *repository,guint offset){
  GtkWidget *button=gtk_button_new_with_label(label_text);
  ui_button_icon(button,!strcmp(label_text,"Newer snapshots")?"go-previous-symbolic":"go-next-symbolic");
  g_object_set_data_full(G_OBJECT(button),"repository",g_strdup(repository),g_free);
  g_object_set_data(G_OBJECT(button),"offset",GUINT_TO_POINTER(offset));
  g_signal_connect(button,"clicked",G_CALLBACK(snapshot_page_clicked),app);gtk_box_append(box,button);
}
static void snapshots_window(App*app,const char*repository,JsonNode*node){
  JsonObject *page=JSON_NODE_HOLDS_OBJECT(node)?json_node_get_object(node):NULL;
  JsonNode *items=page?json_object_get_member(page,"items"):node;
  if(!items||!JSON_NODE_HOLDS_ARRAY(items)){error_window(app,"Backup history unavailable","The service returned an invalid snapshot list.");return;}
  if(app->snapshot_window){
    g_object_remove_weak_pointer(G_OBJECT(app->snapshot_window),(gpointer *)&app->snapshot_window);
    gtk_window_destroy(app->snapshot_window);
  }
  GtkWindow *w=dialog_window(app,"Backup snapshots",780,650);app->snapshot_window=w;
  g_object_add_weak_pointer(G_OBJECT(w),(gpointer *)&app->snapshot_window);
  g_signal_connect(w,"close-request",G_CALLBACK(snapshot_close_requested),app);
  GtkBox *root=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,14));margin(GTK_WIDGET(root),20);
  GtkBox *header=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,12));gtk_box_append(root,GTK_WIDGET(header));
  gtk_box_append(header,ui_icon("document-open-recent-symbolic","teal"));
  GtkWidget *heading=label("Backup snapshots","title-2");gtk_widget_set_hexpand(heading,TRUE);gtk_box_append(header,heading);
  g_autoptr(JsonObject) repository_ref=json_object_new();json_object_set_string_member(repository_ref,"id",repository);
  GtkWidget *find=action_button(app,"Search across snapshots…","ui.restore-find",repository_ref,NULL);
  gtk_box_append(header,find);
  GtkWidget *scroll=gtk_scrolled_window_new();gtk_widget_set_vexpand(scroll,TRUE);gtk_box_append(root,scroll);
  GtkBox *list=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,10));gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll),GTK_WIDGET(list));
  gtk_widget_set_margin_end(GTK_WIDGET(list),8);
  JsonArray *snapshots=json_node_get_array(items);
  if(!json_array_get_length(snapshots))append_text(list,"No snapshots found in this repository.",NULL);
  for(guint i=0;i<json_array_get_length(snapshots);i++){
    JsonNode *entry=json_array_get_element(snapshots,i);if(!JSON_NODE_HOLDS_OBJECT(entry))continue;
    JsonObject *snapshot=json_node_get_object(entry);const char *id=str(snapshot,"id");
    if(!recovery_snapshot(id))continue;
    GtkBox *card=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,10));
    gtk_widget_add_css_class(GTK_WIDGET(card),"ov-panel");gtk_box_append(list,GTK_WIDGET(card));
    GtkBox *summary=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,10));gtk_box_append(card,GTK_WIDGET(summary));
    gtk_box_append(summary,ui_icon("x-office-calendar-symbolic","blue"));
    GtkBox *source=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,3));gtk_widget_set_hexpand(GTK_WIDGET(source),TRUE);gtk_box_append(summary,GTK_WIDGET(source));
    g_autofree char *when=format_backup_run_time(str(snapshot,"time"));
    g_autofree char *title=g_strdup_printf("%s · %s",when,str(snapshot,"hostname"));append_text(source,title,"heading");
    g_autofree char *short_id=g_strndup(id,12);
    GtkWidget *badge=label(short_id,"ov-status");gtk_widget_add_css_class(badge,"monospace");
    gtk_label_set_wrap(GTK_LABEL(badge),FALSE);
    gtk_widget_set_valign(badge,GTK_ALIGN_CENTER);gtk_box_append(summary,badge);
    JsonNode *paths=json_object_get_member(snapshot,"paths");
    if(paths){g_autofree char *sources=node_text(paths);append_text(source,sources,"dim-label");}
    if(boolean(snapshot,"paths_truncated"))append_text(source,"This snapshot includes additional source paths.","dim-label");
    g_autoptr(JsonObject) selection=copy_object(repository_ref);
    json_object_set_string_member(selection,"snapshot",id);
    json_object_set_string_member(selection,"time",str(snapshot,"time"));
    json_object_set_string_member(selection,"hostname",str(snapshot,"hostname"));
    if(paths)json_object_set_member(selection,"paths",json_node_copy(paths));
    json_object_set_boolean_member(selection,"paths_truncated",boolean(snapshot,"paths_truncated"));
    GtkBox *buttons=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8));gtk_box_append(card,GTK_WIDGET(buttons));
    gtk_box_append(buttons,action_button(app,"Browse files…","ui.restore-browse",selection,"suggested-action"));
    gtk_box_append(buttons,action_button(app,"Find a file…","ui.restore-find",selection,NULL));
    gtk_box_append(buttons,action_button(app,"Restore entire snapshot…","ui.restore-entire",selection,NULL));
  }
  GtkBox *footer=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8));gtk_box_append(root,GTK_WIDGET(footer));
  if(page){
    gint64 offset=json_object_get_int_member_with_default(page,"offset",0);
    if(offset>0&&offset<=G_MAXUINT)snapshot_page_button(footer,app,"Newer snapshots",repository,(guint)MAX(offset-SNAPSHOTS_PER_PAGE,0));
    JsonNode *next=json_object_get_member(page,"next_offset");
    if(next&&JSON_NODE_HOLDS_VALUE(next)&&json_node_get_value_type(next)==G_TYPE_INT64&&json_node_get_int(next)>offset&&json_node_get_int(next)<=G_MAXUINT)
      snapshot_page_button(footer,app,"Older snapshots",repository,(guint)json_node_get_int(next));
  }
  GtkWidget *close=gtk_button_new_with_mnemonic("_Close");gtk_widget_set_hexpand(close,TRUE);gtk_widget_set_halign(close,GTK_ALIGN_END);
  gtk_box_append(footer,close);g_signal_connect_swapped(close,"clicked",G_CALLBACK(gtk_window_close),w);
  gtk_window_set_child(w,GTK_WIDGET(root));gtk_window_present(w);
}
#include "recovery-browser.c"

static JsonObject *migration_form_parameters(App*app,const char*vault,JsonObject*migration,const char*action){
  JsonObject*p=json_object_new();json_object_set_string_member(p,"id",vault);
  if(action){json_object_set_string_member(p,"migration_id",str(migration,"migration_id"));json_object_set_string_member(p,"action",action);}
  json_object_set_string_member(p,"source",str(migration,"source"));
  if(app&&app->collections[0]&&JSON_NODE_HOLDS_ARRAY(app->collections[0])){
    JsonArray*vaults=json_node_get_array(app->collections[0]);
    for(guint i=0;i<json_array_get_length(vaults);i++){
      JsonNode*n=json_array_get_element(vaults,i);if(!JSON_NODE_HOLDS_OBJECT(n))continue;JsonObject*record=json_node_get_object(n);
      if(!strcmp(str(record,"id"),vault)){
        json_object_set_boolean_member(p,"swap_active",boolean(record,"swap_active"));
        const char*keys[]={"name","auth","execution_scope","status","swap_policy"};for(guint j=0;j<G_N_ELEMENTS(keys);j++)json_object_set_string_member(p,keys[j],str(record,keys[j]));break;
      }
    }
  }
  return p;
}
static void protect_restored_clicked(GtkButton*button,gpointer data){
  App*app=data;JsonObject*record=json_object_ref(g_object_get_data(G_OBJECT(button),"protection-record"));
  GtkWindow*window=GTK_WINDOW(gtk_widget_get_ancestor(GTK_WIDGET(button),GTK_TYPE_WINDOW));gtk_window_destroy(window);
  open_form(app,"migration.add","Protect a folder or file",record);json_object_unref(record);
}
static void migration_result_window(App*app,const char*vault,JsonObject*record){
  gboolean restored=!strcmp(str(record,"stage"),"rolled_back");
  GtkWindow*w=dialog_window(app,restored?"Original files restored":"Files protected",640,360);GtkBox*root=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,14));margin(GTK_WIDGET(root),24);
  append_text(root,restored?"Original files restored":"Files protected","title-2");
  append_text(root,str(record,"source"),"heading");
  append_text(root,restored?"These files are back at their original location. They are not protected by this vault.":"These files are now stored in the encrypted vault and available at their original location while unlocked. Lock the vault to hide the protected data.",NULL);
  if(restored)append_text(root,"Choose Protect these files to add them to the vault.","dim-label");
  GtkBox*buttons=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,10));gtk_widget_set_vexpand(GTK_WIDGET(buttons),TRUE);gtk_widget_set_valign(GTK_WIDGET(buttons),GTK_ALIGN_END);gtk_widget_set_halign(GTK_WIDGET(buttons),GTK_ALIGN_END);gtk_box_append(root,GTK_WIDGET(buttons));
  GtkWidget*done=gtk_button_new_with_label("Done");g_signal_connect(done,"clicked",G_CALLBACK(close_window),w);gtk_box_append(buttons,done);
  if(restored){GtkWidget*protect=gtk_button_new_with_label("Protect these files…");gtk_widget_add_css_class(protect,"suggested-action");JsonObject*p=migration_form_parameters(app,vault,record,NULL);g_object_set_data_full(G_OBJECT(protect),"protection-record",p,(GDestroyNotify)json_object_unref);g_signal_connect(protect,"clicked",G_CALLBACK(protect_restored_clicked),app);gtk_box_append(buttons,protect);}
  gtk_window_set_child(w,GTK_WIDGET(root));gtk_window_present(w);
}
static gboolean migration_can_restore(const char*stage){
  return !strcmp(stage,"prepared")||!strcmp(stage,"staged");
}
static void migrations_window(App*app,const char*vault,JsonNode*node){
  if(!JSON_NODE_HOLDS_ARRAY(node)){result_window(app,"Folder protection & recovery",node,FALSE,FALSE);return;}
  GtkWindow*w=dialog_window(app,"Folder protection & recovery",720,600);GtkBox*root=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,14));margin(GTK_WIDGET(root),20);
  form_heading(root,"folder-documents-symbolic","blue","Folder protection & recovery",NULL);
  append_text(root,"Choose Resume protection to finish the move, or Restore original location to put the original files back.",NULL);
  GtkWidget*scroll=gtk_scrolled_window_new();gtk_widget_set_vexpand(scroll,TRUE);gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),GTK_POLICY_NEVER,GTK_POLICY_AUTOMATIC);gtk_box_append(root,scroll);GtkBox*list=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,12));gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll),GTK_WIDGET(list));
  JsonArray*a=json_node_get_array(node);if(!json_array_get_length(a))append_text(list,"No folder or file protection has been recorded for this vault.","dim-label");
  for(guint i=0;i<json_array_get_length(a);i++){
    JsonNode*n=json_array_get_element(a,i);if(!JSON_NODE_HOLDS_OBJECT(n))continue;JsonObject*migration=json_node_get_object(n);
    GtkBox *box=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,8));
    gtk_widget_add_css_class(GTK_WIDGET(box),"ov-panel");
    gtk_widget_set_margin_end(GTK_WIDGET(box),6);
    gtk_box_append(list,GTK_WIDGET(box));
    const char*state=str(migration,"stage");gboolean pending=strcmp(state,"complete")&&strcmp(state,"rolled_back");
    GtkBox *row=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,12));
    gtk_box_append(box,GTK_WIDGET(row));
    gtk_box_append(row,pending?ui_icon("dialog-warning-symbolic","amber"):
                       !strcmp(state,"complete")?ui_icon("object-select-symbolic","teal"):
                       ui_icon("document-revert-symbolic","blue"));
    GtkBox *paths=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,4));
    gtk_widget_set_hexpand(GTK_WIDGET(paths),TRUE);
    gtk_box_append(row,GTK_WIDGET(paths));
    append_text(paths,str(migration,"source"),"heading");
    g_autofree char *destination=g_strdup_printf("Inside the encrypted vault: %s",str(migration,"relative"));
    append_text(paths,destination,"dim-label");
    GtkWidget *status=label(!strcmp(state,"complete")?"Protection verified":!strcmp(state,"rolled_back")?"Earlier attempt restored the original files":"Protection needs attention",pending?"warning":!strcmp(state,"complete")?"teal":"dim-label");
    gtk_widget_add_css_class(status,"ov-status");
    gtk_widget_set_valign(status,GTK_ALIGN_CENTER);
    gtk_label_set_wrap_mode(GTK_LABEL(status),PANGO_WRAP_WORD);
    gtk_label_set_wrap(GTK_LABEL(status),!strcmp(state,"rolled_back"));
    gtk_label_set_max_width_chars(GTK_LABEL(status),24);
    gtk_box_append(row,status);
    if(pending){
      if(!strcmp(state,"prepared"))append_text(box,"The first copy has not been confirmed. The original may still be at its current location.","dim-label");
      if(*str(migration,"staging")){char*staging=g_strdup_printf("Temporary holding location: %s",str(migration,"staging"));GtkWidget*path=label(staging,NULL);gtk_label_set_selectable(GTK_LABEL(path),TRUE);gtk_box_append(box,path);g_free(staging);}
      GtkBox *actions=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8));
      gtk_widget_set_halign(GTK_WIDGET(actions),GTK_ALIGN_END);
      gtk_box_append(box,GTK_WIDGET(actions));
      JsonObject*p=migration_form_parameters(app,vault,migration,"resume");gtk_box_append(actions,action_button(app,"Resume protection…","migration.recover",p,"suggested-action"));json_object_unref(p);
      if(migration_can_restore(state)){p=migration_form_parameters(app,vault,migration,"rollback");gtk_box_append(actions,action_button(app,"Restore original location…","migration.recover",p,NULL));json_object_unref(p);}
      else append_text(box,"Resume protection to restore access and finish the move.","dim-label");
    }else if(!strcmp(state,"rolled_back")){
      append_text(box,"This earlier attempt returned the original files; it did not complete protection.","dim-label");
      GtkWidget*protect=gtk_button_new_with_label("Protect these files…");ui_button_icon(protect,"changes-prevent-symbolic");JsonObject*p=migration_form_parameters(app,vault,migration,NULL);g_object_set_data_full(G_OBJECT(protect),"protection-record",p,(GDestroyNotify)json_object_unref);g_signal_connect(protect,"clicked",G_CALLBACK(protect_restored_clicked),app);gtk_box_append(box,protect);
    }

  }
  GtkWidget*close=gtk_button_new_with_mnemonic("_Close");gtk_widget_set_halign(close,GTK_ALIGN_END);gtk_box_append(root,close);g_signal_connect(close,"clicked",G_CALLBACK(close_window),w);gtk_window_set_child(w,GTK_WIDGET(root));gtk_window_present(w);
}
static void created_unlock_clicked(GtkButton*button,gpointer data){
  App*app=data;GtkWindow*window=GTK_WINDOW(gtk_widget_get_ancestor(GTK_WIDGET(button),GTK_TYPE_WINDOW));
  JsonObject*record=json_object_ref(g_object_get_data(G_OBJECT(window),"created-vault"));
  gtk_window_destroy(window);open_form(app,"vault.open","Unlock vault",record);json_object_unref(record);
}
static void created_fido_clicked(GtkButton *button,gpointer data){
  App *app=data;GtkWindow *window=GTK_WINDOW(gtk_widget_get_root(GTK_WIDGET(button)));JsonObject *record=copy_object(g_object_get_data(G_OBJECT(window),"created-vault"));gtk_window_destroy(window);open_form(app,"ui.fido-enroll","Add FIDO2 security key",record);json_object_unref(record);
}
static void vault_created_window(App*app,JsonObject*record){
  GtkWindow*w=dialog_window(app,"Your encrypted vault is ready",660,456);
  g_object_set_data_full(G_OBJECT(w),"created-vault",json_object_ref(record),(GDestroyNotify)json_object_unref);
  GtkBox*root=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,14));margin(GTK_WIDGET(root),20);
  form_heading(root,"object-select-symbolic","teal","Your encrypted vault is ready",str(record,"name"));
  GtkWidget*scroll=gtk_scrolled_window_new();gtk_widget_set_vexpand(scroll,TRUE);gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),GTK_POLICY_NEVER,GTK_POLICY_AUTOMATIC);gtk_box_append(root,scroll);GtkBox*content=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,12));gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll),GTK_WIDGET(content));
  append_text(content,"No files have been moved yet. Unlock this vault, then choose Protect a folder or file on its card. OctoVault creates the folder mappings for you; no custom scripts are needed.",NULL);
  const char*keys[]={"file","key_file","mountpoint"};const char*titles[]={"Encrypted container (your protected data)","Separate encrypted key file or carrier","Vault folder while unlocked"};
  const char *icons[]={"changes-prevent-symbolic","dialog-password-symbolic","folder-symbolic"};
  GtkBox *locations=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,12));
  gtk_widget_add_css_class(GTK_WIDGET(locations),"ov-panel");
  for(guint i=0;i<G_N_ELEMENTS(keys);i++)if(*str(record,keys[i])){
    GtkBox *line=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,12));
    gtk_box_append(line,ui_icon(icons[i],NULL));
    GtkBox *description=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,4));
    gtk_box_append(line,GTK_WIDGET(description));
    append_text(description,titles[i],"heading");
    GtkWidget *path=label(str(record,keys[i]),"dim-label");
    gtk_label_set_selectable(GTK_LABEL(path),TRUE);
    gtk_box_append(description,path);
    gtk_box_append(locations,GTK_WIDGET(line));
  }
  gtk_widget_set_visible(GTK_WIDGET(locations),gtk_widget_get_first_child(GTK_WIDGET(locations))!=NULL);
  gtk_box_append(content,GTK_WIDGET(locations));
  append_text(content,"The encrypted container stores your protected data. The separate key file or carrier unlocks it with your passphrase or OpenPGP key; it does not contain your documents.",NULL);
  GtkBox*buttons=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,10));gtk_widget_set_halign(GTK_WIDGET(buttons),GTK_ALIGN_END);gtk_box_append(root,GTK_WIDGET(buttons));GtkWidget*done=gtk_button_new_with_label("Done");gtk_box_append(buttons,done);g_signal_connect(done,"clicked",G_CALLBACK(close_window),w);
  if(!openpgp_auth(str(record,"auth"))){GtkWidget *fido=gtk_button_new_with_label("Add FIDO2 security key…");ui_button_icon(fido,"dialog-password-symbolic");gtk_box_append(buttons,fido);g_signal_connect(fido,"clicked",G_CALLBACK(created_fido_clicked),app);}
  GtkWidget*unlock=gtk_button_new_with_label("Unlock vault…");ui_button_icon(unlock,"changes-allow-symbolic");gtk_widget_add_css_class(unlock,"suggested-action");gtk_box_append(buttons,unlock);g_signal_connect(unlock,"clicked",G_CALLBACK(created_unlock_clicked),app);gtk_window_set_child(w,GTK_WIDGET(root));gtk_window_present(w);
}
static void add_menu_action(GtkBox*menu,App*app,const char*title,const char*operation,JsonObject*record){gtk_box_append(menu,action_button(app,title,operation,record,"flat"));}
static GtkWidget *action_menu_scroll(GtkBox*menu){
  GtkWidget*scroll=gtk_scrolled_window_new();
  /* Preserve full action labels and scroll vertically instead of collapsing
   * the popover to a narrow strip with a horizontal scrollbar. */
  gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),GTK_POLICY_NEVER,GTK_POLICY_AUTOMATIC);
  gtk_scrolled_window_set_propagate_natural_width(GTK_SCROLLED_WINDOW(scroll),TRUE);
  gtk_scrolled_window_set_min_content_width(GTK_SCROLLED_WINDOW(scroll),260);
  gtk_widget_set_size_request(scroll,260,-1);
  gtk_scrolled_window_set_max_content_height(GTK_SCROLLED_WINDOW(scroll),420);
  gtk_scrolled_window_set_propagate_natural_height(GTK_SCROLLED_WINDOW(scroll),TRUE);
  gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll),GTK_WIDGET(menu));return scroll;
}
static void vault_card_toggled(GtkToggleButton *toggle, gpointer data){
  App *app=data;
  const char *id=g_object_get_data(G_OBJECT(toggle),"vault-id");
  GtkImage *arrow=g_object_get_data(G_OBJECT(toggle),"disclosure-arrow");
  gboolean expanded=gtk_toggle_button_get_active(toggle);
  gtk_image_set_from_icon_name(arrow,expanded?"pan-down-symbolic":"pan-end-symbolic");
  gtk_accessible_update_state(GTK_ACCESSIBLE(toggle),GTK_ACCESSIBLE_STATE_EXPANDED,expanded,-1);
  if(!*id)return;
  if(expanded){
    if(!app->expanded_vault_cards)app->expanded_vault_cards=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    if(!g_hash_table_contains(app->expanded_vault_cards,id))g_hash_table_add(app->expanded_vault_cards,g_strdup(id));
  }else if(app->expanded_vault_cards)g_hash_table_remove(app->expanded_vault_cards,id);
}

static GtkWidget *record_icon(JsonObject *record, int collection)
{
  static const char *const tones[]={"blue","violet","amber","teal"};
  const char *tone=tones[g_str_hash(str(record,"id"))%G_N_ELEMENTS(tones)];
  if(collection==1)return ui_icon(!strcmp(str(record,"type"),"local") ?
      "drive-harddisk-symbolic" : "network-server-symbolic",tone);
  if(collection==2)return ui_icon("drive-multidisk-symbolic",tone);
  if(collection==3)return ui_icon(!strcmp(str(record,"trigger"),"calendar") ?
      "x-office-calendar-symbolic":"document-revert-symbolic",tone);
  return ui_icon(!strcmp(str(record,"execution_scope"),"personal") ?
      "user-home-symbolic":"security-high-symbolic",tone);
}

static GtkWidget *vault_card_toggle(App *app, JsonObject *record, GtkBox *titles, GtkBox *details){
  const char *id=str(record,"id");
  GtkWidget *toggle=gtk_toggle_button_new();
  GtkBox *row=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8));
  GtkWidget *arrow=gtk_image_new();
  gtk_widget_add_css_class(toggle,"flat");
  gtk_widget_set_hexpand(toggle,TRUE);
  gtk_widget_add_css_class(toggle,"ov-disclosure");
  gtk_box_append(row,arrow);
  gtk_box_append(row,record_icon(record,0));
  gtk_box_append(row,GTK_WIDGET(titles));
  gtk_button_set_child(GTK_BUTTON(toggle),GTK_WIDGET(row));
  g_object_set_data_full(G_OBJECT(toggle),"vault-id",g_strdup(id),g_free);
  g_object_set_data(G_OBJECT(toggle),"disclosure-arrow",arrow);
  gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(toggle),app->expanded_vault_cards&&g_hash_table_contains(app->expanded_vault_cards,id));
  gtk_accessible_update_relation(GTK_ACCESSIBLE(toggle),GTK_ACCESSIBLE_RELATION_CONTROLS,details,NULL,-1);
  g_object_bind_property(toggle,"active",details,"visible",G_BINDING_SYNC_CREATE);
  vault_card_toggled(GTK_TOGGLE_BUTTON(toggle),app);
  g_signal_connect(toggle,"toggled",G_CALLBACK(vault_card_toggled),app);
  return toggle;
}

static char *dashboard_vault_summary(JsonArray *locations){
  if(!locations)return NULL;
  guint count=json_array_get_length(locations),mounted=0;
  if(!count)return g_strdup("No mapped locations");
  for(guint i=0;i<count;i++){
    JsonNode *node=json_array_get_element(locations,i);
    if(JSON_NODE_HOLDS_OBJECT(node)&&boolean(json_node_get_object(node),"active"))mounted++;
  }
  if(count==1&&!mounted)return g_strdup("1 location not mounted");
  if(mounted<count)return g_strdup_printf("%u of %u locations mounted",mounted,count);
  return g_strdup_printf("%u mounted %s",count,count==1?"location":"locations");
}

static void show_record(App *app, JsonObject *record, gint collection, GtkBox *group){
  GtkBox *inside=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,8));
  gtk_widget_add_css_class(GTK_WIDGET(inside),"ov-row");
  gtk_box_append(group,GTK_WIDGET(inside));
  GtkBox *heading=ui_adaptive_row(app,10);
  gtk_box_append(inside,GTK_WIDGET(heading));
  gboolean dashboard=!g_strcmp0(app->page,"Dashboard");
  gboolean dashboard_vault=collection==0&&dashboard;
  GtkBox *details=dashboard_vault?GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,8)):inside;
  GtkBox *titles=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,3));
  GtkBox *identity=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,10));
  gtk_widget_set_hexpand(GTK_WIDGET(titles),TRUE);
  gtk_widget_set_hexpand(GTK_WIDGET(identity),TRUE);
  gtk_box_append(heading,GTK_WIDGET(identity));
  if(dashboard_vault)gtk_box_append(identity,vault_card_toggle(app,record,titles,details));
  else {
    gtk_box_append(identity,record_icon(record,collection));
    gtk_box_append(identity,GTK_WIDGET(titles));
  }
  append_text(titles,*str(record,"name")?str(record,"name"):"Unnamed","heading");
  g_autofree char *summary=NULL;
  if(collection==0){
    const char *status=str(record,"status");
    if(!*status)status=str(record,"state");
    if(!*status)status=boolean(record,"open")?"Open":"Locked";
    gboolean opened=!strcmp(status,"open");
    g_autofree char *human=vault_status_unknown(record)?g_strdup("Status not checked"):
        opened?g_strdup("Unlocked"):!strcmp(status,"closed")?g_strdup("Locked"):humanize(status);
    GtkBox *state=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,5));
    gtk_widget_set_valign(GTK_WIDGET(state),GTK_ALIGN_CENTER);
    gtk_widget_add_css_class(GTK_WIDGET(state),"ov-status");
    if(opened)gtk_widget_add_css_class(GTK_WIDGET(state),"teal");
    const char *icon=opened?"changes-allow-symbolic":
        !strcmp(status,"closed")?"changes-prevent-symbolic":"dialog-information-symbolic";
    gtk_box_append(state,ui_icon(icon,NULL));
    gtk_box_append(state,gtk_label_new(human));
    gtk_box_append(identity,GTK_WIDGET(state));
    summary=dashboard_vault?dashboard_vault_summary(vault_protected_locations(record)):g_strdup(str(record,"file"));
  }else if(collection==1){
    g_autofree char *type=choice_label(str(record,"type"));
    summary=g_strdup_printf("%s · %s",type,*str(record,"host")?str(record,"host"):*str(record,"endpoint")?str(record,"endpoint"):str(record,"path"));
  }else if(collection==2)summary=g_strdup(str(record,"repository"));
  else{
    g_autofree char *trigger=choice_label(str(record,"trigger"));
    summary=g_strdup_printf("%s%s%s",trigger,*str(record,"calendar")?" · ":"",str(record,"calendar"));
  }
  if(summary&&*summary)append_text(titles,summary,"dim-label");
  if(dashboard_vault&&*str(record,"file"))append_text(details,str(record,"file"),"dim-label");
  if(*str(record,"id"))append_text(dashboard_vault?details:titles,!strcmp(str(record,"execution_scope"),"personal")?"Access: personal":"Access: management","dim-label");
  if(collection==0){
    const char *notice=vault_status_notice(record);if(notice)append_text(inside,notice,"dim-label");
    g_autofree char *names = close_application_names(lookup(record, "close_apps"));
    if (*names) {
      g_autofree char *description = g_strdup_printf("Applications to close before locking\n%s", names);
      append_text(details, description, "dim-label");
    }
    if(*str(record,"last_opened_at")){char*last=g_strdup_printf("Last opened %s by %s",str(record,"last_opened_at"),str(record,"last_opened_by"));append_text(details,last,"dim-label");g_free(last);}
    JsonArray*locations=vault_protected_locations(record);
    if(!strcmp(str(record,"status"),"open")){
      gint has_contents=vault_has_contents(record);
      if(has_contents==TRUE)append_text(details,"The vault contains files or folders.",NULL);
      else if(has_contents==FALSE)append_text(details,"The vault folder is empty.",NULL);
      if(locations&&!json_array_get_length(locations)){
        append_text(details,has_contents==FALSE?"Copy files into the vault folder, or protect a folder or file at its existing location.":"No home-directory mappings are configured in bind-hooks.","dim-label");
      }else if(locations){
        for(guint i=0;i<json_array_get_length(locations);i++){
          JsonNode*n=json_array_get_element(locations,i);if(!JSON_NODE_HOLDS_OBJECT(n))continue;JsonObject*location=json_node_get_object(n);gboolean active=boolean(location,"active");
          char*message=g_strdup_printf("%s: %s",active?"Mounted home location":"Configured home location (currently unmounted)",str(location,"source"));append_text(details,message,active?"dim-label":"warning");g_free(message);
        }
      }else append_text(inside,"Home-directory mappings could not be read. Check bind-hooks in the vault folder.","warning");
      const char *hook=str(record,"exec_hook_state");
      if(!strcmp(hook,"executable")||!strcmp(hook,"managed"))
        append_text(details,"Native exec-hooks script present.","dim-label");
      else if(!strcmp(hook,"non_executable"))
        append_text(inside,"The exec-hooks file needs execute permission to run.","warning");
      else if(!strcmp(hook,"invalid"))
        append_text(inside,"The exec-hooks path could not be inspected as a regular file.","warning");
    }
    if(json_object_has_member(record,"pending_migrations")&&JSON_NODE_HOLDS_ARRAY(json_object_get_member(record,"pending_migrations"))&&json_array_get_length(json_object_get_array_member(record,"pending_migrations"))){
      append_text(inside,"Folder protection needs attention. Some files may still be at their original location or in a retained temporary folder.","warning");
      gtk_box_append(inside,action_button(app,"Folder protection & recovery","migration.list",record,"suggested-action"));
    }
    if(json_object_has_member(record,"usage")&&JSON_NODE_HOLDS_OBJECT(json_object_get_member(record,"usage"))){
      JsonObject*usage=json_object_get_object_member(record,"usage");
      if(json_object_has_member(usage,"available")){
        char*free_size=g_format_size((guint64)json_object_get_int_member(usage,"available"));char*space=g_strdup_printf("Space available for files: %s",free_size);append_text(details,space,"dim-label");g_free(space);g_free(free_size);
        append_text(details,"Some space is reserved by the vault itself, even before documents are added. This number does not show whether a folder is protected.","dim-label");
      }
    }
  }else if(collection==2){
    if(json_object_has_member(record,"last_check")&&JSON_NODE_HOLDS_OBJECT(json_object_get_member(record,"last_check"))){
      JsonObject*check=json_object_get_object_member(record,"last_check");char*state=g_strdup_printf("Last %s check: %s · %s",boolean(check,"read_data")?"full data":"repository",boolean(check,"successful")?"Passed":"Failed",str(check,"at"));append_text(inside,state,boolean(check,"successful")?"dim-label":"error");g_free(state);
    }else append_text(inside,"Repository has not yet been checked by OctoVault.","dim-label");
  }else if(collection==3&&json_object_has_member(record,"last_run")&&JSON_NODE_HOLDS_OBJECT(json_object_get_member(record,"last_run"))){
    JsonObject*last=json_object_get_object_member(record,"last_run");char*finished=format_backup_run_time(str(last,"finished_at"));char*state=g_strdup_printf("Last run: %s\n%s",str(last,"status"),finished);GtkWidget *last_run=label(state,"ov-status");
    gtk_widget_set_valign(last_run,GTK_ALIGN_CENTER);
    gtk_label_set_width_chars(GTK_LABEL(last_run),18);
    gtk_label_set_max_width_chars(GTK_LABEL(last_run),23);
    gtk_box_append(identity,last_run);
    g_free(state);g_free(finished);
  }
  GtkWidget*more=gtk_menu_button_new();gtk_menu_button_set_icon_name(GTK_MENU_BUTTON(more),"view-more-symbolic");gtk_widget_set_tooltip_text(more,"More actions");gtk_accessible_update_property(GTK_ACCESSIBLE(more),GTK_ACCESSIBLE_PROPERTY_LABEL,"More actions",-1);gtk_widget_set_valign(more,GTK_ALIGN_CENTER);
  GtkWidget*popover=gtk_popover_new();GtkBox*menu=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,2));margin(GTK_WIDGET(menu),6);
  GtkWidget*menu_scroll=action_menu_scroll(menu);gtk_popover_set_child(GTK_POPOVER(popover),menu_scroll);gtk_menu_button_set_popover(GTK_MENU_BUTTON(more),popover);
  GtkBox *buttons=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,6));
  gtk_widget_set_valign(GTK_WIDGET(buttons),GTK_ALIGN_CENTER);
  gtk_box_append(heading,GTK_WIDGET(buttons));
  if(collection==0){
    gboolean opened=!strcmp(str(record,"status"),"open"),unknown=vault_status_unknown(record);
    if(opened)gtk_box_append(buttons,action_button(app,vault_browse_label(record),"ui.browse-vault",record,!strcmp(vault_browse_label(record),"Browse files")?"suggested-action":NULL));
    else{GtkWidget*unlock=action_button(app,"Unlock","vault.open",record,"suggested-action");gtk_widget_set_sensitive(unlock,!unknown);if(unknown)gtk_widget_set_tooltip_text(unlock,"Refresh this vault's status after the current operation finishes.");gtk_box_append(buttons,unlock);}
    GtkWidget*lock=action_button(app,"Lock","vault.close",record,NULL);gtk_widget_set_sensitive(lock,opened||unknown);gtk_box_append(buttons,lock);
    GtkWidget*protect=action_button(app,"Protect a folder or file…","migration.add",record,opened&&vault_has_contents(record)==FALSE&&vault_protected_locations(record)&&!json_array_get_length(vault_protected_locations(record))?"suggested-action":NULL);gtk_widget_set_sensitive(protect,opened);if(!opened)gtk_widget_set_tooltip_text(protect,unknown?"Refresh this vault's status before protecting a folder or file.":"Unlock this vault before protecting a folder or file.");gtk_box_append(buttons,protect);
    if(dashboard_vault&&!opened&&!unknown){
      gtk_widget_set_visible(lock,FALSE);
      gtk_widget_set_visible(protect,FALSE);
    }
    {
      AdwButtonContent *caption=ADW_BUTTON_CONTENT(gtk_button_get_child(GTK_BUTTON(protect)));
      adw_button_content_set_label(caption,"Protect…");
      gtk_accessible_update_property(GTK_ACCESSIBLE(protect),GTK_ACCESSIBLE_PROPERTY_LABEL,"Protect a folder or file…",-1);
      if(opened)gtk_widget_set_tooltip_text(protect,"Protect a folder or file…");
    }
    add_menu_action(menu,app,"Details","vault.get",record);add_menu_action(menu,app,"Vault settings…","vault.update",record);
    if(!openpgp_auth(str(record,"auth")))add_menu_action(menu,app,has_fido(record)?"Change FIDO2 security key…":"Add FIDO2 security key…","ui.fido-enroll",record);
    if(has_fido(record))add_menu_action(menu,app,"Remove FIDO2 security key…","ui.fido-remove",record);
    GtkWidget*rename=action_button(app,"Change Tomb Name…","vault.rename",record,"flat");
    gtk_widget_set_sensitive(rename,!strcmp(str(record,"status"),"closed")||!strcmp(str(record,"status"),"incomplete"));
    gtk_widget_set_tooltip_text(rename,"Rename the encrypted container while the vault is closed.");gtk_box_append(menu,rename);
    add_menu_action(menu,app,"Change passphrase…","vault.passwd",record);add_menu_action(menu,app,"Replace key…","vault.setkey",record);add_menu_action(menu,app,"Export key…","vault.key-export",record);add_menu_action(menu,app,"Increase capacity…","vault.resize",record);
    add_menu_action(menu,app,"Folder protection & recovery","migration.list",record);add_menu_action(menu,app,"Build search index","vault.index",record);add_menu_action(menu,app,"Search protected files…","vault.search",record);add_menu_action(menu,app,"Remove registration…","vault.remove",record);
  }else if(collection==1){
    gtk_box_append(buttons,action_button(app,"Test connection","destination.test",record,"suggested-action"));gtk_box_append(buttons,action_button(app,"Edit…","destination.save",record,NULL));
    add_menu_action(menu,app,"Connection details","destination.get",record);add_menu_action(menu,app,"Remove destination…","destination.remove",record);
  }else if(collection==2){
    gtk_box_append(buttons,action_button(app,"Restore files…","ui.restore-snapshots",record,"suggested-action"));
    GtkWidget *check=action_button(app,"Check…","repository.check",record,NULL);
    gtk_widget_set_sensitive(check,!repository_check_pending(app,str(record,"id")));
    gtk_box_append(buttons,check);
    add_menu_action(menu,app,"Browse snapshots…","ui.restore-snapshots",record);add_menu_action(menu,app,"Find a file…","ui.restore-find",record);add_menu_action(menu,app,"Compare snapshots…","repository.diff",record);add_menu_action(menu,app,"Storage statistics","repository.stats",record);
    add_menu_action(menu,app,"Recovery information…","repository.recovery",record);add_menu_action(menu,app,"Change repository password…","repository.password",record);add_menu_action(menu,app,"Retention / remove snapshots…","repository.forget",record);add_menu_action(menu,app,"Prune unused data…","repository.prune",record);add_menu_action(menu,app,"Copy a snapshot…","repository.copy",record);add_menu_action(menu,app,"Remove registration…","repository.remove",record);
  }else{
    gtk_box_append(buttons,action_button(app,"Back up now","backup.run",record,"suggested-action"));
    add_menu_action(menu,app,"Edit plan…","backup.save",record);
    if(*str(record,"repository_id")){
      g_autoptr(JsonObject) repository=json_object_new();json_object_set_string_member(repository,"id",str(record,"repository_id"));
      gtk_box_append(buttons,action_button(app,"Restore files…","ui.restore-snapshots",repository,NULL));
    }
    add_menu_action(menu,app,"Backup history","backup.history",record);add_menu_action(menu,app,"Remove plan…","backup.remove",record);
  }
  gtk_box_append(buttons,more);
  if(dashboard_vault)gtk_box_append(inside,GTK_WIDGET(details));
}
static gint collection_count(App*app,guint i){JsonNode*n=app->collections[i];return n&&JSON_NODE_HOLDS_ARRAY(n)?(gint)json_array_get_length(json_node_get_array(n)):-1;}
static char *collection_summary(App *app,guint collection) {
  gint count=collection_count(app,collection);
  if(count<0)return g_strdup_printf("%s: %s",collection_labels[collection],
    app->collection_pending[collection]?"loading…":app->collection_failed[collection]?"unavailable":"not loaded");
  static const char *const singular[]={"vault","destination","repository","backup plan"};
  return g_strdup_printf("%d %s%s",count,count==1?singular[collection]:collection_labels[collection],
    app->collection_pending[collection]?" (refreshing)":app->collection_failed[collection]?" (last known)":"");
}
static const char *collection_notice(App *app,guint collection) {
  gboolean loaded=collection_count(app,collection)>=0;
  if(app->collection_pending[collection])return loaded?"Refreshing… Showing the last loaded records.":"Loading saved records…";
  if(app->collection_failed[collection])return loaded?
    "Refresh failed. Showing the last loaded records; their current status could not be checked. Use Refresh to try again. See Activity for details.":
    "Could not load this list. Its contents are unknown. Use Refresh to try again. See Activity for details.";
  return loaded?NULL:"This list has not been loaded. Use Refresh to try again.";
}
static void collection_cards(App*app,gint i,const char*empty){
  const char *notice=collection_notice(app,i);
  if(notice)append_text(app->body,notice,app->collection_failed[i]?"error":"dim-label");
  gint count=collection_count(app,i);
  if(count<0)return;
  if(!count){
    if(!notice){
      GtkBox *panel=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,12));
      gtk_widget_add_css_class(GTK_WIDGET(panel),"ov-panel");
      const char *icons[]={"security-high-symbolic","network-server-symbolic","drive-harddisk-symbolic","document-revert-symbolic"};
      gtk_box_append(panel,ui_icon(icons[i],"blue"));
      append_text(panel,empty,"dim-label");
      gtk_box_append(app->body,GTK_WIDGET(panel));
    }
    return;
  }
  GtkBox *group=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,0));
  gtk_widget_add_css_class(GTK_WIDGET(group),"ov-group");
  gtk_box_append(app->body,GTK_WIDGET(group));
  JsonArray *records=json_node_get_array(app->collections[i]);
  for(guint j=0;j<json_array_get_length(records);j++){
    JsonNode *item=json_array_get_element(records,j);
    if(JSON_NODE_HOLDS_OBJECT(item))show_record(app,json_node_get_object(item),i,group);
  }
}
static void theme_changed(GtkDropDown*drop,GParamSpec*pspec,gpointer data){(void)pspec;App*app=data;guint i=gtk_drop_down_get_selected(drop);app->preferred_theme=i;adw_style_manager_set_color_scheme(adw_style_manager_get_default(),i==1?ADW_COLOR_SCHEME_FORCE_LIGHT:i==2?ADW_COLOR_SCHEME_FORCE_DARK:ADW_COLOR_SCHEME_DEFAULT);save_preferences(app);}
static void notifications_changed(GtkCheckButton*button,gpointer data){App*app=data;app->show_notifications=gtk_check_button_get_active(button);save_preferences(app);}
#if ADW_CHECK_VERSION(1, 5, 0)
#define OV_ABOUT_API(name) adw_about_dialog_##name
#define OV_ABOUT(obj) ADW_ABOUT_DIALOG(obj)
#else
#define OV_ABOUT_API(name) adw_about_window_##name
#define OV_ABOUT(obj) ADW_ABOUT_WINDOW(obj)
#endif
static void about_clicked(GtkButton*button,gpointer data){
  (void)button;App*app=data;const char*developers[]={"Vast Development Method",NULL};
#if ADW_CHECK_VERSION(1, 5, 0)
  AdwDialog*w=adw_about_dialog_new();
#else
  GtkWidget*w=adw_about_window_new();
#endif
  OV_ABOUT_API(set_application_name)(OV_ABOUT(w),"OctoVault");OV_ABOUT_API(set_application_icon)(OV_ABOUT(w),"io.vdm.OctoVault");
  OV_ABOUT_API(set_developer_name)(OV_ABOUT(w),"Vast Development Method");OV_ABOUT_API(set_developers)(OV_ABOUT(w),developers);OV_ABOUT_API(set_version)(OV_ABOUT(w),OCTOVAULT_VERSION);OV_ABOUT_API(set_website)(OV_ABOUT(w),"https://www.vdm.io");OV_ABOUT_API(set_issue_url)(OV_ABOUT(w),"https://github.com/octoleo/octovault/issues");OV_ABOUT_API(set_copyright)(OV_ABOUT(w),"© 2026 Vast Development Method");OV_ABOUT_API(set_license_type)(OV_ABOUT(w),GTK_LICENSE_APACHE_2_0);OV_ABOUT_API(set_comments)(OV_ABOUT(w),"Encrypted vaults and independent backups. Part of the OctoLeo Suite.");
  const char*tomb[]={"Tomb developers — https://dyne.org/tomb/",NULL};const char*restic[]={"Restic contributors — https://restic.net/",NULL};const char*desktop[]={"GNOME, GTK and libadwaita contributors", "systemd, GnuPG, cryptsetup and Linux contributors",NULL};
  OV_ABOUT_API(add_credit_section)(OV_ABOUT(w),"Vault technology",tomb);OV_ABOUT_API(add_credit_section)(OV_ABOUT(w),"Backup technology",restic);OV_ABOUT_API(add_credit_section)(OV_ABOUT(w),"Desktop and system integration",desktop);
  OV_ABOUT_API(add_legal_section)(OV_ABOUT(w),"Tomb","Tomb contributors",GTK_LICENSE_GPL_3_0,NULL);OV_ABOUT_API(add_legal_section)(OV_ABOUT(w),"Restic","Restic contributors",GTK_LICENSE_CUSTOM,"BSD 2-Clause License. See https://github.com/restic/restic/blob/master/LICENSE for the full license and copyright notices.");
#if ADW_CHECK_VERSION(1, 5, 0)
  adw_dialog_present(w,GTK_WIDGET(app->window));
#else
  gtk_window_set_transient_for(GTK_WINDOW(w),app->window);gtk_window_present(GTK_WINDOW(w));
#endif
}
#undef OV_ABOUT_API
#undef OV_ABOUT
#include "application-security.c"
static void security_clicked(GtkButton *button,gpointer data){
  (void)button;App *app=data;if(dashboard_allowed(app))security_settings_open(app);
}
#include "activity-view.c"

static char *vault_overview(App *app)
{
  int count=collection_count(app,0);
  if(count<0||app->collection_failed[0]||app->collection_pending[0])return collection_summary(app,0);
  if(!count)return g_strdup("No vaults registered");
  JsonArray *records=json_node_get_array(app->collections[0]);
  int open=0,unknown=0;
  for(int i=0;i<count;i++){
    JsonNode *item=json_array_get_element(records,i);
    JsonObject *record=JSON_NODE_HOLDS_OBJECT(item)?json_node_get_object(item):NULL;
    const char *status=str(record,"status");
    if(!strcmp(status,"open"))open++;
    else if(strcmp(status,"closed"))unknown++;
  }
  if(unknown)return g_strdup_printf("%d unlocked · %d unconfirmed",open,unknown);
  return g_strdup_printf("%d of %d %s unlocked",open,count,count==1?"vault":"vaults");
}

static void dashboard_overview(App *app)
{
  GtkBox *banner=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,12));
  GtkBox *text=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,8));
  gtk_widget_set_valign(GTK_WIDGET(text),GTK_ALIGN_CENTER);
  gtk_widget_set_hexpand(GTK_WIDGET(text),TRUE);
  gtk_widget_set_margin_start(GTK_WIDGET(text),22);
  gtk_widget_set_margin_top(GTK_WIDGET(text),16);
  gtk_widget_set_margin_bottom(GTK_WIDGET(text),16);
  gtk_box_append(banner,GTK_WIDGET(text));
  GtkBox *kicker=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,7));
  gtk_widget_add_css_class(GTK_WIDGET(kicker),"ov-kicker");
  gtk_box_append(kicker,ui_icon("security-high-symbolic",NULL));
  gtk_box_append(kicker,gtk_label_new("VAULT OVERVIEW"));
  gtk_box_append(text,GTK_WIDGET(kicker));
  g_autofree char *overview=vault_overview(app);
  append_text(text,overview,"ov-large");
  GtkBox *summary=ui_adaptive_row(app,8);
  gtk_box_append(text,GTK_WIDGET(summary));
  const guint groups[]={3,2,1};
  const char *icons[]={"x-office-calendar-symbolic","drive-multidisk-symbolic","drive-harddisk-symbolic"};
  for(guint i=0;i<G_N_ELEMENTS(groups);i++){
    GtkBox *metric=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,5));
    g_autofree char *value=collection_summary(app,groups[i]);
    gtk_box_append(metric,ui_icon(icons[i],NULL));
    append_text(metric,value,NULL);
    gtk_box_append(summary,GTK_WIDGET(metric));
  }
  GtkWidget *mark=ui_lion(118);
  gtk_widget_set_margin_end(mark,36);
  gtk_widget_set_margin_top(mark,8);
  gtk_widget_set_margin_bottom(mark,8);
  gtk_box_append(banner,mark);
  GtkWidget *panel=ui_backdrop(GTK_WIDGET(banner),FALSE);
  gtk_widget_add_css_class(panel,"ov-banner");
  gtk_box_append(app->body,panel);
}

static void dashboard_section(App *app, const char *name, guint collection,
                              const char *link, guint page)
{
  GtkBox *line=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,9));
  gtk_box_append(app->body,GTK_WIDGET(line));
  append_text(line,name,"title-2");
  int count=collection_count(app,collection);
  if(count>=0){
    g_autofree char *number=g_strdup_printf("%d",count);
    GtkWidget *badge=gtk_label_new(number);
    gtk_widget_add_css_class(badge,"ov-status");
    gtk_widget_set_valign(badge,GTK_ALIGN_CENTER);
    gtk_box_append(line,badge);
  }
  if(!app->navigation[page])return;
  GtkWidget *all=gtk_button_new_with_label(link);
  gtk_widget_add_css_class(all,"flat");
  gtk_widget_add_css_class(all,"ov-link");
  gtk_widget_set_hexpand(all,TRUE);
  gtk_widget_set_halign(all,GTK_ALIGN_END);
  g_signal_connect_swapped(all,"clicked",G_CALLBACK(gtk_widget_activate),app->navigation[page]);
  gtk_box_append(line,all);
}

static GtkBox *settings_group(App *app, const char *title)
{
  append_text(app->body,title,"title-3");
  GtkBox *group=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,0));
  gtk_widget_add_css_class(GTK_WIDGET(group),"ov-group");
  gtk_box_append(app->body,GTK_WIDGET(group));
  return group;
}

static void settings_row(App *app, GtkBox *group, const char *icon, const char *tone,
                         const char *title, const char *hint, GtkWidget *control)
{
  GtkBox *row=ui_adaptive_row(app,10);
  gtk_widget_add_css_class(GTK_WIDGET(row),"ov-row");
  GtkBox *lead=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,12));
  gtk_box_append(row,GTK_WIDGET(lead));
  gtk_box_append(lead,ui_icon(icon,tone));
  GtkBox *labels=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,4));
  gtk_widget_set_hexpand(GTK_WIDGET(labels),TRUE);
  gtk_box_append(lead,GTK_WIDGET(labels));
  append_text(labels,title,"heading");
  if(hint)append_text(labels,hint,"dim-label");
  if(control){
    gtk_widget_set_valign(control,GTK_ALIGN_CENTER);
    gtk_box_append(row,control);
  }
  gtk_box_append(group,GTK_WIDGET(row));
}

static void render_settings(App *app)
{
  GtkBox *access=settings_group(app,"Access and security");
  GtkWidget *security=gtk_button_new_with_label("Application security…");
  g_signal_connect(security,"clicked",G_CALLBACK(security_clicked),app);
  settings_row(app,access,"security-high-symbolic","teal","Sign-in and authorization",
      "Choose how to open OctoVault and when to authenticate again for backups, vault keys and security settings.",security);
  GtkWidget *manage=gtk_button_new_with_label("Manage personal access…");
  g_signal_connect(manage,"clicked",G_CALLBACK(access_manage_clicked),app);
  settings_row(app,access,"system-users-symbolic","violet","Personal access",
      "Review who can manage their own vaults and backups.",manage);
  settings_row(app,access,"drive-harddisk-system-symbolic","blue","System swap",
      "Check whether active swap is secure, set it up for this computer, or restore the previous configuration.",
      action_button(app,"Manage system swap…","system.secure-swap-status",NULL,NULL));
  GtkBox *desktop=settings_group(app,"Desktop");
  const char *themes[]={"Follow system","Light","Dark",NULL};
  GtkWidget *drop=gtk_drop_down_new_from_strings(themes);
  AdwColorScheme scheme=adw_style_manager_get_color_scheme(adw_style_manager_get_default());
  gtk_drop_down_set_selected(GTK_DROP_DOWN(drop),scheme==ADW_COLOR_SCHEME_FORCE_LIGHT?1:scheme==ADW_COLOR_SCHEME_FORCE_DARK?2:0);
  gtk_accessible_update_property(GTK_ACCESSIBLE(drop),GTK_ACCESSIBLE_PROPERTY_LABEL,"Appearance",-1);
  g_signal_connect(drop,"notify::selected",G_CALLBACK(theme_changed),app);
  settings_row(app,desktop,"preferences-desktop-appearance-symbolic","violet","Appearance",NULL,drop);
  GtkWidget *notify_button=gtk_check_button_new_with_label("Show operation notifications");
  gtk_check_button_set_active(GTK_CHECK_BUTTON(notify_button),app->show_notifications);
  g_signal_connect(notify_button,"toggled",G_CALLBACK(notifications_changed),app);
  settings_row(app,desktop,"preferences-system-notifications-symbolic","amber","Notifications",NULL,notify_button);
  GtkBox *services=settings_group(app,"Background services");
  settings_row(app,services,"x-office-calendar-symbolic","teal","Automation",
      "Unlock and lock events belong to each vault. Backup timing, power and network preferences belong to each backup plan. Services continue working after this window closes.",
      action_button(app,"Synchronize schedules","schedule.sync",NULL,NULL));
  settings_row(app,services,"dialog-password-symbolic","blue","Credential protection",
      "Backup credentials are encrypted by systemd. Hardware binding uses TPM2 when available. Save repository recovery information in a separate password manager so backups remain recoverable after losing this computer.",NULL);
  GtkWidget *about=gtk_button_new_with_label("About OctoVault");
  ui_button_icon(about,"help-about-symbolic");
  gtk_widget_set_halign(about,GTK_ALIGN_START);
  g_signal_connect(about,"clicked",G_CALLBACK(about_clicked),app);
  gtk_box_append(app->body,about);
}

static void render_page(App*app){
  if(!app->body||!dashboard_allowed(app))return;
  GtkWidget*child;while((child=gtk_widget_get_first_child(GTK_WIDGET(app->body))))gtk_box_remove(app->body,child);
  GtkBox *heading=ui_adaptive_row(app,8);
  gtk_box_append(app->body,GTK_WIDGET(heading));
  GtkWidget *title=label(app->page,"ov-large");
  gtk_widget_set_hexpand(title,TRUE);
  gtk_box_append(heading,title);
  GtkBox *toolbar=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8));
  gtk_box_append(heading,GTK_WIDGET(toolbar));
  if(!strcmp(app->page,"Dashboard")){
    gtk_box_append(toolbar,action_button(app,"Create backup…","ui.backup-setup",NULL,NULL));
    gtk_box_append(toolbar,action_button(app,"Create vault…","vault.create",NULL,"suggested-action"));
    dashboard_overview(app);
    dashboard_section(app,"Vaults",0,"All vaults",1);
    collection_cards(app,0,"Create or import a vault to protect folders and files.");
    dashboard_section(app,"Backup plans",3,"All backups",2);
    collection_cards(app,3,"Choose Create backup to connect storage, save recovery information, and select your files.");
  }else if(!strcmp(app->page,"Vaults")){
    gtk_box_append(toolbar,action_button(app,"Create vault…","vault.create",NULL,"suggested-action"));gtk_box_append(toolbar,action_button(app,"Import existing vault…","vault.import",NULL,NULL));
    append_text(app->body,"Create an encrypted vault, unlock it, then choose folders or files to protect. Protected data appears at its original location while unlocked. Locking reveals the separate placeholder at that location.","dim-label");collection_cards(app,0,"No vaults registered.");
  }else if(!strcmp(app->page,"Backups")){
    gtk_box_append(toolbar,action_button(app,"Create backup…","ui.backup-setup",NULL,"suggested-action"));gtk_box_append(toolbar,action_button(app,"Connect existing backup…","repository.import",NULL,NULL));
    append_text(app->body,"Plans","title-2");collection_cards(app,3,"Choose Create backup for guided setup.");append_text(app->body,"Backup storage & recovery","title-2");collection_cards(app,2,"Backup storage is set up when you create your first backup.");
  }else if(!strcmp(app->page,"Destinations")){
    gtk_box_append(toolbar,action_button(app,"Add destination…","destination.save",NULL,"suggested-action"));append_text(app->body,"Connect a local drive, S3 storage, SSH server, or REST backup server. Secrets are stored as encrypted service credentials.","dim-label");collection_cards(app,1,"No destinations configured.");
  }else if(!strcmp(app->page,"Activity")){
    activity_render(app,toolbar);
  }else{
    render_settings(app);
  }
}
static const char *const page_names[]={"Dashboard","Vaults","Backups","Destinations","Activity","Settings"};
static void navigation_changed(GtkToggleButton*button,gpointer data){
  App *app=data;
  if(!gtk_toggle_button_get_active(button))return;
  guint index=0;
  while(index<G_N_ELEMENTS(app->navigation)&&app->navigation[index]!=button)index++;
  if(index==G_N_ELEMENTS(app->navigation))return;
  g_free(app->page);app->page=g_strdup(page_names[index]);
  if(app->split&&adw_overlay_split_view_get_collapsed(app->split))
    adw_overlay_split_view_set_show_sidebar(app->split,FALSE);
  if(!strcmp(app->page,"Activity"))activity_select(app,ACTIVITY_CURRENT,NULL,NULL,0);
  else render_page(app);
}
static void update_jobs_visibility(GListModel *rows, guint position, guint removed, guint added, GtkWidget *scroll)
{
  (void)position;
  (void)removed;
  (void)added;
  gtk_widget_set_visible(scroll,g_list_model_get_n_items(rows)>0);
}

static void append_reboot_notice(GtkBox *parent)
{
  if(!g_file_test("/run/octovault-reboot-required",G_FILE_TEST_IS_REGULAR))return;
  GtkWidget *banner=adw_banner_new("Restart your computer to finish updating OctoVault. Desktop automation may be unavailable until then.");
  adw_banner_set_revealed(ADW_BANNER(banner),TRUE);
  gtk_box_append(parent,banner);
}

static void activate(GApplication*application,gpointer data){
  App*app=data;
  if(app->window){gtk_window_present(app->window);return;}
  if(!app->smoke&&!app->preview_instance&&g_file_test("/usr/bin/octovault-session",G_FILE_TEST_IS_REGULAR)&&g_file_test("/usr/bin/octovault-session",G_FILE_TEST_IS_EXECUTABLE)){
    char*arguments[]={"/usr/bin/octovault-session",NULL};
    /* The observer owns a unique session-bus name, so an existing autostart
     * process causes this launch to exit without creating a duplicate. */
    (void)g_spawn_async(NULL,arguments,NULL,G_SPAWN_STDOUT_TO_DEV_NULL|G_SPAWN_STDERR_TO_DEV_NULL,NULL,NULL,NULL,NULL);
  }
  adw_style_manager_set_color_scheme(adw_style_manager_get_default(),app->preferred_theme==1?ADW_COLOR_SCHEME_FORCE_LIGHT:app->preferred_theme==2?ADW_COLOR_SCHEME_FORCE_DARK:ADW_COLOR_SCHEME_DEFAULT);
  app->window=GTK_WINDOW(adw_application_window_new(GTK_APPLICATION(application)));
  gtk_window_set_title(app->window,"OctoVault");
  gtk_window_set_default_size(app->window,1100,780);
  GtkSettings *settings=gtk_widget_get_settings(GTK_WIDGET(app->window));
  int text_width=(int)adw_length_unit_to_px(ADW_LENGTH_UNIT_SP,400,settings);
  gtk_widget_set_size_request(GTK_WIDGET(app->window),MAX(500,text_width),420);
  gtk_widget_add_css_class(GTK_WIDGET(app->window),"ov-window");
  ui_install_palette(GTK_WIDGET(app->window));
  app->pages=GTK_STACK(gtk_stack_new());
  gtk_stack_set_transition_type(app->pages,GTK_STACK_TRANSITION_TYPE_NONE);
  adw_application_window_set_content(ADW_APPLICATION_WINDOW(app->window),GTK_WIDGET(app->pages));

  GtkBox *locked=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,0));
  gtk_stack_add_named(app->pages,GTK_WIDGET(locked),"locked");
  gtk_widget_add_css_class(GTK_WIDGET(locked),"ov-gate");
  gtk_box_append(locked,adw_header_bar_new());
  append_reboot_notice(locked);
  GtkBox *gate=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,14));
  gtk_widget_set_vexpand(GTK_WIDGET(gate),TRUE);
  gtk_widget_set_valign(GTK_WIDGET(gate),GTK_ALIGN_CENTER);
  gtk_box_append(locked,GTK_WIDGET(gate));
  gtk_box_append(gate,ui_backdrop(ui_lion(166),TRUE));
  GtkWidget *lock_title=gtk_label_new("OctoVault is locked");
  gtk_widget_add_css_class(lock_title,"ov-large");
  gtk_box_append(gate,lock_title);
  app->lock_message=GTK_LABEL(gtk_label_new(""));
  gtk_label_set_wrap(app->lock_message,TRUE);
  gtk_label_set_max_width_chars(app->lock_message,50);
  gtk_label_set_justify(app->lock_message,GTK_JUSTIFY_CENTER);
  gtk_widget_set_halign(GTK_WIDGET(app->lock_message),GTK_ALIGN_CENTER);
  gtk_box_append(gate,GTK_WIDGET(app->lock_message));
  app->unlock_button=gtk_button_new_with_mnemonic("_Unlock OctoVault");
  gtk_widget_add_css_class(app->unlock_button,"suggested-action");
  ui_button_icon(app->unlock_button,"changes-allow-symbolic");
  gtk_widget_set_halign(app->unlock_button,GTK_ALIGN_CENTER);
  gtk_box_append(gate,app->unlock_button);
  g_signal_connect(app->unlock_button,"clicked",G_CALLBACK(access_header_clicked),app);

  app->split=ADW_OVERLAY_SPLIT_VIEW(adw_overlay_split_view_new());
  adw_overlay_split_view_set_min_sidebar_width(app->split,214);
  adw_overlay_split_view_set_max_sidebar_width(app->split,224);
  gtk_stack_add_named(app->pages,GTK_WIDGET(app->split),"dashboard");

  GtkWidget *navigation=gtk_scrolled_window_new();
  gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(navigation),GTK_POLICY_NEVER,GTK_POLICY_AUTOMATIC);
  adw_overlay_split_view_set_sidebar(app->split,navigation);
  gtk_widget_add_css_class(navigation,"ov-sidebar");
  GtkBox *sidebar=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,6));
  margin(GTK_WIDGET(sidebar),12);
  gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(navigation),GTK_WIDGET(sidebar));
  GtkBox *brand=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,10));
  margin(GTK_WIDGET(brand),9);
  gtk_box_append(brand,ui_lion(40));
  append_text(brand,"OctoVault","title-2");
  gtk_box_append(sidebar,GTK_WIDGET(brand));
  static const char *const icons[]={"view-grid-symbolic","security-high-symbolic","document-revert-symbolic",
      "drive-harddisk-symbolic","preferences-system-time-symbolic","preferences-system-symbolic"};
  for(guint i=0;i<G_N_ELEMENTS(page_names);i++){
    if(i==5)gtk_box_append(sidebar,gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));
    GtkWidget *b=gtk_toggle_button_new_with_label(page_names[i]);
    app->navigation[i]=GTK_TOGGLE_BUTTON(b);
    if(i)gtk_toggle_button_set_group(app->navigation[i],app->navigation[0]);
    gtk_widget_add_css_class(b,"flat");
    gtk_widget_add_css_class(b,"ov-nav");
    ui_button_icon(b,icons[i]);
    g_signal_connect(b,"toggled",G_CALLBACK(navigation_changed),app);
    gtk_box_append(sidebar,b);
  }
  GtkWidget *about=gtk_button_new_with_label("About OctoVault");
  gtk_widget_set_vexpand(about,TRUE);
  gtk_widget_set_valign(about,GTK_ALIGN_END);
  gtk_widget_add_css_class(about,"flat");
  ui_button_icon(about,"help-about-symbolic");
  g_signal_connect(about,"clicked",G_CALLBACK(about_clicked),app);
  gtk_box_append(sidebar,about);
  gtk_box_append(sidebar,gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));
  GtkBox *access_box=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,7));
  gtk_box_append(access_box,ui_icon("security-high-symbolic",NULL));
  app->access_label=GTK_LABEL(label("Locked","heading"));
  gtk_box_append(access_box,GTK_WIDGET(app->access_label));
  gtk_box_append(sidebar,GTK_WIDGET(access_box));
  app->access_hint=GTK_LABEL(label("Checking management authorization…","dim-label"));
  gtk_box_append(sidebar,GTK_WIDGET(app->access_hint));
  app->access_button=gtk_button_new_with_label("Lock application");
  ui_button_icon(app->access_button,"changes-prevent-symbolic");
  g_signal_connect(app->access_button,"clicked",G_CALLBACK(access_header_clicked),app);
  gtk_box_append(sidebar,app->access_button);

  GtkBox *root=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,0));
  gtk_widget_add_css_class(GTK_WIDGET(root),"ov-main");
  adw_overlay_split_view_set_content(app->split,GTK_WIDGET(root));
  AdwHeaderBar *header=ADW_HEADER_BAR(adw_header_bar_new());
  gtk_box_append(root,GTK_WIDGET(header));
  append_reboot_notice(root);
  GtkWidget *toggle=gtk_toggle_button_new();
  gtk_button_set_icon_name(GTK_BUTTON(toggle),"sidebar-show-symbolic");
  gtk_widget_set_tooltip_text(toggle,"Toggle sidebar");
  g_object_bind_property(app->split,"show-sidebar",toggle,"active",G_BINDING_BIDIRECTIONAL|G_BINDING_SYNC_CREATE);
  adw_header_bar_pack_start(header,toggle);
  adw_header_bar_set_title_widget(header,adw_window_title_new("OctoVault","OctoLeo Suite"));
  app->refresh=gtk_button_new_from_icon_name("view-refresh-symbolic");
  gtk_widget_set_tooltip_text(app->refresh,"Refresh");
  g_signal_connect(app->refresh,"clicked",G_CALLBACK(refresh_clicked),app);
  adw_header_bar_pack_end(header,app->refresh);
  /* The same lock action and expiry notice stay available with the sidebar folded. */
  GtkWidget *quick_lock=gtk_button_new_with_label("Lock application");
  ui_button_icon(quick_lock,"changes-prevent-symbolic");
  g_signal_connect(quick_lock,"clicked",G_CALLBACK(access_header_clicked),app);
  g_object_bind_property(app->access_button,"sensitive",quick_lock,"sensitive",G_BINDING_SYNC_CREATE);
  g_object_bind_property(app->split,"show-sidebar",quick_lock,"visible",G_BINDING_SYNC_CREATE|G_BINDING_INVERT_BOOLEAN);
  adw_header_bar_pack_end(header,quick_lock);
  GtkWidget *notice=label(NULL,"caption");
  gtk_widget_set_margin_start(notice,16);
  gtk_widget_set_margin_end(notice,16);
  g_object_bind_property(app->access_hint,"label",notice,"label",G_BINDING_SYNC_CREATE);
  g_object_bind_property(app->split,"show-sidebar",notice,"visible",G_BINDING_SYNC_CREATE|G_BINDING_INVERT_BOOLEAN);
  gtk_box_append(root,notice);
  GtkWidget *scroll=gtk_scrolled_window_new();
  gtk_widget_set_vexpand(scroll,TRUE);
  gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),GTK_POLICY_NEVER,GTK_POLICY_AUTOMATIC);
  gtk_box_append(root,scroll);
  GtkWidget *clamp=adw_clamp_new();
  adw_clamp_set_maximum_size(ADW_CLAMP(clamp),1160);
  adw_clamp_set_tightening_threshold(ADW_CLAMP(clamp),970);
  gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll),clamp);
  app->body=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,12));
  margin(GTK_WIDGET(app->body),22);
  adw_clamp_set_child(ADW_CLAMP(clamp),GTK_WIDGET(app->body));
  AdwBreakpoint *compact=adw_breakpoint_new(adw_breakpoint_condition_parse("max-width: 960sp"));
  adw_breakpoint_add_setters(compact,G_OBJECT(app->split),"collapsed",TRUE,
      app->body,"margin-start",10,app->body,"margin-end",10,NULL);
  adw_application_window_add_breakpoint(ADW_APPLICATION_WINDOW(app->window),compact);
  GtkScrolledWindow *job_scroll=GTK_SCROLLED_WINDOW(gtk_scrolled_window_new());
  gtk_scrolled_window_set_policy(job_scroll,GTK_POLICY_NEVER,GTK_POLICY_AUTOMATIC);
  gtk_scrolled_window_set_propagate_natural_height(job_scroll,TRUE);
  gtk_scrolled_window_set_max_content_height(job_scroll,200);
  app->jobs=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,0));
  gtk_widget_add_css_class(GTK_WIDGET(app->jobs),"ov-jobs");
  gtk_scrolled_window_set_child(job_scroll,GTK_WIDGET(app->jobs));
  gtk_widget_set_visible(GTK_WIDGET(job_scroll),FALSE);
  GListModel *rows=gtk_widget_observe_children(GTK_WIDGET(app->jobs));
  g_signal_connect_object(rows,"items-changed",G_CALLBACK(update_jobs_visibility),job_scroll,0);
  g_object_set_data_full(G_OBJECT(job_scroll),"job-rows",rows,g_object_unref);
  gtk_box_append(root,GTK_WIDGET(job_scroll));
  gtk_toggle_button_set_active(app->navigation[0],TRUE);
  display_access(app);access_update_header(app);gtk_window_present(app->window);
}
static void smoke_shared_and_fido_forms(App *app){
  Operation backup={.app=app,.op="backup.run",.title="Run backup"};
  app->backup=&backup;show_job(&backup);
  JsonNode *saved=app->collections[0];GQueue *saved_queue=app->pending_unlocks;app->pending_unlocks=g_queue_new();g_queue_push_tail(app->pending_unlocks,g_strdup("different"));
  JsonArray *vaults=json_array_new();app->collections[0]=json_node_new(JSON_NODE_ARRAY);json_node_take_array(app->collections[0],vaults);
  const char *ids[]={"selected","matching","different"};
  for(guint i=0;i<G_N_ELEMENTS(ids);i++){JsonObject *record=json_object_new();json_object_set_string_member(record,"id",ids[i]);json_object_set_string_member(record,"name",ids[i]);json_object_set_string_member(record,"auth","key");json_object_set_string_member(record,"status","closed");json_object_set_string_member(record,"key_file",i==2?"/home/example/different.key":"/home/example/shared.key");json_array_add_object_element(vaults,record);}
  JsonObject *selected=json_array_get_object_element(vaults,0);open_form(app,"vault.open","Shared unlock test",selected);GListModel *windows=gtk_window_get_toplevels();GtkWindow *window=g_list_model_get_item(windows,g_list_model_get_n_items(windows)-1);Form *form=g_object_get_data(G_OBJECT(window),"form");
  Field *matching=find_field(form,"_unlock_shared"),*remaining=find_field(form,"_unlock_remaining");g_assert_true(gtk_widget_get_visible(matching->row));g_assert_true(gtk_widget_get_visible(remaining->row));g_assert_nonnull(strstr(gtk_label_get_text(matching->hint),"matching"));g_assert_nonnull(strstr(gtk_label_get_text(remaining->hint),"different"));
  gtk_editable_set_text(GTK_EDITABLE(find_field(form,"password")->widget),"test-only-passphrase");gboolean accepted=FALSE;JsonObject *params=form_parameters(form,&accepted);g_assert_true(accepted);remember_shared_unlock(form,params);g_assert_null(app->shared_password);
  gtk_check_button_set_active(GTK_CHECK_BUTTON(matching->widget),TRUE);remember_shared_unlock(form,params);g_assert_cmpstr(app->shared_password,==,"test-only-passphrase");g_assert_true(g_hash_table_contains(app->shared_vaults,"matching"));g_assert_false(g_hash_table_contains(app->shared_vaults,"different"));clear_shared_unlock(app);
  gtk_check_button_set_active(GTK_CHECK_BUTTON(matching->widget),FALSE);gtk_check_button_set_active(GTK_CHECK_BUTTON(remaining->widget),TRUE);remember_shared_unlock(form,params);g_assert_true(g_hash_table_contains(app->shared_vaults,"different"));clear_shared_unlock(app);wipe((char *)str(params,"password"));json_object_unref(params);gtk_window_destroy(window);g_object_unref(window);
  json_object_set_string_member(selected,"fido2_credential","test-credential");open_form(app,"vault.open","FIDO2 unlock test",selected);window=g_list_model_get_item(windows,g_list_model_get_n_items(windows)-1);form=g_object_get_data(G_OBJECT(window),"form");g_assert_false(gtk_widget_get_visible(find_field(form,"password")->row));g_assert_true(gtk_widget_get_visible(find_field(form,"_fido_pin")->row));
  gtk_editable_set_text(GTK_EDITABLE(find_field(form,"_fido_pin")->widget),"1234");params=form_parameters(form,&accepted);g_assert_true(accepted);g_assert_cmpstr(str(params,"fido2_pin"),==,"1234");g_assert_cmpstr(str(params,"fido2_credential"),==,"test-credential");g_assert_cmpstr(str(params,"fido2_generation"),==,"test-credential");g_assert_false(json_object_has_member(params,"password"));g_assert_false(gtk_widget_get_visible(find_field(form,"_unlock_shared")->row));json_object_unref(params);
  gtk_check_button_set_active(GTK_CHECK_BUTTON(find_field(form,"_use_passphrase")->widget),TRUE);g_assert_true(gtk_widget_get_visible(find_field(form,"password")->row));g_assert_false(gtk_widget_get_visible(find_field(form,"_fido_pin")->row));gtk_window_destroy(window);g_object_unref(window);
  /* Both buttons stay bound to their own service job. A lock submission
   * takes priority and cancels the backup through the regular form path. */
  Operation unlock={.app=app,.op="vault.open",.title="Unlock vault"};
  app->active=&unlock;show_job(&unlock);
  GtkWidget *cancel=gtk_widget_get_last_child(gtk_widget_get_first_child(unlock.row));
  g_signal_emit_by_name(cancel,"clicked");
  g_assert_cmpint(unlock.cancelled,==,1);g_assert_cmpint(backup.cancelled,==,0);
  gtk_box_remove(app->jobs,unlock.row);g_clear_object(&unlock.row);app->active=NULL;
  open_form(app,"vault.close","Lock vault",selected);
  window=g_list_model_get_item(windows,g_list_model_get_n_items(windows)-1);
  form=g_object_get_data(G_OBJECT(window),"form");g_assert_nonnull(form);submit_form(NULL,form);
  g_assert_cmpstr(str(app->priority_lock,"id"),==,"selected");g_assert_cmpint(backup.cancelled,==,1);
  g_clear_pointer(&app->priority_lock,json_object_unref);g_object_unref(window);
  gtk_box_remove(app->jobs,backup.row);g_clear_object(&backup.row);app->backup=NULL;
  json_node_free(app->collections[0]);app->collections[0]=saved;g_queue_free_full(app->pending_unlocks,g_free);app->pending_unlocks=saved_queue;
}
static void smoke_submit_count(GtkButton *button,gpointer data){(void)button;App *app=data;app->keyboard_activations++;}
static gboolean smoke_press_enter(gpointer data){
  App *app=data;Form *form=g_object_get_data(G_OBJECT(app->keyboard_test_window),"form");g_signal_emit_by_name(find_field(form,"password")->widget,"activate");return G_SOURCE_REMOVE;
}
static gboolean smoke_check_enter(gpointer data){
  App *app=data;g_assert_cmpuint(app->keyboard_activations,==,1);gtk_window_destroy(app->keyboard_test_window);g_clear_object(&app->keyboard_test_window);return G_SOURCE_REMOVE;
}
static void smoke_compact_forms(App *app){
  JsonObject *record=json_object_new();json_object_set_string_member(record,"name","Keyboard test vault");json_object_set_string_member(record,"auth","key");
  open_form(app,"vault.open","Unlock vault",record);GListModel *windows=gtk_window_get_toplevels();app->keyboard_test_window=g_list_model_get_item(windows,g_list_model_get_n_items(windows)-1);Form *form=g_object_get_data(G_OBJECT(app->keyboard_test_window),"form");
  Field *password=find_field(form,"password");gboolean activates=FALSE;g_object_get(password->widget,"activates-default",&activates,NULL);g_assert_false(activates);g_assert_true(gtk_window_get_default_widget(form->window)==form->submit);g_assert_cmpstr(gtk_button_get_label(GTK_BUTTON(form->submit)),==,"_Unlock");
  g_assert_false(gtk_widget_get_visible(find_field(form,"_fido_pin")->row));g_assert_false(gtk_widget_get_visible(find_field(form,"_use_passphrase")->row));
  g_signal_handlers_block_matched(form->submit,G_SIGNAL_MATCH_FUNC,0,0,NULL,G_CALLBACK(submit_form),NULL);g_signal_connect(form->submit,"clicked",G_CALLBACK(smoke_submit_count),app);
  g_timeout_add(60,smoke_press_enter,app);g_timeout_add(280,smoke_check_enter,app);json_object_unref(record);
}
static gboolean smoke_finished(gpointer data){
  App*app=data;
  if(app->keyboard_test_window)return G_SOURCE_CONTINUE;
  if(app->screenshot_unlock||app->screenshot_lock){int height=gtk_widget_get_height(GTK_WIDGET(app->screenshot_window));g_assert_cmpint(height,>,100);g_assert_cmpint(height,<,600);}
  if(app->screenshot){
    GtkWidget*widget=GTK_WIDGET(app->screenshot_window?app->screenshot_window:app->window);int width=gtk_widget_get_width(widget),height=gtk_widget_get_height(widget);
    GdkPaintable*paintable=gtk_widget_paintable_new(widget);GtkSnapshot*snapshot=gtk_snapshot_new();gdk_paintable_snapshot(paintable,GDK_SNAPSHOT(snapshot),width,height);
    GskRenderNode*node=gtk_snapshot_free_to_node(snapshot);
    if(node){GskRenderer*renderer=gtk_native_get_renderer(GTK_NATIVE(widget));graphene_rect_t bounds=GRAPHENE_RECT_INIT(0,0,width,height);GdkTexture*texture=gsk_renderer_render_texture(renderer,node,&bounds);g_assert_true(gdk_texture_save_to_png(texture,app->screenshot));g_object_unref(texture);gsk_render_node_unref(node);}else g_error("The native screenshot has no rendered contents");g_object_unref(paintable);
  }
  g_application_quit(G_APPLICATION(app->application));return G_SOURCE_REMOVE;
}
static JsonObject *registered_vault(App *app,const char *id){
  JsonNode *node=app->collections[0];if(!node||!JSON_NODE_HOLDS_ARRAY(node))return NULL;
  JsonArray *vaults=json_node_get_array(node);
  for(guint i=0;i<json_array_get_length(vaults);i++){JsonNode *item=json_array_get_element(vaults,i);if(JSON_NODE_HOLDS_OBJECT(item)&&!strcmp(str(json_node_get_object(item),"id"),id))return json_node_get_object(item);}
  return NULL;
}
static gboolean unlock_registered(App*app,const char*id){
  JsonObject *record=registered_vault(app,id);if(!record)return FALSE;
  if(!strcmp(str(record,"status"),"open")){g_idle_add(drain_unlocks,app);return TRUE;}
  if(app->shared_password&&app->shared_vaults&&g_hash_table_contains(app->shared_vaults,id)&&!vault_needs_swap_choice(record)&&!openpgp_auth(str(record,"auth"))){
    JsonObject *params=json_object_new();json_object_set_string_member(params,"id",id);json_object_set_string_member(params,"password",app->shared_password);g_hash_table_remove(app->shared_vaults,id);start_operation(app,"vault.open",params,"Unlock vault",-1,FALSE);wipe((char *)str(params,"password"));json_object_unref(params);
  }else{app->automatic_prompt=TRUE;g_free(app->current_unlock);app->current_unlock=g_strdup(id);open_form(app,"vault.open","Unlock vault",record);}
  return TRUE;
}
static const char *queued_unlock_scope(App *app){
  if(access_system(app))return NULL;
  gboolean personal=FALSE;
  for(GList *item=app->pending_unlocks->head;item;item=item->next){
    JsonObject *record=registered_vault(app,item->data);
    if(!record||vault_status_unknown(record)||!strcmp(str(record,"status"),"open"))continue;
    if(access_record_requires_system(app,"vault.open",record)||!boolean(app->access_state,"delegated_personal"))return "system";
    personal=TRUE;
  }
  return personal&&!access_can(app,"vault.open")?"personal":NULL;
}
static gboolean drain_unlocks(gpointer data){
  App *app=data;
  if(!foreground_available(app,"vault.open")||app->current_unlock||app->access_status_pending||!app->collections[0])return G_SOURCE_REMOVE;
  if(g_queue_is_empty(app->pending_unlocks)){clear_shared_unlock(app);return G_SOURCE_REMOVE;}
  JsonObject *record=registered_vault(app,g_queue_peek_head(app->pending_unlocks));
  if(record&&vault_status_unknown(record))return G_SOURCE_REMOVE;
  if(record&&strcmp(str(record,"status"),"open")){
    const char *scope=queued_unlock_scope(app);
    if(scope){
      clear_shared_unlock(app);
      if(g_strcmp0(app->unlock_requested_scope,scope)&&!app->access_busy&&boolean(app->access_state,"available")){
        app->unlock_requested_scope=scope;access_request_unlock(app,scope);
      }
      return G_SOURCE_REMOVE;
    }
    if(!access_can(app,"vault.open"))return G_SOURCE_REMOVE;
  }
  char *id=g_queue_pop_head(app->pending_unlocks);
  if(!unlock_registered(app,id)){error_window(app,"Vault is unavailable","The requested vault is no longer registered. Refresh the vault list and check its settings.");g_idle_add(drain_unlocks,app);}
  g_free(id);return G_SOURCE_REMOVE;
}
static void smoke_label_text(GtkWidget*widget,GString*text){
  if(GTK_IS_LABEL(widget)){g_string_append(text,gtk_label_get_text(GTK_LABEL(widget)));g_string_append_c(text,'\n');}
  for(GtkWidget*child=gtk_widget_get_first_child(widget);child;child=gtk_widget_get_next_sibling(child))smoke_label_text(child,text);
}
static void smoke_unlinked_vault_card(App*app){
  JsonObject*record=json_object_new();json_object_set_string_member(record,"id","sample-documents-vault");json_object_set_string_member(record,"name","Documents vault");json_object_set_string_member(record,"status","open");json_object_set_string_member(record,"execution_scope","system");json_object_set_string_member(record,"auth","key");
  json_object_set_string_member(record,"file","/home/example/Documents_vault.tomb");json_object_set_string_member(record,"mountpoint","/home/example/.local/share/octovault/mounts/sample-documents-vault");json_object_set_array_member(record,"protected_locations",json_array_new());json_object_set_boolean_member(record,"has_contents",FALSE);
  JsonObject*usage=json_object_new();json_object_set_int_member(usage,"total",9700000000LL);json_object_set_int_member(usage,"available",9200000000LL);json_object_set_object_member(record,"usage",usage);
  JsonArray*vaults=json_array_new();json_array_add_object_element(vaults,record);if(app->collections[0])json_node_free(app->collections[0]);app->collections[0]=json_node_new(JSON_NODE_ARRAY);json_node_take_array(app->collections[0],vaults);gtk_toggle_button_set_active(app->navigation[1],TRUE);
  GString*text=g_string_new(NULL);smoke_label_text(GTK_WIDGET(app->body),text);const char*protection=strstr(text->str,"The vault folder is empty."),*capacity=strstr(text->str,"Space available for files:");g_assert_nonnull(protection);g_assert_nonnull(capacity);g_assert_true(protection<capacity);g_assert_null(strstr(text->str," available of "));g_assert_nonnull(strstr(text->str,"This number does not show whether a folder is protected."));g_string_free(text,TRUE);
}
static void smoke_dashboard_vault_card(App *app){
  g_autoptr(JsonNode) fixture=parse_json("{\"id\":\"documents\",\"name\":\"Documents\",\"status\":\"open\","
      "\"protected_locations\":[{\"source\":\"/home/test/docs\",\"active\":true},{\"source\":\"/home/test/mail\",\"active\":false}]}",NULL);
  JsonObject *record=json_node_get_object(fixture);
  GtkBox *saved_body=app->body;
  char *saved_page=app->page;
  app->body=GTK_BOX(g_object_ref_sink(gtk_box_new(GTK_ORIENTATION_VERTICAL,0)));
  app->page="Dashboard";
  const char *ids[]={"documents","other","documents"};
  for(guint i=0;i<G_N_ELEMENTS(ids);i++){
    json_object_set_string_member(record,"id",ids[i]);
    show_record(app,record,0,app->body);
    GtkWidget *card=gtk_widget_get_first_child(GTK_WIDGET(app->body));
    GtkWidget *heading=gtk_widget_get_first_child(card);
    GtkWidget *identity=gtk_widget_get_first_child(heading);
    GtkToggleButton *toggle=GTK_TOGGLE_BUTTON(gtk_widget_get_first_child(identity));
    GtkWidget *details=gtk_widget_get_last_child(card);
    g_autoptr(GString) summary=g_string_new(NULL),paths=g_string_new(NULL);
    smoke_label_text(GTK_WIDGET(toggle),summary);
    smoke_label_text(details,paths);
    g_assert_nonnull(strstr(summary->str,"1 of 2 locations mounted"));
    g_assert_nonnull(strstr(paths->str,"/home/test/mail"));
    g_assert_cmpint(gtk_widget_get_visible(details),==,i==2);
    gtk_toggle_button_set_active(toggle,i==0);
    g_assert_cmpint(gtk_widget_get_visible(details),==,i==0);
    gtk_box_remove(app->body,card);
  }
  g_object_unref(app->body);
  app->body=saved_body;
  app->page=saved_page;
}
static void smoke_unknown_vault_card(App *app){
  GtkBox *saved_body=app->body;app->body=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,0));g_object_ref_sink(app->body);
  JsonObject *record=json_object_new();json_object_set_string_member(record,"id","busy-vault");json_object_set_string_member(record,"name","Documents");json_object_set_string_member(record,"status","unknown");json_object_set_string_member(record,"status_reason","operation_in_progress");json_object_set_null_member(record,"usage");json_object_set_null_member(record,"protected_locations");
  show_record(app,record,0,app->body);
  GString *text=g_string_new(NULL);smoke_label_text(GTK_WIDGET(app->body),text);
  g_assert_nonnull(strstr(text->str,"Status not checked"));g_assert_nonnull(strstr(text->str,"Vault status is being updated."));g_assert_null(strstr(text->str,"No folders or files are linked"));g_assert_null(strstr(text->str,"Space available for files"));g_string_free(text,TRUE);
  GtkWidget *card=gtk_widget_get_first_child(GTK_WIDGET(app->body));GtkWidget *heading=gtk_widget_get_first_child(card);GtkWidget *buttons=gtk_widget_get_last_child(heading);
  GtkWidget *unlock=gtk_widget_get_first_child(buttons),*lock=gtk_widget_get_next_sibling(unlock),*protect=gtk_widget_get_next_sibling(lock);
  g_assert_cmpstr(ui_button_label(GTK_BUTTON(unlock)),==,"Unlock");g_assert_false(gtk_widget_get_sensitive(unlock));g_assert_cmpstr(ui_button_label(GTK_BUTTON(lock)),==,"Lock");g_assert_true(gtk_widget_get_sensitive(lock));g_assert_false(gtk_widget_get_sensitive(protect));
  json_object_unref(record);g_object_unref(app->body);app->body=saved_body;
}
static void smoke_action_menu(App*app){
  GtkBox*menu=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,2));margin(GTK_WIDGET(menu),6);
  add_menu_action(menu,app,"Folder protection & recovery","migration.list",NULL);
  GtkWidget*scroll=action_menu_scroll(menu);g_object_ref_sink(scroll);
  int menu_min=0,menu_natural=0,scroll_min=0,scroll_natural=0;
  gtk_widget_measure(GTK_WIDGET(menu),GTK_ORIENTATION_HORIZONTAL,-1,&menu_min,&menu_natural,NULL,NULL);
  gtk_widget_measure(scroll,GTK_ORIENTATION_HORIZONTAL,-1,&scroll_min,&scroll_natural,NULL,NULL);
  g_assert_cmpint(scroll_min,>=,menu_min);g_assert_cmpint(scroll_natural,>=,menu_natural);g_assert_cmpint(scroll_natural,>=,260);
  GtkPolicyType horizontal,vertical;gtk_scrolled_window_get_policy(GTK_SCROLLED_WINDOW(scroll),&horizontal,&vertical);
  g_assert_cmpint(horizontal,==,GTK_POLICY_NEVER);g_assert_cmpint(vertical,==,GTK_POLICY_AUTOMATIC);g_object_unref(scroll);
}
static void smoke_vault_rename(App*app){
  JsonObject*record=json_object_new();
  json_object_set_string_member(record,"id","rename-fixture");
  json_object_set_string_member(record,"file","/old vault/Personal.tomb");
  json_object_set_string_member(record,"execution_scope","personal");
  open_form(app,"vault.rename","Change Tomb Name",record);
  GListModel*windows=gtk_window_get_toplevels();GtkWindow*w=g_list_model_get_item(windows,g_list_model_get_n_items(windows)-1);
  Form*f=g_object_get_data(G_OBJECT(w),"form");Field*name=find_field(f,"filename");
  g_assert_cmpstr(gtk_editable_get_text(GTK_EDITABLE(name->widget)),==,"Personal.tomb");
  gtk_editable_set_text(GTK_EDITABLE(name->widget),"Personal");
  gboolean accepted=FALSE;JsonObject*params=form_parameters(f,&accepted);
  g_assert_true(accepted);g_assert_cmpstr(str(params,"id"),==,"rename-fixture");
  g_assert_cmpstr(str(params,"filename"),==,"Personal");json_object_unref(params);
  gtk_window_destroy(w);g_object_unref(w);json_object_unref(record);
}
static void smoke_protection_form(App*app){
  open_form(app,"migration.add","Protect a folder or file",NULL);GListModel*windows=gtk_window_get_toplevels();GtkWindow*w=g_list_model_get_item(windows,g_list_model_get_n_items(windows)-1);Form*f=g_object_get_data(G_OBJECT(w),"form");Field*source=find_field(f,"source"),*relative=find_field(f,"relative");
  gtk_editable_set_text(GTK_EDITABLE(source->widget),"/home/person/Documents");g_assert_cmpstr(gtk_editable_get_text(GTK_EDITABLE(relative->widget)),==,"Documents");g_assert_nonnull(strstr(gtk_label_get_text(f->location_preview),"/home/person/Documents"));
  g_assert_false(gtk_widget_get_visible(relative->row));gboolean accepted=FALSE;JsonObject*params=form_parameters(f,&accepted);g_assert_true(accepted);g_assert_cmpstr(str(params,"relative"),==,"Documents");json_object_unref(params);
  gtk_editable_set_text(GTK_EDITABLE(source->widget),"/home/person/Pictures");g_assert_cmpstr(gtk_editable_get_text(GTK_EDITABLE(relative->widget)),==,"Pictures");
  gtk_check_button_set_active(f->advanced,TRUE);g_assert_true(gtk_widget_get_visible(relative->row));gtk_editable_set_text(GTK_EDITABLE(relative->widget),"Private/Photos");gtk_editable_set_text(GTK_EDITABLE(source->widget),"/home/person/Photos");g_assert_cmpstr(gtk_editable_get_text(GTK_EDITABLE(relative->widget)),==,"Private/Photos");g_assert_nonnull(strstr(gtk_label_get_text(f->location_preview),"Private/Photos"));
  gtk_check_button_set_active(f->advanced,FALSE);g_assert_false(gtk_widget_get_visible(relative->row));params=form_parameters(f,&accepted);g_assert_true(accepted);g_assert_cmpstr(str(params,"relative"),==,"Private/Photos");json_object_unref(params);
  gtk_window_destroy(w);g_object_unref(w);
}
static void smoke_recovery_form(App*app){
  JsonNode*saved_vaults=app->collections[0];app->collections[0]=json_node_new(JSON_NODE_ARRAY);JsonArray*vaults=json_array_new();json_node_take_array(app->collections[0],vaults);
  JsonObject*vault=json_object_new();json_object_set_string_member(vault,"id","selected-vault");json_object_set_string_member(vault,"name","Documents vault");json_object_set_string_member(vault,"execution_scope","personal");json_array_add_object_element(vaults,vault);
  JsonObject*migration=json_object_new();json_object_set_string_member(migration,"migration_id","legacy-protection");json_object_set_string_member(migration,"source","/home/person/Documents");
  const char*actions[]={"resume","rollback"};const char*methods[]={"key","gpg"};
  for(guint i=0;i<G_N_ELEMENTS(actions);i++)for(guint j=0;j<G_N_ELEMENTS(methods);j++){
    json_object_set_string_member(vault,"auth",methods[j]);JsonObject*record=migration_form_parameters(app,"selected-vault",migration,actions[i]);
    open_form(app,"migration.recover",!strcmp(actions[i],"rollback")?"Restore original location":"Resume protection",record);json_object_unref(record);
    GListModel*windows=gtk_window_get_toplevels();GtkWindow*w=g_list_model_get_item(windows,g_list_model_get_n_items(windows)-1);Form*f=g_object_get_data(G_OBJECT(w),"form");
    g_assert_null(find_field(f,"migration_id"));g_assert_null(find_field(f,"action"));g_assert_cmpstr(str(f->original,"name"),==,"Documents vault");
    gboolean needs_passphrase=!strcmp(actions[i],"resume")&&!strcmp(methods[j],"key");g_assert_cmpint(find_field(f,"password")!=NULL,==,needs_passphrase);
    gboolean accepted=FALSE;JsonObject*params=form_parameters(f,&accepted);g_assert_true(accepted);g_assert_cmpstr(str(params,"id"),==,"selected-vault");g_assert_cmpstr(str(params,"migration_id"),==,"legacy-protection");g_assert_cmpstr(str(params,"action"),==,actions[i]);g_assert_false(json_object_has_member(params,"source"));json_object_unref(params);
    gtk_window_destroy(w);g_object_unref(w);
  }
  json_object_set_string_member(migration,"stage","rolled_back");migration_result_window(app,"selected-vault",migration);
  GListModel*windows=gtk_window_get_toplevels();GtkWindow*result=g_list_model_get_item(windows,g_list_model_get_n_items(windows)-1);GtkWidget*buttons=gtk_widget_get_last_child(gtk_window_get_child(result));GtkWidget*protect=gtk_widget_get_last_child(buttons);g_signal_emit_by_name(protect,"clicked");g_object_unref(result);
  GtkWindow*form_window=g_list_model_get_item(windows,g_list_model_get_n_items(windows)-1);Form*f=g_object_get_data(G_OBJECT(form_window),"form");g_assert_cmpstr(f->operation,==,"migration.add");g_assert_cmpstr(gtk_editable_get_text(GTK_EDITABLE(find_field(f,"source")->widget)),==,"/home/person/Documents");g_assert_cmpstr(gtk_editable_get_text(GTK_EDITABLE(find_field(f,"relative")->widget)),==,"Documents");
  gboolean accepted=FALSE;JsonObject*params=form_parameters(f,&accepted);g_assert_true(accepted);g_assert_cmpstr(str(params,"id"),==,"selected-vault");g_assert_cmpstr(str(params,"relative"),==,"Documents");g_assert_false(json_object_has_member(params,"migration_id"));g_assert_false(json_object_has_member(params,"action"));json_object_unref(params);gtk_window_destroy(form_window);g_object_unref(form_window);
  json_object_unref(migration);json_node_free(app->collections[0]);app->collections[0]=saved_vaults;
}
static void smoke_vault_creation(Form*f){
  GError*error=NULL;char*sample_path=NULL;int fd=g_file_open_tmp("octovault-ui-XXXXXX",&sample_path,&error);g_assert_no_error(error);g_assert_cmpint(fd,>=,0);g_assert_true(g_close(fd,&error));g_assert_no_error(error);
  gtk_editable_set_text(GTK_EDITABLE(find_field(f,"name")->widget),"Personal");
  gtk_editable_set_text(GTK_EDITABLE(find_field(f,"directory")->widget),g_get_tmp_dir());
  char*expected=g_build_filename(g_get_tmp_dir(),"Personal",NULL);
  char*preview=g_strdup_printf("Encrypted container: %s",expected);
  g_assert_cmpstr(gtk_label_get_text(f->location_preview),==,preview);g_free(preview);g_free(expected);
  gtk_editable_set_text(GTK_EDITABLE(find_field(f,"key_file")->widget),sample_path);
  gtk_editable_set_text(GTK_EDITABLE(find_field(f,"image_source")->widget),sample_path);
  gtk_editable_set_text(GTK_EDITABLE(find_field(f,"recipient")->widget),"1111111111111111111111111111111111111111!");
  gtk_editable_set_text(GTK_EDITABLE(find_field(f,"password")->widget),"smoke-test-only");
  gtk_editable_set_text(GTK_EDITABLE(find_field(f,"_confirm_password")->widget),"smoke-test-only");
  Field*auth=find_field(f,"auth"),*existing=find_field(f,"use_existing_key");
  for(guint i=0;i<auth->values->len;i++)for(guint reuse=0;reuse<2;reuse++){
    gtk_drop_down_set_selected(GTK_DROP_DOWN(auth->widget),i);gtk_check_button_set_active(GTK_CHECK_BUTTON(existing->widget),reuse);
    const char*method=g_ptr_array_index(auth->values,i);gboolean accepted=FALSE;JsonObject*params=form_parameters(f,&accepted);g_assert_true(accepted);
    g_assert_cmpstr(str(params,"auth"),==,!strcmp(method,"token")?"gpg":method);g_assert_cmpint(boolean(params,"require_token"),==,!strcmp(method,"token"));g_assert_cmpint(boolean(params,"use_existing_key"),==,(gboolean)reuse);
    g_assert_cmpint(json_object_has_member(params,"key_file"),==,(gboolean)reuse);
    g_assert_cmpint(json_object_has_member(params,"image_source"),==,!reuse&&!strcmp(method,"image"));
    g_assert_cmpint(json_object_has_member(params,"recipient"),==,!reuse&&openpgp_auth(method));
    g_assert_cmpint(json_object_has_member(params,"password"),==,!openpgp_auth(method));
    g_assert_false(json_object_has_member(params,"file"));g_assert_false(json_object_has_member(params,"mountpoint"));g_assert_false(json_object_has_member(params,"_confirm_password"));
    json_object_unref(params);
  }
  gtk_drop_down_set_selected(GTK_DROP_DOWN(auth->widget),0);gtk_check_button_set_active(GTK_CHECK_BUTTON(existing->widget),FALSE);
  gtk_editable_set_text(GTK_EDITABLE(find_field(f,"_confirm_password")->widget),"does-not-match");gboolean accepted=TRUE;JsonObject*params=form_parameters(f,&accepted);g_assert_false(accepted);json_object_unref(params);
  gtk_editable_set_text(GTK_EDITABLE(find_field(f,"_confirm_password")->widget),"smoke-test-only");
  gtk_check_button_set_active(f->advanced,TRUE);gtk_drop_down_set_selected(GTK_DROP_DOWN(find_field(f,"open_on")->widget),1);gtk_check_button_set_active(GTK_CHECK_BUTTON(find_field(f,"force_close")->widget),TRUE);gtk_check_button_set_active(f->advanced,FALSE);
  params=form_parameters(f,&accepted);g_assert_true(accepted);g_assert_cmpstr(str(params,"open_on"),==,"manual");g_assert_true(boolean(params,"force_close"));g_assert_true(string_array_has(json_object_get_member(params,"close_on"),"shutdown"));json_object_unref(params);
  gtk_spin_button_set_value(GTK_SPIN_BUTTON(find_field(f,"size_gb")->widget),0.05);
  params=form_parameters(f,&accepted);g_assert_true(accepted);g_assert_cmpstr(str(params,"size_gb"),==,"0.050");json_object_unref(params);
  clear_form_secrets(f);f->submitted=TRUE;gtk_widget_set_visible(GTK_WIDGET(f->window),FALSE);
  Operation failed={.setup_window=f->window};finish_creation_form(&failed,"The selected security key is not connected.");
  g_assert_true(gtk_widget_get_visible(GTK_WIDGET(f->window)));g_assert_false(f->submitted);
  g_assert_cmpstr(gtk_editable_get_text(GTK_EDITABLE(find_field(f,"name")->widget)),==,"Personal");
  g_assert_cmpstr(gtk_editable_get_text(GTK_EDITABLE(find_field(f,"directory")->widget)),==,g_get_tmp_dir());
  g_assert_cmpstr(gtk_editable_get_text(GTK_EDITABLE(find_field(f,"password")->widget)),==,"");
  g_assert_cmpstr(gtk_editable_get_text(GTK_EDITABLE(find_field(f,"_confirm_password")->widget)),==,"");
  gtk_label_set_text(f->error,"");
  g_assert_cmpint(g_unlink(sample_path),==,0);g_free(sample_path);
}
static void smoke_advanced_defaults(App*app){
  for(guint editing=0;editing<2;editing++){
    JsonObject*record=json_object_new();json_object_set_string_member(record,"name","Smoke-test destination");json_object_set_string_member(record,"type","sftp");json_object_set_string_member(record,"host","example.test");json_object_set_string_member(record,"user","backup");json_object_set_string_member(record,"path","/backup");json_object_set_string_member(record,"host_fingerprint","SHA256:smoke-test");
    if(editing){json_object_set_string_member(record,"id","test-existing");json_object_set_int_member(record,"port",2222);}
    open_form(app,"destination.save","Destination smoke test",record);json_object_unref(record);
    GListModel*windows=gtk_window_get_toplevels();GtkWindow*window=g_list_model_get_item(windows,g_list_model_get_n_items(windows)-1);Form*f=g_object_get_data(G_OBJECT(window),"form");
    g_assert_false(gtk_check_button_get_active(f->advanced));g_assert_false(gtk_widget_get_visible(find_field(f,"port")->row));g_assert_true(gtk_widget_get_visible(find_field(f,"host_fingerprint")->row));
    gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(find_field(f,"ssh_private_key")->widget)),"smoke-test-private-key",-1);
    gtk_editable_set_text(GTK_EDITABLE(find_field(f,"access_key")->widget),"must-not-be-sent");gtk_editable_set_text(GTK_EDITABLE(find_field(f,"secret_key")->widget),"must-not-be-sent");
    gtk_check_button_set_active(f->advanced,TRUE);gtk_spin_button_set_value(GTK_SPIN_BUTTON(find_field(f,"port")->widget),3333);gtk_check_button_set_active(f->advanced,FALSE);
    gboolean accepted=FALSE;JsonObject*params=form_parameters(f,&accepted);g_assert_true(accepted);g_assert_cmpint(json_object_get_int_member(params,"port"),==,editing?2222:22);g_assert_false(json_object_has_member(params,"access_key"));g_assert_false(json_object_has_member(params,"secret_key"));g_assert_false(json_object_has_member(params,"region"));json_object_unref(params);
    gtk_window_destroy(window);g_object_unref(window);
  }
}
static void smoke_access_lifecycle(App *app){
  JsonObject *state=json_object_new();
  json_object_set_boolean_member(state,"available",TRUE);
  json_object_set_boolean_member(state,"authorized",FALSE);
  app->smoke=FALSE;access_apply(app,state);
  g_assert_cmpstr(gtk_stack_get_visible_child_name(app->pages),==,"locked");
  g_assert_false(access_can(app,"vault.list"));
  for(guint i=0;i<G_N_ELEMENTS(app->collections);i++)g_assert_false(app->collection_pending[i]);

  JsonArray *capabilities=json_array_new();
  json_array_add_string_element(capabilities,"vault.create");json_array_add_string_element(capabilities,"vault.list");
  json_object_set_array_member(state,"capabilities",capabilities);
  json_object_set_boolean_member(state,"authorized",TRUE);
  json_object_set_string_member(state,"scope","system");
  json_object_set_int_member(state,"expires_at",g_get_real_time()/G_USEC_PER_SEC+600);
  access_apply(app,state);
  g_assert_cmpstr(gtk_stack_get_visible_child_name(app->pages),==,"dashboard");
  g_assert_true(access_can(app,"vault.list"));
  app->collections[0]=parse_json("[{\"id\":\"private-test-vault\"}]",NULL);
  add_activity(app,"private-test-activity");
  open_form(app,"vault.create","Authorization lifecycle test",NULL);
  GListModel *windows=gtk_window_get_toplevels();
  GtkWindow *window=g_list_model_get_item(windows,g_list_model_get_n_items(windows)-1);
  g_assert_nonnull(g_object_get_data(G_OBJECT(window),"form"));
  guint generation=app->content_generation;
  json_object_set_int_member(state,"expires_at",g_get_real_time()/G_USEC_PER_SEC-1);
  access_apply(app,state);
  g_assert_cmpstr(gtk_stack_get_visible_child_name(app->pages),==,"locked");
  g_assert_false(gtk_widget_get_visible(GTK_WIDGET(window)));
  g_assert_false(access_can(app,"vault.list"));
  g_assert_null(app->collections[0]);g_assert_cmpuint(app->activity->len,==,0);
  g_assert_cmpuint(app->content_generation,>,generation);
  g_assert_null(gtk_widget_get_first_child(GTK_WIDGET(app->body)));
  g_object_unref(window);
  app->smoke=TRUE;access_apply(app,NULL);json_object_unref(state);
}
static gboolean preview_option(const char *arg){
  return !strcmp(arg,"--smoke-test")||!strcmp(arg,"--screenshot")||
      g_str_has_prefix(arg,"--screenshot=")||g_str_has_prefix(arg,"--screenshot-");
}
static int command_line(GApplication*application,GApplicationCommandLine*command,gpointer data){
  App*app=data;GVariantDict*options=g_application_command_line_get_options_dict(command);
  /* Test and screenshot clients have an isolated instance and no service access. */
  if(!app->preview_instance){
    int argc=0;char **argv=g_application_command_line_get_arguments(command,&argc);
    gboolean preview=FALSE;for(int i=1;i<argc;i++)if(preview_option(argv[i]))preview=TRUE;
    g_strfreev(argv);
    const char *fixture_options[]={"smoke-test","screenshot","screenshot-create","screenshot-backup",
      "screenshot-backup-files","screenshot-destination","screenshot-protect","screenshot-menu","screenshot-unlock",
      "screenshot-lock","screenshot-vault","screenshot-advanced",NULL};
    for(guint i=0;fixture_options[i];i++)if(g_variant_dict_contains(options,fixture_options[i]))preview=TRUE;
    if(preview)return 2;
  }
  if(g_variant_dict_contains(options,"unlock"))return 2;
  if(g_variant_dict_contains(options,"smoke-test"))app->smoke=TRUE;
  const char*screenshot=NULL;if(g_variant_dict_lookup(options,"screenshot","&s",&screenshot)){app->screenshot=g_strdup(screenshot);app->smoke=TRUE;}
  if(g_variant_dict_lookup(options,"screenshot-create","&s",&screenshot)){g_free(app->screenshot);app->screenshot=g_strdup(screenshot);app->smoke=TRUE;app->screenshot_create=TRUE;}
  if(g_variant_dict_lookup(options,"screenshot-backup","&s",&screenshot)){g_free(app->screenshot);app->screenshot=g_strdup(screenshot);app->smoke=TRUE;app->screenshot_backup=TRUE;}
  if(g_variant_dict_lookup(options,"screenshot-backup-files","&s",&screenshot)){g_free(app->screenshot);app->screenshot=g_strdup(screenshot);app->smoke=TRUE;app->screenshot_backup_files=TRUE;}
  if(g_variant_dict_lookup(options,"screenshot-destination","&s",&screenshot)){g_free(app->screenshot);app->screenshot=g_strdup(screenshot);app->smoke=TRUE;app->screenshot_destination=TRUE;}
  if(g_variant_dict_lookup(options,"screenshot-protect","&s",&screenshot)){g_free(app->screenshot);app->screenshot=g_strdup(screenshot);app->smoke=TRUE;app->screenshot_protect=TRUE;}
  if(g_variant_dict_lookup(options,"screenshot-menu","&s",&screenshot)){g_free(app->screenshot);app->screenshot=g_strdup(screenshot);app->smoke=TRUE;app->screenshot_menu=TRUE;}
  if(g_variant_dict_lookup(options,"screenshot-unlock","&s",&screenshot)){app->screenshot=g_strdup(screenshot);app->smoke=TRUE;app->screenshot_unlock=TRUE;}
  if(g_variant_dict_lookup(options,"screenshot-lock","&s",&screenshot)){app->screenshot=g_strdup(screenshot);app->smoke=TRUE;app->screenshot_lock=TRUE;}
  if(g_variant_dict_lookup(options,"screenshot-vault","&s",&screenshot)){g_free(app->screenshot);app->screenshot=g_strdup(screenshot);app->smoke=TRUE;app->screenshot_vault=TRUE;}
  app->screenshot_advanced=g_variant_dict_contains(options,"screenshot-advanced");
  gboolean background_launch=g_variant_dict_contains(options,"background");
  if(!app->access_started||!background_launch)app->access_background_launch=background_launch;
  g_application_activate(application);
  if(!app->smoke){
    if(!app->access_started||(!background_launch&&!app->access_startup_attempted))access_request_status(app,TRUE);
    app->access_started=TRUE;if(!app->access_timer)app->access_timer=g_timeout_add_seconds(1,access_poll,app);
  }
  if(app->smoke){
    smoke_access_lifecycle(app);
    for(guint i=0;i<6;i++)gtk_toggle_button_set_active(app->navigation[i],TRUE);
    const char *ops[]={"vault.create","vault.import","vault.update","vault.open","vault.close","vault.resize","vault.passwd","vault.setkey","vault.key-export","vault.search","migration.add","destination.save","repository.create","repository.import","repository.check","repository.files","repository.find","repository.diff","repository.restore","repository.forget","repository.password","repository.copy","backup.save"};
    for(guint i=0;i<G_N_ELEMENTS(ops);i++){open_form(app,ops[i],ops[i],NULL);GListModel*windows=gtk_window_get_toplevels();guint count=g_list_model_get_n_items(windows);if(count>1){GtkWindow*w=g_list_model_get_item(windows,count-1);if(w!=app->window){if(!strcmp(ops[i],"vault.create"))smoke_vault_creation(g_object_get_data(G_OBJECT(w),"form"));gtk_window_destroy(w);}g_object_unref(w);}}
    smoke_shared_and_fido_forms(app);smoke_compact_forms(app);smoke_advanced_defaults(app);smoke_vault_rename(app);smoke_protection_form(app);smoke_recovery_form(app);smoke_action_menu(app);backup_setup_smoke(app);smoke_unknown_vault_card(app);
    gtk_toggle_button_set_active(app->navigation[0],TRUE);
    smoke_dashboard_vault_card(app);
    if(app->screenshot_vault)smoke_unlinked_vault_card(app);
    if(app->screenshot_unlock||app->screenshot_lock){
      JsonObject *record=json_object_new();json_object_set_string_member(record,"id","sample-documents");json_object_set_string_member(record,"name","Documents vault");json_object_set_string_member(record,"auth","key");
      open_form(app,app->screenshot_lock?"vault.close":"vault.open",app->screenshot_lock?"Lock vault":"Unlock vault",record);json_object_unref(record);
      GListModel *windows=gtk_window_get_toplevels();app->screenshot_window=g_list_model_get_item(windows,g_list_model_get_n_items(windows)-1);
    }
    if(app->screenshot_create){open_form(app,"vault.create","Create vault",NULL);GListModel*windows=gtk_window_get_toplevels();app->screenshot_window=g_list_model_get_item(windows,g_list_model_get_n_items(windows)-1);Form*f=g_object_get_data(G_OBJECT(app->screenshot_window),"form");gtk_editable_set_text(GTK_EDITABLE(find_field(f,"name")->widget),"Personal");}
    if(app->screenshot_backup){open_backup_setup(app);app->screenshot_window=app->backup_setup->window;}
    if(app->screenshot_backup_files){
      backup_setup_cache(app,2,"screenshot-repository","Documents backup storage");
      backup_setup_cache(app,0,"screenshot-vault","Documents vault");
      JsonObject*record=json_object_new();json_object_set_string_member(record,"name","My documents");json_object_set_string_member(record,"repository_id","screenshot-repository");
      json_object_set_string_member(record,"trigger","vault-open");json_object_set_string_member(record,"vault_id","screenshot-vault");
      JsonArray*sources=json_array_new();json_array_add_string_element(sources,"/home/example/Documents");json_object_set_array_member(record,"sources",sources);
      Form*form=open_form(app,"backup.save","Choose files and schedule",record);json_object_unref(record);
      app->screenshot_window=g_object_ref(form->window);gtk_widget_grab_focus(find_field(form,"vault_id")->widget);
    }
    if(app->screenshot_destination){JsonObject*record=json_object_new();json_object_set_string_member(record,"name","Backup server");json_object_set_string_member(record,"type","sftp");open_form(app,"destination.save","Connect a backup location",record);json_object_unref(record);GListModel*windows=gtk_window_get_toplevels();app->screenshot_window=g_list_model_get_item(windows,g_list_model_get_n_items(windows)-1);}
    if(app->screenshot_protect){
      JsonObject*record=json_object_new();json_object_set_string_member(record,"name","Documents vault");open_form(app,"migration.add","Protect a folder or file",record);json_object_unref(record);
      GListModel*windows=gtk_window_get_toplevels();app->screenshot_window=g_list_model_get_item(windows,g_list_model_get_n_items(windows)-1);Form*f=g_object_get_data(G_OBJECT(app->screenshot_window),"form");char*documents=g_build_filename(g_get_home_dir(),"Documents",NULL);gtk_editable_set_text(GTK_EDITABLE(find_field(f,"source")->widget),documents);g_free(documents);
    }
    if(app->screenshot_menu){
      app->screenshot_window=dialog_window(app,"Vault actions",440,620);GtkBox*box=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,12));margin(GTK_WIDGET(box),24);append_text(box,"Documents vault","title-2");append_text(box,"More actions","dim-label");GtkBox*menu=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,2));margin(GTK_WIDGET(menu),6);
      const char*items[]={"Details","Vault settings…","Change Tomb Name…","Change passphrase…","Replace key…","Export key…","Increase capacity…","Folder protection & recovery","Recover interrupted protection…","Build search index","Search protected files…","Remove registration…"};for(guint i=0;i<G_N_ELEMENTS(items);i++)add_menu_action(menu,app,items[i],"vault.get",NULL);gtk_box_append(box,action_menu_scroll(menu));gtk_window_set_child(app->screenshot_window,GTK_WIDGET(box));gtk_window_present(app->screenshot_window);
    }
    if(app->screenshot_window&&app->screenshot_advanced){Form*f=g_object_get_data(G_OBJECT(app->screenshot_window),"form");if(f&&f->advanced)gtk_check_button_set_active(f->advanced,TRUE);}
    g_timeout_add(300,smoke_finished,app);
  }
  return 0;
}
int main(int argc,char**argv){
  const struct rlimit core_limit={0,0};(void)setrlimit(RLIMIT_CORE,&core_limit);(void)prctl(PR_SET_DUMPABLE,0,0,0,0);
  App*app=g_new0(App,1);app->page=g_strdup("Dashboard");app->activity=g_ptr_array_new_with_free_func(g_free);app->pending_unlocks=g_queue_new();app->show_notifications=TRUE;
  load_preferences(app);
  for(int i=1;i<argc;i++){
    const char *id=NULL;
    if(!strcmp(argv[i],"--unlock")){if(++i>=argc)return 2;id=argv[i];}
    else if(g_str_has_prefix(argv[i],"--unlock="))id=argv[i]+strlen("--unlock=");
    if(id){
      if(!*id)return 2;
      execl("/usr/libexec/octovault/unlock-prompt","unlock-prompt","--unlock",id,(char *)NULL);
      g_printerr("Could not start the vault unlock prompt: %s\n",g_strerror(errno));return 1;
    }
    if(preview_option(argv[i]))app->preview_instance=TRUE;
  }
  GApplicationFlags flags=G_APPLICATION_HANDLES_COMMAND_LINE|(app->preview_instance?G_APPLICATION_NON_UNIQUE:0);
  app->application=adw_application_new(app->preview_instance?"io.vdm.OctoVault.Preview":"io.vdm.OctoVault",flags);
  g_application_add_main_option(G_APPLICATION(app->application),"smoke-test",0,G_OPTION_FLAG_NONE,G_OPTION_ARG_NONE,"Construct all pages and dialogs, then exit",NULL);
  g_application_add_main_option(G_APPLICATION(app->application),"background",0,G_OPTION_FLAG_NONE,G_OPTION_ARG_NONE,"Start without requesting administrator authorization",NULL);
  g_application_add_main_option(G_APPLICATION(app->application),"unlock",0,G_OPTION_FLAG_NONE,G_OPTION_ARG_STRING,"Offer to unlock a registered vault","ID");
  g_application_add_main_option(G_APPLICATION(app->application),"screenshot",0,G_OPTION_FLAG_NONE,G_OPTION_ARG_STRING,"Save a smoke-test screenshot","FILE");
  g_application_add_main_option(G_APPLICATION(app->application),"screenshot-create",0,G_OPTION_FLAG_NONE,G_OPTION_ARG_STRING,"Save the guided vault creation form after native UI checks","FILE");
  g_application_add_main_option(G_APPLICATION(app->application),"screenshot-backup",0,G_OPTION_FLAG_NONE,G_OPTION_ARG_STRING,"Save the guided backup setup after native UI checks","FILE");
  g_application_add_main_option(G_APPLICATION(app->application),"screenshot-backup-files",0,G_OPTION_FLAG_NONE,G_OPTION_ARG_STRING,"Save the backup source and schedule form after native UI checks","FILE");
  g_application_add_main_option(G_APPLICATION(app->application),"screenshot-destination",0,G_OPTION_FLAG_NONE,G_OPTION_ARG_STRING,"Save the server connection form after native UI checks","FILE");
  g_application_add_main_option(G_APPLICATION(app->application),"screenshot-protect",0,G_OPTION_FLAG_NONE,G_OPTION_ARG_STRING,"Save the folder protection form after native UI checks","FILE");
  g_application_add_main_option(G_APPLICATION(app->application),"screenshot-menu",0,G_OPTION_FLAG_NONE,G_OPTION_ARG_STRING,"Save the vault action list after native UI checks","FILE");
  g_application_add_main_option(G_APPLICATION(app->application),"screenshot-unlock",0,G_OPTION_FLAG_NONE,G_OPTION_ARG_STRING,"Save compact unlock dialog after native UI checks","FILE");
  g_application_add_main_option(G_APPLICATION(app->application),"screenshot-lock",0,G_OPTION_FLAG_NONE,G_OPTION_ARG_STRING,"Save compact lock dialog after native UI checks","FILE");
  g_application_add_main_option(G_APPLICATION(app->application),"screenshot-vault",0,G_OPTION_FLAG_NONE,G_OPTION_ARG_STRING,"Save an unlocked vault card with no linked folders after native UI checks","FILE");
  g_application_add_main_option(G_APPLICATION(app->application),"screenshot-advanced",0,G_OPTION_FLAG_NONE,G_OPTION_ARG_NONE,"Reveal advanced settings in the captured form",NULL);
  g_signal_connect(app->application,"activate",G_CALLBACK(activate),app);g_signal_connect(app->application,"command-line",G_CALLBACK(command_line),app);
  int status=g_application_run(G_APPLICATION(app->application),argc,argv);clear_shared_unlock(app);
  GListModel *windows=gtk_window_get_toplevels();for(guint i=0;i<g_list_model_get_n_items(windows);i++){GtkWindow *window=g_list_model_get_item(windows,i);Form *form=g_object_get_data(G_OBJECT(window),"form");if(form){form->dismissed=TRUE;clear_form_secrets(form);}g_object_unref(window);}
  if(app->vault_monitor_refresh)g_source_remove(app->vault_monitor_refresh);
  g_clear_pointer(&app->vault_monitors,g_hash_table_unref);
  g_clear_pointer(&app->expanded_vault_cards,g_hash_table_unref);
  forget_clipboard(app);g_object_unref(app->application);
  /* Process exit also terminates background polling threads; the service owns jobs. */
  return status;
}
