/* SPDX-License-Identifier: Apache-2.0 */
/* Protected, operation-bound GTK windows. Each browser owns its selection and
 * fixed repository/snapshot context. Closing one never retargets a later reply. */
#include <unistd.h>
#define RESTORE_PAGE_SIZE 96

typedef struct {
    App *app;
    GtkWindow *window;
    JsonObject *context;
    GtkBox *root;
    GtkListBox *list;
    GtkLabel *info, *position;
    GtkWidget *query, *prev, *next, *up, *selected_button;
    GHashTable *selection;
    GArray *pages;
    char *path, *pattern;
    gint64 offset, next_offset;
    gboolean search, loading;
} RecoveryBrowser;

typedef struct {
    App *app;
    GtkWindow *window;
    JsonObject *context;
    GtkBox *root;
    GtkWidget *alternate, *original, *entry, *folder_row, *overwrite, *preview, *start;
    GtkWidget *patterns, *preview_button, *previous, *next;
    gboolean running, preview_ready, preview_pending;
    JsonArray *output_paths;
    GArray *pages;
    gint64 offset, next_offset;
    GtkLabel *message;
    GPtrArray *modes;
    Field folder;
    gboolean native;
} RestoreReview;

static gboolean recovery_snapshot(const char *id)
{
    return id && strlen(id) == 64 && strspn(id, "0123456789abcdef") == 64;
}

static gboolean recovery_path(const char *path)
{
    if (!path || path[0] != '/' || !path[1]) return FALSE;
    for (const char *p = path + 1; ; ) {
        const char *end = strchr(p, '/');
        gsize n = end ? (gsize)(end - p) : strlen(p);
        if (!n || (n == 1 && *p == '.') || (n == 2 && !strncmp(p, "..", 2))) return FALSE;
        if (!end) return TRUE;
        p = end + 1;
    }
}

/* Restic JSON can render distinct on-disk byte strings with the same
 * replacement character. Only an unambiguous containing folder or the
 * snapshot itself can safely select those entries. */
static gboolean recovery_ambiguous(const char *path)
{
    return strstr(path,"\uFFFD")!=NULL;
}

static const char ambiguous_archive_name[]="Restic cannot distinguish this archived filename. Restore its containing folder or the entire snapshot.";

static JsonArray *recovery_array(JsonObject *obj, const char *name)
{
    JsonNode *node = obj ? json_object_get_member(obj, name) : NULL;
    return node && JSON_NODE_HOLDS_ARRAY(node) ? json_node_get_array(node) : NULL;
}

static GtkWidget *recovery_button(GtkBox *box, const char *name, GCallback callback, gpointer data)
{
    GtkWidget *button = gtk_button_new_with_mnemonic(name);
    g_signal_connect(button, "clicked", callback, data);
    gtk_box_append(box, button);
    return button;
}

static GtkWidget *recovery_scroll(GtkBox *root, GtkWidget *child)
{
    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), child);
    gtk_widget_set_vexpand(scroll, TRUE);
    gtk_box_append(root, scroll);
    return scroll;
}

static void recovery_browser_free(gpointer data)
{
    RecoveryBrowser *v = data;
    json_object_unref(v->context);
    g_hash_table_unref(v->selection);
    g_array_unref(v->pages);
    g_free(v->path); g_free(v->pattern); g_free(v);
}

static void restore_review_free(gpointer data)
{
    RestoreReview *r = data;
    json_object_unref(r->context);
    g_ptr_array_unref(r->modes);
    g_array_unref(r->pages);json_array_unref(r->output_paths);
    g_free(r);
}

static Operation *recovery_job(App *app, GtkWindow *owner, const char *op, JsonObject *params, const char *title)
{
    Operation *job = start_operation(app, op, params, title, -1, FALSE);
    if (job) {
        job->recovery_action = TRUE;
        job->recovery_window = owner;
        g_object_add_weak_pointer(G_OBJECT(owner), (gpointer *)&job->recovery_window);
    }
    return job;
}

static void recovery_load(RecoveryBrowser *v, gint64 offset)
{
    if (v->loading || !dashboard_allowed(v->app)) return;
    if (v->search && (!v->pattern || !*v->pattern)) return;
    g_autoptr(JsonObject) params = json_object_new();
    json_object_set_string_member(params, "id", str(v->context,"id"));
    if (*str(v->context,"snapshot")) json_object_set_string_member(params, "snapshot", str(v->context,"snapshot"));
    json_object_set_int_member(params, "page_size", RESTORE_PAGE_SIZE);
    json_object_set_int_member(params, "offset", offset);
    json_object_set_string_member(params, v->search ? "pattern" : "path", v->search ? v->pattern : v->path);
    if (recovery_job(v->app,v->window,v->search ? "repository.find" : "repository.files",params,
                     v->search ? "Search snapshots" : "Read snapshot folder")) {
        v->loading = TRUE;
        gtk_widget_set_sensitive(GTK_WIDGET(v->list), FALSE);
        gtk_widget_set_sensitive(v->next,FALSE);gtk_widget_set_sensitive(v->prev,FALSE);
        if(v->up)gtk_widget_set_sensitive(v->up,FALSE);
        if(v->selected_button)gtk_widget_set_sensitive(v->selected_button,FALSE);
        gtk_label_set_text(v->info, "Loading…");
    }
}

static gboolean recovery_close_requested(GtkWindow *window, gpointer data)
{
    RecoveryBrowser *v=data;
    Operation *job=v->app->active;
    if(job && job->recovery_window==window)g_atomic_int_set(&job->cancelled,1);
    return FALSE;
}

static void recovery_close(GtkButton *button, gpointer data)
{
    (void)button;
    RecoveryBrowser *v=data;
    gtk_window_close(v->window);
}

static void recovery_back(GtkButton *button, gpointer data)
{
    (void)button;
    RecoveryBrowser *v = data;
    if (!v->pages->len || v->loading) return;
    gint64 offset = g_array_index(v->pages, gint64, v->pages->len - 1);
    g_array_set_size(v->pages, v->pages->len - 1);
    recovery_load(v, offset);
}

static void recovery_next(GtkButton *button, gpointer data)
{
    (void)button;
    RecoveryBrowser *v = data;
    if (v->next_offset <= v->offset || v->loading) return;
    g_array_append_val(v->pages, v->offset);
    recovery_load(v, v->next_offset);
}

static void recovery_folder(RecoveryBrowser *v, const char *path)
{
    if (v->loading || recovery_ambiguous(path) || (strcmp(path,"/") && !recovery_path(path))) return;
    g_free(v->path); v->path = g_strdup(path);
    g_array_set_size(v->pages, 0);
    recovery_load(v, 0);
}

static void recovery_up(GtkButton *button, gpointer data)
{
    (void)button;
    RecoveryBrowser *v = data;
    g_autofree char *parent = g_path_get_dirname(v->path);
    recovery_folder(v, parent);
}

static void recovery_enter(GtkButton *button, gpointer data)
{
    recovery_folder(data,g_object_get_data(G_OBJECT(button),"recovery-path"));
}

static void recovery_search(GtkWidget *widget, gpointer data)
{
    (void)widget;
    RecoveryBrowser *v = data;
    const char *pattern = gtk_editable_get_text(GTK_EDITABLE(v->query));
    if (!*pattern || v->loading) return;
    g_free(v->pattern); v->pattern = g_strdup(pattern);
    g_array_set_size(v->pages,0);
    recovery_load(v, 0);
}

static void recovery_update_selection(RecoveryBrowser *v)
{
    if (!v->selected_button) return;
    guint count = g_hash_table_size(v->selection);
    g_autofree char *title = g_strdup_printf("Restore selected items (%u)…", count);
    gtk_button_set_label(GTK_BUTTON(v->selected_button), title);
    gtk_widget_set_sensitive(v->selected_button, count > 0);
}

static void recovery_toggle(GtkCheckButton *check, gpointer data)
{
    RecoveryBrowser *v = data;
    const char *path = g_object_get_data(G_OBJECT(check),"recovery-path");
    if (gtk_check_button_get_active(check) && !recovery_ambiguous(path)) g_hash_table_add(v->selection,g_strdup(path));
    else g_hash_table_remove(v->selection,path);
    recovery_update_selection(v);
}

static JsonObject *recovery_scope(JsonObject *context,const char *scope)
{
    JsonObject *copy = copy_object(context);
    json_object_set_string_member(copy,"restore_scope",scope);
    return copy;
}

static void restore_review_open(App *app, JsonObject *context);
static void recovery_selection(GtkButton *button, gpointer data)
{
    (void)button;
    RecoveryBrowser *v = data;
    if (v->loading || !g_hash_table_size(v->selection)) return;
    g_autoptr(JsonObject) context = recovery_scope(v->context,"selection");
    GList *keys = g_list_sort(g_hash_table_get_keys(v->selection),(GCompareFunc)g_strcmp0);
    JsonArray *paths = json_array_new();
    for (GList *k = keys; k; k = k->next) json_array_add_string_element(paths,k->data);
    g_list_free(keys);
    json_object_set_array_member(context,"literal_paths",paths);
    restore_review_open(v->app,context);
}

static void recovery_found(GtkButton *button, gpointer data)
{
    RecoveryBrowser *v = data;
    JsonObject *hit = g_object_get_data(G_OBJECT(button),"hit");
    if(recovery_ambiguous(str(hit,"path")))return;
    g_autoptr(JsonObject) context = recovery_scope(v->context,"selection");
    json_object_set_string_member(context,"snapshot",str(hit,"snapshot"));
    json_object_set_string_member(context,"time",str(hit,"time"));
    JsonArray *paths = json_array_new();
    json_array_add_string_element(paths,str(hit,"path"));
    json_object_set_array_member(context,"literal_paths",paths);
    restore_review_open(v->app,context);
}

static void recovery_patterns(GtkButton *button, gpointer data)
{
    (void)button;
    RecoveryBrowser *v = data;
    if(v->loading)return;
    g_autoptr(JsonObject) context = recovery_scope(v->context,"patterns");
    restore_review_open(v->app,context);
}

/* Derive the icon from the archived name only. The path may have no local
 * counterpart, and browsing a snapshot must never probe the live file. */
static GtkWidget *recovery_item_icon(JsonObject *item)
{
    if (!strcmp(str(item,"type"),"dir")) {
        GtkWidget *icon=ui_icon("folder-symbolic",NULL);
        gtk_widget_add_css_class(icon,"accent");
        return icon;
    }
    g_autofree char *type=g_content_type_guess(str(item,"path"),NULL,0,NULL);
    g_autoptr(GIcon) icon=g_content_type_get_symbolic_icon(type);
    return gtk_image_new_from_gicon(icon);
}

static void recovery_list(RecoveryBrowser *v, JsonObject *result)
{
    JsonArray *items = recovery_array(result,"items");
    if (!items || (!v->search && strcmp(str(result,"snapshot"),str(v->context,"snapshot")))) {
        gtk_label_set_text(v->info, "The service returned an incomplete or different snapshot. Retry from the snapshot list.");
        return;
    }
    GtkWidget *child;
    while ((child = gtk_widget_get_first_child(GTK_WIDGET(v->list))))
        gtk_list_box_remove(v->list,child);
    if (!v->search) {
        json_object_set_boolean_member(v->context,"paths_truncated",boolean(result,"paths_truncated"));
        if (recovery_array(result,"paths"))
            json_object_set_member(v->context,"paths",json_node_copy(json_object_get_member(result,"paths")));
        gtk_label_set_text(v->position,v->path);
    }
    guint shown = 0;
    for (guint i=0; i<json_array_get_length(items); i++) {
        JsonNode *n=json_array_get_element(items,i);
        if (!JSON_NODE_HOLDS_OBJECT(n)) continue;
        JsonObject *item=json_node_get_object(n);
        const char *path = str(item,"path"), *snapshot = str(item,"snapshot");
        if (!recovery_path(path) || (v->search && (!recovery_snapshot(snapshot) ||
            (*str(v->context,"snapshot") && strcmp(snapshot,str(v->context,"snapshot")))))) continue;
        gboolean ambiguous=recovery_ambiguous(path);
        GtkBox *row = GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,10));
        margin(GTK_WIDGET(row),6);
        if (!v->search) {
            GtkWidget *check=gtk_check_button_new();
            gtk_widget_set_sensitive(check,!ambiguous);
            gtk_accessible_update_property(GTK_ACCESSIBLE(check),GTK_ACCESSIBLE_PROPERTY_LABEL,path,-1);
            gtk_check_button_set_active(GTK_CHECK_BUTTON(check),g_hash_table_contains(v->selection,path));
            g_object_set_data_full(G_OBJECT(check),"recovery-path",g_strdup(path),g_free);
            g_signal_connect(check,"toggled",G_CALLBACK(recovery_toggle),v);
            gtk_box_append(row,check);
        }
        gtk_box_append(row,recovery_item_icon(item));
        GtkBox *description=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,4));
        gtk_widget_set_valign(GTK_WIDGET(description),GTK_ALIGN_CENTER);
        gtk_widget_set_hexpand(GTK_WIDGET(description),TRUE); gtk_box_append(row,GTK_WIDGET(description));
        append_text(description,v->search || !*str(item,"name") ? path : str(item,"name"),"heading");
        if(ambiguous)append_text(description,ambiguous_archive_name,"dim-label");
        if (v->search) {
            g_autofree char *date=format_backup_run_time(str(item,"time"));
            g_autofree char *detail=g_strdup_printf("%s  ·  %.12s  %s",date,snapshot,str(item,"hostname"));
            append_text(description,detail,"dim-label");
            GtkWidget *restore=recovery_button(row,"Restore this version…",G_CALLBACK(recovery_found),v);
            ui_button_icon(restore,"document-revert-symbolic");
            gtk_widget_set_sensitive(restore,!ambiguous);
            g_object_set_data_full(G_OBJECT(restore),"hit",json_object_ref(item),(GDestroyNotify)json_object_unref);
        } else if (!strcmp(str(item,"type"),"dir")) {
            GtkWidget *open=recovery_button(row,"Open folder",G_CALLBACK(recovery_enter),v);
            ui_button_icon(open,"go-next-symbolic");
            gtk_widget_add_css_class(open,"flat");
            gtk_widget_set_sensitive(open,!ambiguous);
            g_object_set_data_full(G_OBJECT(open),"recovery-path",g_strdup(path),g_free);
        }
        gtk_list_box_append(v->list,GTK_WIDGET(row)); shown++;
    }
    v->offset=json_object_get_int_member_with_default(result,"offset",0);
    JsonNode *next=json_object_get_member(result,"next_offset");
    v->next_offset=next&&JSON_NODE_HOLDS_VALUE(next)&&json_node_get_value_type(next)==G_TYPE_INT64?json_node_get_int(next):-1;
    gtk_widget_set_sensitive(v->prev,v->pages->len>0);
    gtk_widget_set_sensitive(v->next,v->next_offset>v->offset);
    if (v->up) gtk_widget_set_sensitive(v->up,strcmp(v->path,"/")!=0);
    if (!shown) gtk_label_set_text(v->info,v->search?"No matching files or folders.":"This folder is empty.");
    else {
        g_autofree char *range=g_strdup_printf("Items %"G_GINT64_FORMAT"–%"G_GINT64_FORMAT,v->offset+1,v->offset+shown);
        gtk_label_set_text(v->info,range);
    }
    recovery_update_selection(v);
}

/* A selection belongs to exactly one snapshot. Keep its date, computer,
 * identifier and sources beside the file list while traversing folders. */
static GtkWidget *recovery_snapshot_panel(JsonObject *context)
{
    GtkBox *panel=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,8));
    gtk_widget_add_css_class(GTK_WIDGET(panel),"ov-panel");
    GtkBox *title=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8));
    gtk_box_append(title,ui_icon("x-office-calendar-symbolic","teal"));
    append_text(title,"Snapshot","heading");
    gtk_box_append(panel,GTK_WIDGET(title));
    g_autofree char *date=format_backup_run_time(str(context,"time"));
    append_text(panel,date,"heading");
    if (*str(context,"hostname")) append_text(panel,str(context,"hostname"),"dim-label");
    g_autofree char *id=g_strndup(str(context,"snapshot"),12);
    GtkWidget *badge=label(id,"ov-status");
    gtk_widget_set_halign(badge,GTK_ALIGN_START);
    gtk_widget_add_css_class(badge,"monospace");
    gtk_box_append(panel,badge);
    JsonArray *paths=recovery_array(context,"paths");
    if (paths && json_array_get_length(paths)) {
        gtk_box_append(panel,gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));
        append_text(panel,"Source paths","heading");
        g_autofree char *sources=node_text(json_object_get_member(context,"paths"));
        append_text(panel,sources,"dim-label");
    }
    if (boolean(context,"paths_truncated")) append_text(panel,"Additional source paths are included.","dim-label");
    GtkWidget *scroll=gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),GTK_POLICY_NEVER,GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll),GTK_WIDGET(panel));
    gtk_widget_set_size_request(scroll,198,-1);
    return scroll;
}

static RecoveryBrowser *recovery_browser_open(App *app, JsonObject *context, gboolean search)
{
    if (!*str(context,"id") || (!search && !recovery_snapshot(str(context,"snapshot")))) return NULL;
    RecoveryBrowser *v=g_new0(RecoveryBrowser,1);
    v->app=app;v->context=copy_object(context);v->search=search;v->path=g_strdup("/");
    v->selection=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
    v->pages=g_array_new(FALSE,FALSE,sizeof(gint64));v->next_offset=-1;
    v->window=dialog_window(app,search?"Find a file in backups":"Browse snapshot",*str(context,"snapshot")?860:740,580);
    g_object_set_data_full(G_OBJECT(v->window),"recovery-browser",v,recovery_browser_free);
    g_signal_connect(v->window,"close-request",G_CALLBACK(recovery_close_requested),v);
    v->root=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,14));margin(GTK_WIDGET(v->root),18);
    GtkBox *header=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,10));
    gtk_box_append(v->root,GTK_WIDGET(header));
    gtk_box_append(header,ui_icon(search?"system-search-symbolic":"folder-open-symbolic","blue"));
    GtkWidget *heading=label(search?"Find a file":"Browse files","title-2");
    gtk_widget_set_hexpand(heading,TRUE);gtk_box_append(header,heading);
    GtkBox *panes=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,12));
    gtk_box_append(v->root,GTK_WIDGET(panes));
    if (*str(context,"snapshot")) gtk_box_append(panes,recovery_snapshot_panel(context));
    GtkBox *files=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,10));
    gtk_widget_set_hexpand(GTK_WIDGET(files),TRUE);gtk_box_append(panes,GTK_WIDGET(files));
    GtkBox *nav=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8));gtk_box_append(files,GTK_WIDGET(nav));
    if (search) {
        v->query=gtk_entry_new();gtk_entry_set_placeholder_text(GTK_ENTRY(v->query),"Filename or pattern");
        gtk_accessible_update_property(GTK_ACCESSIBLE(v->query),GTK_ACCESSIBLE_PROPERTY_LABEL,"Filename or pattern",-1);
        gtk_widget_set_hexpand(v->query,TRUE);gtk_box_append(nav,v->query);
        g_signal_connect(v->query,"activate",G_CALLBACK(recovery_search),v);
        gtk_widget_add_css_class(recovery_button(nav,"_Search",G_CALLBACK(recovery_search),v),"suggested-action");
    } else {
        v->up=recovery_button(nav,"_Up",G_CALLBACK(recovery_up),v);gtk_widget_set_sensitive(v->up,FALSE);
        gtk_box_append(nav,ui_icon("folder-open-symbolic",NULL));
        v->position=GTK_LABEL(label("/","heading"));gtk_box_append(nav,GTK_WIDGET(v->position));
    }
    v->list=GTK_LIST_BOX(gtk_list_box_new());gtk_list_box_set_selection_mode(v->list,GTK_SELECTION_NONE);
    gtk_widget_add_css_class(GTK_WIDGET(v->list),"boxed-list");
    gtk_widget_add_css_class(GTK_WIDGET(v->list),"ov-files");
    GtkWidget *scroll=recovery_scroll(files,GTK_WIDGET(v->list));
    gtk_widget_set_size_request(scroll,-1,120);
    GtkBox *pages=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8));gtk_box_append(files,GTK_WIDGET(pages));
    v->info=GTK_LABEL(label("","dim-label"));gtk_widget_set_hexpand(GTK_WIDGET(v->info),TRUE);gtk_box_append(pages,GTK_WIDGET(v->info));
    v->prev=recovery_button(pages,"Previous",G_CALLBACK(recovery_back),v);gtk_widget_set_sensitive(v->prev,FALSE);
    v->next=recovery_button(pages,"Next",G_CALLBACK(recovery_next),v);gtk_widget_set_sensitive(v->next,FALSE);
    ui_button_icon(v->prev,"go-previous-symbolic");
    ui_button_icon(v->next,"go-next-symbolic");
    GtkBox *actions=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8));
    gtk_widget_set_halign(GTK_WIDGET(actions),GTK_ALIGN_END);gtk_box_append(v->root,GTK_WIDGET(actions));
    recovery_button(actions,"_Close",G_CALLBACK(recovery_close),v);
    if (!search) {
        GtkWidget *advanced=recovery_button(actions,"Advanced patterns…",G_CALLBACK(recovery_patterns),v);
        ui_button_icon(advanced,"document-properties-symbolic");
        v->selected_button=recovery_button(actions,"Restore selected items…",G_CALLBACK(recovery_selection),v);
        gtk_widget_add_css_class(v->selected_button,"suggested-action");recovery_update_selection(v);
    }
    gtk_window_set_child(v->window,GTK_WIDGET(v->root));gtk_window_present(v->window);
    if (!search) recovery_load(v,0);
    return v;
}

static const char *recovery_mode_label(const char *mode)
{
    if (!strcmp(mode,"never")) return "Keep existing files";
    if (!strcmp(mode,"always")) return "Overwrite existing files";
    if (!strcmp(mode,"if-newer")) return "Overwrite if the backup is newer";
    if (!strcmp(mode,"if-changed")) return "Overwrite if contents or metadata changed";
    return NULL;
}

static gboolean restore_target_is_new(const char *path)
{
    g_autoptr(GFile) file=g_file_new_for_path(path);
    g_autoptr(GError) error=NULL;
    g_autoptr(GFileInfo) info=g_file_query_info(file,G_FILE_ATTRIBUTE_STANDARD_TYPE,
        G_FILE_QUERY_INFO_NOFOLLOW_SYMLINKS,NULL,&error);
    return !info && g_error_matches(error,G_IO_ERROR,G_IO_ERROR_NOT_FOUND);
}

static const Spec existing_restore_folder={.key="target",.kind="folder"};
static const Spec new_restore_folder={.key="target",.kind="new-folder"};

static char *restore_target(RestoreReview *r)
{
    if (gtk_check_button_get_active(GTK_CHECK_BUTTON(r->original))) return g_strdup("/");
    char *path = g_strdup(gtk_editable_get_text(GTK_EDITABLE(r->entry)));
    gsize length = strlen(path);
    while (length > 1 && path[length - 1] == '/') path[--length] = 0;
    return path;
}

static char *restore_output_path(const char *target,const char *path)
{
    return !strcmp(target,"/") ? g_strdup(path) : g_build_filename(target,path,NULL);
}

static JsonArray *restore_patterns(GtkTextView *view)
{
    GtkTextBuffer *buffer=gtk_text_view_get_buffer(view);GtkTextIter begin,end;
    gtk_text_buffer_get_bounds(buffer,&begin,&end);
    g_autofree char *text=gtk_text_buffer_get_text(buffer,&begin,&end,FALSE);
    g_auto(GStrv) lines=g_strsplit(text,"\n",-1);
    JsonArray *array=json_array_new();
    for (guint i=0;lines[i];i++) if (*lines[i]) json_array_add_string_element(array,lines[i]);
    return array;
}

static JsonObject *restore_parameters(RestoreReview *r, const char **problem)
{
    *problem=NULL;
    const char *snapshot=str(r->context,"snapshot"),*scope=str(r->context,"restore_scope");
    if (!recovery_snapshot(snapshot)) { *problem="Choose the dated snapshot again.";return NULL; }
    gboolean original=gtk_check_button_get_active(GTK_CHECK_BUTTON(r->original));
    g_autofree char *target=restore_target(r);
    if (!original && !recovery_path(target)) {
        *problem="Choose an absolute destination folder. Use Original location for the snapshot paths.";return NULL;
    }
    guint chosen=gtk_drop_down_get_selected(GTK_DROP_DOWN(r->overwrite));
    if (chosen>=r->modes->len) { *problem="Choose an available overwrite policy.";return NULL; }
    const char *mode=g_ptr_array_index(r->modes,chosen);
    if (!r->native && !strcmp(mode,"never") && (original||!restore_target_is_new(target))) {
        *problem="Choose a folder that does not exist yet, or select Overwrite existing files to approve this destination.";return NULL;
    }
    g_autoptr(JsonObject) p=json_object_new();
    json_object_set_string_member(p,"id",str(r->context,"id"));json_object_set_string_member(p,"snapshot",snapshot);
    json_object_set_string_member(p,"restore_scope",scope);json_object_set_string_member(p,"overwrite",mode);
    json_object_set_string_member(p,"location",original?"original":"alternate");
    if (!original)json_object_set_string_member(p,"target",target);
    if (!strcmp(scope,"selection")) {
        JsonArray *paths=recovery_array(r->context,"literal_paths");
        if (!paths||!json_array_get_length(paths)) {*problem="Select one or more files or folders.";return NULL;}
        for (guint i=0;i<json_array_get_length(paths);i++) {
            const char *path=json_array_get_string_element(paths,i);
            if (!recovery_path(path)) {*problem="A selected snapshot path is invalid.";return NULL;}
            if (recovery_ambiguous(path)) {*problem=ambiguous_archive_name;return NULL;}
        }
        json_object_set_array_member(p,"literal_paths",json_array_ref(paths));
    } else if (!strcmp(scope,"patterns")) {
        JsonArray *patterns=restore_patterns(GTK_TEXT_VIEW(r->patterns));
        json_object_set_array_member(p,"include",patterns);
        if (!json_array_get_length(patterns)) {*problem="Enter at least one Restic include pattern.";return NULL;}
    } else if (strcmp(scope,"entire")) {*problem="Choose what to restore.";return NULL;}
    if(strcmp(scope,"selection") && (!r->preview_ready||r->preview_pending)){
        *problem=r->preview_pending?"Reading paths from the selected snapshot…":
            !strcmp(scope,"patterns")?"Preview your include patterns before starting.":"Read the snapshot’s archived paths before starting.";
        return NULL;
    }
    if(strcmp(scope,"selection") && !json_array_get_length(r->output_paths)){
        *problem=!strcmp(scope,"patterns")?"No matching archive paths.":"This snapshot contains no archived paths.";
        return NULL;
    }
    return g_steal_pointer(&p);
}

static void restore_preview(RestoreReview *r)
{
    if (r->running || !r->overwrite) return;
    gboolean original=gtk_check_button_get_active(GTK_CHECK_BUTTON(r->original));
    gtk_widget_set_visible(r->folder_row,!original);
    guint choice=gtk_drop_down_get_selected(GTK_DROP_DOWN(r->overwrite));
    gboolean require_new=!r->native && choice<r->modes->len && !strcmp(g_ptr_array_index(r->modes,choice),"never");
    r->folder.spec=require_new?&new_restore_folder:&existing_restore_folder;
    gtk_button_set_label(GTK_BUTTON(r->folder.picker),require_new?"Name new folder…":"Choose folder…");
    g_autofree char *target=restore_target(r);
    const char *scope=str(r->context,"restore_scope");
    g_autoptr(GString) description=g_string_new(NULL);
    if (original || recovery_path(target)) {
        JsonArray *items=!strcmp(scope,"selection")?recovery_array(r->context,"literal_paths"):r->output_paths;
        if (items && json_array_get_length(items)) {
            for (guint i=0;i<json_array_get_length(items);i++) {
                const char *path=json_array_get_string_element(items,i);
                if (!path||!g_path_is_absolute(path)) continue;
                g_autofree char *out=restore_output_path(target,path);
                if (description->len)g_string_append_c(description,'\n');
                g_string_append(description,out);
            }
        }
        if(strcmp(scope,"selection") && (r->offset||r->next_offset>r->offset))
            g_string_append_printf(description,"\nShowing archive entries %"G_GINT64_FORMAT"–%"G_GINT64_FORMAT". Use the page controls to see more.",r->offset+1,r->offset+json_array_get_length(items));
    }
    gtk_label_set_text(GTK_LABEL(r->preview),description->str);
    const char *problem;
    g_autoptr(JsonObject) params=restore_parameters(r,&problem);
    gtk_widget_set_sensitive(r->start,params!=NULL);
    gtk_label_set_text(r->message,problem?problem:"");
}

static void restore_page_controls(RestoreReview *r)
{
    if(!r->preview_button)return;
    gtk_widget_set_sensitive(r->preview_button,!r->preview_pending);
    gtk_widget_set_sensitive(r->previous,!r->preview_pending && r->pages->len>0);
    gtk_widget_set_sensitive(r->next,!r->preview_pending && r->next_offset>r->offset);
    if(r->patterns)gtk_widget_set_sensitive(r->patterns,!r->preview_pending);
}

static void restore_load_page(RestoreReview *r,gint64 offset)
{
    if(r->preview_pending)return;
    g_autoptr(JsonObject) params=json_object_new();
    json_object_set_string_member(params,"id",str(r->context,"id"));
    json_object_set_string_member(params,"snapshot",str(r->context,"snapshot"));
    json_object_set_int_member(params,"page_size",RESTORE_PAGE_SIZE);
    json_object_set_int_member(params,"offset",offset);
    if(r->patterns){
        JsonArray *patterns=restore_patterns(GTK_TEXT_VIEW(r->patterns));
        json_object_set_array_member(params,"patterns",patterns);
        if(!json_array_get_length(patterns)){gtk_label_set_text(r->message,"Enter an include pattern first.");return;}
    }else json_object_set_string_member(params,"path","/");
    if(recovery_job(r->app,r->window,r->patterns?"repository.find":"repository.files",params,"Preview archived paths") || r->app->preview_instance){
        r->preview_pending=TRUE;restore_page_controls(r);restore_preview(r);
    }
}

static void restore_first_page(GtkButton *button,gpointer data)
{
    (void)button;RestoreReview *r=data;
    g_array_set_size(r->pages,0);restore_load_page(r,0);
}

static void restore_next_page(GtkButton *button,gpointer data)
{
    (void)button;RestoreReview *r=data;
    if(r->next_offset<=r->offset || r->preview_pending)return;
    g_array_append_val(r->pages,r->offset);restore_load_page(r,r->next_offset);
}

static void restore_previous_page(GtkButton *button,gpointer data)
{
    (void)button;RestoreReview *r=data;
    if(!r->pages->len || r->preview_pending)return;
    gint64 offset=g_array_index(r->pages,gint64,r->pages->len-1);
    g_array_set_size(r->pages,r->pages->len-1);restore_load_page(r,offset);
}

static void restore_archive_page(RestoreReview *r,JsonObject *page,const GError *error)
{
    r->preview_pending=FALSE;r->preview_ready=FALSE;
    json_array_unref(r->output_paths);r->output_paths=json_array_new();
    r->next_offset=-1;r->offset=0;
    JsonArray *items=recovery_array(page,"items");
    gboolean valid=items && (r->patterns || !strcmp(str(page,"snapshot"),str(r->context,"snapshot")));
    if(!error && valid){
        r->offset=json_object_get_int_member_with_default(page,"offset",0);
        JsonNode *next=json_object_get_member(page,"next_offset");
        if(next&&JSON_NODE_HOLDS_VALUE(next)&&json_node_get_value_type(next)==G_TYPE_INT64)r->next_offset=json_node_get_int(next);
        for(guint i=0;i<json_array_get_length(items);i++){
            JsonNode *entry=json_array_get_element(items,i);
            JsonObject *item=JSON_NODE_HOLDS_OBJECT(entry)?json_node_get_object(entry):NULL;
            if(!recovery_path(str(item,"path")) || (r->patterns&&strcmp(str(item,"snapshot"),str(r->context,"snapshot")))){
                valid=FALSE;break;
            }
            json_array_add_string_element(r->output_paths,str(item,"path"));
        }
        if(!valid){json_array_unref(r->output_paths);r->output_paths=json_array_new();}
        r->preview_ready=valid;
    }
    restore_page_controls(r);restore_preview(r);
    if(error||!valid)gtk_label_set_text(r->message,error?error->message:"Cannot confirm the archived paths for this snapshot. Retry the preview.");
}

static void restore_patterns_changed(GtkTextBuffer *buffer,gpointer data)
{
    (void)buffer;RestoreReview *r=data;
    if(r->running)return;
    r->preview_ready=FALSE;r->offset=0;r->next_offset=-1;g_array_set_size(r->pages,0);
    json_array_unref(r->output_paths);r->output_paths=json_array_new();
    restore_page_controls(r);restore_preview(r);
}

static void restore_changed(GtkWidget *widget,gpointer data){(void)widget;restore_preview(data);}
static void restore_mode_changed(GObject *object,GParamSpec *spec,gpointer data){(void)object;(void)spec;restore_preview(data);}

static char *restore_parent(JsonObject *params)
{
    gboolean original=!strcmp(str(params,"location"),"original");
    const char *target=original?"/":str(params,"target");
    JsonArray *paths=recovery_array(params,"literal_paths");
    if (!paths || !json_array_get_length(paths)) return g_strdup(target);
    g_autofree char *first=restore_output_path(target,json_array_get_string_element(paths,0));
    gchar *parent=g_path_get_dirname(first);
    for (guint i=1;i<json_array_get_length(paths);i++) {
        g_autofree char *out=restore_output_path(target,json_array_get_string_element(paths,i));
        while (strcmp(parent,"/")) {
            g_autofree char *prefix=g_strconcat(parent,"/",NULL);
            if (g_str_has_prefix(out,prefix))break;
            char *next=g_path_get_dirname(parent); g_free(parent);parent=next;
        }
    }
    return parent;
}

static void restore_cancel(GtkButton *button,gpointer data)
{
    RestoreReview *r=data;
    Operation *job=r->app->active;
    if(job && job->recovery_window==r->window){
        g_atomic_int_set(&job->cancelled,1);
        gtk_label_set_text(r->message,"Cancelling restore…");
        gtk_widget_set_sensitive(GTK_WIDGET(button),FALSE);
    }
}

static gboolean restore_close_requested(GtkWindow *window,gpointer data)
{
    (void)window;
    RestoreReview *r=data;
    if(!r->running){
        Operation *job=r->app->active;
        if(job&&job->recovery_window==window)g_atomic_int_set(&job->cancelled,1);
        return FALSE;
    }
    restore_cancel(GTK_BUTTON(r->start),r);
    return TRUE;
}

static void restore_start(GtkButton *button,gpointer data)
{
    (void)button;
    RestoreReview *r=data;
    const char *problem;
    g_autoptr(JsonObject) params=restore_parameters(r,&problem);
    if (!params){gtk_label_set_text(r->message,problem);return;}
    Operation *job=recovery_job(r->app,r->window,"repository.restore",params,"Restore files");
    if (!job)return;
    job->restore_parent=restore_parent(params);
    r->running=TRUE;
    GtkBox *progress=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,12));
    margin(GTK_WIDGET(progress),16);
    GtkWidget *spinner=gtk_spinner_new();
    gtk_spinner_start(GTK_SPINNER(spinner));
    gtk_box_append(progress,spinner);
    r->message=GTK_LABEL(label("Restoring files…","heading"));
    gtk_box_append(progress,GTK_WIDGET(r->message));
    r->start=recovery_button(progress,"_Cancel restore",G_CALLBACK(restore_cancel),r);
    gtk_window_set_child(r->window,GTK_WIDGET(progress));
    gtk_window_set_default_size(r->window,420,1);
}

static void restore_render_options(RestoreReview *r,JsonObject *options)
{
    JsonArray *modes=recovery_array(options,"overwrite");
    if (!modes){append_text(r->root,"Cannot determine which overwrite policies the installed Restic supports.",NULL);return;}
    g_autoptr(GtkStringList) names=gtk_string_list_new(NULL);
    guint keep=GTK_INVALID_LIST_POSITION;
    for (guint i=0;i<json_array_get_length(modes);i++){
        const char *mode=json_array_get_string_element(modes,i);
        if (!mode||!recovery_mode_label(mode))continue;
        if (!strcmp(mode,"never"))keep=r->modes->len;
        g_ptr_array_add(r->modes,g_strdup(mode));gtk_string_list_append(names,recovery_mode_label(mode));
    }
    if (keep==GTK_INVALID_LIST_POSITION){append_text(r->root,"The service could not verify a safe default overwrite policy.",NULL);return;}
    r->native=boolean(options,"native_overwrite");
    const char *scope=str(r->context,"restore_scope");
    g_autofree char *date=format_backup_run_time(str(r->context,"time"));
    GtkBox *content=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,10));
    gtk_widget_set_margin_end(GTK_WIDGET(content),8);
    recovery_scroll(r->root,GTK_WIDGET(content));
    GtkBox *summary=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,10));
    gtk_box_append(content,GTK_WIDGET(summary));
    gtk_box_append(summary,ui_icon("document-open-recent-symbolic","teal"));
    GtkBox *source=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,3));
    gtk_widget_set_hexpand(GTK_WIDGET(source),TRUE);
    gtk_box_append(summary,GTK_WIDGET(source));
    const char *host=str(r->context,"hostname");
    g_autofree char *when=*host?g_strdup_printf("%s  ·  %s",date,host):g_strdup(date);
    GtkBox *heading=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8));
    gtk_box_append(source,GTK_WIDGET(heading));
    GtkWidget *time=label(when,"heading");
    gtk_widget_set_hexpand(time,TRUE);
    gtk_box_append(heading,time);
    GtkWidget *identifier=label(str(r->context,"snapshot"),"dim-label");
    gtk_widget_add_css_class(identifier,"monospace");
    gtk_widget_add_css_class(identifier,"caption");
    gtk_box_append(source,identifier);
    JsonArray *items=recovery_array(r->context,"literal_paths");
    guint count=items?json_array_get_length(items):0;
    g_autofree char *description=!strcmp(scope,"selection")?
        g_strdup_printf("%u %s selected",count,count==1?"item":"items"):
        g_strdup(!strcmp(scope,"patterns")?"Include patterns":"Entire snapshot");
    GtkWidget *badge=label(description,"ov-status");
    gtk_widget_set_valign(badge,GTK_ALIGN_CENTER);
    gtk_label_set_wrap(GTK_LABEL(badge),FALSE);
    gtk_box_append(heading,badge);
    if (!strcmp(scope,"patterns")){
        append_text(content,"Restic include patterns (one per line)","heading");
        r->patterns=gtk_text_view_new();
        gtk_accessible_update_property(GTK_ACCESSIBLE(r->patterns),GTK_ACCESSIBLE_PROPERTY_LABEL,"Restic include patterns",-1);
        GtkWidget *patterns=gtk_scrolled_window_new();
        gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(patterns),r->patterns);
        gtk_scrolled_window_set_has_frame(GTK_SCROLLED_WINDOW(patterns),TRUE);
        gtk_widget_set_size_request(patterns,-1,72);
        gtk_box_append(content,patterns);
    }
    GtkBox *destination=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,8));
    gtk_widget_add_css_class(GTK_WIDGET(destination),"ov-panel");
    gtk_box_append(content,GTK_WIDGET(destination));
    append_text(destination,"Restore destination","heading");
    r->original=gtk_check_button_new_with_mnemonic("Restore to _original location");
    r->alternate=gtk_check_button_new_with_mnemonic("Restore to _another folder");
    gtk_check_button_set_group(GTK_CHECK_BUTTON(r->alternate),GTK_CHECK_BUTTON(r->original));
    gtk_check_button_set_active(GTK_CHECK_BUTTON(r->alternate),TRUE);
    GtkBox *location=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,14));
    gtk_box_append(destination,GTK_WIDGET(location));
    gtk_box_append(location,r->original);gtk_box_append(location,r->alternate);
    r->folder_row=gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8);gtk_box_append(destination,r->folder_row);
    r->entry=gtk_entry_new();gtk_widget_set_hexpand(r->entry,TRUE);
    gtk_entry_set_icon_from_icon_name(GTK_ENTRY(r->entry),GTK_ENTRY_ICON_PRIMARY,"folder-symbolic");
    gtk_accessible_update_property(GTK_ACCESSIBLE(r->entry),GTK_ACCESSIBLE_PROPERTY_LABEL,"Restore destination folder",-1);
    gtk_entry_set_placeholder_text(GTK_ENTRY(r->entry),"Destination folder");gtk_box_append(GTK_BOX(r->folder_row),r->entry);
    r->folder.spec=&existing_restore_folder;r->folder.widget=r->entry;r->folder.row=r->folder_row;
    r->folder.picker=recovery_button(GTK_BOX(r->folder_row),"Choose folder…",G_CALLBACK(choose_file),&r->folder);
    append_text(destination,"If files already exist","heading");
    r->overwrite=gtk_drop_down_new(G_LIST_MODEL(g_steal_pointer(&names)),NULL);
    gtk_accessible_update_property(GTK_ACCESSIBLE(r->overwrite),GTK_ACCESSIBLE_PROPERTY_LABEL,"Existing files",-1);
    gtk_drop_down_set_selected(GTK_DROP_DOWN(r->overwrite),keep);gtk_box_append(destination,r->overwrite);
    if (!r->native)append_text(destination,"With this Restic version, Keep existing files requires a new folder. For the original location or any existing folder, including an empty one, select Overwrite existing files.","warning");
    if(strcmp(scope,"selection")){
        GtkBox *nav=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8));gtk_box_append(content,GTK_WIDGET(nav));
        r->preview_button=recovery_button(nav,r->patterns?"Preview matching paths":"Read snapshot roots",G_CALLBACK(restore_first_page),r);
        r->previous=recovery_button(nav,"Previous",G_CALLBACK(restore_previous_page),r);
        r->next=recovery_button(nav,"Next",G_CALLBACK(restore_next_page),r);
        ui_button_icon(r->preview_button,"document-print-preview-symbolic");
        ui_button_icon(r->previous,"go-previous-symbolic");
        ui_button_icon(r->next,"go-next-symbolic");
        restore_page_controls(r);
    }
    append_text(content,!strcmp(scope,"selection")?"Output paths":!strcmp(scope,"entire")?
        "Output roots (including all descendants)":"Matching output paths (matched folders include descendants)","heading");
    r->preview=label("","monospace");gtk_label_set_selectable(GTK_LABEL(r->preview),TRUE);
    gtk_label_set_yalign(GTK_LABEL(r->preview),0);
    margin(r->preview,10);
    GtkWidget *scroll=recovery_scroll(content,r->preview);gtk_widget_set_size_request(scroll,-1,80);
    gtk_scrolled_window_set_has_frame(GTK_SCROLLED_WINDOW(scroll),TRUE);
    r->message=GTK_LABEL(label("","dim-label"));gtk_box_append(r->root,GTK_WIDGET(r->message));
    GtkBox *actions=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8));gtk_widget_set_halign(GTK_WIDGET(actions),GTK_ALIGN_END);
    gtk_box_append(r->root,GTK_WIDGET(actions));recovery_button(actions,"_Cancel",G_CALLBACK(close_window),r->window);
    r->start=recovery_button(actions,!strcmp(scope,"entire")?"Restore _entire snapshot":"_Restore",G_CALLBACK(restore_start),r);
    gtk_widget_add_css_class(r->start,"suggested-action");
    g_signal_connect(r->original,"toggled",G_CALLBACK(restore_changed),r);
    g_signal_connect(r->entry,"changed",G_CALLBACK(restore_changed),r);
    g_signal_connect(r->overwrite,"notify::selected",G_CALLBACK(restore_mode_changed),r);
    if(r->patterns)g_signal_connect(gtk_text_view_get_buffer(GTK_TEXT_VIEW(r->patterns)),"changed",G_CALLBACK(restore_patterns_changed),r);
    restore_preview(r);
    if(!strcmp(scope,"entire"))restore_load_page(r,0);
}

static void restore_review_open(App *app,JsonObject *context)
{
    if(!dashboard_allowed(app)||!recovery_snapshot(str(context,"snapshot")))return;
    RestoreReview *r=g_new0(RestoreReview,1);r->app=app;r->context=copy_object(context);
    r->output_paths=json_array_new();r->pages=g_array_new(FALSE,FALSE,sizeof(gint64));r->next_offset=-1;
    r->modes=g_ptr_array_new_with_free_func(g_free);
    r->window=dialog_window(app,"Review restore",680,!strcmp(str(context,"restore_scope"),"patterns")?690:620);
    r->root=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,8));margin(GTK_WIDGET(r->root),16);
    g_object_set_data_full(G_OBJECT(r->window),"restore-review",r,restore_review_free);
    g_signal_connect(r->window,"close-request",G_CALLBACK(restore_close_requested),r);
    gtk_window_set_child(r->window,GTK_WIDGET(r->root));gtk_window_present(r->window);
    g_autoptr(JsonObject) p=json_object_new();json_object_set_string_member(p,"id",str(context,"id"));
    if(!recovery_job(app,r->window,"repository.restore-options",p,"Check restore options")&&!app->preview_instance)
        gtk_window_destroy(r->window);
}

static gboolean recovery_action(App *app,const char *op,JsonObject *record)
{
    if(!strcmp(op,"repository.snapshots")||!strcmp(op,"ui.restore-snapshots")||
       !strcmp(op,"repository.restore")||!strcmp(op,"repository.files")){
        if(*str(record,"id"))request_snapshot_page(app,str(record,"id"),0);
        return TRUE;
    }
    if(!strcmp(op,"ui.restore-browse")){recovery_browser_open(app,record,FALSE);return TRUE;}
    if(!strcmp(op,"ui.restore-find")||!strcmp(op,"repository.find")){recovery_browser_open(app,record,TRUE);return TRUE;}
    if(!strcmp(op,"ui.restore-entire")){
        g_autoptr(JsonObject) context=recovery_scope(record,"entire");restore_review_open(app,context);return TRUE;
    }
    return FALSE;
}

static void restore_open_folder(GtkButton *button,gpointer data)
{
    App *app=data;
    if(!dashboard_allowed(app))return;
    const char *path=g_object_get_data(G_OBJECT(button),"folder");
    if(!app->folder_requests)app->folder_requests=g_cancellable_new();
    octovault_open_folder_async(path,app->folder_requests,vault_folder_opened,app);
}

static const char *restore_result_title(const char *status,const char *code,gboolean cancelled,gboolean verified,gboolean failed)
{
    if(failed){
        if(!strcmp(status,"partial"))return "Restore partially completed";
        if(cancelled||!g_ascii_strcasecmp(code,"cancelled"))return "Restore cancelled";
        if(!strcmp(status,"destination_changed")||!strcmp(code,"destination_changed"))return "Restore destination changed";
        if(!strcmp(status,"no_matches")||!strcmp(code,"no_matches"))return "No files matched";
        if(!strcmp(code,"permission_denied"))return "Restore permission denied";
        if(!strcmp(code,"repository_locked"))return "Backup repository locked";
        return "Restore failed";
    }
    if(!strcmp(status,"skipped"))return "Existing files kept";
    if(verified&&!strcmp(status,"restored"))return "Restore completed";
    return "Restore result unavailable";
}

/* Only offer a folder when the worker can still identify the destination.
 * The user's original path can refer to a different directory after a race. */
static const char *restore_accessible_parent(JsonObject *report,const char *parent)
{
    const char *location=str(report,"location");
    if(!*location)return NULL;
    if(parent && g_file_test(parent,G_FILE_TEST_IS_DIR) && access(parent,R_OK|X_OK)==0)return parent;
    return g_file_test(location,G_FILE_TEST_IS_DIR) && access(location,R_OK|X_OK)==0 ? location : NULL;
}

static void restore_outcome(Operation *o,JsonObject *report,const char *code,const GError *error)
{
    const char *status=str(report,"status");
    gboolean cancelled=g_atomic_int_get(&o->cancelled)||g_error_matches(error,G_IO_ERROR,G_IO_ERROR_CANCELLED);
    const char *title=restore_result_title(status,code,cancelled,boolean(report,"verified"),error!=NULL);
    GtkWindow *w=dialog_window(o->app,title,520,1);
    GtkBox *box=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,12));margin(GTK_WIDGET(box),20);
    GtkBox *heading=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,10));
    gtk_box_append(box,GTK_WIDGET(heading));
    gboolean verified=!error && boolean(report,"verified") && !strcmp(status,"restored");
    gtk_box_append(heading,verified?ui_icon("object-select-symbolic","teal"):
        error?ui_icon("dialog-warning-symbolic","amber"):ui_icon("dialog-information-symbolic","blue"));
    append_text(heading,title,"title-2");
    if(error)append_text(box,error->message,NULL);
    else if(!strcmp(title,"Restore result unavailable"))append_text(box,"The service did not confirm a verified restore.",NULL);
    const char *const keys[]={"restored","skipped","failed"},*const labels[]={"Restored entries","Skipped entries","Failures"};
    if(report){
        GtkBox *totals=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8));
        gtk_box_set_homogeneous(totals,TRUE);
        gtk_box_append(box,GTK_WIDGET(totals));
        for(guint i=0;i<G_N_ELEMENTS(keys);i++){
            GtkBox *tile=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,4));
            gtk_widget_add_css_class(GTK_WIDGET(tile),"ov-panel");
            gtk_box_append(totals,GTK_WIDGET(tile));
            JsonNode *num=json_object_get_member(report,keys[i]);
            gboolean known=num&&JSON_NODE_HOLDS_VALUE(num)&&json_node_get_value_type(num)==G_TYPE_INT64;
            g_autofree char *count=known?g_strdup_printf("%"G_GINT64_FORMAT,json_node_get_int(num)):g_strdup("Count unavailable");
            append_text(tile,count,known?"title-2":"heading");
            append_text(tile,labels[i],"dim-label");
        }
    }
    if (*str(report,"location")) {append_text(box,"Final location","heading");append_text(box,str(report,"location"),"monospace");}
    const char *parent=restore_accessible_parent(report,o->restore_parent);
    if(parent){
        GtkWidget *open=recovery_button(box,"Open containing folder",G_CALLBACK(restore_open_folder),o->app);
        ui_button_icon(open,"folder-open-symbolic");
        gtk_widget_add_css_class(open,"suggested-action");
        g_object_set_data_full(G_OBJECT(open),"folder",g_strdup(parent),g_free);
    }
    recovery_button(box,"_Close",G_CALLBACK(close_window),w);gtk_window_set_child(w,GTK_WIDGET(box));gtk_window_present(w);
    add_activity(o->app,title);notify(o->app,"OctoVault",title);
}

static gboolean recovery_result(Operation *o,JsonNode *payload,JsonObject *failure,const GError *error)
{
    if(!o->recovery_action)return FALSE;
    JsonObject *result=payload&&JSON_NODE_HOLDS_OBJECT(payload)?json_node_get_object(payload):NULL;
    if(!strcmp(o->op,"repository.restore")){
        JsonNode *partial=failure?json_object_get_member(failure,"restore"):NULL;
        if(partial&&JSON_NODE_HOLDS_OBJECT(partial))result=json_node_get_object(partial);
        if(o->recovery_window)gtk_window_destroy(o->recovery_window);
        restore_outcome(o,result,str(failure,"code"),error);return TRUE;
    }
    if(!o->recovery_window||!gtk_widget_get_visible(GTK_WIDGET(o->recovery_window)))return TRUE;
    if(!strcmp(o->op,"repository.snapshots"))return FALSE;
    RecoveryBrowser *v=g_object_get_data(G_OBJECT(o->recovery_window),"recovery-browser");
    if(v){
        v->loading=FALSE;gtk_widget_set_sensitive(GTK_WIDGET(v->list),TRUE);
        if(error||!result){
            GtkWidget *row;
            while((row=gtk_widget_get_first_child(GTK_WIDGET(v->list))))gtk_list_box_remove(v->list,row);
            gtk_label_set_text(v->info,error?error->message:"The service returned no listing.");
            if(v->up)gtk_widget_set_sensitive(v->up,strcmp(v->path,"/")!=0);
            gtk_widget_set_sensitive(v->prev,v->pages->len>0);
            recovery_update_selection(v);
        }else recovery_list(v,result);
    }else{
        RestoreReview *r=g_object_get_data(G_OBJECT(o->recovery_window),"restore-review");
        if(r && (!strcmp(o->op,"repository.find")||!strcmp(o->op,"repository.files")))restore_archive_page(r,result,error);
        else if(r&&error)append_text(r->root,error->message,NULL);
        else if(r&&result)restore_render_options(r,result);
    }
    return TRUE;
}
