/* Authenticated Activity page. The service owns the journal and its archives. */
#define ACTIVITY_PAGE_SIZE 50

static gboolean activity_read_operation(const char *op)
{
  return !strcmp(op,"activity.list") || !strcmp(op,"activity.archives") || !strcmp(op,"activity.read");
}

static void activity_clear(App *app)
{
  g_clear_pointer(&app->activity_records,json_node_free);
  g_clear_pointer(&app->activity_archive,g_free);
  g_clear_pointer(&app->activity_archive_date,g_free);
  g_clear_pointer(&app->activity_error,g_free);
  app->activity_request=NULL;
  app->activity_view=ACTIVITY_CURRENT;
  app->activity_offset=0;
  app->activity_revision++;
}

static void activity_refresh(App *app)
{
  if(app->smoke || app->preview_instance || g_strcmp0(app->page,"Activity") ||
      !dashboard_allowed(app) || app->activity_request)return;
  const char *op=app->activity_view==ACTIVITY_CURRENT ? "activity.list" :
      app->activity_view==ACTIVITY_ARCHIVES ? "activity.archives" : "activity.read";
  if(!access_can(app,op))return;
  g_autoptr(JsonObject) params=json_object_new();
  json_object_set_int_member(params,"offset",app->activity_offset);
  json_object_set_int_member(params,"limit",ACTIVITY_PAGE_SIZE+1);
  if(app->activity_view==ACTIVITY_ARCHIVED)
    json_object_set_string_member(params,"id",app->activity_archive);
  app->activity_request=start_operation(app,op,params,"Load activity",-1,FALSE);
  if(app->activity_request)app->activity_request->activity_revision=app->activity_revision;
}

static void activity_loaded(Operation *operation, JsonNode *payload, const GError *error)
{
  App *app=operation->app;
  if(app->activity_request!=operation)return;
  app->activity_request=NULL;
  if(operation->activity_revision!=app->activity_revision){
    activity_refresh(app);
    return;
  }
  const char *message=error ? error->message :
      !payload || !JSON_NODE_HOLDS_ARRAY(payload) ? "The service returned an invalid activity list." : NULL;
  gboolean changed=g_strcmp0(app->activity_error,message)!=0;
  g_free(app->activity_error);
  app->activity_error=g_strdup(message);
  if(!message && (!app->activity_records || !json_node_equal(app->activity_records,payload))){
    g_clear_pointer(&app->activity_records,json_node_free);
    app->activity_records=json_node_copy(payload);
    changed=TRUE;
  }
  if(changed && !g_strcmp0(app->page,"Activity"))render_page(app);
}

static void activity_select(App *app, ActivityView view, const char *id, const char *created, guint offset)
{
  /* The caller may have passed the current archive fields back for pagination. */
  char *archive=g_strdup(id), *date=g_strdup(created);
  g_free(app->activity_archive);
  g_free(app->activity_archive_date);
  app->activity_archive=archive;
  app->activity_archive_date=date;
  app->activity_view=view;
  app->activity_offset=offset;
  app->activity_revision++;
  g_clear_pointer(&app->activity_records,json_node_free);
  g_clear_pointer(&app->activity_error,g_free);
  activity_refresh(app);
  render_page(app);
}

static void activity_show_current(GtkButton *button, App *app)
{
  (void)button;
  activity_select(app,ACTIVITY_CURRENT,NULL,NULL,0);
}

static void activity_show_archives(GtkButton *button, App *app)
{
  (void)button;
  activity_select(app,ACTIVITY_ARCHIVES,NULL,NULL,0);
}

static void activity_open_archive(GtkButton *button, App *app)
{
  activity_select(app,ACTIVITY_ARCHIVED,g_object_get_data(G_OBJECT(button),"archive-id"),
      g_object_get_data(G_OBJECT(button),"archive-date"),0);
}

static void activity_rotate(GtkButton *button, App *app)
{
  (void)button;
  g_autoptr(JsonObject) params=json_object_new();
  start_operation(app,"activity.archive",params,"Archive current activity",-1,FALSE);
}

static void activity_change_page(GtkButton *button, App *app)
{
  guint offset=GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(button),"offset"));
  activity_select(app,app->activity_view,app->activity_archive,app->activity_archive_date,offset);
}

static GtkWidget *activity_button(GtkBox *box, const char *text, GCallback callback, App *app)
{
  GtkWidget *button=gtk_button_new_with_label(text);
  g_signal_connect(button,"clicked",callback,app);
  gtk_box_append(box,button);
  return button;
}

static const char *activity_resource(App *app, JsonObject *entry)
{
  const char *id=str(entry,"resource_id"), *operation=str(entry,"operation");
  if(!*id)return "";
  for(guint group=0;group<G_N_ELEMENTS(collection_names);group++){
    const char *prefix=collection_names[group];
    if(!(group==0 && g_str_has_prefix(operation,"migration.")) &&
        !(g_str_has_prefix(operation,prefix) && operation[strlen(prefix)]=='.'))continue;
    JsonNode *records=app->collections[group];
    if(!records || !JSON_NODE_HOLDS_ARRAY(records))break;
    JsonArray *rows=json_node_get_array(records);
    for(guint i=0;i<json_array_get_length(rows);i++){
      JsonNode *row=json_array_get_element(rows,i);
      if(!JSON_NODE_HOLDS_OBJECT(row))continue;
      JsonObject *record=json_node_get_object(row);
      const char *name=str(record,"name");
      if(*name && !strcmp(id,str(record,"id")))return name;
    }
    break;
  }
  return id;
}

static void activity_entry(App *app, JsonObject *entry)
{
  g_autofree char *operation=humanize(str(entry,"operation"));
  g_strdelimit(operation,".",' ');
  g_autofree char *status=humanize(str(entry,"status"));
  g_autofree char *when=format_backup_run_time(str(entry,"started_at"));
  const char *resource=activity_resource(app,entry);
  g_autofree char *heading=*resource ? g_strdup_printf("%s · %s · %s",operation,resource,status)
      : g_strdup_printf("%s · %s",operation,status);
  GtkBox *row=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,3));
  gtk_box_append(app->body,GTK_WIDGET(row));
  append_text(row,heading,"heading");
  const char *finished=str(entry,"finished_at");
  if(*finished){
    g_autofree char *end=format_backup_run_time(finished);
    g_autofree char *times=g_strdup_printf("Started %s · Finished %s",when,end);
    append_text(row,times,"dim-label");
  }else append_text(row,when,"dim-label");
  if(*str(entry,"error_code"))append_text(row,str(entry,"error_code"),"error");
  if(*str(entry,"diagnostic_id")){
    g_autoptr(JsonObject) params=json_object_new();
    json_object_set_string_member(params,"id",str(entry,"diagnostic_id"));
    GtkWidget *button=action_button(app,"Open diagnostic report","diagnostic.get",params,NULL);
    gtk_widget_set_halign(button,GTK_ALIGN_START);
    gtk_box_append(row,button);
  }
}

static void activity_archive_entry(App *app, JsonObject *archive)
{
  const char *id=str(archive,"id"), *created=str(archive,"created_at");
  if(!*id)return;
  gint64 count=json_object_get_int_member_with_default(archive,"count",0);
  g_autofree char *when=format_backup_run_time(created);
  g_autofree char *text=g_strdup_printf("%s · %" G_GINT64_FORMAT " %s",when,count,count==1?"operation":"operations");
  GtkWidget *button=activity_button(app->body,text,G_CALLBACK(activity_open_archive),app);
  gtk_widget_set_halign(button,GTK_ALIGN_START);
  g_object_set_data_full(G_OBJECT(button),"archive-id",g_strdup(id),g_free);
  g_object_set_data_full(G_OBJECT(button),"archive-date",g_strdup(created),g_free);
}

static void activity_render(App *app, GtkBox *toolbar)
{
  if(app->activity_view!=ACTIVITY_CURRENT)
    activity_button(toolbar,"Current activity",G_CALLBACK(activity_show_current),app);
  if(app->activity_view!=ACTIVITY_ARCHIVES)
    activity_button(toolbar,"Archives",G_CALLBACK(activity_show_archives),app);
  if(app->activity_view==ACTIVITY_CURRENT && access_can(app,"activity.archive")){
    GtkWidget *rotate=activity_button(toolbar,"Archive current log",G_CALLBACK(activity_rotate),app);
    gtk_widget_set_tooltip_text(rotate,"Move completed operations to an encrypted archive.");
    if(app->activity_records && !json_array_get_length(json_node_get_array(app->activity_records)) && !app->activity_offset)
      gtk_widget_set_sensitive(rotate,FALSE);
  }
  gtk_box_append(toolbar,action_button(app,"Saved diagnostic reports","diagnostic.list",NULL,NULL));

  if(app->activity_view==ACTIVITY_ARCHIVED){
    g_autofree char *date=format_backup_run_time(app->activity_archive_date);
    g_autofree char *title=g_strdup_printf("Archived %s",date);
    append_text(app->body,title,"title-2");
  }else append_text(app->body,app->activity_view==ACTIVITY_CURRENT?"Current activity":"Activity archives","title-2");

  if(app->activity_error)append_text(app->body,app->activity_error,"error");
  JsonArray *rows=app->activity_records ? json_node_get_array(app->activity_records) : NULL;
  guint count=rows ? json_array_get_length(rows) : 0;
  if(!rows && !app->activity_error)
    append_text(app->body,access_can(app,"activity.list")?"Loading activity…":"Activity is unavailable for this session.","dim-label");
  if(rows && !count)
    append_text(app->body,app->activity_view==ACTIVITY_ARCHIVES?"No activity archives.":"No activity in this log.","dim-label");
  for(guint i=0;i<MIN(count,ACTIVITY_PAGE_SIZE);i++){
    JsonNode *node=json_array_get_element(rows,i);
    if(!JSON_NODE_HOLDS_OBJECT(node))continue;
    JsonObject *record=json_node_get_object(node);
    if(app->activity_view==ACTIVITY_ARCHIVES)activity_archive_entry(app,record);
    else activity_entry(app,record);
  }
  if(app->activity_offset || count>ACTIVITY_PAGE_SIZE){
    GtkBox *pager=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8));
    gtk_box_append(app->body,GTK_WIDGET(pager));
    if(app->activity_offset){
      GtkWidget *button=activity_button(pager,"Newer",G_CALLBACK(activity_change_page),app);
      g_object_set_data(G_OBJECT(button),"offset",GUINT_TO_POINTER(app->activity_offset-ACTIVITY_PAGE_SIZE));
    }
    if(count>ACTIVITY_PAGE_SIZE){
      GtkWidget *button=activity_button(pager,"Older",G_CALLBACK(activity_change_page),app);
      g_object_set_data(G_OBJECT(button),"offset",GUINT_TO_POINTER(app->activity_offset+ACTIVITY_PAGE_SIZE));
    }
  }
  if(app->activity_view==ACTIVITY_CURRENT && app->activity && app->activity->len){
    GtkWidget *expander=gtk_expander_new("Desktop session messages");
    GtkBox *messages=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,4));
    for(guint i=0;i<app->activity->len;i++)append_text(messages,g_ptr_array_index(app->activity,i),NULL);
    gtk_expander_set_child(GTK_EXPANDER(expander),GTK_WIDGET(messages));
    gtk_box_append(app->body,expander);
  }
}
