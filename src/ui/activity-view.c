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

static GtkWidget *activity_icon(const char *operation)
{
  if(!strcmp(operation,"vault.open"))return ui_icon("changes-allow-symbolic","teal");
  if(!strcmp(operation,"vault.close"))return ui_icon("changes-prevent-symbolic","violet");
  if(g_str_has_prefix(operation,"vault."))return ui_icon("security-high-symbolic","teal");
  if(g_str_has_prefix(operation,"destination."))return ui_icon("network-server-symbolic","amber");
  if(g_str_has_prefix(operation,"repository."))return ui_icon("drive-multidisk-symbolic","violet");
  if(g_str_has_prefix(operation,"backup."))return ui_icon("document-save-symbolic","blue");
  return ui_icon("document-open-recent-symbolic","blue");
}

static void activity_entry(App *app, GtkBox *group, JsonObject *entry, const char *time)
{
  g_autofree char *operation=humanize(str(entry,"operation"));
  g_strdelimit(operation,".",' ');
  g_autofree char *status=humanize(str(entry,"status"));
  const char *resource=activity_resource(app,entry);
  g_autofree char *heading=*resource ? g_strdup_printf("%s · %s",operation,resource) : g_strdup(operation);
  GtkBox *line=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,12));
  GtkWidget *stamp=label(time,"numeric");
  gtk_label_set_width_chars(GTK_LABEL(stamp),5);
  gtk_label_set_wrap(GTK_LABEL(stamp),FALSE);
  gtk_widget_set_tooltip_text(stamp,"Start time");
  gtk_box_append(line,stamp);
  gtk_box_append(line,activity_icon(str(entry,"operation")));
  GtkBox *row=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,3));
  gtk_widget_set_hexpand(GTK_WIDGET(row),TRUE);
  gtk_box_append(line,GTK_WIDGET(row));
  append_text(row,heading,"heading");
  const char *finished=str(entry,"finished_at");
  if(*finished){
    g_autofree char *end=format_backup_run_time(finished);
    g_autofree char *detail=g_strdup_printf("Finished %s",end);
    append_text(row,detail,"dim-label");
  }
  if(*str(entry,"error_code"))append_text(row,str(entry,"error_code"),"error");
  if(*str(entry,"diagnostic_id")){
    g_autoptr(JsonObject) params=json_object_new();
    json_object_set_string_member(params,"id",str(entry,"diagnostic_id"));
    GtkWidget *button=action_button(app,"Open diagnostic report","diagnostic.get",params,NULL);
    gtk_widget_set_halign(button,GTK_ALIGN_START);
    gtk_box_append(row,button);
  }
  if(*status){
    GtkWidget *badge=label(status,"ov-status");
    gtk_label_set_wrap(GTK_LABEL(badge),FALSE);
    gtk_widget_set_valign(badge,GTK_ALIGN_CENTER);
    const char *state=str(entry,"status");
    if(!strcmp(state,"succeeded"))gtk_widget_add_css_class(badge,"success");
    else if(!strcmp(state,"failed"))gtk_widget_add_css_class(badge,"error");
    else if(!strcmp(state,"interrupted"))gtk_widget_add_css_class(badge,"warning");
    else if(!strcmp(state,"running"))gtk_widget_add_css_class(badge,"accent");
    gtk_box_append(line,badge);
  }
  if(gtk_widget_get_first_child(GTK_WIDGET(group)))
    gtk_box_append(group,gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));
  gtk_box_append(group,GTK_WIDGET(line));
}

static void activity_archive_entry(App *app, GtkBox *group, JsonObject *archive)
{
  const char *id=str(archive,"id"), *created=str(archive,"created_at");
  if(!*id)return;
  gint64 count=json_object_get_int_member_with_default(archive,"count",0);
  g_autofree char *when=format_backup_run_time(created);
  g_autofree char *text=g_strdup_printf("%s · %" G_GINT64_FORMAT " %s",when,count,count==1?"operation":"operations");
  if(gtk_widget_get_first_child(GTK_WIDGET(group)))
    gtk_box_append(group,gtk_separator_new(GTK_ORIENTATION_HORIZONTAL));
  GtkWidget *button=activity_button(group,text,G_CALLBACK(activity_open_archive),app);
  GtkBox *line=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,12));
  gtk_box_append(line,ui_icon("package-x-generic-symbolic","blue"));
  GtkWidget *description=label(text,"heading");
  gtk_widget_set_hexpand(description,TRUE);
  gtk_box_append(line,description);
  gtk_box_append(line,ui_icon("changes-prevent-symbolic",NULL));
  GtkWidget *encrypted=label("Encrypted","dim-label");
  gtk_label_set_wrap(GTK_LABEL(encrypted),FALSE);
  gtk_box_append(line,encrypted);
  gtk_box_append(line,ui_icon("go-next-symbolic",NULL));
  gtk_widget_add_css_class(button,"flat");
  gtk_button_set_child(GTK_BUTTON(button),GTK_WIDGET(line));
  gtk_accessible_update_property(GTK_ACCESSIBLE(button),GTK_ACCESSIBLE_PROPERTY_LABEL,text,-1);
  g_object_set_data_full(G_OBJECT(button),"archive-id",g_strdup(id),g_free);
  g_object_set_data_full(G_OBJECT(button),"archive-date",g_strdup(created),g_free);
}

static void activity_tab(App *app, GtkBox *tabs, ActivityView view, const char *title,
                         const char *icon, GCallback callback)
{
  if(app->activity_view!=view){
    GtkWidget *button=activity_button(tabs,title,callback,app);
    ui_button_icon(button,icon);
    return;
  }
  GtkBox *active=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,6));
  gtk_widget_add_css_class(GTK_WIDGET(active),"ov-status");
  gtk_widget_add_css_class(GTK_WIDGET(active),"teal");
  gtk_box_append(active,ui_icon(icon,NULL));
  GtkWidget *caption=label(title,"heading");
  gtk_label_set_wrap_mode(GTK_LABEL(caption),PANGO_WRAP_WORD);
  gtk_box_append(active,caption);
  gtk_box_append(tabs,GTK_WIDGET(active));
}

static void activity_render(App *app, GtkBox *toolbar)
{
  GtkBox *navigation=ui_adaptive_row(app,8);
  gtk_widget_set_halign(GTK_WIDGET(navigation),GTK_ALIGN_START);
  gtk_box_append(app->body,GTK_WIDGET(navigation));
  GtkBox *tabs=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8));
  gtk_box_append(navigation,GTK_WIDGET(tabs));
  activity_tab(app,tabs,ACTIVITY_CURRENT,"Current activity","document-open-recent-symbolic",G_CALLBACK(activity_show_current));
  activity_tab(app,tabs,ACTIVITY_ARCHIVES,"Archives","package-x-generic-symbolic",G_CALLBACK(activity_show_archives));
  if(app->activity_view==ACTIVITY_CURRENT && access_can(app,"activity.archive")){
    GtkWidget *rotate=activity_button(toolbar,"Archive current log",G_CALLBACK(activity_rotate),app);
    ui_button_icon(rotate,"package-x-generic-symbolic");
    gtk_widget_set_tooltip_text(rotate,"Move completed operations to an encrypted archive.");
    if(app->activity_records && !json_array_get_length(json_node_get_array(app->activity_records)) && !app->activity_offset)
      gtk_widget_set_sensitive(rotate,FALSE);
  }
  gtk_box_append(navigation,action_button(app,"Saved diagnostic reports","diagnostic.list",NULL,NULL));

  if(app->activity_view==ACTIVITY_ARCHIVED){
    g_autofree char *date=format_backup_run_time(app->activity_archive_date);
    g_autofree char *title=g_strdup_printf("Archived %s",date);
    append_text(app->body,title,"title-2");
  }else if(app->activity_view==ACTIVITY_ARCHIVES)
    append_text(app->body,"Only completed operations move into an archive. Running jobs stay in Current activity.","dim-label");

  if(app->activity_error)append_text(app->body,app->activity_error,"error");
  JsonArray *rows=app->activity_records ? json_node_get_array(app->activity_records) : NULL;
  guint count=rows ? json_array_get_length(rows) : 0;
  if(!rows && !app->activity_error)
    append_text(app->body,access_can(app,"activity.list")?"Loading activity…":"Activity is unavailable for this session.","dim-label");
  if(rows && !count)
    append_text(app->body,app->activity_view==ACTIVITY_ARCHIVES?"No activity archives.":"No activity in this log.","dim-label");
  /* Keep the service's newest-first order and page boundaries. Display local
   * calendar dates, including when midnight falls inside a page. */
  GtkBox *group=NULL;
  g_autofree char *previous_date=NULL;
  for(guint i=0;i<MIN(count,ACTIVITY_PAGE_SIZE);i++){
    JsonNode *node=json_array_get_element(rows,i);
    if(!JSON_NODE_HOLDS_OBJECT(node))continue;
    JsonObject *record=json_node_get_object(node);
    gboolean archives=app->activity_view==ACTIVITY_ARCHIVES;
    const char *stamp=str(record,archives?"created_at":"started_at");
    g_autoptr(GDateTime) instant=*stamp ? g_date_time_new_from_iso8601(stamp,NULL) : NULL;
    g_autoptr(GDateTime) local=instant ? g_date_time_to_local(instant) : NULL;
    g_autofree char *date=local ? g_date_time_format(local,archives?"%B %Y":"%d %B %Y") : g_strdup("Unknown time");
    if(!group || g_strcmp0(date,previous_date)){
      append_text(app->body,date,"title-3");
      g_free(previous_date);
      previous_date=g_steal_pointer(&date);
      group=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,10));
      gtk_widget_add_css_class(GTK_WIDGET(group),"ov-panel");
      gtk_box_append(app->body,GTK_WIDGET(group));
    }
    if(archives)activity_archive_entry(app,group,record);
    else{
      g_autofree char *time=local ? g_date_time_format(local,"%H:%M") : g_strdup("—");
      activity_entry(app,group,record,time);
    }
  }
  if(app->activity_offset || count>ACTIVITY_PAGE_SIZE){
    GtkBox *pager=GTK_BOX(gtk_box_new(GTK_ORIENTATION_HORIZONTAL,8));
    gtk_box_append(app->body,GTK_WIDGET(pager));
    if(app->activity_offset){
      GtkWidget *button=activity_button(pager,"Newer",G_CALLBACK(activity_change_page),app);
      ui_button_icon(button,"go-previous-symbolic");
      g_object_set_data(G_OBJECT(button),"offset",GUINT_TO_POINTER(app->activity_offset-ACTIVITY_PAGE_SIZE));
    }
    if(count>ACTIVITY_PAGE_SIZE){
      GtkWidget *button=activity_button(pager,"Older",G_CALLBACK(activity_change_page),app);
      ui_button_icon(button,"go-next-symbolic");
      g_object_set_data(G_OBJECT(button),"offset",GUINT_TO_POINTER(app->activity_offset+ACTIVITY_PAGE_SIZE));
    }
  }
  if(app->activity_view==ACTIVITY_CURRENT && app->activity && app->activity->len){
    GtkWidget *expander=gtk_expander_new("Desktop session messages");
    gtk_widget_add_css_class(expander,"ov-panel");
    GtkBox *messages=GTK_BOX(gtk_box_new(GTK_ORIENTATION_VERTICAL,4));
    for(guint i=0;i<app->activity->len;i++)append_text(messages,g_ptr_array_index(app->activity,i),NULL);
    gtk_expander_set_child(GTK_EXPANDER(expander),GTK_WIDGET(messages));
    gtk_box_append(app->body,expander);
  }
}
