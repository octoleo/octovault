/* Desktop unlock sequence and unprivileged FIDO2 interaction. */
static const char *vault_fido_credential(JsonObject *record){
  const char *credential=str(record,"fido2_credential");
  if(*credential)return credential;
  JsonNode *legacy=record?json_object_get_member(record,"fido2"):NULL;
  return legacy&&JSON_NODE_HOLDS_OBJECT(legacy)?str(json_node_get_object(legacy),"credential"):"";
}
static gboolean has_fido(JsonObject *record){
  return *vault_fido_credential(record)!='\0';
}
static gboolean same_vault_key(JsonObject *a,JsonObject *b){
  return *str(a,"key_file")&&!strcmp(str(a,"key_file"),str(b,"key_file"))&&!strcmp(str(a,"auth"),str(b,"auth"))&&
    !strcmp(str(a,"recipient"),str(b,"recipient"))&&boolean(a,"require_token")==boolean(b,"require_token");
}
static void clear_shared_unlock(App *app){
  wipe(app->shared_password);g_clear_pointer(&app->shared_password,g_free);g_clear_pointer(&app->shared_key,g_free);g_clear_pointer(&app->shared_vaults,g_hash_table_unref);
}
static void remember_shared_unlock(Form *form,JsonObject *params){
  Field *choice=find_field(form,"_unlock_shared");
  Field *remaining=find_field(form,"_unlock_remaining");
  gboolean matching=choice&&gtk_widget_get_visible(choice->row)&&gtk_check_button_get_active(GTK_CHECK_BUTTON(choice->widget));
  gboolean all=remaining&&gtk_widget_get_visible(remaining->row)&&gtk_check_button_get_active(GTK_CHECK_BUTTON(remaining->widget));
  if((!matching&&!all)||!*str(params,"password"))return;
  App *app=form->app;clear_shared_unlock(app);app->shared_password=g_strdup(str(params,"password"));app->shared_key=g_strdup(str(form->original,"key_file"));app->shared_vaults=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);
  JsonNode *collection=app->collections[0];if(!collection||!JSON_NODE_HOLDS_ARRAY(collection))return;
  JsonArray *vaults=json_node_get_array(collection);
  for(guint i=0;i<json_array_get_length(vaults);i++){
    JsonNode *node=json_array_get_element(vaults,i);if(!JSON_NODE_HOLDS_OBJECT(node))continue;
    JsonObject *record=json_node_get_object(node);const char *id=str(record,"id");
    if(strcmp(id,str(form->original,"id"))&&strcmp(str(record,"status"),"open")&&!openpgp_auth(str(record,"auth"))&&((matching&&same_vault_key(form->original,record))||(all&&g_queue_find_custom(app->pending_unlocks,id,(GCompareFunc)g_strcmp0)))){
      g_hash_table_add(app->shared_vaults,g_strdup(id));if(!g_queue_find_custom(app->pending_unlocks,id,(GCompareFunc)g_strcmp0))g_queue_push_tail(app->pending_unlocks,g_strdup(id));
    }
  }
}
static void run_form_operation(Form *form,JsonObject *params,const char *operation){
  form->submitted=TRUE;gtk_label_set_text(form->error,"");
  if(!strcmp(operation,"vault.open")&&!json_object_has_member(params,"fido2_pin"))remember_shared_unlock(form,params);
  const char *title=gtk_window_get_title(form->window);
  g_autofree char *check_title=NULL;
  if(!strcmp(operation,"repository.check")){
    const char *name=str(form->original,"name");
    const char *mode=boolean(params,"read_data")?"Full data check":"Repository structure check";
    check_title=g_strdup_printf("%s · %s",mode,*name?name:str(params,"id"));
    title=check_title;
  }else if(!strcmp(operation,"vault.update")&&!strcmp(form->operation,"ui.fido-enroll")){
    title="Register FIDO2 security key";
  }
  Operation *job=start_operation(form->app,operation,params,title,-1,form->acknowledge);
  if(job&&!check_title){
    job->setup_window=g_object_ref(form->window);clear_form_secrets(form);gtk_widget_set_visible(GTK_WIDGET(form->window),FALSE);
  }else{clear_form_secrets(form);gtk_window_destroy(form->window);}
}
static const char *fido_error_message(const char *code){
  if(!strcmp(code,"pin_invalid"))return "The security key PIN is incorrect. Check it before trying again; repeated failures can block the key.";
  if(!strcmp(code,"pin_blocked"))return "The security key PIN is blocked. Use your vault recovery passphrase. Do not reset the key to try to recover its vault credential.";
  if(!strcmp(code,"pin_not_set"))return "Set a FIDO2 PIN using your security key manager, then register the key here.";
  if(!strcmp(code,"wrong_key"))return "This is not the registered security key. Connect the original key or use your recovery passphrase.";
  if(!strcmp(code,"multiple_devices"))return "More than one FIDO2 key is connected. Leave only the key you want to use connected, then retry.";
  if(!strcmp(code,"unsupported_device"))return "This security key does not support FIDO2 hmac-secret. Use a compatible key or your recovery passphrase.";
  if(!strcmp(code,"device_missing"))return "Connect your FIDO2 security key, then try again.";
  if(!strcmp(code,"cancelled"))return "The security key operation was cancelled or timed out. Your vault is unchanged.";
  if(!strcmp(code,"invalid_enrollment"))return "The saved security key registration could not be read or verified. Use your recovery passphrase.";
  return "The FIDO2 operation did not finish. Check the key, PIN and touch prompt, then try again. Your vault and recovery passphrase are unchanged.";
}
static const char *vault_fido_generation(JsonObject *vault){
  const char *generation=str(vault,"fido2_generation");
  return *generation?generation:vault_fido_credential(vault);
}
static gboolean prepare_token_open(Form *form,JsonObject *params){
  const char *credential=vault_fido_credential(form->original);
  const char *generation=vault_fido_generation(form->original);
  const char *id=str(form->original,"id");
  App *app=form->app;
  JsonObject *current=registered_vault(app,id);
  if(!*credential||!*generation||(app->collections[0]&&
      (strcmp(vault_fido_generation(current),generation)||strcmp(vault_fido_credential(current),credential)))){
    clear_form_secrets(form);
    gtk_label_set_text(form->error,"The security key registration changed. Close this prompt and reopen the vault from its current record.");
    return FALSE;
  }
  Field *pin=find_field(form,"_fido_pin");
  const char *value=gtk_editable_get_text(GTK_EDITABLE(pin->widget));
  if(!*value){
    gtk_label_set_text(form->error,"Enter the PIN for the registered security key.");
    gtk_widget_grab_focus(pin->widget);return FALSE;
  }
  json_object_set_string_member(params,"fido2_pin",value);
  json_object_set_string_member(params,"fido2_credential",credential);
  json_object_set_string_member(params,"fido2_generation",generation);
  return TRUE;
}
typedef struct {Form *form;GtkWindow *window;JsonObject *params;guint timeout,generation;} FidoCall;
static gboolean fido_timeout(gpointer data){
  FidoCall *call=data;call->timeout=0;if(call->form->fido_process)g_subprocess_force_exit(call->form->fido_process);return G_SOURCE_REMOVE;
}
static void free_fido_input(gpointer data){wipe(data);g_free(data);}
static void fido_finished(GObject *source,GAsyncResult *result,gpointer data){
  FidoCall *call=data;Form *form=call->form;
  g_autoptr(GBytes) output=NULL;
  g_autoptr(GError) error=NULL;
  gboolean ok=g_subprocess_communicate_finish(G_SUBPROCESS(source),result,&output,NULL,&error)&&g_subprocess_get_successful(G_SUBPROCESS(source));
  if(call->timeout)g_source_remove(call->timeout);
  g_clear_object(&form->fido_process);
  if(!form->dismissed&&call->generation==form->app->access_generation&&access_can(form->app,"vault.update")){
    gtk_widget_set_sensitive(form->submit,TRUE);
    gsize size=0;
    const char *bytes=output?g_bytes_get_data(output,&size):NULL;
    g_autoptr(JsonParser) parser=json_parser_new();
    JsonNode *node=bytes&&json_parser_load_from_data(parser,bytes,size,NULL)?json_parser_get_root(parser):NULL;
    JsonObject *object=node&&JSON_NODE_HOLDS_OBJECT(node)?json_node_get_object(node):NULL;
    if(ok&&object&&json_object_has_member(object,"enrollment")&&JSON_NODE_HOLDS_OBJECT(json_object_get_member(object,"enrollment"))){
      json_object_set_member(call->params,"fido2",json_node_copy(json_object_get_member(object,"enrollment")));
      run_form_operation(form,call->params,"vault.update");
    }else gtk_label_set_text(form->error,fido_error_message(str(object,"error")));
  }else if(!form->dismissed){
    gtk_widget_set_sensitive(form->submit,TRUE);gtk_label_set_text(form->error,"Authorization ended during registration. Authorize again, then retry.");
  }
  wipe((char *)str(call->params,"password"));json_object_unref(call->params);g_object_unref(call->window);g_free(call);
}
static void fido_enroll_submit(Form *form,JsonObject *params){
  if(form->fido_process)return;
  Field *pin=find_field(form,"_fido_pin");
  const char *value=gtk_editable_get_text(GTK_EDITABLE(pin->widget));
  if(!*value){gtk_label_set_text(form->error,"Enter your security key’s FIDO2 PIN.");gtk_widget_grab_focus(pin->widget);return;}
  JsonObject *request=json_object_new();
  json_object_set_string_member(request,"pin",value);
  json_object_set_string_member(request,"password",str(params,"password"));
  json_object_set_string_member(request,"id",str(form->original,"id"));
  g_autoptr(JsonNode) node=json_node_new(JSON_NODE_OBJECT);json_node_take_object(node,request);
  char *encoded=json_to_string(node,FALSE);
  g_autoptr(GBytes) input=g_bytes_new_with_free_func(encoded,strlen(encoded),free_fido_input,encoded);
  wipe((char *)str(request,"pin"));wipe((char *)str(request,"password"));clear_form_secrets(form);
  g_autoptr(GError) error=NULL;
  form->fido_process=g_subprocess_new(G_SUBPROCESS_FLAGS_STDIN_PIPE|G_SUBPROCESS_FLAGS_STDOUT_PIPE|G_SUBPROCESS_FLAGS_STDERR_SILENCE,
      &error,"/usr/libexec/octovault/fido2","enroll",NULL);
  if(!form->fido_process){gtk_label_set_text(form->error,"Could not start FIDO2 registration. Check that OctoVault is installed completely.");return;}
  FidoCall *call=g_new0(FidoCall,1);call->form=form;call->window=g_object_ref(form->window);call->generation=form->app->access_generation;
  call->params=json_object_new();json_object_set_string_member(call->params,"id",str(params,"id"));
  json_object_set_string_member(call->params,"password",str(params,"password"));
  gtk_widget_set_sensitive(form->submit,FALSE);gtk_label_set_text(form->error,"Touch your security key when it flashes…");
  call->timeout=g_timeout_add_seconds(120,fido_timeout,call);
  g_subprocess_communicate_async(form->fido_process,input,NULL,fido_finished,call);
}
static void cancel_remaining_unlocks(GtkButton *button,gpointer data){
  Form *form=data;g_queue_clear_full(form->app->pending_unlocks,g_free);clear_shared_unlock(form->app);close_window(button,form->window);
}
static gboolean form_close_requested(GtkWindow *window,gpointer data){
  (void)window;Form *form=data;form->dismissed=TRUE;clear_form_secrets(form);if(!form->submitted)clear_shared_unlock(form->app);if(form->fido_process)g_subprocess_force_exit(form->fido_process);return FALSE;
}
static void shared_key_selected(GObject *object,GParamSpec *pspec,gpointer data){
  (void)object;(void)pspec;Form *form=data;const char *id=selected_value(form,"_shared_key");JsonNode *collection=form->app->collections[0];if(!*id||!collection||!JSON_NODE_HOLDS_ARRAY(collection))return;
  JsonArray *vaults=json_node_get_array(collection);
  for(guint i=0;i<json_array_get_length(vaults);i++){
    JsonNode *node=json_array_get_element(vaults,i);if(!JSON_NODE_HOLDS_OBJECT(node))continue;JsonObject *record=json_node_get_object(node);if(strcmp(str(record,"id"),id))continue;
    const char *method=boolean(record,"require_token")?"token":str(record,"auth");Field *auth=find_field(form,"auth");
    for(guint j=0;j<auth->values->len;j++)if(!strcmp(g_ptr_array_index(auth->values,j),method))gtk_drop_down_set_selected(GTK_DROP_DOWN(auth->widget),j);
    gtk_check_button_set_active(GTK_CHECK_BUTTON(find_field(form,"use_existing_key")->widget),TRUE);
    const char *keys[]={"key_file","recipient","cipher_file"};for(guint j=0;j<G_N_ELEMENTS(keys);j++){Field *field=find_field(form,keys[j]);if(field)gtk_editable_set_text(GTK_EDITABLE(field->widget),str(record,keys[j]));}
    update_form_visibility(NULL,NULL,form);break;
  }
}
