/* SPDX-License-Identifier: Apache-2.0
 * Exercise the GUI/service serialization boundary without requiring a display.
 */
#define main octovault_gui_program_main
#include "main.c"
#undef main

static void test_request_round_trip(void)
{
    JsonObject *params = json_object_new();
    const char *path = "/home/person/Documents/A folder with 'quotes' and spaces ";
    const char *password = "sample-only:\"\\\nnot-a-real-credential";
    json_object_set_string_member(params, "source", path);
    json_object_set_string_member(params, "password", password);
    json_object_set_double_member(params, "size_gb", 1.125);
    JsonArray *events = json_array_new();
    json_array_add_string_element(events, "sleep");
    json_array_add_string_element(events, "shutdown");
    json_object_set_array_member(params, "close_on", events);

    char *request = serialize_request("vault.create", params);
    GError *error = NULL;
    JsonNode *parsed = parse_json(request, &error);
    g_assert_no_error(error);
    g_assert_nonnull(parsed);
    JsonObject *root = json_node_get_object(parsed);
    g_assert_cmpstr(str(root, "op"), ==, "vault.create");
    JsonObject *received = json_object_get_object_member(root, "params");
    g_assert_cmpstr(str(received, "source"), ==, path);
    g_assert_cmpstr(str(received, "password"), ==, password);
    g_assert_cmpfloat(json_object_get_double_member(received, "size_gb"), ==, 1.125);
    g_assert_true(string_array_has(json_object_get_member(received, "close_on"), "sleep"));
    g_assert_false(string_array_has(json_object_get_member(received, "close_on"), "screen-lock"));
    gsize length = strlen(request);
    wipe(request);
    for (gsize i = 0; i < length; i++) g_assert_cmpint(request[i], ==, 0);
    g_free(request);
    json_node_free(parsed);
    json_object_unref(params);
}

static void test_nested_policies(void)
{
    JsonObject *record = json_object_new();
    JsonNode *daily = json_node_new(JSON_NODE_VALUE);
    json_node_set_int(daily, 7);
    set_nested(record, "retention.keep_daily", daily);
    JsonNode *monthly = json_node_new(JSON_NODE_VALUE);
    json_node_set_int(monthly, 12);
    set_nested(record, "retention.keep_monthly", monthly);
    JsonNode *hook = json_node_new(JSON_NODE_VALUE);
    json_node_set_string(hook, "/home/person/scripts/after open.sh");
    set_nested(record, "hooks.open", hook);
    g_assert_cmpint(json_node_get_int(lookup(record, "retention.keep_daily")), ==, 7);
    g_assert_cmpint(json_node_get_int(lookup(record, "retention.keep_monthly")), ==, 12);
    g_assert_cmpstr(json_node_get_string(lookup(record, "hooks.open")), ==,
                    "/home/person/scripts/after open.sh");
    g_assert_null(lookup(record, "hooks.unknown"));
    json_object_unref(record);
}

static void test_restore_and_retention_contract(void)
{
    const Spec *spec = specifications("repository.restore");
    gboolean found = FALSE;
    for (guint i = 0; spec[i].key; i++) {
        if (!strcmp(spec[i].key, "overwrite")) {
            g_assert_cmpstr(spec[i].kind, ==, "choice");
            g_assert_cmpstr(spec[i].options, ==, "never|if-newer|if-changed|always");
            found = TRUE;
        }
    }
    g_assert_true(found);
    spec = specifications("backup.save");
    for (guint i = 0; spec[i].key; i++) {
        if (g_str_has_prefix(spec[i].key, "retention."))
            g_assert_cmpstr(spec[i].options, ==, "0");
    }
    spec = specifications("vault.create");
    for (guint i = 0; spec[i].key; i++) {
        if (!strcmp(spec[i].key, "size_gb"))
            g_assert_cmpstr(spec[i].kind, ==, "number");
        if (!strcmp(spec[i].key, "open_on"))
            g_assert_true(g_str_has_prefix(spec[i].options, "login|"));
    }
}

static void test_readable_recovery(void)
{
    JsonObject *record = json_object_new();
    json_object_set_string_member(record, "RESTIC_REPOSITORY", "sftp:server:/backup");
    json_object_set_string_member(record, "RESTIC_PASSWORD", "sample-only-password");
    json_object_set_string_member(record, "ssh_private_key", "BEGIN\nbody\nEND");
    JsonNode *node = json_node_new(JSON_NODE_OBJECT);
    json_node_take_object(node, record);
    GString *text = g_string_new(NULL);
    recovery_flatten(text, NULL, node);
    g_assert_nonnull(strstr(text->str, "RESTIC_REPOSITORY: sftp:server:/backup\n"));
    g_assert_nonnull(strstr(text->str, "RESTIC_PASSWORD: sample-only-password\n"));
    g_assert_nonnull(strstr(text->str, "ssh_private_key: BEGIN\nbody\nEND\n"));
    wipe(text->str);
    g_string_free(text, TRUE);
    json_node_free(node);
}

static void test_openpgp_card_selection(void)
{
    const char *signing = "1111111111111111111111111111111111111111";
    const char *encryption = "2222222222222222222222222222222222222222";
    char *status = g_strdup_printf("Reader:Test:AID:1234:openpgp-card:\nfpr:%s:%s:3333333333333333333333333333333333333333:\n", signing, encryption);
    char *selected = card_encryption_fingerprint(status);
    g_assert_cmpstr(selected, ==, encryption);
    g_free(selected);
    g_free(status);
    /* A signing-only card must not be mistaken for an encryption token. */
    selected = card_encryption_fingerprint("fpr:1111111111111111111111111111111111111111::3333333333333333333333333333333333333333:\n");
    g_assert_null(selected);
    selected = card_encryption_fingerprint("fpr:1111111111111111111111111111111111111111:0000000000000000000000000000000000000000::\n");
    g_assert_null(selected);
    g_assert_false(valid_fingerprint("not-a-fingerprint"));
}

static void test_usable_encryption_keys(void)
{
    const char *listing =
        "pub:u:4096:1:1111111111111111:1700000000:0::u:::scSC:\n"
        "fpr:::::::::1111111111111111111111111111111111111111:\n"
        "uid:u::::::::Person <person@example.test>:\n"
        "sub:u:4096:1:2222222222222222:1700000000:0:::::e:\n"
        "fpr:::::::::2222222222222222222222222222222222222222:\n"
        "sub:r:4096:1:3333333333333333:1700000000:0:::::e:\n"
        "fpr:::::::::3333333333333333333333333333333333333333:\n"
        "sub:u:4096:1:4444444444444444:1700000000:1:::::e:\n"
        "fpr:::::::::4444444444444444444444444444444444444444:\n"
        "pub:u:4096:1:5555555555555555:1700000000:0::u:::eD:\n"
        "fpr:::::::::5555555555555555555555555555555555555555:\n";
    GPtrArray *keys = parse_encryption_keys(listing);
    g_assert_cmpuint(keys->len, ==, 1);
    GpgKey *key = g_ptr_array_index(keys, 0);
    g_assert_cmpstr(key->fingerprint, ==, "2222222222222222222222222222222222222222");
    g_assert_cmpstr(key->identity, ==, "Person <person@example.test>");
    g_ptr_array_unref(keys);
}

static const Spec *find_spec(const Spec *spec,const char *key)
{
    for(guint i=0;spec[i].key;i++)if(!strcmp(spec[i].key,key))return &spec[i];
    return NULL;
}

static void test_vault_swap_policy(void)
{
    const char *setup[]={"vault.create","vault.import","vault.update"};
    for(guint i=0;i<G_N_ELEMENTS(setup);i++){
        g_assert_true(advanced_field(setup[i],"swap_policy"));
        g_assert_cmpstr(find_spec(specifications(setup[i]),"swap_policy")->options,==,"ask|secure|ignore|disable");
    }
    const char *unlock[]={"vault.open","migration.add","migration.recover"};
    for(guint i=0;i<G_N_ELEMENTS(unlock);i++){
        g_assert_false(advanced_field(unlock[i],"swap_policy"));
        g_assert_cmpstr(find_spec(specifications(unlock[i]),"swap_policy")->options,==,"secure|ignore|disable");
    }
    JsonObject *record=json_object_new();
    g_assert_false(vault_needs_swap_choice(record));
    json_object_set_boolean_member(record,"swap_active",TRUE);
    g_assert_true(vault_needs_swap_choice(record));
    json_object_set_string_member(record,"swap_policy","ignore");
    g_assert_false(vault_needs_swap_choice(record));
    json_object_set_string_member(record,"swap_policy","secure");
    g_assert_false(vault_needs_swap_choice(record));
    App app={0};
    g_assert_false(access_can(&app,"system.secure-swap-status"));
    const char *changes[]={"system.secure-swap-enable","system.secure-swap-undo"};
    for(guint i=0;i<G_N_ELEMENTS(changes);i++){
        g_assert_false(access_can(&app,changes[i]));
        const Spec *consent=find_spec(specifications(changes[i]),"confirmed");
        g_assert_nonnull(consent);
        g_assert_true(consent->required);
        g_assert_null(consent->options);
        g_assert_cmpstr(consent->kind,==,"boolean");
    }
    json_object_set_string_member(record,"swap_policy","ask");
    g_assert_true(vault_needs_swap_choice(record));
    json_object_unref(record);
}

static void test_native_secure_swap_confirmation(void)
{
    if(!g_getenv("OCTOVAULT_NATIVE_AUTH_TEST")){g_test_skip("Run under Xvfb for the swap setup form.");return;}
    if(!g_test_subprocess()){
        g_test_trap_subprocess(NULL,20*G_USEC_PER_SEC,0);g_test_trap_assert_passed();return;
    }
    gtk_init();adw_init();
    App app={0};
    app.window=GTK_WINDOW(gtk_window_new());app.access_button=gtk_button_new();
    app.access_label=GTK_LABEL(gtk_label_new(NULL));app.access_hint=GTK_LABEL(gtk_label_new(NULL));
    JsonNode *state=parse_json("{\"available\":true,\"authorized\":true,\"delegated_personal\":true,\"scope\":\"personal\",\"capabilities\":[\"system.secure-swap-enable\",\"system.secure-swap-undo\"]}",NULL);
    JsonNode *status=parse_json("{\"managed\":false,\"secure\":false,\"confirmed\":true,\"projected_zram_bytes\":4294967296,"
        "\"areas\":[{\"path\":\"/swapfile\",\"type\":\"file\",\"size\":8589934592,\"security\":\"unverified\"}],"
        "\"inactive_areas\":[{\"path\":\"/dev/sda3\",\"type\":\"partition\",\"size\":17179869184,\"security\":\"plain-partition\"}],"
        "\"original_areas\":[{\"path\":\"/dev/sda3\",\"type\":\"partition\",\"size\":17179869184,\"was_active\":false}]}",NULL);
    secure_swap_status_window(&app,status);
    GListModel *top=gtk_window_get_toplevels();
    GtkWindow *unavailable=g_list_model_get_item(top,g_list_model_get_n_items(top)-1);
    GtkWidget *unavailable_buttons=gtk_widget_get_last_child(gtk_window_get_child(unavailable));
    g_assert_false(gtk_widget_get_sensitive(gtk_widget_get_last_child(unavailable_buttons)));
    gtk_window_destroy(unavailable);g_object_unref(unavailable);
    const char *token="04a61d50788788627e59bb34a305bc937f4d12256b77925eac239001f01b7d23";
    json_object_set_string_member(json_node_get_object(status),"plan_token",token);
    for(guint i=0;i<2;i++){
        JsonObject *grant=json_node_get_object(state);
        json_object_set_string_member(grant,"scope","personal");access_apply(&app,grant);
        json_object_set_boolean_member(json_node_get_object(status),"managed",i!=0);
        secure_swap_status_window(&app,status);
        GListModel *windows=gtk_window_get_toplevels();
        GtkWindow *review=g_list_model_get_item(windows,g_list_model_get_n_items(windows)-1);
        GtkWidget *buttons=gtk_widget_get_last_child(gtk_window_get_child(review));
        g_signal_emit_by_name(gtk_widget_get_last_child(buttons),"clicked");g_object_unref(review);
        GtkWindow *window=g_list_model_get_item(windows,g_list_model_get_n_items(windows)-1);
        Form *form=g_object_get_data(G_OBJECT(window),"form");g_assert_nonnull(form);
        g_assert_cmpstr(form->operation,==,i?"system.secure-swap-undo":"system.secure-swap-enable");
        GString *preview=g_string_new(NULL);
        for(GtkWidget *child=gtk_widget_get_first_child(form->content);child;child=gtk_widget_get_next_sibling(child))
            if(GTK_IS_LABEL(child))g_string_append(preview,gtk_label_get_text(GTK_LABEL(child)));
        char *disk_size=g_format_size_full(G_GUINT64_CONSTANT(17179869184),G_FORMAT_SIZE_IEC_UNITS);
        g_assert_nonnull(strstr(preview->str,disk_size));g_assert_nonnull(strstr(preview->str,"/dev/sda3"));g_free(disk_size);
        if(i)g_assert_nonnull(strstr(preview->str,"Restore startup configuration"));
        else{
            char *ram_size=g_format_size_full(G_GUINT64_CONSTANT(4294967296),G_FORMAT_SIZE_IEC_UNITS);
            char *file_size=g_format_size_full(G_GUINT64_CONSTANT(8589934592),G_FORMAT_SIZE_IEC_UNITS);
            char *loss=g_strdup_printf("turn off %s of active disk-backed swap",file_size);
            g_assert_nonnull(strstr(preview->str,ram_size));g_assert_nonnull(strstr(preview->str,loss));
            g_assert_nonnull(strstr(preview->str,"Use encrypted swap on this partition at boot"));
            g_free(ram_size);g_free(file_size);g_free(loss);
        }
        g_string_free(preview,TRUE);
        g_assert_cmpstr(gtk_button_get_label(GTK_BUTTON(form->authorize)),==,"Authorize management");
        g_assert_false(gtk_widget_get_sensitive(form->submit));
        json_object_set_string_member(grant,"scope","system");access_apply(&app,grant);
        g_assert_true(gtk_widget_get_sensitive(form->submit));
        Field *consent=find_field(form,"confirmed");g_assert_nonnull(consent);
        g_assert_false(gtk_check_button_get_active(GTK_CHECK_BUTTON(consent->widget)));
        gboolean accepted=TRUE;JsonObject *params=form_parameters(form,&accepted);
        g_assert_false(accepted);json_object_unref(params);
        gtk_check_button_set_active(GTK_CHECK_BUTTON(consent->widget),TRUE);
        params=form_parameters(form,&accepted);g_assert_true(accepted);g_assert_true(boolean(params,"confirmed"));
        g_assert_cmpstr(str(params,"plan_token"),==,token);
        g_assert_cmpuint(json_object_get_size(params),==,2);json_object_unref(params);
        gtk_window_destroy(window);g_object_unref(window);
    }
    JsonObject *granted=json_node_get_object(state);
    JsonArray *capabilities=json_object_get_array_member(granted,"capabilities");
    json_array_add_string_element(capabilities,"vault.create");json_array_add_string_element(capabilities,"vault.open");
    access_apply(&app,granted);
    JsonNode *vault=parse_json("{\"swap_active\":true,\"swap_policy\":\"ask\",\"auth\":\"key\"}",NULL);
    const char *operations[]={"vault.create","vault.open"};
    for(guint i=0;i<G_N_ELEMENTS(operations);i++){
        open_form(&app,operations[i],"Vault",i?json_node_get_object(vault):NULL);
        GtkWindow *window=g_list_model_get_item(top,g_list_model_get_n_items(top)-1);
        Form *form=g_object_get_data(G_OBJECT(window),"form");g_assert_nonnull(form);
        g_assert_true(gtk_widget_get_visible(form->swap_review));
        g_assert_true(gtk_widget_get_first_child(form->content)==form->swap_review);
        if(form->advanced)gtk_check_button_set_active(form->advanced,TRUE);
        Field *policy=find_field(form,"swap_policy");
        for(guint j=0;j<policy->values->len;j++){
            const char *value=g_ptr_array_index(policy->values,j);
            gtk_drop_down_set_selected(GTK_DROP_DOWN(policy->widget),j);
            g_assert_cmpint(gtk_widget_get_visible(form->swap_review),==,!strcmp(value,"ask")||!strcmp(value,"secure"));
        }
        gtk_window_destroy(window);g_object_unref(window);
    }
    json_node_free(vault);json_node_free(state);json_node_free(status);
}

static void test_guided_creation_fields(void)
{
    const Spec *create=specifications("vault.create");
    const Spec *import=specifications("vault.import");
    g_assert_true(create!=import);
    g_assert_cmpstr(find_spec(create,"directory")->kind,==,"folder");
    g_assert_null(find_spec(create,"file"));
    g_assert_null(find_spec(create,"mountpoint"));
    g_assert_cmpstr(find_spec(create,"key_file")->kind,==,"file");
    g_assert_cmpstr(find_spec(create,"image_source")->kind,==,"file");
    g_assert_null(find_spec(create,"use_existing_key")->options);
    g_assert_cmpstr(find_spec(import,"file")->kind,==,"file");
    g_assert_cmpstr(find_spec(import,"key_file")->kind,==,"file");
    g_assert_null(find_spec(import,"password"));
    const char *methods[]={"key","image","text","gpg","token"};
    for(guint i=0;i<G_N_ELEMENTS(methods);i++)for(guint existing=0;existing<2;existing++){
        const char *auth=methods[i];
        g_assert_cmpint(vault_create_field_visible("key_file",auth,existing),==,(gboolean)existing);
        g_assert_cmpint(vault_create_field_visible("image_source",auth,existing),==,!existing&&!strcmp(auth,"image"));
        g_assert_cmpint(vault_create_field_visible("recipient",auth,existing),==,!existing&&openpgp_auth(auth));
        g_assert_cmpint(vault_create_field_visible("cipher_file",auth,existing),==,existing&&!strcmp(auth,"text"));
        g_assert_cmpint(vault_create_field_visible("password",auth,existing),==,!openpgp_auth(auth));
        g_assert_cmpint(vault_create_field_visible("_confirm_password",auth,existing),==,!existing&&!openpgp_auth(auth));
        g_assert_nonnull(vault_create_guidance(auth,existing));
    }
}

static void test_guided_creation_validation(void)
{
    JsonObject *params=json_object_new();
    json_object_set_string_member(params,"name","Personal");
    json_object_set_string_member(params,"directory",g_get_tmp_dir());
    json_object_set_double_member(params,"size_gb",10);
    json_object_set_string_member(params,"auth","key");
    json_object_set_boolean_member(params,"use_existing_key",FALSE);
    g_assert_nonnull(vault_creation_error(params));
    json_object_set_string_member(params,"password","test-only-passphrase");
    g_assert_null(vault_creation_error(params));
    json_object_set_string_member(params,"name","../Personal");
    g_assert_nonnull(vault_creation_error(params));
    json_object_set_string_member(params,"name","Personal\nDocuments");
    g_assert_nonnull(vault_creation_error(params));
    json_object_set_string_member(params,"name","Personal");
    json_object_set_string_member(params,"directory","relative/path");
    g_assert_nonnull(vault_creation_error(params));
    json_object_set_string_member(params,"directory",g_get_tmp_dir());
    json_object_set_boolean_member(params,"use_existing_key",TRUE);
    g_assert_nonnull(vault_creation_error(params));
    json_object_set_boolean_member(params,"use_existing_key",FALSE);
    json_object_set_string_member(params,"auth","image");
    g_assert_nonnull(vault_creation_error(params));
    json_object_set_string_member(params,"auth","text");
    g_assert_null(vault_creation_error(params));
    json_object_remove_member(params,"password");
    json_object_set_string_member(params,"auth","gpg");
    g_assert_nonnull(vault_creation_error(params));
    json_object_set_string_member(params,"recipient","1111111111111111111111111111111111111111!");
    g_assert_null(vault_creation_error(params));
    json_object_unref(params);
}

static void test_decimal_size_serialization(void)
{
    const double sizes[]={0.05,0.1,0.2,0.3,1.1,10,100.01};
    const char *expected[]={"0.050","0.100","0.200","0.300","1.100","10.000","100.010"};
    for(guint i=0;i<G_N_ELEMENTS(sizes);i++){
        JsonObject *params=json_object_new();JsonNode *size=json_node_new(JSON_NODE_VALUE);
        set_decimal_size(size,sizes[i]);json_object_set_member(params,"size_gb",size);
        char *request=serialize_request("vault.create",params);GError *error=NULL;
        JsonNode *parsed=parse_json(request,&error);g_assert_no_error(error);
        JsonObject *received=json_object_get_object_member(json_node_get_object(parsed),"params");
        g_assert_cmpstr(str(received,"size_gb"),==,expected[i]);
        g_assert_true(g_regex_match_simple("^[0-9]+([.][0-9]{1,6})?$",str(received,"size_gb"),0,0));
        g_assert_cmpfloat(decimal_size(received),==,sizes[i]);
        g_free(request);json_node_free(parsed);json_object_unref(params);
    }
}

static void test_token_authentication_contract(void)
{
    JsonObject *params=json_object_new();
    json_object_set_string_member(params,"auth","token");
    normalize_vault_auth(params);
    g_assert_cmpstr(str(params,"auth"),==,"gpg");g_assert_true(boolean(params,"require_token"));
    json_object_set_string_member(params,"auth","gpg");normalize_vault_auth(params);
    g_assert_false(boolean(params,"require_token"));
    json_object_set_string_member(params,"auth","key");normalize_vault_auth(params);
    g_assert_cmpstr(str(params,"auth"),==,"key");g_assert_false(boolean(params,"require_token"));
    json_object_unref(params);
}

static void test_safe_error_details(void)
{
    Operation operation={.id="job-test",.stage="queued"};JsonObject *error=json_object_new();
    json_object_set_string_member(error,"code","authentication_failed");
    json_object_set_string_member(error,"stage","authentication");
    json_object_set_string_member(error,"diagnostic_id","report-test");
    json_object_set_string_member(error,"diagnostic_file","/var/lib/octovault/report-test.json");
    json_object_set_string_member(error,"password","never-display-this");
    json_object_set_string_member(error,"stderr","raw-engine-secret");
    JsonArray *retained=json_array_new();json_array_add_string_element(retained,"/home/person/Personal.tomb");
    json_object_set_array_member(error,"retained_paths",retained);
    char *details=operation_error_details(&operation,error);
    g_assert_nonnull(strstr(details,"Error: authentication_failed"));
    g_assert_nonnull(strstr(details,"Stage: authentication"));g_assert_null(strstr(details,"queued"));
    g_assert_nonnull(strstr(details,"Job: job-test"));g_assert_nonnull(strstr(details,"Report: report-test"));
    g_assert_nonnull(strstr(details,"Retained file: /home/person/Personal.tomb"));
    g_assert_null(strstr(details,"never-display-this"));g_assert_null(strstr(details,"raw-engine-secret"));
    g_free(details);json_object_unref(error);
    details=operation_error_details(&operation,NULL);
    g_assert_nonnull(strstr(details,"Stage: queued"));g_assert_null(strstr(details,"Retained"));g_free(details);
}

static void test_access_capabilities_and_expiry(void)
{
    App app={0};JsonObject *state=json_object_new();app.access_state=state;
    g_assert_false(access_can(&app,"vault.list"));g_assert_false(access_can(&app,"vault.create"));
    g_assert_false(access_can(&app,"repository.get"));g_assert_false(access_can(&app,"vault.auth-check"));
    g_assert_false(access_can(&app,"repository.snapshots"));g_assert_false(access_can(&app,"repository.files"));g_assert_false(access_can(&app,"vault.search"));
    JsonArray *capabilities=json_array_new();json_array_add_string_element(capabilities,"vault.create");json_array_add_string_element(capabilities,"vault.list");
    json_object_set_array_member(state,"capabilities",capabilities);json_object_set_boolean_member(state,"authorized",TRUE);
    json_object_set_string_member(state,"scope","personal");json_object_set_int_member(state,"expires_at",g_get_real_time()/G_USEC_PER_SEC+60);
    g_assert_true(access_can(&app,"vault.create"));g_assert_true(access_can(&app,"vault.list"));g_assert_false(access_can(&app,"access.grant"));g_assert_false(access_system(&app));
    json_object_set_string_member(state,"scope","system");g_assert_true(access_system(&app));
    json_object_set_int_member(state,"expires_at",g_get_real_time()/G_USEC_PER_SEC-1);
    g_assert_true(access_expired(&app));g_assert_false(access_authorized(&app));g_assert_false(access_can(&app,"vault.create"));
    g_assert_false(access_can(&app,"vault.list"));g_assert_true(access_can(&app,"access.unlock"));json_object_unref(state);
}

static void test_access_startup_prompt_policy(void)
{
    App app={0};JsonObject *state=json_object_new();app.access_state=state;
    json_object_set_boolean_member(state,"available",TRUE);json_object_set_boolean_member(state,"can_request_system",TRUE);
    g_assert_cmpstr(access_startup_scope(&app),==,"app");
    app.access_background_launch=TRUE;g_assert_null(access_startup_scope(&app));
    json_object_set_boolean_member(state,"delegated_personal",TRUE);g_assert_null(access_startup_scope(&app));
    app.access_background_launch=FALSE;g_assert_cmpstr(access_startup_scope(&app),==,"app");
    app.access_startup_attempted=TRUE;g_assert_null(access_startup_scope(&app));
    app.access_background_launch=FALSE;g_assert_null(access_startup_scope(&app));
    app.access_startup_attempted=FALSE;json_object_set_boolean_member(state,"authorized",TRUE);g_assert_null(access_startup_scope(&app));
    json_object_set_boolean_member(state,"authorized",FALSE);json_object_set_boolean_member(state,"available",FALSE);g_assert_null(access_startup_scope(&app));json_object_unref(state);
}

static void test_access_error_guidance(void)
{
    const char *expired=access_error_message("io.vdm.OctoVault1.AuthorizationExpired");
    const char *required=access_error_message("io.vdm.OctoVault1.AuthorizationRequired");
    g_assert_nonnull(strstr(expired,"expired"));g_assert_nonnull(strstr(required,"required"));
    g_assert_nonnull(strstr(access_error_message("AUTH_CANCELLED"),"cancelled"));
    g_assert_nonnull(strstr(access_error_message("AUTH_DENIED"),"denied"));
    g_assert_nonnull(strstr(access_error_message("AUTH_AGENT_UNAVAILABLE"),"agent"));
    g_assert_nonnull(strstr(access_error_message("AUTH_SERVICE_UNAVAILABLE"),"service"));
    g_assert_nonnull(strstr(access_error_message("AUTH_SESSION_UNAVAILABLE"),"session"));
    App app={0};app.access_state=json_object_new();json_object_set_string_member(app.access_state,"reason","This desktop session is locked.");
    g_assert_cmpstr(access_unavailable_reason(&app),==,"This desktop session is locked.");
    json_object_remove_member(app.access_state,"reason");g_assert_nonnull(strstr(access_unavailable_reason(&app),"local desktop session"));json_object_unref(app.access_state);
    g_assert_null(access_error_message("GPG_FAILURE"));
}

static void test_stale_access_status(void)
{
    App app={.access_generation=2,.access_status_pending=TRUE};
    app.access_state=json_object_new();json_object_set_boolean_member(app.access_state,"authorized",TRUE);
    json_object_set_string_member(app.access_state,"scope","system");
    JsonObject *old=json_object_new();json_object_set_boolean_member(old,"authorized",FALSE);
    JsonNode *payload=json_node_new(JSON_NODE_OBJECT);json_node_take_object(payload,old);
    Operation status={.app=&app,.op="access.status",.access_generation=1};
    g_assert_true(access_handle_result(&status,payload,NULL,NULL));g_assert_true(app.access_status_pending);
    g_assert_true(access_authorized(&app));g_assert_cmpstr(str(app.access_state,"scope"),==,"system");
    json_node_free(payload);json_object_unref(app.access_state);
}

static void test_access_resource_scope(void)
{
    App app={0};app.access_state=json_object_new();json_object_set_boolean_member(app.access_state,"authorized",TRUE);
    json_object_set_string_member(app.access_state,"scope","personal");
    JsonObject *legacy=json_object_new();json_object_set_string_member(legacy,"id","legacy-vault");
    g_assert_true(access_record_requires_system(&app,"vault.open",legacy));
    g_assert_false(access_record_requires_system(&app,"vault.get",legacy));
    json_object_set_string_member(legacy,"execution_scope","personal");
    g_assert_false(access_record_requires_system(&app,"vault.open",legacy));
    JsonArray *vaults=json_array_new();json_array_add_object_element(vaults,json_object_ref(legacy));
    app.collections[0]=json_node_new(JSON_NODE_ARRAY);json_node_take_array(app.collections[0],vaults);
    JsonObject *reference=json_object_new();json_object_set_string_member(reference,"id","legacy-vault");
    g_assert_false(access_record_requires_system(&app,"vault.open",reference));
    json_object_set_string_member(app.access_state,"scope","system");json_object_remove_member(legacy,"execution_scope");
    g_assert_false(access_record_requires_system(&app,"vault.open",legacy));
    json_node_free(app.collections[0]);json_object_unref(reference);json_object_unref(legacy);json_object_unref(app.access_state);
}

static void test_advanced_defaults_and_preservation(void)
{
    Form form={0};form.original=json_object_new();
    const Spec*plan=specifications("backup.save");
    const Spec*retention=find_spec(plan,"retention.keep_daily");
    JsonNode*value=hidden_advanced_value(&form,retention);
    g_assert_cmpint(json_node_get_int(value),==,0);json_node_free(value);
    JsonObject*saved_retention=json_object_new();json_object_set_int_member(saved_retention,"keep_daily",31);json_object_set_object_member(form.original,"retention",saved_retention);
    value=hidden_advanced_value(&form,retention);g_assert_cmpint(json_node_get_int(value),==,31);json_node_free(value);
    json_object_set_string_member(form.original,"path","octovault-existing-storage");
    value=hidden_advanced_value(&form,find_spec(specifications("repository.create"),"path"));
    g_assert_cmpstr(json_node_get_string(value),==,"octovault-existing-storage");json_node_free(value);
    json_object_set_string_member(form.original,"password","never-restore-this-secret");
    value=hidden_advanced_value(&form,find_spec(specifications("repository.password"),"password"));
    g_assert_cmpstr(json_node_get_string(value),==,"");json_node_free(value);
    value=field_default(find_spec(specifications("vault.create"),"close_on"));
    g_assert_true(string_array_has(value,"shutdown"));g_assert_false(string_array_has(value,"sleep"));json_node_free(value);
    value=field_default(find_spec(specifications("destination.save"),"port"));
    g_assert_cmpint(json_node_get_int(value),==,22);json_node_free(value);
    g_assert_false(advanced_field("backup.save","calendar"));
    g_assert_false(advanced_field("backup.save","drive_uuid"));
    g_assert_false(advanced_field("backup.save","vault_id"));
    g_assert_false(advanced_field("destination.save","host_fingerprint"));
    g_assert_false(advanced_field("destination.save","ssh_private_key"));
    json_object_unref(form.original);
}

static void test_destination_guidance(void)
{
    JsonObject*params=json_object_new(),*original=json_object_new();
    json_object_set_string_member(params,"type","local");
    g_assert_nonnull(destination_setup_error(params,original));
    json_object_set_string_member(params,"path",g_get_tmp_dir());
    g_assert_null(destination_setup_error(params,original));
    json_object_set_string_member(params,"type","s3");
    json_object_set_string_member(params,"endpoint","https://storage.example.test");
    json_object_set_string_member(params,"bucket","my-backups");
    g_assert_nonnull(destination_setup_error(params,original));
    json_object_set_string_member(params,"access_key","test-only-id");
    json_object_set_string_member(params,"secret_key","test-only-secret");
    g_assert_null(destination_setup_error(params,original));
    json_object_set_string_member(params,"type","sftp");
    json_object_set_string_member(params,"host","example.test");
    json_object_set_string_member(params,"user","backup");
    g_assert_nonnull(destination_setup_error(params,original));
    json_object_set_string_member(params,"host_fingerprint","SHA256:test-only");
    g_assert_nonnull(destination_setup_error(params,original));
    json_object_set_string_member(params,"ssh_private_key","test-only-private-key");
    g_assert_null(destination_setup_error(params,original));
    json_object_unref(params);json_object_unref(original);
}

static void test_migration_recovery_contract(void)
{
    const Spec*recover=specifications("migration.recover");g_assert_null(find_spec(recover,"migration_id"));g_assert_null(find_spec(recover,"action"));g_assert_nonnull(find_spec(recover,"password"));g_assert_true(advanced_field("migration.add","relative"));
    JsonObject*migration=json_object_new();
    json_object_set_string_member(migration,"vault_id","vault-example");
    json_object_set_string_member(migration,"migration_id","protection-example");
    json_object_set_string_member(migration,"id","wrong-legacy-field");
    json_object_set_string_member(migration,"source","/home/person/Documents");
    JsonObject*protection=migration_form_parameters(NULL,"vault-example",migration,NULL);
    g_assert_cmpstr(str(protection,"id"),==,"vault-example");g_assert_cmpstr(str(protection,"source"),==,"/home/person/Documents");g_assert_false(json_object_has_member(protection,"migration_id"));g_assert_false(json_object_has_member(protection,"action"));json_object_unref(protection);
    const char*actions[]={"resume","rollback"};
    for(guint i=0;i<G_N_ELEMENTS(actions);i++){
        JsonObject*params=migration_form_parameters(NULL,"vault-example",migration,actions[i]);
        g_assert_cmpstr(str(params,"id"),==,"vault-example");
        g_assert_cmpstr(str(params,"migration_id"),==,"protection-example");
        g_assert_cmpstr(str(params,"action"),==,actions[i]);
        json_object_unref(params);
    }
    g_assert_true(migration_can_restore("prepared"));
    g_assert_true(migration_can_restore("staged"));
    g_assert_false(migration_can_restore("copied"));
    g_assert_false(migration_can_restore("mapped"));
    g_assert_false(migration_can_restore("reopened"));
    g_assert_false(migration_can_restore("complete"));
    json_object_unref(migration);
}

static void test_protected_location_browsing(void)
{
    GError*error=NULL;char*base=g_dir_make_tmp("octovault-ui-browse-XXXXXX",&error);g_assert_no_error(error);
    char*container=g_build_filename(base,"vault",NULL),*documents=g_build_filename(base,"Documents",NULL),*file=g_build_filename(documents,"notes.txt",NULL);
    g_assert_cmpint(g_mkdir(container,0700),==,0);g_assert_cmpint(g_mkdir(documents,0700),==,0);g_assert_true(g_file_set_contents(file,"test",-1,&error));g_assert_no_error(error);
    JsonObject*record=json_object_new();json_object_set_string_member(record,"status","open");json_object_set_string_member(record,"mountpoint",container);json_object_set_null_member(record,"protected_locations");
    char*path=vault_browse_path(record);g_assert_cmpstr(path,==,container);g_free(path);g_assert_cmpstr(vault_browse_label(record),==,"Open vault folder");
    JsonArray*locations=json_array_new();json_object_set_array_member(record,"protected_locations",locations);
    path=vault_browse_path(record);g_assert_cmpstr(path,==,container);g_free(path);g_assert_cmpstr(vault_browse_label(record),==,"Open vault folder");
    json_object_set_boolean_member(record,"has_contents",TRUE);
    path=vault_browse_path(record);g_assert_cmpstr(path,==,container);g_free(path);
    g_assert_cmpstr(vault_browse_label(record),==,"Browse files");
    json_object_set_null_member(record,"has_contents");
    JsonObject*location=json_object_new();json_object_set_string_member(location,"source",documents);json_object_set_boolean_member(location,"active",TRUE);json_array_add_object_element(locations,location);
    path=vault_browse_path(record);g_assert_cmpstr(path,==,documents);g_free(path);g_assert_cmpstr(vault_browse_label(record),==,"Browse files");
    json_object_set_string_member(location,"source",file);path=vault_browse_path(record);g_assert_cmpstr(path,==,documents);g_free(path);
    json_object_set_boolean_member(location,"active",FALSE);path=vault_browse_path(record);g_assert_cmpstr(path,==,container);g_free(path);g_assert_cmpstr(vault_browse_label(record),==,"Open vault folder");
    json_object_set_boolean_member(location,"active",TRUE);json_object_set_string_member(location,"source","/nonexistent/octovault-location");path=vault_browse_path(record);g_assert_cmpstr(path,==,container);g_free(path);
    json_object_set_string_member(location,"source",documents);json_array_add_object_element(locations,json_object_ref(location));path=vault_browse_path(record);g_assert_cmpstr(path,==,container);g_free(path);
    json_array_remove_element(locations,1);json_object_set_string_member(record,"status","closed");path=vault_browse_path(record);g_assert_cmpstr(path,==,container);g_free(path);
    json_object_unref(record);g_assert_cmpint(g_unlink(file),==,0);g_assert_cmpint(g_rmdir(documents),==,0);g_assert_cmpint(g_rmdir(container),==,0);g_assert_cmpint(g_rmdir(base),==,0);g_free(file);g_free(documents);g_free(container);g_free(base);
}

static void wait_for_vault_change(App *app)
{
    gint64 deadline=g_get_monotonic_time()+3*G_TIME_SPAN_SECOND;
    while(!app->vault_monitor_refresh&&g_get_monotonic_time()<deadline){
        g_main_context_iteration(NULL,FALSE);
        g_usleep(1000);
    }
    g_assert_cmpuint(app->vault_monitor_refresh,!=,0);
    g_clear_handle_id(&app->vault_monitor_refresh,g_source_remove);
}

static void test_live_vault_monitor(void)
{
    App app={0};app.access_state=json_object_new();json_object_set_boolean_member(app.access_state,"authorized",TRUE);
    GError *error=NULL;
    char *path=g_dir_make_tmp("octovault-monitor-XXXXXX",&error);
    g_assert_no_error(error);
    JsonObject *record=json_object_new();
    json_object_set_string_member(record,"status","open");
    json_object_set_string_member(record,"mountpoint",path);
    JsonArray *records=json_array_new();
    json_array_add_object_element(records,record);
    watch_open_vaults(&app,records);
    GFileMonitor *watch=g_hash_table_lookup(app.vault_monitors,path);
    g_assert_nonnull(watch);
    /* Discard the initial recheck. The next request must come from the file change. */
    g_clear_handle_id(&app.vault_monitor_refresh,g_source_remove);
    watch_open_vaults(&app,records);
    g_assert_true(watch==g_hash_table_lookup(app.vault_monitors,path));
    g_assert_cmpuint(app.vault_monitor_refresh,==,0);
    char *file=g_build_filename(path,"bind-hooks",NULL);
    g_assert_true(g_file_set_contents(file,"Documents Documents\n",-1,&error));
    g_assert_no_error(error);
    wait_for_vault_change(&app);
    json_object_set_string_member(record,"status","unknown");
    json_object_set_string_member(record,"status_reason","operation_in_progress");
    watch_open_vaults(&app,records);
    g_assert_true(watch==g_hash_table_lookup(app.vault_monitors,path));
    g_assert_cmpuint(app.vault_monitor_refresh,!=,0);
    g_clear_handle_id(&app.vault_monitor_refresh,g_source_remove);
    json_object_remove_member(record,"status_reason");
    json_object_set_string_member(record,"status","closed");
    watch_open_vaults(&app,records);
    g_assert_cmpuint(g_hash_table_size(app.vault_monitors),==,0);
    g_hash_table_unref(app.vault_monitors);
    json_array_unref(records);
    g_assert_cmpint(g_unlink(file),==,0);
    g_assert_cmpint(g_rmdir(path),==,0);
    g_free(file);g_free(path);
    json_object_unref(app.access_state);
}

static void test_managed_script_monitor(void)
{
    App app={0};app.access_state=json_object_new();json_object_set_boolean_member(app.access_state,"authorized",TRUE);GError *error=NULL;
    char *path=g_dir_make_tmp("octovault-scripts-monitor-XXXXXX",&error);
    g_assert_no_error(error);
    char *parent=g_build_filename(path,".octovault",NULL);
    char *directory=g_build_filename(parent,"scripts.abcdefghij",NULL);
    char *file=g_build_filename(directory,"open",NULL);
    g_assert_cmpint(g_mkdir_with_parents(directory,0700),==,0);
    g_assert_true(g_file_set_contents(file,"#!/bin/sh\n",-1,&error));
    g_assert_no_error(error);
    JsonObject *record=json_object_new();
    json_object_set_string_member(record,"status","open");
    json_object_set_string_member(record,"mountpoint",path);
    json_object_set_string_member(record,"native_script_folder","scripts.abcdefghij");
    JsonArray *records=json_array_new();
    json_array_add_object_element(records,record);
    watch_open_vaults(&app,records);
    g_assert_cmpuint(g_hash_table_size(app.vault_monitors),==,3);
    g_clear_handle_id(&app.vault_monitor_refresh,g_source_remove);
    g_assert_cmpint(g_chmod(file,0700),==,0);
    wait_for_vault_change(&app);
    g_hash_table_unref(app.vault_monitors);
    json_array_unref(records);
    g_assert_cmpint(g_unlink(file),==,0);
    g_assert_cmpint(g_rmdir(directory),==,0);
    g_assert_cmpint(g_rmdir(parent),==,0);
    g_assert_cmpint(g_rmdir(path),==,0);
    g_free(file);g_free(directory);g_free(parent);g_free(path);
    json_object_unref(app.access_state);
}

static void test_fido_and_shared_key_contract(void)
{
    JsonObject *a=json_object_new(),*b=json_object_new();json_object_set_string_member(a,"key_file","/home/person/a.key");json_object_set_string_member(b,"key_file","/home/person/a.key");json_object_set_string_member(a,"auth","key");json_object_set_string_member(b,"auth","key");g_assert_true(same_vault_key(a,b));
    json_object_set_string_member(b,"auth","gpg");g_assert_false(same_vault_key(a,b));json_object_set_string_member(b,"auth","key");json_object_set_string_member(b,"key_file","/home/person/b.key");g_assert_false(same_vault_key(a,b));
    g_assert_false(has_fido(a));json_object_set_object_member(a,"fido2",json_object_new());g_assert_true(has_fido(a));
    const Spec *spec=specifications("ui.fido-enroll");g_assert_true(find_spec(spec,"password")->required);g_assert_true(find_spec(spec,"_fido_pin")->required);
    g_assert_nonnull(strstr(fido_error_message("pin_invalid"),"incorrect"));g_assert_nonnull(strstr(fido_error_message("wrong_key"),"registered"));
    App app={0};app.shared_password=g_strdup("test-only-secret");app.shared_key=g_strdup("/home/person/a.key");app.shared_vaults=g_hash_table_new_full(g_str_hash,g_str_equal,g_free,NULL);g_hash_table_add(app.shared_vaults,g_strdup("test-only-id"));clear_shared_unlock(&app);g_assert_null(app.shared_password);g_assert_null(app.shared_key);g_assert_null(app.shared_vaults);
    json_object_unref(a);json_object_unref(b);
}
static GtkListBox *restore_test_list(GtkWidget *widget)
{
    if (GTK_IS_LIST_BOX(widget)) return GTK_LIST_BOX(widget);
    for (GtkWidget *child = gtk_widget_get_first_child(widget); child; child = gtk_widget_get_next_sibling(child)) {
        GtkListBox *list = restore_test_list(child);
        if (list) return list;
    }
    return NULL;
}

static void test_native_snapshot_item_restore(void)
{
    if (!g_getenv("OCTOVAULT_NATIVE_AUTH_TEST")) {
        g_test_skip("Run under Xvfb for the native snapshot restore form.");
        return;
    }
    if (!g_test_subprocess()) {
        g_test_trap_subprocess(NULL, 20 * G_USEC_PER_SEC, 0);
        g_test_trap_assert_passed();
        return;
    }
    gtk_init(); adw_init();
    App app = {0};
    app.window = GTK_WINDOW(gtk_window_new());
    g_autoptr(JsonNode) grant = parse_json("{\"authorized\":true,\"scope\":\"system\",\"capabilities\":[\"repository.restore\"]}", NULL);
    access_apply(&app, json_node_get_object(grant));
    const char *id = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
    const char *paths[] = {"/old home/quote[1]*?.txt\n", "/old home/report[2]"};
    g_autoptr(JsonNode) listing = parse_json(
        "[{\"struct_type\":\"snapshot\",\"id\":\"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef\"},"
        "{\"type\":\"file\",\"path\":\"/old home/quote[1]*?.txt\\n\"},"
        "{\"type\":\"dir\",\"path\":\"/old home/report[2]\"}]", NULL);
    const char *repository = "repository-id", *target = "/tmp/restore";
    const char *fixture = g_getenv("OCTOVAULT_RESTORE_FIXTURE");
    const char *request = g_getenv("OCTOVAULT_RESTORE_REQUEST");
    guint path_count = G_N_ELEMENTS(paths);
    g_autoptr(JsonNode) external = NULL;
    if (fixture || request) {
        g_assert_nonnull(fixture); g_assert_nonnull(request);
        g_autofree char *contents = NULL;
        g_assert_true(g_file_get_contents(fixture, &contents, NULL, NULL));
        external = parse_json(contents, NULL);
        g_assert_nonnull(external); g_assert_true(JSON_NODE_HOLDS_OBJECT(external));
        JsonObject *input = json_node_get_object(external);
        repository = str(input, "repository"); id = str(input, "snapshot");
        target = str(input, "target"); paths[0] = str(input, "path"); path_count = 1;
        g_assert_true(*repository && *target && *paths[0] && *id);
        json_node_free(listing); listing = json_node_copy(json_object_get_member(input, "files"));
        g_assert_true(JSON_NODE_HOLDS_ARRAY(listing));
    }
    files_window(&app, repository, "latest", listing);
    GListModel *windows = gtk_window_get_toplevels();
    g_autoptr(GtkWindow) browser = g_list_model_get_item(windows, g_list_model_get_n_items(windows) - 1);
    GtkListBox *list = restore_test_list(GTK_WIDGET(browser));
    g_assert_nonnull(list);
    for (guint i = 0; i < path_count; i++) {
        GtkListBoxRow *row = NULL;
        for (gint j = 0; (row = gtk_list_box_get_row_at_index(list, j)) != NULL; j++)
            if (!g_strcmp0(g_object_get_data(G_OBJECT(row), "path"), paths[i])) break;
        g_assert_nonnull(row);
        GtkWidget *restore = gtk_widget_get_last_child(gtk_list_box_row_get_child(row));
        g_assert_cmpstr(gtk_button_get_label(GTK_BUTTON(restore)), ==, "Restore…");
        g_signal_emit_by_name(restore, "clicked");
        g_autoptr(GtkWindow) window = g_list_model_get_item(windows, g_list_model_get_n_items(windows) - 1);
        Form *form = g_object_get_data(G_OBJECT(window), "form");
        g_assert_nonnull(form);
        g_assert_null(find_field(form, "snapshot")); g_assert_null(find_field(form, "include"));
        gtk_editable_set_text(GTK_EDITABLE(find_field(form, "target")->widget), target);
        gboolean accepted = FALSE;
        g_autoptr(JsonObject) params = form_parameters(form, &accepted);
        g_assert_true(accepted);
        g_assert_cmpstr(str(params, "id"), ==, repository);
        g_assert_cmpstr(str(params, "snapshot"), ==, id);
        g_assert_cmpstr(str(params, "literal_path"), ==, paths[i]);
        g_assert_false(json_object_has_member(params, "include"));
        g_assert_cmpstr(str(params, "target"), ==, target);
        g_assert_cmpstr(str(params, "overwrite"), ==, "never");
        if (request) {
            g_autoptr(JsonNode) captured = json_node_new(JSON_NODE_OBJECT);
            json_node_set_object(captured, params);
            g_autofree char *serialized = json_to_string(captured, FALSE);
            g_assert_true(g_file_set_contents(request, serialized, -1, NULL));
        }
        gtk_window_destroy(window);
    }
    gtk_window_destroy(browser);

    g_autoptr(JsonObject) record = json_object_new();
    json_object_set_string_member(record, "id", "repository-id");
    open_form(&app, "repository.restore", "Restore snapshot", record);
    g_autoptr(GtkWindow) window = g_list_model_get_item(windows, g_list_model_get_n_items(windows) - 1);
    Form *general = g_object_get_data(G_OBJECT(window), "form");
    g_assert_nonnull(general);
    gtk_editable_set_text(GTK_EDITABLE(find_field(general, "target")->widget), "/tmp/restore");
    gboolean accepted = FALSE;
    g_autoptr(JsonObject) whole = form_parameters(general, &accepted);
    g_assert_true(accepted); g_assert_false(json_object_has_member(whole, "literal_path"));
    g_assert_cmpuint(json_array_get_length(json_object_get_array_member(whole, "include")), ==, 0);
    gtk_check_button_set_active(general->advanced, TRUE);
    GtkTextView *include = GTK_TEXT_VIEW(find_field(general, "include")->widget);
    gtk_text_buffer_set_text(gtk_text_view_get_buffer(include), "*.pdf\n/old home/report[12]", -1);
    g_autoptr(JsonObject) filtered = form_parameters(general, &accepted);
    g_assert_true(accepted); g_assert_false(json_object_has_member(filtered, "literal_path"));
    JsonArray *patterns = json_object_get_array_member(filtered, "include");
    g_assert_cmpuint(json_array_get_length(patterns), ==, 2);
    g_assert_cmpstr(json_array_get_string_element(patterns, 0), ==, "*.pdf");
    g_assert_cmpstr(json_array_get_string_element(patterns, 1), ==, "/old home/report[12]");
    gtk_window_destroy(window); gtk_window_destroy(app.window); json_object_unref(app.access_state);
}

static void test_native_dashboard_lock(void)
{
    if (!g_getenv("OCTOVAULT_NATIVE_AUTH_TEST")) {
        g_test_skip("Run under Xvfb for the native application lock test.");
        return;
    }
    if (!g_test_subprocess()) {
        g_test_trap_subprocess(NULL, 20 * G_USEC_PER_SEC, 0);
        g_test_trap_assert_passed();
        return;
    }
    gtk_init();
    adw_init();
    App app = { 0 };
    app.application = adw_application_new("io.vdm.OctoVault.Test", G_APPLICATION_NON_UNIQUE);
    app.preview_instance = TRUE; /* Avoid desktop notifications from this fixture. */
    app.page = g_strdup("Dashboard");
    app.pending_unlocks = g_queue_new();
    app.activity = g_ptr_array_new_with_free_func(g_free);
    g_autoptr(GError) error = NULL;
    g_assert_true(g_application_register(G_APPLICATION(app.application), NULL, &error));
    g_assert_no_error(error);
    activate(G_APPLICATION(app.application), &app);
    g_assert_cmpstr(gtk_stack_get_visible_child_name(app.pages), ==, "locked");
    for (guint i = 0; i < G_N_ELEMENTS(app.collections); i++) {
        g_assert_null(app.collections[i]);
        g_assert_false(app.collection_pending[i]);
    }
    g_autoptr(JsonNode) grant = parse_json("{\"authorized\":true,\"scope\":\"personal\",\"available\":true,\"capabilities\":[\"vault.list\",\"vault.get\"]}", NULL);
    access_apply(&app, json_node_get_object(grant));
    g_assert_cmpstr(gtk_stack_get_visible_child_name(app.pages), ==, "dashboard");
    guint generation = app.content_generation;
    app.collections[0] = parse_json("[{\"id\":\"test-vault\",\"name\":\"Private location\"}]", NULL);
    app.shared_password = g_strdup("test-only-passphrase");
    g_ptr_array_add(app.activity, g_strdup("test-only-file-name"));
    GtkWindow *detail = GTK_WINDOW(gtk_window_new());
    gtk_window_set_transient_for(detail, app.window);
    gtk_window_present(detail);
    access_revoked(&app);
    g_assert_cmpstr(gtk_stack_get_visible_child_name(app.pages), ==, "locked");
    g_assert_cmpuint(app.content_generation, >, generation);
    g_assert_null(app.shared_password);
    g_assert_null(app.vault_monitors);
    g_assert_cmpuint(app.activity->len, ==, 0);
    g_assert_cmpuint(g_list_model_get_n_items(gtk_window_get_toplevels()), ==, 1);
    for (guint i = 0; i < G_N_ELEMENTS(app.collections); i++) {
        g_assert_null(app.collections[i]);
        g_assert_false(app.collection_pending[i]);
    }
    /* A completed inventory request from before the lock cannot refill it. */
    Operation *late = g_new0(Operation, 1);
    late->app = &app;
    late->op = g_strdup("vault.list");
    late->collection = 0;
    late->background = TRUE;
    late->content_generation = generation;
    GTask *task = g_task_new(NULL, NULL, NULL, NULL);
    g_task_return_pointer(task, parse_json("{\"ok\":true,\"data\":[{\"id\":\"test-vault\"}]}", NULL), (GDestroyNotify)json_node_free);
    operation_done(NULL, G_ASYNC_RESULT(task), late);
    g_object_unref(task);
    g_assert_null(app.collections[0]);
    g_assert_cmpstr(gtk_stack_get_visible_child_name(app.pages), ==, "locked");
}

static void test_old_job_does_not_revoke_new_lease(void)
{
    App app={.access_generation=2};app.pending_unlocks=g_queue_new();app.activity=g_ptr_array_new_with_free_func(g_free);
    app.access_state=json_object_new();json_object_set_boolean_member(app.access_state,"authorized",TRUE);
    json_object_set_string_member(app.access_state,"scope","system");
    /* Replay a delayed service failure for a job submitted before the grant. */
    Operation *old=g_new0(Operation,1);old->app=&app;old->op=g_strdup("destination.list");
    old->access_generation=1;old->background=TRUE;old->collection=1;
    GTask *task=g_task_new(NULL,NULL,NULL,NULL);
    g_task_return_pointer(task,parse_json("{\"ok\":false,\"error\":{\"code\":\"AUTH_EXPIRED\",\"message\":\"Expired\"}}",NULL),(GDestroyNotify)json_node_free);
    operation_done(NULL,G_ASYNC_RESULT(task),old);g_object_unref(task);
    g_assert_true(access_system(&app));g_assert_cmpuint(app.access_generation,==,2);
    while(g_main_context_iteration(NULL,FALSE)){}
    g_queue_free(app.pending_unlocks);g_ptr_array_unref(app.activity);json_object_unref(app.access_state);
}

static void test_inventory_failure_preserves_records(void)
{
    App app={0};GError *error=NULL;
    for(guint i=0;i<G_N_ELEMENTS(app.collections);i++)g_assert_cmpint(collection_count(&app,i),==,-1);
    g_assert_true(collection_refresh_begin(&app,0));
    char *summary=collection_summary(&app,0);
    g_assert_cmpstr(summary,==,"vaults: loading…");g_free(summary);
    g_set_error_literal(&error,G_IO_ERROR,G_IO_ERROR_BUSY,"The job limit was reached.");
    collection_refresh_complete(&app,0,NULL,&error);
    g_assert_cmpint(collection_count(&app,0),==,-1);
    g_assert_nonnull(strstr(collection_notice(&app,0),"contents are unknown"));
    summary=collection_summary(&app,0);
    g_assert_cmpstr(summary,==,"vaults: unavailable");g_free(summary);g_clear_error(&error);

    g_assert_true(collection_refresh_begin(&app,0));
    JsonNode *payload=parse_json("[{\"id\":\"saved-vault\",\"name\":\"Documents\"}]",&error);
    g_assert_no_error(error);collection_refresh_complete(&app,0,payload,&error);json_node_free(payload);
    g_assert_no_error(error);g_assert_cmpint(collection_count(&app,0),==,1);
    g_assert_null(collection_notice(&app,0));
    JsonNode *saved=app.collections[0];
    g_assert_true(collection_refresh_begin(&app,0));
    g_set_error_literal(&error,G_IO_ERROR,G_IO_ERROR_TIMED_OUT,"The request timed out.");
    collection_refresh_complete(&app,0,NULL,&error);
    g_assert_true(app.collections[0]==saved);g_assert_cmpint(collection_count(&app,0),==,1);
    summary=collection_summary(&app,0);
    g_assert_cmpstr(summary,==,"1 vaults (last known)");g_free(summary);
    g_assert_nonnull(strstr(collection_notice(&app,0),"last loaded records"));g_clear_error(&error);

    /* A successful reply with a missing or malformed list cannot erase inventory. */
    g_assert_true(collection_refresh_begin(&app,0));
    payload=parse_json("{}",&error);g_assert_no_error(error);
    collection_refresh_complete(&app,0,payload,&error);json_node_free(payload);
    g_assert_error(error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA);
    g_assert_true(app.collections[0]==saved);g_clear_error(&error);

    /* Only a successful, explicit empty list can report a confirmed zero. */
    g_assert_true(collection_refresh_begin(&app,0));
    payload=parse_json("[]",&error);g_assert_no_error(error);
    collection_refresh_complete(&app,0,payload,&error);json_node_free(payload);
    g_assert_no_error(error);g_assert_cmpint(collection_count(&app,0),==,0);
    g_assert_null(collection_notice(&app,0));
    summary=collection_summary(&app,0);g_assert_cmpstr(summary,==,"0 vaults");g_free(summary);
    json_node_free(app.collections[0]);
}

static void test_inventory_refresh_coalescing(void)
{
    App app={0};GError *error=NULL;
    g_assert_true(collection_refresh_begin(&app,2));
    for(guint i=0;i<20;i++)g_assert_false(collection_refresh_begin(&app,2));
    g_assert_true(app.collection_pending[2]);g_assert_true(app.collection_refresh_again[2]);
    g_assert_false(app.collection_pending[0]);g_assert_false(app.collection_refresh_again[0]);
    g_set_error_literal(&error,G_IO_ERROR,G_IO_ERROR_BUSY,"The job limit was reached.");
    collection_refresh_complete(&app,2,NULL,&error);
    g_assert_false(app.collection_pending[2]);g_assert_true(app.collection_failed[2]);
    char *summary=collection_summary(&app,2);
    g_assert_cmpstr(summary,==,"repositories: unavailable");g_free(summary);g_clear_error(&error);
    /* The completion callback consumes one follow-up, regardless of duplicate requests. */
    app.collection_refresh_again[2]=FALSE;
    g_assert_true(collection_refresh_begin(&app,2));
    g_assert_false(app.collection_failed[2]);g_assert_false(app.collection_refresh_again[2]);
    collection_refresh_complete(&app,2,NULL,&error);
    g_assert_error(error,G_IO_ERROR,G_IO_ERROR_INVALID_DATA);
    g_assert_false(app.collection_pending[2]);g_clear_error(&error);
}

static void test_unlock_during_manual_backup(void)
{
    Operation backup={.op="backup.run"},unlock={.op="vault.open"};
    App app={.backup=&backup};
    g_assert_true(foreground_available(&app,"access.unlock"));
    g_assert_true(foreground_available(&app,"vault.open"));
    g_assert_true(foreground_available(&app,"vault.close"));
    g_assert_true(foreground_available(&app,"access.lock"));
    g_assert_false(foreground_available(&app,"backup.run"));
    g_assert_false(foreground_available(&app,"vault.rename"));
    app.active=&unlock;
    g_assert_false(foreground_available(&app,"vault.open"));
    g_assert_false(foreground_available(&app,"access.unlock"));
    g_assert_true(foreground_available(&app,"vault.close"));
    app.priority_lock=json_object_new();
    g_assert_false(foreground_available(&app,"vault.open"));
    g_assert_false(foreground_available(&app,"vault.close"));
    json_object_unref(app.priority_lock);app.priority_lock=NULL;
    app.backup=NULL;
    g_assert_false(foreground_available(&app,"backup.run"));
    app.active=NULL;
    g_assert_true(foreground_available(&app,"backup.run"));
}

static void test_unknown_vault_status_keeps_registration(void)
{
    App app={0};app.smoke=TRUE;app.pending_unlocks=g_queue_new();GError *error=NULL;
    JsonNode *payload=parse_json("[{\"id\":\"saved-vault\",\"name\":\"Documents\",\"status\":\"unknown\",\"status_reason\":\"operation_in_progress\",\"usage\":null,\"protected_locations\":null}]",&error);
    g_assert_no_error(error);collection_refresh_complete(&app,0,payload,&error);json_node_free(payload);g_assert_no_error(error);
    g_assert_cmpint(collection_count(&app,0),==,1);g_assert_null(collection_notice(&app,0));
    JsonObject *record=registered_vault(&app,"saved-vault");g_assert_nonnull(record);g_assert_true(vault_status_unknown(record));g_assert_null(vault_protected_locations(record));
    g_assert_nonnull(strstr(vault_status_notice(record),"Vault status is being updated."));
    g_queue_push_tail(app.pending_unlocks,g_strdup("saved-vault"));
    g_assert_cmpint(drain_unlocks(&app),==,G_SOURCE_REMOVE);g_assert_cmpuint(g_queue_get_length(app.pending_unlocks),==,1);g_assert_false(app.automatic_prompt);
    json_object_set_string_member(record,"status","closed");g_assert_false(vault_status_unknown(record));g_assert_null(vault_status_notice(record));
    g_queue_free_full(app.pending_unlocks,g_free);json_node_free(app.collections[0]);
}

#include "test-application-security.c"

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/ui/application-security", test_application_security);
    g_test_add_func("/ui/unlock-during-manual-backup",test_unlock_during_manual_backup);
    g_test_add_func("/ui/inventory-failure-preserves-records",test_inventory_failure_preserves_records);
    g_test_add_func("/ui/inventory-refresh-coalescing",test_inventory_refresh_coalescing);
    g_test_add_func("/ui/unknown-vault-keeps-registration",test_unknown_vault_status_keeps_registration);
    g_test_add_func("/ui/fido-shared-key-contract",test_fido_and_shared_key_contract);
    g_test_add_func("/ui/native-snapshot-item-restore",test_native_snapshot_item_restore);
    g_test_add_func("/ui/native-dashboard-lock",test_native_dashboard_lock);
    g_test_add_func("/ui/old-job-preserves-new-lease",test_old_job_does_not_revoke_new_lease);
    g_test_add_func("/ui/protected-location-browsing",test_protected_location_browsing);
    g_test_add_func("/ui/live-vault-monitor",test_live_vault_monitor);
    g_test_add_func("/ui/managed-script-monitor",test_managed_script_monitor);
    g_test_add_func("/ui/migration-recovery-contract",test_migration_recovery_contract);
    g_test_add_func("/ui/request-round-trip", test_request_round_trip);
    g_test_add_func("/ui/nested-policies", test_nested_policies);
    g_test_add_func("/ui/restore-retention-contract", test_restore_and_retention_contract);
    g_test_add_func("/ui/readable-recovery", test_readable_recovery);
    g_test_add_func("/ui/openpgp-card-selection", test_openpgp_card_selection);
    g_test_add_func("/ui/usable-encryption-keys", test_usable_encryption_keys);
    g_test_add_func("/ui/vault-swap-policy", test_vault_swap_policy);
    g_test_add_func("/ui/native-secure-swap-confirmation",test_native_secure_swap_confirmation);
    g_test_add_func("/ui/guided-creation-fields", test_guided_creation_fields);
    g_test_add_func("/ui/guided-creation-validation", test_guided_creation_validation);
    g_test_add_func("/ui/decimal-size-serialization", test_decimal_size_serialization);
    g_test_add_func("/ui/token-authentication-contract", test_token_authentication_contract);
    g_test_add_func("/ui/safe-error-details", test_safe_error_details);
    g_test_add_func("/ui/access-capabilities-expiry", test_access_capabilities_and_expiry);
    g_test_add_func("/ui/access-startup-prompts", test_access_startup_prompt_policy);
    g_test_add_func("/ui/access-error-guidance", test_access_error_guidance);
    g_test_add_func("/ui/access-stale-status", test_stale_access_status);
    g_test_add_func("/ui/access-resource-scope", test_access_resource_scope);
    g_test_add_func("/ui/advanced-defaults-preservation", test_advanced_defaults_and_preservation);
    g_test_add_func("/ui/destination-guidance", test_destination_guidance);
    return g_test_run();
}
