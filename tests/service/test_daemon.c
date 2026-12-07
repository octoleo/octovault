/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include <glib.h>
#include <glib/gstdio.h>
static gchar *test_directory, *test_access_path, *test_passwd_path, *test_defs_path;
#define OV_ACCESS_PATH test_access_path
#define OV_ACCESS_PASSWD_PATH test_passwd_path
#define OV_ACCESS_LOGIN_DEFS_PATH test_defs_path
#define main octovault_daemon_entrypoint
#include "../../src/service/daemon.c"
#undef main

static void identity_overrides(void)
{
    const gchar *requests[] = {
        "{\"op\":\"vault.list\",\"params\":{\"uid\":0}}",
        "{\"op\":\"vault.list\",\"params\":{\"home\":\"/root\"}}",
        "{\"op\":\"vault.list\",\"params\":{\"executable\":\"/bin/sh\"}}",
        "{\"op\":\"vault.list\",\"params\":[]}",
        "{\"op\":\"vault.list;sh\",\"params\":{}}",
        "{\"op\":42,\"params\":{}}",
        "{\"op\":\"vault.close\",\"params\":{\"force\":\"true\"}}"
    };
    for (guint i = 0; i < G_N_ELEMENTS(requests); i++) {
        Pending pending = { .request = (gchar *)requests[i] };
        g_assert_false(parse_request(&pending)); g_free(pending.op);
    }
}

static void valid_request(void)
{
    Pending pending = { .request = "{\"op\":\"vault.open\",\"params\":{\"id\":\"mine\",\"password\":\"test-secret\"}}" };
    g_assert_true(parse_request(&pending)); g_assert_cmpstr(pending.op, ==, "vault.open"); g_free(pending.op);
    g_assert_false(config_read("repository.snapshots"));
    g_assert_false(config_read("repository.files"));
    g_assert_false(config_read("vault.search"));
    g_assert_true(config_read("repository.get"));
    g_assert_true(config_read("backup.history"));
    g_assert_false(config_read("repository.recovery"));
    g_assert_false(config_read("repository.restore"));
    g_assert_false(config_read("vault.open"));
    g_assert_true(config_read("vault.auth-check"));
    g_assert_true(config_read("diagnostic.list"));
    g_assert_true(config_read("diagnostic.get"));
    g_assert_false(config_read("diagnostic.delete"));
}

static void session_allowlist(void)
{
    const gchar *invalid[] = {
        "{\"op\":\"vault.auth-check\",\"params\":{},\"session\":[]}",
        "{\"op\":\"vault.auth-check\",\"params\":{},\"session\":{\"PATH\":\"/untrusted\"}}",
        "{\"op\":\"vault.auth-check\",\"params\":{},\"session\":{\"LD_PRELOAD\":\"/untrusted.so\"}}",
        "{\"op\":\"vault.auth-check\",\"params\":{},\"session\":{\"home\":\"/root\"}}",
        "{\"op\":\"vault.auth-check\",\"params\":{},\"session\":{\"display\":42}}",
        "{\"op\":\"vault.auth-check\",\"params\":{},\"session\":{\"display\":\"\"}}",
        "{\"op\":\"vault.auth-check\",\"params\":{},\"session\":{\"display\":\":1\\nother\"}}"
    };
    for (guint i = 0; i < G_N_ELEMENTS(invalid); i++) {
        Pending pending = { .request = (gchar *)invalid[i] };
        g_assert_false(parse_request(&pending)); g_free(pending.op);
    }
    Pending pending = { .request = "{\"op\":\"vault.auth-check\",\"params\":{\"require_token\":true},\"session\":{\"display\":\":1\",\"wayland_display\":\"wayland-0\",\"gpg_tty\":\"/dev/pts/3\",\"gnupg_home\":\"/home/person/.gnupg\"}}" };
    g_assert_true(parse_request(&pending));
    g_assert_cmpstr(pending.op, ==, "vault.auth-check");
    g_free(pending.op);
}

static void bounded_request(void)
{
    Pending pending = { .request = g_malloc0(OV_REQUEST_LIMIT + 2) };
    memset(pending.request, ' ', OV_REQUEST_LIMIT + 1);
    g_assert_false(parse_request(&pending)); g_free(pending.request);
}

static void reset_access(void)
{
    if (jobs) g_hash_table_destroy(jobs);
    jobs = g_hash_table_new_full(g_str_hash, g_str_equal, NULL, job_free);
    access_shutdown(); access_runtime_init();
    access_policy_revision = 1;
    g_unlink(test_access_path);
    g_assert_true(g_file_set_contents(test_passwd_path, "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n", -1, NULL));
    g_assert_true(g_file_set_contents(test_defs_path, "UID_MIN 1000\n", -1, NULL));
}
static Pending access_pending(const gchar *sender)
{
    if (!g_hash_table_contains(access_sender_revisions, sender))
        g_hash_table_insert(access_sender_revisions, g_strdup(sender), g_new0(guint64, 1));
    const gchar *path = "/org/freedesktop/login1/session/c1";
    if (!g_hash_table_contains(access_session_revisions, path))
        g_hash_table_insert(access_session_revisions, g_strdup(path), g_new0(guint64, 1));
    Pending p = { .sender = (gchar *)sender, .uid = 1000, .duration = 60,
        .op = "access.unlock", .request = "{\"params\":{\"scope\":\"personal\"}}",
        .session_path = (gchar *)path, .auth_session_path = (gchar *)path, .session_id = "c1", .session_active = TRUE,
        .policy_revision = access_policy_revision, .sender_revision = access_revision(access_sender_revisions, sender),
        .session_revision = access_revision(access_session_revisions, path) };
    return p;
}
static void grant_test_lease(Pending *p, const gchar *scope)
{
    g_autoptr(JsonObject) store = access_store_load(NULL);
    access_create_lease(p, scope, store);
}
static gboolean prepare_policy(void)
{
    if (geteuid() != 0) { g_test_skip("Root-owned access policy required for lease checks."); return FALSE; }
    JsonObject *store = access_store_empty(); GError *error = NULL;
    g_assert_true(access_store_change(store, "alice", TRUE, 0, &error));
    g_assert_true(access_store_save(store, &error)); g_assert_no_error(error); json_object_unref(store);
    return TRUE;
}
static Job *access_test_job(Pending *p, const gchar *op)
{
    AccessLease *lease = access_lease_for(p->sender, p->uid); g_assert_nonnull(lease);
    Job *j = g_new0(Job, 1); j->id = g_uuid_string_random(); j->op = g_strdup(op); j->uid = p->uid;
    j->sender = g_strdup(p->sender); j->session_path = g_strdup(p->session_path); j->scope = g_strdup(lease->scope);
    j->requires_session = TRUE; j->policy_revision = lease->policy_revision;
    j->sender_revision = lease->sender_revision; j->session_revision = lease->session_revision;
    j->display_user_path = g_strdup(lease->display_user_path); j->display_revision = lease->display_revision;
    g_hash_table_insert(jobs, j->id, j); return j;
}
static GVariant *session_properties(guint32 uid, gboolean active, gboolean locked, gboolean remote)
{
    GVariantBuilder b; g_variant_builder_init(&b, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&b, "{sv}", "User", g_variant_new("(uo)", uid, "/org/freedesktop/login1/user/_1000"));
    g_variant_builder_add(&b, "{sv}", "Id", g_variant_new_string("c1"));
    g_variant_builder_add(&b, "{sv}", "State", g_variant_new_string(active ? "active" : "closing"));
    g_variant_builder_add(&b, "{sv}", "Class", g_variant_new_string("user"));
    g_variant_builder_add(&b, "{sv}", "Active", g_variant_new_boolean(active));
    g_variant_builder_add(&b, "{sv}", "LockedHint", g_variant_new_boolean(locked));
    g_variant_builder_add(&b, "{sv}", "Remote", g_variant_new_boolean(remote));
    return g_variant_ref_sink(g_variant_builder_end(&b));
}
static void session_binding_and_safety_events(void)
{
    reset_access();
    Pending p = { .uid = 1000, .op = "access.unlock" };
    GVariant *props = session_properties(1000, TRUE, FALSE, FALSE);
    g_assert_true(access_session_properties(&p, props)); g_assert_false(p.session_remote); g_variant_unref(props);
    props = session_properties(1000, TRUE, FALSE, TRUE);
    g_assert_true(access_session_properties(&p, props)); g_assert_true(p.session_remote); g_variant_unref(props);
    props = session_properties(1001, TRUE, FALSE, FALSE);
    g_assert_false(access_session_properties(&p, props)); g_variant_unref(props);
    props = session_properties(1000, TRUE, TRUE, FALSE);
    g_assert_false(access_session_properties(&p, props));
    p.op = "event.session"; p.request = "{\"params\":{\"event\":\"screen-lock\"}}";
    g_assert_true(access_session_properties(&p, props));
    p.request = "{\"params\":{\"event\":\"screen-unlock\"}}";
    g_assert_false(access_session_properties(&p, props)); g_variant_unref(props);
    props = session_properties(1001, FALSE, TRUE, FALSE);
    p.request = "{\"params\":{\"event\":\"logout\"}}";
    g_assert_false(access_session_properties(&p, props)); g_variant_unref(props);
    g_free(p.session_id);
}
static void genuine_user_session_classes(void)
{
    reset_access();
    const gchar *classes[] = { "user", "user-early", "user-light", "manager", "manager-early", "background", "background-light", "greeter", "lock-screen", "unknown", NULL };
    for (guint i = 0; i < G_N_ELEMENTS(classes); i++) {
        Pending p = { .uid = 1000, .op = "access.unlock" };
        GVariant *base = session_properties(1000, TRUE, FALSE, FALSE);
        GVariantDict dictionary; g_variant_dict_init(&dictionary, base);
        if (classes[i]) g_variant_dict_insert(&dictionary, "Class", "s", classes[i]);
        else g_variant_dict_remove(&dictionary, "Class");
        GVariant *properties = g_variant_ref_sink(g_variant_dict_end(&dictionary));
        gboolean valid = access_session_properties(&p, properties);
        g_assert_cmpint(valid, ==, classes[i] != NULL);
        g_assert_cmpint(access_session_reusable(&p), ==, i < 3);
        g_variant_unref(properties); g_variant_unref(base); g_free(p.session_id);
    }
    Pending p = access_pending(":1.1");
    GVariantBuilder changed, invalidated;
    g_variant_builder_init(&changed, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&changed, "{sv}", "Class", g_variant_new_string("manager"));
    g_variant_builder_init(&invalidated, G_VARIANT_TYPE("as"));
    GVariant *signal = g_variant_ref_sink(g_variant_new("(s@a{sv}@as)", "org.freedesktop.login1.Session",
        g_variant_builder_end(&changed), g_variant_builder_end(&invalidated)));
    access_signal(NULL, NULL, p.session_path, "org.freedesktop.DBus.Properties", "PropertiesChanged", signal, NULL);
    g_variant_unref(signal); g_assert_false(access_pending_current(&p));
    p = access_pending(":1.1");
    g_variant_builder_init(&changed, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_init(&invalidated, G_VARIANT_TYPE("as"));
    g_variant_builder_add(&invalidated, "s", "Class");
    signal = g_variant_ref_sink(g_variant_new("(s@a{sv}@as)", "org.freedesktop.login1.Session",
        g_variant_builder_end(&changed), g_variant_builder_end(&invalidated)));
    access_signal(NULL, NULL, p.session_path, "org.freedesktop.DBus.Properties", "PropertiesChanged", signal, NULL);
    g_variant_unref(signal); g_assert_false(access_pending_current(&p));
}
static void user_manager_display_mapping(void)
{
    reset_access();
    Pending p = { .uid = 1000, .op = "access.unlock", .session_active = TRUE, .session_manager_class = TRUE };
    g_assert_true(access_can_resolve_display(&p));
    p.session_remote = TRUE; g_assert_false(access_can_resolve_display(&p));
    p.session_remote = FALSE; p.resolving_display = TRUE; g_assert_false(access_can_resolve_display(&p));
    p.resolving_display = FALSE; p.session_manager_class = FALSE; g_assert_false(access_can_resolve_display(&p));
    const gchar *path = "/org/freedesktop/login1/session/c1";
    for (guint i = 0; i < 3; i++) {
        GVariantBuilder builder; g_variant_builder_init(&builder, G_VARIANT_TYPE("a{sv}"));
        g_variant_builder_add(&builder, "{sv}", "UID", g_variant_new_uint32(i == 1 ? 1001 : 1000));
        g_variant_builder_add(&builder, "{sv}", "Display", g_variant_new("(so)", i == 2 ? "" : "c1", i == 2 ? "/" : path));
        GVariant *props = g_variant_ref_sink(g_variant_builder_end(&builder));
        gchar *session = NULL, *id = NULL;
        g_assert_cmpint(access_display_properties(&p, props, &session, &id), ==, i == 0);
        if (i == 0) { g_assert_cmpstr(session, ==, path); g_assert_cmpstr(id, ==, "c1"); }
        else { g_assert_null(session); g_assert_null(id); }
        g_free(session); g_free(id); g_variant_unref(props);
    }
    /* Resolving a display never relaxes checks on the actual target session. */
    p.resolving_display = TRUE;
    GVariant *props = session_properties(1000, TRUE, FALSE, FALSE);
    g_assert_true(access_session_properties(&p, props)); g_assert_true(access_session_reusable(&p)); g_variant_unref(props);
    props = session_properties(1000, TRUE, FALSE, TRUE);
    g_assert_true(access_session_properties(&p, props)); g_assert_false(access_session_reusable(&p)); g_variant_unref(props);
    props = session_properties(1000, TRUE, TRUE, FALSE);
    g_assert_false(access_session_properties(&p, props)); g_variant_unref(props);
    props = session_properties(1001, TRUE, FALSE, FALSE);
    g_assert_false(access_session_properties(&p, props)); g_variant_unref(props); g_free(p.session_id);
}
static void display_notifications(void)
{
    const gchar *user = "/org/freedesktop/login1/user/_1000";
    const gchar *snapshot = "{'UID': <uint32 1000>, 'Display': <('c1', objectpath '/org/freedesktop/login1/session/c1')>}";
    const struct { const gchar *changed; const gchar *invalidated; gboolean valid; } cases[] = {
        { snapshot, NULL, TRUE },
        { "{'UID': <uint32 1000>}", NULL, TRUE },
        { "{'Display': <('c1', objectpath '/org/freedesktop/login1/session/c1')>}", NULL, TRUE },
        { "{'Display': <('c2', objectpath '/org/freedesktop/login1/session/c1')>}", NULL, FALSE },
        { "{'Display': <('c1', objectpath '/org/freedesktop/login1/session/c2')>}", NULL, FALSE },
        { "{'Display': <('', objectpath '/')>}", NULL, FALSE },
        { "{'UID': <uint32 1001>}", NULL, FALSE },
        { "{'Display': <'invalid'>}", NULL, FALSE },
        { snapshot, "Display", FALSE },
        { "{}", "UID", FALSE }
    };
    g_autoptr(GVariant) verified = g_variant_parse(G_VARIANT_TYPE_VARDICT, snapshot, NULL, NULL, NULL);
    for (guint i = 0; i < G_N_ELEMENTS(cases); i++) {
        reset_access();
        Pending p = access_pending(":1.1"); p.display_user_path = (gchar *)user;
        g_hash_table_insert(access_session_revisions, g_strdup(user), g_new0(guint64, 1));
        access_remember_display(&p, verified);
        grant_test_lease(&p, "system"); p.sender_revision = access_revision(access_sender_revisions, p.sender);
        access_watch_request(&p);
        Job *job = g_new0(Job, 1);
        job->id = g_uuid_string_random(); job->display_user_path = g_strdup(user);
        g_hash_table_insert(jobs, job->id, job);
        GVariant *changed = g_variant_parse(G_VARIANT_TYPE_VARDICT, cases[i].changed, NULL, NULL, NULL);
        const gchar *invalidated[] = { cases[i].invalidated, NULL };
        g_autoptr(GVariant) signal = g_variant_ref_sink(g_variant_new("(s@a{sv}^as)",
            "org.freedesktop.login1.User", changed, invalidated));
        g_variant_unref(changed);
        access_signal(NULL, NULL, user, "org.freedesktop.DBus.Properties", "PropertiesChanged", signal, NULL);
        g_assert_cmpint(g_hash_table_contains(access_leases, p.sender), ==, cases[i].valid);
        g_assert_cmpint(!job->auth_invalidated, ==, cases[i].valid);
        g_assert_cmpint(access_pending_current(&p), ==, cases[i].valid);
        if (!cases[i].valid) {
            access_remember_display(&p, verified); /* A late GetAll cannot resurrect a stale identity. */
            g_assert_false(g_hash_table_contains(access_display_identities, user));
        }
        access_unwatch_request(&p);
    }
}
static void display_lease_revocation(void)
{
    reset_access(); if (!prepare_policy()) return;
    Pending p = access_pending(":1.1");
    const gchar *user = "/org/freedesktop/login1/user/_1000";
    p.display_user_path = (gchar *)user;
    g_hash_table_insert(access_session_revisions, g_strdup(user), g_new0(guint64, 1));
    grant_test_lease(&p, "personal"); Job *j = access_test_job(&p, "repository.recovery");
    g_assert_true(access_job_valid(j));
    /* A manager lease is revoked by the real desktop's lock. */
    access_revoke_session(p.session_path); g_assert_false(access_job_valid(j));
    p = access_pending(":1.1"); p.display_user_path = (gchar *)user;
    grant_test_lease(&p, "personal"); j = access_test_job(&p, "repository.recovery");
    GVariantBuilder changed, invalidated;
    g_variant_builder_init(&changed, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&changed, "{sv}", "Display", g_variant_new("(so)", "", "/"));
    g_variant_builder_init(&invalidated, G_VARIANT_TYPE("as"));
    GVariant *signal = g_variant_ref_sink(g_variant_new("(s@a{sv}@as)", "org.freedesktop.login1.User",
        g_variant_builder_end(&changed), g_variant_builder_end(&invalidated)));
    access_signal(NULL, NULL, user, "org.freedesktop.DBus.Properties", "PropertiesChanged", signal, NULL);
    g_variant_unref(signal);
    g_assert_null(access_lease_for(p.sender, p.uid)); g_assert_false(access_job_valid(j));
    g_assert_false(access_pending_current(&p));
    /* Neither a recreated display nor removal of the revision revives jobs. */
    g_hash_table_remove(access_session_revisions, user);
    g_hash_table_insert(access_session_revisions, g_strdup(user), g_new0(guint64, 1));
    p = access_pending(":1.1"); p.display_user_path = (gchar *)user;
    grant_test_lease(&p, "personal"); g_assert_false(access_job_valid(j));
}
static void pending_revocation(void)
{
    reset_access(); Pending p = access_pending(":1.1");
    g_assert_true(access_pending_current(&p));
    access_revoke_sender(p.sender); g_assert_false(access_pending_current(&p));
    p = access_pending(":1.1"); access_revoke_session(p.session_path); g_assert_false(access_pending_current(&p));
    p = access_pending(":1.1"); access_revoke_all(); g_assert_false(access_pending_current(&p));
}
static void pending_session_discovery(void)
{
    reset_access();
    const gchar *own = "/org/freedesktop/login1/session/c1";
    const gchar *other = "/org/freedesktop/login1/session/c2";
    const gchar *display = "/org/freedesktop/login1/user/_1000";
    Pending p = access_pending(":1.1");
    p.session_path = p.auth_session_path = NULL;
    access_watch_request(&p);
    access_revoke_session(other);
    p.auth_session_path = (gchar *)own;
    g_assert_true(access_pending_current(&p));
    p.auth_session_path = NULL;
    access_revoke_session(own);
    /* The same object path can be removed and recreated before discovery. */
    g_hash_table_remove(access_session_revisions, own);
    g_hash_table_insert(access_session_revisions, g_strdup(own), g_new0(guint64, 1));
    p.auth_session_path = (gchar *)own;
    g_assert_false(access_pending_current(&p));
    access_unwatch_request(&p);

    p = access_pending(":1.1"); access_watch_request(&p);
    access_revoke_session(display);
    g_hash_table_insert(access_session_revisions, g_strdup(display), g_new0(guint64, 1));
    p.display_user_path = (gchar *)display;
    g_assert_false(access_pending_current(&p));
    access_unwatch_request(&p);
}
static void stale_session_failure(void)
{
    reset_access();
    Pending status = access_pending(":1.1"); status.op = "access.status";
    Pending unlock = access_pending(status.sender);
    grant_test_lease(&unlock, "system");
    access_revoke_failed_sender(&status);
    g_assert_true(g_hash_table_contains(access_leases, status.sender));
    Pending current = access_pending(status.sender);
    access_revoke_failed_sender(&current);
    g_assert_false(g_hash_table_contains(access_leases, status.sender));
}
static void pending_bound_session(void)
{
    reset_access();
    Pending p = access_pending(":1.1"); access_watch_request(&p);
    p.auth_action = "io.vdm.octovault.session";
    p.caller_session_path = "/org/freedesktop/login1/session/manager";
    for (guint i = 0; i <= MAX_DISCOVERY_CHANGES; i++) {
        gchar *other = g_strdup_printf("/org/freedesktop/login1/session/s%u", i);
        access_revoke_session(other); g_free(other);
    }
    g_assert_null(p.discovery_changes);
    g_assert_true(access_pending_current(&p));
    access_revoke_session(p.caller_session_path);
    g_assert_false(access_pending_current(&p));
    access_unwatch_request(&p);

    p = access_pending(":1.1"); access_watch_request(&p);
    p.auth_action = "io.vdm.octovault.session";
    access_revoke_session(p.auth_session_path);
    g_hash_table_remove(access_session_revisions, p.auth_session_path);
    g_hash_table_insert(access_session_revisions, g_strdup(p.auth_session_path), g_new0(guint64, 1));
    g_assert_false(access_pending_current(&p));
    access_unwatch_request(&p);
}
static void lease_scope_and_expiry(void)
{
    reset_access(); if (!prepare_policy()) return;
    Pending p = access_pending(":1.1"); grant_test_lease(&p, "personal");
    AccessLease *lease = access_lease_for(p.sender, 1000); g_assert_nonnull(lease);
    g_assert_null(access_lease_for(p.sender, 1001)); g_assert_null(access_lease_for(":1.2", 1000));
    Job *j = access_test_job(&p, "vault.open"); g_assert_true(access_job_valid(j));
    lease->expires = g_get_monotonic_time() - 1; g_assert_false(access_job_valid(j));
    p = access_pending(":1.1"); grant_test_lease(&p, "personal");
    g_assert_nonnull(access_lease_for(p.sender, 1000)); g_assert_false(access_job_valid(j));
    JsonObject *store = access_store_load(NULL); g_assert_true(access_store_change(store, "alice", FALSE, 0, NULL));
    g_assert_true(access_store_save(store, NULL)); json_object_unref(store);
    g_assert_null(access_lease_for(p.sender, 1000));
}
static void standalone_task_authority(void)
{
    reset_access();
    Pending owner = access_pending(":1.240");
    Pending other = access_pending(":1.241");
    g_autofree gchar *offer = task_issue(owner.uid, owner.session_path, owner.session_revision, owner.display_user_path, owner.display_revision,
        "saved-vault", NULL, NULL, FALSE);
    g_assert_nonnull(offer);
    g_assert_cmpuint(strlen(offer), ==, 32);
    g_assert_null(strstr(offer, "saved"));
    g_assert_nonnull(task_lookup(offer, &owner, FALSE));
    g_assert_null(task_lookup(offer, &owner, TRUE));

    g_autofree gchar *ticket = task_issue(owner.uid, owner.session_path, owner.session_revision, owner.display_user_path, owner.display_revision,
        "saved-vault", owner.sender, "revision-of-vault", FALSE);
    g_assert_nonnull(task_lookup(ticket, &owner, TRUE));
    g_assert_null(task_lookup(ticket, &other, TRUE));
    other.uid = owner.uid + 1;
    g_assert_null(task_lookup(offer, &other, FALSE));
    access_revoke_session(owner.session_path);
    g_assert_null(task_lookup(offer, &owner, FALSE));
    g_assert_null(task_lookup(ticket, &owner, TRUE));

    const gchar *requests[] = {"task.open", "task.backup"};
    for (guint i = 0; i < G_N_ELEMENTS(requests); i++) {
        g_autoptr(JsonObject) params = json_object_new();
        json_object_set_string_member(params, "id", "saved");
        g_assert_true(task_arguments(params, requests[i]));
        json_object_set_string_member(params, "swap_policy", "ignore");
        g_assert_false(task_arguments(params, requests[i]));
    }
}
static void recovery_result_lifetime(void)
{
    reset_access(); if (!prepare_policy()) return;
    Pending p = access_pending(":1.1"), other = access_pending(":1.2");
    grant_test_lease(&p, "personal"); grant_test_lease(&other, "personal");
    Job *j = access_test_job(&p, "repository.recovery");
    j->result = access_success(json_object_new());
    g_assert_true(access_result_visible(j, &p)); g_assert_false(access_result_visible(j, &other));
    Job *routine = access_test_job(&p, "repository.files");
    g_assert_false(access_result_visible(routine, &other));
    access_revoke_sender(p.sender); g_assert_false(access_job_valid(j));
    g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(json_node_get_object(j->result), "error"), "code"), ==, "AUTH_REVOKED");
    /* Late completion after lock is scrubbed, and a later unlock cannot resurrect it. */
    json_node_unref(j->result); j->result = access_success(json_object_new());
    access_protect_result(j);
    p = access_pending(":1.1"); grant_test_lease(&p, "personal");
    g_assert_false(access_result_visible(j, &p));
    g_assert_false(access_result_visible(routine, &p));
    g_assert_false(access_result_visible(routine, &other));
    access_revoke_session(p.session_path);
    g_hash_table_remove(access_session_revisions, p.session_path);
    p = access_pending(":1.1"); grant_test_lease(&p, "personal");
    g_assert_false(access_job_valid(j));
}
static void signal_revocation_and_bounded_tracking(void)
{
    reset_access(); Pending p = access_pending(":1.1");
    GVariant *v = g_variant_ref_sink(g_variant_new("(sss)", ":1.unrelated", ":1.unrelated", ""));
    access_signal(NULL, NULL, NULL, "org.freedesktop.DBus", "NameOwnerChanged", v, NULL); g_variant_unref(v);
    g_assert_cmpuint(g_hash_table_size(access_sender_revisions), ==, 1);
    const gchar *services[] = { "org.freedesktop.login1", "org.freedesktop.PolicyKit1" };
    for (guint i = 0; i < G_N_ELEMENTS(services); i++) {
        p = access_pending(":1.1"); v = g_variant_ref_sink(g_variant_new("(sss)", services[i], ":1.service", ""));
        access_signal(NULL, NULL, NULL, "org.freedesktop.DBus", "NameOwnerChanged", v, NULL); g_variant_unref(v);
        g_assert_false(access_pending_current(&p));
    }
    p = access_pending(":1.1");
    grant_test_lease(&p, "system");
    p = access_pending(":1.1");
    v = g_variant_ref_sink(g_variant_new("(q)", 1));
    access_signal(NULL, NULL, NULL, "org.freedesktop.PolicyKit1.Authority", "Changed", v, NULL); g_variant_unref(v);
    g_assert_true(access_pending_current(&p));
    g_assert_true(g_hash_table_contains(access_leases, p.sender));
    GVariant *policy_changes[] = { g_variant_new("(q)", 0), g_variant_new("(q)", 2), g_variant_new("()") };
    for (guint i = 0; i < G_N_ELEMENTS(policy_changes); i++) {
        p = access_pending(":1.1");
        grant_test_lease(&p, "system");
        p = access_pending(":1.1");
        v = g_variant_ref_sink(policy_changes[i]);
        access_signal(NULL, NULL, NULL, "org.freedesktop.PolicyKit1.Authority", "Changed", v, NULL); g_variant_unref(v);
        g_assert_false(access_pending_current(&p));
        g_assert_false(g_hash_table_contains(access_leases, p.sender));
    }
    v = g_variant_ref_sink(g_variant_new("(sss)", ":1.1", ":1.1", ""));
    access_signal(NULL, NULL, NULL, "org.freedesktop.DBus", "NameOwnerChanged", v, NULL); g_variant_unref(v);
    g_assert_cmpuint(g_hash_table_size(access_sender_revisions), ==, 0);
    g_assert_false(access_pending_current(&p));
}
static void explicit_operation_allowlist(void)
{
    g_assert_true(access_contains("repository.recovery", access_managed_operations));
    g_assert_false(access_contains("repository.arbitrary-root-action", access_managed_operations));
    g_assert_false(access_contains("event.handle", access_managed_operations));
    g_assert_false(access_contains("access.grant", access_managed_operations));
    g_assert_false(config_read("access.grant"));
    g_assert_true(config_read("system.secure-swap-status"));
    g_assert_false(config_read("system.secure-swap-enable"));
    g_assert_false(config_read("system.secure-swap-undo"));
    g_assert_true(access_contains("system.secure-swap-enable", access_system_operations));
    g_assert_true(access_contains("system.secure-swap-undo", access_system_operations));
    g_assert_false(access_contains("system.secure-swap-enable", access_managed_operations));
}
static void one_shot_session_removed(void)
{
    reset_access(); Pending p = access_pending(":1.1");
    Job *j = g_new0(Job, 1); j->id = g_strdup("one-shot"); j->sender = g_strdup(p.sender);
    j->op = g_strdup("repository.recovery"); j->scope = g_strdup("system"); j->session_path = g_strdup(p.session_path);
    j->one_shot = TRUE; j->policy_revision = access_policy_revision;
    g_hash_table_insert(jobs, j->id, j);
    g_assert_true(access_job_valid(j));
    access_revoke_session(p.session_path); g_hash_table_remove(access_session_revisions, p.session_path);
    g_assert_false(access_job_valid(j));
    p = access_pending(":1.1"); g_assert_false(access_job_valid(j));
    g_assert_true(access_pending_current(&p));
}
static void hidden_terminal_result_is_typed(void)
{
    Job j = { .id = "job", .op = "repository.recovery", .state = "succeeded", .stage = "done", .message = "Complete" };
    JsonObject *secret = json_object_new(); json_object_set_string_member(secret, "password", "never-expose-this");
    j.result = access_success(secret);
    gchar *encoded = serialize_job(&j, FALSE);
    g_assert_null(strstr(encoded, "never-expose-this"));
    JsonParser *parser = json_parser_new(); g_assert_true(json_parser_load_from_data(parser, encoded, -1, NULL));
    JsonObject *result = json_object_get_object_member(json_node_get_object(json_parser_get_root(parser)), "result");
    g_assert_false(json_object_get_boolean_member(result, "ok"));
    g_assert_cmpstr(json_object_get_string_member(json_object_get_object_member(result, "error"), "code"), ==, "AUTH_REVOKED");
    g_free(encoded); g_object_unref(parser); json_node_unref(j.result);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    test_directory = g_strdup(geteuid() == 0 ? "/run/octovault-daemon-test-XXXXXX" : "/tmp/octovault-daemon-test-XXXXXX");
    g_assert_nonnull(g_mkdtemp(test_directory));
    test_access_path = g_build_filename(test_directory, "access.json", NULL);
    test_passwd_path = g_build_filename(test_directory, "passwd", NULL);
    test_defs_path = g_build_filename(test_directory, "login.defs", NULL);
    g_test_add_func("/daemon/identity-overrides", identity_overrides);
    g_test_add_func("/daemon/request-and-authorization", valid_request);
    g_test_add_func("/daemon/bounded-request", bounded_request);
    g_test_add_func("/daemon/standalone-task-authority", standalone_task_authority);
    g_test_add_func("/daemon/session-allowlist", session_allowlist);
    g_test_add_func("/daemon/access/session-binding-and-safety-events", session_binding_and_safety_events);
    g_test_add_func("/daemon/access/genuine-user-session-classes", genuine_user_session_classes);
    g_test_add_func("/daemon/access/user-manager-display-mapping", user_manager_display_mapping);
    g_test_add_func("/daemon/access/display-lease-revocation", display_lease_revocation);
    g_test_add_func("/daemon/access/display-notifications", display_notifications);
    g_test_add_func("/daemon/access/pending-revocation", pending_revocation);
    g_test_add_func("/daemon/access/pending-session-discovery", pending_session_discovery);
    g_test_add_func("/daemon/access/stale-session-failure", stale_session_failure);
    g_test_add_func("/daemon/access/pending-bound-session", pending_bound_session);
    g_test_add_func("/daemon/access/lease-scope-and-expiry", lease_scope_and_expiry);
    g_test_add_func("/daemon/access/recovery-result-lifetime", recovery_result_lifetime);
    g_test_add_func("/daemon/access/signals-and-bounded-tracking", signal_revocation_and_bounded_tracking);
    g_test_add_func("/daemon/access/explicit-operation-allowlist", explicit_operation_allowlist);
    g_test_add_func("/daemon/access/one-shot-session-removed", one_shot_session_removed);
    g_test_add_func("/daemon/access/hidden-terminal-result", hidden_terminal_result_is_typed);
    int status = g_test_run();
    g_clear_pointer(&jobs, g_hash_table_destroy); access_shutdown();
    g_unlink(test_access_path); g_unlink(test_passwd_path); g_unlink(test_defs_path); g_rmdir(test_directory);
    g_free(test_access_path); g_free(test_passwd_path); g_free(test_defs_path); g_free(test_directory);
    return status;
}
