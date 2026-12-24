/* SPDX-License-Identifier: Apache-2.0
 * Native GNOME custom shortcuts belong to the signed-in user. The service
 * never writes desktop settings. No names or credentials go in the command. */
#pragma once
#include <gio/gio.h>
#include <string.h>

#define OV_MEDIA "org.gnome.settings-daemon.plugins.media-keys"
#define OV_BINDING OV_MEDIA ".custom-keybinding"
#define OV_PATHS "custom-keybindings"
#define OV_BINDING_ROOT "/org/gnome/settings-daemon/plugins/media-keys/custom-keybindings/"

static inline GSettings *ov_settings(const char *name, const char *path)
{
    GSettingsSchemaSource *source = g_settings_schema_source_get_default();
    g_autoptr(GSettingsSchema) schema = source ? g_settings_schema_source_lookup(source, name, TRUE) : NULL;
    return schema ? g_settings_new_full(schema, NULL, path) : NULL;
}

static inline char *ov_shortcut_path(const char *id)
{
    return g_strdup_printf(OV_BINDING_ROOT "octovault-%s/", id);
}

/* Called after a successful save or removal. Only change our own entry.
 * Read the live list so unrelated custom shortcuts survive every edit. */
static inline gboolean ov_shortcut_apply(const char *id, const char *binding)
{
    gboolean enable = binding && *binding;
    if (!id || !g_uuid_string_is_valid(id)) return !enable;
    g_autoptr(GSettings) media = ov_settings(OV_MEDIA, NULL);
    if (!media) return !enable;
    g_autofree char *path = ov_shortcut_path(id);
    g_auto(GStrv) paths = g_settings_get_strv(media, OV_PATHS);
    gboolean present = g_strv_contains((const char *const *)paths, path);
    if (!enable && !present) return TRUE;
    g_autoptr(GSettings) item = ov_settings(OV_BINDING, path);
    if (!item) return FALSE;
    g_autofree char *command = g_strdup_printf("/usr/bin/octovault-session --shortcut %s", id);
    g_autofree char *current = g_settings_get_string(item, "command");
    if (*current && strcmp(current, command)) return !enable;
    if (enable) {
        g_settings_delay(item);
        if (!g_settings_set_string(item, "name", "OctoVault") ||
            !g_settings_set_string(item, "command", command) ||
            !g_settings_set_string(item, "binding", binding)) return FALSE;
        g_settings_apply(item);
    }
    if (enable != present) {
        g_autoptr(GPtrArray) updated = g_ptr_array_new();
        for (guint i = 0; paths[i]; i++)
            if (strcmp(paths[i], path)) g_ptr_array_add(updated, paths[i]);
        if (enable) g_ptr_array_add(updated, path);
        g_ptr_array_add(updated, NULL);
        if (!g_settings_set_strv(media, OV_PATHS, (const char *const *)updated->pdata)) return FALSE;
    }
    if (!enable) {
        g_settings_reset(item, "binding");
        g_settings_reset(item, "command");
        g_settings_reset(item, "name");
    }
    g_settings_sync();
    return TRUE;
}
