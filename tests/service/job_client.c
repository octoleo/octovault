/* SPDX-License-Identifier: Apache-2.0 */
/* Keep one real D-Bus connection for a test client's entire job lifetime. */
#include "client.h"
#include <stdio.h>
#include <string.h>

int main(void)
{
    g_autoptr(GError) error = NULL;
    g_autoptr(GDBusConnection) bus = ov_client_connect(&error);
    if (!bus) {
        g_printerr("Cannot open the private test bus: %s\n", error->message);
        return 1;
    }
    gchar line[8192];
    while (fgets(line, sizeof(line), stdin)) {
        g_strchomp(line);
        gchar *argument = strchr(line, '\t');
        if (!argument) return 2;
        *argument++ = '\0';
        g_autofree gchar *response = NULL;
        if (g_str_equal(line, "submit")) {
            response = ov_client_submit(bus, argument, &error);
        } else if (g_str_equal(line, "get")) {
            g_autoptr(JsonNode) job = ov_client_get_job(bus, argument, &error);
            if (job) response = ov_json_encode(job, FALSE);
        } else if (g_str_equal(line, "cancel")) {
            gboolean cancelled = ov_client_cancel(bus, argument, &error);
            if (!error) response = g_strdup(cancelled ? "{\"cancelled\":true}" : "{\"cancelled\":false}");
        } else {
            return 2;
        }
        if (response) {
            printf("ok\t%s\n", response);
        } else {
            g_autofree gchar *code = error ? g_dbus_error_get_remote_error(error) : NULL;
            printf("error\t%s\n", code ? code : "TransportError");
        }
        fflush(stdout);
        g_clear_error(&error);
    }
    return ferror(stdin) ? 1 : 0;
}
