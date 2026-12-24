/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include "client.h"
#include "security-policy.h"
#include "desktop-shortcut.h"
#include <errno.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <sys/prctl.h>
#include <poll.h>
#include <stdatomic.h>
#include <fcntl.h>

#ifndef OCTOVAULT_VERSION
#define OCTOVAULT_VERSION "1.0.0"
#endif
/* The handler only stores a lock-free flag. Cancellation is performed by an
 * ordinary thread because GCancellable is not an async-signal-safe API. */
_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "Signal interruption requires lock-free integer atomics");
static _Atomic int interrupted;
static gint cancellation_monitor_stop;
static GCancellable *request_cancellation;
static void signal_handler(int signo) { (void) signo; interrupted = 1; }
static void wipe(gchar *data) { if (data) { volatile gchar *p = data; gsize n = strlen(data); while (n--) *p++ = 0; } }

static void usage(void)
{
    puts("OctoVault " OCTOVAULT_VERSION " — encrypted vaults and independent backups\n"
         "Usage: octovault [--json] [--system] GROUP ACTION [--option VALUE ...]\n"
         "       octovault [--json] request [FILE|-]\n"
         "       octovault [--json] job get|cancel ID\n\n"
         "Groups: vault, migration, destination, repository, backup, schedule, event, system, diagnostic, activity, access\n"
         "Use --id ID to select a registered item. Use --size-gb 10 for vault capacity.\n"
         "Create with --directory FOLDER and --name NAME; a new encrypted key is managed automatically.\n"
         "Use --use-existing-key --key-file FILE to reuse a key or protected carrier.\n"
         "For --auth image, --image-source FILE selects a cover image; its original is preserved.\n"
         "For a YubiKey use --auth gpg --recipient FINGERPRINT --require-token.\n"
         "For FIDO2 use vault update --id ID --password --fido2-pin [--fido2-method tomb-key|passphrase].\n"
         "The default tomb-key protects a separate Tomb key. The passphrase method stores an encrypted\n"
         "copy of your vault passphrase. Both require a PIN, touch and hmac-secret.\n"
         "Use vault update --id ID --password --remove-fido2 to remove the enrollment.\n"
         "Use vault auth-check with --recipient and --require-token to test authentication before creation.\n"
         "Choose one vault prompt with --open-on login|manual|drive|token|screen-unlock|resume|shortcut.\n"
         "For drive use --drive-uuid UUID. For token use --token-id ID from /usr/libexec/octovault/key-devices.\n"
         "For shortcut use a unique GNOME binding such as --shortcut '<Control><Alt>v'.\n"
         "Pair screen-unlock with --close-on screen-lock and resume with --close-on sleep.\n"
         "Use system secure-swap-status to inspect swap. With --system, secure-swap-enable or secure-swap-undo requires --confirmed.\n"
         "Use diagnostic list or diagnostic get --id ID to inspect saved failure details.\n"
         "Use access status to inspect permissions; access grant|revoke --user LOGIN changes personal access.\n"
         "Use access configure --mode MODE [--actions JSON] [--replace-factors] [--use-recovery-code].\n"
         "Modes: admin, pin (admin + PIN), key (admin + key), admin-pin-key (admin + PIN + key),\n"
         "       pin-only, key-only, pin-key, none.\n"
         "Action rules use a mode or inherit. See the octovault manual for the action names.\n"
         "Approved personal access is used automatically. Use --system for administrator-managed resources.\n"
         "Authorization belongs to this command's connection and ends when it exits.\n"
         "Repeat --source, --exclude, --include, --literal-path, --close-on or --close-apps for array values.\n"
         "Boolean options accept true/false, a bare --flag, or --no-flag.\n"
         "Secrets (for example --password or --secret-key) take NO value: they prompt\n"
         "securely on the terminal. Structured requests may supply secrets on stdin.\n"
         "Object options (--retention, --hooks, --actions) accept JSON objects.\n"
         "Run as your regular user; privileged actions use Polkit authorization.\n"
         "Examples:\n"
         "  octovault vault list\n"
         "  octovault vault create --name Personal --directory /home/me --size-gb 10 --password\n"
         "  octovault vault open --id ID --password\n"
         "  octovault backup save --name Documents --repository-id ID --source /home/me/Documents\n"
         "  octovault repository recovery --id ID\n"
         "  octovault access configure --mode pin-only --actions '{\"recovery\":\"pin-key\"}'\n"
         "  octovault --json request - < request.json\n");
}

static gboolean in_list(const gchar *key, const gchar *const *keys)
{
    for (guint i = 0; keys[i]; i++) if (g_str_equal(key, keys[i])) return TRUE;
    return FALSE;
}

static gboolean is_secret(const gchar *key)
{
    const gchar *keys[] = { "password", "old_password", "new_password", "access_key", "secret_key", "ssh_private_key",
        "ssh_passphrase", "rest_username", "rest_password", "session_token", "pin", "fido2_pin", "old_pin", "new_pin", "recovery_code", "new_recovery_code", NULL };
    return in_list(key, keys);
}

static JsonObject *object_field(JsonObject *object, const gchar *name)
{
    JsonNode *node = object ? json_object_get_member(object, name) : NULL;
    return node && JSON_NODE_HOLDS_OBJECT(node) ? json_node_get_object(node) : NULL;
}

static const gchar *string_field(JsonObject *object, const gchar *key)
{
    JsonNode *value = object ? json_object_get_member(object, key) : NULL;
    return value && JSON_NODE_HOLDS_VALUE(value) && json_node_get_value_type(value) == G_TYPE_STRING
        ? json_node_get_string(value) : "";
}

static void clear_command_secrets(JsonObject *params)
{
    if (!params) return;
    JsonObjectIter iter;
    const gchar *key;
    JsonNode *node;
    json_object_iter_init(&iter, params);
    while (json_object_iter_next(&iter, &key, &node))
        if (is_secret(key) && JSON_NODE_HOLDS_VALUE(node) && json_node_get_value_type(node) == G_TYPE_STRING)
            wipe((gchar *)json_node_get_string(node));
}

typedef JsonParser CommandParser;
static void clear_command_parser(CommandParser *parser)
{
    JsonNode *root = json_parser_get_root(parser);
    if (root && JSON_NODE_HOLDS_OBJECT(root)) {
        JsonObject *body = json_node_get_object(root);
        JsonObject *params = object_field(body, "params");
        clear_command_secrets(object_field(params, "fido2"));
        clear_command_secrets(params);
        clear_command_secrets(object_field(body, "action_proof"));
    }
    g_object_unref(parser);
}
G_DEFINE_AUTOPTR_CLEANUP_FUNC(CommandParser, clear_command_parser)

static gchar *prompt_secret(const gchar *name, GError **error)
{
    FILE *tty = fopen("/dev/tty", "r+");
    if (!tty) { g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED, "A terminal is required for %s; use a request on stdin for automation.", name); return NULL; }
    struct termios original, hidden;
    if (tcgetattr(fileno(tty), &original) < 0) { fclose(tty); g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_FAILED, "Cannot safely read terminal credentials."); return NULL; }
    hidden = original; hidden.c_lflag &= ~(ECHO | ECHONL);
    if (tcsetattr(fileno(tty), TCSAFLUSH, &hidden) < 0) { fclose(tty); g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_FAILED, "Cannot disable terminal echo."); return NULL; }
    gboolean multiline = g_str_equal(name, "ssh_private_key");
    fprintf(tty, "%s%s: ", name, multiline ? " (paste key; finish with a line containing only .)" : ""); fflush(tty);
    gchar *line = NULL; size_t capacity = 0;
    ssize_t length = getline(&line, &capacity, tty);
    if (multiline && length > 0) {
        GString *key = g_string_new(NULL);
        while (length > 0 && !interrupted) {
            if (g_str_equal(line, ".\n") || g_str_equal(line, ".\r\n")) break;
            if (key->len + (gsize)length > 65536) { length = -1; break; }
            g_string_append_len(key, line, length);
            wipe(line);
            length = getline(&line, &capacity, tty);
        }
        wipe(line); free(line);
        line = g_string_free(key, FALSE);
        if (length >= 0) length = strlen(line);
    }
    tcsetattr(fileno(tty), TCSAFLUSH, &original);
    fprintf(tty, "\n"); fclose(tty);
    if (length < 0 || interrupted) { wipe(line); free(line); g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_CANCELLED, "Credential entry cancelled."); return NULL; }
    while (length > 0 && (line[length - 1] == '\n' || line[length - 1] == '\r')) line[--length] = 0;
    if (length > 65536) { wipe(line); free(line); g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Credential is too large."); return NULL; }
    return line;
}

static gchar *read_request(const gchar *path, GError **error)
{
    gboolean standard_input = !path || g_str_equal(path, "-");
    int fd = standard_input ? STDIN_FILENO : open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        g_set_error(error, G_FILE_ERROR, g_file_error_from_errno(errno), "Cannot read request: %s", g_strerror(errno));
        return NULL;
    }
    gsize used = 0;
    char *text = g_malloc(OV_REQUEST_LIMIT + 2);
    while (!interrupted && used <= OV_REQUEST_LIMIT) {
        ssize_t n = read(fd, text + used, OV_REQUEST_LIMIT + 1 - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_FAILED, "Cannot read request data.");
        if (n <= 0) break;
        used += (gsize)n;
    }
    if (!standard_input) close(fd);
    text[used] = 0;
    if (interrupted && !*error) g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_CANCELLED, "Request cancelled.");
    if (used > OV_REQUEST_LIMIT) g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Request exceeds 1 MiB.");
    g_autoptr(CommandParser) parser = json_parser_new();
    if (!*error && (memchr(text, 0, used) || !json_parser_load_from_data(parser, text, used, NULL) ||
                    !JSON_NODE_HOLDS_OBJECT(json_parser_get_root(parser))))
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Request must be a valid JSON object.");
    if (*error) {
        volatile gchar *bytes = (volatile gchar *)text;
        for (gsize i = 0; i < used; i++) bytes[i] = 0;
        g_free(text);
        return NULL;
    }
    return text;
}

static gboolean configure_options(JsonObject *params, gboolean replace, GError **error)
{
    if (!ov_mode_valid(string_field(params, "mode"))) {
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Choose an application mode with --mode. See --help.");
        return FALSE;
    }
    JsonObject *actions = object_field(params, "actions");
    if (actions) {
        JsonObjectIter iter;
        const gchar *name;
        json_object_iter_init(&iter, actions);
        while (json_object_iter_next(&iter, &name, NULL)) {
            const gchar *mode = string_field(actions, name);
            if (!ov_action_valid(name) || (strcmp(mode, "inherit") && !ov_mode_valid(mode))) {
                g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Each action must name a supported action and authentication mode or inherit.");
                return FALSE;
            }
        }
    }
    json_object_set_boolean_member(params, "preserve_factors", !replace);
    return TRUE;
}

/* The device PIN belongs to the private enrollment input. The ordinary
 * vault.open request still uses its top-level fido2_pin parameter. */
static void vault_update_options(JsonObject *params, gboolean remove, GError **error)
{
    gboolean enroll = json_object_has_member(params, "fido2_pin");
    if (json_object_has_member(params, "fido2_method")) {
        const gchar *method = string_field(params, "fido2_method");
        if (!enroll || remove || (strcmp(method, "tomb-key") && strcmp(method, "passphrase"))) {
            g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                "Use --fido2-method tomb-key or passphrase with --password and --fido2-pin to register a key.");
            return;
        }
    }
    if (!enroll && !remove) return;
    if ((enroll && remove) || !*string_field(params, "id") || !*string_field(params, "password") ||
        (enroll && !*string_field(params, "fido2_pin"))) {
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
            "Supply --id ID, --password and either --fido2-pin or --remove-fido2.");
        return;
    }
    if (remove) json_object_set_null_member(params, "fido2");
    else {
        JsonObject *input = json_object_new();
        json_object_set_string_member(input, "pin", string_field(params, "fido2_pin"));
        wipe((gchar *)string_field(params, "fido2_pin"));
        json_object_remove_member(params, "fido2_pin");
        json_object_set_object_member(params, "fido2", input);
    }
}

static gchar *make_request(int argc, char **argv, GError **error)
{
    if (argc > 0 && g_str_equal(argv[0], "request")) {
        if (argc > 2) { g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "request accepts one file or -."); return NULL; }
        return read_request(argc == 2 ? argv[1] : "-", error);
    }
    if (argc < 2) { g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Specify a group and action; see --help."); return NULL; }
    const gchar *groups[] = { "vault", "migration", "destination", "repository", "backup", "schedule", "event", "system", "diagnostic", "activity", "access", NULL };
    if (!in_list(argv[0], groups)) { g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Unknown operation group."); return NULL; }
    JsonObject *params = json_object_new();
    gboolean configure = !strcmp(argv[0], "access") && !strcmp(argv[1], "configure");
    gboolean vault_update = !strcmp(argv[0], "vault") && !strcmp(argv[1], "update");
    gboolean replace = FALSE, remove = FALSE;
    const gchar *boolean_keys[] = { "confirmed", "force", "force_close", "read_data", "dry_run", "one_file_system", "on_battery", "metered", "use_existing_key", "require_token", NULL };
    const gchar *number_keys[] = { "size_gb", "port", "keep_daily", "keep_weekly", "keep_monthly", "keep_yearly", "keep_last", "boot_delay_sec", "idle_sec", "idle_seconds", "upload_limit", "download_limit", "duration_seconds", "page_size", "offset", "limit", NULL };
    const gchar *array_keys[] = { "sources", "excludes", "include", "literal_paths", "close_on", "close_apps", NULL };
    for (int i = 2; i < argc; i++) {
        if (!g_str_has_prefix(argv[i], "--") || strchr(argv[i], '=')) {
            g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Options use --name VALUE; credentials take no value."); break;
        }
        gchar *key = g_strdup(argv[i] + 2); for (gchar *c = key; *c; c++) if (*c == '-') *c = '_';
        gboolean negative = g_str_has_prefix(key, "no_") && in_list(key + 3, boolean_keys);
        if (negative) memmove(key, key + 3, strlen(key + 3) + 1);
        if (g_str_equal(key, "literal_path")) { g_free(key); key = g_strdup("literal_paths"); }
        if (g_str_equal(key, "source")) { g_free(key); key = g_strdup("sources"); }
        if (g_str_equal(key, "exclude")) { g_free(key); key = g_strdup("excludes"); }
        if (configure && (!strcmp(key, "replace_factors") || !strcmp(key, "use_recovery_code"))) {
            replace = TRUE;
        } else if (configure && strcmp(key, "actions") && strcmp(key, "mode")) {
            g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "See --help for supported application security options.");
        } else if (vault_update && g_str_equal(key, "remove_fido2")) {
            remove = TRUE;
        } else if (g_str_equal(key, "fido2_method") && (!vault_update || json_object_has_member(params, key))) {
            g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Choose one FIDO2 method with vault update.");
        } else if (g_str_equal(key, "fido2")) {
            g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Use --fido2-pin without a value or --remove-fido2.");
        } else if (is_secret(key)) {
            if (i + 1 < argc && !g_str_has_prefix(argv[i + 1], "--"))
                g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Never supply %s on the command line. Use --%s without a value or a stdin request.", key, key);
            else {
                gchar *secret = prompt_secret(key, error);
                if (secret) { json_object_set_string_member(params, key, secret); wipe(secret); g_free(secret); }
            }
        } else if (in_list(key, boolean_keys)) {
            gboolean value = !negative;
            if (i + 1 < argc && (g_str_equal(argv[i + 1], "true") || g_str_equal(argv[i + 1], "false")))
                value = g_str_equal(argv[++i], "true");
            json_object_set_boolean_member(params, key, value);
        } else if (i + 1 >= argc || g_str_has_prefix(argv[i + 1], "--")) {
            g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Option %s requires a value.", key);
        } else {
            const gchar *value = argv[++i];
            if (g_str_equal(key, "overwrite")) {
                const gchar *policies[] = { "never", "always", "if-changed", "if-newer", NULL };
                if (!in_list(value, policies)) g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "overwrite must be never, always, if-changed, or if-newer.");
                else json_object_set_string_member(params, key, value);
            } else if (in_list(key, array_keys)) {
                JsonArray *array = json_object_has_member(params, key) ? json_object_get_array_member(params, key) : NULL;
                if (!array) { array = json_array_new(); json_object_set_array_member(params, key, array); }
                json_array_add_string_element(array, value);
            } else if (in_list(key, number_keys)) {
                gchar *end = NULL; errno = 0;
                if (g_str_equal(key, "size_gb")) {
                    double number = g_ascii_strtod(value, &end);
                    if (errno || !end || end == value || *end || !isfinite(number) || number <= 0 || number > 1000000) g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Invalid number for %s.", key);
                    /* Preserve decimal text; JSON doubles can expand 0.05 into
                     * 0.050000000000000003 before backend size validation. */
                    else json_object_set_string_member(params, key, value);
                } else {
                    gint64 number = g_ascii_strtoll(value, &end, 10);
                    if (errno || !end || end == value || *end || number < 0) g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Invalid integer for %s.", key);
                    else json_object_set_int_member(params, key, number);
                }
            } else if (g_str_equal(key, "hooks") || g_str_equal(key, "retention") || g_str_equal(key, "actions")) {
                JsonParser *parser = json_parser_new();
                if (!json_parser_load_from_data(parser, value, -1, NULL) || !json_parser_get_root(parser) ||
                    !JSON_NODE_HOLDS_OBJECT(json_parser_get_root(parser))) {
                    if (!*error) g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "%s must be a JSON object.", key);
                } else json_object_set_member(params, key, json_node_copy(json_parser_get_root(parser)));
                g_object_unref(parser);
            } else json_object_set_string_member(params, key, value);
        }
        g_free(key);
        if (*error) break;
    }
    if (!*error && configure) configure_options(params, replace, error);
    if (!*error && vault_update) vault_update_options(params, remove, error);
    if (*error) { clear_command_secrets(params); json_object_unref(params); return NULL; }
    gchar *op = g_strdup_printf("%s.%s", argv[0], argv[1]);
    JsonObject *request = json_object_new();
    json_object_set_string_member(request, "op", op); json_object_set_object_member(request, "params", params);
    JsonNode *root = json_node_new(JSON_NODE_OBJECT); json_node_take_object(root, request);
    gchar *encoded = ov_json_encode(root, FALSE);
    clear_command_secrets(object_field(params, "fido2"));
    clear_command_secrets(params); json_node_unref(root); g_free(op); return encoded;
}

static GPid start_agent(void)
{
    if (g_getenv("DISPLAY") || g_getenv("WAYLAND_DISPLAY")) return 0;
    gchar *program = g_find_program_in_path("pkttyagent");
    if (!program) return 0;
    /* Structured requests may arrive on a pipe while an SSH controlling
     * terminal remains available for trusted PolicyKit authentication. */
    int terminal = open("/dev/tty", O_RDWR | O_CLOEXEC);
    if (terminal < 0) { g_free(program); return 0; }
    int ready[2];
    if (pipe(ready) < 0) { close(terminal); g_free(program); return 0; }
    pid_t pid = fork();
    if (pid == 0) {
        close(ready[0]);
        if (dup2(terminal, STDIN_FILENO) < 0 || dup2(terminal, STDOUT_FILENO) < 0 || dup2(terminal, STDERR_FILENO) < 0) _exit(127);
        if (terminal > STDERR_FILENO) close(terminal);
        for (int fd = STDIN_FILENO; fd <= STDERR_FILENO; fd++) (void)fcntl(fd, F_SETFD, 0);
        gchar process[32], fd[32];
        g_snprintf(process, sizeof(process), "%ld", (long)getppid());
        g_snprintf(fd, sizeof(fd), "%d", ready[1]);
        execl(program, program, "--process", process, "--notify-fd", fd, "--fallback", (char *)NULL);
        _exit(127);
    }
    close(terminal); close(ready[1]); g_free(program);
    if (pid > 0) { struct pollfd descriptor = { .fd = ready[0], .events = POLLIN | POLLHUP }; poll(&descriptor, 1, 3000); }
    close(ready[0]); return pid > 0 ? pid : 0;
}

static void print_value(JsonNode *node, guint indent)
{
    if (JSON_NODE_HOLDS_OBJECT(node)) {
        JsonObject *object = json_node_get_object(node);
        GList *members = json_object_get_members(object);
        for (GList *item = members; item; item = item->next) {
            const gchar *key = item->data;
            JsonNode *value = json_object_get_member(object, key);
            gchar *label = g_strdup(key);
            for (gchar *p = label; *p; p++) if (*p == '_') *p = ' ';
            g_print("%*s%s: ", (int)indent, "", label);
            g_free(label);
            if (JSON_NODE_HOLDS_OBJECT(value) || JSON_NODE_HOLDS_ARRAY(value)) {
                g_print("\n"); print_value(value, indent + 2);
            } else print_value(value, 0);
        }
        g_list_free(members);
    } else if (JSON_NODE_HOLDS_ARRAY(node)) {
        JsonArray *array = json_node_get_array(node);
        if (!json_array_get_length(array)) g_print("%*sNone\n", (int)indent, "");
        for (guint i = 0; i < json_array_get_length(array); i++) {
            JsonNode *value = json_array_get_element(array, i);
            g_print("%*s%u. ", (int)indent, "", i + 1);
            if (JSON_NODE_HOLDS_OBJECT(value) || JSON_NODE_HOLDS_ARRAY(value)) {
                g_print("\n"); print_value(value, indent + 2);
            } else print_value(value, 0);
        }
    } else if (JSON_NODE_HOLDS_NULL(node)) g_print("—\n");
    else if (json_node_get_value_type(node) == G_TYPE_STRING) g_print("%s\n", json_node_get_string(node));
    else if (json_node_get_value_type(node) == G_TYPE_BOOLEAN) g_print("%s\n", json_node_get_boolean(node) ? "yes" : "no");
    else {
        gchar *encoded = ov_json_encode(node, FALSE);
        g_print("%s\n", encoded); g_free(encoded);
    }
}

static void print_response(JsonNode *node, gboolean json)
{
    if (json) {
        gchar *out = ov_json_encode(node, FALSE);
        puts(out); wipe(out); g_free(out);
    } else print_value(node, 0);
}

static gpointer monitor_cancellation(gpointer data)
{
    GCancellable *cancellable = data;
    while (!g_atomic_int_get(&cancellation_monitor_stop)) {
        if (interrupted) { g_cancellable_cancel(cancellable); break; }
        g_usleep(10000);
    }
    return NULL;
}

static gchar *submit_command(GDBusConnection *bus, const gchar *request, GError **error)
{
    if (interrupted) {
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_CANCELLED, "Command cancelled before submission.");
        return NULL;
    }
    return ov_client_submit_cancellable(bus, request, request_cancellation, error);
}

static gboolean completed_without_result(JsonObject *job, GError **error)
{
    JsonNode *node = json_object_has_member(job, "state") ? json_object_get_member(job, "state") : NULL;
    if (!node || !JSON_NODE_HOLDS_VALUE(node) || json_node_get_value_type(node) != G_TYPE_STRING) return FALSE;
    const gchar *state = json_node_get_string(node);
    if (strcmp(state, "succeeded") && strcmp(state, "failed") && strcmp(state, "cancelled")) return FALSE;
    g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
        "The operation finished, but its result is unavailable under this authorization. Check Activity before retrying; the operation may already have completed.");
    return TRUE;
}

static gboolean status_requires_lease(JsonObject *status)
{
    JsonNode *available = json_object_has_member(status, "available") ? json_object_get_member(status, "available") : NULL;
    return available && JSON_NODE_HOLDS_VALUE(available) && json_node_get_value_type(available) == G_TYPE_BOOLEAN && json_node_get_boolean(available);
}

/* Authorization jobs use the same connection as the subsequent operation.
 * An application permission is never shared with another shell process. */
static JsonNode *access_result(GDBusConnection *bus, const gchar *request, GError **error)
{
    gchar *id = submit_command(bus, request, error);
    if (!id) return NULL;
    JsonNode *result = NULL;
    for (;;) {
        if (interrupted) {
            ov_client_cancel(bus, id, NULL);
            g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_CANCELLED, "Authorization cancelled.");
            break;
        }
        JsonNode *job = ov_client_get_job(bus, id, error);
        if (!job) break;
        if (!JSON_NODE_HOLDS_OBJECT(job)) {
            json_node_unref(job);
            g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "Invalid authorization response.");
            break;
        }
        JsonObject *object = json_node_get_object(job);
        JsonNode *payload = json_object_has_member(object, "result") ? json_object_get_member(object, "result") : NULL;
        if (payload && !JSON_NODE_HOLDS_NULL(payload)) {
            if (JSON_NODE_HOLDS_OBJECT(payload)) {
                JsonObject *response = json_node_get_object(payload);
                JsonNode *ok = json_object_has_member(response, "ok") ? json_object_get_member(response, "ok") : NULL;
                if (ok && JSON_NODE_HOLDS_VALUE(ok) && json_node_get_value_type(ok) == G_TYPE_BOOLEAN && json_node_get_boolean(ok)) {
                    JsonNode *data = json_object_has_member(response, "data") ? json_object_get_member(response, "data") : NULL;
                    if (data && JSON_NODE_HOLDS_OBJECT(data)) result = json_node_copy(data);
                } else {
                    const gchar *message = "Authorization was not granted.";
                    JsonNode *detail = json_object_has_member(response, "error") ? json_object_get_member(response, "error") : NULL;
                    if (detail && JSON_NODE_HOLDS_OBJECT(detail)) {
                        JsonObject *failure = json_node_get_object(detail);
                        JsonNode *value = json_object_has_member(failure, "message") ? json_object_get_member(failure, "message") : NULL;
                        if (value && JSON_NODE_HOLDS_VALUE(value) && json_node_get_value_type(value) == G_TYPE_STRING)
                            message = json_node_get_string(value);
                    }
                    g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED, message);
                }
            }
            if (!result && !*error) g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "Invalid authorization result.");
            json_node_unref(job);
            break;
        }
        if (completed_without_result(object, error)) { json_node_unref(job); break; }
        json_node_unref(job);
        g_usleep(100000);
    }
    g_free(id);
    return result;
}

static gboolean authorization_required(const GError *error)
{
    if (!error || !g_dbus_error_is_remote_error(error)) return FALSE;
    gchar *name = g_dbus_error_get_remote_error(error);
    gboolean required = name && (g_str_equal(name, OV_INTERFACE ".AuthorizationRequired") ||
                                  g_str_equal(name, OV_INTERFACE ".AuthorizationExpired"));
    g_free(name);
    return required;
}

/* Only the saved operation and its unlock credential cross this boundary.
 * Requests that change how the vault is configured still use management. */
static gboolean route_saved_task(gchar **request, gboolean system)
{
    g_autoptr(CommandParser) parser = json_parser_new();
    if (!json_parser_load_from_data(parser, *request, -1, NULL)) return FALSE;
    JsonObject *body = json_node_get_object(json_parser_get_root(parser));
    const gchar *op = string_field(body, "op");
    gboolean vault = g_str_equal(op, "vault.open");
    if (!vault && !g_str_equal(op, "backup.run")) return FALSE;
    JsonNode *node = json_object_get_member(body, "params");
    if (!node || !JSON_NODE_HOLDS_OBJECT(node)) return FALSE;
    JsonObject *params = json_node_get_object(node);
    if (!*string_field(params, "id")) return FALSE;
    JsonObjectIter iter;
    const gchar *name;
    json_object_iter_init(&iter, params);
    while (json_object_iter_next(&iter, &name, NULL)) {
        if (!g_str_equal(name, "id") && !(vault && g_str_equal(name, "password"))) return FALSE;
    }
    json_object_set_string_member(body, "op", vault ? "task.open" : "task.backup");
    if (system) json_object_set_boolean_member(params, "system", TRUE);
    wipe(*request);
    g_free(*request);
    *request = ov_json_encode(json_parser_get_root(parser), FALSE);
    return TRUE;
}

/* Only the application key helper receives the device PIN. Its response
 * contains a public credential and a proof, never a reusable device secret. */
static gboolean command_key(JsonObject *challenge, JsonObject *params, const gchar *member, GError **error)
{
    gboolean enroll = !strcmp(member, "enrollment");
    const gchar *nonce = string_field(challenge, enroll ? "new_key_challenge" : "challenge");
    const gchar *credential = string_field(challenge, "credential");
    if (!*nonce || (!enroll && !*credential)) {
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "Invalid security key challenge.");
        return FALSE;
    }
    g_autofree gchar *pin = prompt_secret(enroll ? "New security key PIN" : "Security key PIN", error);
    if (!pin) return FALSE;
    g_autoptr(JsonNode) device = json_node_new(JSON_NODE_OBJECT);
    JsonObject *input = json_object_new();
    json_node_take_object(device, input);
    json_object_set_string_member(input, "challenge", nonce);
    if (!enroll) json_object_set_string_member(input, "credential", credential);
    json_object_set_string_member(input, "pin", pin);
    wipe(pin);
    g_autofree gchar *encoded = ov_json_encode(device, FALSE);
    clear_command_secrets(input);
    g_autoptr(GSubprocess) proc = g_subprocess_new(G_SUBPROCESS_FLAGS_STDIN_PIPE | G_SUBPROCESS_FLAGS_STDOUT_PIPE,
        error, "/usr/libexec/octovault/app-key", enroll ? "enroll" : "assert", NULL);
    g_autofree gchar *output = NULL;
    gboolean replied = FALSE;
    if (proc) {
        g_printerr("Touch your OctoVault security key when prompted.\n");
        replied = g_subprocess_communicate_utf8(proc, encoded, request_cancellation, &output, NULL, error);
        if (!replied) g_subprocess_force_exit(proc);
    }
    wipe(encoded);
    if (!replied) return FALSE;
    g_autoptr(JsonParser) parser = json_parser_new();
    JsonObject *data = NULL;
    if (output && json_parser_load_from_data(parser, output, -1, NULL) && json_parser_get_root(parser) &&
        JSON_NODE_HOLDS_OBJECT(json_parser_get_root(parser)))
        data = json_node_get_object(json_parser_get_root(parser));
    JsonObject *proof = object_field(data, enroll ? "enrollment" : "assertion");
    if (!g_subprocess_get_successful(proc) || !proof) {
        const gchar *message = string_field(data, "message");
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
            *message ? message : "The security key could not authenticate this request.");
        return FALSE;
    }
    json_object_set_object_member(params, member, json_object_ref(proof));
    return TRUE;
}

static gboolean command_pin(JsonObject *params, const gchar *member, GError **error)
{
    gboolean enroll = !strcmp(member, "new_pin");
    g_autofree gchar *pin = prompt_secret(enroll ? "New OctoVault PIN (6 to 12 digits)" : "OctoVault PIN", error);
    if (!pin) return FALSE;
    if (enroll) {
        g_autofree gchar *confirm = prompt_secret("Confirm new OctoVault PIN", error);
        gboolean valid = confirm && !strcmp(pin, confirm) && strlen(pin) >= 6 &&
            strlen(pin) <= 12 && strspn(pin, "0123456789") == strlen(pin);
        wipe(confirm);
        if (!valid) {
            wipe(pin);
            if (!*error) g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                "The new PIN entries must match and contain 6 to 12 digits.");
            return FALSE;
        }
    }
    json_object_set_string_member(params, member, pin);
    wipe(pin);
    return TRUE;
}

/* Keep recovery material out of stdout, stderr and machine-readable results. */
static gboolean command_recovery_code(JsonObject *params, GError **error)
{
    unsigned char random[16] = {0};
    char code[33];
    FILE *tty = fopen("/dev/tty", "w");
    if (!tty || getentropy(random, sizeof(random)) != 0) {
        if (tty) fclose(tty);
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_FAILED, "Cannot create and display a private recovery code.");
        return FALSE;
    }
    for (guint i = 0; i < sizeof(random); i++) g_snprintf(code + i * 2, 3, "%02X", random[i]);
    explicit_bzero(random, sizeof(random));
    gboolean shown = fprintf(tty, "Save this application recovery code outside OctoVault before continuing.\n%s\n", code) > 0;
    if (fclose(tty) != 0 || !shown) {
        wipe(code);
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_FAILED, "Cannot display the application recovery code.");
        return FALSE;
    }
    g_autofree gchar *answer = prompt_secret("Type yes to confirm you saved the code", error);
    gboolean confirmed = answer && !strcmp(answer, "yes");
    wipe(answer);
    if (confirmed) json_object_set_string_member(params, "new_recovery_code", code);
    else if (!*error) g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_CANCELLED, "Settings were not changed.");
    wipe(code);
    return confirmed;
}

/* The daemon determines which factors apply. A combined mode sends both
 * proofs for one challenge. Changing policy can require a different set of
 * current and new credentials from the selected login method. */
static gboolean command_proof(JsonObject *challenge, JsonObject *params, gboolean configure,
                              gboolean recover, GError **error)
{
    const gchar *mode = string_field(challenge, configure ? "current_mode" : "factor_required");
    const gchar *target = string_field(challenge, "mode");
    const gchar *nonce = string_field(challenge, "challenge");
    if (!*nonce || !ov_mode_valid(mode) || (configure ? !ov_mode_valid(target) : !(ov_mode_pin(mode) || ov_mode_key(mode)))) {
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "Unrecognized application authentication challenge.");
        return FALSE;
    }
    json_object_set_string_member(params, "challenge", nonce);
    if (configure && recover) {
        if (!(ov_mode_pin(mode) || ov_mode_key(mode)) ||
            !json_object_get_boolean_member_with_default(challenge, "can_recover", FALSE)) {
            g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED, "Recovery is unavailable for this settings change.");
            return FALSE;
        }
        g_autofree gchar *code = prompt_secret("Application recovery code", error);
        if (!code) return FALSE;
        json_object_set_string_member(params, "recovery_code", code);
        wipe(code);
    } else {
        if (ov_mode_pin(mode) && !command_pin(params, configure ? "old_pin" : "pin", error)) return FALSE;
        if (ov_mode_key(mode) && !command_key(challenge, params, configure ? "old_assertion" : "assertion", error)) return FALSE;
    }
    if (!configure) return TRUE;
    if (ov_mode_pin(target) && !command_pin(params, "new_pin", error)) return FALSE;
    if (ov_mode_key(target) && !command_key(challenge, params, "enrollment", error)) return FALSE;
    return !(ov_mode_pin(target) || ov_mode_key(target)) || command_recovery_code(params, error);
}

static gchar *command_proof_request(JsonObject *challenge, gboolean configure, gboolean recover, GError **error)
{
    g_autoptr(JsonNode) root = json_node_new(JSON_NODE_OBJECT);
    JsonObject *body = json_object_new();
    json_node_take_object(root, body);
    json_object_set_string_member(body, "op", configure ? "access.configure-finish" : "access.verify");
    JsonObject *params = json_object_new();
    json_object_set_object_member(body, "params", params);
    gchar *encoded = command_proof(challenge, params, configure, recover, error) ? ov_json_encode(root, FALSE) : NULL;
    clear_command_secrets(params);
    return encoded;
}

static gboolean authorize_command(GDBusConnection *bus, gboolean system, gboolean dashboard, GError **error)
{
    g_autoptr(JsonNode) status = access_result(bus, "{\"op\":\"access.status\",\"params\":{}}", error);
    if (!status) return FALSE;
    JsonObject *object = json_node_get_object(status);
    if (!status_requires_lease(object)) return TRUE; /* daemon applies its per-operation headless policy */
    gboolean personal = json_object_get_boolean_member_with_default(object, "delegated_personal", FALSE);
    const gchar *scope = system ? "system" : dashboard ? "app" : personal ? "personal" : "system";
    g_autofree gchar *request = g_strdup_printf("{\"op\":\"access.unlock\",\"params\":{\"scope\":\"%s\"}}", scope);
    g_autoptr(JsonNode) auth = access_result(bus, request, error);
    if (!auth) return FALSE;
    object = json_node_get_object(auth);
    g_autoptr(JsonNode) verified = NULL;
    if (*string_field(object, "factor_required")) {
        g_autofree gchar *proof = command_proof_request(object, FALSE, FALSE, error);
        if (!proof) return FALSE;
        verified = access_result(bus, proof, error);
        wipe(proof);
        if (!verified) return FALSE;
        object = json_node_get_object(verified);
    }
    if (json_object_get_boolean_member_with_default(object, "authorized", FALSE)) return TRUE;
    g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED, "OctoVault access is unavailable for this session.");
    return FALSE;
}

/* View-only launch policy can authorize these reads without management. */
static gboolean dashboard_read(const gchar *request)
{
    const gchar * const reads[] = { "vault.list", "vault.get", "destination.list", "destination.get",
        "repository.list", "repository.get", "backup.list", "backup.get", "backup.history", "migration.list",
        "diagnostic.list", "diagnostic.get", "activity.list", "activity.archives", "activity.read", "system.info", "system.secure-swap-status", NULL };
    g_autoptr(CommandParser) parser = json_parser_new();
    return json_parser_load_from_data(parser, request, -1, NULL) &&
        in_list(string_field(json_node_get_object(json_parser_get_root(parser)), "op"), reads);
}

static gboolean action_challenge(JsonObject *result, const gchar *action)
{
    return result && action && !json_object_get_boolean_member_with_default(result, "ok", TRUE) &&
        !strcmp(string_field(object_field(result, "error"), "code"), "AUTH_ACTION_REQUIRED") &&
        !strcmp(string_field(object_field(result, "data"), "action"), action);
}

/* The daemon returns application challenges synchronously as completed jobs.
 * Inspect only that first reply, before discarding the request. Never submit
 * a running job or a failed worker operation a second time. */
static void answer_challenge(GDBusConnection *bus, gchar **id, const gchar *request,
                             JsonNode **first_job, gboolean recover, GError **error)
{
    g_autoptr(CommandParser) parser = json_parser_new();
    if (!json_parser_load_from_data(parser, request, -1, NULL)) return;
    JsonNode *root = json_parser_get_root(parser);
    JsonObject *body = json_node_get_object(root);
    const gchar *op = string_field(body, "op");
    gboolean configure = !strcmp(op, "access.configure");
    gboolean login = !strcmp(op, "access.unlock");
    const gchar *action = ov_action_for(op, object_field(body, "params"));
    if ((!configure && !login && !action) || json_object_has_member(body, "action_proof")) return;
    *first_job = ov_client_get_job(bus, *id, error);
    if (!*first_job) { g_clear_pointer(id, g_free); return; }
    if (!JSON_NODE_HOLDS_OBJECT(*first_job)) return;
    JsonObject *job = json_node_get_object(*first_job);
    JsonObject *result = object_field(job, "result");
    JsonObject *challenge = object_field(result, "data");
    if (!challenge) return;
    g_autofree gchar *reply = NULL;
    if ((login || configure) && json_object_get_boolean_member_with_default(result, "ok", FALSE) &&
        (configure || *string_field(challenge, "factor_required"))) {
        reply = command_proof_request(challenge, configure, recover, error);
    } else if (action_challenge(result, action)) {
        g_printerr("Confirm OctoVault access for %s.\n", action);
        JsonObject *proof = json_object_new();
        json_object_set_object_member(body, "action_proof", proof);
        if (command_proof(challenge, proof, FALSE, FALSE, error)) reply = ov_json_encode(root, FALSE);
    } else return;
    g_clear_pointer(first_job, json_node_unref);
    g_clear_pointer(id, g_free);
    if (reply) *id = submit_command(bus, reply, error);
    wipe(reply);
}

int main(int argc, char **argv)
{
    const struct rlimit no_core = { 0, 0 };
    (void)setrlimit(RLIMIT_CORE, &no_core);
    (void)prctl(PR_SET_DUMPABLE, 0);
    gboolean json = FALSE, system = FALSE;
    GPtrArray *args = g_ptr_array_new();
    for (int i = 1; i < argc; i++) {
        if (g_str_equal(argv[i], "--json")) json = TRUE;
        else if (g_str_equal(argv[i], "--system")) system = TRUE;
        else if (g_str_equal(argv[i], "--help") || g_str_equal(argv[i], "-h")) { usage(); g_ptr_array_unref(args); return 0; }
        else if (g_str_equal(argv[i], "--version")) { puts("OctoVault " OCTOVAULT_VERSION); g_ptr_array_unref(args); return 0; }
        else g_ptr_array_add(args, argv[i]);
    }
    struct sigaction action = { .sa_handler = signal_handler };
    sigemptyset(&action.sa_mask); sigaction(SIGINT, &action, NULL); sigaction(SIGTERM, &action, NULL);
    GError *error = NULL;
    gboolean job_command = args->len == 3 && g_str_equal(args->pdata[0], "job");
    gchar *request = NULL;
    gboolean save_shortcut = FALSE;
    g_autofree char *removed_vault = NULL;
    if (!job_command) {
        request = make_request((int)args->len, (char **)args->pdata, &error);
    }
    if (error) goto failed;
    if (request && g_getenv("DBUS_SESSION_BUS_ADDRESS")) {
        g_autoptr(CommandParser) parser = json_parser_new();
        if (json_parser_load_from_data(parser, request, -1, NULL)) {
            JsonObject *body = json_node_get_object(json_parser_get_root(parser));
            const char *op = string_field(body, "op");
            if (!strcmp(op, "vault.remove"))
                removed_vault = g_strdup(string_field(object_field(body, "params"), "id"));
            save_shortcut = !strcmp(op, "vault.create") || !strcmp(op, "vault.update") || !strcmp(op, "vault.import");
        }
    }
    GPid agent = start_agent();
    GDBusConnection *bus = ov_client_connect(&error);
    if (!bus) { if (agent) { kill(agent, SIGTERM); waitpid(agent, NULL, 0); } goto failed; }
    if (job_command && !authorize_command(bus, system, FALSE, &error)) {
        g_object_unref(bus);
        if (agent) { kill(agent, SIGTERM); waitpid(agent, NULL, 0); }
        goto failed;
    }
    if (job_command) {
        if (g_str_equal(args->pdata[1], "cancel")) {
            gboolean cancelled = ov_client_cancel(bus, args->pdata[2], &error);
            if (!error) puts(json ? (cancelled ? "{\"cancelled\":true}" : "{\"cancelled\":false}") : (cancelled ? "Cancellation requested." : "Job already complete."));
        } else if (g_str_equal(args->pdata[1], "get")) {
            JsonNode *job = ov_client_get_job(bus, args->pdata[2], &error);
            if (job) { print_response(job, json); json_node_unref(job); }
        } else g_set_error_literal(&error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Use job get or job cancel.");
        g_object_unref(bus); if (agent) { kill(agent, SIGTERM); waitpid(agent, NULL, 0); }
        if (error) goto failed;
        g_ptr_array_unref(args); return 0;
    }
    gchar *id = NULL;
    JsonNode *first_job = NULL;
    request_cancellation = g_cancellable_new();
    g_atomic_int_set(&cancellation_monitor_stop, 0);
    GThread *cancellation_thread = g_thread_new("authorization-cancel", monitor_cancellation, request_cancellation);
    gboolean task = route_saved_task(&request, system);
    if (task || !system || authorize_command(bus, TRUE, FALSE, &error)) id = submit_command(bus, request, &error);
    if (!id && !system && !task && authorization_required(error)) {
        /* The service rejected this request before allocating a job. Only
         * this precise condition permits one automatic authorization retry. */
        g_clear_error(&error);
        if (authorize_command(bus, FALSE, dashboard_read(request), &error)) id = submit_command(bus, request, &error);
    }
    if (id && !task && !interrupted) {
        gboolean recover = g_ptr_array_find_with_equal_func(args, "--use-recovery-code", g_str_equal, NULL) ||
                           g_ptr_array_find_with_equal_func(args, "--use_recovery_code", g_str_equal, NULL);
        answer_challenge(bus, &id, request, &first_job, recover, &error);
    }
    if (!id && interrupted) (void)g_dbus_connection_close_sync(bus, NULL, NULL);
    g_atomic_int_set(&cancellation_monitor_stop, 1);
    g_thread_join(cancellation_thread); g_clear_object(&request_cancellation);
    wipe(request); g_clear_pointer(&request, g_free);
    if (agent) { kill(agent, SIGTERM); waitpid(agent, NULL, 0); }
    if (!id) { g_object_unref(bus); goto failed; }
    int exit_code = 1; gboolean cancellation_sent = FALSE;
    gchar *last_message = NULL;
    for (;;) {
        if (interrupted && !cancellation_sent) { ov_client_cancel(bus, id, NULL); cancellation_sent = TRUE; }
        JsonNode *job = first_job ? g_steal_pointer(&first_job) : ov_client_get_job(bus, id, &error);
        if (!job) break;
        if (!JSON_NODE_HOLDS_OBJECT(job)) { json_node_unref(job); g_set_error_literal(&error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "Invalid job response."); break; }
        JsonObject *obj = json_node_get_object(job);
        JsonNode *result = json_object_get_member(obj, "result");
        if (result && !JSON_NODE_HOLDS_NULL(result)) {
            if (!JSON_NODE_HOLDS_OBJECT(result)) {
                json_node_unref(job); g_set_error_literal(&error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "Invalid operation result."); break;
            }
            print_response(result, json);
            JsonObject *result_obj = json_node_get_object(result);
            exit_code = json_object_get_boolean_member(result_obj, "ok") ? 0 : cancellation_sent ? 130 : 1;
            if (!exit_code && (save_shortcut || removed_vault)) {
                JsonObject *record = object_field(result_obj, "data");
                const char *vault_id = removed_vault ? removed_vault : string_field(record, "id");
                const char *binding = !strcmp(string_field(record, "open_on"), "shortcut") ?
                    string_field(record, "shortcut") : NULL;
                if (!ov_shortcut_apply(vault_id, binding))
                    g_printerr("The vault change was saved, but GNOME could not update the keyboard shortcut.\n");
            }
            json_node_unref(job); break;
        }
        if (completed_without_result(obj, &error)) { json_node_unref(job); break; }
        if (!json && isatty(STDERR_FILENO) && json_object_has_member(obj, "progress")) {
            JsonObject *progress = json_object_get_object_member(obj, "progress");
            const gchar *message = json_object_get_string_member(progress, "message");
            if (g_strcmp0(last_message, message) != 0) { g_printerr("%s\n", message); g_free(last_message); last_message = g_strdup(message); }
        }
        json_node_unref(job); g_usleep(200000);
    }
    g_free(last_message); g_free(id); g_object_unref(bus);
    if (error) goto failed;
    g_ptr_array_unref(args); return exit_code;
failed:
    wipe(request); g_free(request);
    if (json) {
        JsonObject *obj = json_object_new(); json_object_set_boolean_member(obj, "ok", FALSE);
        JsonObject *detail = json_object_new();
        const gchar *code = interrupted ? "CANCELLED" :
            g_error_matches(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED) ? "AUTHORIZATION_REQUIRED" :
            g_error_matches(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA) ? "INVALID_SERVICE_RESPONSE" : "CLIENT_ERROR";
        json_object_set_string_member(detail, "code", code);
        json_object_set_string_member(detail, "message", error ? error->message : "Operation failed.");
        json_object_set_object_member(obj, "error", detail);
        JsonNode *root = json_node_new(JSON_NODE_OBJECT); json_node_take_object(root, obj);
        gchar *out = ov_json_encode(root, FALSE); puts(out); g_free(out); json_node_unref(root);
    } else g_printerr("OctoVault: %s\n", error ? error->message : "Operation failed.");
    g_clear_error(&error); g_ptr_array_unref(args); return interrupted ? 130 : 1;
}
