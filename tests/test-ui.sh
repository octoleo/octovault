#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Most contracts can also run without a display. Xvfb exercises the native
# dashboard lock, status transitions, and protection against late callbacks.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
read -r -a cflags <<<"$(pkg-config --cflags gtk4 libadwaita-1 json-glib-1.0 gio-2.0)"
read -r -a libs <<<"$(pkg-config --libs gtk4 libadwaita-1 json-glib-1.0 gio-2.0)"
cc -std=c11 -Wall -Wextra -Werror -Isrc/ui "${cflags[@]}" src/ui/test-contract.c src/service/client.c -o "$work/test-ui" "${libs[@]}"
cc -std=c11 -Wall -Wextra -Werror "${cflags[@]}" src/ui/test-standalone-unlock.c src/service/client.c -o "$work/test-standalone" "${libs[@]}"
if command -v xvfb-run >/dev/null && command -v dbus-run-session >/dev/null; then
    # Use the GNOME custom shortcut interface even on minimal build images.
    # A memory backend keeps every edit away from the user's real shortcuts.
    cat > "$work/shortcuts.gschema.xml" <<'XML'
<schemalist>
  <schema id="org.gnome.settings-daemon.plugins.media-keys" path="/org/gnome/settings-daemon/plugins/media-keys/">
    <key name="custom-keybindings" type="as"><default>[]</default></key>
    <key name="calculator" type="as"><default>['&lt;Control&gt;&lt;Alt&gt;o']</default></key>
  </schema>
  <schema id="org.gnome.settings-daemon.plugins.media-keys.custom-keybinding">
    <key name="binding" type="s"><default>''</default></key>
    <key name="command" type="s"><default>''</default></key>
    <key name="name" type="s"><default>''</default></key>
  </schema>
</schemalist>
XML
    glib-compile-schemas --strict "$work"
    xvfb-run -a dbus-run-session -- env GTK_A11Y=none GSK_RENDERER=cairo G_DEBUG=fatal-criticals "$work/test-standalone"
    xvfb-run -a dbus-run-session -- env OCTOVAULT_NATIVE_AUTH_TEST=1 GTK_A11Y=none GSK_RENDERER=cairo G_DEBUG=fatal-criticals \
        GSETTINGS_BACKEND=memory GSETTINGS_SCHEMA_DIR="$work" \
        DBUS_SYSTEM_BUS_ADDRESS="unix:path=$work/no-system-bus" "$work/test-ui" "$@"
else
    G_DEBUG=fatal-criticals "$work/test-standalone"
    G_DEBUG=fatal-criticals "$work/test-ui" "$@"
fi
