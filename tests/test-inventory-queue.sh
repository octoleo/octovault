#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Exercise daemon scheduling without requiring a private D-Bus socket.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cat > "$work/backend" <<'BACKEND'
#!/usr/bin/env bash
set -euo pipefail
work=$(dirname -- "$0")
request=$(cat)
operation=$(jq -r .op <<< "$request")
case "$operation" in
    repository.check)
        : > "$work/check-started"
        until [[ -e $work/release-check ]]; do sleep .01; done
        ;;
    backup.run)
        : > "$work/backup-started"
        until [[ -e $work/release-backup ]]; do sleep .01; done
        ;;
    vault.list|destination.list|repository.list|backup.list)
        if [[ -e $work/hold-reader-shutdown ]]; then
            trap ': > "$work/reader-termination-started"; until [[ -e $work/release-reader-shutdown ]]; do sleep .01; done; : > "$work/reader-exited"; exit 143' TERM
        fi
        : > "$work/$operation"
        until [[ -e $work/release-inventory ]]; do sleep .01; done
        ;;
    event.session)
        event=$(jq -r '.params.event' <<< "$request")
        : > "$work/event-$event"
        jq -cn --arg event "$event" '{ok:true,data:{event:$event,completed:0,unlock_requests:[]}}'
        exit 0
        ;;
    vault.get|vault.auth-check|vault.update)
        : > "$work/$operation"
        ;;
    vault.open)
        : > "$work/unlock-started"
        until [[ -e $work/release-unlock ]]; do sleep .01; done
        ;;
    vault.close)
        : > "$work/close-started"
        [[ -e $work/reader-exited ]] || : > "$work/close-before-reader-exit"
        until [[ -e $work/release-close ]]; do sleep .01; done
        ;;
    backup.save|repository.recovery|diagnostic.list)
        [[ -e $work/release-backup ]] || : > "$work/premature-operation"
        if ! mkdir "$work/mutating" 2>/dev/null; then : > "$work/overlapping-writes"; exit 1; fi
        sleep .02
        rmdir "$work/mutating"
        ;;
    *) exit 64 ;;
esac
printf '{"ok":true,"data":[]}\n'
BACKEND
chmod 0755 "$work/backend"
read -r -a cflags <<<"$(pkg-config --cflags gio-2.0 gio-unix-2.0 json-glib-1.0 libfido2 openssl)"
read -r -a libs <<<"$(pkg-config --libs gio-2.0 gio-unix-2.0 json-glib-1.0 libfido2 openssl)"
daemon_source=${OCTOVAULT_TEST_DAEMON_SOURCE:-$PWD/src/service/daemon.c}
cc -std=c11 -Wall -Wextra -Werror -DOCTOVAULT_TEST -Isrc/service \
    "-DOV_BACKEND_PATH=\"$work/backend\"" "-DOV_TEST_WORK=\"$work\"" \
    "-DOV_TEST_DAEMON_SOURCE=\"$daemon_source\"" "${cflags[@]}" \
    tests/service/test_inventory_queue.c src/service/client.c -o "$work/test-inventory-queue" "${libs[@]}"
"$work/test-inventory-queue"
