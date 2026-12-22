#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Exercise the actual owner's preparation barrier with isolated runtime/state
# directories and harmless workers. A preparation failure must release peers.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export FIXTURE_DIR=$work
mkdir -p "$work/workers" "$work/users/"{1001,1002,1003}/vaults
for owner in 1001 1002; do printf '{"close_on":["sleep","shutdown"]}' > "$work/users/$owner/vaults/v.json"; done
sed -e "s|/run/octovault|$work/run|g" -e "s|/var/lib/octovault/users|$work/users|g" \
    -e "s|/usr/libexec/octovault|$work/workers|g" -e "s/EUID -eq 0/EUID -eq $EUID/g" lib/octovault/event-system > "$work/guard"
sed -e "s|/run/octovault|$work/run|g" -e "s|== 0:700|== $EUID:700|g" lib/octovault/vault-events.sh > "$work/coordination"
cat >"$work/workers/backend" <<'WORKER'
#!/usr/bin/env bash
set -euo pipefail
source "$FIXTURE_DIR/coordination"
OV_UID=$1 OV_OP=event.handle
request=$(cat)
batch=$(jq -er '.params.batch' <<<"$request")
[[ ${OV_INTERNAL:-} == 1 ]]
case "$(jq -r '.params.event' <<<"$request")" in
    sleep) [[ -z ${OV_SYSTEM_SHUTDOWN:-} ]] ;;
    shutdown) [[ ${OV_SYSTEM_SHUTDOWN:-} == 1 ]] ;;
    *) exit 1 ;;
esac
if [[ $1 == 1003 ]]; then [[ ${0##*/} == backend ]]; else [[ ${0##*/} == priority-backend ]]; fi
# The owner that is ready first must wait for the slowest owner's preparation.
if [[ $1 == 1001 ]]; then sleep 0.3; fi
touch "$FIXTURE_DIR/started-$1"
if [[ $1 == 1002 && -e $FIXTURE_DIR/fail ]]; then
    echo '{"error":{"diagnostic_file":"/private/diagnostic.json"}}'
    exit 1
fi
ov_event_prepared "$batch"
for peer in 1001 1002 1003; do [[ -e $FIXTURE_DIR/started-$peer ]]; done
touch "$FIXTURE_DIR/closed-$1"
WORKER
chmod 755 "$work/workers/backend"
ln -s backend "$work/workers/priority-backend"
OV_SYSTEM_SHUTDOWN=1 bash "$work/guard" sleep
[[ -e $work/closed-1001 && -e $work/closed-1002 && -e $work/closed-1003 ]]
rm "$work/"{started,closed}-*
bash "$work/guard" shutdown
rm "$work/"{started,closed}-*
touch "$work/fail"
if bash "$work/guard" sleep >"$work/journal" 2>&1; then exit 1; fi
grep -q 'sleep closure was incomplete' "$work/journal"
if grep -Eq '/private|1002' "$work/journal"; then exit 1; fi
[[ -e $work/closed-1001 && ! -e $work/closed-1002 && -e $work/closed-1003 ]]
printf 'Multi-user system close coordination passed.\n'
