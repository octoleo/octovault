#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/bin" "$work/hidraw"
# Replace only the command directory and sysfs root in a private test copy.
sed -e "s|PATH=/usr/bin|PATH=$work/bin:/usr/bin|" \
    -e "s|/sys/class/hidraw|$work/hidraw|" lib/octovault/key-devices > "$work/scan"
cat > "$work/bin/gpg" <<'MOCK'
#!/bin/bash
[[ $* == *"--batch --no-tty --pinentry-mode error --with-colons --card-status all" ]] || exit 1
cat "$CARDS"
MOCK
cat > "$work/bin/udevadm" <<'MOCK'
#!/bin/bash
cat "${3#--path=}/properties"
MOCK
chmod +x "$work/bin/gpg" "$work/bin/udevadm"
export CARDS="$work/cards"
: > "$CARDS"
scan() { bash "$work/scan"; }
[[ $(scan) == '[]' ]]
first=D2760001240102010006000000010000
second=D2760001240102010006000000020000
encryption=ABCDEF1234567890ABCDEF1234567890ABCDEF12
cat > "$CARDS" <<CARDS
Reader:USB:First reader:AID:$first:openpgp-card:
serial:00000001:
fpr:signing:${encryption,,}:authentication:
AID:$second:
fpr::::
Reader:Missing:AID:bad:openpgp-card:
fpr::$encryption::
Reader:Other:AID:$first:piv-card:
fpr::$encryption::
CARDS
scan | jq -e --arg first "pgp-$first" --arg second "pgp-$second" --arg fingerprint "$encryption" '
    length == 2 and .[0].id == $first and .[0].fingerprint == $fingerprint and
    .[1].id == $second and .[1].fingerprint == ""' >/dev/null
printf 'ok - OpenPGP card identity and encryption slot are read separately\n'

usb_device() {
    local node="$work/hidraw/hidraw$1" device="$work/usb$1"
    mkdir -p "$node" "$device/interface/hid"
    ln -s "$device/interface/hid" "$node/device"
    printf 'ID_SECURITY_TOKEN=1\nID_FIDO_TOKEN=%s\n' "$2" > "$node/properties"
    printf '1050\n' > "$device/idVendor"
    if [[ -n $3 ]]; then printf '%s\n' "$3" > "$device/serial"; fi
}
: > "$CARDS"
usb_device 1 0 ignored
usb_device 2 1 ''
usb_device 3 1 000000
[[ $(scan) == '[]' ]]
usb_device 4 1 12345678
expected=$(printf '1050:12345678' | sha256sum)
scan | jq -e --arg id "usb-${expected%% *}" '
    length == 1 and .[0].id == $id and .[0].fingerprint == "" and
    (.[0].label | contains("12345678") | not)' >/dev/null
mv "$work/hidraw/hidraw4" "$work/hidraw/hidraw6"
[[ $(scan | jq -r '.[0].id') == "usb-${expected%% *}" ]]
usb_device 5 1 12345678
[[ $(scan) == '[]' ]]
printf 'ok - USB FIDO presence requires a distinct stable serial independent of device path\n'
