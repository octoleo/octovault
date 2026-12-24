#!/usr/bin/env bash
# OctoVault's Tomb adapter. Encryption and container lifecycle remain in Tomb.
# This file is sourced by the privileged worker; it never accepts an executable
# path, identity, environment, or shell command from a request.

ov_vault_field() { jq -r --arg key "$2" '.[$key] // empty' <<< "$1"; }

# A missing selection in a pre-1.5.1 record means that no application is
# closed. Reject a damaged selection even during an unattended safety lock.
ov_vault_close_app_selection() {
    jq -L "${BASH_SOURCE[0]%/*}" -er 'include "vault-close-apps"; close_app_ids | join(" ")' <<< "$1"
}

ov_vault_app_guard() {
    # The caller's closed stdin and the user identity matter: the observer
    # cannot read worker credentials, and the kernel limits whom it can signal.
    ov_as_user /usr/bin/python3 -I "${BASH_SOURCE[0]%/*}/close-apps.py" "$@"
}

ov_vault_prepare_close_app() {
    local app=$1 state=${2:-/dev/null}
    case $app in firefox|chrome|chromium|ptyxis) ;; *) return 2 ;; esac
    ov_vault_app_guard prepare "$app" </dev/null >"$state"
}

ov_vault_recheck_close_app() {
    local app=$1 state=$2
    case $app in firefox|chrome|chromium|ptyxis) ;; *) return 2 ;; esac
    [[ -s $state && ! -L $state ]] || return 2
    ov_vault_app_guard recheck "$app" <"$state" >/dev/null
}

ov_vault_guard_selected_apps() {
    local operation=$1 record=$2 selection app status=0
    local -a apps=()
    selection=$(ov_vault_close_app_selection "$record") ||
        ov_fail invalid_vault 'The vault application-close selection is invalid. Review its settings before locking.'
    [[ -n $selection ]] || return 0
    IFS=' ' read -r -a apps <<< "$selection"
    if [[ $operation == prepare ]]; then
        if [[ $selection != ptyxis ]]; then
            ov_progress applications 'Waiting for applications to finish. If a browser stays open, use its Quit command.' 20
        else
            ov_progress applications 'Waiting for the selected applications and their processes to finish.' 20
        fi
    fi
    if [[ $operation == check && -n ${OV_EVENT_APP_FAILURE_FILE:-} ]]; then
        # A new application may have appeared since the shared preparation.
        # Attribute a failed final check to that application so the other
        # vaults in this transition can still close independently.
        for app in "${apps[@]}"; do
            ov_vault_app_guard check "$app" </dev/null >/dev/null || status=$?
            if ((status != 0)); then
                printf '%s\n' "$app" > "$OV_EVENT_APP_FAILURE_FILE" ||
                    ov_fail storage_error 'Could not record the failed application check.'
                break
            fi
        done
    else
        ov_vault_app_guard "$operation" "${apps[@]}" </dev/null >/dev/null || status=$?
    fi
    case $status in
        0) return 0 ;;
        1) ov_fail applications_busy 'A selected application or one of its processes is still running or restarted. The vault has not been closed.' ;;
        3) ov_fail browser_manual_quit_required 'Quit the selected browsers using their Quit command, wait for their processes to finish, then lock the vault again.' ;;
        4) ov_fail browser_shutdown_unverified 'The browser exited, but its saved session could not be verified. Check the browser session and quit it normally before locking the vault again.' ;;
        *) ov_fail applications_unknown 'The selected applications could not be checked safely. The vault has not been closed.' ;;
    esac
}

ov_vault_prepare_close_apps() { ov_vault_guard_selected_apps prepare "$1"; }
ov_vault_check_close_apps() { ov_vault_guard_selected_apps check "$1"; }

ov_vault_temporary() {
    if [[ -z ${OV_VAULT_TEMP_DIR:-} ]]; then
        install -d -m 0700 /run/octovault
        OV_VAULT_TEMP_DIR=$(mktemp -d /run/octovault/vault.XXXXXXXX)
    fi
}

ov_vault_cleanup() {
    ov_vault_finish_fido
    if [[ -n ${OV_VAULT_PIN_RECORD:-} ]]; then ov_vault_unpin "$OV_VAULT_PIN_RECORD" || true; fi
    [[ -z ${OV_VAULT_TEMP_DIR:-} ]] || rm -rf -- "$OV_VAULT_TEMP_DIR"
    unset OV_VAULT_TEMP_DIR OV_VAULT_PASSWORD OV_VAULT_OLD_PASSWORD OV_VAULT_TOKEN_KEY
}

ov_vault_alias() {
    local id directory
    id=$(ov_vault_field "$1" id); ov_id "$id"
    directory="/run/octovault/containers/$OV_UID/$id"
    # A vault left open across an upgrade keeps its original kernel reference.
    if [[ -f $directory/vault.tomb ]] && findmnt -rn --mountpoint "$directory/vault.tomb" >/dev/null 2>&1; then
        printf '%s/vault.tomb\n' "$directory"
    else
        printf '%s/container\n' "$directory"
    fi
}

# The kernel filesystem is mounted only beneath a root-owned directory. User
# paths receive a bind exposure after their directory inode has been pinned.
ov_vault_engine_mount() {
    local id
    id=$(ov_vault_field "$1" id); ov_id "$id"
    printf '/run/octovault/mounts/%s/%s\n' "$OV_UID" "$id"
}

# Use one native list for a whole dashboard refresh or automatic close.
# An empty or unavailable list doesn't prove that a device is detached.
ov_vault_tomb_inventory() (
    local tmp
    tmp=$(mktemp -d "$OV_ROOT/.inventory.XXXXXXXX") || return 1
    trap 'rm -rf -- "$tmp"' EXIT
    OV_TOMB_TMP="$tmp" HOME="$tmp" GNUPGHOME="$tmp" \
        timeout --kill-after=1s 5s /usr/bin/zsh -f /usr/lib/octovault/tomb-runtime.zsh \
        list --get-mountpoint </dev/null 2>/dev/null
)

ov_vault_listed_mount() {
    local engine="/run/octovault/mounts/$OV_UID/$1"
    [[ $'\n'$2$'\n' == *$'\n'"$engine"$'\n'* ]] || return 1
    printf '%s\n' "$engine"
}

ov_vault_active_mount() {
    local engine
    if [[ -n $(ov_vault_field "$1" id) ]]; then
        engine=$(ov_vault_engine_mount "$1")
        if findmnt -rn --mountpoint "$engine" >/dev/null 2>&1; then printf '%s\n' "$engine"; return; fi
    fi
    ov_vault_field "$1" mountpoint
}

# Container filesystems can be prepared on another machine with root-owned
# setuid programs, file capabilities or device nodes. Their ownership is not
# evidence of trust. Verify the effective kernel flags before exposing them.
ov_vault_mount_safe() {
    local options
    options=$(findmnt -rn --mountpoint "$1" --output VFS-OPTIONS) || return 1
    [[ -n $options && $options != *$'\n'* && ,$options, == *,nosuid,* && ,$options, == *,nodev,* ]]
}

ov_vault_expose() {
    local record=$1 mountpoint engine descriptor resolved rc=0
    mountpoint=$(ov_vault_field "$record" mountpoint); engine=$(ov_vault_engine_mount "$record")
    ov_vault_mount_safe "$engine" || return 1
    exec {descriptor}< "$mountpoint" || return 1
    resolved=$(readlink -f -- "/proc/self/fd/$descriptor") || { exec {descriptor}<&-; return 1; }
    if [[ ! -d /proc/self/fd/$descriptor || $resolved != "$mountpoint" ||
          $(stat -Lc %u -- "/proc/self/fd/$descriptor") != "$OV_UID" ]]; then
        exec {descriptor}<&-; return 1
    fi
    # The directory must still be empty immediately before the bind. Content
    # written underneath later remains independent and is never reconciled.
    if [[ -n $(find "/proc/self/fd/$descriptor/" -mindepth 1 -maxdepth 1 -print -quit) ]]; then
        exec {descriptor}<&-; return 1
    fi
    # util-linux's move_mount path can reject this procfs magic-link target.
    # Use mount(2) for this bind so it reaches the already checked directory.
    LIBMOUNT_FORCE_MOUNT2=always mount --no-canonicalize --bind \
        "$engine" "/proc/self/fd/$descriptor" >&2 || rc=$?
    exec {descriptor}<&-
    ((rc==0)) || return "$rc"
    [[ $(stat -Lc '%d:%i' -- "$mountpoint") == $(stat -Lc '%d:%i' -- "$engine") ]] &&
        ov_vault_mount_safe "$mountpoint"
}

ov_vault_backing() {
    local alias
    # Tests and legacy imported objects without an id use their original file.
    if [[ -n $(ov_vault_field "$1" id) ]]; then
        alias=$(ov_vault_alias "$1")
        if [[ -f $alias ]] && findmnt -rn --mountpoint "$alias" >/dev/null 2>&1; then
            printf '%s\n' "$alias"; return
        fi
    fi
    ov_vault_field "$1" file
}

ov_vault_pin() {
    local record=$1 file alias descriptor resolved identity alias_identity
    file=$(ov_vault_field "$record" file)
    ov_vault_user_path "$file" >/dev/null
    ov_as_user test -w "$file" || ov_fail permission_denied "The container must be writable by your account."
    # Opening read-only cannot create or truncate an attacker-swapped target.
    exec {descriptor}< "$file" || ov_fail unavailable "The container could not be opened."
    resolved=$(readlink -f -- "/proc/self/fd/$descriptor")
    if [[ ! -f /proc/self/fd/$descriptor || $resolved != "$file" ||
          $(stat -Lc %u -- "/proc/self/fd/$descriptor") != "$OV_UID" ]]; then
        exec {descriptor}<&-
        ov_fail unsafe_container "The container must be a regular file owned by your account at its registered path."
    fi
    identity=$(stat -Lc '%d:%i' -- "/proc/self/fd/$descriptor")
    alias=$(ov_vault_alias "$record")
    install -d -m 0700 /run/octovault/containers "/run/octovault/containers/$OV_UID" "$(dirname -- "$alias")"
    if findmnt -rn --mountpoint "$alias" >/dev/null 2>&1; then
        alias_identity=$(stat -Lc '%d:%i' -- "$alias")
        exec {descriptor}<&-
        [[ $identity == "$alias_identity" ]] || ov_fail busy "Another inode is still pinned for this vault. Close it before replacing its container file."
    else
        : > "$alias"; chmod 0600 "$alias"
        if ! mount --no-canonicalize --bind "/proc/self/fd/$descriptor" "$alias" >&2; then
            exec {descriptor}<&-; rm -f -- "$alias"
            ov_fail mount_failed "Could not pin the container securely for the privileged operation."
        fi
        exec {descriptor}<&-
    fi
    OV_VAULT_CONTAINER_ALIAS=$alias
    OV_VAULT_PIN_RECORD=$record
}

ov_vault_unpin() {
    local alias loops
    alias=$(ov_vault_alias "$1")
    [[ -f $alias ]] || return 0
    loops=$(losetup --noheadings --output NAME --associated "$alias" 2>/dev/null) || return 1
    [[ -z $loops ]] || return 0
    if findmnt -rn --mountpoint "$alias" >/dev/null 2>&1; then
        umount -- "$alias" >&2 || return 1
    fi
    rm -f -- "$alias"
    rmdir -- "$(dirname -- "$alias")" 2>/dev/null || true
}

# Write keys/images through the user's identity. Privileged operations never
# follow a user-controlled output symlink when publishing an encrypted key.
ov_vault_publish() {
    local input=$1 output=$2 replace=${3:-false} temporary
    temporary=$(ov_as_user mktemp "$(dirname -- "$output")/.octovault-key.XXXXXXXX") || return 1
    if ! cat -- "$input" | ov_as_user tee -- "$temporary" >/dev/null ||
        ! ov_as_user cat -- "$temporary" | cmp -s - "$input" || ! ov_as_user sync -f -- "$temporary"; then
        ov_as_user rm -f -- "$temporary"; return 1
    fi
    if [[ $replace == true ]]; then
        ov_as_user mv -fT -- "$temporary" "$output" || { ov_as_user rm -f -- "$temporary"; return 1; }
    else
        ov_as_user mv -nT -- "$temporary" "$output" || return 1
        if [[ -e $temporary ]]; then ov_as_user rm -f -- "$temporary"; return 1; fi
    fi
}

ov_vault_image_extract() {
    local image=$1 output=$2 rc=0
    ov_vault_temporary
    ov_as_user cat -- "$image" > "$OV_VAULT_TEMP_DIR/carrier.jpg" || return 1
    ov_vault_open_secret
    /usr/libexec/octovault/steghide extract "$OV_VAULT_TEMP_DIR/carrier.jpg" "$output" >&2 || rc=$?
    ov_secret_close
    return "$rc"
}

ov_vault_image_embed() {
    local key=$1 image=$2 output=$3 rc=0
    ov_vault_temporary
    # Tomb's carrier format omits public armor headers; the encrypted payload
    # remains protected. The trusted PTY helper keeps steghide passwords out
    # of argv (Tomb's own bury/exhume currently pass them with -p).
    awk '/^-----/ {next} /^Version/ {next} {print}' "$key" > "$OV_VAULT_TEMP_DIR/steg-payload"
    ov_as_user cat -- "$image" > "$OV_VAULT_TEMP_DIR/carrier.jpg" || return 1
    ov_secret_fd "$OV_VAULT_PASSWORD"
    /usr/libexec/octovault/steghide embed "$OV_VAULT_TEMP_DIR/carrier.jpg" "$OV_VAULT_TEMP_DIR/steg-payload" "$output" >&2 || rc=$?
    ov_secret_close
    return "$rc"
}

ov_vault_text_embed() {
    local key=$1 cipher=$2 output=$3
    ov_vault_temporary
    ov_as_user cat -- "$cipher" > "$OV_VAULT_TEMP_DIR/cloak-cipher" || return 1
    /usr/libexec/octovault/text-carrier encode "$key" "$OV_VAULT_TEMP_DIR/cloak-cipher" "$output"
}

ov_vault_plain_key() {
    local record=$1 auth key
    auth=$(ov_vault_field "$record" auth); key=$(ov_vault_field "$record" key_file)
    ov_vault_temporary
    OV_VAULT_MATERIALIZED_KEY="$OV_VAULT_TEMP_DIR/$(ov_new_id).key"
    case $auth in
        image) ov_vault_image_extract "$key" "$OV_VAULT_MATERIALIZED_KEY" || ov_fail key_failed "The image could not be unlocked." ;;
        text)
            ov_as_user cat -- "$key" > "$OV_VAULT_TEMP_DIR/cloaked.txt" || ov_fail key_failed "The text carrier cannot be read."
            ov_as_user cat -- "$(ov_vault_field "$record" cipher_file)" > "$OV_VAULT_TEMP_DIR/cloak-cipher" || ov_fail key_failed "The cipher file cannot be read."
            /usr/libexec/octovault/text-carrier decode "$OV_VAULT_TEMP_DIR/cloaked.txt" "$OV_VAULT_TEMP_DIR/cloak-cipher" "$OV_VAULT_MATERIALIZED_KEY" >&2 ||
                ov_fail key_failed "The text key could not be decoded; verify the cipher file and installed encryption extras."
            ;;
        *) ov_as_user cat -- "$key" > "$OV_VAULT_MATERIALIZED_KEY" || ov_fail key_failed "The encrypted key cannot be read by your account." ;;
    esac
}

ov_vault_clean_path() {
    local path=$1
    [[ $path == /* && $path != *$'\n'* && $path != *$'\r'* && $path != *$'\t'* ]] ||
        ov_fail invalid_path "Use an absolute path without control characters."
    [[ $path != / && $path != */../* && $path != */.. && $path != */./* ]] ||
        ov_fail invalid_path "The filesystem root and relative path components are not allowed."
    printf '%s\n' "$path"
}

ov_vault_user_path() {
    local path canonical parent
    path=$(ov_vault_clean_path "$1") || return
    if [[ -e $path || -L $path ]]; then
        [[ ! -L $path ]] || ov_fail unsafe_path "Symbolic links cannot be used here."
        canonical=$(realpath -e -- "$path") || ov_fail invalid_path "The path cannot be resolved."
        ov_as_user test -r "$canonical" || ov_fail permission_denied "The path is not accessible to your account."
    else
        parent=$(realpath -e -- "$(dirname -- "$path")") || ov_fail invalid_path "The parent directory does not exist."
        ov_as_user test -w "$parent" || ov_fail permission_denied "The parent directory is not writable by your account."
        canonical="$parent/$(basename -- "$path")"
    fi
    printf '%s\n' "$canonical"
}

ov_vault_relative() {
    local value=$1 part
    [[ -n $value && $value != /* && $value != *$'\n'* && $value != *$'\r'* && $value != *$'\t'* ]] ||
        ov_fail invalid_path "A nonempty relative path is required."
    local -a parts
    IFS=/ read -r -a parts <<< "$value"
    for part in "${parts[@]}"; do
        [[ -n $part && $part != . && $part != .. ]] || ov_fail invalid_path "Relative paths cannot contain empty, dot or parent components."
    done
    [[ ${parts[0]} != bind-hooks && ${parts[0]} != exec-hooks && ${parts[0]} != .octovault ]] ||
        ov_fail reserved_path "This name is reserved for vault metadata."
    [[ $value != *'__ESC_SPACE__'* && $value != *'\ '* ]] ||
        ov_fail invalid_path "This path cannot be represented faithfully by the native folder-mapping format."
    printf '%s\n' "$value"
}

ov_vault_mib() {
    local size=$1
    # JSON serializers may render 0.05 as 0.050000000000000003, or use
    # scientific notation. Validate the entire token before applying bounds.
    [[ ${#size} -le 128 && $size =~ ^[0-9]+([.][0-9]+)?([eE][+-]?[0-9]+)?$ ]] ||
        ov_fail invalid_size "Size must be a positive decimal number of GB."
    awk -v gb="$size" 'BEGIN {m=gb*1000000000/1048576; n=int(m); if(n<m)n++; if(n<10||n>2147483647)exit 1; printf "%.0f\n",n}' ||
        ov_fail invalid_size "The requested size is outside the supported range."
}

# Interpret only documented GnuPG status records. Raw stderr and credentials
# never become GUI messages or activity history. Numeric errors use libgpg-error
# codes (the low 16 bits), independent of the source component.
ov_vault_auth_failure() {
    local status=$1 rc=$2 reason code message
    reason=$(awk '
      $1=="[GNUPG:]" {
        if ($2=="SC_OP_FAILURE" && $3==1) cancelled=1
        if ($2=="SC_OP_FAILURE" && $3==2) bad_pin=1
        if ($2=="NO_SECKEY") missing=1
        if ($2=="BAD_PASSPHRASE" || $2=="MISSING_PASSPHRASE") passphrase=1
        if ($2=="INV_RECP" && $3==10) untrusted=1
        if ($2=="ERROR" || $2=="FAILURE") {
          split($4, parts, "_"); value=parts[1]
          if (value ~ /^[0-9]+$/) {
            value=value % 65536
            if (value==99 || value==198) cancelled=1
            if (value==85) pinentry=1
            if (value==87) bad_pin=1
            if (value==112) card=1
          }
        }
      }
      END {
        if (cancelled) print "cancelled"
        else if (bad_pin) print "bad_pin"
        else if (pinentry) print "pinentry"
        else if (card) print "card"
        else if (missing) print "missing"
        else if (untrusted) print "untrusted"
        else if (passphrase) print "passphrase"
      }' "$status")
    rm -f -- "$status"
    if [[ $rc == 124 || $rc == 137 ]]; then
        code=authentication_timeout; message="Authentication timed out. Check the PIN or passphrase window, connect your security key if needed, and try again."
    else
        case $reason in
            cancelled) code=authentication_cancelled; message="Authentication was cancelled. Try again when you are ready to enter your PIN or passphrase." ;;
            bad_pin) code=incorrect_pin; message="The security key rejected the PIN. Check it before trying again; repeated incorrect PINs can block the key." ;;
            pinentry) code=pinentry_unavailable; message="GnuPG could not open its PIN or passphrase window. Check your desktop GnuPG pinentry setup and try again." ;;
            card) code=token_missing; message="The required security key is not available. Connect it and try again." ;;
            missing) code=private_key_missing; message="The matching private OpenPGP key is unavailable. Connect its security key or restore the private key using your OpenPGP key manager." ;;
            untrusted) code=key_untrusted; message="GnuPG does not trust this public key for encryption. Verify its fingerprint and certify it in your OpenPGP key manager, then try again." ;;
            passphrase) code=incorrect_passphrase; message="GnuPG could not unlock the private key with that passphrase. Check the passphrase and try again." ;;
            *) code=authentication_failed; message="GnuPG could not verify this key. Check that its private key or security key is available and that the PIN or passphrase prompt can open." ;;
        esac
    fi
    ov_fail "$code" "$message"
}

ov_vault_require_token() {
    local expected=${1:-} card fingerprint serial secrets binding status
    ov_vault_temporary
    status="$OV_VAULT_TEMP_DIR/card-status"
    ov_progress authentication "Checking the connected OpenPGP security key" 1
    if ! card=$(ov_as_user timeout --foreground --signal=TERM --kill-after=5 15 \
        gpg --no-options --batch --no-tty --status-fd 2 --with-colons --card-status 2> "$status"); then
        rm -f -- "$status"
        ov_fail token_missing "No usable OpenPGP security key was found. Connect a key with its OpenPGP application enabled, then try again."
    fi
    fingerprint=$(awk -F: '$1=="fpr" {print toupper($3);exit}' <<< "$card")
    # GnuPG can prefix the AID with a reader name containing colons.
    serial=$(awk -F: '
      $1=="AID" {print toupper($2);exit}
      $1=="Reader" && NF>=6 && $(NF-3)=="AID" && $(NF-1)=="openpgp-card" {
          print toupper($(NF-2));exit
      }' <<< "$card")
    [[ $fingerprint =~ ^([[:xdigit:]]{40}|[[:xdigit:]]{64})$ && -n ${fingerprint//0/} ]] ||
        ov_fail token_unconfigured "The connected security key has no OpenPGP encryption key. Set up or restore that key with your OpenPGP key manager first."
    [[ $serial =~ ^[[:xdigit:]]{16,64}$ ]] || ov_fail token_unconfigured "The connected OpenPGP security key could not be identified. Check its setup in your OpenPGP key manager."
    expected=${expected%!}
    [[ -z $expected || ${expected^^} == "$fingerprint" ]] ||
        ov_fail token_mismatch "The connected security key does not match this vault. Connect the matching key and try again."
    if ! secrets=$(ov_as_user timeout --foreground --signal=TERM --kill-after=5 15 \
        gpg --no-options --batch --no-tty --with-colons --with-fingerprint --with-subkey-fingerprint \
        --list-secret-keys -- "$fingerprint" 2> "$status"); then
        rm -f -- "$status"
        ov_fail private_key_missing "GnuPG cannot use the security key's private encryption key. Check the card association in your OpenPGP key manager."
    fi
    # GnuPG doc/DETAILS field 15 contains the token serial for sec/ssb.
    # An empty field or '+' represents a local secret, not proof of a token.
    binding=$(awk -F: -v wanted="$fingerprint" '
      $1=="sec" || $1=="ssb" {serial=toupper($15)}
      $1=="fpr" && toupper($10)==wanted {print serial;exit}' <<< "$secrets")
    rm -f -- "$status"
    [[ $binding == "$serial" ]] ||
        ov_fail token_not_bound "The selected private key is not bound to the connected security key in GnuPG. Use its card-backed encryption key; a software private-key copy cannot satisfy security-key authentication."
    OV_VAULT_TOKEN_FINGERPRINT=$fingerprint
}

ov_vault_auth_preflight() {
    local recipient=$1 require_token=$2 existing_key=${3:-} fingerprint='' card_fingerprint=''
    local keys state trust selected card_usable primary_usable status encrypted challenge decrypted actual rc=0 exact=no
    [[ $require_token == true || $require_token == false ]] || ov_fail invalid_auth "The security-key requirement must be true or false."
    if [[ -z $existing_key || -n $recipient ]]; then
        [[ $recipient =~ ^([[:xdigit:]]{40}|[[:xdigit:]]{64})!?$ ]] ||
            ov_fail invalid_recipient "Choose a complete OpenPGP encryption-key fingerprint."
        fingerprint=${recipient%!}; fingerprint=${fingerprint^^}
        [[ -n ${fingerprint//0/} ]] || ov_fail invalid_recipient "Choose a valid OpenPGP encryption-key fingerprint."
        recipient=${recipient^^}
        [[ $recipient != *! ]] || exact=yes
    fi
    ov_vault_temporary
    status="$OV_VAULT_TEMP_DIR/auth-status"
    if [[ $require_token == true ]]; then
        ov_vault_require_token
        card_fingerprint=$OV_VAULT_TOKEN_FINGERPRINT
    fi
    if [[ -z $existing_key ]]; then
        if ! keys=$(ov_as_user timeout --foreground --signal=TERM --kill-after=5 15 \
            gpg --no-options --batch --no-tty --with-colons --with-fingerprint --with-subkey-fingerprint \
            --list-keys -- "$fingerprint" 2> "$status"); then
            rm -f -- "$status"
            ov_fail public_key_missing "The selected public OpenPGP key is missing from your keyring. Import its matching public key, then choose it again."
        fi
        # Tomb checks primary-key validity before forge. Check it here, plus
        # expiration, encryption usage and the exact requested fingerprint.
        state=$(awk -F: -v wanted="$fingerprint" -v card="$card_fingerprint" -v exact="$exact" -v now="$(date +%s)" '
          $1=="pub" || $1=="sub" {
            usable=($2 !~ /^[redi]/ && $12 !~ /D/ && ($7=="" || $7==0 || $7>now))
            if ($1=="pub") {trust=$2; primary=usable}
            encryption=($12 ~ /e/ || ($1=="pub" && exact=="no" && $12 ~ /E/))
          }
          $1=="fpr" {
            if (toupper($10)==wanted && usable && encryption) selected=1
            if (toupper($10)==card && usable && encryption) matched=1
          }
          END {printf "%s %d %d %d\n", (trust=="" ? "-" : trust),selected,matched,primary}' <<< "$keys")
        read -r trust selected card_usable primary_usable <<< "$state"
        [[ $primary_usable == 1 && $selected == 1 ]] || ov_fail key_unusable "The selected OpenPGP key cannot encrypt. Choose a current encryption key that is not expired, revoked or disabled."
        [[ $trust == [mfuws] ]] || ov_fail key_untrusted "The selected public key is not trusted for vault encryption. Verify its fingerprint and certify it in your OpenPGP key manager, then try again."
        if [[ $require_token == true ]]; then
            [[ $card_usable == 1 && ( $exact == no || $fingerprint == "$card_fingerprint" ) ]] ||
                ov_fail token_mismatch "The connected security key does not match the selected encryption key. Connect the matching key or detect the intended key again."
            recipient="$card_fingerprint!"
        fi
        challenge="OctoVault authentication check $(ov_new_id)"
        encrypted="$OV_VAULT_TEMP_DIR/auth-challenge.gpg"
        ov_progress authentication "Verifying access to your OpenPGP key; enter its PIN or passphrase and touch the key if requested" 2
        printf '%s' "$challenge" | ov_as_user timeout --foreground --signal=TERM --kill-after=5 30 \
            gpg --no-options --batch --no-tty --status-fd 2 --output - --encrypt --recipient "$recipient" \
            > "$encrypted" 2> "$status" || rc=$?
        ((rc==0)) || ov_vault_auth_failure "$status" "$rc"
        decrypted=$(ov_as_user timeout --foreground --signal=TERM --kill-after=5 120 \
            gpg --no-options --batch --no-tty --status-fd 2 --output - --decrypt < "$encrypted" 2> "$status") || rc=$?
        rm -f -- "$encrypted"
        ((rc==0)) || ov_vault_auth_failure "$status" "$rc"
        [[ $decrypted == "$challenge" ]] || ov_fail authentication_failed "The OpenPGP verification did not return the expected result. No new vault has been allocated."
        unset challenge decrypted
    else
        ov_progress authentication "Verifying your existing encrypted vault key; enter its PIN or passphrase if requested" 2
        ov_as_user cat -- "$existing_key" | ov_as_user timeout --foreground --signal=TERM --kill-after=5 120 \
            gpg --no-options --batch --no-tty --status-fd 2 --output - --decrypt > /dev/null 2> "$status" || rc=$?
        ((rc==0)) || ov_vault_auth_failure "$status" "$rc"
    fi
    actual=$(awk '$1=="[GNUPG:]" && $2=="DECRYPTION_KEY" {print toupper($3);exit}' "$status")
    rm -f -- "$status"
    [[ $actual =~ ^([[:xdigit:]]{40}|[[:xdigit:]]{64})$ ]] ||
        ov_fail invalid_key "The selected file or key did not authenticate with an OpenPGP private key. Choose an OpenPGP-encrypted vault key."
    [[ $require_token != true || $actual == "$card_fingerprint" ]] ||
        ov_fail token_mismatch "The encrypted vault key belongs to a different OpenPGP key than the connected security key."
    if [[ $require_token == true ]]; then OV_VAULT_AUTH_RECIPIENT="$card_fingerprint!"
    else OV_VAULT_AUTH_RECIPIENT=${recipient:-$actual!}; fi
}

ov_vault_auth_check() {
    local recipient require_token reuse key=''
    ov_vault_secure_swap "$(ov_param swap_policy)"
    recipient=$(ov_param recipient); require_token=$(ov_param require_token false); reuse=$(ov_param use_existing_key false)
    jq -e '((.require_token//false)|type=="boolean") and ((.use_existing_key//false)|type=="boolean")' <<< "$OV_PARAMS" >/dev/null ||
        ov_fail invalid_auth "The security-key and existing-key options must be true or false."
    if [[ $reuse == true ]]; then
        key=$(ov_vault_user_path "$(ov_require key_file)")
        [[ -f $key ]] || ov_fail invalid_key "Choose an existing encrypted vault key file."
    fi
    ov_vault_auth_preflight "$recipient" "$require_token" "$key"
    ov_ok "$(jq -n --arg recipient "$OV_VAULT_AUTH_RECIPIENT" --argjson token "$require_token" '{verified:true,recipient:$recipient,require_token:$token}')"
}

# Validate JSON before shell extraction: command substitutions strip trailing
# newlines, and Bash variables cannot represent a NUL byte.
ov_vault_validate_filename() {
    jq -er --arg field "$1" '.[$field] | select(type=="string" and length>0 and length<=200 and
        .!="." and .!=".." and (contains("/") | not) and (explode | all(. >= 32 and . != 127)))' <<< "$OV_PARAMS" >/dev/null ||
        ov_fail invalid_name "Use a filename of up to 200 characters without slashes or control characters."
}

# The desktop selects a directory, while scripts may supply a complete path.
ov_vault_create_path() {
    local name directory file
    ov_vault_validate_filename name
    name=$(ov_param name)
    directory=$(ov_param directory); file=$(ov_param file)
    [[ -z $directory || -z $file ]] || ov_fail invalid_path "Choose a storage folder or a complete container filename, not both."
    if [[ -n $directory ]]; then
        directory=$(ov_vault_user_path "$directory")
        [[ -d $directory ]] || ov_fail invalid_path "Select an existing folder in which to store the vault."
        ov_as_user test -w "$directory" || ov_fail permission_denied "The storage folder is not writable by your account."
        file="$directory/$name"
    else
        [[ -n $file ]] || ov_fail invalid_request "Choose the folder in which to store the vault."
    fi
    file=$(ov_vault_user_path "$file")
    OV_PARAMS=$(jq --arg file "$file" '.file=$file' <<< "$OV_PARAMS")
}

ov_vault_managed_key_directory() {
    local id=$1 directory="$OV_HOME/.local/share/octovault/keys" path
    ov_id "$id"
    # Everything is created and permissioned under the user's identity. No
    # privileged writer follows a user-controlled key-directory symlink.
    for path in "$directory" "$directory/$id"; do
        [[ ! -L $path ]] || ov_fail unsafe_path "The managed key folder cannot be a symbolic link."
        ov_as_user install -d -m 0700 -- "$path" || ov_fail permission_denied "Could not create the private key folder."
        [[ -d $path && $(stat -c %u -- "$path") == "$OV_UID" ]] || ov_fail unsafe_path "The private key folder must belong to your account."
        ov_as_user chmod 0700 -- "$path" || ov_fail permission_denied "Could not secure the private key folder."
    done
    printf '%s\n' "$directory/$id"
}

# Tomb sees mounted vaults. A partially detached container can retain its
# loop device, and an empty association lookup alone cannot prove closure.
# Return 0 for attached, 1 for detached and 2 for inconsistent or unknown.
ov_vault_attached() {
    local file loops engine='' public path
    file=$(ov_vault_backing "$1") || return 2
    [[ $file == /* ]] || return 2
    loops=$(losetup --noheadings --output NAME --associated "$file" 2>/dev/null) || return 2
    [[ -z $loops ]] || return 0
    public=$(ov_vault_field "$1" mountpoint) || return 2
    [[ $public == /* ]] || return 2
    if [[ -n $(ov_vault_field "$1" id) ]]; then
        engine=$(ov_vault_engine_mount "$1") || return 2
    fi
    for path in "$engine" "$public"; do
        [[ -n $path ]] || continue
        if findmnt -rn --mountpoint "$path" >/dev/null 2>&1; then return 2
        elif [[ $? != 1 ]]; then return 2; fi
    done
    return 1
}

# Unknown kernel state is never equivalent to a safely closed container.
ov_vault_require_closed() {
    local state=0
    ov_vault_attached "$1" || state=$?
    case $state in
        0) ov_fail busy "The container is still attached; close it before continuing." ;;
        1) return 0 ;;
        *) ov_fail state_unknown "The encrypted device state could not be verified." ;;
    esac
}

ov_vault_is_open() {
    local record=$1 file mountpoint=${2:-} source device loops loop
    file=$(ov_vault_backing "$record")
    # A native inventory may already have identified the private mount.
    [[ -n $mountpoint ]] || mountpoint=$(ov_vault_active_mount "$record")
    [[ -n $mountpoint && -n $file ]] || return 1
    source=$(findmnt -rn --mountpoint "$mountpoint" --output SOURCE 2>/dev/null) || return 1
    source=${source%%\[*}
    [[ $source == /dev/mapper/* || $source == /dev/dm-* ]] || return 1
    device=$(cryptsetup status "$source" 2>/dev/null | awk '$1=="device:" {print $2}') || return 1
    [[ -n $device ]] || return 1
    device=$(readlink -f -- "$device") || return 1
    loops=$(losetup --noheadings --output NAME --associated "$file" 2>/dev/null) || return 1
    while IFS= read -r loop; do
        [[ -n $loop ]] || continue
        [[ $(readlink -f -- "$loop") == "$device" ]] && return 0
    done <<< "$loops"
    return 1
}

# Tomb accepts a mapper-hash selector. Selecting only a basename could close
# another vault with the same filename on a different device or account.
ov_vault_is_exposed() {
    local record=$1 user_mount engine=${2:-}
    if [[ -z $engine ]]; then
        engine=$(ov_vault_active_mount "$record")
        ov_vault_is_open "$record" "$engine" || return 1
    fi
    user_mount=$(ov_vault_field "$record" mountpoint)
    findmnt -rn --mountpoint "$user_mount" >/dev/null 2>&1 || return 1
    [[ $(stat -Lc '%d:%i' -- "$user_mount") == $(stat -Lc '%d:%i' -- "$engine") ]]
}

ov_vault_selector() {
    local source selector
    source=$(findmnt -rn --mountpoint "$(ov_vault_active_mount "$1")" --output SOURCE) || return 1
    source=${source%%\[*}; selector=${source%.*}; selector=${selector##*.}
    [[ $selector =~ ^[a-fA-F0-9]{64}$ ]] || return 1
    printf '%s\n' "$selector"
}

# Report native mappings only while their metadata is visible. A missing
# mapping file means no mapped locations, not that the container has no files.
ov_vault_protected_locations() (
    local record=$1 mountpoint hook source relative active result='[]' i
    local -a bindings=()
    mountpoint=$(ov_vault_field "$record" mountpoint); hook="$mountpoint/bind-hooks"
    if [[ ! -e $hook && ! -L $hook ]]; then printf '[]\n'; return; fi
    if [[ ! -f $hook || -L $hook ]]; then printf 'null\n'; return; fi
    # The empty terminator distinguishes a complete parse from partial output
    # when a user replaces the native mapping file during an inventory read.
    mapfile -d '' -t bindings < <(ov_vault_read_binds "$hook" 2>/dev/null && printf '\0')
    if ((${#bindings[@]} % 2 != 1)) || [[ -n ${bindings[-1]} ]]; then printf 'null\n'; return; fi
    unset 'bindings[-1]'
    # Invalid native paths make this read-only inspection unavailable. Do not
    # publish a failure report or modify the worker's first-error state.
    unset OV_ERROR_FILE
    for ((i=0; i<${#bindings[@]}; i+=2)); do
        relative=${bindings[i]}; source=${bindings[i+1]}
        if ! (ov_vault_relative "$relative" >/dev/null 2>&1) ||
           ! (ov_vault_relative "$source" >/dev/null 2>&1); then
            printf 'null\n'; return
        fi
        source="$OV_HOME/$source"; active=false
        ov_vault_mapping_matches "$record" "$source" "$relative" >/dev/null 2>&1 && active=true
        result=$(jq -c --arg source "$source" --arg relative "$relative" --argjson active "$active" \
            '. + [{source:$source,relative:$relative,active:$active}]' <<< "$result")
    done
    printf '%s\n' "$result"
)

# Stop at the first user entry without traversing folders or exposing names.
# A new vault may contain Tomb's visit records, indexes and filesystem metadata.
ov_vault_has_contents() {
    local found
    if ! found=$(ov_as_user find "$1" -mindepth 1 -maxdepth 1 \
        ! \( -name lost+found -o -name .octovault -o -name bind-hooks -o -name exec-hooks \
        -o -name .uid -o -name .tty -o -name .host -o -name .last -o -name .noindex \
        -o -name .recoll -o -name .updatedb -o -name .swish -o -name .swishrc \
        -o -name .cleanexit \) -printf 1 -quit 2>/dev/null); then
        printf 'null\n'
    elif [[ $found == 1 ]]; then printf 'true\n'
    else printf 'false\n'; fi
}

ov_vault_status() {
    local record=$1 status=closed usage='null' mountpoint
    local pending='[]' id locations=null has_contents=null scripts='{"exec_hook_state":null,"native_scripts":null}'
    local active
    active=$(ov_vault_swap_active) || active=null
    # The hardware wrapper is private even after dashboard authorization.
    # Show which method is active without revealing the protected copy.
    record=$(jq -L "${BASH_SOURCE[0]%/*}" --argjson active "$active" '
        include "vault-prompt";
        saved_prompt | .swap_active=$active | if (.fido2|type)=="object" then
            .fido2_credential=.fido2.credential | .fido2_generation=(.fido2_generation // .fido2.credential) |
            .fido2_version=.fido2.version
        else del(.fido2_credential,.fido2_generation,.fido2_version) end | del(.fido2)' <<< "$record")
    id=$(ov_vault_field "$record" id)
    if [[ -n $id ]]; then
        pending=$(ov_migration_list "$id" | jq '[.[] | select(.stage != "complete" and .stage != "rolled_back")]')
    fi
    if [[ ${OV_VAULT_INVENTORY_BUSY:-false} == true ]]; then
        jq --argjson pending "$pending" \
            '. + {status:"unknown",status_reason:"operation_in_progress",usage:null,pending_migrations:$pending,protected_locations:null,has_contents:null,exec_hook_state:null,native_scripts:null}' <<< "$record"
        return
    fi
    mountpoint=$(ov_vault_listed_mount "$id" "${2:-}") || mountpoint=$(ov_vault_active_mount "$record")
    if ov_vault_is_open "$record" "$mountpoint"; then
        status=open
        usage=$(df -B1 --output=size,used,avail,pcent -- "$mountpoint" 2>/dev/null | tail -n 1 |
            awk '{gsub(/%/,"",$4);printf "{\"total\":%s,\"used\":%s,\"available\":%s,\"percent\":%s}",$1,$2,$3,$4}')
        [[ -n $usage ]] || usage=null
    else
        local state=0
        ov_vault_attached "$record" || state=$?
        case $state in
            0) status=attention ;;
            1)
                if [[ ! -f $(ov_vault_field "$record" file) ]]; then status=missing
                elif [[ $(ov_vault_field "$record" creation_state) == initializing ]]; then status=incomplete
                fi
                ;;
            *) status=unknown ;;
        esac
    fi
    if [[ $status == open ]] && ov_vault_is_exposed "$record" "$mountpoint"; then
        mountpoint=$(ov_vault_field "$record" mountpoint)
        has_contents=$(ov_vault_has_contents "$mountpoint")
        locations=$(ov_vault_protected_locations "$record")
        scripts=$(ov_vault_script_status "$mountpoint")
    fi
    jq --argjson has_contents "$has_contents" --argjson scripts "$scripts" --arg status "$status" --argjson usage "$usage" --argjson pending "$pending" --argjson locations "$locations" \
        '. + $scripts + {status:$status,usage:$usage,pending_migrations:$pending,protected_locations:$locations,has_contents:$has_contents}' <<< "$record"
}

ov_vault_verify_luks_key() {
    # Tomb captures GPG's binary output in a zsh command substitution, which
    # preserves NUL bytes and discards trailing newlines. Apply that same
    # transformation when testing a LUKS keyslot without activating a mapping.
    /usr/bin/zsh -f -c 'typeset key; key=$(cat) || exit; print -rn -- "$key"; unset key' |
        timeout --foreground --signal=TERM --kill-after=2 45 cryptsetup open --type luks --test-passphrase --key-file - "$1"
}

ov_vault_verify_recovery_passphrase() {
    local record=$1
    [[ $(ov_vault_field "$record" auth) != gpg ]] || ov_fail invalid_auth 'FIDO2 enrollment needs a passphrase-protected Tomb key.'
    jq -e '.password | type == "string" and length > 0' <<< "$OV_PARAMS" >/dev/null ||
        ov_fail password_required 'Enter the original Tomb passphrase to change this security key enrollment.'
    ov_vault_password
    [[ -n $OV_VAULT_PASSWORD ]] || ov_fail password_required 'Enter the original Tomb passphrase.'
    ov_vault_plain_key "$record"
    ov_vault_verify_materialized_key "$record" "$OV_VAULT_MATERIALIZED_KEY"
}

# Verify the exact private working copy before publishing it. The passphrase
# comes from either the typed secret or the hardware descriptor. No clear key
# is written to a file and the registered container is never opened or altered.
ov_vault_verify_materialized_key() {
    local record=$1 key=$2 rc=0 status failure=''
    # Tomb removes the public PGP armor when burying a key in an image and
    # restores it when opening that vault. GPG needs the same representation;
    # prepare it only for this check, without changing the carrier or key.
    if [[ $(ov_vault_field "$record" auth) == image ]] &&
        ! LC_ALL=C grep -aq '^-----BEGIN PGP MESSAGE-----[[:space:]]*$' "$key"; then
        {
            printf '%s\n\n' '-----BEGIN PGP MESSAGE-----'
            cat -- "$key"
            printf '\n%s\n' '-----END PGP MESSAGE-----'
        } > "$OV_VAULT_TEMP_DIR/verify-image.key"
        key="$OV_VAULT_TEMP_DIR/verify-image.key"
    fi
    ov_vault_pin "$record"
    ov_vault_open_secret
    ov_vault_temporary
    status="$OV_VAULT_TEMP_DIR/verify-gpg.status"
    install -d -m 0700 "$OV_VAULT_TEMP_DIR/verify-gpg"
    local -a decrypt=(timeout --foreground --signal=TERM --kill-after=2 30 gpg --no-options --homedir "$OV_VAULT_TEMP_DIR/verify-gpg"
        --no-symkey-cache --batch --no-tty --pinentry-mode loopback --passphrase-fd "$OV_SECRET_FD"
        --status-fd 3 --output - --decrypt "$key")
    local -a checked
    # A substituted file encrypted with a known password must fail. Capture
    # both exit statuses even under errexit and pipefail.
    if ov_vault_run_key_tool "${decrypt[@]}" 3>"$status" 2>/dev/null |
        ov_vault_verify_luks_key "$OV_VAULT_CONTAINER_ALIAS" >/dev/null 2>&1; then
        checked=("${PIPESTATUS[@]}")
    else
        checked=("${PIPESTATUS[@]}")
    fi
    rc=${checked[0]}
    ov_secret_close
    gpgconf --homedir "$OV_VAULT_TEMP_DIR/verify-gpg" --kill all >/dev/null 2>&1 || true
    if ((rc==124 || rc==137)); then
        failure=verification_timeout
    elif ((rc!=0)); then
        failure=key_verification_failed
        if LC_ALL=C grep -Eq '^\[GNUPG:\] (BAD_PASSPHRASE( |$)|ERROR symkey_decrypt\.maybe_error 11_BAD_PASSPHRASE$)' "$status"; then
            failure=invalid_password
        fi
    elif ((checked[1] != 0)) || ! LC_ALL=C grep -qx '\[GNUPG:\] DECRYPTION_OKAY' "$status"; then
        failure=key_verification_failed
    fi
    rm -f -- "$OV_VAULT_TEMP_DIR/verify-image.key" "$status"
    case $failure in
        invalid_password) ov_fail invalid_password 'The passphrase could not unlock this Tomb key. No changes were saved.' ;;
        verification_timeout) ov_fail verification_timeout 'Tomb key verification timed out. No changes were saved.' ;;
        key_verification_failed) ov_fail key_verification_failed 'OctoVault could not verify that this key unlocks the vault. No changes were saved.' ;;
    esac
}

ov_vault_validate_fido2() {
    local record=$1
    jq -e '
      def b64($min;$max): type=="string" and length>=$min and length<=$max and test("^[A-Za-z0-9+/]+={0,2}$");
      . as $r | .fido2 |
      .==null or (type=="object" and
      .vault_id==$r.id and $r.auth!="gpg" and
      (.credential|b64(4;1368)) and (.salt|b64(44;44)) and
      ((.version==2 and (keys==["credential","key","salt","vault_id","version"]) and (.key|b64(4;65536))) or
       (.version==1 and (keys==["ciphertext","credential","nonce","salt","tag","vault_id","version"]) and
        (.nonce|b64(16;16)) and (.tag|b64(24;24)) and (.ciphertext|b64(4;5464)))))
    ' <<< "$record" >/dev/null || ov_fail invalid_fido2 'The FIDO2 enrollment is invalid for this vault.'
}

# /proc/swaps includes active partitions, files and zram devices.
ov_vault_swap_active() {
    awk 'END { print (NR > 1 ? "true" : "false") }' /proc/swaps
}

# Hold the host's shared configuration lock while a secure-policy worker uses
# keys. Older Tomb versions cannot recognize RAM-only zram or encrypted files.
ov_vault_secure_swap() {
    [[ $1 == secure ]] || return 0
    local active=false
    if [[ $# == 2 ]]; then
        active=$(ov_vault_swap_active) || ov_fail swap_status_failed "Could not read the system's active swap devices."
    fi
    ov_secure_swap_guard || ov_fail secure_swap_required 'OctoVault could not verify every active swap area. Open Settings and set up secure swap before continuing.'
    if [[ $active == true ]]; then
        local -n verified_args=$2
        # shellcheck disable=SC2034 # Set the caller's argument array via nameref.
        verified_args=(--ignore-swap)
    fi
}

# Save the first choice under the operation lock, before migration or unlock
# loads and updates the vault record. A stale dialog cannot replace a decision.
ov_vault_remember_swap() {
    jq -e 'has("swap_policy")' <<< "$OV_PARAMS" >/dev/null || return 0
    local id=$1 choice policy record
    ov_load vaults "$id"
    record=$OV_RECORD
    choice=$(ov_param swap_policy)
    case $choice in ignore|disable|secure) ;; *) ov_fail invalid_swap_policy "Choose a supported swap policy." ;; esac
    policy=$(ov_vault_field "$record" swap_policy)
    if [[ ${policy:-ask} != ask ]]; then
        [[ $policy == "$choice" ]] || ov_fail swap_policy_changed "This vault's swap setting changed. Reopen the dialog to use the saved setting."
        return 0
    fi
    [[ $choice != disable || ${OV_EXECUTION_SCOPE:-system} == system ]] ||
        ov_fail admin_required "Disabling system swap requires administrator access."
    record=$(jq --arg policy "$choice" --arg time "$(ov_now)" '.swap_policy=$policy | .updated_at=$time' <<< "$record")
    ov_save vaults "$id" "$record"
}

ov_vault_swap_options() {
    local policy=$1 active
    local -n options=$2
    options=()
    case $policy in
        secure) ov_vault_secure_swap "$policy" "$2"; return ;;
        ask|ignore|disable) ;;
        *) ov_fail invalid_swap_policy "Choose a supported swap policy." ;;
    esac
    active=$(ov_vault_swap_active) || ov_fail swap_status_failed "Could not read the system's active swap devices."
    [[ $active == true ]] || return 0
    case $policy in
        ask) ov_fail swap_policy_required "System swap is active. Choose how this vault should handle swap, then unlock it." ;;
        ignore) options=(-f) ;;
        disable)
            [[ ${OV_EXECUTION_SCOPE:-system} == system ]] ||
                ov_fail admin_required "Disabling system swap requires administrator access."
            ov_progress swap "Disabling system swap" 10
            swapoff --all || ov_fail swapoff_failed "Could not disable all system swap. The operation stopped."
            active=$(ov_vault_swap_active) || ov_fail swap_status_failed "Could not verify that all system swap is disabled."
            [[ $active == false ]] || ov_fail swapoff_failed "System swap is still active. The operation stopped."
            ;;
    esac
}

ov_vault_validate_record() {
    local record=$1
    ov_record_scope "$record" >/dev/null
    ov_vault_validate_fido2 "$record"
    ov_vault_close_app_selection "$record" >/dev/null || ov_fail invalid_vault 'Choose only supported applications and list each selection once.'
    if [[ ${OV_EXECUTION_SCOPE:-system} == personal && $(ov_vault_field "$record" swap_policy) == disable ]]; then
        ov_fail admin_required "Configuring a vault to disable system swap requires administrator access."
    fi
    if [[ ${OV_EXECUTION_SCOPE:-system} == personal && $(ov_vault_field "$record" force_close) == true ]]; then
        ov_fail admin_required 'Force locking can terminate other processes. Unlock administrator access to enable this policy.'
    fi
    jq -e '(.name|type=="string" and length>0 and length<=200) and
      (.file|type=="string") and (.key_file|type=="string") and
      (.auth|IN("key","gpg","image","text")) and
      (.swap_policy == null or (.swap_policy|IN("ask","ignore","disable","secure"))) and
      (.open_on|IN("manual","login","drive","token","shortcut","screen-unlock","resume")) and
      (has("prompt_after_unlock") or has("prompt_after_resume") | not) and
      (.close_on|type=="array" and all(.[];IN("screen-lock","logout","sleep","shutdown"))) and
      (.force_close|type=="boolean") and ((.trust_native_hooks//false)|type=="boolean") and
      ((.require_token//false)|type=="boolean") and
      ((.recipient//"")|type=="string") and (.hooks|type=="object")' <<< "$record" >/dev/null ||
        ov_fail invalid_vault "The vault configuration is invalid."
    [[ $(ov_vault_field "$record" auth) != text || -n $(ov_vault_field "$record" cipher_file) ]] ||
        ov_fail invalid_auth "A text-cloaking cipher file is required."
    [[ $(ov_vault_field "$record" require_token) != true || $(ov_vault_field "$record" auth) == gpg ]] ||
        ov_fail invalid_auth "Security-key authentication requires OpenPGP protection."
    [[ $(ov_vault_field "$record" open_on) != drive || -n $(ov_vault_field "$record" drive_uuid) ]] ||
        ov_fail invalid_event "Select a drive UUID before enabling drive-triggered unlocking."
    jq -e '.open_on != "token" or (.token_id | type=="string" and test("^(pgp-[0-9A-F]{32}|usb-[0-9a-f]{64})\\z"))' <<< "$record" >/dev/null ||
        ov_fail invalid_event 'Select a security key before enabling security-key prompts.'
    if [[ $(ov_vault_field "$record" open_on) == shortcut ]]; then
        local shortcut id
        shortcut=$(jq -er '.shortcut | select(type=="string" and length<=128 and
            test("^(<(Control|Primary|Ctrl|Shift|Alt|Super|Meta|Hyper)>)+[a-zA-Z0-9_]+\\z") and
            test("<(Control|Primary|Ctrl|Alt|Super|Meta|Hyper)>"))' <<< "$record") ||
            ov_fail invalid_event 'Choose a keyboard shortcut with a modifier such as Ctrl, Alt or Super.'
        id=$(ov_vault_field "$record" id)
        ov_list vaults | jq -e --arg id "$id" --arg key "$shortcut" \
            'all(.[]; .id == $id or .open_on != "shortcut" or .shortcut != $key)' >/dev/null ||
            ov_fail shortcut_conflict 'Choose a different shortcut. Another vault already uses this combination.'
    fi
    local hook
    while IFS= read -r hook; do
        [[ -z $hook ]] || ov_vault_user_path "$hook" >/dev/null
    done < <(jq -r '.hooks.after_close // empty' <<< "$record")
}

# GnuPG may launch a persistent agent. The worker keeps its swap lock while
# this command runs; the agent and Tomb's children must never inherit it.
ov_vault_run_key_tool() (
    if [[ -n ${OV_SECURE_SWAP_FD:-} ]]; then exec {OV_SECURE_SWAP_FD}>&-; fi
    "$@"
)

# The immutable pinentry adapter reads a seekable inherited FD, never argv.
ov_vault_tomb() {
    local password=${OV_VAULT_PASSWORD:-} rc=0 backend
    ov_vault_temporary
    install -d -m 0700 "$OV_VAULT_TEMP_DIR/gnupg"
    local -a command=(/usr/bin/zsh -f /usr/lib/octovault/tomb-runtime.zsh)
    if [[ -n $password || -n ${OV_FIDO_FD:-} ]]; then
        [[ -x /usr/bin/pinentry-octovault ]] || ov_fail missing_dependency "OctoVault's secure passphrase adapter is missing."
        ov_vault_temporary
        install -d -m 0700 "$OV_VAULT_TEMP_DIR/pinentry"
        # Tomb 2.9 finds pinentry-curses through PATH; newer Tomb also checks
        # its ELF dependencies. Both use our root-only scoped adapter.
        for backend in pinentry pinentry-curses pinentry-tty; do
            ln -sf /usr/bin/pinentry-octovault "$OV_VAULT_TEMP_DIR/pinentry/$backend"
        done
        ov_vault_open_secret
        if [[ -n ${OV_VAULT_OLD_PASSWORD:-} ]]; then ov_old_secret_fd "$OV_VAULT_OLD_PASSWORD"; fi
        OV_TOMB_TMP="$OV_VAULT_TEMP_DIR" GNUPGHOME="$OV_VAULT_TEMP_DIR/gnupg" OV_TOMB_ENGINE="${OV_VAULT_ENGINE_MOUNT:-}" PATH="$OV_VAULT_TEMP_DIR/pinentry:/usr/sbin:/usr/bin:/sbin:/bin" DISPLAY='' WAYLAND_DISPLAY='' OV_PINENTRY_RAW=1 SUDO_USER="$OV_USER" SUDO_UID="$OV_UID" SUDO_GID="$(id -g "$OV_USER")" \
            HOME="$OV_HOME" ov_vault_run_key_tool "${command[@]}" "$@" >&2 || rc=$?
        ov_secret_close
        return "$rc"
    fi
    OV_TOMB_TMP="$OV_VAULT_TEMP_DIR" GNUPGHOME="$OV_VAULT_TEMP_DIR/gnupg" OV_TOMB_ENGINE="${OV_VAULT_ENGINE_MOUNT:-}" SUDO_USER="$OV_USER" SUDO_UID="$OV_UID" SUDO_GID="$(id -g "$OV_USER")" HOME="$OV_HOME" \
        ov_vault_run_key_tool "${command[@]}" "$@" >&2
}

# The FIDO-derived secret never enters a Bash variable. Existing Tomb and
# steghide pinentry adapters use pread on a private, unlinked tmpfs descriptor.
ov_vault_open_secret() {
    if [[ -n ${OV_FIDO_FD:-} ]]; then
        exec {OV_SECRET_FD}<&"$OV_FIDO_FD"
        export OV_SECRET_FD
    else
        ov_secret_fd "${OV_VAULT_PASSWORD:-}"
    fi
}

ov_vault_finish_fido() {
    if [[ ${OV_FIDO_FD:-} =~ ^[0-9]+$ ]]; then
        : >"/proc/self/fd/$OV_FIDO_FD"
        exec {OV_FIDO_FD}>&-
        unset OV_FIDO_FD
    fi
}

ov_vault_check_hardware_request() {
    local record=$1
    # This runs only in the vault.open worker, under the registered container
    # lock. Both markers are required, including for legacy enrollments.
    if ! printf '%s\n%s\n' "$OV_PARAMS" "$record" | jq -se '
        .[0] as $p | .[1] as $r |
        ($p | has("password") or has("old_password") or has("fido2")) == false and
        ($p.fido2_pin | type=="string" and length>0 and utf8bytelength<=63) and
        ($r.fido2 | type=="object") and ($r.fido2.vault_id == $r.id) and
        $p.fido2_credential == $r.fido2.credential and
        $p.fido2_generation == ($r.fido2_generation // $r.fido2.credential)
    ' >/dev/null; then
        ov_fail fido2_changed 'The vault security key enrollment has changed. Request a fresh unlock or use the original Tomb passphrase.'
    fi
    ov_vault_validate_fido2 "$record"
}

ov_vault_fido_helper() {
    timeout --foreground --signal=TERM --kill-after=2 120 /usr/libexec/octovault/fido2 "$1" "$OV_UID"
}

ov_vault_fido_exchange() {
    local record=$1 action=$2 code size
    ov_vault_temporary
    ov_secret_empty_fd
    OV_FIDO_FD=$OV_SECRET_FD; unset OV_SECRET_FD
    # Only explicit passphrase enrollment supplies the verified passphrase
    # to the owner helper. Its output goes to an unlinked tmpfs descriptor.
    if ! printf '%s\n%s\n' "$OV_PARAMS" "$record" |
         jq -cs --arg action "$action" 'if $action=="enroll" then {id:.[1].id,pin:.[0].fido2.pin}
            elif $action=="enroll-passphrase" then {id:.[1].id,pin:.[0].fido2.pin,password:.[0].password}
            else {id:.[1].id,enrollment:(.[1].fido2 | del(.key)),pin:.[0].fido2_pin} end' |
         ov_vault_fido_helper "$action" 2>"$OV_VAULT_TEMP_DIR/fido-result" |
         head -c 4097 >"/proc/self/fd/$OV_FIDO_FD"; then
        ov_vault_finish_fido
        code=$(jq -er '.error' "$OV_VAULT_TEMP_DIR/fido-result" 2>/dev/null) || code=authentication_failed
        case $code in
            device_scan_failed) ov_fail "$code" 'Could not list FIDO2 devices. Reconnect the security key and try again.' ;;
            device_missing) ov_fail "$code" 'No FIDO2 device was detected. Connect the security key and try again.' ;;
            device_open_failed) ov_fail "$code" 'Could not open the device as the vault owner. Check device access and retry.' ;;
            device_info_failed) ov_fail "$code" 'Could not read security key capabilities. Reconnect the key and retry.' ;;
            unsupported_device) ov_fail "$code" 'The detected devices do not advertise hmac-secret. Both vault methods require it.' ;;
            pin_invalid|pin_blocked|pin_not_set|wrong_key|multiple_devices|invalid_enrollment|cancelled) ;;
            *) code=authentication_failed ;;
        esac
        ov_fail "$code" 'Vault security key authorization did not complete. Check the device, PIN and touch request, or use the Tomb passphrase.'
    fi
    size=$(stat -Lc %s "/proc/self/fd/$OV_FIDO_FD")
    if [[ $action == enroll ]] || { [[ $action == open ]] && jq -e '.fido2.version==2' >/dev/null <<< "$record"; }; then
        [[ $size == 64 ]] && LC_ALL=C grep -aEq '^[0-9a-f]{64}$' "/proc/self/fd/$OV_FIDO_FD" ||
            ov_fail authentication_failed 'The security key returned an invalid result.'
    elif ((size == 0 || size > 4096)); then
        ov_fail authentication_failed 'The security key returned an invalid passphrase result.'
    fi
    unset OV_PARAMS
    OV_PARAMS='{}'
}

# Only the service can create a registration. Verify both the recovery key
# and the requested replacement before atomically switching the saved record.
ov_vault_fido_enroll() {
    local record=$1 policy metadata generation method action=enroll
    local -a swap_args=()
    jq -e '(keys | all(.[]; IN("id","password","fido2","fido2_generation","fido2_method"))) and
        ((has("fido2_method")|not) or (.fido2_method | IN("tomb-key","passphrase")))' <<< "$OV_PARAMS" >/dev/null &&
        jq -e '.fido2 | type=="object" and keys==["pin"] and (.pin|type=="string" and length>0 and utf8bytelength<=63)' \
            <<< "$OV_PARAMS" >/dev/null || ov_fail invalid_fido2_update 'Supply the current Tomb passphrase and security key PIN in a separate enrollment request.'
    if jq -e 'has("fido2_generation")' <<< "$OV_PARAMS" >/dev/null; then
        generation=$(jq -r '.fido2_generation // .fido2.credential // ""' <<< "$record")
        [[ $(ov_param fido2_generation) == "$generation" ]] ||
            ov_fail fido2_changed 'The security key enrollment has changed. Reopen the vault menu.'
    fi
    method=$(ov_param fido2_method tomb-key)
    if [[ $method == passphrase ]]; then action=enroll-passphrase; fi
    policy=$(ov_vault_field "$record" swap_policy)
    ov_vault_secure_swap "$policy" swap_args
    if [[ $policy == ignore ]]; then swap_args=(--ignore-swap); fi
    ov_vault_verify_recovery_passphrase "$record"
    ov_progress enrollment 'Touch the security key when it flashes to register and verify this vault.' 35
    ov_vault_fido_exchange "$record" "$action"
    metadata="$OV_VAULT_TEMP_DIR/fido-result"
    jq -es --arg id "$(ov_vault_field "$record" id)" --arg method "$method" '
        length==1 and (.[0].enrollment | type=="object" and .vault_id==$id and
        (if $method=="passphrase" then .version==1 and
            keys==["ciphertext","credential","nonce","salt","tag","vault_id","version"]
         else .version==2 and keys==["credential","salt","vault_id","version"] end))' \
        "$metadata" >/dev/null || ov_fail invalid_fido2 'The security key registration could not be verified.'
    if [[ $method == tomb-key ]]; then
        OV_VAULT_OLD_PASSWORD=$OV_VAULT_PASSWORD
        unset OV_VAULT_PASSWORD
        OV_OLD_KEY_PATH=$OV_VAULT_MATERIALIZED_KEY; export OV_OLD_KEY_PATH
        ov_vault_tomb passwd -k "$OV_VAULT_MATERIALIZED_KEY" "${swap_args[@]}" ||
            ov_fail key_failed 'Tomb could not create a separate security key copy. The previous settings remain unchanged.'
        unset OV_VAULT_OLD_PASSWORD
    else
        unset OV_VAULT_PASSWORD
    fi
    ov_progress verification 'Checking the new security key registration against the vault.' 80
    ov_vault_verify_materialized_key "$record" "$OV_VAULT_MATERIALIZED_KEY"
    ov_vault_finish_fido
    generation=$(ov_new_id)
    record=$(jq --arg generation "$generation" --slurpfile metadata "$metadata" \
        '.fido2_generation=$generation | .fido2=$metadata[0].enrollment' <<< "$record")
    if [[ $method == tomb-key ]]; then
        record=$(jq --rawfile key <(base64 -w0 -- "$OV_VAULT_MATERIALIZED_KEY") '.fido2.key=$key' <<< "$record")
    fi
    ov_vault_validate_record "$record"
    ov_save vaults "$(ov_vault_field "$record" id)" "$record"
    ov_ok "$(ov_vault_status "$record")"
}

ov_vault_password() {
    OV_VAULT_PASSWORD=$(ov_param password '')
    OV_VAULT_OLD_PASSWORD=$(ov_param old_password '')
    [[ $OV_VAULT_PASSWORD != *$'\n'* && $OV_VAULT_PASSWORD != *$'\r'* ]] ||
        ov_fail invalid_password "Passphrases cannot contain newlines."
    [[ $OV_VAULT_OLD_PASSWORD != *$'\n'* && $OV_VAULT_OLD_PASSWORD != *$'\r'* ]] ||
        ov_fail invalid_password "Passphrases cannot contain newlines."
    [[ ! $OV_VAULT_PASSWORD =~ [[:cntrl:]] && ! $OV_VAULT_OLD_PASSWORD =~ [[:cntrl:]] ]] ||
        ov_fail invalid_password "Passphrases cannot contain control characters."
}

ov_vault_auth_args() {
    local record=$1
    OV_VAULT_AUTH_ARGS=(-k "$(ov_vault_field "$record" key_file)")
    [[ $(ov_vault_field "$record" auth) != gpg ]] ||
        OV_VAULT_AUTH_ARGS+=(-g -r "$(ov_vault_field "$record" recipient)")
}

ov_vault_read_token_key() {
    local record=$1 key status actual bytes rc=0
    ov_vault_require_token "$(ov_vault_field "$record" recipient)"
    key=$(ov_vault_field "$record" key_file)
    status="$OV_VAULT_TEMP_DIR/token-decrypt-status"
    # A bounded base64 value stays in shell memory until GnuPG proves which
    # private key decrypted it. No decrypted key is written to disk or argv.
    OV_VAULT_TOKEN_KEY=$(ov_as_user timeout --foreground --signal=TERM --kill-after=5 120 \
        gpg --no-options --batch --no-tty --status-fd 2 --output - --decrypt -- "$key" 2> "$status" |
        head -c 4097 | base64 -w0) || rc=$?
    if ((rc!=0)); then unset OV_VAULT_TOKEN_KEY; ov_vault_auth_failure "$status" "$rc"; fi
    actual=$(awk '$1=="[GNUPG:]" && $2=="DECRYPTION_KEY" {print toupper($3);exit}' "$status")
    rm -f -- "$status"
    if [[ $actual != "$OV_VAULT_TOKEN_FINGERPRINT" ]]; then
        unset OV_VAULT_TOKEN_KEY
        ov_fail token_mismatch "The encrypted vault key does not belong to the connected security key."
    fi
    bytes=$(printf '%s' "$OV_VAULT_TOKEN_KEY" | base64 --decode | wc -c)
    if ((bytes==0 || bytes>4096)); then
        unset OV_VAULT_TOKEN_KEY
        ov_fail invalid_key "The encrypted vault key does not contain a valid amount of key material."
    fi
}

ov_vault_tomb_keyed() {
    local record=$1 action=$2 file=$3
    shift 3
    local auth key rc=0
    auth=$(ov_vault_field "$record" auth)
    key=$(ov_vault_field "$record" key_file)
    [[ $auth == gpg || -n ${OV_VAULT_PASSWORD:-} || -n ${OV_FIDO_FD:-} ]] ||
        ov_fail password_required "Enter this vault's passphrase to continue."
    ov_vault_pin "$record"
    file=$OV_VAULT_CONTAINER_ALIAS
    ov_vault_auth_args "$record"
    if [[ $auth == gpg ]]; then
        # Keep the user's GPG configuration, agent and smartcard interaction
        # outside the privileged process. Tomb's documented stdin key interface
        # avoids ever writing the decrypted key to disk.
        if [[ $(ov_vault_field "$record" require_token) == true ]]; then
            ov_vault_read_token_key "$record"
            printf '%s' "$OV_VAULT_TOKEN_KEY" | base64 --decode |
                ov_vault_tomb --unsafe "$action" "$file" -k cleartext "$@" || rc=$?
            unset OV_VAULT_TOKEN_KEY
        else
            ov_as_user gpg --no-options --decrypt -- "$key" |
                ov_vault_tomb --unsafe "$action" "$file" -k cleartext "$@" || rc=$?
        fi
    else
        if [[ -n ${OV_FIDO_FD:-} ]] && jq -e '.fido2.version==2' <<< "$record" >/dev/null; then
            # The independent hardware copy is already a Tomb key, even for
            # a vault with its personal key in an image or text carrier.
            OV_VAULT_MATERIALIZED_KEY="$OV_VAULT_TEMP_DIR/token.key"
            jq -er '.fido2.key' <<< "$record" | base64 --decode > "$OV_VAULT_MATERIALIZED_KEY" ||
                ov_fail invalid_fido2 'The registered security key copy is damaged. Use the original Tomb passphrase.'
        else
            ov_vault_plain_key "$record"
        fi
        ov_vault_tomb "$action" "$file" -k "$OV_VAULT_MATERIALIZED_KEY" "$@" || rc=$?
        rm -f -- "$OV_VAULT_MATERIALIZED_KEY"
    fi
    return "$rc"
}

ov_vault_script_status() {
    ov_as_user timeout --kill-after=1 3 bash "${BASH_SOURCE[0]%/*}/vault-scripts.sh" status "$1" ||
        printf '%s\n' '{"exec_hook_state":null,"native_scripts":null}'
}

ov_vault_install_scripts() {
    local record=$1 scripts=$2 mountpoint identity rc=0
    jq -e 'type=="object" and ((keys - ["open","close"]) | length==0) and
        all(.[]; type=="string" and (length==0 or (startswith("/") and (test("[[:cntrl:]]")|not)) ))' \
        <<< "$scripts" >/dev/null || ov_fail invalid_hook 'Choose an absolute script path for each Tomb lifecycle event.'
    mountpoint=$(ov_vault_field "$record" mountpoint)
    identity=$(stat -Lc '%d:%i' -- "$mountpoint") &&
        ov_vault_is_exposed "$record" || ov_fail vault_closed 'Unlock this vault before changing its native scripts.'
    local current opening closing
    current=$(ov_vault_script_status "$mountpoint")
    # A partial API update keeps the other event's current in-vault copy.
    opening=$(jq -r --argjson current "$current" '.open // $current.native_scripts.open // ""' <<< "$scripts")
    closing=$(jq -r --argjson current "$current" '.close // $current.native_scripts.close // ""' <<< "$scripts")
    ov_as_user bash "${BASH_SOURCE[0]%/*}/vault-scripts.sh" install "$mountpoint" "$identity" "$opening" "$closing" || rc=$?
    case $rc in
        0) ;;
        3) ov_fail custom_hook 'This vault has a custom or modified exec-hooks file. Edit that file directly to preserve its behavior.' ;;
        4) ov_fail invalid_hook 'Select a readable regular script file.' ;;
        5) ov_fail vault_closed 'The mountpoint changed. Unlock and refresh the vault before changing its scripts.' ;;
        *) ov_fail hook_failed 'Could not save the lifecycle scripts inside the vault.' ;;
    esac
}

ov_vault_after_close() {
    local record=$1 hook
    hook=$(jq -r '.hooks.after_close // empty' <<< "$record")
    if [[ -n $hook ]]; then
        ov_as_user timeout --signal=TERM --kill-after=5 60 "$hook" after_close "$(ov_vault_field "$record" mountpoint)" >&2 || return 1
    fi
}

ov_vault_bind_snapshot() {
    local hook=$1 data
    [[ -e $hook || -L $hook ]] || return 0
    [[ -f $hook && ! -L $hook ]] || return 1
    data=$(ov_as_user timeout 5 head -c 1048577 -- "$hook") || return 1
    (($(printf %s "$data" | wc -c) <= 1048576)) || return 1
    printf '%s' "$data"
}

ov_vault_read_binds() (
    set -o pipefail
    ov_vault_bind_snapshot "$1" | zsh -f "${BASH_SOURCE[0]%/*}/tomb-bind-compat.zsh" --inspect
)

# Export only the callback context, never the vault's credentials or the
# original request. Local exported variables in the caller limit its lifetime.
ov_vault_hook_context() {
    OV_TOMB_RECORD=$(jq -c '{id,file,mountpoint,created_by_octovault,last_opened_at}' <<< "$1")
    OV_TOMB_PUBLIC=$(ov_vault_field "$1" mountpoint)
    OV_TOMB_TRUST=$(ov_vault_field "$1" trust_native_hooks)
    OV_TOMB_HOME=$OV_HOME
    ov_vault_temporary
    rm -f -- "$OV_VAULT_TEMP_DIR/hook-error"
}

ov_vault_open_record() {
    local record=$1 id mountpoint engine policy token=${2:-false} open_rc=0
    local -x OV_TOMB_RECORD OV_TOMB_PUBLIC OV_TOMB_TRUST OV_TOMB_HOME
    local -a swap_args=()
    id=$(ov_vault_field "$record" id)
    mountpoint=$(ov_vault_field "$record" mountpoint)
    if [[ $token == true ]]; then ov_vault_check_hardware_request "$record"; fi
    if ov_vault_is_open "$record"; then
        [[ $token == false ]] || ov_fail already_open 'The vault is already open.'
        ov_vault_secure_swap "$(ov_vault_field "$record" swap_policy)"
        if ! ov_vault_mount_safe "$(ov_vault_active_mount "$record")" || ! ov_vault_mount_safe "$mountpoint"; then
            ov_fail unsafe_mount "The vault mount lacks required protections."
        fi
        return 0
    fi
    ov_vault_require_closed "$record"
    [[ -d $mountpoint && ! -L $mountpoint ]] || ov_fail invalid_mount "The registered mountpoint is missing."
    findmnt -rn --mountpoint "$mountpoint" >/dev/null 2>&1 && ov_fail occupied "The vault mountpoint is already in use."
    [[ -z $(find "$mountpoint" -mindepth 1 -maxdepth 1 -print -quit) ]] ||
        ov_fail occupied "The vault mountpoint must be empty."
    engine=$(ov_vault_engine_mount "$record")
    OV_VAULT_ENGINE_MOUNT=$engine
    install -d -m 0700 /run/octovault/mounts "/run/octovault/mounts/$OV_UID" "$engine"
    policy=$(ov_vault_field "$record" swap_policy)
    if [[ ${OV_STANDALONE_OPEN:-0} == 1 && ${policy:-ask} == ask ]]; then
        # A prompt can satisfy the recommended secure-swap check for this
        # unlock. Only management may save a new policy or choose a bypass.
        policy=secure
    fi
    ov_vault_swap_options "${policy:-ask}" swap_args
    ov_vault_hook_context "$record"
    ov_progress unlock "Unlocking the vault" 20
    if [[ $token == true ]]; then ov_vault_fido_exchange "$record" open; fi
    ov_vault_tomb_keyed "$record" open "$(ov_vault_field "$record" file)" "$engine" -p "${swap_args[@]}" -o rw,noatime,nodev,nosuid || open_rc=$?
    ov_vault_finish_fido
    ((open_rc == 0)) || ov_fail unlock_failed "Tomb could not unlock the vault."
    ov_vault_is_open "$record" || ov_fail verification_failed "The unlocked device could not be verified."
    if ! ov_vault_mount_safe "$engine"; then
        ov_vault_tomb close "$(ov_vault_selector "$record")" -n || true
        ov_fail unsafe_mount "Vault mount protections could not be verified."
    fi
    if ! ov_vault_is_exposed "$record" || [[ $(cat "$OV_VAULT_TEMP_DIR/hook-error" 2>/dev/null) == mapping ]]; then
        ov_vault_tomb close "$(ov_vault_selector "$record")" -n || true
        ov_fail mapping_failed "The vault mountpoint or a bind hook failed."
    fi
    [[ ! -e $OV_VAULT_TEMP_DIR/hook-error ]] || ov_fail hook_failed "The vault is open, but its native open hook failed."
    record=$(jq --arg time "$(ov_now)" --arg user "$OV_USER" '.last_opened_at=$time | .last_opened_by=$user | .updated_at=$time' <<< "$record")
    ov_save vaults "$id" "$record"
    OV_RECORD=$record
    if [[ ${OV_EVENT_RUNNING:-0} != 1 ]] && declare -F ov_event_vault_transition >/dev/null; then
        ov_event_vault_transition vault-open "$id" >&2 || true
    fi
}

ov_vault_close_warning() {
    OV_VAULT_CLOSE_WARNINGS=$(jq -c --arg code "$1" --arg message "$2" \
        '. + [{code:$code,message:$message}]' <<< "$OV_VAULT_CLOSE_WARNINGS")
    ov_progress close_warning "$2"
}

ov_vault_close_record() {
    local record=$1 force=${2:-false} internal=${3:-false} id name
    local -x OV_TOMB_RECORD OV_TOMB_PUBLIC OV_TOMB_TRUST OV_TOMB_HOME
    OV_VAULT_CLOSE_WARNINGS='[]'
    if [[ ${OV_EXECUTION_SCOPE:-system} == personal && $force == true ]]; then
        ov_fail admin_required 'Force close requires administrator access.'
    fi
    id=$(ov_vault_field "$record" id)
    OV_VAULT_ENGINE_MOUNT=$(ov_vault_active_mount "$record")
    if ! ov_vault_is_open "$record"; then
        ov_vault_require_closed "$record"
        if [[ $internal == false && -z ${OV_CLOSE_EVENT:-} ]] && declare -F ov_event_forget_vault >/dev/null; then
            ov_event_forget_vault "$id" || ov_fail storage_error 'The vault is closed but its desktop reopen request could not be cleared.'
        fi
        return 0
    fi
    name=$(ov_vault_selector "$record") || ov_fail verification_failed "The mounted vault's unique identity could not be established."
    if [[ $internal == false && ${OV_EVENT_APPS_PREPARED:-0} != 1 ]]; then
        ov_vault_prepare_close_apps "$record"
    fi
    ov_progress lock "Closing the vault" 30
    ov_vault_hook_context "$record"
    local action=close rc=0 attachment=0
    [[ $force != true ]] || action=slam
    if [[ $internal == false ]]; then ov_vault_check_close_apps "$record"; fi
    ov_vault_tomb "$action" "$name" || rc=$?
    # Verify the backing device even when Tomb or its hook failed. Some engine
    # versions finish detaching before returning the nonzero status.
    ov_vault_attached "$record" || attachment=$?
    case $attachment in
        0)
            [[ ! -e $OV_VAULT_TEMP_DIR/hook-error ]] || ov_fail hook_failed 'The native close hook failed and the vault is still attached.'
            ov_fail busy 'The vault is still attached. Close applications using it and try again.' ;;
        1) ;;
        *) ov_fail state_unknown 'Could not verify whether the encrypted vault device detached.' ;;
    esac
    if [[ -e $OV_VAULT_TEMP_DIR/hook-error ]]; then
        ov_vault_close_warning native_close_hook_failed 'The vault is closed, but its native close hook failed.'
    elif ((rc != 0)); then
        ov_vault_close_warning tomb_close_warning 'The vault is closed, but Tomb reported an error during closure.'
    fi
    ov_vault_unpin "$record" || ov_fail cleanup_failed "The vault is closed, but its temporary container reference could not be detached."
    rmdir -- "$(ov_vault_engine_mount "$record")" 2>/dev/null || true
    record=$(jq --arg time "$(ov_now)" '.last_closed_at=$time | .updated_at=$time' <<< "$record")
    ov_save vaults "$id" "$record"
    OV_RECORD=$record
    if [[ $internal == false && -z ${OV_CLOSE_EVENT:-} ]] && declare -F ov_event_forget_vault >/dev/null; then
        ov_event_forget_vault "$id" || ov_fail storage_error 'The vault is closed but its desktop reopen request could not be cleared.'
    fi
    ov_vault_after_close "$record" || ov_vault_close_warning after_close_hook_failed 'The vault is closed, but its after-lock script failed.'
    # Only migration's explicit internal close is temporary. Automatic closes
    # use this same verified transition; an idempotent retry returns above.
    if [[ $internal == false ]] && declare -F ov_event_vault_transition >/dev/null; then
        ov_event_vault_transition vault-close "$id" >&2 || true
    elif [[ $internal == true && $OV_VAULT_CLOSE_WARNINGS != '[]' ]]; then
        ov_fail hook_failed 'The verification close detached the vault, but a lifecycle step reported an error.'
    fi
}

ov_vault_new_record() {
    local id=$1 file key mountpoint auth name
    name=$(ov_param name)
    file=$(ov_vault_user_path "$(ov_require file)")
    key=$(ov_vault_user_path "${2:-$(ov_require key_file)}")
    auth=$(ov_param auth key)
    mountpoint=$(ov_param mountpoint "$OV_HOME/.local/share/octovault/mounts/$id")
    ov_vault_clean_path "$mountpoint" >/dev/null
    [[ $mountpoint != *' '* && $mountpoint != *';'* && $mountpoint != *'['* && $mountpoint != *']'* ]] ||
        ov_fail invalid_mount "Choose a mountpoint without spaces, semicolons or brackets; mapped user locations may contain spaces."
    [[ $file != "$key" && $file != "$mountpoint" && $key != "$mountpoint" ]] || ov_fail invalid_path "Container, key and mountpoint must be separate paths."
    OV_RECORD=$(jq -L "${BASH_SOURCE[0]%/*}" --arg id "$id" --arg name "$name" --arg file "$file" --arg key "$key" --arg mount "$mountpoint" \
        --arg auth "$auth" --arg time "$(ov_now)" --arg scope "${OV_EXECUTION_SCOPE:-system}" --argjson trust_default "${3:-false}" \
        'include "vault-prompt";
        . as $p | {schema_version:1,id:$id,name:$name,file:$file,key_file:$key,mountpoint:$mount,auth:$auth,execution_scope:$scope,
        recipient:($p.recipient//""),require_token:($p.require_token//false),cipher_file:(if ($p.cipher_file//"")=="" then "/usr/share/octovault/cloak-ciphers/words" else $p.cipher_file end),size_gb:($p.size_gb//null),
        swap_policy:($p|if has("swap_policy") then .swap_policy else "ask" end),
        open_on:($p.open_on//"login"),drive_uuid:($p.drive_uuid//""),token_id:$p.token_id,shortcut:$p.shortcut,
        close_on:($p.close_on//["shutdown"]),
        close_apps:(if ($p|has("close_apps")) then $p.close_apps else [] end),
        force_close:($p.force_close//false),trust_native_hooks:(if ($p|has("trust_native_hooks")) then $p.trust_native_hooks else $trust_default end),hooks:($p.hooks//{}),created_at:$time,updated_at:$time} | selected_prompt' <<< "$OV_PARAMS")
    ov_vault_validate_record "$OV_RECORD"
    ov_as_user install -d -m 0700 -- "$mountpoint" || ov_fail permission_denied "Could not create the vault mountpoint."
    mountpoint=$(ov_vault_user_path "$mountpoint")
    [[ -d $mountpoint && $(stat -c %u -- "$mountpoint") == "$OV_UID" ]] || ov_fail invalid_mount "The mountpoint must be a directory owned by your account."
    [[ $file != "$mountpoint" && $key != "$mountpoint" ]] || ov_fail invalid_path "Container, key and mountpoint must be separate paths."
    OV_RECORD=$(jq --arg mount "$mountpoint" '.mountpoint=$mount' <<< "$OV_RECORD")
}

ov_vault_create() {
    local id record file key auth size tempkey rootkey reuse image_source managed=false key_directory='' image_kind=''
    local locking_record recovery_record cipher require_token policy
    local -a swap_args=()
    id=$(ov_new_id)
    file=$(ov_require file); key=$(ov_param key_file); auth=$(ov_param auth key)
    reuse=$(ov_param use_existing_key false); image_source=$(ov_param image_source)
    jq -e '(.use_existing_key//false)|type=="boolean"' <<< "$OV_PARAMS" >/dev/null ||
        ov_fail invalid_auth "The existing-key option must be true or false."
    [[ $auth == key || $auth == gpg || $auth == image || $auth == text ]] || ov_fail invalid_auth "Choose a supported protection method."
    size=$(ov_vault_mib "$(ov_require size_gb)")
    [[ ! -e $file && ! -L $file ]] || ov_fail exists "A file already exists at the selected container path."
    ov_vault_secure_swap "$(ov_param swap_policy)"
    ov_vault_password
    [[ $auth == gpg || -n $OV_VAULT_PASSWORD ]] || ov_fail password_required "Enter the passphrase that protects this vault's key."
    if [[ $reuse == true ]]; then
        [[ -n $key ]] || ov_fail invalid_auth "Choose your existing encrypted key or carrier."
        key=$(ov_vault_user_path "$key")
        [[ -f $key ]] || ov_fail invalid_auth "The existing key or carrier must be a readable regular file."
    else
        [[ $auth != gpg || -n $(ov_param recipient) ]] || ov_fail invalid_auth "Choose the OpenPGP public key that will protect this vault."
        if [[ $auth == image ]]; then
            # Compatibility with the initial CLI: its key_file named the cover
            # image. Keep accepting that input, but always preserve the cover.
            if [[ -z $image_source && -n $key && -f $key ]]; then image_source=$key; key=''; fi
            [[ -n $image_source ]] || ov_fail invalid_image "Choose a JPEG or BMP cover image for the new key carrier."
            image_source=$(ov_vault_user_path "$image_source")
            [[ -f $image_source ]] || ov_fail invalid_image "The cover image must be a readable regular file."
            image_kind=$(ov_as_user od -An -tx1 -N2 -- "$image_source" | tr -d ' \n')
            [[ $image_kind == ffd8 || $image_kind == 424d ]] || ov_fail invalid_image "Choose a JPEG or BMP image; other image formats are not supported."
        fi
        if [[ -n $key ]]; then
            key=$(ov_vault_user_path "$key")
            [[ ! -e $key && ! -L $key ]] || ov_fail exists "The key destination already exists. Select the existing-key option to reuse a key."
        fi
    fi
    if [[ $auth == text ]]; then
        if [[ ! -x /usr/libexec/octovault/text-carrier ]]; then
            ov_fail missing_dependency "OctoVault's text-carrier helper is missing. Reinstall OctoVault."
        fi
        cipher=$(ov_param cipher_file)
        ov_as_user test -r "${cipher:-/usr/share/octovault/cloak-ciphers/words}" || ov_fail not_found "The cloak cipher file is unavailable."
    fi
    require_token=$(ov_param require_token false)
    jq -e '(.require_token//false)|type=="boolean"' <<< "$OV_PARAMS" >/dev/null ||
        ov_fail invalid_auth "The security-key requirement must be true or false."
    [[ $require_token != true || $auth == gpg ]] || ov_fail invalid_auth "Security-key authentication requires OpenPGP protection."
    if [[ $auth == gpg ]]; then
        unset OV_VAULT_AUTH_RECIPIENT
        if [[ $reuse == true ]]; then
            ov_vault_auth_preflight "$(ov_param recipient)" "$require_token" "$key"
        else
            ov_vault_auth_preflight "$(ov_param recipient)" "$require_token"
        fi
        OV_PARAMS=$(jq --arg recipient "${OV_VAULT_AUTH_RECIPIENT:-$(ov_param recipient)}" --argjson token "$require_token" \
            '.recipient=$recipient | .require_token=$token' <<< "$OV_PARAMS")
    fi
    if [[ -z $key ]]; then
        key_directory=$(ov_vault_managed_key_directory "$id"); managed=true
        case $auth in
            image) if [[ $image_kind == 424d ]]; then key="$key_directory/carrier.bmp"; else key="$key_directory/carrier.jpg"; fi ;;
            text) key="$key_directory/vault.txt" ;;
            *) key="$key_directory/vault.key" ;;
        esac
    fi
    ov_vault_new_record "$id" "$key" true
    record=$(jq --argjson managed "$managed" --argjson reused "$reuse" \
        '.created_by_octovault=true | .key_managed=$managed | .key_reused=$reused | .creation_state="ready"' <<< "$OV_RECORD")
    tempkey=$key
    if [[ $reuse != true && ( $auth == image || $auth == text ) ]]; then
        [[ -n $key_directory ]] || key_directory=$(ov_vault_managed_key_directory "$id")
        tempkey="$key_directory/recovery.key"
    fi

    # Tomb checks swap when forging a key too. With setup deferred, allow
    # creation and leave the first affected unlock for an explicit choice.
    policy=$(ov_vault_field "$record" swap_policy)
    if [[ $policy == ask || -z $policy ]]; then policy=ignore; fi
    ov_vault_swap_options "$policy" swap_args
    ov_progress create "Allocating the encrypted container" 5
    ov_failure_retain "$file"
    ov_as_user tomb --no-color dig -s "$size" "$file" >&2 || ov_fail create_failed "The vault container could not be allocated."
    ov_progress key "Preparing the protected encryption key" 40
    if [[ $reuse == true ]]; then
        locking_record=$record
    elif [[ $auth == gpg ]]; then
        ov_failure_retain "$tempkey"
        ov_as_user tomb --no-color forge "${swap_args[@]}" -g -r "$(ov_vault_field "$record" recipient)" -k "$tempkey" >&2 ||
            ov_fail key_failed "The OpenPGP-protected key could not be created. The uninitialized container was retained."
        ov_as_user chmod 0600 -- "$tempkey" || ov_fail permission_denied "Could not secure the encrypted key."
    else
        ov_vault_temporary; rootkey="$OV_VAULT_TEMP_DIR/created-$id.key"
        ov_vault_tomb forge -k "$rootkey" "${swap_args[@]}" || ov_fail key_failed "Key generation failed. The uninitialized container was retained."
        ov_failure_retain "$tempkey"
        ov_vault_publish "$rootkey" "$tempkey" || ov_fail key_failed "The encrypted recovery key could not be saved."
    fi
    if [[ $reuse != true ]]; then
        locking_record=$(jq --arg key "$tempkey" '.key_file=$key | if .auth=="image" or .auth=="text" then .auth="key" else . end' <<< "$record")
    fi
    # Once a persistent encrypted key exists, remember it even if initialization
    # is interrupted. Incomplete records never trigger an automatic unlock.
    recovery_record=$(jq '.creation_state="initializing" | .open_on="manual"' <<< "$locking_record")
    if [[ $tempkey != "$key" ]]; then recovery_record=$(jq '.key_managed=true' <<< "$recovery_record"); fi
    ov_failure_retain "$tempkey"
    ov_failure_retain "$OV_ROOT/vaults/$id.json"
    ov_save vaults "$id" "$recovery_record"
    ov_progress initialize "Initializing the vault filesystem" 65
    if [[ $policy != secure ]]; then swap_args=(); fi
    ov_vault_tomb_keyed "$locking_record" lock "$file" "${swap_args[@]}" || ov_fail initialize_failed "The vault could not be initialized; its container, encrypted key and recovery record were retained."
    ov_vault_unpin "$record" || ov_fail cleanup_failed "The new vault was initialized but its temporary container reference remains attached."
    recovery_record=$(jq '.creation_state="ready"' <<< "$recovery_record")
    ov_save vaults "$id" "$recovery_record"
    if [[ $reuse != true && $auth == image ]]; then
        ov_vault_image_embed "$rootkey" "$image_source" "$OV_VAULT_TEMP_DIR/export.jpg" ||
            ov_fail key_failed "Image key export failed. The vault was saved with its ordinary encrypted recovery key; it can still be opened with your passphrase."
        ov_vault_publish "$OV_VAULT_TEMP_DIR/export.jpg" "$key" ||
            ov_fail key_failed "The image carrier could not be saved. The vault still uses its retained encrypted recovery key."
    elif [[ $reuse != true && $auth == text ]]; then
        ov_vault_text_embed "$rootkey" "$(ov_vault_field "$record" cipher_file)" "$OV_VAULT_TEMP_DIR/export.txt" ||
            ov_fail key_failed "Text key export failed. The vault was saved with its ordinary encrypted recovery key; it can still be opened with your passphrase."
        ov_vault_publish "$OV_VAULT_TEMP_DIR/export.txt" "$key" ||
            ov_fail key_failed "The text carrier could not be saved. The vault still uses its retained encrypted recovery key."
    fi
    ov_save vaults "$id" "$record"
    if [[ $tempkey != "$key" ]]; then ov_as_user rm -f -- "$tempkey"; fi
    ov_progress complete "Vault created" 100
    ov_ok "$(ov_vault_status "$record")"
}

ov_vault_import() {
    local id record file key existing
    id=$(ov_new_id); ov_vault_new_record "$id"; record=$OV_RECORD
    file=$(ov_vault_field "$record" file); key=$(ov_vault_field "$record" key_file)
    [[ -f $file && -f $key ]] || ov_fail invalid_path "The existing container and key must both be regular files."
    if [[ $(ov_vault_field "$record" require_token) == true ]]; then
        ov_vault_secure_swap "$(ov_vault_field "$record" swap_policy)"
        ov_vault_auth_preflight "$(ov_vault_field "$record" recipient)" true "$key"
        record=$(jq --arg recipient "$OV_VAULT_AUTH_RECIPIENT" '.recipient=$recipient' <<< "$record")
    fi
    ov_as_user test -w "$file" || ov_fail permission_denied "Your account must own or be able to write the container."
    ov_vault_pin "$record"
    cryptsetup isLuks "$OV_VAULT_CONTAINER_ALIAS" || ov_fail invalid_container "This file does not contain a LUKS encrypted container."
    ov_vault_unpin "$record" || ov_fail cleanup_failed "The temporary container reference could not be detached."
    existing=$(ov_list vaults | jq -r --arg file "$file" '.[]|select(.file==$file)|.id')
    [[ -z $existing ]] || ov_fail exists "This container is already registered."
    ov_save vaults "$id" "$record"
    ov_ok "$(ov_vault_status "$record")"
}

ov_vault_update() {
    local id record scripts generation enrolled=false credential_change=false
    id=$(ov_require id); ov_load vaults "$id"
    record=$(jq -L "${BASH_SOURCE[0]%/*}" 'include "vault-prompt"; saved_prompt' <<< "$OV_RECORD")
    if jq -e '.fido2 != null' <<< "$record" >/dev/null; then enrolled=true; fi
    if jq -e 'has("fido2") and .fido2 != null' <<< "$OV_PARAMS" >/dev/null; then
        ov_vault_fido_enroll "$record"
        return
    fi
    if jq -e 'has("fido2") and .fido2 == null' <<< "$OV_PARAMS" >/dev/null; then
        jq -e 'keys | all(.[]; IN("id","fido2","password","fido2_generation"))' <<< "$OV_PARAMS" >/dev/null ||
            ov_fail invalid_fido2_update 'Remove the security key in a separate vault update.'
        [[ $enrolled == true ]] || ov_fail fido2_changed 'The security key enrollment is no longer present.'
        if jq -e 'has("fido2_generation")' <<< "$OV_PARAMS" >/dev/null; then
            generation=$(jq -r '.fido2_generation // .fido2.credential' <<< "$record")
            [[ $(ov_param fido2_generation) == "$generation" ]] ||
                ov_fail fido2_changed 'The security key enrollment has changed. Reopen the vault menu.'
        fi
        ov_vault_secure_swap "$(ov_vault_field "$record" swap_policy)"
        ov_vault_verify_recovery_passphrase "$record"
        record=$(jq 'del(.fido2,.fido2_generation)' <<< "$record")
        ov_save vaults "$id" "$record"
        printf '%s\n' '{"ok":true,"data":{"removed":true}}'
        return
    fi
    jq -e 'has("file") or has("mountpoint")' <<< "$OV_PARAMS" >/dev/null &&
        ov_fail immutable "Container and mountpoint paths cannot be changed on a registered vault."
    record=$(printf '%s\n%s\n' "$OV_PARAMS" "$record" | jq -L "${BASH_SOURCE[0]%/*}" -s --arg time "$(ov_now)" '
        include "vault-prompt";
        .[0] as $p | .[1] as $record | $record + ($p | with_entries(select(.key|IN("name","key_file","auth","recipient","require_token","cipher_file","swap_policy","open_on","token_id","shortcut","drive_uuid","close_on","close_apps","force_close","trust_native_hooks")))) |
        selected_prompt | .hooks=(($record.hooks // {}) + ($p.hooks // {})) | .updated_at=$time')
    if [[ $(ov_vault_field "$record" key_file) != "$(ov_vault_field "$OV_RECORD" key_file)" ||
          $(ov_vault_field "$record" auth) != "$(ov_vault_field "$OV_RECORD" auth)" ||
          $(ov_vault_field "$record" cipher_file) != "$(ov_vault_field "$OV_RECORD" cipher_file)" ]]; then
        credential_change=true
    fi
    if [[ $enrolled == true && $credential_change == true ]]; then
        ov_vault_secure_swap "$(ov_vault_field "$OV_RECORD" swap_policy)"
        ov_vault_verify_recovery_passphrase "$OV_RECORD"
    fi
    if [[ $credential_change == true ]]; then
        record=$(jq 'del(.fido2,.fido2_generation)' <<< "$record")
    fi
    # Requests from older clients may still supply hooks.open/close. Convert
    # explicit edits into native scripts. Unedited legacy settings are offered
    # for migration in the GUI once the encrypted vault is open.
    scripts=$(jq -c 'if has("native_scripts") then .native_scripts
        else (.hooks // {} | with_entries(select(.key=="open" or .key=="close"))) end' <<< "$OV_PARAMS")
    if [[ $scripts != '{}' ]]; then
        record=$(jq --argjson scripts "$scripts" 'if ($scripts|type)=="object" then
            reduce ($scripts|keys[]) as $event (.; del(.hooks[$event])) else . end' <<< "$record")
    fi
    ov_vault_validate_record "$record"
    ov_vault_user_path "$(ov_vault_field "$record" key_file)" >/dev/null
    if [[ $(ov_vault_field "$record" require_token) == true ]] &&
        jq -e 'has("key_file") or has("auth") or has("recipient") or has("require_token")' <<< "$OV_PARAMS" >/dev/null; then
        ov_vault_secure_swap "$(ov_vault_field "$record" swap_policy)"
        ov_vault_auth_preflight "$(ov_vault_field "$record" recipient)" true "$(ov_vault_field "$record" key_file)"
        record=$(jq --arg recipient "$OV_VAULT_AUTH_RECIPIENT" '.recipient=$recipient' <<< "$record")
    fi
    if [[ $scripts != '{}' ]]; then
        ov_vault_secure_swap "$(ov_vault_field "$record" swap_policy)"
        ov_vault_install_scripts "$record" "$scripts"
    fi
    ov_save vaults "$id" "$record"
    ov_ok "$(ov_vault_status "$record")"
}

# Configuration replacements are prepared on the state filesystem before the
# user's rename. Publishing each prepared record is atomic. An interrupted
# worker leaves enough information for the next worker to finish the commit.
ov_vault_finish_rename() (
    local pending="$OV_ROOT/.rename-pending" prepared="$OV_ROOT/.rename-prepare"
    local old new identity replacement collection directory
    [[ -d $pending ]] || return 0
    # A backup normally needs only backup.lock. Serialize publication with
    # vault workers if the preceding rename was interrupted.
    if [[ -z ${OV_LOCK_FD:-} ]]; then
        exec {OV_LOCK_FD}>"$OV_ROOT/operation.lock"
        flock -w 300 "$OV_LOCK_FD" || ov_fail busy 'The vault rename is in progress.'
        [[ -d $pending ]] || return 0
    fi
    if [[ -f $pending/intent ]]; then
        old=$(jq -er .old "$pending/intent"); new=$(jq -er .new "$pending/intent")
        identity=$(jq -er .identity "$pending/intent")
        if [[ ! -L $old && $(stat -c '%d:%i' -- "$old" 2>/dev/null) == "$identity" ]]; then
            # The worker stopped before moving the container. Discard the
            # uncommitted configuration; a retry starts from the original.
            mv -T -- "$pending" "$prepared" && rm -rf -- "$prepared"
            return
        fi
        [[ ! -L $new && $(stat -c '%d:%i' -- "$new" 2>/dev/null) == "$identity" ]] ||
            ov_fail rename_interrupted "Reconnect the storage containing the renamed vault to finish updating its configuration."
        # Flush the user's rename before publishing the new registration.
        ov_as_user sync -f -- "$(dirname -- "$new")" ||
            ov_fail rename_interrupted "The new container name could not be synchronized. Retry after checking its storage."
        mv -T -- "$pending/intent" "$pending/committed"
        sync -f -- "$pending"
    fi
    for collection in plans vaults; do
        directory="$pending/$collection"
        for replacement in "$directory/"*.json; do
            [[ -f $replacement ]] || continue
            mv -fT -- "$replacement" "$OV_ROOT/$collection/${replacement##*/}" ||
                ov_fail storage_error "Could not finish updating the renamed vault. Retry after checking OctoVault's state storage."
        done
    done
    sync -f -- "$OV_ROOT"
    mv -T -- "$pending" "$prepared" && rm -rf -- "$prepared"
)

ov_vault_rename() {
    local id record old new name identity plan plan_id plans record_set
    local prepared="$OV_ROOT/.rename-prepare" pending="$OV_ROOT/.rename-pending"
    id=$(ov_require id); ov_load vaults "$id"; record=$OV_RECORD
    ov_vault_validate_filename filename
    name=$(ov_param filename); old=$(ov_vault_field "$record" file)
    new="${old%/*}/$name"
    [[ $(ov_vault_user_path "$old") == "$old" && -f $old && ! -L $old && $(stat -c %u -- "$old") == "$OV_UID" ]] ||
        ov_fail unsafe_container "A rename requires the registered regular file owned by your account."
    ov_vault_require_closed "$record"
    if [[ $old == "$new" ]]; then ov_ok "$(ov_vault_status "$record")"; return; fi
    # Dispatch holds the source inode lock. Keep it open and reserve the new
    # path too, including against another account creating a vault there.
    # shellcheck disable=SC2034 # Dynamically scoped for ov_resource_lock/unlock.
    local OV_RESOURCE_FD OV_RESOURCE_LOCK_PATH
    [[ ! -e $new && ! -L $new ]] || ov_fail exists "That filename is already in use. Choose an unused filename."
    ov_resource_lock "$new"
    [[ ! -e $new && ! -L $new ]] || ov_fail exists "That filename is already in use. Choose an unused filename."
    record_set=$(ov_list vaults)
    if jq -e --arg new "$new" 'any(.[]; .file == $new)' <<< "$record_set" >/dev/null; then
        ov_fail exists "Another vault is registered at that filename."
    fi
    ov_as_user test -w "$(dirname -- "$old")" || ov_fail permission_denied "The container folder must be writable by your account."
    identity=$(stat -c '%d:%i' -- "$old")
    [[ ! -e $pending ]] || ov_fail rename_interrupted "An earlier container rename is still being completed."
    rm -rf -- "$prepared"; install -d -m 0700 "$prepared"
    record=$(jq --arg old "${old##*/}" --arg name "$name" --arg new "$new" '
        (if .name==$old or (.created_by_octovault and (.name+".tomb")==$old) then .name=$name else . end) | .file=$new' <<< "$record")
    OV_ROOT=$prepared ov_save vaults "$id" "$record"
    plans=$(ov_list plans)
    while IFS= read -r plan; do
        ov_scope_require_record "$plan"
        plan_id=$(jq -er .id <<< "$plan")
        plan=$(jq --arg old "$old" --arg new "$new" --arg id "$id" '
            if .vault_id==$id and .vault_mode=="closed-container" then .sources=[$new] else
                .sources |= map(if .==$old then $new else . end) end |
            if .excludes then .excludes |= map(if .==$old then $new else . end) else . end' <<< "$plan")
        OV_ROOT=$prepared ov_save plans "$plan_id" "$plan"
    done < <(jq -c --arg old "$old" --arg id "$id" '.[] |
        select((.vault_id==$id and .vault_mode=="closed-container") or
        any(.sources[]?, .excludes[]?; .==$old))' <<< "$plans")
    jq -n --arg old "$old" --arg new "$new" --arg identity "$identity" \
        '{old:$old,new:$new,identity:$identity}' > "$prepared/intent"
    [[ ! -L $old && $(stat -c '%d:%i' -- "$old" 2>/dev/null) == "$identity" ]] ||
        ov_fail conflict "The registered file changed while preparing its rename."
    ov_vault_require_closed "$OV_RECORD"
    mv -T -- "$prepared" "$pending"; sync -f -- "$OV_ROOT"
    if ! ov_as_user mv -nT -- "$old" "$new" || [[ -e $old || -L $old ]]; then
        ov_vault_finish_rename
        ov_fail rename_failed "The file could not be renamed. Check the folder permissions and choose an unused name."
    fi
    ov_vault_finish_rename
    ov_resource_unlock
    ov_ok "$(ov_vault_status "$record")"
}

ov_vault_change_password() {
    local record=$1 auth key new_password recipient token_key rc=0 shared item output
    local -a swap_args=()
    ov_vault_secure_swap "$(ov_vault_field "$record" swap_policy)" swap_args
    auth=$(ov_vault_field "$record" auth); key=$(ov_vault_field "$record" key_file)
    ov_vault_password; ov_vault_temporary
    if [[ $auth == gpg ]]; then
        recipient=$(ov_param recipient "$(ov_vault_field "$record" recipient)")
        [[ -n $recipient ]] || ov_fail invalid_auth "Choose the replacement OpenPGP recipient."
        if [[ $(ov_vault_field "$record" require_token) == true ]]; then
            ov_vault_read_token_key "$record"
            token_key=$OV_VAULT_TOKEN_KEY; unset OV_VAULT_TOKEN_KEY
            ov_vault_auth_preflight "$recipient" true
            recipient=$OV_VAULT_AUTH_RECIPIENT
            printf '%s' "$token_key" | base64 --decode |
                ov_as_user gpg --no-options --batch --armor --encrypt --recipient "$recipient" > "$OV_VAULT_TEMP_DIR/rewrapped.key" || rc=$?
            unset token_key
            ((rc==0)) || ov_fail key_failed "The key could not be re-encrypted for the selected security key."
        else
            ov_as_user gpg --no-options --decrypt -- "$key" |
                ov_as_user gpg --no-options --batch --armor --encrypt --recipient "$recipient" > "$OV_VAULT_TEMP_DIR/rewrapped.key" ||
                ov_fail key_failed "The key could not be re-encrypted for the selected recipient."
        fi
        ov_vault_publish "$OV_VAULT_TEMP_DIR/rewrapped.key" "$key" true || ov_fail key_failed "Could not save the replacement encrypted key."
        record=$(jq --arg recipient "$recipient" '.recipient=$recipient' <<< "$record")
        ov_save vaults "$(ov_vault_field "$record" id)" "$record"
        ov_ok '{"changed":true,"type":"gpg-recipient"}'; return
    fi
    [[ -n $OV_VAULT_PASSWORD && -n $OV_VAULT_OLD_PASSWORD ]] || ov_fail password_required "Provide the current and new passphrases."
    # A shared path is replaced once for every vault using that same file.
    # Check authorization before changing it or touching any legacy enrollment.
    shared=$(ov_list vaults | jq -c --arg key "$key" --arg id "$(ov_vault_field "$record" id)" \
        '[.[] | select(.key_file==$key and .id!=$id)]')
    while IFS= read -r item; do
        ov_scope_require_record "$item"
    done < <(jq -c '.[]' <<< "$shared")
    new_password=$OV_VAULT_PASSWORD; OV_VAULT_PASSWORD=$OV_VAULT_OLD_PASSWORD
    ov_vault_plain_key "$record"
    OV_VAULT_PASSWORD=$new_password
    OV_OLD_KEY_PATH=$OV_VAULT_MATERIALIZED_KEY; export OV_OLD_KEY_PATH
    ov_vault_tomb passwd -k "$OV_VAULT_MATERIALIZED_KEY" "${swap_args[@]}" || ov_fail password_failed "The passphrase could not be updated; the original key is unchanged."
    unset OV_VAULT_OLD_PASSWORD
    ov_vault_verify_materialized_key "$record" "$OV_VAULT_MATERIALIZED_KEY"
    output=$OV_VAULT_MATERIALIZED_KEY
    case $auth in
        image)
            output="$OV_VAULT_TEMP_DIR/rewrapped.jpg"
            ov_vault_image_embed "$OV_VAULT_MATERIALIZED_KEY" "$key" "$output" || ov_fail key_failed "Could not update the image; the original remains unchanged."
            ov_secret_fd "$OV_VAULT_PASSWORD"
            /usr/libexec/octovault/steghide extract "$output" "$OV_VAULT_TEMP_DIR/verified.key" >&2 || rc=$?
            ov_secret_close
            ((rc==0)) && cmp -s "$OV_VAULT_TEMP_DIR/steg-payload" "$OV_VAULT_TEMP_DIR/verified.key" ||
                ov_fail key_failed 'Could not verify the new image. The original remains unchanged.'
            ;;
        text)
            output="$OV_VAULT_TEMP_DIR/rewrapped.txt"
            ov_vault_text_embed "$OV_VAULT_MATERIALIZED_KEY" "$(ov_vault_field "$record" cipher_file)" "$output" ||
                ov_fail key_failed "Could not update the text carrier; the original remains unchanged."
            /usr/libexec/octovault/text-carrier decode "$output" "$OV_VAULT_TEMP_DIR/cloak-cipher" "$OV_VAULT_TEMP_DIR/verified.key" >&2 &&
                cmp -s "$OV_VAULT_MATERIALIZED_KEY" "$OV_VAULT_TEMP_DIR/verified.key" ||
                ov_fail key_failed 'Could not verify the new text carrier. The original remains unchanged.'
            ;;
    esac
    ov_vault_publish "$output" "$key" true || ov_fail key_failed 'Could not save the replacement encrypted key.'
    # Only version 1 wrapped a personal passphrase. The hardware-protected
    # Tomb key in version 2 remains independent of a passphrase change.
    while IFS= read -r item; do
        item=$(jq 'if .fido2.version==1 then del(.fido2,.fido2_generation) else . end' <<< "$item")
        ov_save vaults "$(ov_vault_field "$item" id)" "$item"
    done < <(printf '%s\n%s\n' "$record" "$shared" | jq -cs '.[0], (.[1][] | select(.fido2.version==1))')
    ov_ok '{"changed":true}'
}

ov_vault_replace_key() {
    local record=$1 new_key auth key new_password rc=0
    local -a swap_args=()
    ov_vault_secure_swap "$(ov_vault_field "$record" swap_policy)" swap_args
    ov_vault_require_closed "$record"
    new_key=$(ov_vault_user_path "$(ov_require new_key_file)")
    [[ -f $new_key ]] || ov_fail not_found "The replacement key file was not found."
    ov_vault_password
    [[ -n $OV_VAULT_PASSWORD ]] || ov_fail password_required "Provide the replacement key passphrase."
    auth=$(ov_vault_field "$record" auth); key=$(ov_vault_field "$record" key_file)
    ov_vault_pin "$record"
    ov_vault_temporary
    local new_material="$OV_VAULT_TEMP_DIR/replacement.key"
    ov_as_user cat -- "$new_key" > "$new_material" || ov_fail key_failed "The replacement key cannot be read."
    if [[ $auth == gpg ]]; then
        if [[ $(ov_vault_field "$record" require_token) == true ]]; then
            ov_vault_read_token_key "$record"
            printf '%s' "$OV_VAULT_TOKEN_KEY" | base64 --decode |
                ov_vault_tomb --unsafe setkey cleartext "$OV_VAULT_CONTAINER_ALIAS" -k "$new_material" "${swap_args[@]}" || rc=$?
            unset OV_VAULT_TOKEN_KEY
        else
            ov_as_user gpg --no-options --decrypt -- "$key" |
                ov_vault_tomb --unsafe setkey cleartext "$OV_VAULT_CONTAINER_ALIAS" -k "$new_material" "${swap_args[@]}" || rc=$?
        fi
    else
        [[ -n $OV_VAULT_OLD_PASSWORD ]] || ov_fail password_required "Provide the current key passphrase."
        new_password=$OV_VAULT_PASSWORD; OV_VAULT_PASSWORD=$OV_VAULT_OLD_PASSWORD
        ov_vault_plain_key "$record"; OV_VAULT_PASSWORD=$new_password
        OV_OLD_KEY_PATH=$OV_VAULT_MATERIALIZED_KEY; export OV_OLD_KEY_PATH
        ov_vault_tomb setkey "$OV_VAULT_MATERIALIZED_KEY" "$OV_VAULT_CONTAINER_ALIAS" -k "$new_material" "${swap_args[@]}" || rc=$?
    fi
    ((rc==0)) || ov_fail key_failed "The key could not be replaced. The saved configuration has not changed."
    ov_vault_unpin "$record" || ov_fail cleanup_failed "The key changed but its temporary container reference remains attached."
    record=$(jq --arg key "$new_key" --arg time "$(ov_now)" 'del(.fido2,.fido2_generation) | .key_file=$key | .auth="key" | .require_token=false | .recipient="" | .cipher_file="" | .updated_at=$time' <<< "$record")
    ov_save vaults "$(ov_vault_field "$record" id)" "$record"
    ov_ok "$record"
}

ov_vault_export_key() {
    local record=$1 output format cipher key generated
    ov_vault_secure_swap "$(ov_vault_field "$record" swap_policy)"
    output=$(ov_vault_user_path "$(ov_require output)"); format=$(ov_param format key)
    [[ ! -e $output || $format == image ]] || ov_fail exists "The export destination already exists."
    ov_vault_password
    ov_vault_plain_key "$record"; key=$OV_VAULT_MATERIALIZED_KEY
    case $format in
        key) ov_vault_publish "$key" "$output" || ov_fail export_failed "Could not export the encrypted key." ;;
        image)
            [[ -f $output && -n $OV_VAULT_PASSWORD ]] || ov_fail invalid_image "An existing JPEG carrier and its passphrase are required."
            ov_vault_image_embed "$key" "$output" "$OV_VAULT_TEMP_DIR/export.jpg" || ov_fail export_failed "Could not hide the key in the image."
            ov_vault_publish "$OV_VAULT_TEMP_DIR/export.jpg" "$output" true || ov_fail export_failed "Could not save the carrier image."
            ;;
        text)
            cipher=$(ov_param cipher_file '')
            [[ -n $cipher ]] || cipher=$(ov_vault_field "$record" cipher_file)
            [[ -n $cipher ]] || cipher=/usr/share/octovault/cloak-ciphers/words
            cipher=$(ov_vault_user_path "$cipher")
            ov_vault_text_embed "$key" "$cipher" "$OV_VAULT_TEMP_DIR/export.txt" || ov_fail export_failed "Could not cloak the key; check the installed encryption extras."
            ov_vault_publish "$OV_VAULT_TEMP_DIR/export.txt" "$output" || ov_fail export_failed "Could not save the cloaked key."
            ;;
        qr)
            (cd "$OV_VAULT_TEMP_DIR" && ov_vault_run_key_tool tomb --no-color engrave -k "$key") >&2 || ov_fail export_failed "Could not generate the QR code; check qrencode is installed."
            generated="$OV_VAULT_TEMP_DIR/$(basename -- "$key").qr.png"
            ov_vault_publish "$generated" "$output" || ov_fail export_failed "Could not save the QR image."
            ;;
        *) ov_fail invalid_format "Choose key, image, text or qr." ;;
    esac
    ov_ok "$(jq -n --arg output "$output" '{output:$output}')"
}

ov_vault_index_or_search() {
    local record=$1 action=$2 query=${3:-} mountpoint mapper inventory
    ov_vault_is_exposed "$record" || ov_fail locked "Open the vault before indexing or searching."
    mountpoint=$(ov_vault_field "$record" mountpoint)
    mapper=$(findmnt -rn --mountpoint "$mountpoint" --output SOURCE); mapper=${mapper%%\[*}
    inventory="$mapper;$mountpoint;ext4;(rw);[OctoVault]"
    # Tomb's native index/search functions consume a mount inventory. Scope
    # that inventory to this verified vault and its accessible user exposure.
    # All actual indexing and searching still use packaged Tomb's functions.
    # shellcheck disable=SC2016
    ov_as_user /usr/bin/zsh -f -c '
        source /usr/bin/tomb source || exit
        OCTOVAULT_INVENTORY=$1
        list_tomb_mounts() { print -r -- "$OCTOVAULT_INVENTORY"; }
        OPTS[--no-color]=1
        case "$2" in
            index) index_tombs ;;
            search) search_tombs "$3" ;;
            *) exit 2 ;;
        esac
    ' octovault "$inventory" "$action" "$query"
}

# Staging is adjacent to the original so renaming is atomic and works across
# devices. Original placeholders are ordinary independent writable locations.
# No closed-vault monitoring or reconciliation is performed.
ov_migration_dir() { printf '%s/migrations/%s\n' "$OV_ROOT" "$1"; }
ov_migration_save() {
    local id=$1 migration=$2 json=$3 dir tmp
    ov_id "$id"; ov_id "$migration"; dir=$(ov_migration_dir "$id")
    install -d -m 0700 "$dir"
    tmp=$(mktemp "$dir/.record.XXXXXXXX")
    printf '%s\n' "$json" > "$tmp"; chmod 0600 "$tmp"; sync -f "$tmp"
    mv -f -- "$tmp" "$dir/$migration.json"; sync -f "$dir"
}

ov_migration_list() {
    local dir
    dir=$(ov_migration_dir "$1")
    if [[ -d $dir ]]; then
        find "$dir" -maxdepth 1 -type f -name '*.json' -exec cat -- {} + | jq -s '.'
    else printf '[]\n'; fi
}

ov_migration_compare() {
    local original=$1 candidate=$2 diff
    [[ -e $original && -e $candidate && ! -L $original && ! -L $candidate ]] || return 1
    if [[ -d $original && -d $candidate ]]; then
        diff=$(ov_as_user rsync -aHAXnc --delete --itemize-changes -- "$original/" "$candidate/") || return 1
    elif [[ -f $original && -f $candidate ]]; then
        cmp -s -- "$original" "$candidate" || return 1
        diff=$(ov_as_user rsync -aHAXnc --itemize-changes -- "$original" "$candidate") || return 1
    else return 1; fi
    [[ -z $diff ]]
}

ov_vault_mapping_matches() {
    local record=$1 source=$2 relative=$3 mountpoint
    mountpoint=$(ov_vault_field "$record" mountpoint)
    findmnt -rn --mountpoint "$source" >/dev/null || return 1
    [[ $(stat -Lc '%d:%i' -- "$source") == $(stat -Lc '%d:%i' -- "$mountpoint/$relative") ]]
}

ov_migration_stage() {
    local record=$1 migration=$2 stage=$3 id migration_id
    id=$(ov_vault_field "$record" id); migration_id=$(jq -r .migration_id <<< "$migration")
    OV_MIGRATION=$(jq --arg stage "$stage" --arg time "$(ov_now)" '.stage=$stage | .updated_at=$time' <<< "$migration")
    ov_migration_save "$id" "$migration_id" "$OV_MIGRATION"
}

ov_migration_write_bind() {
    local mountpoint=$1 relative=$2 target=$3 line escaped_relative escaped_target temporary
    escaped_relative=${relative// /\\ }; escaped_target=${target// /\\ }
    line="$escaped_relative $escaped_target"
    # Publish a complete file, including a separator when an imported native
    # bind-hooks file has no final newline. Never append a partial record.
    [[ ! -L $mountpoint/bind-hooks ]] || return 1
    temporary=$(ov_as_user mktemp "$mountpoint/.octovault-binds.XXXXXXXX") || return 1
    if ! {
        if [[ -s $mountpoint/bind-hooks ]]; then
            ov_as_user cat -- "$mountpoint/bind-hooks" || return 1
            printf '\n'
        fi
        printf '%s\n' "$line"
    } |
        ov_as_user tee -- "$temporary" >/dev/null; then
        ov_as_user rm -f -- "$temporary"; return 1
    fi
    if ! ov_vault_read_binds "$temporary" >/dev/null || ! sync -f "$temporary" ||
        ! ov_as_user mv -fT -- "$temporary" "$mountpoint/bind-hooks"; then
        ov_as_user rm -f -- "$temporary"; return 1
    fi
}

ov_migration_copy() {
    local original=$1 target=$2
    # Recovery may have just opened the vault, revealing children that were
    # hidden beneath its closed mountpoint. Recheck before any destination write.
    [[ $(realpath -m -- "$target") == "$target" && ! -L $target ]] ||
        ov_fail unsafe_path "The encrypted destination or one of its parent folders is a symbolic link. The original data has been retained."
    ov_progress copy "Copying into the encrypted vault; the original data is retained" 25
    ov_as_user mkdir -p -- "$(dirname -- "$target")" || ov_fail migration_failed "Could not create the destination directory. The original data has been retained."
    if [[ -d $original ]]; then
        ov_as_user mkdir -p -- "$target" || ov_fail migration_failed "Could not create the destination directory. The original data has been retained."
        ov_as_user rsync -aHAX -- "$original/" "$target/" >&2 ||
            ov_fail migration_failed "Copy failed. The original data has been retained; use Folder protection & recovery to retry or restore it."
    else
        ov_as_user rsync -aHAX -- "$original" "$target" >&2 ||
            ov_fail migration_failed "Copy failed. The original data has been retained; use Folder protection & recovery to retry or restore it."
    fi
    ov_progress verify "Checking the encrypted copy against the original" 45
    ov_migration_compare "$original" "$target" ||
        ov_fail verification_failed "The copied data did not match. The original data has been retained; close applications changing these files before retrying."
}

ov_migration_placeholder() {
    local source=$1 staging=$2
    # Legacy interrupted moves may have no original location. New moves create
    # this placeholder immediately after rename, before close/reopen can fail.
    if [[ ! -e $source && ! -L $source ]]; then
        if [[ -d $staging ]]; then
            ov_as_user mkdir -- "$source" || ov_fail migration_failed "Could not create the empty original folder. The staged original is retained; use Folder protection & recovery."
        else
            ov_as_user touch -- "$source" || ov_fail migration_failed "Could not create the empty original file. The staged original is retained; use Folder protection & recovery."
        fi
    fi
    [[ ! -L $source && ( -d $staging && -d $source || -f $staging && -f $source ) ]] ||
        ov_fail recovery_needed "The original location has changed type. The staged original has been retained."
}

ov_migration_finish() {
    local record=$1 migration=$2 stage source staging relative mountpoint target
    stage=$(jq -r .stage <<< "$migration"); source=$(jq -r .source <<< "$migration")
    staging=$(jq -r .staging <<< "$migration"); relative=$(jq -r .relative <<< "$migration")
    mountpoint=$(ov_vault_field "$record" mountpoint); target="$mountpoint/$relative"
    ov_failure_retain "$source"; ov_failure_retain "$staging"; ov_failure_retain "$target"
    [[ $(realpath -m -- "$target") == "$target" && ! -L $target ]] ||
        ov_fail unsafe_path "The encrypted destination or one of its parent folders is a symbolic link. The original data has been retained."
    if [[ $stage == prepared ]]; then
        # Keep the familiar original location throughout the expensive copy.
        # A legacy journal or crash after rename is resumed from staging below.
        if [[ ! -e $staging && ! -L $staging ]]; then
            [[ -e $source && ! -L $source ]] || ov_fail recovery_needed "The original and staged data cannot be found."
            ov_vault_is_open "$record" || ov_vault_open_record "$record"
            ov_migration_copy "$source" "$target"
            ov_progress map "Preparing the original location to show the protected data" 60
            ov_as_user mv -nT -- "$source" "$staging" || ov_fail migration_failed "Could not stage the verified original. It remains at the original location."
            [[ ! -e $source && ! -L $source && -e $staging ]] || ov_fail recovery_needed "The staging location changed. No original data was removed."
            ov_migration_placeholder "$source" "$staging"
            ov_migration_compare "$staging" "$target" ||
                ov_fail verification_failed "The original data changed while it was being moved. The staged original has been retained; close applications using it and resume the interrupted move."
            ov_migration_stage "$record" "$migration" copied; migration=$OV_MIGRATION; stage=copied
        else
            [[ -e $staging && ! -L $staging ]] || ov_fail recovery_needed "The staged original cannot be found safely."
            ov_migration_stage "$record" "$migration" staged; migration=$OV_MIGRATION; stage=staged
        fi
    fi
    if [[ $stage == staged ]]; then
        ov_migration_placeholder "$source" "$staging"
        ov_vault_is_open "$record" || ov_vault_open_record "$record"
        ov_migration_copy "$staging" "$target"
        ov_migration_stage "$record" "$migration" copied; migration=$OV_MIGRATION; stage=copied
    fi
    if [[ $stage == copied ]]; then
        ov_vault_is_open "$record" || ov_vault_open_record "$record"
        # A preexisting or newly written underlying location is never replaced.
        ov_migration_placeholder "$source" "$staging"
        local found=false a b
        ov_vault_read_binds "$mountpoint/bind-hooks" >/dev/null || ov_fail invalid_mapping "The folder mapping file is invalid. The staged original has been retained."
        while IFS= read -r -d '' a && IFS= read -r -d '' b; do
            if [[ $a == "$relative" && $b == "${source#"$OV_HOME/"}" ]]; then found=true; break; fi
        done < <(ov_vault_read_binds "$mountpoint/bind-hooks")
        $found || ov_migration_write_bind "$mountpoint" "$relative" "${source#"$OV_HOME/"}" || ov_fail migration_failed "Could not save the native mapping."
        ov_migration_stage "$record" "$migration" mapped; migration=$OV_MIGRATION; stage=mapped
    fi
    if [[ $stage == mapped ]]; then
        ov_progress check_lock "Testing that the vault locks safely" 70
        ov_vault_close_record "$record" false true
        ov_migration_stage "$record" "$migration" closed; migration=$OV_MIGRATION; stage=closed
    fi
    if [[ $stage == closed ]]; then
        ov_progress check_unlock "Unlocking again to test the original location" 80
        ov_vault_open_record "$record"
        ov_migration_stage "$record" "$migration" reopened; migration=$OV_MIGRATION; stage=reopened
    fi
    if [[ $stage == reopened ]]; then
        ov_progress verify_mapping "Verifying the protected data at its original location" 90
        ov_vault_is_open "$record" || ov_vault_open_record "$record"
        ov_vault_mapping_matches "$record" "$source" "$relative" || ov_fail verification_failed "The expected native mapping is not mounted. The staged original is retained."
        ov_migration_compare "$staging" "$source" || ov_fail verification_failed "Reopened content does not match. The staged original is retained."
        ov_migration_stage "$record" "$migration" verified; migration=$OV_MIGRATION; stage=verified
    fi
    if [[ $stage == verified ]]; then
        # Verify again before deletion, including when recovering a crash after
        # the previous verification but before staged-original removal.
        if [[ -e $staging ]]; then
            ov_vault_is_open "$record" || ov_fail recovery_needed "Open the vault before completing migration cleanup."
            ov_vault_mapping_matches "$record" "$source" "$relative" || ov_fail recovery_needed "The verified mapping is no longer mounted; staging is retained."
            ov_migration_compare "$staging" "$source" || ov_fail verification_failed "Content changed since verification; staging is retained."
            ov_as_user rm -rf --one-file-system -- "$staging" || ov_fail cleanup_failed "The verified original could not be removed; it remains recoverable."
        fi
        ov_migration_stage "$record" "$migration" complete
    fi
}

ov_migration_add() {
    local id record source relative staging migration migration_id mountpoint protected mounts
    local OV_EVENT_RUNNING=1 password_loaded=false
    id=$(ov_require id); ov_load vaults "$id"; record=$OV_RECORD
    ov_vault_secure_swap "$(ov_vault_field "$record" swap_policy)"
    source=$(ov_vault_user_path "$(ov_require source)"); relative=$(ov_vault_relative "$(ov_require relative)")
    [[ $source == "$OV_HOME/"* && $source != "$OV_HOME/.local/share/octovault"* ]] ||
        ov_fail invalid_source "Native folder mappings must be inside your home directory."
    [[ -f $source || -d $source ]] || ov_fail invalid_source "Choose an existing regular file or directory."
    findmnt -rn --mountpoint "$source" >/dev/null 2>&1 && ov_fail mounted "The selected path is already a mountpoint."
    # Renaming a parent containing an existing bind moves those mounts too.
    # Never stage a whole Documents tree after protecting one of its children.
    mounts=$(findmnt --json --list --output TARGET) || ov_fail state_unknown "Mounted folders could not be checked. Your original location has not been moved."
    if jq -e --arg source "$source/" 'any(.filesystems[]?; .target | startswith($source))' <<< "$mounts" >/dev/null; then
        ov_fail mounted "The selected folder contains a mounted or already protected location. Protect the whole folder before adding its individual files or subfolders. Your original location has not been moved."
    fi
    mountpoint=$(ov_vault_field "$record" mountpoint)
    [[ $source != "$mountpoint" && $source != "$mountpoint/"* && $mountpoint != "$source/"* ]] || ov_fail invalid_source "A vault cannot be migrated into itself."
    for protected in "$(ov_vault_field "$record" file)" "$(ov_vault_field "$record" key_file)" "$(ov_vault_field "$record" cipher_file)" "$OV_HOME/.local/share/octovault" "$OV_ROOT"; do
        [[ -z $protected || ( $protected != "$source" && $protected != "$source/"* ) ]] ||
            ov_fail invalid_source "The selected location contains this vault file, its unlocking key, or OctoVault's settings. Choose a folder that does not contain these files."
    done
    if ! ov_vault_is_open "$record"; then
        ov_vault_password; password_loaded=true
        ov_vault_open_record "$record"; record=$OV_RECORD
        # Opening can expose native mappings beneath the selected folder.
        # Inspect the now-visible mount tree before copying or renaming it.
        findmnt -rn --mountpoint "$source" >/dev/null 2>&1 && ov_fail mounted "The selected path is already a mountpoint."
        mounts=$(findmnt --json --list --output TARGET) || ov_fail state_unknown "Mounted folders could not be checked. Your original location has not been moved."
        if jq -e --arg source "$source/" 'any(.filesystems[]?; .target | startswith($source))' <<< "$mounts" >/dev/null; then
            ov_fail mounted "The selected folder contains a mounted or already protected location. Your original location has not been moved."
        fi
    fi
    [[ ! -e $mountpoint/$relative && ! -L $mountpoint/$relative ]] ||
        ov_fail exists "This destination already exists inside the vault, possibly from an earlier copy. It has been retained. Choose another name in Advanced options, or inspect the existing files before retrying."
    local a b
    ov_vault_relative "${source#"$OV_HOME/"}" >/dev/null
    ov_vault_read_binds "$mountpoint/bind-hooks" >/dev/null || ov_fail invalid_mapping "The existing folder mapping file is invalid. Your original location has not been moved."
    while IFS= read -r -d '' a && IFS= read -r -d '' b; do
        protected=${source#"$OV_HOME/"}
        [[ $b != "$protected" && $b != "$protected/"* && $protected != "$b/"* &&
           $a != "$relative" && $a != "$relative/"* && $relative != "$a/"* ]] ||
            ov_fail exists "This location overlaps an existing protected folder. Protect a whole folder or its individual items, rather than both."
    done < <(ov_vault_read_binds "$mountpoint/bind-hooks")
    ov_vault_is_exposed "$record" || ov_fail mapping_failed "The unlocked vault folder is unavailable. Lock and unlock the vault before protecting files. Your original location has not been moved."
    migration_id=$(ov_new_id); staging="$(dirname -- "$source")/.octovault-staging-$migration_id"
    [[ ! -e $staging && ! -L $staging ]] || ov_fail exists "The migration staging location already exists."
    migration=$(jq -n --arg id "$id" --arg mid "$migration_id" --arg source "$source" --arg relative "$relative" \
        --arg staging "$staging" --arg time "$(ov_now)" '{schema_version:1,vault_id:$id,migration_id:$mid,source:$source,relative:$relative,staging:$staging,stage:"prepared",created_at:$time,updated_at:$time}')
    ov_migration_save "$id" "$migration_id" "$migration"
    $password_loaded || ov_vault_password
    ov_progress migrate "Preparing to copy and verify your files" 10
    ov_migration_finish "$record" "$migration"
    ov_progress complete "Files verified after reopening; staging removed" 100
    ov_ok "$OV_MIGRATION"
}

ov_migration_recover() {
    local id mid action record migration path source staging stage mountpoint relative a b
    id=$(ov_require id); mid=$(ov_require migration_id); action=$(ov_param action resume)
    ov_id "$mid"; ov_load vaults "$id"; record=$OV_RECORD
    path="$(ov_migration_dir "$id")/$mid.json"
    [[ -f $path ]] || ov_fail not_found "The migration recovery record was not found."
    migration=$(cat -- "$path"); stage=$(jq -r .stage <<< "$migration")
    case $action in resume|rollback) ;; *) ov_fail invalid_action "Recovery action must be resume or rollback." ;; esac
    case $stage in
        rolled_back)
            ov_fail migration_cancelled "This protection attempt was cancelled when the original files were restored. Select the folder with Protect a folder or file to protect it again."
            ;;
        complete)
            ov_fail already_protected "This protection attempt has already completed. Refresh the vault to see its current protected folders."
            ;;
    esac
    case $action in
        resume)
            local OV_EVENT_RUNNING=1
            ov_vault_secure_swap "$(ov_vault_field "$record" swap_policy)"
            ov_vault_password; ov_migration_finish "$record" "$migration"; ov_ok "$OV_MIGRATION" ;;
        rollback)
            source=$(jq -r .source <<< "$migration"); staging=$(jq -r .staging <<< "$migration")
            [[ $stage == prepared || $stage == staged || $stage == copied ]] ||
                ov_fail recovery_needed "A mapped migration must be resumed; automatic rollback would change underlying locations."
            if [[ $stage == copied ]]; then
                # A crash may have published bind-hooks before saving 'mapped'.
                # Inspect the actual metadata before restoring an original that
                # a later unlock could hide beneath the copied data.
                ov_vault_is_exposed "$record" || ov_fail recovery_needed "Unlock this vault before restoring a copied move, so its folder mappings can be checked. You can also resume the interrupted move."
                mountpoint=$(ov_vault_field "$record" mountpoint); relative=$(jq -r .relative <<< "$migration")
                ov_vault_read_binds "$mountpoint/bind-hooks" >/dev/null || ov_fail invalid_mapping "The folder mapping file is invalid. The staged original has been retained."
                while IFS= read -r -d '' a && IFS= read -r -d '' b; do
                    [[ $a != "$relative" && $b != "${source#"$OV_HOME/"}" ]] ||
                        ov_fail recovery_needed "This move already has a folder mapping. Resume it so the staged original is verified safely."
                done < <(ov_vault_read_binds "$mountpoint/bind-hooks")
            fi
            if [[ $stage == prepared && -e $source && ! -L $source && ! -e $staging && ! -L $staging ]]; then
                # New migrations copy before staging. An interrupted copy has
                # left the original untouched; the encrypted partial copy stays.
                ov_migration_stage "$record" "$migration" rolled_back; ov_ok "$OV_MIGRATION"; return
            fi
            [[ ! -L $staging && ( -d $staging || -f $staging ) ]] ||
                ov_fail conflict "The retained original has changed, so it cannot be restored automatically."
            # rmdir atomically refuses folders containing any new files. This
            # also handles the empty placeholder left by a failed resume.
            if [[ -d $source && ! -L $source && -d $staging ]]; then
                ov_as_user rmdir -- "$source" ||
                    ov_fail conflict "The original folder contains other files or is still mounted. Both locations have been retained."
            fi
            [[ ! -e $source && ! -L $source && ! -L $staging && ( -d $staging || -f $staging ) ]] ||
                ov_fail conflict "The original location is occupied or the staged original has changed, so rollback will not overwrite it."
            ov_as_user mv -nT -- "$staging" "$source" || ov_fail recovery_failed "The original could not be restored."
            [[ ! -e $staging && ! -L $staging ]] || ov_fail conflict "The original location became occupied. The staged original was retained."
            ov_migration_stage "$record" "$migration" rolled_back; ov_ok "$OV_MIGRATION"
            ;;
        *) ov_fail invalid_action "Recovery action must be resume or rollback." ;;
    esac
}

ov_vault_dispatch() {
    local id record items result size
    case $OV_OP in
        vault.create|vault.import|vault.update)
            if jq -e 'has("prompt_after_unlock") or has("prompt_after_resume")' <<< "$OV_PARAMS" >/dev/null; then
                ov_fail invalid_event 'Choose one unlock prompt using open_on.'
            fi ;;
    esac
    if [[ $OV_OP == vault.close ]]; then
        ov_validate_close_request
    fi
    case $OV_OP in
        vault.list|vault.get|vault.auth-check|vault.create|vault.import|migration.list) ;;
        *) ov_load vaults "$(ov_require id)"; ov_scope_require_record "$OV_RECORD" ;;
    esac
    case $OV_OP in
        vault.list|vault.get|vault.auth-check|migration.list|vault.search) ;;
        vault.create) ov_vault_create_path; ov_resource_lock "$(ov_require file)" ;;
        vault.import) ov_resource_lock "$(ov_require file)" ;;
        *)
            id=$(ov_require id); ov_load vaults "$id"
            case $OV_OP in
                vault.open) ov_resource_lock "$(ov_vault_field "$OV_RECORD" file)" 30 open ;;
                vault.close) ov_resource_lock "$(ov_vault_field "$OV_RECORD" file)" 30 closed ;;
                *) ov_resource_lock "$(ov_vault_field "$OV_RECORD" file)" ;;
            esac
            ;;
    esac
    case $OV_OP in
        vault.open|migration.add|migration.recover) ov_vault_remember_swap "$id" ;;
    esac
    case $OV_OP in
        vault.list)
            local inventory=''
            items=$(ov_list vaults); result='[]'
            if [[ $items != '[]' && ${OV_VAULT_INVENTORY_BUSY:-false} != true ]]; then
                inventory=$(ov_vault_tomb_inventory) || inventory=''
            fi
            while IFS= read -r record; do result=$(jq --argjson item "$(ov_vault_status "$record" "$inventory")" '.+[$item]' <<< "$result"); done < <(jq -c '.[]' <<< "$items")
            ov_ok "$result" ;;
        vault.create) ov_vault_create ;;
        vault.auth-check) ov_vault_auth_check ;;
        vault.import) ov_vault_import ;;
        vault.update) ov_vault_update ;;
        vault.rename) ov_vault_rename ;;
        migration.add) ov_migration_add ;;
        migration.recover) ov_migration_recover ;;
        *)
            id=$(ov_require id); ov_load vaults "$id"; record=$OV_RECORD
            case $OV_OP in
                vault.get) ov_ok "$(ov_vault_status "$record")" ;;
                vault.open)
                    if jq -e 'has("fido2_pin") or has("fido2_credential") or has("fido2_generation")' <<< "$OV_PARAMS" >/dev/null; then
                        ov_vault_open_record "$record" true
                    else
                        ov_vault_password
                        ov_vault_open_record "$record"
                    fi
                    ov_ok "$(ov_vault_status "$OV_RECORD")" ;;
                vault.close)
                    ov_vault_close_record "$record" "$(ov_param force false)"
                    result=$(ov_vault_status "$OV_RECORD")
                    if [[ $OV_VAULT_CLOSE_WARNINGS != '[]' ]]; then
                        result=$(jq -c --argjson warnings "$OV_VAULT_CLOSE_WARNINGS" '.warnings=$warnings' <<< "$result")
                    fi
                    ov_ok "$result" ;;
                vault.remove)
                    ov_vault_require_closed "$record"
                    [[ $(ov_migration_list "$id" | jq '[.[]|select(.stage!="complete" and .stage!="rolled_back")]|length') == 0 ]] || ov_fail recovery_needed "Complete or recover pending migrations first."
                    rm -f -- "$OV_ROOT/vaults/$id.json"; ov_ok '{"removed":true,"files_preserved":true}' ;;
                vault.resize)
                    ov_vault_require_closed "$record"
                    local -a swap_args=()
                    ov_vault_secure_swap "$(ov_vault_field "$record" swap_policy)" swap_args
                    size=$(ov_vault_mib "$(ov_require size_gb)"); ov_vault_password
                    ov_vault_tomb_keyed "$record" resize "$(ov_vault_field "$record" file)" -s "$size" "${swap_args[@]}" || ov_fail resize_failed "The vault could not be resized."
                    ov_vault_unpin "$record" || ov_fail cleanup_failed "The vault was resized but its temporary container reference remains attached."
                    record=$(jq --arg size "$(ov_param size_gb)" --arg time "$(ov_now)" '.size_gb=$size | .updated_at=$time' <<< "$record")
                    ov_save vaults "$id" "$record"; ov_ok "$(ov_vault_status "$record")" ;;
                vault.passwd) ov_vault_change_password "$record" ;;
                vault.setkey) ov_vault_replace_key "$record" ;;
                vault.key-export) ov_vault_export_key "$record" ;;
                vault.index)
                    ov_vault_secure_swap "$(ov_vault_field "$record" swap_policy)"
                    ov_vault_is_open "$record" || ov_fail locked "Open the vault before indexing."
                    ov_vault_index_or_search "$record" index >&2 || ov_fail index_failed "Vault indexing failed."
                    ov_ok '{"indexed":true}' ;;
                vault.search)
                    ov_vault_secure_swap "$(ov_vault_field "$record" swap_policy)"
                    ov_vault_is_open "$record" || ov_fail locked "Open the vault before searching."
                    result=$(ov_vault_index_or_search "$record" search "$(ov_require query)" 2>/dev/null) || ov_fail search_failed "The vault indexes could not be searched."
                    ov_ok "$(jq -n --arg results "$result" '{results:$results}')" ;;
                migration.list) ov_ok "$(ov_migration_list "$id")" ;;
                *) ov_fail unknown_operation "Unknown vault operation." ;;
            esac
            ;;
    esac
}
