#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Run only inside test-authorization-integration's disposable systemd machine.
test_vault_fido_removal() {
    local user=$1 id=$2 mount=$3 record key_file container checksum before ciphertext
    local credential generation stale close_request remove_request request_file cli_command token_args prompts
    record="/var/lib/octovault/users/$(id -u "$user")/vaults/$id.json"
    key_file=$(jq -er .key_file "$record")
    container=$(jq -er .file "$record")
    close_request=$(jq -cn --arg id "$id" '{op:"vault.close",params:{id:$id}}')

    step 'enrolling an independently protected Tomb key and preserving the original key and container'
    before=$(sha256sum "$key_file" "$container")
    query "$user" "$(printf '%s' "$vault_secret" | jq -Rsc --arg id "$id" \
        '{op:"vault.update",params:{id:$id,password:.,fido2:{pin:"123456"},fido2_generation:""}}')"
    check '.response.ok and .response.data.fido2_version==2 and (.response.data|has("fido2")|not)'
    [[ $(sha256sum "$key_file" "$container") == "$before" ]]
    jq -e '.fido2.version==2 and (.fido2|keys==["credential","key","salt","vault_id","version"])' "$record" >/dev/null
    ciphertext=$(jq -er '.fido2.key | select(length > 0)' "$record")
    credential=$(jq -er .fido2.credential "$record")
    generation=$(jq -er '.fido2_generation | select(type == "string" and length > 0)' "$record")

    step 'mounting the real Tomb through its enrolled key before removal'
    query "$user" "$(jq -cn --arg id "$id" '{op:"task.prompt",params:{id:$id}}')"
    check '.response.ok and (.response.data|has("fido2")|not)'
    jq -e --arg c "$credential" --arg g "$generation" '.response.data | .fido2_credential==$c and .fido2_generation==$g' \
        <<<"$last" >/dev/null
    token_args=$(jq -cn --arg c "$credential" --arg g "$generation" '{fido2_pin:"123456",fido2_credential:$c,fido2_generation:$g}')
    query "$user" "$(jq -c --arg t "$(jq -er .response.data.ticket <<<"$last")" '{op:"task.open",params:(.+{ticket:$t})}' <<<"$token_args")"
    check '.response.ok'
    findmnt -rn --mountpoint "$mount" >/dev/null
    runuser -u "$user" -- cmp "$work/expected-vault-file" "$mount/fixture"
    query "$user" "$close_request"
    check '.response.ok'
    if findmnt -rn --mountpoint "$mount" >/dev/null; then return 1; fi

    step 'switching to protected passphrase, mounting as the owner and switching back'
    local previous=$generation
    query "$user" "$(printf '%s' "$vault_secret" | jq -Rsc --arg id "$id" --arg g "$previous" \
        '{op:"vault.update",params:{id:$id,password:.,fido2:{pin:"123456"},fido2_method:"passphrase",fido2_generation:$g}}')"
    check '.response.ok and .response.data.fido2_version==1 and (.response.data|has("fido2")|not)'
    generation=$(jq -er .fido2_generation "$record")
    [[ $generation != "$previous" ]]
    jq -e '.fido2.version==1 and (.fido2|has("key")|not) and (.fido2.ciphertext|length>0)' "$record" >/dev/null
    query "$user" "$(jq -c --arg id "$id" '{op:"task.open",params:(.+{id:$id})}' <<<"$token_args")"
    check '(.response.ok|not) and .response.error.code=="TASK_CREDENTIAL_DENIED"'
    query "$user" "$(jq -c '{op:"task.open",params:{id,fido2_pin:"123456",fido2_credential:.fido2.credential,fido2_generation}}' "$record")"
    check '.response.ok'
    findmnt -rn --mountpoint "$mount" >/dev/null
    runuser -u "$user" -- cmp "$work/expected-vault-file" "$mount/fixture"
    query "$user" "$close_request"
    check '.response.ok'
    previous=$generation
    query "$user" "$(printf '%s' "$vault_secret" | jq -Rsc --arg id "$id" --arg g "$previous" \
        '{op:"vault.update",params:{id:$id,password:.,fido2:{pin:"123456"},fido2_method:"tomb-key",fido2_generation:$g}}')"
    check '.response.ok and .response.data.fido2_version==2'
    jq -e '.fido2 | has("ciphertext")|not' "$record" >/dev/null
    generation=$(jq -er .fido2_generation "$record")
    [[ $generation != "$previous" ]]
    ciphertext=$(jq -er .fido2.key "$record")
    token_args=$(jq -c '{fido2_pin:"123456",fido2_credential:.fido2.credential,fido2_generation}' "$record")

    step 'preserving the enrollment after failed verification or canceled administrator authentication'
    query "$user" "$(jq -cn --arg id "$id" '{op:"task.prompt",params:{id:$id}}')"
    stale=$(jq -er .response.data.ticket <<<"$last")
    checksum=$(sha256sum "$record")
    before=$(sha256sum "$key_file" "$container")
    remove_request=$(printf '%s' "$vault_secret" | jq -Rsc --arg id "$id" --arg g "$generation" \
        '{op:"vault.update",params:{id:$id,fido2:null,fido2_generation:$g,password:.}}')
    query "$user" "$(jq -c '.params.password="incorrect fixture passphrase"' <<<"$remove_request")"
    check '(.response.ok|not) and .response.error.code=="invalid_password"'
    [[ $(sha256sum "$record") == "$checksum" ]]
    (
        # The key carrier is user controlled. Successful GPG decryption alone
        # must not authorize removing a token for a different LUKS secret.
        local scratch_key="$work/$user/substituted-key" original_key="$work/$user/original-key"
        runuser -u "$user" -- head -c 256 /dev/urandom >"$work/unrelated-material"
        chmod 0644 "$work/unrelated-material"
        printf '%s' "$vault_secret" | runuser -u "$user" -- gpg --batch --no-tty --pinentry-mode loopback \
            --passphrase-fd 0 --armor --symmetric --cipher-algo AES256 --output "$scratch_key" "$work/unrelated-material"
        mv -- "$key_file" "$original_key"
        trap 'mv -f -- "$original_key" "$key_file"' EXIT
        mv -- "$scratch_key" "$key_file"
        query "$user" "$remove_request"
        check '(.response.ok|not) and .response.error.code=="key_verification_failed"'
        [[ $(sha256sum "$record") == "$checksum" ]]
    )
    query "$user" "$(jq -c '.params.fido2_generation="old-generation"' <<<"$remove_request")"
    check '(.response.ok|not) and .response.error.code=="fido2_changed"'
    [[ $(sha256sum "$record") == "$checksum" ]]
    # The CLI reads the private request from a FIFO. No secret is passed in argv.
    request_file="$work/$user/removal.pipe"
    mkfifo -m 0600 "$request_file"
    chown "$user:$user" "$request_file"
    cli_command=$(jq -cn --arg file "$request_file" '{test:"cli",arguments:["--json","request",$file]}')
    query "$user" '{"test":"mode","value":"cancel"}'
    prompts=$(jq -er .challenges <<<"$last")
    printf '%s\n' "$remove_request" >"$request_file" &
    local writer=$!
    query "$user" "$cli_command"
    wait "$writer"
    check "(.response.ok|not) and .challenges > $prompts"
    [[ $(sha256sum "$record") == "$checksum" ]]
    query "$user" '{"test":"mode","value":"approve"}'
    printf '%s\n' "$remove_request" >"$request_file" &
    writer=$!
    query "$user" "$cli_command"
    wait "$writer"
    rm -f -- "$request_file"
    check '.response.ok'
    jq -e 'has("fido2")==false and has("fido2_generation")==false' "$record" >/dev/null
    if grep -rqFf <(printf '%s\n' "$ciphertext") "/var/lib/octovault/users/$(id -u "$user")"; then
        printf 'The removed hardware-protected key is still present in saved OctoVault state.\n' >&2
        return 1
    fi
    [[ $(sha256sum "$key_file" "$container") == "$before" ]]

    step 'rejecting the old token and its outstanding ticket after removal'
    query "$user" "$(jq -c --arg t "$stale" '{op:"task.open",params:(.+{ticket:$t})}' <<<"$token_args")"
    check '(.response.ok|not) and .response.error.code=="TASK_UNAVAILABLE"'
    query "$user" "$(jq -c --arg id "$id" '{op:"task.open",params:(.+{id:$id})}' <<<"$token_args")"
    check '(.response.ok|not) and .response.error.code=="TASK_CREDENTIAL_DENIED"'
    if findmnt -rn --mountpoint "$mount" >/dev/null; then return 1; fi
    query "$user" "$(jq -cn --arg id "$id" '{op:"task.prompt",params:{id:$id}}')"
    check '.response.ok and .response.data.auth=="passphrase" and (.response.data | has("fido2") or has("fido2_credential") or has("fido2_generation") | not)'
    # The enclosing test next mounts this same Tomb using the original passphrase
    # and compares its saved fixture bytes, with the management interface locked.
}
