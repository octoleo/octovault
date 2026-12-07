#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Restore a real repository created outside OctoVault into empty local state.
test_fresh_recovery() (
    local base="$TEST_ROOT/portable-recovery" source_root repo selected deleted sibling
    local old latest destination rid args result options found original target path
    local full params partial pack index bytes blob offset byte
    mkdir -p "$base/storage" "$base/source/A" "$base/source/B"
    source_root="$base/source"
    repo="$base/storage/incoming"
    selected="$source_root/A/quote[1].txt"
    sibling="$source_root/A/quote1.txt"
    deleted="$source_root/B/gone.txt"
    printf 'First selected revision\n' >"$selected"
    printf 'Original unselected sibling\n' >"$sibling"
    printf 'Deleted in the second snapshot\n' >"$deleted"
    printf 'Hidden file at the root of the snapshot\n' >"$base/.snapshot-hidden"
    cp -- "$selected" "$base/first-selected"
    cp -- "$deleted" "$base/first-deleted"
    cp -- "$sibling" "$base/first-sibling"
    export RESTIC_REPOSITORY="$repo" RESTIC_PASSWORD_FILE="$base/recovery-password"
    cat /proc/sys/kernel/random/uuid >"$RESTIC_PASSWORD_FILE"
    restic init >/dev/null
    (cd -- "$base" && restic backup --time '2024-04-19 12:00:00' "$source_root" .snapshot-hidden >/dev/null)
    old=$(restic snapshots --json | jq -er '.[0].id')
    rm -- "$deleted"
    printf 'Second revision is longer\n' >"$selected"
    printf 'New sibling must survive selected restores.\n' >"$sibling"
    cp -- "$sibling" "$base/current-sibling"
    (cd -- "$base" && restic backup --time '2024-04-20 12:00:00' "$source_root" .snapshot-hidden >/dev/null)
    latest=$(restic snapshots --json | jq -er 'sort_by(.time)|last.id')
    [[ $latest != "$old" ]]

    printf 'Testing fresh-owner recovery using only a repository and its recovery password...\n'
    OV_ROOT="$base/fresh-state"
    OV_RUNTIME_ROOT="$base/fresh-run"
    mkdir -p "$OV_ROOT"
    destination=$(request destination.save "$(jq -nc --arg path "$base/storage" '{name:"Portable source",type:"local",path:$path}')")
    destination=$(jq -er .data.id <<<"$destination")
    args=$(jq -nc --arg d "$destination" '{name:"Recovered repository",destination_id:$d,path:"incoming"}')
    if result=$(request repository.import "$(jq '.password="incorrect"' <<<"$args")" 2>/dev/null); then
        printf 'Import accepted the wrong repository password.\n' >&2; return 1
    fi
    assert_json "$result" '.ok == false'
    assert_json "$(request repository.list '{}')" '.ok and .data==[]'
    args=$(jq --rawfile pwd "$RESTIC_PASSWORD_FILE" '.password=($pwd|rtrimstr("\n"))' <<<"$args")
    result=$(request repository.import "$args")
    rid=$(jq -er .data.id <<<"$result")
    assert_json "$(request backup.list '{}')" '.ok and .data==[]'
    args=$(jq -nc --arg id "$rid" '{id:$id}')
    result=$(request repository.snapshots "$args")
    jq -e --arg old "$old" --arg latest "$latest" '(.data|map(.id)|sort)==([$old,$latest]|sort)' <<<"$result" >/dev/null
    options=$(request repository.restore-options "$args")
    assert_json "$options" '.ok and (.data.engine|startswith("restic ")) and (.data.overwrite|index("never")!=null and index("always")!=null)'
    printf 'Testing pinned recovery of deleted files and selections across directories...\n'
    target="$base/selected-restore"
    params=$(jq -nc --arg id "$rid" --arg snap "$old" --arg target "$target" --arg a "$selected" --arg b "$deleted" \
        '{id:$id,snapshot:$snap,restore_scope:"selection",location:"alternate",target:$target,overwrite:"never",literal_paths:[$a,$b]}')
    result=$(request repository.restore "$params")
    assert_json "$result" '.ok and .data.status=="restored" and .data.restored>=2 and .data.failed==0 and .data.verified'
    jq -e --arg snap "$old" '.data.snapshot==$snap' <<<"$result" >/dev/null
    cmp "$base/first-selected" "$target$selected"
    cmp "$base/first-deleted" "$target$deleted"
    [[ ! -e $target$sibling ]]
    result=$(request repository.restore "$(jq --arg target "$base/newer-restore" --arg snap "$latest" \
        '.target=$target | .snapshot=$snap | .literal_paths=[.literal_paths[0]]' <<<"$params")")
    jq -e --arg snap "$latest" '.ok and .data.snapshot==$snap and .data.verified' <<<"$result" >/dev/null
    cmp "$selected" "$base/newer-restore$selected"
    [[ ! -e $base/newer-restore$deleted ]]
    full="$base/full-restore"
    result=$(request repository.restore "$(jq --arg target "$full" '.target=$target | .restore_scope="entire" | del(.literal_paths)' <<<"$params")")
    assert_json "$result" '.ok and .data.status=="restored" and .data.failed==0 and .data.verified'
    cmp "$base/first-selected" "$full$selected"
    cmp "$base/first-sibling" "$full$sibling"
    cmp "$base/first-deleted" "$full$deleted"
    cmp "$base/.snapshot-hidden" "$full/.snapshot-hidden"

    printf 'Testing the installed engine overwrite choices at alternate and original locations...\n'
    original=$(jq 'del(.target) | .location="original"' <<<"$params")
    if jq -e .data.native_overwrite <<<"$options" >/dev/null; then
        assert_json "$options" '.data.overwrite==["never","if-newer","if-changed","always"]'
        printf 'Keep my existing version.\n' >"$target$selected"
        result=$(request repository.restore "$params")
        assert_json "$result" '.ok and .data.status=="skipped" and .data.skipped>=2 and .data.restored==0'
        [[ $(cat "$target$selected") == 'Keep my existing version.' ]]
        touch -d '2035-01-01 UTC' "$target$selected"
        result=$(request repository.restore "$(jq '.overwrite="if-newer"' <<<"$params")")
        assert_json "$result" '.ok and .data.skipped>0'
        [[ $(cat "$target$selected") == 'Keep my existing version.' ]]
        touch -d '2000-01-01 UTC' "$target$selected"
        result=$(request repository.restore "$(jq '.overwrite="if-newer"' <<<"$params")")
        assert_json "$result" '.ok and .data.restored>0'
        cmp "$base/first-selected" "$target$selected"
        printf 'Changed file requiring recovery\n' >"$target$selected"
        result=$(request repository.restore "$(jq '.overwrite="if-changed"' <<<"$params")")
        assert_json "$result" '.ok and .data.restored>0'
        cmp "$base/first-selected" "$target$selected"
    else
        assert_json "$options" '.data.overwrite==["never","always"]'
        expect_error restic_upgrade_required repository.restore "$params"
        mkdir "$base/empty-existing"
        expect_error restic_upgrade_required repository.restore "$(jq --arg t "$base/empty-existing" '.target=$t' <<<"$params")"
        [[ -z $(find "$base/empty-existing" -mindepth 1 -print -quit) ]]
        expect_error restic_upgrade_required repository.restore "$original"
        [[ ! -e $deleted ]]
        expect_error invalid_overwrite repository.restore "$(jq '.overwrite="if-newer"' <<<"$params")"
    fi
    result=$(request repository.restore "$(jq '.overwrite="always"' <<<"$original")")
    assert_json "$result" '.ok and .data.status=="restored" and .data.failed==0'
    cmp "$base/first-selected" "$selected"
    cmp "$base/first-deleted" "$deleted"
    cmp "$base/current-sibling" "$sibling"

    printf 'Testing recovery from a search result in the historical snapshot...\n'
    found=$(request repository.find "$(jq '. + {pattern:"gone.txt",page_size:30,offset:0}' <<<"$args")")
    path=$(jq -ec --arg snap "$old" --arg path "$deleted" '
        [.data.items[]|select(.path==$path)]|select(length==1 and .[0].snapshot==$snap)|.[0]' <<<"$found")
    args=$(jq -c --arg id "$rid" --arg target "$base/from-search" \
        '{id:$id,snapshot:.snapshot,literal_paths:[.path],restore_scope:"selection",location:"alternate",target:$target,overwrite:"never"}' <<<"$path")
    result=$(request repository.restore "$args")
    assert_json "$result" '.ok and .data.status=="restored" and .data.verified'
    cmp "$base/first-deleted" "$base/from-search$deleted"
    [[ ! -e $base/from-search$selected ]]

    printf 'Testing zero matches, partial selections and damaged Restic data...\n'
    partial="$base/missing-selected"
    expect_error no_matches repository.restore "$(jq --arg t "$partial" --arg snap "$latest" '.target=$t | .snapshot=$snap' <<<"$params")"
    [[ ! -e $partial$selected && ! -e $partial$deleted ]]
    expect_error no_matches repository.restore "$(jq --arg t "$partial" '.target=$t | .restore_scope="patterns" |
        .include=["/cannot-match-this-fixture-*"] | del(.literal_paths)' <<<"$params")"
    # Damage just one data pack in this disposable incoming repository. The
    # index and tree are intact, so the failure occurs while restoring bytes.
    blob=$(sha256sum "$base/first-selected" | cut -d' ' -f1)
    while IFS= read -r index; do
        IFS=$'\t' read -r pack offset <<<"$(restic cat index "$index" | jq -r --arg blob "$blob" '
            first(.packs[] as $p | $p.blobs[] | select(.type=="data" and .id==$blob) | [$p.id,.offset] | @tsv) // empty')"
        [[ -z $pack ]] || break
    done < <(restic list index)
    [[ ${pack:-} =~ ^[0-9a-f]{64}$ ]]
    bytes="$repo/data/${pack:0:2}/$pack"
    [[ -s $bytes ]]
    chmod u+w -- "$bytes"
    # Preserve the stored length so older Restic versions immediately report
    # authentication failure instead of retrying a short read from storage.
    byte=$(od -An -tu1 -j "$offset" -N 1 -- "$bytes")
    printf -v byte '\\%03o' "$((byte ^ 255))"
    printf '%b' "$byte" | dd of="$bytes" bs=1 seek="$offset" count=1 conv=notrunc status=none
    if result=$(request repository.restore "$(jq --arg t "$base/damaged" '.target=$t | .restore_scope="entire" | del(.literal_paths)' <<<"$params")"); then
        printf 'Restore reported success on deliberately damaged repository data.\n' >&2; return 1
    fi
    assert_json "$result" '.ok==false and (.error.restore|.verified==false and (.failed==null or .failed>0) and (.status=="partial" or .status=="failed"))'
)
