#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
test_repository_check_concurrency() (
    local repo=$1 other_repo=$2 plan=$3 alias=$4
    local work="$TEST_ROOT/check-concurrency" check_pid backup_pid alias_pid other_pid
    mkdir "$work"
    # Each background worker gets its own process group as it does under the daemon.
    set -m
    stop_workers() {
        local pid
        for pid in $(jobs -p); do kill -KILL -- "-$pid" 2>/dev/null || :; done
        wait || :
    }
    trap stop_workers EXIT

    locked_request() (
        set +m
        OV_OP=$1
        # shellcheck disable=SC2034 # Consumed by the sourced backend.
        OV_PARAMS=$(jq -nc --arg id "$2" '{id:$id}')
        ov_repository_job_locks
        ov_operation_lock "$OV_OP"
        ov_repository_verify_job_locks
        ov_backup_dispatch
    )
    await_condition() {
        local deadline=$((SECONDS+30))
        until "$@" >/dev/null 2>&1; do
            if (( SECONDS >= deadline )); then
                printf 'Timed out waiting for %s\n' "$*" >&2
                return 1
            fi
            sleep 0.05
        done
    }

    printf 'Testing concurrent checks and backups with two repositories and an alias...\n'
    (
        set +m
        # A FIFO in place of the disposable password file holds the actual
        # Restic check at its credential read regardless of machine speed.
        ov_backup_secret_file() { mkfifo -m 0600 "$2"; }
        locked_request repository.check "$repo"
    ) >"$work/check" 2>"$work/check-events" &
    check_pid=$!
    await_condition pgrep -x -g "$check_pid" restic

    locked_request backup.run "$plan" >"$work/backup" 2>"$work/backup-events" &
    backup_pid=$!
    locked_request repository.check "$alias" >"$work/alias" 2>"$work/alias-events" &
    alias_pid=$!
    await_condition jq -es 'any(.[]; .stage == "waiting_repository")' "$work/backup-events"
    await_condition jq -es 'any(.[]; .stage == "waiting_repository")' "$work/alias-events"
    locked_request repository.snapshots "$other_repo" >"$work/other" 2>"$work/other-events" &
    other_pid=$!
    await_condition test -s "$work/other"
    wait "$other_pid"
    assert_json "$(<"$work/other")" '.ok and (.data | length == 1)'
    [[ ! -s $work/backup && ! -s $work/alias ]]

    kill -TERM -- "-$check_pid"
    if wait "$check_pid"; then printf 'Cancelled check reported success.\n' >&2; return 1; fi
    await_condition test -s "$work/backup"
    await_condition test -s "$work/alias"
    wait "$backup_pid"
    wait "$alias_pid"
    assert_json "$(<"$work/backup")" '.ok and .data.status == "success"'
    assert_json "$(<"$work/alias")" '.ok and .data.successful'
)
