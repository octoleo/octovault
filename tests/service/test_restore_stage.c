// SPDX-License-Identifier: Apache-2.0
// Drive the production finalizer against a private test mount namespace.
#define main restore_target_main
#include "../../src/service/restore-target.c"
#undef main

int main(int argc, char **argv)
{
    if (argc != 2) return 64;
    int parent = open(argv[1], O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (parent < 0) return 2;
    int stage = stage_entry(parent, "stage");
    if (stage < 0) return 2;
    volatile sig_atomic_t cancelled = 0;
    int rc = restore_stage_finish(parent, "stage", stage, parent, "final", 1, &cancelled);
    close(stage);
    close(parent);
    return rc;
}
