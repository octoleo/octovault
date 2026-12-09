# SPDX-License-Identifier: Apache-2.0
"""Disposable terminal fixture. Run with a copied Python executable named ptyxis."""

import os
import select
import signal
import sys
import time
from pathlib import Path


PROMPT = b"OCTOVAULT_TEST_PROMPT> "


def await_prompt(master):
    deadline = time.monotonic() + 10
    output = b""
    while not output.endswith(PROMPT):
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([master], [], [], remaining)[0]:
            raise TimeoutError("Interactive Bash did not reach its prompt")
        snippet = os.read(master, 4096)
        if not snippet:
            raise RuntimeError("Interactive Bash exited before reaching its prompt")
        output = (output + snippet)[-len(PROMPT):]


def main(history_file, ready_file):
    # Keep TERM pending until Bash has accepted the command. No fixture process
    # can be mistaken for a terminal outside the disposable integration account.
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
    child, master = os.forkpty()
    if child == 0:
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGTERM})
        os.environ.update(HISTFILE=history_file, HISTSIZE="100", HISTFILESIZE="100",
                          HISTCONTROL="", PS1=PROMPT.decode(), TERM="dumb")
        os.execv("/bin/bash", ["bash", "--noprofile", "--norc", "-i"])
    try:
        await_prompt(master)
        os.write(master, b": octovault-prelock-history-marker\n")
        await_prompt(master)
        Path(ready_file).touch()
        if signal.sigtimedwait({signal.SIGTERM}, 90) is None:
            raise TimeoutError("OctoVault did not request terminal closure")
    finally:
        # A terminal exit hangs up the kernel PTY. Bash itself must flush its
        # in-memory history to HISTFILE before the encrypted bind disappears.
        os.close(master)
        os.waitpid(child, 0)


if __name__ == "__main__":
    main(*sys.argv[1:])
