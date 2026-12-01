"""Supervise one QEMU guest and its service broker under a host wall-clock lease."""

import os
from signal import SIGHUP, SIGINT, SIGKILL, SIGTERM, signal
from subprocess import Popen, TimeoutExpired
from tempfile import TemporaryDirectory
from time import monotonic


def supervise(command, milliseconds):
    deadline = monotonic() + milliseconds / 1000
    stopped = None

    def cancel(signum, _frame):
        nonlocal stopped
        stopped = signum

    handlers = {sig: signal(sig, cancel) for sig in (SIGHUP, SIGINT, SIGTERM)}
    try:
        # The supervisor owns temporary boot inputs and sockets even if the
        # broker is stopped in the middle of a host request.
        with TemporaryDirectory(prefix="clavenar-machine-") as directory:
            with Popen(command, start_new_session=True, env={**os.environ, "TMPDIR": directory}) as worker:
                try:
                    while stopped is None:
                        remaining = deadline - monotonic()
                        if remaining <= 0:
                            return 124
                        try:
                            code = worker.wait(timeout=min(remaining, 0.1))
                            return 128 - code if code < 0 else code
                        except TimeoutExpired:
                            continue
                    return 128 + stopped
                finally:
                    try:
                        os.killpg(worker.pid, SIGKILL)
                    except ProcessLookupError:
                        pass
                    worker.wait()
    finally:
        for sig, previous in handlers.items():
            signal(sig, previous)
