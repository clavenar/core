"""Supervise one QEMU guest and its service broker under a host wall-clock lease."""

import ctypes
import os
import sys
from signal import SIGHUP, SIGINT, SIGKILL, SIGTERM, signal
from subprocess import Popen, TimeoutExpired
from tempfile import TemporaryDirectory
from time import monotonic


def owned_command(command):
    if sys.platform != "linux":
        return command
    return [sys.executable, "-B", __file__, str(os.getpid()), *command]


def prctl(option, value):
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(option, value, 0, 0, 0) < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def exec_child(parent, command):
    # Arm parent death first, then detect an owner that died before prctl.
    prctl(1, SIGKILL)  # PR_SET_PDEATHSIG
    if os.getppid() != parent:
        return 125
    os.execvp(command[0], command)


def supervise(command, milliseconds, record=None):
    deadline = monotonic() + milliseconds / 1000
    stopped = None

    def cancel(signum, _frame):
        nonlocal stopped
        stopped = signum

    # The supervisor is a dedicated process. Reap an orphaned QEMU in its
    # private process group even when the broker cannot run its cleanup.
    if sys.platform == "linux":
        prctl(36, 1)  # PR_SET_CHILD_SUBREAPER
    handlers = {sig: signal(sig, cancel) for sig in (SIGHUP, SIGINT, SIGTERM)}
    try:
        # The supervisor owns temporary boot inputs and sockets even if the
        # broker is stopped in the middle of a host request.
        with TemporaryDirectory(prefix="clavenar-machine-") as directory:
            env = {**os.environ, "TMPDIR": directory, "CLV_LEASED_WORKER": "1"}
            with Popen(owned_command(command), start_new_session=True, env=env) as worker:
                try:
                    if record:
                        record.update("booting")
                    while stopped is None:
                        remaining = deadline - monotonic()
                        if remaining <= 0:
                            code, result = 124, "expired"
                            break
                        try:
                            code = worker.wait(timeout=min(remaining, 0.1))
                        except TimeoutExpired:
                            continue
                        code = 128 - code if code < 0 else code
                        result = "finished" if code == 0 else "failed"
                        break
                    else:
                        code, result = 128 + stopped, "cancelled"
                finally:
                    try:
                        os.killpg(worker.pid, SIGKILL)
                    except ProcessLookupError:
                        pass
                    worker.wait()
                    if sys.platform == "linux":
                        while True:
                            try:
                                os.waitpid(-worker.pid, 0)
                            except ChildProcessError:
                                break
        if record:
            record.finish(result, code)
        return code
    except OSError:
        if record:
            record.finish("failed", 1)
        raise
    finally:
        for sig, previous in handlers.items():
            signal(sig, previous)


if __name__ == "__main__":
    raise SystemExit(exec_child(int(sys.argv[1]), sys.argv[2:]))
