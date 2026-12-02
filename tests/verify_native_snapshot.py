"""Verify an offline goal across a QEMU full-machine save and restore."""

import argparse
from contextlib import closing
from hashlib import file_digest
import json
from pathlib import Path
import re
from shutil import copyfile
from tempfile import TemporaryDirectory
from time import monotonic, monotonic_ns, sleep

from qemu_monitor import qmp_session
from test_qemu_guest_only import ACCEL, ARCH, TARGET_DIR, QemuShell, build_kernel


def expect_line(guest, command, expected):
    output = guest.command(command)
    if expected not in output.splitlines():
        raise RuntimeError(f"{command!r} did not report {expected!r}: {output!r}")


def qmp_options(socket):
    # Double commas so the option parser treats them as part of the socket name.
    name = str(socket).replace(",", ",,")
    return "-qmp", f"unix:{name},server=on,wait=off"


def wait_for_monitor(socket, guest):
    deadline = monotonic() + 5
    while not socket.is_socket():
        if guest.guest.poll() is not None or monotonic() >= deadline:
            raise RuntimeError("The destination QEMU monitor did not start")
        sleep(0.02)


def wait_for_migration(command):
    deadline = monotonic() + 10
    while True:
        progress = command("query-migrate")
        status = progress.get("status")
        if status == "completed":
            return
        if status in ("failed", "cancelled") or monotonic() >= deadline:
            raise RuntimeError(f"QEMU migration did not complete: {progress}")
        sleep(0.02)


def require_paused(command):
    status = command("query-status")
    if status["running"] or status["status"] != "paused":
        raise RuntimeError(f"Expected a paused VM: {status}")


def sha256(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def verify(kernel, directory):
    guest_kernel = directory / "clavenar-kernel"
    copyfile(kernel, guest_kernel)
    kernel_digest = sha256(guest_kernel)
    snapshot = directory / "vm.state"
    source_monitor = directory / "source.qmp"
    uri = f"file:{snapshot}"
    marker = b"private RamFS marker before full-machine save"

    with closing(QemuShell(kernel=guest_kernel, qemu_args=qmp_options(source_monitor))) as source:
        source.read_prompt("boot the snapshot source")
        source.command(f"write /snapshot-marker {marker.decode('ascii')}")
        expect_line(source, "cat /snapshot-marker", marker)
        source.command("goal create --egress offline")
        launch = source.command("agent run --suspended hello")
        child = re.search(rb"(?m)^agent=0x[0-9a-f]{16} child=(0x[0-9a-f]{16})\r?$", launch)
        if child is None:
            raise RuntimeError(f"The offline agent did not launch: {launch!r}")
        suspended = b"Suspended child=" + child[1]
        expect_line(source, "agent status", suspended)
        expect_line(source, "goal status", b"egress=offline")
        with qmp_session(source_monitor) as command:
            command("stop")
            require_paused(command)
            started = monotonic_ns()
            command("migrate", uri=uri)
            wait_for_migration(command)
            saved_ns = monotonic_ns() - started

    snapshot_digest = sha256(snapshot)
    destination_monitor = directory / "destination.qmp"
    options = (*qmp_options(destination_monitor), "-incoming", "defer", "-S")
    with closing(QemuShell(kernel=guest_kernel, qemu_args=options)) as restored:
        wait_for_monitor(destination_monitor, restored)
        with qmp_session(destination_monitor) as command:
            started = monotonic_ns()
            command("migrate-incoming", uri=uri)
            wait_for_migration(command)
            restored_ns = monotonic_ns() - started
            require_paused(command)
            command("cont")
        expect_line(restored, "cat /snapshot-marker", marker)
        expect_line(restored, "goal status", b"egress=offline")
        expect_line(restored, "agent status", suspended)
        expect_line(restored, "agent resume", b"agent resumed")
        expect_line(restored, "wait hello", b"hello exited 0x0000000000000000")
        expect_line(restored, "goal close", b"goal closed")

    return {
        "arch": ARCH,
        "accel": ACCEL,
        "kernel_sha256": kernel_digest,
        "snapshot_sha256": snapshot_digest,
        "snapshot_bytes": snapshot.stat().st_size,
        "save_ns": saved_ns,
        "restore_ns": restored_ns,
        "offline_goal_recovered": True,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, help="Prebuilt native kernel for the selected architecture")
    args = parser.parse_args()
    kernel = args.kernel or build_kernel(TARGET_DIR)
    with TemporaryDirectory(prefix="clavenar-vm-snapshot-") as work:
        report = verify(kernel, Path(work))
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
