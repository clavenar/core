"""Verify an offline goal across a QEMU full-machine save and restore."""

import argparse
from contextlib import closing
from hashlib import file_digest
import json
import os
from pathlib import Path
import re
from shutil import copyfile, copyfileobj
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


def runtime_identity(guest, command):
    executable = Path("/proc") / str(guest.guest.pid) / "exe"
    args = guest.guest.args
    return {
        "qemu_sha256": sha256(executable),
        "qemu_version": command("query-version"),
        "machine_arguments": args[1:args.index("-kernel")],
    }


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
            runtime = runtime_identity(source, command)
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
            if runtime_identity(restored, command) != runtime:
                raise RuntimeError("The destination QEMU runtime differs from the source")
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
        "version": 1,
        "arch": ARCH,
        "accel": ACCEL,
        "runtime": runtime,
        "kernel_sha256": kernel_digest,
        "snapshot_sha256": snapshot_digest,
        "snapshot_bytes": snapshot.stat().st_size,
        "suspended_child": child[1].decode("ascii"),
        "save_ns": saved_ns,
        "restore_ns": restored_ns,
        "offline_goal_recovered": True,
    }


def retain(directory, destination, report):
    destination.mkdir(mode=0o700)
    created = []
    try:
        for name, digest in (
            ("clavenar-kernel", report["kernel_sha256"]),
            ("vm.state", report["snapshot_sha256"]),
        ):
            target = destination / name
            with (directory / name).open("rb") as source, target.open("xb") as output:
                created.append(target)
                os.fchmod(output.fileno(), 0o600)
                copyfileobj(source, output)
                output.flush()
                os.fsync(output.fileno())
            if sha256(target) != digest:
                raise RuntimeError(f"The retained {name} differs from the verified copy")

        payload = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
        manifest = destination / "snapshot.json"
        with manifest.open("xb") as output:
            created.append(manifest)
            os.fchmod(output.fileno(), 0o600)
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        for path in (destination, destination.parent):
            descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        return sha256(manifest)
    except BaseException:
        for path in reversed(created):
            path.unlink()
        destination.rmdir()
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, help="Prebuilt native kernel for the selected architecture")
    parser.add_argument("--output", type=Path, help="New directory for the verified state and manifest")
    args = parser.parse_args()
    kernel = args.kernel or build_kernel(TARGET_DIR)
    with TemporaryDirectory(prefix="clavenar-vm-snapshot-") as work:
        directory = Path(work)
        report = verify(kernel, directory)
        if args.output is not None:
            report["manifest_sha256"] = retain(directory, args.output, report)
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
