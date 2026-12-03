"""Verify an offline goal across a QEMU full-machine save and restore."""

import argparse
from contextlib import closing
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
from shutil import copyfile, copyfileobj
from stat import S_ISREG
from tempfile import TemporaryDirectory
from time import monotonic, monotonic_ns, sleep

from qemu_monitor import qmp_session
from test_qemu_guest_only import ACCEL, ARCH, TARGET_DIR, QemuShell, build_kernel

MARKER = b"private RamFS marker before full-machine save"
MAX_KERNEL_BYTES = 64 << 20
MAX_SNAPSHOT_BYTES = 512 << 20
MAX_MANIFEST_BYTES = 16 << 10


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


def digest_file(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def runtime_identity(guest, command):
    executable = Path("/proc") / str(guest.guest.pid) / "exe"
    args = guest.guest.args
    return {
        "qemu_sha256": digest_file(executable),
        "qemu_version": command("query-version"),
        "machine_arguments": args[1:args.index("-kernel")],
    }


def verify(kernel, directory):
    guest_kernel = directory / "clavenar-kernel"
    copyfile(kernel, guest_kernel)
    kernel_digest = digest_file(guest_kernel)
    snapshot = directory / "vm.state"
    source_monitor = directory / "source.qmp"
    uri = f"file:{snapshot}"

    with closing(QemuShell(kernel=guest_kernel, qemu_args=qmp_options(source_monitor))) as source:
        source.read_prompt("boot the snapshot source")
        source.command(f"write /snapshot-marker {MARKER.decode('ascii')}")
        expect_line(source, "cat /snapshot-marker", MARKER)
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

    snapshot_digest = digest_file(snapshot)
    restored_ns = verify_restore(directory, runtime, child[1])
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


def verify_restore(directory, runtime, child):
    destination_monitor = directory / "destination.qmp"
    options = (*qmp_options(destination_monitor), "-incoming", "defer", "-S")
    with closing(QemuShell(kernel=directory / "clavenar-kernel", qemu_args=options)) as restored:
        wait_for_monitor(destination_monitor, restored)
        with qmp_session(destination_monitor) as command:
            if runtime_identity(restored, command) != runtime:
                raise RuntimeError("The destination QEMU runtime differs from the source")
            started = monotonic_ns()
            command("migrate-incoming", uri=f"file:{directory / 'vm.state'}")
            wait_for_migration(command)
            restored_ns = monotonic_ns() - started
            require_paused(command)
            command("cont")
        expect_line(restored, "cat /snapshot-marker", MARKER)
        expect_line(restored, "goal status", b"egress=offline")
        expect_line(restored, "agent status", b"Suspended child=" + child)
        expect_line(restored, "agent resume", b"agent resumed")
        expect_line(restored, "wait hello", b"hello exited 0x0000000000000000")
        expect_line(restored, "goal close", b"goal closed")

    return restored_ns


def retain(directory, destination, report):
    if (directory / "clavenar-kernel").stat().st_size > MAX_KERNEL_BYTES:
        raise ValueError("The kernel exceeds the snapshot package size limit")
    if report["snapshot_bytes"] > MAX_SNAPSHOT_BYTES:
        raise ValueError("The VM state exceeds the snapshot package size limit")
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
            if digest_file(target) != digest:
                raise RuntimeError(f"The retained {name} differs from the verified copy")

        payload = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
        if len(payload) > MAX_MANIFEST_BYTES:
            raise ValueError("The snapshot manifest exceeds its allowed size")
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
        return digest_file(manifest)
    except BaseException:
        for path in reversed(created):
            path.unlink()
        destination.rmdir()
        raise


def open_regular(path):
    source = os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb")
    if not S_ISREG(os.fstat(source.fileno()).st_mode):
        source.close()
        raise ValueError(f"{path.name} must be a regular file")
    return source


def checked_copy(source, target, digest, limit, *, exact=False):
    with open_regular(source) as incoming, target.open("xb") as private:
        remaining = limit
        while chunk := incoming.read(min(remaining + 1, 1 << 20)):
            remaining -= len(chunk)
            if remaining < 0:
                raise ValueError(f"{source.name} exceeds its allowed size")
            private.write(chunk)
    if (exact and remaining != 0) or digest_file(target) != digest:
        raise ValueError(f"{source.name} differs from its manifest")


def restore(bundle, pin, directory):
    with open_regular(bundle / "snapshot.json") as source:
        payload = source.read(MAX_MANIFEST_BYTES + 1)
    if len(payload) > MAX_MANIFEST_BYTES or sha256(payload).hexdigest() != pin:
        raise ValueError("The snapshot manifest does not match the approved digest")
    report = json.loads(payload)
    if not isinstance(report, dict) or type(report.get("version")) is not int or report["version"] != 1:
        raise ValueError("Unsupported snapshot manifest version")
    if report.get("arch") != ARCH or report.get("accel") != ACCEL:
        raise ValueError("The snapshot architecture or accelerator differs from this invocation")
    child = report.get("suspended_child")
    size = report.get("snapshot_bytes")
    if (report.get("offline_goal_recovered") is not True
            or not isinstance(report.get("runtime"), dict)
            or not isinstance(child, str) or re.fullmatch(r"0x[0-9a-f]{16}", child) is None
            or type(size) is not int or not 0 < size <= MAX_SNAPSHOT_BYTES):
        raise ValueError("The manifest does not describe a verified offline snapshot")
    checked_copy(bundle / "clavenar-kernel", directory / "clavenar-kernel",
                 report.get("kernel_sha256"), MAX_KERNEL_BYTES)
    checked_copy(bundle / "vm.state", directory / "vm.state",
                 report.get("snapshot_sha256"), size, exact=True)
    restored_ns = verify_restore(directory, report["runtime"], child.encode("ascii"))
    return {"arch": ARCH, "accel": ACCEL, "manifest_sha256": pin,
            "restore_ns": restored_ns, "offline_goal_recovered": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, help="Prebuilt native kernel for the selected architecture")
    parser.add_argument("--output", type=Path, help="New directory for the verified state and manifest")
    parser.add_argument("--restore", type=Path, help="Verify and restore a retained offline snapshot")
    parser.add_argument("--manifest-sha256", help="Approved SHA-256 digest of snapshot.json")
    args = parser.parse_args()
    if args.restore is None and args.manifest_sha256 is not None:
        parser.error("--manifest-sha256 requires --restore")
    if args.restore is not None and (args.output is not None or args.kernel is not None
                                     or not re.fullmatch(r"[0-9a-f]{64}", args.manifest_sha256 or "")):
        parser.error("--restore requires --manifest-sha256 and supplies its own kernel")
    try:
        with TemporaryDirectory(prefix="clavenar-vm-snapshot-") as work:
            directory = Path(work)
            if args.restore is not None:
                report = restore(args.restore, args.manifest_sha256, directory)
            else:
                report = verify(args.kernel or build_kernel(TARGET_DIR), directory)
                if args.output is not None:
                    report["manifest_sha256"] = retain(directory, args.output, report)
    except (OSError, RuntimeError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
