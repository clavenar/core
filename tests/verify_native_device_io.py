"""Measure QEMU journal I/O for a checksum-pinned native package."""

import argparse
from contextlib import contextmanager
from functools import partial
from hashlib import file_digest, sha256
import json
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory
from time import monotonic_ns

from verify_native_pair import pause_search, release, require, review_file_creation
from qemu_monitor import block_stats, qmp_session

from boot_images import digest_argument
from machine_artifact import EMPTY_TREE, SECTOR_BYTES
from machine_snapshot import stage_qemu
from release_qualification import BLOCK_TRANSPORT, COUNTERS, require_passive, require_persisted

FAILED_IO_COUNTERS = tuple(
    f"{kind}_{operation}_operations"
    for kind in ("failed", "invalid")
    for operation in ("rd", "wr", "flush")
)


@contextmanager
def measured_boot(package, disk, accelerator, *, read_only=False, qemu_executable=None):
    control = disk.with_suffix(".sock")
    args = ("-qmp", f"unix:{control},server=on,wait=off")
    with package.boot(disk, accel=accelerator, qemu_args=args, read_only=read_only,
                      qemu_executable=qemu_executable) as guest:
        boot = guest.read_prompt("measured journal boot")
        version = package.metadata["kernel_version"]
        if f"Clavenar kernel booted (v{version})".encode() not in boot.splitlines():
            raise ValueError("the measured boot did not identify the pinned kernel version")
        with qmp_session(control) as qmp:
            yield guest, qmp


def measure(qmp, activity, *, phase):
    before = block_stats(qmp, "journal")
    start = monotonic_ns()
    try:
        activity()
    except (AssertionError, OSError, RuntimeError, ValueError) as error:
        elapsed = monotonic_ns() - start
        try:
            after = block_stats(qmp, "journal")
        except (OSError, RuntimeError, StopIteration, ValueError) as query_error:
            raise ValueError(f"{phase} failed\n{error}\nQEMU counters unavailable ({query_error})") from error
        delta = {key: after.get(key, 0) - before.get(key, 0) for key in (*COUNTERS, *FAILED_IO_COUNTERS)}
        measured = {"host_elapsed_ns": elapsed, **delta}
        raise ValueError(f"{phase} failed\n{error}\nQEMU I/O delta {json.dumps(measured, sort_keys=True)}") from error
    elapsed = monotonic_ns() - start
    after = block_stats(qmp, "journal")
    if any(after.get(key, 0) != before.get(key, 0) for key in FAILED_IO_COUNTERS):
        raise ValueError("a native journal operation caused failed or invalid block requests")
    delta = {key: after[key] - before[key] for key in COUNTERS}
    if elapsed <= 0 or any(value < 0 for value in delta.values()):
        raise ValueError("the native block statistics moved backwards")
    return {"host_elapsed_ns": elapsed, **delta}


def measure_publication(package, disk, boot, *, extended=False):
    if extended:
        template = package.directory / package.metadata["extended_tree_template"]
        disk.write_bytes(template.read_bytes())
    else:
        disk.write_bytes(EMPTY_TREE)
    with boot(disk) as (guest, qmp):
        def stage():
            guest.command("mkdir /work")
            review_file_creation(guest, "sample.txt", "device-io")

        staged = measure(qmp, stage, phase="publication staging and review")
        require_passive(staged, "staging and review")
        commit = measure(qmp, lambda: require(guest, "goal commit", b"creation committed"), phase="publication commit")
        require_persisted(commit, "reviewed publication")
        require(guest, "goal close", b"goal closed")
        require(guest, "goal status --durable", b"generation=0x0000000000000001")
    frozen = disk.read_bytes()
    with boot(disk, read_only=True) as (guest, qmp):
        counters = block_stats(qmp, "journal")
        if any(counters.get(key, 0) for key in FAILED_IO_COUNTERS):
            raise ValueError("read-only journal recovery caused failed or invalid block requests")
        recovery = {key: counters[key] for key in COUNTERS}
        if not recovery["rd_operations"] or recovery["rd_bytes"] < SECTOR_BYTES:
            raise ValueError("the read-only boot did not read the publication journal")
        require_passive(recovery, "read-only publication boot")
        require(guest, "goal status --durable", b"writes=unavailable")
        lookup = measure(qmp, lambda: require(guest, "cat /work/sample.txt", b"device-io"), phase="recovered publication lookup")
        require_passive(lookup, "recovered publication lookup")
    if disk.read_bytes() != frozen:
        raise ValueError("read-only publication recovery changed the recorded journal")
    return {"stage_review": staged, "commit": commit, "readonly_boot_io": recovery, "lookup": lookup,
            "journal_sha256": sha256(frozen).hexdigest()}


def measure_checkpoint(package, disk, boot):
    package.new_checkpoint(disk)
    with boot(disk) as (guest, qmp):
        paused = measure(qmp, lambda: pause_search(guest), phase="checkpoint pause")
        require_persisted(paused, "paused checkpoint")
    with boot(disk) as (guest, qmp):
        def resume():
            require(guest, "agent resume", b"agent checkpoint resumed")
            require(guest, "wait hello", b"detail protected")
            require(guest, "recv --show-protected hello", b"Hello from RamFS")
            require(guest, "goal budget", b"available=0 reserved=0 spent=36")
            require(guest, "goal close", b"goal closed")

        resumed = measure(qmp, resume, phase="checkpoint resume")
        require_persisted(resumed, "checkpoint resume")
    frozen = disk.read_bytes()
    with boot(disk, read_only=True) as (guest, qmp):
        def replay():
            require(guest, "agent status", b"checkpoint=completed egress=guest-only journal_writes=unavailable")
            require(guest, "recv --show-protected --checkpoint hello", b"read_bytes=18 reply_bytes=36")

        replayed = measure(qmp, replay, phase="checkpoint replay")
        require_passive(replayed, "read-only checkpoint replay")
    if disk.read_bytes() != frozen:
        raise ValueError("read-only checkpoint replay changed the recorded journal")
    return {"pause": paused, "resume": resumed, "replay": replayed, "journal_sha256": sha256(frozen).hexdigest()}


def measure_cancelled_checkpoint(package, disk, boot):
    package.new_checkpoint(disk)
    with boot(disk) as (guest, _):
        pause_search(guest, egress="offline")
        require(guest, "goal status", b"egress=offline")
    with boot(disk) as (guest, qmp):
        cancelled = measure(qmp, lambda: require(guest, "goal cancel --checkpoint", b"agent checkpoint cancelled"),
                            phase="checkpoint cancellation")
        require_persisted(cancelled, "checkpoint cancellation")
    frozen = disk.read_bytes()
    with boot(disk, read_only=True) as (guest, _):
        require(guest, "agent status", b"checkpoint=cancelled journal_writes=unavailable")
        require(guest, "recv --checkpoint hello", b"no completed checkpoint reply")
    if disk.read_bytes() != frozen:
        raise ValueError("read-only cancellation inspection changed the recorded journal")
    return {"cancel": cancelled, "journal_sha256": sha256(frozen).hexdigest()}


def verify(directory, approved, accelerator, *, qemu_pin=None):
    package = release(directory, approved)
    with TemporaryDirectory(prefix="clv-device-io-") as directory:
        root = Path(directory)
        qemu = stage_qemu(root, qemu_pin, arch=package.arch, accel=accelerator)
        with qemu.open("rb") as emulator:
            qemu_sha256 = file_digest(emulator, "sha256").hexdigest()
        qemu_version = check_output([qemu, "--version"], text=True).splitlines()[0]
        boot = partial(measured_boot, package, accelerator=accelerator, qemu_executable=qemu)
        publication = {
            "compact": measure_publication(package, root / "compact.img", boot),
            "extended": measure_publication(package, root / "extended.img", boot, extended=True),
        }
        checkpoint = measure_checkpoint(package, root / "checkpoint.img", boot)
        cancelled = measure_cancelled_checkpoint(package, root / "cancelled.img", boot)
    return {
        "schema": 2, "revision": package.metadata["git_revision"],
        "core_version": package.metadata["kernel_version"], "architecture": package.arch,
        "accelerator": accelerator, "bundle_sha256": package.manifest_sha256,
        "abi_version": package.metadata["abi_version"],
        "abi_source_sha256": package.metadata["abi_source_sha256"],
        "block_transport": BLOCK_TRANSPORT[package.arch],
        "kernel_sha256": package.kernel_sha256, "initrd_sha256": package.initrd_sha256,
        "qemu_version": qemu_version, "qemu_sha256": qemu_sha256,
        "clock": "host_monotonic_ns", "block_cache": "writeback", "publication": publication,
        "checkpoint": checkpoint, "cancelled_checkpoint": cancelled,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--manifest-sha256", type=digest_argument, required=True)
    parser.add_argument("--qemu-sha256", type=digest_argument)
    parser.add_argument("--accelerator", choices=("tcg", "kvm"), default="tcg")
    args = parser.parse_args()
    print(json.dumps(verify(args.bundle, args.manifest_sha256, args.accelerator, qemu_pin=args.qemu_sha256), sort_keys=True))


if __name__ == "__main__":
    main()
