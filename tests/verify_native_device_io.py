"""Measure QEMU journal I/O for a checksum-pinned native package."""

import argparse
from contextlib import contextmanager
from functools import partial
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
from socket import socketpair
from subprocess import check_output
from tempfile import TemporaryDirectory
from time import monotonic_ns, sleep

from verify_native_pair import create_file, pause_search, release, require, review_file_creation
from qemu_monitor import block_stats, qmp_connection

from boot_images import digest_argument
from machine_artifact import EMPTY_TREE, SECTOR_BYTES, latest_tree, tree_image
from machine_checkpoint import checkpoint_image, confirm_terminal, pause_receipt
from machine_snapshot import stage_qemu
from release_qualification import (
    BLOCK_TRANSPORT, COUNTERS, STORAGE_FILESYSTEM, confirm_checkpoint_flush_timeout, confirm_publication_flush_timeout,
    require_journal_filesystem, require_journal_retirement_support, require_passive, require_persisted,
)

FAILED_IO_COUNTERS = tuple(
    f"{kind}_{operation}_operations"
    for kind in ("failed", "invalid")
    for operation in ("rd", "wr", "flush")
)


def storage_filesystem(directory):
    mountinfo = Path("/proc/self/mountinfo")
    if not mountinfo.is_file():
        return None
    directory = directory.resolve()
    device = directory.stat().st_dev
    number = f"{os.major(device)}:{os.minor(device)}".encode("ascii")
    selected, filesystem = -1, None
    for line in mountinfo.read_bytes().splitlines():
        mount, separator, details = line.partition(b" - ")
        fields = mount.split()
        if not separator or fields[2] != number:
            continue
        encoded = re.sub(rb"\\([0-7]{3})", lambda match: bytes((int(match[1], 8),)), fields[4])
        mountpoint = Path(os.fsdecode(encoded))
        components = len(mountpoint.parts)
        if components >= selected and directory.is_relative_to(mountpoint):
            selected = components
            filesystem = details.split(maxsplit=1)[0].decode("ascii", errors="replace")
    return filesystem if filesystem and STORAGE_FILESYSTEM.fullmatch(filesystem) else None


@contextmanager
def measured_boot(package, disk, accelerator, *, read_only=False, qemu_executable=None):
    control, endpoint = socketpair()
    with control, endpoint:
        fd = endpoint.fileno()
        args = ("-chardev", f"socket,id=journal-monitor,fd={fd}", "-mon", "chardev=journal-monitor,mode=control")
        with package.boot(disk, accel=accelerator, qemu_args=args, read_only=read_only,
                          qemu_executable=qemu_executable, pass_fds=(fd,)) as guest:
            endpoint.close()
            boot = guest.read_prompt("measured journal boot")
            version = package.metadata["kernel_version"]
            if f"Clavenar kernel booted (v{version})".encode() not in boot.splitlines():
                raise ValueError("the measured boot did not identify the pinned kernel version")
            with qmp_connection(control) as qmp:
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


def control_journal_flush(qmp, command):
    output = qmp("human-monitor-command", **{"command-line": f'qemu-io journal "{command}"'})
    if output.strip():
        raise ValueError(f"could not control the journal flush fixture: {output.strip()}")


def finish_held_journal_flush(qmp):
    before = block_stats(qmp, "journal")["flush_operations"]
    control_journal_flush(qmp, "resume qualify-flush")
    deadline = monotonic_ns() + 2_000_000_000
    while block_stats(qmp, "journal")["flush_operations"] == before:
        if monotonic_ns() >= deadline:
            raise ValueError("QEMU did not finish the released journal flush")
        sleep(0.01)


def measure_checkpoint_flush_timeout(package, disk, boot):
    package.new_checkpoint(disk)
    with boot(disk) as (guest, _):
        pause_search(guest)
    original = checkpoint_image(disk)
    pause_receipt(original)
    with boot(f"blkdebug::{disk}") as (guest, qmp):
        def cancel():
            output = guest.command("goal cancel --checkpoint").splitlines()
            if b"checkpoint cancellation unconfirmed" not in output or b"virtio block flush timed out" not in output:
                raise ValueError("the guest did not report an unconfirmed checkpoint flush")

        control_journal_flush(qmp, "break flush_to_disk qualify-flush")
        timeout = measure(qmp, cancel, phase="checkpoint flush timeout")
        state = b"checkpoint=paused egress=guest-only journal_writes=unavailable"
        live = guest.command("agent status")
        attempt = re.search(rb"(?m)^checkpoint_journal_state=outcome-unknown "
                            rb"attempted_generation=0x0+2 attempted_checksum=0x0{8}([0-9a-f]{8})\r?$", live)
        expected = {state, b"checkpoint_generation=0x0000000000000001", b"attempt_failure=flush-timeout"}
        if attempt is None or not expected <= set(live.splitlines()):
            raise ValueError("the live guest did not retain the last confirmed checkpoint and attempted receipt")
        expected.add(attempt[0].rstrip(b"\r"))
        require(guest, "cat /hello.txt", b"Hello from RamFS")

        late_flush = measure(qmp, lambda: finish_held_journal_flush(qmp), phase="late checkpoint flush")
        if not expected <= set(guest.command("agent status").splitlines()):
            raise ValueError("the live checkpoint changed after the journal retired")
    frozen = checkpoint_image(disk)
    _, recovered = confirm_terminal(frozen, original, "cancelled")
    with boot(disk, read_only=True) as (guest, qmp):
        def inspect():
            status = guest.command("agent status").splitlines()
            if (b"checkpoint=cancelled journal_writes=unavailable" not in status
                    or b"checkpoint_generation=0x0000000000000002" not in status
                    or any(line.startswith(b"attempt_failure=") for line in status)):
                raise ValueError("the read-only boot did not recover the late checkpoint generation")
            require(guest, "recv --checkpoint hello", b"no completed checkpoint reply")

        read_only_recovery = measure(qmp, inspect, phase="read-only checkpoint recovery")
    if checkpoint_image(disk) != frozen:
        raise ValueError("read-only checkpoint recovery changed the journal")
    observation = {"attempt": {"generation": 2, "checksum": attempt[1].decode("ascii"), "cause": "flush-timeout"},
                   "live_generation": 1, "recovered_checkpoint": recovered, "journal_sha256": sha256(frozen).hexdigest(),
                   "timeout": timeout, "late_flush": late_flush, "read_only_recovery": read_only_recovery}
    confirm_checkpoint_flush_timeout(observation)
    return observation


def measure_publication_flush_timeout(disk, boot):
    disk.write_bytes(EMPTY_TREE)
    with boot(f"blkdebug::{disk}") as (guest, qmp):
        guest.command("mkdir /work")
        confirmed = create_file(guest, "sample.txt", "device-io")
        if b"generation=0x0000000000000001" not in confirmed:
            raise ValueError("the initial publication did not confirm generation one")
        review_file_creation(guest, "after.txt", "late-publication")
        review = re.search(rb"(?m)^file batch base=[0-9]+ entries=1 sha256=([0-9a-f]{64})\r?$",
                           guest.command("goal diff --digest"))
        if review is None:
            raise ValueError("the second publication omitted its reviewed batch digest")
        reviewed_batch = review[1].decode("ascii")

        def commit():
            output = guest.command("goal commit")
            if (b"durable commit outcome unknown" not in output or b"virtio block flush timed out" not in output
                    or b"creation committed" in output):
                raise ValueError("the guest did not report an unconfirmed publication flush")

        control_journal_flush(qmp, "break flush_to_disk qualify-flush")
        timeout = measure(qmp, commit, phase="publication flush timeout")
        status = guest.command("goal status --durable")
        attempt = re.search(rb"(?m)^journal_state=outcome-unknown attempted_generation=0x0+2 "
                            rb"attempted_checksum=0x0{8}([0-9a-f]{8})\r?$", status)
        if attempt is None:
            raise ValueError("the guest omitted the unconfirmed publication receipt")
        expected = {confirmed.replace(b"writes=available", b"writes=unavailable"),
                    attempt[0].rstrip(b"\r"), b"attempt_failure=flush-timeout"}

        def inspect_live(live):
            if not expected <= set(live.splitlines()):
                raise ValueError("the live publication changed after its journal retired")
            require(guest, "cat /work/sample.txt", b"device-io")
            require(guest, "cat /work/after.txt", b"cannot open path")

        inspect_live(status)
        require(guest, "goal audit --publication", b"outcome=storage-outcome-unknown")
        late_flush = measure(qmp, lambda: finish_held_journal_flush(qmp), phase="late publication flush")
        inspect_live(guest.command("goal status --durable"))
        require(guest, "goal close", b"goal closed")

    frozen = tree_image(disk)
    latest = latest_tree(frozen)
    checksum = attempt[1].decode("ascii")
    if latest is None or latest.generation != 2 or f"{latest.checksum:08x}" != checksum:
        raise ValueError("the journal publication differs from the attempted receipt")
    revision, batch, files, _ = latest.contents
    if batch != reviewed_batch or files != {b"/work/sample.txt": b"device-io", b"/work/after.txt": b"late-publication"}:
        raise ValueError("the recovered tree differs from the two reviewed publications")
    with boot(disk, read_only=True) as (guest, qmp):
        def inspect_recovered():
            expected_status = (f"writes=unavailable generation=0x0000000000000002 checksum=0x00000000{checksum} "
                               f"batch_sha256={batch} revision={revision}").encode("ascii")
            status = require(guest, "goal status --durable", expected_status)
            if b"journal_state=read-only" not in status.splitlines() or b"attempt_failure=" in status:
                raise ValueError("the read-only boot did not recover the late publication")
            require(guest, "cat /work/sample.txt", b"device-io")
            require(guest, "cat /work/after.txt", b"late-publication")

        read_only_recovery = measure(qmp, inspect_recovered, phase="read-only publication recovery")
    if tree_image(disk) != frozen:
        raise ValueError("read-only publication recovery changed the journal")
    publication = {"generation": latest.generation, "checksum": checksum, "batch_sha256": batch, "files": len(files)}
    observation = {"attempt": {"generation": 2, "checksum": checksum, "cause": "flush-timeout"},
                   "live_generation": 1, "reviewed_batch_sha256": reviewed_batch, "recovered_publication": publication,
                   "journal_sha256": sha256(frozen).hexdigest(), "timeout": timeout, "late_flush": late_flush,
                   "read_only_recovery": read_only_recovery}
    confirm_publication_flush_timeout(observation)
    return observation


def verify(directory, approved, accelerator, *, qemu_pin=None, work_dir=None, approved_filesystems=(),
           require_retirement=False, require_publication_retirement=False):
    package = release(directory, approved)
    if require_retirement:
        require_journal_retirement_support(package.metadata["kernel_version"], "checkpoint")
    if require_publication_retirement:
        require_journal_retirement_support(package.metadata["kernel_version"], "publication")
    with (TemporaryDirectory(prefix="clv-device-io-") as runtime,
          TemporaryDirectory(prefix="clv-journal-", dir=work_dir) as directory):
        root = Path(directory)
        filesystem = storage_filesystem(root)
        if approved_filesystems:
            require_journal_filesystem(f"{package.arch}-{accelerator}", filesystem, approved_filesystems)
        qemu = stage_qemu(Path(runtime), qemu_pin, arch=package.arch, accel=accelerator)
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
        retirement = (measure_checkpoint_flush_timeout(package, root / "retired.img", boot)
                      if require_retirement else None)
        publication_retirement = (measure_publication_flush_timeout(root / "retired-publication.img", boot)
                                  if require_publication_retirement else None)
    receipt = {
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
    if filesystem is not None:
        receipt.update(schema=3, storage_filesystem=filesystem)
    if retirement is not None:
        receipt["checkpoint_flush_timeout"] = retirement
    if publication_retirement is not None:
        receipt["publication_flush_timeout"] = publication_retirement
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--manifest-sha256", type=digest_argument, required=True)
    parser.add_argument("--qemu-sha256", type=digest_argument)
    parser.add_argument("--accelerator", choices=("tcg", "kvm"), default="tcg")
    parser.add_argument("--native-journal-work-dir", type=Path, help="directory for temporary journal images")
    parser.add_argument("--require-native-journal-retirement", action="store_true", help="measure a held checkpoint flush and recovery")
    parser.add_argument("--require-native-publication-retirement", action="store_true",
                        help="measure a held publication flush and recovery")
    args = parser.parse_args()
    receipt = verify(args.bundle, args.manifest_sha256, args.accelerator, qemu_pin=args.qemu_sha256,
                     work_dir=args.native_journal_work_dir, require_retirement=args.require_native_journal_retirement,
                     require_publication_retirement=args.require_native_publication_retirement)
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
