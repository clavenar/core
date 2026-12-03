"""Measure QEMU journal I/O for a checksum-pinned native package."""

import argparse
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import re
from subprocess import check_output
from tempfile import TemporaryDirectory
from time import monotonic_ns

from verify_native_pair import pause_search, release, require, review_file_creation
from qemu_monitor import block_stats, qmp_session

from boot_images import digest_argument
from machine_artifact import EMPTY_TREE, SECTOR_BYTES
from qemu_native import machine

FAILED_IO_COUNTERS = tuple(
    f"{kind}_{operation}_operations"
    for kind in ("failed", "invalid")
    for operation in ("rd", "wr", "flush")
)

COUNTERS = (
    "rd_bytes", "wr_bytes", "rd_operations", "wr_operations", "flush_operations",
    "rd_total_time_ns", "wr_total_time_ns", "flush_total_time_ns",
)
BLOCK_TRANSPORT = {"rv64": "virtio-mmio", "amd64": "virtio-pci"}


@contextmanager
def measured_boot(package, disk, accelerator, *, read_only=False):
    control = disk.with_suffix(".sock")
    args = ("-qmp", f"unix:{control},server=on,wait=off")
    with package.boot(disk, accel=accelerator, qemu_args=args, read_only=read_only) as guest:
        boot = guest.read_prompt("measured journal boot")
        version = package.metadata["kernel_version"]
        if f"Clavenar kernel booted (v{version})".encode() not in boot.splitlines():
            raise ValueError("the measured boot did not identify the pinned kernel version")
        with qmp_session(control) as qmp:
            yield guest, qmp


def measure(qmp, activity):
    before = block_stats(qmp, "journal")
    start = monotonic_ns()
    activity()
    elapsed = monotonic_ns() - start
    after = block_stats(qmp, "journal")
    if any(after.get(key, 0) != before.get(key, 0) for key in FAILED_IO_COUNTERS):
        raise ValueError("a native journal operation caused failed or invalid block requests")
    delta = {key: after[key] - before[key] for key in COUNTERS}
    if elapsed <= 0 or any(value < 0 for value in delta.values()):
        raise ValueError("the native block statistics moved backwards")
    return {"host_elapsed_ns": elapsed, **delta}


def require_persisted(metrics, activity):
    if (metrics["wr_operations"] < 1 or metrics["flush_operations"] < 1
            or metrics["wr_bytes"] < SECTOR_BYTES or metrics["wr_bytes"] % SECTOR_BYTES):
        raise ValueError(f"{activity} did not confirm aligned journal writes and a flush")


def require_passive(metrics, activity):
    if metrics["wr_operations"] or metrics["wr_bytes"] or metrics["flush_operations"]:
        raise ValueError(f"{activity} changed the journal or requested a flush")


def require_counters(metrics, activity, *, elapsed=True):
    if (not isinstance(metrics, dict) or any(type(metrics.get(key)) is not int or metrics[key] < 0 for key in COUNTERS)
            or elapsed and (type(metrics.get("host_elapsed_ns")) is not int or metrics["host_elapsed_ns"] <= 0)):
        raise ValueError(f"{activity} has invalid native journal counters")


def confirm_journal_metrics(sample):
    try:
        checkpoint = sample["checkpoint"]
        cancelled = sample["cancelled_checkpoint"]
        for kind in ("compact", "extended"):
            publication = sample["publication"][kind]
            for phase in ("stage_review", "readonly_boot_io", "lookup"):
                activity = f"{kind} publication {phase}"
                require_counters(publication[phase], activity, elapsed=phase != "readonly_boot_io")
                require_passive(publication[phase], activity)
            recovery = publication["readonly_boot_io"]
            if not recovery["rd_operations"] or recovery["rd_bytes"] < SECTOR_BYTES:
                raise ValueError(f"the {kind} recovery did not read the journal")
            require_counters(publication["commit"], f"{kind} publication commit")
            require_persisted(publication["commit"], f"{kind} publication commit")
            require_journal_digest(publication)
        for phase in ("pause", "resume"):
            require_counters(checkpoint[phase], f"checkpoint {phase}")
            require_persisted(checkpoint[phase], f"checkpoint {phase}")
        require_counters(checkpoint["replay"], "checkpoint replay")
        require_passive(checkpoint["replay"], "checkpoint replay")
        require_counters(cancelled["cancel"], "checkpoint cancellation")
        require_persisted(cancelled["cancel"], "checkpoint cancellation")
        require_journal_digest(checkpoint)
        require_journal_digest(cancelled)
    except (KeyError, TypeError) as error:
        raise ValueError("the native journal measurement lacks required observations") from error


def require_journal_digest(observation):
    pin = observation.get("journal_sha256")
    if not isinstance(pin, str) or re.fullmatch(r"[0-9a-f]{64}", pin) is None:
        raise ValueError("the native journal measurement lacks a journal digest")


def measure_publication(package, disk, accelerator, *, extended=False):
    if extended:
        template = package.directory / package.metadata["extended_tree_template"]
        disk.write_bytes(template.read_bytes())
    else:
        disk.write_bytes(EMPTY_TREE)
    with measured_boot(package, disk, accelerator) as (guest, qmp):
        def stage():
            guest.command("mkdir /work")
            review_file_creation(guest, "sample.txt", "device-io")

        staged = measure(qmp, stage)
        require_passive(staged, "staging and review")
        commit = measure(qmp, lambda: require(guest, "goal commit", b"creation committed"))
        require_persisted(commit, "reviewed publication")
        require(guest, "goal close", b"goal closed")
        require(guest, "goal status --durable", b"generation=0x0000000000000001")
    frozen = disk.read_bytes()
    with measured_boot(package, disk, accelerator, read_only=True) as (guest, qmp):
        counters = block_stats(qmp, "journal")
        if any(counters.get(key, 0) for key in FAILED_IO_COUNTERS):
            raise ValueError("read-only journal recovery caused failed or invalid block requests")
        recovery = {key: counters[key] for key in COUNTERS}
        if not recovery["rd_operations"] or recovery["rd_bytes"] < SECTOR_BYTES:
            raise ValueError("the read-only boot did not read the publication journal")
        require_passive(recovery, "read-only publication boot")
        require(guest, "goal status --durable", b"writes=unavailable")
        lookup = measure(qmp, lambda: require(guest, "cat /work/sample.txt", b"device-io"))
        require_passive(lookup, "recovered publication lookup")
    if disk.read_bytes() != frozen:
        raise ValueError("read-only publication recovery changed the recorded journal")
    return {"stage_review": staged, "commit": commit, "readonly_boot_io": recovery, "lookup": lookup,
            "journal_sha256": sha256(frozen).hexdigest()}


def measure_checkpoint(package, disk, accelerator):
    package.new_checkpoint(disk)
    with measured_boot(package, disk, accelerator) as (guest, qmp):
        paused = measure(qmp, lambda: pause_search(guest))
        require_persisted(paused, "paused checkpoint")
    with measured_boot(package, disk, accelerator) as (guest, qmp):
        def resume():
            require(guest, "agent resume", b"agent checkpoint resumed")
            require(guest, "wait hello", b"detail protected")
            require(guest, "recv --show-protected hello", b"Hello from RamFS")
            require(guest, "goal budget", b"available=0 reserved=0 spent=36")
            require(guest, "goal close", b"goal closed")

        resumed = measure(qmp, resume)
        require_persisted(resumed, "checkpoint resume")
    frozen = disk.read_bytes()
    with measured_boot(package, disk, accelerator, read_only=True) as (guest, qmp):
        def replay():
            require(guest, "agent status", b"checkpoint=completed egress=guest-only journal_writes=unavailable")
            require(guest, "recv --show-protected --checkpoint hello", b"read_bytes=18 reply_bytes=36")

        replayed = measure(qmp, replay)
        require_passive(replayed, "read-only checkpoint replay")
    if disk.read_bytes() != frozen:
        raise ValueError("read-only checkpoint replay changed the recorded journal")
    return {"pause": paused, "resume": resumed, "replay": replayed, "journal_sha256": sha256(frozen).hexdigest()}


def measure_cancelled_checkpoint(package, disk, accelerator):
    package.new_checkpoint(disk)
    with measured_boot(package, disk, accelerator) as (guest, _):
        pause_search(guest, egress="offline")
        require(guest, "goal status", b"egress=offline")
    with measured_boot(package, disk, accelerator) as (guest, qmp):
        cancelled = measure(qmp, lambda: require(guest, "goal cancel --checkpoint", b"agent checkpoint cancelled"))
        require_persisted(cancelled, "checkpoint cancellation")
    frozen = disk.read_bytes()
    with measured_boot(package, disk, accelerator, read_only=True) as (guest, _):
        require(guest, "agent status", b"checkpoint=cancelled journal_writes=unavailable")
        require(guest, "recv --checkpoint hello", b"no completed checkpoint reply")
    if disk.read_bytes() != frozen:
        raise ValueError("read-only cancellation inspection changed the recorded journal")
    return {"cancel": cancelled, "journal_sha256": sha256(frozen).hexdigest()}


def verify(directory, approved, accelerator):
    package = release(directory, approved)
    qemu = machine(package.arch, accelerator)[0]
    with TemporaryDirectory(prefix="clv-device-io-") as directory:
        root = Path(directory)
        publication = {
            "compact": measure_publication(package, root / "compact.img", accelerator),
            "extended": measure_publication(package, root / "extended.img", accelerator, extended=True),
        }
        checkpoint = measure_checkpoint(package, root / "checkpoint.img", accelerator)
        cancelled = measure_cancelled_checkpoint(package, root / "cancelled.img", accelerator)
    return {
        "schema": 1, "revision": package.metadata["git_revision"],
        "core_version": package.metadata["kernel_version"], "architecture": package.arch,
        "accelerator": accelerator, "bundle_sha256": package.manifest_sha256,
        "abi_version": package.metadata["abi_version"],
        "abi_source_sha256": package.metadata["abi_source_sha256"],
        "block_transport": BLOCK_TRANSPORT[package.arch],
        "kernel_sha256": package.kernel_sha256, "initrd_sha256": package.initrd_sha256,
        "qemu_version": check_output([qemu, "--version"], text=True).splitlines()[0],
        "clock": "host_monotonic_ns", "block_cache": "writeback", "publication": publication,
        "checkpoint": checkpoint, "cancelled_checkpoint": cancelled,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--manifest-sha256", type=digest_argument, required=True)
    parser.add_argument("--accelerator", choices=("tcg", "kvm"), default="tcg")
    args = parser.parse_args()
    print(json.dumps(verify(args.bundle, args.manifest_sha256, args.accelerator), sort_keys=True))


if __name__ == "__main__":
    main()
