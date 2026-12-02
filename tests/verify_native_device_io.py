"""Measure QEMU journal I/O for a checksum-pinned native package."""

import argparse
from contextlib import closing, contextmanager
from hashlib import sha256
import json
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory
from time import monotonic_ns

from test_qemu_guest_only import QemuShell
from boot_images import digest_argument
from qemu_monitor import block_stats, qmp_session
from qemu_native import machine
from verify_native_pair import pause_search, release, require

FAILED_IO_COUNTERS = tuple(
    f"{kind}_{operation}_operations"
    for kind in ("failed", "invalid")
    for operation in ("rd", "wr", "flush")
)

COUNTERS = (
    "rd_bytes", "wr_bytes", "rd_operations", "wr_operations", "flush_operations",
    "rd_total_time_ns", "wr_total_time_ns", "flush_total_time_ns",
)


@contextmanager
def measured_boot(package, disk, accelerator, *, read_only=False):
    control = disk.with_suffix(".sock")
    args = ("-initrd", package.initrd, "-qmp", f"unix:{control},server=on,wait=off")
    with closing(QemuShell(disk, arch=package.arch, accel=accelerator, kernel=package.kernel,
                           qemu_args=args, read_only=read_only)) as guest:
        boot = guest.read_prompt("measured journal boot")
        version = package.metadata["kernel_version"]
        if f"Clavenar kernel booted (v{version})".encode() not in boot.splitlines():
            raise ValueError("the measured boot did not identify the pinned kernel version")
        with qmp_session(control) as qmp:
            yield guest, qmp, boot


def measure(qmp, activity):
    before = block_stats(qmp, "journal")
    start = monotonic_ns()
    result = activity()
    elapsed = monotonic_ns() - start
    after = block_stats(qmp, "journal")
    if any(after.get(key, 0) != before.get(key, 0) for key in FAILED_IO_COUNTERS):
        raise ValueError("a native journal operation caused failed or invalid block requests")
    delta = {key: after[key] - before[key] for key in COUNTERS}
    if elapsed <= 0 or any(value < 0 for value in delta.values()):
        raise ValueError("the native block statistics moved backwards")
    return result, {"host_elapsed_ns": elapsed, **delta}


def require_persisted(metrics, activity):
    if (metrics["wr_operations"] < 1 or metrics["flush_operations"] < 1
            or metrics["wr_bytes"] < 512 or metrics["wr_bytes"] % 512):
        raise ValueError(f"{activity} did not confirm aligned journal writes and a flush")


def require_passive(metrics, activity):
    if metrics["wr_operations"] or metrics["wr_bytes"] or metrics["flush_operations"]:
        raise ValueError(f"{activity} changed the journal or requested a flush")


def measure_publication(package, disk, accelerator, *, extended=False):
    if extended:
        template = package.directory / package.metadata["extended_tree_template"]
        disk.write_bytes(template.read_bytes())
    else:
        disk.write_bytes(b"CLVRNM07".ljust(9 * 512, b"\0"))
    with measured_boot(package, disk, accelerator) as (guest, qmp, _):
        def stage():
            guest.command("mkdir /work")
            require(guest, "goal create --durable --publish-under /work", b"goal created")
            require(guest, "goal stage-create sample.txt device-io", b"creation staged")
            require(guest, "goal run hello", b"child=0x")
            require(guest, "wait hello", b"hello exited 0x0000000000000000")
            require(guest, "goal diff --via echo", b"ready to commit")

        _, staged = measure(qmp, stage)
        require_passive(staged, "staging and review")
        _, commit = measure(qmp, lambda: require(guest, "goal commit", b"creation committed"))
        require_persisted(commit, "reviewed publication")
        require(guest, "goal close", b"goal closed")
        require(guest, "goal status --durable", b"generation=0x0000000000000001")
    frozen = disk.read_bytes()
    with measured_boot(package, disk, accelerator, read_only=True) as (guest, qmp, _):
        counters = block_stats(qmp, "journal")
        if any(counters.get(key, 0) for key in FAILED_IO_COUNTERS):
            raise ValueError("read-only journal recovery caused failed or invalid block requests")
        recovery = {key: counters[key] for key in COUNTERS}
        if not recovery["rd_operations"] or recovery["rd_bytes"] < 512:
            raise ValueError("the read-only boot did not read the publication journal")
        require_passive(recovery, "read-only publication boot")
        require(guest, "goal status --durable", b"writes=unavailable")
        _, lookup = measure(qmp, lambda: require(guest, "cat /work/sample.txt", b"device-io"))
        require_passive(lookup, "recovered publication lookup")
    if disk.read_bytes() != frozen:
        raise ValueError("read-only publication recovery changed the recorded journal")
    return {"stage_review": staged, "commit": commit, "readonly_boot_io": recovery, "lookup": lookup,
            "journal_sha256": sha256(frozen).hexdigest()}



def measure_checkpoint(package, disk, accelerator):
    package.new_checkpoint(disk)
    with measured_boot(package, disk, accelerator) as (guest, qmp, _):
        _, paused = measure(qmp, lambda: pause_search(guest))
        require_persisted(paused, "paused checkpoint")
    with measured_boot(package, disk, accelerator) as (guest, qmp, _):
        def resume():
            require(guest, "agent resume", b"agent checkpoint resumed")
            require(guest, "wait hello", b"detail protected")
            require(guest, "recv --show-protected hello", b"Hello from RamFS")
            require(guest, "goal budget", b"available=0 reserved=0 spent=36")
            require(guest, "goal close", b"goal closed")

        _, resumed = measure(qmp, resume)
        require_persisted(resumed, "checkpoint resume")
    frozen = disk.read_bytes()
    with measured_boot(package, disk, accelerator, read_only=True) as (guest, qmp, _):
        def replay():
            require(guest, "agent status", b"checkpoint=completed egress=guest-only journal_writes=unavailable")
            require(guest, "recv --show-protected --checkpoint hello", b"read_bytes=18 reply_bytes=36")

        _, replayed = measure(qmp, replay)
        require_passive(replayed, "read-only checkpoint replay")
    if disk.read_bytes() != frozen:
        raise ValueError("read-only checkpoint replay changed the recorded journal")
    return {"pause": paused, "resume": resumed, "replay": replayed, "journal_sha256": sha256(frozen).hexdigest()}



def measure_cancelled_checkpoint(package, disk, accelerator):
    package.new_checkpoint(disk)
    with measured_boot(package, disk, accelerator) as (guest, _, _):
        pause_search(guest, egress="offline")
        require(guest, "goal status", b"egress=offline")
    with measured_boot(package, disk, accelerator) as (guest, qmp, _):
        _, cancelled = measure(qmp, lambda: require(guest, "goal cancel --checkpoint", b"agent checkpoint cancelled"))
        require_persisted(cancelled, "checkpoint cancellation")
    frozen = disk.read_bytes()
    with measured_boot(package, disk, accelerator, read_only=True) as (guest, _, _):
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
        "block_transport": "virtio-mmio" if package.arch == "rv64" else "virtio-pci",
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
