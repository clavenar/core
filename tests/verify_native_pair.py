"""Exercise native release interoperability and pinned upgrades."""

import argparse
from contextlib import closing
from hashlib import sha256
import json
import os
import re
import sys
from pathlib import Path
from shutil import which
from signal import SIGKILL
from subprocess import run
from tempfile import TemporaryDirectory
from time import monotonic_ns
from typing import NamedTuple

from test_qemu_guest_only import QemuShell
from verify_native_bundle import verify_external_file_grant, verify_external_read_pair, verify_external_review
from boot_bundle import (
    GOAL_CREATE_SUPPORT_FIELDS, NATIVE_READ_GRANT_ELF, PUBLICATION_PROGRAMS, WASI_IMPORT_DIGEST_PROBE_SHA256,
    WASM_LAUNCH_LIMIT_FIELDS, WASM_MODULE_LIMIT_FIELDS,
    boot_bundle, command_boot_archive, load_publisher_key, supports_confidential_goals, supports_wasi_import_approval,
    supports_wasi_import_inspection,
    verify_wasi_command_imports, verify_wasm_launch_limits, verify_wasm_module_limits,
)
from boot_images import snapshot
from machine_artifact import EMPTY_TREE, EXTENDED_TREE, SECTOR_BYTES, committed_tree_storage, latest_tree, tree_base, tree_slots
from machine_checkpoint import EMPTY_CHECKPOINT, local_checkpoint_policy
from machine_goal import (
    COMMIT_REVIEWED_BATCH, WASI_REPLY_LINE, inspect_tree, inspect_wasi_imports, publication_failure_cause,
    read_goal, unconfirmed_publication, wasi_command_steps, wasi_console_reply,
)
from qemu_artifacts import build_cargo_example, newc_archive
from qemu_native import TARGETS, machine
from release_qualification import qualification_bytes, qualified_checkpoint_page_limits


class Release(NamedTuple):
    arch: str
    kernel: Path
    initrd: Path
    metadata: dict
    directory: Path
    manifest_sha256: str
    kernel_sha256: str
    initrd_sha256: str
    publisher_key_sha256: str | None = None

    @classmethod
    def from_bundle(cls, bundle):
        return cls(bundle.arch, bundle.kernel, bundle.initrd, bundle.metadata,
                   bundle.directory, bundle.identity["manifest_sha256"], bundle.kernel_sha256, bundle.initrd_sha256,
                   bundle.identity.get("publisher_key_sha256"))

    def new_checkpoint(self, destination):
        name = self.metadata.get("local_checkpoint_template")
        initial = (self.directory / name).read_bytes() if name else EMPTY_CHECKPOINT
        destination.write_bytes(initial)

    def boot(self, journal=None, *, read_only=False, initrd=None, qemu_args=(), accel=None, qemu_executable=None,
             pass_fds=()):
        args = ("-initrd", initrd or self.initrd, *qemu_args)
        return closing(QemuShell(journal, arch=self.arch, accel=accel, kernel=self.kernel,
                                 qemu_args=args, read_only=read_only, qemu_executable=qemu_executable,
                                 pass_fds=pass_fds))


def release(directory, expected=None, *, publisher_key=None):
    return Release.from_bundle(boot_bundle(directory, expected, verify_files=True, publisher_key=publisher_key))


def require(guest, command, expected):
    output = guest.command(command)
    assert expected in output, (command, output)
    return output


def verify_wasi_goal_reuse(bundle, accel, workload, rounds, *, qemu, qemu_pin, opensbi=None, opensbi_pin=None,
                           rv64_vector_bits=None):
    spec = {"schema": 1, "definition": "wasi-command", "expected_result_sha256": workload["result_sha256"],
            "expected_imports_sha256": workload["runtime_imports_sha256"]}
    for source, target in (("packaged_sample", "packaged_sample"), ("fuel_limit", "fuel"),
                           ("arguments", "arguments")):
        if source in workload:
            spec[target] = workload[source]
    steps, expected = wasi_command_steps(spec, bundle.metadata | bundle.identity)
    reads = expected["module_bytes"] + expected.get("input_bytes", 0)
    children, cpu_times = set(), []
    started = monotonic_ns()
    with TemporaryDirectory(prefix="clv-native-wasi-reuse-") as temporary:
        directory = Path(temporary)
        kernel = snapshot(bundle.kernel, directory / "kernel.elf", bundle.kernel_sha256)
        initrd = snapshot(bundle.initrd, directory / "initrd.cpio", bundle.initrd_sha256)
        emulator = snapshot(qemu, directory / qemu.name, qemu_pin, executable=True)
        firmware = snapshot(opensbi, directory / "opensbi.bin", opensbi_pin) if opensbi else None
        banner = f"Clavenar kernel booted (v{bundle.identity['version']})".encode()
        with closing(QemuShell(arch=bundle.arch, accel=accel, kernel=kernel.path, rv64_vector_bits=rv64_vector_bits,
                               qemu_args=("-initrd", initrd.path), qemu_executable=emulator.path,
                               opensbi=firmware.path if firmware else None)) as guest:
            if banner not in guest.read_prompt("WASI goal reuse"):
                raise ValueError("a different kernel booted during the WASI goal reuse check")
            for index in range(rounds):
                fields = {}
                for command, pattern in steps:
                    if command is None:
                        continue
                    command = command.replace("goal create ", "goal create --egress offline ", 1)
                    output = guest.command(command)
                    if (match := re.search(pattern, output)) is None:
                        detail = output[-512:].decode("utf-8", errors="replace")
                        raise ValueError(f"WASI goal reuse failed at round {index + 1} during {command!r}\n{detail}")
                    fields.update({key: value.decode("ascii") for key, value in match.groupdict().items()
                                   if value is not None})
                child = fields["wasm_child"]
                if (fields["result_sha256"] != spec["expected_result_sha256"] or fields["wasi_status"] != "0"
                        or fields["worker_exit_status"] != "0" or fields["imports_sha256"] != spec["expected_imports_sha256"]
                        or int(fields["read_bytes"]) != reads or child in children):
                    raise ValueError(f"WASI goal reuse produced a stale budget, handle or reply at round {index + 1}")
                children.add(child)
                cpu_times.append(int(fields["cpu_ns"]))
    return {"architecture": bundle.arch, "accelerator": accel, "manifest_sha256": bundle.identity["manifest_sha256"],
            "kernel_sha256": kernel.digest, "initrd_sha256": initrd.digest, "qemu_sha256": emulator.digest,
            "opensbi_sha256": firmware.digest if firmware else None, "rv64_vector_bits": rv64_vector_bits,
            "result_sha256": spec["expected_result_sha256"],
            "imports_sha256": spec["expected_imports_sha256"], "rounds": rounds, "distinct_children": len(children),
            "read_bytes_per_goal": reads, "guest_cpu_ns_min": min(cpu_times), "guest_cpu_ns_max": max(cpu_times),
            "wall_ns": monotonic_ns() - started}


def review_file_creation(guest, name, text):
    require(guest, "goal create --durable --publish-under /work", b"goal created")
    require(guest, f"goal stage-create {name} {text}", b"creation staged")
    require(guest, "goal run hello", b"child=0x")
    require(guest, "wait hello", b"hello exited 0x0000000000000000")
    require(guest, "goal diff --via echo", b"ready to commit")


def create_file(guest, name, text):
    review_file_creation(guest, name, text)
    require(guest, "goal commit", b"creation committed")
    require(guest, "goal close", b"goal closed")
    lines = require(guest, "goal status --durable", b"batch_sha256=").splitlines()
    return next(row for row in lines if row.startswith(b"durable_format="))


def verify_tree(source, target, directory):
    disk = directory / "tree.img"
    disk.write_bytes(EMPTY_TREE)
    with source.boot(disk) as guest:
        guest.read_prompt("tree producer")
        guest.command("mkdir /work")
        original = create_file(guest, "origin.txt", source.arch)
    frozen = disk.read_bytes()
    original_sha256 = sha256(frozen).hexdigest()
    with target.boot(disk, read_only=True) as guest:
        guest.read_prompt("foreign tree reader")
        require(guest, "goal status --durable", original.replace(b"writes=available", b"writes=unavailable"))
        require(guest, "cat /work/origin.txt", source.arch.encode())
    assert disk.read_bytes() == frozen

    with target.boot(disk) as guest:
        guest.read_prompt("foreign tree writer")
        updated = create_file(guest, "next.txt", target.arch)
        assert b"generation=0x0000000000000002" in updated and updated != original
    frozen = disk.read_bytes()
    with source.boot(disk, read_only=True) as guest:
        guest.read_prompt("return tree reader")
        require(guest, "goal status --durable", updated.replace(b"writes=available", b"writes=unavailable"))
        require(guest, "cat /work/origin.txt", source.arch.encode())
        require(guest, "cat /work/next.txt", target.arch.encode())
    assert disk.read_bytes() == frozen
    updated_sha256 = sha256(frozen).hexdigest()
    assert original_sha256 != updated_sha256
    return {"original_sha256": original_sha256, "updated_sha256": updated_sha256,
            "original_generation": 1, "updated_generation": 2}


def pause_search(guest, *, program="hello", pin=None, egress="guest-only"):
    goal = f"goal create --egress {egress} --children 2 --allow-tool text.search@1 --read-bytes 18 --reply-bytes 36"
    require(guest, goal + (f" --agent-sha256 {pin}" if pin else ""), b"goal created")
    require(guest, "goal grant-file --delegate-to grep --argument Hello /hello.txt", b"file granted")
    launch = require(guest, f"agent run --checkpoint {program} --mock find-greeting@2", b"agent=0x")
    marker = b"agent checkpoint saved (paused)\r\n"
    if marker not in launch:
        guest.read_until(marker, "durable pause")
    require(guest, "goal budget", b"available=0 reserved=18 spent=18")


def verify_extended_tree(source, target, directory):
    label = source.metadata.get("extended_tree_template")
    if label is None:
        return
    disk = directory / "extended-tree.img"
    disk.write_bytes((source.directory / label).read_bytes())
    with source.boot(disk) as guest:
        assert b"durable rename journal ready" in guest.read_prompt("extended tree producer")
        guest.command("mkdir /work")
        for index in range(8):
            receipt = create_file(guest, f"note{index}.txt", f"content{index}")
        assert b"durable_format=extended-tree" in receipt and b"generation=0x0000000000000008" in receipt
    frozen = disk.read_bytes()
    with target.boot(disk, read_only=True) as guest:
        guest.read_prompt("extended tree consumer")
        require(guest, "goal status --durable", receipt.replace(b"writes=available", b"writes=unavailable"))
        for index in range(8):
            require(guest, f"cat /work/note{index}.txt", f"content{index}".encode())
    assert disk.read_bytes() == frozen
    return {"journal_sha256": sha256(frozen).hexdigest(), "files": 8, "generation": 8}


def verify_checkpoint(source, target, directory):
    disk = directory / "checkpoint.img"
    source.new_checkpoint(disk)
    with source.boot(disk) as guest:
        guest.read_prompt("checkpoint producer")
        pause_search(guest)
    paused = disk.read_bytes()
    with target.boot(disk) as guest:
        guest.read_prompt("foreign checkpoint resume")
        require(guest, "agent resume", b"agent checkpoint resumed")
        require(guest, "wait hello", b"detail protected")
        hidden = require(guest, "recv hello", b"protected reply pending")
        assert b"Hello from RamFS" not in hidden
        require(guest, "recv --show-protected hello", b"Hello from RamFS")
        require(guest, "goal budget", b"available=0 reserved=0 spent=36")
        require(guest, "goal close", b"goal closed")
    frozen = disk.read_bytes()
    with source.boot(disk, read_only=True) as guest:
        guest.read_prompt("returned checkpoint receipt")
        require(guest, "agent status", b"checkpoint=completed egress=guest-only journal_writes=unavailable")
        require(guest, "recv --show-protected --checkpoint hello", b"read_bytes=18 reply_bytes=36")
    assert disk.read_bytes() == frozen and paused != frozen
    return {"paused_sha256": sha256(paused).hexdigest(), "terminal_sha256": sha256(frozen).hexdigest(),
            "phase": "completed", "egress": "guest-only"}


def verify_checkpoint_cancel(source, target, directory):
    disk = directory / "cancel.img"
    source.new_checkpoint(disk)
    with source.boot(disk) as guest:
        guest.read_prompt("cancellation producer")
        pause_search(guest)
    paused = disk.read_bytes()
    with target.boot(disk) as guest:
        guest.read_prompt("foreign checkpoint cancellation")
        require(guest, "goal cancel --checkpoint", b"agent checkpoint cancelled")
    frozen = disk.read_bytes()
    with source.boot(disk, read_only=True) as guest:
        guest.read_prompt("returned cancellation")
        require(guest, "agent status", b"checkpoint=cancelled")
        require(guest, "agent resume", b"no current agent")
        require(guest, "recv --checkpoint hello", b"no completed checkpoint reply")
    assert frozen == disk.read_bytes() and paused != frozen
    return {"paused_sha256": sha256(paused).hexdigest(), "terminal_sha256": sha256(frozen).hexdigest(),
            "phase": "cancelled"}


def verify_offline_rollback(previous, candidate, directory):
    disk = directory / "offline-checkpoint.img"
    candidate.new_checkpoint(disk)
    with candidate.boot(disk) as guest:
        guest.read_prompt("offline checkpoint producer")
        pause_search(guest, egress="offline")
        require(guest, "goal status", b"egress=offline")
    saved = disk.read_bytes()
    with previous.boot(disk, read_only=True) as guest:
        guest.read_prompt("previous release offline checkpoint inspection")
        if previous.metadata.get("offline_goal_policy") == 1:
            require(guest, "agent status", b"checkpoint=paused egress=offline journal_writes=unavailable")
            mode = "read-only"
        else:
            require(guest, "agent resume", b"no current agent")
            require(guest, "goal status", b"no current goal")
            require(guest, "recv --checkpoint hello", b"no completed checkpoint reply")
            mode = "unsupported"
    assert disk.read_bytes() == saved
    with candidate.boot(disk) as guest:
        guest.read_prompt("offline checkpoint after rollback inspection")
        require(guest, "agent resume", b"agent checkpoint resumed")
        require(guest, "goal status", b"egress=offline")
        require(guest, "wait hello", b"hello exited 0x0000000000000000")
        require(guest, "recv hello", b"Hello from RamFS")
        require(guest, "goal close", b"goal closed")
    completed = disk.read_bytes()
    with candidate.boot(disk, read_only=True) as guest:
        guest.read_prompt("offline completed checkpoint after reboot")
        require(guest, "agent status", b"checkpoint=completed egress=offline")
    assert completed == disk.read_bytes() and completed != saved
    return {"inspection": mode, "paused_sha256": sha256(saved).hexdigest(),
            "completed_sha256": sha256(completed).hexdigest()}


def verify_executable_pin(source, target, directory):
    disk = directory / "pinned.img"
    source.new_checkpoint(disk)
    images = []
    for release in (source, target):
        worker = build_cargo_example(directory / "cargo", "read_grant", target=TARGETS[release.arch]).read_bytes()
        archive = directory / f"{release.arch}-worker.cpio"
        archive.write_bytes(newc_archive(((b"external.elf", worker),)))
        images.append((archive, sha256(worker).hexdigest()))
    (original, pin), (other, other_pin) = images
    assert pin != other_pin
    with source.boot(disk, initrd=original) as guest:
        guest.read_prompt("pinned checkpoint producer")
        pause_search(guest, program="external", pin=pin)
    frozen = disk.read_bytes()
    with target.boot(disk, initrd=other) as guest:
        guest.read_prompt("foreign executable pin")
        require(guest, "agent status", f"elf_sha256={pin} boot_image_matches=no".encode())
        require(guest, "agent resume", b"checkpoint program digest mismatch")
    assert frozen == disk.read_bytes()


def managed(release, directory, definition, *options, succeeds=True, lease_ms=15000, failure=None):
    launcher = Path(__file__).resolve().parents[1] / "platforms/qemu-riscv64-virt/host_bridge.py"
    manifest = release.manifest_sha256
    args = [sys.executable, "-B", launcher, "--bundle", release.directory, "--bundle-sha256", manifest,
            "--standalone", "--lease-ms", str(lease_ms), "--machine-dir", directory]
    if isinstance(definition, dict):
        spec = directory.with_suffix(".json")
        encoded = qualification_bytes(definition)
        spec.write_bytes(encoded)
        args.extend(("--goal-spec", spec, "--goal-sha256", sha256(encoded).hexdigest()))
    else:
        args.extend(("--run-goal", definition))
    args.extend(options)
    if release.arch == "amd64":
        args.extend(["--accel", os.getenv("CLV_AMD64_ACCEL", "tcg")])
    result = run(args, capture_output=True, timeout=20)
    if not succeeds:
        assert result.returncode == 2 and not directory.exists(), result.stderr
        return None
    record = json.loads((directory / "machine.json").read_bytes())
    if failure is not None:
        assert result.returncode == 1 and record["state"] == "failed", (result.stderr, record)
        assert record["goal"]["failure"] == failure and not (directory / "runtime").exists(), record
        return record
    if lease_ms == 1:
        assert result.returncode == 124 and record["state"] == "expired", (directory, result.stderr, record)
        assert not (directory / "runtime").exists()
        return record
    assert result.returncode == 0, (directory, result.stderr)
    assert record["state"] == "finished" and record["readiness"] == "guest-shell", record
    if record.get("goal", {}).get("classification") == "confidential":
        assert b"Hello from RamFS" not in result.stdout + result.stderr + (directory / "machine.json").read_bytes()
    assert record["release"]["manifest_sha256"] == manifest and record["broker_session"] is None
    assert not (directory / "runtime").exists() and not (directory / "broker.sqlite3").exists()
    return record


def owner_action(*options):
    launcher = Path(__file__).resolve().parents[1] / "platforms/qemu-riscv64-virt/host_bridge.py"
    result = run([sys.executable, "-B", launcher, *options], check=True, capture_output=True, timeout=5)
    return json.loads(result.stdout)


def review_tree(directory, digest, *, approve=True):
    action = "--approve-tree" if approve else "--reject-tree"
    return owner_action(action, directory, "--tree-sha256", digest)["tree"]


def verify_egress_policy(bundle, record, expected):
    if bundle.metadata.get("offline_goal_policy") == 1:
        policy = record["goal"].get("egress_policy")
        if policy != expected:
            raise ValueError(f"{bundle.arch} guest did not confirm {expected} egress")
        return {"egress_policy": policy}
    return {}


def verify_managed_tree(source, target, root):
    producer = root / "tree-producer"
    initial = managed(source, producer, "publish-note", "--retain-tree")
    producer_policy = verify_egress_policy(source, initial, "offline")
    frozen = (producer / "tree.img").read_bytes()
    receipt = initial["tree"]
    digest = sha256(frozen).hexdigest()
    assert receipt["state"] == "pending" and receipt["sha256"] == digest
    options = ("--tree-from-machine", producer, "--tree-sha256", digest)
    managed(target, root / "tree-unapproved", "inspect-tree", *options, succeeds=False)
    assert review_tree(producer, digest)["state"] == "approved"

    verified = managed(target, root / "tree-inspected", "inspect-tree", *options)
    assert verified["storage"]["state"] == "unchanged" and verified["goal"]["tree_sha256"] == digest
    assert verified["input_tree"]["machine_id"] == initial["machine_id"]

    successor = root / "tree-successor"
    published = managed(target, successor, "rename-input", *options,
                        "--rename-tree-path", "/work/note.txt", "--retain-tree")
    successor_policy = verify_egress_policy(target, published, "offline")
    assert published["input_tree"]["sha256"] == digest
    assert published["tree"]["generation"] == receipt["generation"] + 1
    assert published["tree"]["batch_sha256"] == published["goal"]["batch_sha256"]
    assert published["artifact"]["guest_path"] == "/work/final.txt"
    assert (successor / "candidate.bin").read_bytes() == b"approved"
    tree = published["tree"]
    back = ("--tree-from-machine", successor, "--tree-sha256", tree["sha256"])
    managed(source, root / "successor-unapproved", "inspect-tree", *back, succeeds=False)
    assert review_tree(successor, tree["sha256"])["state"] == "approved"
    returned = managed(source, root / "successor-inspected", "inspect-tree", *back)
    assert returned["storage"]["revision"] == tree["revision"]
    assert (producer / "tree.img").read_bytes() == frozen
    return {"producer": producer_policy, "successor": successor_policy}


def verify_managed_tree_backup(source, target, root):
    producer = root / "backup-producer"
    initial = managed(source, producer, "publish-note", "--retain-tree")
    pin = initial["tree"]["sha256"]
    assert review_tree(producer, pin)["state"] == "approved"
    archive = root / "tree-backup.json"
    backup = owner_action("--backup-tree", producer, "--tree-sha256", pin, "--output", archive)
    backup_pin = backup["backup_sha256"]
    checked = owner_action("--verify-tree-backup", archive, "--backup-sha256", backup_pin)
    assert checked["tree"]["batch_sha256"] == initial["goal"]["batch_sha256"]
    assert checked["files"] == [{"path_hex": b"/work/note.txt".hex(), "bytes": 8,
                                 "sha256": sha256(b"approved").hexdigest()}]
    assert owner_action("--cancel-machine", producer)["tree"]["state"] == "revoked"
    assert not (producer / "tree.img").exists()

    restored = root / "backup-restored"
    receipt = owner_action("--restore-tree-backup", archive, "--backup-sha256", backup_pin, "--machine-dir", restored)
    assert receipt["tree"]["state"] == "pending" and receipt["tree"]["sha256"] == pin
    assert receipt["restored_from"]["source_machine_id"] == initial["machine_id"]
    assert receipt["architecture"] is None
    options = ("--tree-from-machine", restored, "--tree-sha256", pin)
    managed(target, root / "backup-unapproved", "inspect-tree", *options, succeeds=False)
    assert review_tree(restored, pin)["state"] == "approved"
    result = managed(target, root / "backup-inspected", "inspect-tree", *options)
    assert result["storage"]["state"] == "unchanged" and result["input_tree"]["sha256"] == pin
    assert result["input_tree"]["machine_id"] == receipt["machine_id"]
    if result["input_tree"].get("source_machine_id") is not None:
        assert result["input_tree"]["source_machine_id"] == initial["machine_id"]
        assert result["input_tree"]["backup_sha256"] == backup_pin
    return {"backup_sha256": backup_pin, "tree_sha256": pin,
            "batch_sha256": checked["tree"]["batch_sha256"], "producer": initial["machine_id"],
            "approval": receipt["machine_id"], "consumer": result["machine_id"]}


def checkpoint_observation(record, *fields):
    goal = record["goal"]
    receipt = {key: goal[key] for key in ("definition", "spec_sha256", "state", "egress_policy")
               if key in goal}
    receipt.update(local_checkpoint_policy(goal))
    return {"machine_id": record["machine_id"], "manifest_sha256": record["release"]["manifest_sha256"],
            "goal": receipt, **{key: record[key] for key in fields}}


def verify_managed_checkpoint(source, target, root, *, confidential=False, page_limits=None):
    terminals = {}
    egress = "confidential" if confidential else "guest-only"
    admitted = {"classification": egress} if confidential else {}
    admitted.update(page_limits or {})
    spec = {"schema": 1, "definition": "pause-search", **admitted} if admitted else "pause-search"
    for action, phase in (("resume-search", "completed"), ("cancel-search", "cancelled")):
        producer = root / ("producer-" + phase)
        paused = managed(source, producer, spec, "--scratch-checkpoint", "--retain-checkpoint")
        image = producer / "checkpoint.img"
        digest = sha256(image.read_bytes()).hexdigest()
        assert paused["checkpoint"]["sha256"] == digest
        policy = verify_egress_policy(source, paused, egress)
        options = ("--checkpoint-from-machine", producer, "--checkpoint-sha256", digest)
        managed(target, root / ("wrong-" + phase), action, *options[:-1], "0" * 64, succeeds=False)
        if target.arch == "rv64":
            managed(target, root / ("kvm-" + phase), action, *options, "--accel", "kvm", succeeds=False)
        managed(target, root / ("budget-" + phase), action, *options, "--budget-units", "-1", succeeds=False)
        inspected = managed(target, root / ("inspect-" + phase), "inspect-search", *options)
        assert inspected["checkpoint_source"]["machine_id"] == paused["machine_id"]
        directory = root / phase
        terminal = managed(target, directory, action, *options)
        if action == "resume-search":
            policy.update(verify_egress_policy(target, terminal, egress))
        assert terminal["checkpoint"] == {"state": "discarded", "phase": phase, "generation": 2, **admitted}
        assert not (directory / "checkpoint.img").exists() and sha256(image.read_bytes()).hexdigest() == digest
        claim = json.loads((producer / "machine.json").read_bytes())["checkpoint"]
        assert claim["state"] == "claimed" and claim["consumer_id"] == terminal["machine_id"]
        outcome = terminal["checkpoint_completion"]
        assert outcome["state"] == "confirmed" and outcome["phase"] == phase
        assert outcome["source_sha256"] == digest and len(outcome["checksum"]) == 8
        for observed in (paused["checkpoint"], inspected["checkpoint_source"], terminal["checkpoint_source"], outcome):
            assert local_checkpoint_policy(observed) == admitted
        settled = owner_action("--reconcile-checkpoint", producer, "--checkpoint-sha256", digest,
                               "--consumer-machine", directory)
        assert settled["checkpoint"]["completion"] == outcome
        assert settled["checkpoint"]["state"] == "claimed"
        managed(source, root / ("repeat-" + phase), "resume-search", *options, succeeds=False)
        if confidential:
            terminals[phase] = {
                "pause": checkpoint_observation(paused, "checkpoint"),
                "inspection": checkpoint_observation(inspected, "checkpoint_source"),
                "terminal": checkpoint_observation(terminal, "checkpoint_source", "checkpoint_completion"),
                "claim": settled["checkpoint"],
            }
        else:
            terminals[phase] = {"producer": paused["machine_id"], "consumer": terminal["machine_id"],
                                "source_sha256": digest, "generation": outcome["generation"],
                                "checksum": outcome["checksum"], **policy}
    return terminals


def verify_earlier_tree(target, root, deleted, inventory, replacement_image):
    final = inventory["tree"]["sha256"]
    archive = root / "update-backup.json"
    backup = owner_action("--backup-tree", deleted, "--tree-sha256", final, "--output", archive)
    backup_pin = backup["backup_sha256"]
    checked = owner_action("--verify-tree-backup", archive, "--backup-sha256", backup_pin)
    assert checked["source_machine_id"] == inventory["machine_id"] and checked["tree"]["sha256"] == final
    previous = inventory["previous"]
    assert previous["generation"] == 2 and previous["directories"] == inventory["directories"]
    path = "/work/note.txt"
    path_hex = path.encode().hex()
    contents = b"updated"
    measurement = {"bytes": len(contents), "sha256": sha256(contents).hexdigest()}
    assert previous["files"] == [{"path_hex": path_hex, **measurement}]
    changes = {"files": [{"path_hex": path_hex, "operation": "delete",
                          "before": measurement, "after": None}], "directories": []}
    assert inventory["changes"] == checked["changes"] == changes
    assert checked["previous"] == previous and checked["files"] == []

    restored = root / "earlier-tree"
    receipt = owner_action("--restore-tree-backup", archive, "--backup-sha256", backup_pin,
                           "--tree-generation", str(previous["generation"]), "--machine-dir", restored)
    provenance = {"backup_sha256": backup_pin, "source_machine_id": checked["source_machine_id"],
                  "source_tree_sha256": final, "generation": previous["generation"]}
    assert receipt["restored_from"] == provenance
    tree = receipt["tree"]
    assert tree["state"] == "pending" and tree["sha256"] not in (final, sha256(replacement_image).hexdigest())
    assert receipt["machine_id"] != provenance["source_machine_id"]
    assert all(tree[field] == previous[field] for field in ("generation", "revision", "checksum", "batch_sha256"))
    restored_image = (restored / "tree.img").read_bytes()
    assert latest_tree(restored_image) == latest_tree(replacement_image)
    options = ("--tree-from-machine", restored, "--tree-sha256", tree["sha256"])
    managed(target, root / "earlier-unapproved", "inspect-tree", *options, succeeds=False)
    assert review_tree(restored, tree["sha256"])["state"] == "approved"
    inspected = managed(target, root / "earlier-inspected", "inspect-tree", *options)
    assert inspected["storage"]["state"] == "unchanged"
    assert inspected["storage"]["generation"] == previous["generation"]
    assert inspected["input_tree"]["machine_id"] == receipt["machine_id"]
    assert inspected["input_tree"]["sha256"] == tree["sha256"]
    restored_inventory = owner_action("--tree-inventory", restored, "--tree-sha256", tree["sha256"])
    assert restored_inventory["previous"] is None and "changes" not in restored_inventory
    assert restored_inventory["directories"] == previous["directories"]
    assert restored_inventory["files"] == previous["files"]
    exported = root / "earlier-note.txt"
    transfer = owner_action("--export-tree", restored, "--tree-sha256", tree["sha256"], "--tree-file", path,
                            "--artifact-sha256", measurement["sha256"], "--output", exported)
    assert transfer["native_tree"]["backup_sha256"] == backup_pin and exported.read_bytes() == contents
    assert (restored / "tree.img").read_bytes() == restored_image
    assert sha256(archive.read_bytes()).hexdigest() == backup_pin
    return {"restored_from": provenance, "tree_sha256": tree["sha256"], "checksum": tree["checksum"],
            "batch_sha256": tree["batch_sha256"], "approval": receipt["machine_id"],
            "consumer": inspected["machine_id"], "changes": changes}


def verify_reviewed_tree_updates(source, target, root):
    if source.metadata.get("extended_tree_template") is None:
        return
    original = root / "update-origin"
    first = managed(source, original, "publish-note", "--extended-tree", "--retain-tree")
    pin = first["tree"]["sha256"]
    assert review_tree(original, pin)["state"] == "approved"
    initial = (original / "tree.img").read_bytes()
    options = ("--tree-from-machine", original, "--tree-sha256", pin, "--tree-file", "/work/note.txt",
               "--retain-tree")
    replaced = root / "update-replaced"
    second = managed(target, replaced, "replace-input", *options)
    receipt = second["tree"]
    assert receipt["generation"] == 2 and receipt["revision"] == first["tree"]["revision"] + 1
    assert receipt["state"] == "pending" and (replaced / "candidate.bin").read_bytes() == b"updated"
    assert second["goal"]["file_update"]["input_sha256"] == sha256(b"approved").hexdigest()
    assert second["goal"]["file_update"]["output_sha256"] == sha256(b"updated").hexdigest()
    options = ("--tree-from-machine", replaced, "--tree-sha256", receipt["sha256"], "--tree-file", "/work/note.txt",
               "--retain-tree")
    managed(source, root / "delete-unapproved", "delete-input", *options, succeeds=False)
    assert review_tree(replaced, receipt["sha256"])["state"] == "approved"
    deleted = root / "update-deleted"
    third = managed(source, deleted, "delete-input", *options)
    assert third["tree"]["generation"] == 3 and third["tree"]["files"] == 0
    assert third["tree"]["state"] == "pending" and not (deleted / "candidate.bin").exists()
    assert third["goal"]["file_update"]["input_sha256"] == sha256(b"updated").hexdigest()
    final = third["tree"]["sha256"]
    inventory = owner_action("--tree-inventory", deleted, "--tree-sha256", final)
    assert inventory["directories"] == [b"/work".hex()] and inventory["files"] == []
    assert review_tree(deleted, final)["state"] == "approved"
    verified = managed(target, root / "update-returned", "inspect-tree", "--tree-from-machine", deleted, "--tree-sha256", final)
    assert verified["storage"]["state"] == "unchanged" and verified["storage"]["generation"] == 3
    replacement_image = (replaced / "tree.img").read_bytes()
    recovery = verify_earlier_tree(target, root, deleted, inventory, replacement_image)
    assert (original / "tree.img").read_bytes() == initial
    assert (replaced / "tree.img").read_bytes() == replacement_image
    assert sha256(replacement_image).hexdigest() == receipt["sha256"]
    assert sha256((deleted / "tree.img").read_bytes()).hexdigest() == final
    return {"initial_sha256": pin, "replacement_sha256": receipt["sha256"], "deletion_sha256": final,
            "generations": [first["tree"]["generation"], receipt["generation"], third["tree"]["generation"]],
            "earlier_generation": recovery}


def interrupt_tree_rollback(writer, reader, root, spec, base_image, result_image, predecessor, successor):
    disk = root / "batch-interrupted.img"
    disk.write_bytes(base_image)
    slot = EXTENDED_TREE.slot_start_sector(successor.generation)
    footer = slot + EXTENDED_TREE.slot_sectors - 1
    config = disk.with_suffix(".blkdebug")
    config.write_text(f'[inject-error]\nevent = "write_aio"\nsector = "{footer}"\nerrno = "5"\n')

    goal = read_goal(spec, release=writer.metadata, approved_base=tree_base(base_image))
    goal.use_standalone()
    goal.expected_base_revision = predecessor.contents.revision
    # Drive the normal reviewed goal until it would send the commit command.
    assert goal.steps[-2][0] == COMMIT_REVIEWED_BATCH
    goal.steps = goal.steps[:-2]
    with writer.boot(f"blkdebug:{config}:{disk}") as guest:
        deadline = monotonic_ns() + 12_000_000_000
        while goal.receipt["state"] == "running" and monotonic_ns() < deadline:
            goal.advance(guest.guest, 0.1)
        assert goal.receipt["state"] == "completed", goal.receipt
        batch = goal.receipt["batch_sha256"]
        assert batch == successor.contents.batch_digest
        output = guest.command(COMMIT_REVIEWED_BATCH.format(batch_sha256=batch))
        assert b"virtio block write failed" in output.splitlines() and b"file changes committed" not in output
        attempt = unconfirmed_publication(output)
        assert attempt == {"generation": successor.generation, "checksum": f"{successor.checksum:08x}"}, output
        status = guest.command("goal status --durable")
        cause = publication_failure_cause(status, attempt)
        assert cause == "write-error", status
        exit_status = guest.stop_abruptly()
        assert exit_status == -SIGKILL

    interrupted = disk.read_bytes()
    start = footer * SECTOR_BYTES
    end = start + SECTOR_BYTES
    assert interrupted == result_image[:start] + base_image[start:end] + result_image[end:]
    assert interrupted not in (base_image, result_image)
    recovery = committed_tree_storage(predecessor) | {"state": "unchanged"}
    paths = sorted(path.decode("ascii") for path in successor.contents.files)
    boot_step, status_step = inspect_tree({"schema": 1, "definition": "inspect-tree"},
                                          recovery | {"format": EXTENDED_TREE.name})
    with reader.boot(disk, read_only=True) as guest:
        boot = guest.read_prompt("interrupted tree rollback recovery")
        assert boot_step[1] in boot.splitlines(), boot
        assert f"durable rename journal ignored invalid slot sector={slot:#018x}".encode() in boot.splitlines(), boot
        status = guest.command(status_step[0])
        assert re.search(status_step[1], status) and b"attempt_failure=" not in status, status
        for path in paths:
            require(guest, f"cat {path}", b"cannot open path")
    assert disk.read_bytes() == interrupted
    return {"attempt": attempt | {"cause": cause, "batch_sha256": batch}, "exit_status": exit_status,
            "failed_sector": footer, "invalid_slot_sector": slot, "journal_sha256": sha256(interrupted).hexdigest(),
            "writer_manifest_sha256": writer.manifest_sha256, "reader_manifest_sha256": reader.manifest_sha256,
            "recovered": recovery, "absent_files": paths}


def recover_unconfirmed_tree_rollback(writer, reader, root, spec, base, base_pin, image):
    accelerator = os.getenv("CLV_AMD64_ACCEL", "tcg") if writer.arch == "amd64" else "tcg"
    emulator = which(machine(writer.arch, accelerator)[0], path=os.defpath)
    if emulator is None:
        raise ValueError(f"missing QEMU for {writer.arch} rollback recovery")
    config = root / "batch-flush.blkdebug"
    config.write_text('[inject-error]\nevent = "flush_to_disk"\nerrno = "5"\n')
    fixture = root / "qemu-flush-error"
    fixture.write_text(f"""#!{sys.executable}
import os
import sys

args = sys.argv[1:]
for index in range(len(args) - 1):
    if args[index] == "-drive" and ",id=rename," in args[index + 1]:
        args[index + 1] = args[index + 1].replace("file=", {f'file=blkdebug:{config}:'!r}, 1)
os.execv({emulator!r}, [{emulator!r}, *args])
""")
    fixture.chmod(0o700)
    fixture_pin = sha256(fixture.read_bytes()).hexdigest()
    failed = root / "batch-flush-failed"
    failure = managed(writer, failed, spec, "--tree-from-machine", base, "--tree-sha256", base_pin, "--retain-tree",
                      "--qemu-executable", fixture, "--qemu-sha256", fixture_pin,
                      failure="publication-storage-unconfirmed")
    assert failure["qemu_sha256"] == fixture_pin and not (failed / "tree.img").exists()
    recovery = failure["storage"]["recovery_backup"]
    pin = recovery["sha256"]
    archive = failed / "recovery-tree.json"
    evidence = owner_action("--verify-tree-backup", archive, "--backup-sha256", pin)
    assert evidence["tree"]["sha256"] == recovery["tree_sha256"] == sha256(image).hexdigest()
    restored = root / "batch-flush-restored"
    receipt = owner_action("--restore-tree-backup", archive, "--backup-sha256", pin, "--machine-dir", restored)
    assert receipt["tree"]["state"] == "pending" and (restored / "tree.img").read_bytes() == image
    options = ("--tree-from-machine", restored, "--tree-sha256", recovery["tree_sha256"])
    managed(reader, root / "batch-flush-unapproved", "inspect-tree", *options, succeeds=False)
    approval = review_tree(restored, recovery["tree_sha256"])
    assert approval["state"] == "approved"
    cold = managed(reader, root / "batch-flush-cold", "inspect-tree", *options)
    assert cold["storage"]["state"] == "unchanged" and (restored / "tree.img").read_bytes() == image
    return {"backup_sha256": pin, "backup": json.loads(archive.read_bytes()), "approval": approval,
            "failure": {field: failure[field] for field in ("goal", "machine_id", "input_tree", "storage", "release")},
            "restore": {field: receipt[field] for field in ("machine_id", "tree", "restored_from")},
            "inspection": {field: cold[field] for field in ("machine_id", "input_tree", "storage", "release")}}


def verify_tree_rollback(source, target, root, before, original):
    original_image = (before / "tree.img").read_bytes()
    original_slot = latest_tree(original_image)
    files = original_slot.contents.files
    spec = {"schema": 1, "definition": "update-tree", "changes": [
        {"operation": "delete", "source": path.decode("ascii"), "input_sha256": sha256(data).hexdigest()}
        for path, data in sorted(files.items())
    ]}
    deleted = root / "batch-deleted"
    deletion = managed(target, deleted, spec, "--tree-from-machine", before, "--tree-sha256", original["sha256"],
                       "--retain-tree")
    pin = deletion["tree"]["sha256"]
    assert review_tree(deleted, pin)["state"] == "approved"
    deleted_image = (deleted / "tree.img").read_bytes()
    earlier, current = tree_slots(deleted_image, EXTENDED_TREE)
    assert earlier == original_slot and current.contents.files == {}
    archive = root / "deleted-backup.json"
    backup = owner_action("--backup-tree", deleted, "--tree-sha256", pin, "--output", archive)
    backup_pin = backup["backup_sha256"]
    recovered = root / "batch-recovered"
    restored = owner_action("--restore-tree-backup", archive, "--backup-sha256", backup_pin, "--machine-dir", recovered)
    assert restored["tree"]["state"] == "pending" and (recovered / "tree.img").read_bytes() == deleted_image
    spec = {"schema": 1, "definition": "update-tree", "restore_generation": earlier.generation}
    args = ("--tree-from-machine", recovered, "--tree-sha256", pin, "--retain-tree")
    managed(target, root / "batch-unapproved-input", spec, *args, succeeds=False)
    assert review_tree(recovered, pin)["state"] == "approved"

    rollback = root / "batch-rolled-back"
    result = managed(target, rollback, spec, *args)
    tree = result["tree"]
    output = (rollback / "tree.img").read_bytes()
    predecessor, successor = tree_slots(output, EXTENDED_TREE)
    assert predecessor == current and successor.contents.files == files
    assert tree["state"] == "pending" and successor.contents.directories == original_slot.contents.directories
    assert review_tree(rollback, tree["sha256"])["state"] == "approved"
    inspected = managed(source, root / "batch-cold", "inspect-tree", "--tree-from-machine", rollback,
                        "--tree-sha256", tree["sha256"])
    assert inspected["storage"]["state"] == "unchanged"
    interrupted = interrupt_tree_rollback(target, source, root, rollback.with_suffix(".json"), deleted_image,
                                          output, predecessor, successor)
    unconfirmed = recover_unconfirmed_tree_rollback(target, source, root, spec, recovered, pin, output)
    for index, (path, data) in enumerate(sorted(files.items())):
        destination = root / f"batch-file-{index}"
        owner_action("--export-tree", rollback, "--tree-sha256", tree["sha256"], "--tree-file", path.decode("ascii"),
                     "--artifact-sha256", sha256(data).hexdigest(), "--output", destination)
        assert destination.read_bytes() == data
    assert (before / "tree.img").read_bytes() == original_image and (deleted / "tree.img").read_bytes() == deleted_image
    assert (recovered / "tree.img").read_bytes() == deleted_image and (rollback / "tree.img").read_bytes() == output
    return {"backup": json.loads(archive.read_bytes()), "backup_sha256": backup_pin, "interruption": interrupted,
            "unconfirmed_recovery": unconfirmed,
            "result_image_hex": output.hex(), "restored_machine_id": restored["machine_id"],
            "publication": {field: result[field] for field in ("goal", "machine_id", "input_tree", "storage", "release")},
            "inspection": {field: inspected[field] for field in ("machine_id", "input_tree", "storage", "release")}}


def verify_nested_file_restore(source, target, root):
    directory = "/work/saved"
    path = f"{directory}/note.txt"
    data = bytes(range(256))
    digest = sha256(data).hexdigest()
    seed = root / "nested-seed.img"
    seed.write_bytes(EXTENDED_TREE.empty_image())
    with source.boot(seed) as guest:
        guest.read_prompt("nested tree producer")
        guest.command("mkdir /work")
        guest.command(f"mkdir {directory}")
        require(guest, f"goal create --durable --publish-under {directory} --require-rename-review echo", b"goal created")
        require(guest, f"goal grant-create note.txt {data.hex()} --hex", b"creation granted")
        require(guest, "agent run hello --stage-create", b"child=0x")
        require(guest, "wait hello", b"hello exited 0x0000000000000000")
        require(guest, "goal diff --via echo", b"ready to commit")
        require(guest, "goal commit", b"creation committed")
        require(guest, "goal close", b"goal closed")

    before = root / "nested-origin"
    seed_bytes = seed.read_bytes()
    original = managed(source, before, "publish-note", "--scratch-base", seed, "--scratch-base-sha256",
                       sha256(seed_bytes).hexdigest(), "--retain-tree")["tree"]
    assert review_tree(before, original["sha256"])["state"] == "approved"
    original_image = (before / "tree.img").read_bytes()
    deleted = root / "nested-deleted"
    base = managed(target, deleted, "delete-input", "--tree-from-machine", before, "--tree-sha256", original["sha256"],
                   "--tree-file", path, "--retain-tree")["tree"]
    assert review_tree(deleted, base["sha256"])["state"] == "approved"
    base_image = (deleted / "tree.img").read_bytes()
    earlier, current = tree_slots(base_image, EXTENDED_TREE)
    untouched = {b"/work/note.txt": b"approved"}
    assert earlier.contents.files == untouched | {path.encode(): data} and current.contents.files == untouched

    restored = root / "nested-restored"
    spec = {"schema": 1, "definition": "publish-note", "directory": directory, "name": "note.txt",
            "restore_generation": earlier.generation}
    result = managed(target, restored, spec, "--tree-from-machine", deleted, "--tree-sha256", base["sha256"],
                     "--add-to-tree", "--retain-tree")
    image = (restored / "tree.img").read_bytes()
    predecessor, successor = tree_slots(image, EXTENDED_TREE)
    tree = result["tree"]
    assert tree["state"] == "pending" and tree["sha256"] == sha256(image).hexdigest()
    assert predecessor == current and successor.generation == current.generation + 1
    assert successor.contents.revision == current.contents.revision + 1
    assert successor.contents.files == earlier.contents.files and successor.contents.directories == current.contents.directories
    assert (restored / "candidate.bin").read_bytes() == data
    goal = result["goal"]
    history = {"tree_sha256": base["sha256"], "generation": earlier.generation, "path": path,
               "checksum": f"{earlier.checksum:08x}", "batch_sha256": earlier.contents.batch_digest,
               "sha256": digest, "bytes": len(data)}
    assert goal["file_restore"] == history and goal["child_id"] != goal["reviewer_id"]
    assert goal["base_revision"] == current.contents.revision and goal["batch_sha256"] == tree["batch_sha256"]
    options = ("--tree-from-machine", restored, "--tree-sha256", tree["sha256"])
    managed(source, root / "nested-unapproved", "inspect-tree", *options, succeeds=False)
    assert review_tree(restored, tree["sha256"])["state"] == "approved"
    inspected = managed(source, root / "nested-inspected", "inspect-tree", *options)
    assert inspected["storage"]["state"] == "unchanged" and inspected["storage"]["generation"] == tree["generation"]
    assert inspected["input_tree"]["sha256"] == tree["sha256"]
    assert (deleted / "tree.img").read_bytes() == base_image and (restored / "tree.img").read_bytes() == image

    rollback = root / "undo-creation"
    added_path = "/work/note.txt"
    added_digest = sha256(untouched[added_path.encode()]).hexdigest()
    seed_generation = latest_tree(seed_bytes)
    undo = {"schema": 1, "definition": "delete-input", "source": added_path, "input_sha256": added_digest,
            "restore_generation": seed_generation.generation}
    undo_base = ("--tree-from-machine", before, "--tree-sha256", original["sha256"], "--retain-tree")
    managed(target, root / "rollback-present", undo | {"source": path, "input_sha256": digest},
            *undo_base, "--tree-file", path, succeeds=False)
    rolled_back = managed(target, rollback, undo, *undo_base, "--tree-file", added_path)
    prior, undone = tree_slots((rollback / "tree.img").read_bytes(), EXTENDED_TREE)
    assert prior == latest_tree(original_image) and undone.generation == prior.generation + 1
    assert undone.contents.files == seed_generation.contents.files and undone.contents.directories == prior.contents.directories
    assert rolled_back["tree"]["state"] == "pending" and not (rollback / "candidate.bin").exists()
    undo_history = rolled_back["goal"]["file_restore"]
    assert undo_history == {"tree_sha256": original["sha256"], "generation": seed_generation.generation,
                            "path": added_path, "checksum": f"{seed_generation.checksum:08x}",
                            "batch_sha256": seed_generation.contents.batch_digest, "bytes": None, "sha256": None}
    assert rolled_back["goal"]["child_id"] != rolled_back["goal"]["reviewer_id"]
    assert rolled_back["goal"]["batch_sha256"] == undone.contents.batch_digest
    rollback_pin = rolled_back["tree"]["sha256"]
    assert review_tree(rollback, rollback_pin)["state"] == "approved"
    recovered = managed(source, root / "rollback-inspected", "inspect-tree", "--tree-from-machine", rollback,
                        "--tree-sha256", rollback_pin)
    assert recovered["storage"]["state"] == "unchanged" and recovered["storage"]["generation"] == undone.generation
    assert (before / "tree.img").read_bytes() == original_image
    assert seed.read_bytes() == seed_bytes
    proof = {"history": history, "generation": tree["generation"], "tree_sha256": tree["sha256"],
             "undo_creation": undo_history | {"result_tree_sha256": rollback_pin},
             "published_by": result["release"]["manifest_sha256"], "inspected_by": inspected["release"]["manifest_sha256"],
             "child_id": goal["child_id"], "reviewer_id": goal["reviewer_id"], "batch_sha256": tree["batch_sha256"]}
    if target.metadata.get("relative_file_creation") is True:
        proof["tree_rollback"] = verify_tree_rollback(source, target, root, before, original)
    return proof


def verify_pruned_tree(source, target, root):
    if source.metadata.get("extended_tree_template") is None:
        return
    original = root / "prune-origin"
    producer = managed(source, original, "publish-note", "--extended-tree", "--retain-tree")
    pin = producer["tree"]["sha256"]
    assert review_tree(original, pin)["state"] == "approved"
    deleted = root / "prune-deleted"
    result = managed(target, deleted, "delete-input", "--tree-from-machine", original, "--tree-sha256", pin,
                     "--tree-file", "/work/note.txt", "--retain-tree")
    deleted_pin = result["tree"]["sha256"]
    inventory = owner_action("--tree-inventory", deleted, "--tree-sha256", deleted_pin)
    assert inventory["files"] == [] and inventory["previous"]["files"][0]["sha256"] == sha256(b"approved").hexdigest()
    assert review_tree(deleted, deleted_pin)["state"] == "approved"
    old = (deleted / "tree.img").read_bytes()

    compact = root / "pruned-tree"
    copied = owner_action("--prune-tree-history", deleted, "--tree-sha256", deleted_pin, "--machine-dir", compact)
    tree = copied["tree"]
    assert tree["state"] == "pending" and tree["generation"] == 2
    slim = (compact / "tree.img").read_bytes()
    assert slim[:512] == old[:512] and slim[512:4608] == bytes(4096) and slim[4608:] == old[4608:]
    assert (deleted / "tree.img").read_bytes() == old
    assert review_tree(compact, tree["sha256"])["state"] == "approved"
    archive = root / "pruned-backup.json"
    backup = owner_action("--backup-tree", compact, "--tree-sha256", tree["sha256"], "--output", archive)
    summary = owner_action("--verify-tree-backup", archive, "--backup-sha256", backup["backup_sha256"])
    assert summary["files"] == [] and summary["previous"] is None

    succeeded = managed(source, root / "pruned-successor", "publish-note", "--tree-from-machine", compact,
                        "--tree-sha256", tree["sha256"], "--add-to-tree", "--retain-tree")
    assert succeeded["tree"]["generation"] == 3 and succeeded["tree"]["files"] == 1
    assert (compact / "tree.img").read_bytes() == slim
    return {"original_sha256": deleted_pin, "pruned_sha256": tree["sha256"],
            "backup_sha256": backup["backup_sha256"], "next_generation": succeeded["tree"]["generation"]}


def verify_upgraded_tree(source, target, root):
    if source.metadata.get("extended_tree_template") is None:
        return
    producer = root / "legacy-producer"
    initial = managed(source, producer, "publish-note", "--retain-tree")
    legacy = initial["tree"]["sha256"]
    assert review_tree(producer, legacy)["state"] == "approved"
    output = root / "upgraded-tree"
    converted = owner_action("--upgrade-tree", producer, "--tree-sha256", legacy, "--machine-dir", output)
    tree = converted["tree"]
    assert tree["state"] == "pending" and tree["bytes"] == 17 * 512 and tree["sha256"] != legacy
    assert tree["batch_sha256"] == initial["tree"]["batch_sha256"]
    assert tree["generation"] == initial["tree"]["generation"] and tree["revision"] == initial["tree"]["revision"]
    assert converted["upgraded_from"] == {"source_machine_id": initial["machine_id"], "tree_sha256": legacy,
                                          "origin_machine_id": initial["machine_id"]}
    options = ("--tree-from-machine", output, "--tree-sha256", tree["sha256"])
    managed(target, root / "upgraded-unapproved", "inspect-tree", *options, succeeds=False)
    assert review_tree(output, tree["sha256"])["state"] == "approved"
    final = managed(target, root / "upgraded-inspected", "inspect-tree", *options)
    assert final["input_tree"]["source_machine_id"] == initial["machine_id"]
    assert final["input_tree"]["format"] == "extended-tree" and final["storage"]["state"] == "unchanged"
    assert sha256((output / "tree.img").read_bytes()).hexdigest() == tree["sha256"]
    assert sha256((producer / "tree.img").read_bytes()).hexdigest() == legacy
    return {"legacy_sha256": legacy, "converted_sha256": tree["sha256"],
            "batch_sha256": tree["batch_sha256"], "generation": tree["generation"]}


def verify_interrupted_checkpoint(source, target, root):
    producer = root / "interrupted-producer"
    paused = managed(source, producer, "pause-search", "--scratch-checkpoint", "--retain-checkpoint")
    digest = paused["checkpoint"]["sha256"]
    consumer = root / "interrupted-consumer"
    options = ("--checkpoint-from-machine", producer, "--checkpoint-sha256", digest)
    expired = managed(target, consumer, "resume-search", *options, lease_ms=1)
    assert expired["checkpoint_completion"] == {
        "state": "unconfirmed", "phase": "completed", "source_sha256": digest,
    }
    assert owner_action("--cancel-machine", producer)["checkpoint"]["state"] == "revoked"
    settled = owner_action("--reconcile-checkpoint", producer, "--checkpoint-sha256", digest,
                           "--consumer-machine", consumer)
    assert settled["checkpoint"]["state"] == "revoked"
    assert settled["checkpoint"]["completion"] == expired["checkpoint_completion"]
    managed(target, root / "interrupted-retry", "resume-search", *options, succeeds=False)
    return {"producer": paused["machine_id"], "consumer": expired["machine_id"],
            "source_sha256": digest, "state": "unconfirmed", "claim": "revoked"}


def verify_boot(bundle):
    with bundle.boot() as guest:
        banner = f"Clavenar kernel booted (v{bundle.metadata['kernel_version']})".encode()
        assert banner in guest.read_prompt("release boot").splitlines()
        require(guest, "cat /hello.txt", b"Hello from RamFS")


def verify_sdk_programs(bundle, accel, sdk, programs, *, allow_abi_refusal=False, check_read_pair=False):
    if sdk.arch != bundle.arch:
        raise ValueError("the packaged SDK programs require the kernel's architecture")
    evidence = {}
    with TemporaryDirectory(prefix="clv-abi-") as temporary:
        directory = Path(temporary)
        kernel = snapshot(bundle.kernel, directory / "kernel.elf", bundle.kernel_sha256)
        for program in programs:
            file = program["name"]
            executable = snapshot(sdk.directory / file, directory / file, program["sha256"], maximum=128 * 1024)
            # AMD64 starts a bare ELF at boot. An archive registers it for the shell launch.
            archive = directory / "sdk.cpio"
            archive.write_bytes(newc_archive(((b"external.elf", executable.path.read_bytes()),)))
            with closing(QemuShell(arch=bundle.arch, accel=accel, kernel=kernel.path,
                                   qemu_args=("-initrd", archive))) as guest:
                banner = f"Clavenar kernel booted (v{bundle.identity['version']})"
                measurement = f"User ELF measured program=external sha256={executable.digest}"
                boot = guest.read_prompt(f"packaged {file}").splitlines()
                if banner.encode() not in boot or measurement.encode() not in boot:
                    raise ValueError(f"the {bundle.arch} packaged {file} boot measurements differ")
                if file == NATIVE_READ_GRANT_ELF:
                    observed = verify_external_file_grant(guest, allow_abi_refusal=allow_abi_refusal)
                    evidence["read_grant"] = {"sha256": executable.digest, **observed}
                    if check_read_pair:
                        evidence["read_pair"] = verify_external_read_pair(guest)
                else:
                    started = guest.command("run external")
                    status = guest.command("wait external")
                    if b"external exited 0x0000000000000000" not in status.splitlines():
                        raise ValueError(f"the {bundle.arch} packaged ABI probe failed: {status!r}")
                    evidence["probe_sha256"] = executable.digest
                    transcript = started + status
                    launch_echo = b"run external\r\n"
                    _, echo, probe_output = transcript.partition(launch_echo)
                    if not echo or launch_echo in probe_output:
                        raise ValueError(f"the {bundle.arch} packaged ABI probe lacks one launch echo: {transcript[-4096:]!r}")
                    # Bytes buffered ahead of the launch echo are outside this probe's output.
                    # The child can start a console write while the shell echoes wait external.
                    lines = probe_output.splitlines()
                    if "compatible_abi_versions" in sdk.identity:
                        versions = [match[0].decode("ascii") for line in lines
                                    if (match := re.search(rb"[0-9]+\.[0-9]+\.[0-9]+$", line))]
                        if versions != sdk.identity["compatible_abi_versions"]:
                            raise ValueError(f"the {bundle.arch} packaged ABI support differs from the release: {transcript[-4096:]!r}")
                        evidence["compatible_abi_versions"] = versions
                    if program.get("measures_wasm_interpreter"):
                        matches = [match for line in lines if (match := re.search(
                            rb"wasm interpreter limits ([1-9][0-9]*) ([1-9][0-9]*) ([1-9][0-9]*)$", line))]
                        if len(matches) != 1:
                            raise ValueError(f"the {bundle.arch} ABI probe lacks one Wasm interpreter measurement: {transcript[-4096:]!r}")
                        instructions, pages, live_bytes = map(int, matches[0].groups())
                        if live_bytes > pages * 65_536:
                            raise ValueError(f"the {bundle.arch} ABI probe reports an invalid Wasm memory limit")
                        evidence["wasm_interpreter_limits"] = {"instructions": instructions, "memory_pages": pages,
                                                               "live_memory_bytes": live_bytes}
                    if program.get("measures_wasm_module_limits"):
                        matches = [match[0] for line in lines
                                   if (match := re.search(rb"wasm module limits(?: [0-9]+){7}$", line))]
                        if len(matches) != 1:
                            raise ValueError(f"the {bundle.arch} ABI probe lacks one Wasm module limits measurement: {transcript[-4096:]!r}")
                        limits = dict(zip(WASM_MODULE_LIMIT_FIELDS, map(int, matches[0].split()[3:])))
                        evidence["wasm_module_limits"] = verify_wasm_module_limits(limits)
                    if program.get("measures_wasm_launch_limits"):
                        matches = [match[0] for line in lines
                                   if (match := re.search(rb"wasm launch limits(?: [0-9]+){4}$", line))]
                        if len(matches) != 1:
                            raise ValueError(f"the {bundle.arch} ABI probe lacks one Wasm launch limits measurement: {transcript[-4096:]!r}")
                        limits = dict(zip(WASM_LAUNCH_LIMIT_FIELDS, map(int, matches[0].split()[3:])))
                        evidence["wasm_launch_limits"] = verify_wasm_launch_limits(limits)
                    if program.get("measures_wasi_command_imports"):
                        imports = [match.groups() for line in lines if (match := re.search(
                            rb"wasi command import ([0-9]{1,2}) ([a-z][a-z0-9_]{0,23})$", line))]
                        if [int(index) for index, _ in imports] != list(range(len(imports))):
                            raise ValueError(f"the {bundle.arch} ABI probe reported inconsistent WASI import indices")
                        evidence["wasi_command_imports"] = verify_wasi_command_imports(
                            [name.decode("ascii") for _, name in imports]
                        )
                    if program.get("measures_wasi_import_digest") is True:
                        digests = [match[1].decode("ascii") for line in lines if (match := re.search(
                            rb"wasi import digest probe ([0-9a-f]{64})$", line))]
                        if digests != [WASI_IMPORT_DIGEST_PROBE_SHA256]:
                            raise ValueError(f"the {bundle.arch} ABI probe measured a different WASI import digest")
                        evidence["wasi_import_digest_probe_sha256"] = digests[0]
                    if "goal_create_support" in program:
                        matches = [match.groups() for line in lines if (match := re.search(
                            rb"goal create support ([0-9]+) ([0-9]+) ([0-9]+)$", line))]
                        if len(matches) != 1:
                            raise ValueError(f"the {bundle.arch} ABI probe lacks one goal creation measurement: {transcript[-4096:]!r}")
                        support = dict(zip(GOAL_CREATE_SUPPORT_FIELDS, map(int, matches[0])))
                        if support != program["goal_create_support"]:
                            raise ValueError(f"the {bundle.arch} ABI probe differs from its manifest goal creation support")
                        evidence["goal_create_support"] = support
    return {"architecture": bundle.arch, "accelerator": accel, "abi_version": bundle.identity["abi_version"],
            "abi_source_sha256": bundle.identity["abi_source_sha256"], **evidence,
            "kernel_sha256": kernel.digest, "manifest_sha256": bundle.identity["manifest_sha256"],
            "sdk_manifest_sha256": sdk.identity["manifest_sha256"]}


def verify_packaged_abi_probe(bundle, accel, *, sdk=None):
    sdk = bundle if sdk is None else sdk
    if any(sdk.identity[field] != bundle.identity.get(field) for field in ("abi_version", "abi_source_sha256")):
        raise ValueError("the packaged ABI probe requires the kernel's ABI")
    programs = [sdk.identity["native_abi_probe"]]
    reader = sdk.identity.get("native_read_grant")
    if reader is not None:
        programs.append(reader)
    current_reader = sdk is bundle and tuple(map(int, bundle.identity["version"].split("."))) >= (0, 11, 262)
    return verify_sdk_programs(bundle, accel, sdk, programs, check_read_pair=current_reader)


def verify_retained_file_grant(bundle, accel, sdk):
    different_abi = sdk.identity["abi_version"] != bundle.identity["abi_version"]
    evidence = verify_sdk_programs(bundle, accel, sdk, (sdk.identity["native_read_grant"],),
                                   allow_abi_refusal=different_abi)
    return evidence | {"sdk_abi_version": sdk.identity["abi_version"],
                       "sdk_abi_source_sha256": sdk.identity["abi_source_sha256"]}


def verify_retained_wasi_worker(bundle, accel, sdk, *, expect_refusal, result_sha256, imports_sha256=None):
    if sdk.arch != bundle.arch:
        raise ValueError("the retained WASI worker requires the kernel's architecture")
    inspection = None
    import_option = ""
    if imports_sha256 is not None:
        if (expect_refusal or not isinstance(imports_sha256, str) or re.fullmatch(r"[0-9a-f]{64}", imports_sha256) is None
                or not all(supports_wasi_import_approval(release.identity) for release in (sdk, bundle))):
            raise ValueError("the retained WASI worker requires a compatible import approval")
        import_option = f" --wasi-imports-sha256 {imports_sha256}"
    inspect_imports = imports_sha256 is not None and all(
        supports_wasi_import_inspection(release.identity) for release in (sdk, bundle)
    )
    sample = sdk.identity["linear_score"]
    stdin = sample["input"]
    payload, command = command_boot_archive(sdk, sdk.directory / sample["name"], sample["sha256"],
                                            sdk.directory / stdin["name"], stdin["sha256"])
    worker = command["worker_sha256"]
    reads = command["bytes"] + command["input"]["bytes"]
    expected_reads, exit_status = (0, 3) if expect_refusal else (reads, 0)
    with TemporaryDirectory(prefix="clv-retained-wasi-worker-") as temporary:
        directory = Path(temporary)
        kernel = snapshot(bundle.kernel, directory / "kernel.elf", bundle.kernel_sha256)
        archive = directory / "original.cpio"
        archive.write_bytes(payload)
        with closing(QemuShell(arch=bundle.arch, accel=accel, kernel=kernel.path, qemu_args=("-initrd", archive))) as guest:
            boot = guest.read_prompt("retained WASI worker").splitlines()
            banner = f"Clavenar kernel booted (v{bundle.identity['version']})".encode()
            measured = f"User ELF measured program=external sha256={worker}".encode()
            if banner not in boot or measured not in boot:
                raise ValueError("the retained WASI worker's boot measurements differ")
            if inspect_imports:
                inspection = inspect_wasi_imports(guest, command)
                if inspection["imports_sha256"] != imports_sha256:
                    raise ValueError("the retained WASI worker inspected a different import digest")
            require(guest, f"goal create --egress offline --agent-sha256 {worker} --read-under /initrd "
                    f"--read-bytes {reads} --reply-bytes 8", b"goal created")
            require(guest, "goal grant-file --directory /initrd", b"file granted")
            require(guest, f"agent run external --wasm-file {command['name']} --module-sha256 {command['sha256']} "
                    f"--wasi-command --wasi-stdin {command['input']['name']} --stdin-sha256 {stdin['sha256']} "
                    "--wasi-stdout" + import_option, b"agent=0x")
            require(guest, "wait external", f"external exited 0x{exit_status:016x}".encode())
            if imports_sha256 is not None:
                require(guest, "goal audit --wasm", f"expected_imports_sha256={imports_sha256} imports=matched".encode("ascii"))
            output = guest.command("recv external")
            digest = None
            if expect_refusal:
                if b"no message" not in output.splitlines():
                    raise ValueError("the retained WASI worker replied after refusing the ABI")
            else:
                reply = re.search(WASI_REPLY_LINE, output)
                if reply is None:
                    raise ValueError("the retained WASI worker did not produce a typed reply")
                digest = sha256(wasi_console_reply(int(reply["wasi_status"]), reply["wasi_stdout"] or b"")).hexdigest()
                if digest != result_sha256:
                    raise ValueError("the retained WASI worker's result differs from the original sample")
            audit = guest.command("goal audit --reads")
            if re.findall(rb"(?m)^read_bytes=([0-9]+)\r?$", audit) != [str(expected_reads).encode()]:
                raise ValueError("the retained WASI worker's read charges differ from its outcome")
            require(guest, "goal close", b"goal closed")
    receipt = {"worker_sha256": worker, "module_sha256": sample["sha256"], "input_sha256": stdin["sha256"],
               "exit_status": exit_status, "read_bytes": expected_reads, "result_sha256": digest}
    if imports_sha256 is not None:
        receipt["imports_sha256"] = imports_sha256
    if inspection is not None:
        receipt["inspected_imports_sha256"] = inspection["imports_sha256"]
    return receipt


def verify_packaged_publication(bundle, accel, *, sdk=None):
    sdk = bundle if sdk is None else sdk
    if sdk.arch != bundle.arch:
        raise ValueError("the packaged publication programs require the kernel's architecture")
    programs = sdk.identity["publication_programs"]
    with TemporaryDirectory(prefix="clv-publication-") as work:
        directory = Path(work)
        kernel = snapshot(bundle.kernel, directory / "kernel.elf", bundle.kernel_sha256)
        reviewer = PUBLICATION_PROGRAMS["review_publication"]
        stager = PUBLICATION_PROGRAMS["stage_rename"]
        boot_files = []
        for slot, file in ((b"external.elf", reviewer), (b"external2.elf", stager)):
            image = snapshot(sdk.directory / file, directory / file, programs[file], maximum=128 * 1024)
            boot_files.append((slot, image.path.read_bytes()))
        archive = directory / "publication.cpio"
        archive.write_bytes(newc_archive(boot_files))
        verify_external_review(kernel.path, archive, programs[reviewer], programs[stager],
                               arch=bundle.arch, accel=accel, version=bundle.identity["version"])
    return {"architecture": bundle.arch, "accelerator": accel, "kernel_sha256": kernel.digest,
            "manifest_sha256": bundle.identity["manifest_sha256"], "sdk_manifest_sha256": sdk.identity["manifest_sha256"],
            "programs": programs, "sdk_abi_version": sdk.identity["abi_version"]}


def verify_goal_layout_probe(bundle, root):
    image = build_cargo_example(root / "goal-layout-probe", "goal_layout_probe", target=TARGETS[bundle.arch])
    executable = image.read_bytes()
    digest = sha256(executable).hexdigest()
    archive = root / "goal-layout-probe.cpio"
    archive.write_bytes(newc_archive(((b"external.elf", executable),)))
    with bundle.boot(initrd=archive) as guest:
        boot = guest.read_prompt("goal layout capability probe")
        assert f"User ELF measured program=external sha256={digest}".encode() in boot.splitlines()
        guest.command("run external")
        status = guest.command("wait external")
        for code, support in ((0, "available"), (1, "legacy")):
            if f"external exited 0x{code:016x}".encode() in status.splitlines():
                return {"probe_sha256": digest, "support": support}
        raise ValueError(f"{bundle.arch} goal layout capability probe failed: {status!r}")


def verify_upgrade(previous, candidate, revision=None):
    if previous.metadata["git_revision"] == candidate.metadata["git_revision"]:
        raise ValueError("a native upgrade requires distinct release revisions")
    if revision is not None and candidate.metadata["git_revision"] != revision:
        raise ValueError("native upgrade differs from the requested candidate revision")
    old_contract = previous.metadata.get("abi_source_sha256")
    new_contract = candidate.metadata.get("abi_source_sha256")
    same_abi = previous.metadata["abi_version"] == candidate.metadata["abi_version"]
    if same_abi and old_contract is not None and new_contract is not None and old_contract != new_contract:
        raise ValueError("native ABI sources changed without an ABI version change")

    def identity(bundle):
        result = {"architecture": bundle.arch, "revision": bundle.metadata["git_revision"],
                  "core_version": bundle.metadata["kernel_version"], "abi_version": bundle.metadata["abi_version"],
                  "abi_source_sha256": bundle.metadata.get("abi_source_sha256"),
                  "manifest_sha256": bundle.manifest_sha256, "kernel_sha256": bundle.kernel_sha256,
                  "initrd_sha256": bundle.initrd_sha256}
        if bundle.publisher_key_sha256 is not None:
            result["publisher_key_sha256"] = bundle.publisher_key_sha256
        return result

    checks = ["tree", "checkpoint-resume", "checkpoint-cancel"]
    for bundle in (previous, candidate):
        verify_boot(bundle)
    report = {}
    probe = same_abi and "native_abi_probe_sha256" in previous.metadata
    reader = "native_read_grant_sha256" in previous.metadata
    compatible = candidate.metadata.get("compatible_abi_versions", ())
    publication = ("publication_programs" in previous.metadata
                   and (same_abi or previous.metadata["abi_version"] in compatible))
    if previous.arch == candidate.arch and (probe or reader or publication):
        old_sdk = boot_bundle(previous.directory, previous.manifest_sha256)
        new_kernel = boot_bundle(candidate.directory, candidate.manifest_sha256)
        accel = os.getenv("CLV_AMD64_ACCEL", "tcg") if candidate.arch == "amd64" else "tcg"
        if probe:
            retained = verify_packaged_abi_probe(new_kernel, accel, sdk=old_sdk)
            report["retained_sdk_abi_probe"] = retained
            checks.append("retained-sdk-abi")
        elif reader:
            retained = verify_retained_file_grant(new_kernel, accel, old_sdk)
            report["retained_sdk_file_grant"] = retained
        if reader:
            refused = retained["read_grant"].get("abi_version_refused") is True
            checks.append("retained-sdk-abi-refusal" if refused else "retained-sdk-file-grant")
        if publication:
            report["retained_sdk_publication"] = verify_packaged_publication(new_kernel, accel, sdk=old_sdk)
            checks.append("retained-sdk-publication")
    with TemporaryDirectory(prefix="clavenar-upgrade-") as temporary:
        directory = Path(temporary)
        if candidate.metadata.get("goal_create_layouts") == 1:
            report["goal_layout_probe"] = {
                "previous": verify_goal_layout_probe(previous, directory),
                "candidate": verify_goal_layout_probe(candidate, directory),
            }
            checks.append("goal-layout-probe")
        report["compact_tree"] = verify_tree(previous, candidate, directory)
        report["local_checkpoints"] = [
            verify_checkpoint(previous, candidate, directory),
            verify_checkpoint_cancel(previous, candidate, directory),
        ]
        if previous.metadata.get("extended_tree_template"):
            report["extended_tree"] = verify_extended_tree(previous, candidate, directory)
            checks.append("extended-tree")
            report["converted_tree"] = verify_upgraded_tree(previous, candidate, directory)
            checks.append("extended-conversion")
            report["pruned_tree"] = verify_pruned_tree(previous, candidate, directory)
            checks.append("pruned-tree")
            report["reviewed_updates"] = verify_reviewed_tree_updates(previous, candidate, directory)
            checks.append("reviewed-updates")
        if candidate.metadata.get("offline_goal_policy") == 1:
            offline = verify_offline_rollback(previous, candidate, directory)
            report["offline_rollback"] = offline["inspection"]
            report["offline_rollback_evidence"] = offline
            checks.append("offline-rollback")
        report["managed_publication"] = verify_managed_tree(previous, candidate, directory)
        checks.append("managed-publication")
        report["tree_backup"] = verify_managed_tree_backup(previous, candidate, directory)
        checks.append("tree-backup")
        report["checkpoint"] = verify_managed_checkpoint(previous, candidate, directory)
        checks.append("managed-checkpoint")
        report["interrupted"] = verify_interrupted_checkpoint(previous, candidate, directory)
        checks.append("interrupted-checkpoint")
    return {**report, "previous": identity(previous), "candidate": identity(candidate), "checks": checks,
            "amd64_accelerator": os.getenv("CLV_AMD64_ACCEL", "tcg")}


def verify_pair(first, second, revision=None):
    if {first.arch, second.arch} != {"rv64", "amd64"}:
        raise ValueError("the pair requires one RV64 bundle and one AMD64 bundle")
    for field in ("git_revision", "kernel_version", "abi_version"):
        if first.metadata[field] != second.metadata[field]:
            raise ValueError(f"release pair differs in {field}")
    for field in ("wasm_fixture", "wasi_stdout_fixture", "wasi_stream_fixture", "wasi_command_fixture", "wasi_stream_input"):
        key = f"{field}_sha256"
        if first.metadata[key] != second.metadata[key]:
            raise ValueError(f"portable release bytes differ for {field}")
    if "local_rank_model" in first.metadata or "local_rank_model" in second.metadata:
        if first.metadata.get("local_rank_model_sha256") != second.metadata.get("local_rank_model_sha256"):
            raise ValueError("the packaged local model differs across architectures")
    for field in ("text_bytes_module_sha256", "text_words_module_sha256"):
        if first.metadata.get(field) != second.metadata.get(field):
            raise ValueError(f"portable release bytes differ for {field}")
    if first.metadata.get("extended_tree_template") != second.metadata.get("extended_tree_template"):
        raise ValueError("the extended tree template is missing from one native release")
    restore_files = first.metadata.get("hex_file_grants") is True
    if restore_files != (second.metadata.get("hex_file_grants") is True):
        raise ValueError("the hexadecimal file grants differ across architectures")
    if first.metadata.get("relative_file_creation") != second.metadata.get("relative_file_creation"):
        raise ValueError("the relative file creation grants differ across architectures")
    if first.metadata["portable_worker_sha256"] == second.metadata["portable_worker_sha256"]:
        raise ValueError("the native worker measurements unexpectedly match across architectures")
    if revision is not None and first.metadata["git_revision"] != revision:
        raise ValueError("release pair differs from the requested revision")
    directions = []
    for source, target in ((first, second), (second, first)):
        verify_boot(source)
        with TemporaryDirectory(prefix="clavenar-paired-") as directory:
            publication = verify_managed_tree(source, target, Path(directory))
            backup = verify_managed_tree_backup(source, target, Path(directory))
            checkpoint = verify_managed_checkpoint(source, target, Path(directory))
            interrupted = verify_interrupted_checkpoint(source, target, Path(directory))
            verify_executable_pin(source, target, Path(directory))
            verify_checkpoint_cancel(source, target, Path(directory))
            verify_checkpoint(source, target, Path(directory))
            verify_pruned_tree(source, target, Path(directory))
            updates = verify_reviewed_tree_updates(source, target, Path(directory))
            verify_upgraded_tree(source, target, Path(directory))
            verify_extended_tree(source, target, Path(directory))
            verify_tree(source, target, Path(directory))
            direction = {"source": source.arch, "target": target.arch, "backup": backup,
                         "checkpoint": checkpoint, "interrupted": interrupted, "publication_policy": publication}
            if all(supports_confidential_goals(bundle.metadata) for bundle in (source, target)):
                protected = Path(directory) / "classified-checkpoint"
                protected.mkdir()
                direction["confidential_checkpoint"] = verify_managed_checkpoint(
                    source, target, protected, confidential=True,
                    page_limits=qualified_checkpoint_page_limits(first.metadata["kernel_version"]),
                )
            if updates is not None:
                direction["reviewed_updates"] = updates
            if restore_files:
                direction["nested_file_restore"] = verify_nested_file_restore(source, target, Path(directory))
            directions.append(direction)
    result = {"revision": first.metadata["git_revision"], "core_version": first.metadata["kernel_version"],
              "amd64_accelerator": os.getenv("CLV_AMD64_ACCEL", "tcg"), "directions": directions,
              "manifests": {bundle.arch: bundle.manifest_sha256 for bundle in (first, second)}}
    publisher_keys = {bundle.arch: bundle.publisher_key_sha256 for bundle in (first, second)
                      if bundle.publisher_key_sha256 is not None}
    if publisher_keys:
        result["publisher_keys"] = publisher_keys
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    parser.add_argument("--first-sha256", help="pin the first release checksum manifest")
    parser.add_argument("--second-sha256", help="pin the second release checksum manifest")
    parser.add_argument("--first-publisher-key", type=Path, help="verify the first release's publisher")
    parser.add_argument("--second-publisher-key", type=Path, help="verify the second release's publisher")
    parser.add_argument("--revision", help="expected full source revision of the pair or upgrade candidate")
    parser.add_argument("--upgrade", action="store_true", help="verify the first release as the previous native version")
    parser.add_argument("--json", action="store_true", help="print the measured native recovery evidence")
    args = parser.parse_args()
    if args.upgrade and (args.first_sha256 is None or args.second_sha256 is None):
        parser.error("native upgrade verification requires both release pins")
    try:
        first_key = load_publisher_key(args.first_publisher_key) if args.first_publisher_key is not None else None
        second_key = load_publisher_key(args.second_publisher_key) if args.second_publisher_key is not None else None
        first = release(args.first.resolve(), args.first_sha256, publisher_key=first_key)
        second = release(args.second.resolve(), args.second_sha256, publisher_key=second_key)
        if args.upgrade:
            report = verify_upgrade(first, second, args.revision)
        else:
            report = verify_pair(first, second, args.revision)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    if args.json:
        print(json.dumps(report, sort_keys=True))
    elif args.upgrade:
        print("Verified native upgrade to", report["candidate"]["core_version"])
    else:
        print("Verified both native releases at", report["revision"])
