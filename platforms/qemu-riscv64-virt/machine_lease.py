"""Supervise a native guest and its service broker under a host wall-clock lease."""

import ctypes
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import socket
import sqlite3
from signal import SIGHUP, SIGINT, SIGKILL, SIGTERM, signal
from subprocess import PIPE, Popen, TimeoutExpired
import time

from boot_images import BootFile, sealed_boot_file, snapshot
from machine_account import accounting
from machine_checkpoint import (
    MODEL_TOKEN_BUDGET_EXHAUSTED, checkpoint_image, confirm_native_checkpoint,
    confirm_native_checkpoint_inspection, confirm_pending_native_checkpoint,
    confirm_terminal, retain_pause,
)
from machine_artifact import (
    EMPTY_TREE, capture_model_publication, inspect_scratch, observe_tree_attempt, retain_tree, review_deadline, tree_image,
)
from machine_goal import NATIVE_CHECKPOINT_GOAL
from machine_record import cancellation_requested, control_endpoint, runtime_directory, retain_read_only
from machine_resources import Limits, counters, cpu_exhausted, drain, worker_group
from machine_tree_backup import retain_observed_tree
from unleashed_sd import SD_BYTES, SD_PRIVATE_COPY, confirm_tree_write, derived_tree_firmware, replace_writable_tree


def lease_clock():
    # A Linux machine lease includes time spent in system suspend.
    if hasattr(time, "CLOCK_BOOTTIME"):
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    return time.monotonic()


def owned_command(command, *, cgroup_fd=None):
    if sys.platform != "linux":
        return command
    return [sys.executable, "-B", __file__, str(os.getpid()), str(-1 if cgroup_fd is None else cgroup_fd), *command]


def prctl(option, value):
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(option, value, 0, 0, 0) < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def exec_child(parent, cgroup_fd, command):
    # Arm parent death first, then detect an owner that died before prctl.
    prctl(1, SIGKILL)  # PR_SET_PDEATHSIG
    if os.getppid() != parent:
        return 125
    if cgroup_fd >= 0:
        with os.fdopen(cgroup_fd, "wb", buffering=0) as procs:
            procs.write(b"0")  # Move this process before it opens any guest or provider inputs.
    os.execvp(command[0], command)


def notify_ready(identity, session, journal=None, *, readiness="service-handshake", qemu_cpu=None):
    value = os.environ.pop("CLV_MACHINE_EVENT_FD", None)
    if value is None:
        return
    with socket.socket(fileno=int(value)) as events:
        receipt = {"kernel_sha256": identity.kernel_sha256, "initrd_sha256": identity.initrd_sha256,
                   "broker_session": session, "readiness": readiness}
        if identity.firmware is not None:
            receipt["firmware"] = identity.firmware
        if identity.board is not None:
            receipt["board"] = identity.board
        if identity.qemu_sha256 is not None:
            receipt["qemu_sha256"] = identity.qemu_sha256
        if identity.firecracker_sha256 is not None:
            receipt["firecracker_sha256"] = identity.firecracker_sha256
        if qemu_cpu is not None:
            receipt["qemu_cpu"] = qemu_cpu
        if identity.opensbi_sha256 is not None:
            receipt["opensbi_sha256"] = identity.opensbi_sha256
        if session is not None and journal is not None:
            info = journal.stat()
            receipt["journal_id"] = [info.st_dev, info.st_ino]
        events.send(json.dumps(receipt).encode("ascii"))


def receive_secret_initrd_digest():
    descriptor = int(os.getenv("CLV_MACHINE_EVENT_FD", "-1"))
    with socket.socket(fileno=os.dup(descriptor)) as events:
        try:
            digest = events.recv(65, socket.MSG_DONTWAIT)
        except BlockingIOError as error:
            raise ValueError("the supervisor did not supply a Secret initrd digest") from error
    if len(digest) != 64:
        raise ValueError("the supervisor must supply one Secret initrd digest")
    return digest.decode("ascii")


def record_readiness(events, record):
    if record is None or record.data["state"] not in ("booting", "running") or "kernel_sha256" in record.data:
        return
    try:
        message = events.recv(1024, socket.MSG_DONTWAIT)
    except BlockingIOError:
        return
    if message:
        receipt = json.loads(message)
        if receipt.get("board") != record.data.get("board"):
            raise ValueError("the VM board differs from the admitted platform")
        if record.data.get("qemu_request_sha256") != receipt.get("qemu_sha256"):
            raise ValueError("the VM executable differs from the admitted QEMU pin")
        if record.data.get("firecracker_request_sha256") != receipt.get("firecracker_sha256"):
            raise ValueError("the VM executable differs from the admitted Firecracker pin")
        cpu = receipt.get("qemu_cpu", {})
        cpu_pin = record.data.get("qemu_cpu_request_sha256")
        vector_bits = record.data.get("rv64_vector_bits")
        if (cpu_pin is not None or vector_bits is None) and cpu_pin != cpu.get("sha256"):
            raise ValueError("the VM CPU configuration differs from the admitted QEMU pin")
        if vector_bits != cpu.get("rv64_vector_bits"):
            raise ValueError("the VM CPU differs from the admitted RV64 vector width")
        if record.data.get("opensbi_request_sha256") != receipt.get("opensbi_sha256"):
            raise ValueError("the supervisor firmware differs from the admitted OpenSBI pin")
        if "derived_initrd_sha256" in record.data and record.data["derived_initrd_sha256"] != receipt.get("initrd_sha256"):
            raise ValueError("the VM initrd differs from the approved command archive")
        required = record.data.get("firmware_request")
        if required is not None:
            measured = receipt.get("firmware", {})
            if any(measured.get(key) != value for key, value in required.items()):
                raise ValueError("the VM firmware differs from the admitted boot inputs")
        # A standalone guest can print its boot prompt before its parent is scheduled to report the VMM.
        if record.data.get("readiness") == "guest-shell":
            receipt["readiness"] = "guest-shell"
        record.update("running", **receipt)


def supervise(command, milliseconds, record=None, *, scratch=False, artifact_path=None, goal=None, journal=None,
              cgroup_parent=None, limits=Limits(), base=None, review_ms=None, checkpoint=None,
              retain_checkpoint=False, keep_tree=False, tree_read_only=False, tree_review_ms=None, initrd=None,
              sd_boot=None):
    deadline = lease_clock() + milliseconds / 1000
    stopped = None

    def cancel(signum, _frame):
        nonlocal stopped
        stopped = signum

    # The supervisor is a dedicated process. Reap an orphaned VMM in its
    # private process group even when the broker cannot run its cleanup.
    if sys.platform == "linux":
        prctl(36, 1)  # PR_SET_CHILD_SUBREAPER
    handlers = {sig: signal(sig, cancel) for sig in (SIGHUP, SIGINT, SIGTERM)}
    try:
        # The supervisor owns temporary boot inputs and sockets even if the
        # broker is stopped in the middle of a host request.
        owner_events, worker_events = socket.socketpair(type=socket.SOCK_DGRAM)
        with (owner_events, worker_events, control_endpoint(record) as control,
              runtime_directory(record) as directory, worker_group(cgroup_parent, record, limits) as domain,
              ExitStack() as boot_inputs):
            cgroup_fd = domain.procs_fd if domain else None
            env = {**os.environ, "TMPDIR": directory, "CLV_LEASED_WORKER": "1"}
            env.pop("CLV_LEASED_SD_TREE_SHA256", None)
            env.pop("CLV_LEASED_SD_TREE_READ_ONLY", None)
            env.pop("CLV_LEASED_SECRET_INITRD", None)
            if initrd is not None:
                secret = goal is not None and goal.receipt.get("classification") == "secret"
                if secret:
                    archive = boot_inputs.enter_context(sealed_boot_file(initrd))
                    env["CLV_LEASED_SECRET_INITRD"] = "1"
                else:
                    path = Path(directory) / "command.cpio"
                    path.write_bytes(initrd)
                    archive = BootFile(path, sha256(initrd).hexdigest())
                if record:
                    record.update(record.data["state"], derived_initrd_sha256=archive.digest,
                                  **({"derived_initrd_storage": "sealed-memory"} if secret else {}))
                command = [*command, "--initrd", archive.path]
                if secret:
                    # Queue the approval before starting the worker. The same
                    # private socket carries its boot measurement back.
                    owner_events.send(archive.digest.encode("ascii"))
                else:
                    command.extend(("--initrd-sha256", archive.digest))
            sd_copy = sd_media = None
            if sd_boot is not None:
                source, sd_media = sd_boot
                sd_copy = snapshot(source, Path(directory) / SD_PRIVATE_COPY, sd_media["sha256"], maximum=SD_BYTES)
                sd_copy.path.chmod(0o600)
                if (scratch and "writable_tree" in sd_media
                        and (tree_read_only or base.digest != sd_media["writable_tree"]["sha256"])):
                    digest = replace_writable_tree(sd_copy.path, base.image, sd_media, read_only=tree_read_only)
                    sd_copy = BootFile(sd_copy.path, digest)
                    env["CLV_LEASED_SD_TREE_SHA256"] = base.digest
                    if tree_read_only:
                        env["CLV_LEASED_SD_TREE_READ_ONLY"] = "1"
                    if record:
                        firmware = derived_tree_firmware(record.data["firmware_request"], sd_copy.digest, base.digest,
                                                         read_only=tree_read_only)
                        record.update(record.data["state"], firmware_request=firmware)
                if goal and sd_media.get("scratch"):
                    goal.sd_scratch = sd_copy
            sd_tree = scratch and sd_media is not None and "writable_tree" in sd_media
            if checkpoint is not None:
                checkpoint_disk = Path(directory) / "checkpoint.img"
                if record:
                    scratch_state = {"state": "scratch"}
                    if goal and goal.receipt["definition"] == NATIVE_CHECKPOINT_GOAL:
                        scratch_state["phase"] = "native-unconfirmed"
                    record.update(record.data["state"], checkpoint=scratch_state)
                checkpoint_disk.write_bytes(checkpoint)
                command = [*command, "--checkpoint-disk", checkpoint_disk]
            if scratch:
                disk = Path(directory) / "scratch-tree.img"
                if not sd_tree:
                    disk.write_bytes(base.image if base else EMPTY_TREE)
                    command = [*command, "--durable-disk", disk]
                if base and record:
                    record.update(record.data["state"], scratch_base={"sha256": base.digest,
                                                                      "generation": base.generation})
            descriptors = (worker_events.fileno(),) if record else ()
            if record:
                env["CLV_MACHINE_EVENT_FD"] = str(worker_events.fileno())
                env["CLV_MACHINE_OWNER_ID"] = record.data["machine_id"]
            if cgroup_fd is not None:
                descriptors += (cgroup_fd,)
            streams = {"stdin": PIPE, "stdout": PIPE} if goal else {}
            with Popen(owned_command(command, cgroup_fd=cgroup_fd), start_new_session=True, env=env,
                       pass_fds=descriptors, **streams) as worker:
                worker_events.close()
                try:
                    if record:
                        record.update("booting", **({"goal": goal.receipt} if goal else {}))
                    while stopped is None:
                        if cancellation_requested(control, record):
                            stopped = SIGTERM
                            continue
                        if domain and cpu_exhausted(domain.path, limits.cpu_ms):
                            code, result = 124, "cpu-exhausted"
                            break
                        record_readiness(owner_events, record)
                        remaining = deadline - lease_clock()
                        if remaining <= 0:
                            code, result = 124, "expired"
                            break
                        if limits.cpu_ms is not None:
                            # Linux reports cumulative CPU usage for all threads in this domain.
                            remaining = min(remaining, 0.01)
                        boot_inputs_ready = (record is None or all(
                            requested not in record.data or measured in record.data
                            for requested, measured in (("firmware_request", "firmware"), ("qemu_request_sha256", "qemu_sha256"),
                                                        ("firecracker_request_sha256", "firecracker_sha256"),
                                                        ("qemu_cpu_request_sha256", "qemu_cpu"),
                                                        ("rv64_vector_bits", "qemu_cpu"),
                                                        ("opensbi_request_sha256", "opensbi_sha256"),
                                                        ("derived_initrd_sha256", "initrd_sha256"))
                        ))
                        if goal and goal.receipt["state"] == "running" and boot_inputs_ready:
                            try:
                                previous = goal.index
                                previous_attempt = goal.publication_attempt
                                goal.advance(worker, min(remaining, 0.05))
                                if record and scratch and previous_attempt is None and goal.publication_attempt is not None:
                                    storage = {"state": "unconfirmed", "attempt": goal.publication_attempt}
                                    values = {"goal": goal.receipt, "storage": storage}
                                    if artifact_path:
                                        values["artifact"] = {"state": "unavailable", "guest_path": artifact_path}
                                    record.update(record.data["state"], **values)
                                elif record and previous != goal.index:
                                    if previous == 0 and record.data.get("transport") in ("standalone", "native-network"):
                                        record_readiness(owner_events, record)
                                        record.update("running", readiness="guest-shell", goal=goal.receipt)
                                    else:
                                        record.update(record.data["state"], goal=goal.receipt)
                                if goal.receipt["state"] == "completed":
                                    if record and record.data.get("vmm") == "firecracker":
                                        # The guest has confirmed its output. Reap the offline VM
                                        # before reading the private journal or exporting the reply.
                                        code, result = 0, "finished"
                                        break
                                    worker.stdin.write(b"\x01x")
                                    worker.stdin.flush()
                            except (OSError, ValueError):
                                code, result = 1, "failed"
                                break
                            continue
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
                    record_readiness(owner_events, record)
                    if sys.platform == "linux":
                        while True:
                            try:
                                os.waitpid(-worker.pid, 0)
                            except ChildProcessError:
                                break
            # Detached descendants share the worker domain. Stop them before
            # consuming either the broker ledger or the guest publication.
            if domain:
                drain(domain.path)
                if result in ("finished", "failed") and counters(domain.path / "memory.events")["oom_kill"]:
                    code, result = 137, "memory-exhausted"
                if result == "failed" and counters(domain.path / "pids.events")["max"]:
                    code, result = 1, "task-limit"
                if result == "finished" and cpu_exhausted(domain.path, limits.cpu_ms):
                    code, result = 124, "cpu-exhausted"
            if record and goal and result == "finished":
                expected = ("service-handshake" if record.data.get("transport") == "mediated" else "guest-shell")
                if not record.data.get("kernel_sha256") or record.data.get("readiness") != expected:
                    code, result = 1, "failed"
            if record and journal and record.data.get("broker_session"):
                try:
                    record.data["accounting"] = accounting(journal, record.data["machine_id"],
                                                           record.data["broker_session"], record.data.get("journal_id"))
                except (OSError, sqlite3.Error, ValueError):
                    record.data["accounting"] = {"state": "unconfirmed"}
                    if result == "finished":
                        code, result = 1, "failed"
            if checkpoint is not None and record:
                disposition = {"state": "discarded"}
                if record.data["checkpoint"].get("phase") == "native-unconfirmed":
                    disposition.update(phase="native-unconfirmed")
                if result == "finished" and goal and goal.receipt["definition"] == NATIVE_CHECKPOINT_GOAL:
                    try:
                        evidence = confirm_native_checkpoint(checkpoint_disk, goal.receipt)
                        if retain_checkpoint:
                            retain_read_only(checkpoint_disk, record.directory / "checkpoint.img")
                        disposition = {"state": "retained-native" if retain_checkpoint else "discarded", **evidence}
                    except (OSError, ValueError):
                        code, result = 1, "failed"
                elif result == "failed" and goal and goal.receipt.get("failure") == MODEL_TOKEN_BUDGET_EXHAUSTED:
                    try:
                        if checkpoint_image(checkpoint_disk) == checkpoint:
                            disposition.update(phase="not-dispatched")
                    except (OSError, ValueError):
                        # Keep the unconfirmed disposition when the scratch journal cannot be checked.
                        pass
                elif (result == "expired" and retain_checkpoint and goal
                      and goal.receipt["definition"] == NATIVE_CHECKPOINT_GOAL
                      and "child_id" in goal.receipt):
                    try:
                        evidence = confirm_pending_native_checkpoint(checkpoint_disk, goal.receipt)
                        retain_read_only(checkpoint_disk, record.directory / "checkpoint.img")
                        disposition = {"state": "retained-native", **evidence}
                    except (OSError, ValueError):
                        # The lease already expired. Preserve the unconfirmed disposition.
                        pass
                elif result == "finished" and goal and goal.inspects_native_checkpoint:
                    try:
                        if checkpoint_image(checkpoint_disk) != checkpoint:
                            raise ValueError("read-only native checkpoint changed")
                        confirm_native_checkpoint_inspection(goal.receipt, record.data["checkpoint_source"])
                        disposition = {"state": "discarded", "phase": "read-only-inspection"}
                    except (OSError, ValueError):
                        code, result = 1, "failed"
                elif retain_checkpoint and result == "finished":
                    try:
                        disposition = retain_pause(
                            checkpoint_disk, record.directory, classification=goal.receipt.get("classification"),
                            writable_page_limit=goal.receipt.get("writable_page_limit"),
                        )
                    except (OSError, ValueError):
                        code, result = 1, "failed"
                elif result == "finished" and goal and goal.receipt["definition"] in ("resume-search", "cancel-search"):
                    phase = "completed" if goal.receipt["definition"] == "resume-search" else "cancelled"
                    try:
                        disposition, completion = confirm_terminal(checkpoint_image(checkpoint_disk), checkpoint, phase)
                        record.data["checkpoint_completion"] = completion
                    except (OSError, ValueError):
                        code, result = 1, "failed"
                record.data["checkpoint"] = disposition
            if scratch and record:
                artifact = None
                model_publication = None
                storage = {"state": "discarded"}
                if result != "finished" and goal and goal.publication_attempt is not None:
                    storage = {"state": "unconfirmed", "attempt": goal.publication_attempt}
                    if base and base.generation and goal.expected_tree_files is not None and not sd_tree:
                        try:
                            image = tree_image(disk)
                            attempt = goal.publication_attempt
                            observed = observe_tree_attempt(image, base, attempt, goal.expected_tree_files)
                            storage["observed_tree"] = observed
                            if result == "failed" and keep_tree and observed["generation"] == attempt["generation"]:
                                storage["recovery_backup"] = retain_observed_tree(
                                    image, base, attempt, observed, record.data["machine_id"],
                                    record.directory / "recovery-tree.json",
                                )
                        except (OSError, ValueError):
                            # The attempted receipt remains available when the bytes cannot be verified.
                            pass
                if result == "finished":
                    try:
                        if sd_tree:
                            contents = confirm_tree_write(sd_copy.path, sd_copy.digest, base.image,
                                                          scratch=sd_media.get("scratch", False))
                            disk.write_bytes(contents)
                        if (goal and goal.receipt["definition"] in ("rename-input", "replace-input", "delete-input")
                                and goal.receipt.get("apply_model_action") == "search"):
                            model_publication = capture_model_publication(
                                tree_image(disk), checkpoint_image(checkpoint_disk), record.data, goal.receipt,
                            )
                        base_revision = goal.receipt.get("base_revision") if goal else None
                        storage, artifact = inspect_scratch(disk, record.directory, artifact_path,
                                                            goal.output_sha256 if goal else None, base,
                                                            goal.receipt.get("batch_sha256") if goal else None,
                                                            expected_files=goal.expected_tree_files if goal else None,
                                                            expected_revision=None if base_revision is None else base_revision + 1)
                        if sd_tree:
                            storage["medium"] = "unleashed-sd"
                        elif record.data.get("board") == "microvm" or record.data.get("vmm") == "firecracker":
                            storage["medium"] = "virtio-mmio"
                    except (OSError, ValueError) as error:
                        if not sd_tree and isinstance(error, OSError):
                            raise
                        storage = {"state": "unconfirmed"}
                        if sd_tree:
                            code, result = 1, "failed"
                            if goal:
                                goal.receipt["failure"] = "sd-tree-media-mismatch"
                    if artifact_path and artifact is None:
                        code, result = 1, "failed"
                if tree_read_only and result == "finished" and storage["state"] != "unchanged":
                    storage = {"state": "unconfirmed"}
                    code, result = 1, "failed"
                if keep_tree and result == "finished":
                    try:
                        record.data["tree"] = retain_tree(disk, record.directory, storage, tree_review_ms)
                    except (OSError, ValueError):
                        code, result = 1, "failed"
                record.data["storage"] = storage
                if result == "finished" and model_publication is not None:
                    record.data["model_publication"] = model_publication
                if artifact and review_ms is not None:
                    artifact.update(review_deadline(review_ms))
                if artifact_path:
                    record.data["artifact"] = artifact or {"state": "unavailable", "guest_path": artifact_path}
            if goal and record:
                sd_tree = goal.receipt.get("sd_tree")
                if (not scratch and result == "finished" and goal.receipt["definition"] == "inspect-tree"
                        and sd_tree is not None and sd_tree.get("sha256") == goal.receipt.get("tree_sha256")):
                    record.data["storage"] = {"state": "unchanged", **sd_tree}
                if result != "finished":
                    goal.receipt["state"] = result
                record.data["goal"] = goal.receipt
            if record and (scratch or checkpoint is not None):
                # Commit the disposition while the scratch inode still identifies
                # any interrupted candidate. The owner lock covers cleanup.
                record.finish(result, code)
        if record and not scratch and checkpoint is None:
            record.finish(result, code)
        return code
    except (OSError, ValueError):
        if record:
            record.finish("failed", 1)
        raise
    finally:
        for sig, previous in handlers.items():
            signal(sig, previous)


if __name__ == "__main__":
    raise SystemExit(exec_child(int(sys.argv[1]), int(sys.argv[2]), sys.argv[3:]))
