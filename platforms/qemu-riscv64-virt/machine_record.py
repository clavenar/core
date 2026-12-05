"""Durable owner-side state for one leased Goal Machine."""

from contextlib import contextmanager
from fcntl import LOCK_EX, LOCK_NB, flock
import json
import os
from pathlib import Path
from shutil import rmtree
import socket
import sqlite3
import stat
from tempfile import TemporaryDirectory
from time import monotonic, monotonic_ns, sleep, time_ns
from uuid import uuid4

from machine_account import accounting
from machine_resources import recover_group


SECRET_MACHINE_FIELDS = {
    "schema", "machine_id", "architecture", "accelerator", "lease_ms", "created_unix_ns",
    "state", "classification", "exit_status", "finished_unix_ns", "lease_elapsed_ns",
    "transport", "readiness", "board", "vmm", "kernel_sha256", "qemu_sha256", "qemu_cpu",
    "firecracker_sha256", "opensbi_sha256", "derived_initrd_storage", "cgroup", "resource_usage",
    "broker_session",
}
SECRET_GOAL_FIELDS = {"state", "definition", "classification", "egress_policy", "input_classification", "input_format", "failure"}


class MachineRecord:
    def __init__(self, directory, architecture, accelerator, lease_ms, *, secret=False):
        self.started_ns = monotonic_ns()
        self.secret = secret
        self.directory = Path(directory).absolute()
        self.directory.mkdir(mode=0o700)
        self.lock = (self.directory / "lease.lock").open("xb")
        flock(self.lock, LOCK_EX)
        self.data = {
            "schema": 1, "machine_id": uuid4().hex, "architecture": architecture,
            "accelerator": accelerator, "lease_ms": lease_ms, "created_unix_ns": time_ns(),
        }
        if secret:
            self.data["classification"] = "secret"
        self.update("starting")
        sync_directory(self.directory.parent)

    def close(self):
        self.lock.close()

    def update(self, state, **values):
        data = {**self.data, **values, "state": state}
        persisted = data
        if self.secret:
            # The live supervisor checks the private digests. The saved
            # lifecycle record supports cancellation and cgroup recovery.
            persisted = {field: value for field, value in data.items() if field in SECRET_MACHINE_FIELDS}
            if "goal" in data:
                persisted["goal"] = {field: value for field, value in data["goal"].items() if field in SECRET_GOAL_FIELDS}
            if "release" in data:
                persisted["release"] = {field: data["release"][field] for field in ("manifest_sha256", "version", "revision")}
        # Runtime cleanup depends on the state that reached disk.
        write_state(self.directory, persisted)
        self.data = data

    def finish(self, state, code):
        self.update(state, exit_status=code, finished_unix_ns=time_ns(),
                    lease_elapsed_ns=monotonic_ns() - self.started_ns)


ACTIVE = {"starting", "booting", "running"}


def sync_directory(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def retain_read_only(path, destination):
    with path.open("rb") as source:
        os.fchmod(source.fileno(), 0o400)
        os.fsync(source.fileno())
    os.link(path, destination)
    try:
        sync_directory(destination.parent)
    except OSError:
        destination.unlink()
        raise


def write_state(directory, data):
    temporary = directory / ".machine.json.tmp"
    with temporary.open("w") as out:
        json.dump(data, out, sort_keys=True)
        out.write("\n")
        out.flush()
        os.fsync(out.fileno())
    temporary.replace(directory / "machine.json")
    sync_directory(directory)


def load_state(directory):
    data = json.loads((directory / "machine.json").read_bytes())
    if not isinstance(data, dict) or data.get("schema") != 1 or not isinstance(data.get("state"), str):
        raise ValueError("unrecognized machine record")
    return data


def clear_runtime(directory, *, interrupted):
    path = directory / "runtime"
    if path.is_dir() and not path.is_symlink():
        if interrupted:
            # Only retract a publication linked from this runtime directory.
            for name, staged_name in (("candidate.bin", "candidate.data"), ("checkpoint.img", "checkpoint.img"),
                                      ("tree.img", "scratch-tree.img")):
                partial, staged = directory / name, path / staged_name
                if partial.exists() and staged.exists() and partial.samefile(staged):
                    partial.unlink()
        rmtree(path)
    control = directory / "control.sock"
    if control.exists() and stat.S_ISSOCK(control.lstat().st_mode):
        control.unlink()


def read_status(directory):
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("expected a private, owner-controlled machine directory")
    data = load_state(directory)
    lock = directory / "lease.lock"
    leftovers = (directory / "runtime").exists() or (directory / "control.sock").exists()
    active_group = data.get("cgroup", {}).get("state") in ("allocating", "active")
    if not lock.exists() or (data["state"] not in ACTIVE and not leftovers and not active_group):
        return data
    with lock.open("rb") as owner:
        try:
            flock(owner, LOCK_EX | LOCK_NB)
        except BlockingIOError:
            return data
        # The owner may have completed between the initial read and the lock.
        data = load_state(directory)
        if recover_group(data):
            write_state(directory, data)
        interrupted = data["state"] in ACTIVE
        clear_runtime(directory, interrupted=interrupted)
        if interrupted:
            journal = Path(data.get("journal_path", directory / "broker.sqlite3"))
            if journal.is_file() or data.get("broker_session") is not None:
                try:
                    usage = accounting(journal, data["machine_id"], data.get("broker_session"), data.get("journal_id"))
                    data.update(broker_session=usage["broker_session"], accounting=usage)
                except (OSError, sqlite3.Error, ValueError):
                    data["accounting"] = {"state": "unconfirmed"}
            if data.get("checkpoint", {}).get("state") == "scratch":
                data["checkpoint"]["state"] = "discarded"
            if "goal" in data:
                data["goal"]["state"] = "interrupted"
            data.update(state="interrupted", exit_status=None, reconciled_unix_ns=time_ns())
            write_state(directory, data)
        return data


@contextmanager
def runtime_directory(record):
    if record is None:
        with TemporaryDirectory(prefix="clavenar-machine-") as directory:
            yield directory
        return
    runtime = record.directory / "runtime"
    runtime.mkdir(mode=0o700)
    try:
        yield str(runtime)
    finally:
        clear_runtime(record.directory, interrupted=record.data["state"] in ACTIVE)


@contextmanager
def control_socket_path(directory):
    # Keep the socket in the owner's directory while fitting its address in sockaddr_un.
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        yield Path(f"/proc/self/fd/{fd}/control.sock")
    finally:
        os.close(fd)


@contextmanager
def control_endpoint(record):
    if record is None:
        yield None
        return
    with control_socket_path(record.directory) as path, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as control:
        control.bind(str(path))
        try:
            path.chmod(0o600)
            yield control
        finally:
            path.unlink(missing_ok=True)


def cancellation_requested(control, record):
    if control is None:
        return False
    try:
        data = control.recv(128, socket.MSG_DONTWAIT)
    except BlockingIOError:
        return False
    return data == f"cancel {record.data['machine_id']}".encode("ascii")


def cancel_machine(directory):
    deadline = monotonic() + 5
    with control_socket_path(directory) as path, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as client:
        client.setblocking(False)
        while True:
            state = read_status(directory)
            if state["state"] not in ACTIVE:
                return state
            if monotonic() >= deadline:
                raise RuntimeError("machine owner did not confirm cancellation")
            try:
                client.sendto(f"cancel {state['machine_id']}".encode("ascii"), str(path))
            except (FileNotFoundError, ConnectionRefusedError, BlockingIOError):
                pass
            sleep(0.05)
