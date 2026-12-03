"""Place each bounded worker in its own delegated Linux cgroup v2 domain."""

from contextlib import contextmanager
import ctypes
import os
from time import monotonic, sleep
from pathlib import Path
from typing import NamedTuple
from uuid import uuid4

CGROUP2_SUPER_MAGIC = 0x63677270


class WorkerDomain(NamedTuple):
    path: Path
    procs_fd: int


class Limits(NamedTuple):
    tasks: int = 64
    memory_mib: int = 512
    cpu_percent: int = 100
    cpu_ms: int | None = None


def configured_limits(limits):
    configured = {"pids_max": limits.tasks, "memory_bytes": limits.memory_mib * 1024**2, "swap_bytes": 0,
                  "cpu_percent": limits.cpu_percent}
    if limits.cpu_ms is not None:
        configured["cpu_ms"] = limits.cpu_ms
    return configured


def check_cgroup_parent(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        # f_type is the leading native long in Linux struct statfs.
        info = ctypes.create_string_buffer(256)
        if ctypes.CDLL(None, use_errno=True).fstatfs(fd, info) != 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
        if ctypes.c_long.from_buffer(info).value != CGROUP2_SUPER_MAGIC:
            raise ValueError("the delegated parent must be on a Linux cgroup v2 filesystem")
    finally:
        os.close(fd)


def systemd_parent():
    membership = Path("/proc/self/cgroup").read_text().splitlines()
    relative = next((line[3:] for line in membership if line.startswith("0::/")), None)
    if relative is None or ".." in Path(relative).parts:
        raise ValueError("the current service has no unified cgroup membership")
    current = Path("/sys/fs/cgroup") / relative.lstrip("/")
    parent = current.parent
    if (current.name != "manager" or not parent.name.endswith(".service")
            or parent.stat().st_uid != os.geteuid() or (parent / "cgroup.procs").read_text().strip()):
        raise ValueError("use a delegated service with DelegateSubgroup=manager")
    check_cgroup_parent(parent)
    with (parent / "cgroup.subtree_control").open("w") as subtree:
        subtree.write("+cpu +memory +pids")
    return parent


def counters(path):
    return {key: int(value) for key, value in (line.split() for line in path.read_text().splitlines())}


def cpu_exhausted(group, limit_ms):
    return limit_ms is not None and counters(group / "cpu.stat")["usage_usec"] >= limit_ms * 1000


def final_usage(group):
    cpu = counters(group / "cpu.stat")
    memory = counters(group / "memory.events")
    tasks = counters(group / "pids.events")
    usage = {"cpu_usec": cpu["usage_usec"], "throttled_usec": cpu.get("throttled_usec", 0),
             "memory_limit_events": memory["max"], "oom_kills": memory["oom_kill"],
             "task_limit_events": tasks["max"]}
    for name in ("memory", "pids"):
        peak = group / (name + ".peak")
        if peak.exists():
            usage["peak_memory_bytes" if name == "memory" else "peak_tasks"] = int(peak.read_text())
    return usage


def drain(group):
    if counters(group / "cgroup.events")["populated"] == 0:
        return
    (group / "cgroup.kill").write_text("1")
    deadline = monotonic() + 3
    while counters(group / "cgroup.events")["populated"]:
        if monotonic() >= deadline:
            raise OSError("the kernel has not confirmed cgroup teardown")
        sleep(0.01)


def node_id(path):
    info = path.stat()
    return [info.st_dev, info.st_ino]


def recover_group(machine):
    domain = machine.get("cgroup", {})
    if domain.get("state") not in ("allocating", "active"):
        return False
    parent = Path(domain["parent"])
    group = parent / ("clavenar-" + machine["machine_id"])
    if not parent.is_dir() or node_id(parent) != domain["parent_id"]:
        domain["state"] = "parent-changed"
        return True
    if group.exists():
        if domain["state"] == "allocating":
            if counters(group / "cgroup.events")["populated"]:
                domain["state"] = "identity-changed"
                return True
        elif node_id(group) != domain["id"]:
            domain["state"] = "identity-changed"
            return True
        if domain["state"] == "active":
            drain(group)
            machine["resource_usage"] = final_usage(group)
        group.rmdir()
    domain["state"] = "released"
    return True


@contextmanager
def worker_group(parent, record, limits):
    if parent is None:
        yield None
        return
    parent = Path(parent).resolve()
    check_cgroup_parent(parent)
    identity = record.data["machine_id"] if record else uuid4().hex
    group = parent / f"clavenar-{identity}"
    if record:
        domain = {"state": "allocating", "parent": str(parent), "parent_id": node_id(parent)}
        record.update(record.data["state"], cgroup=domain)
    try:
        group.mkdir()
    except FileExistsError:
        if record:
            domain["state"] = "identity-changed"
            record.update(record.data["state"])
        raise
    try:
        # Configure the empty domain before the broker can execute or fork QEMU.
        (group / "pids.max").write_text(str(limits.tasks))
        # One CPU at 100%, with quota shared across all broker and VMM threads.
        period_us = 100_000
        (group / "cpu.max").write_text(f"{limits.cpu_percent * (period_us // 100)} {period_us}")
        memory_bytes = limits.memory_mib * 1024**2
        (group / "memory.max").write_text(str(memory_bytes))
        (group / "memory.swap.max").write_text("0")
        (group / "memory.oom.group").write_text("1")
        if record:
            domain.update(state="active", id=node_id(group))
            record.update(record.data["state"], resources=configured_limits(limits))
        with (group / "cgroup.procs").open("wb", buffering=0) as procs:
            try:
                yield WorkerDomain(group, procs.fileno())
            finally:
                drain(group)
                if record:
                    record.update(record.data["state"], resource_usage=final_usage(group))
    finally:
        group.rmdir()
        if record and "cgroup" in record.data:
            record.data["cgroup"]["state"] = "released"
            record.update(record.data["state"])
