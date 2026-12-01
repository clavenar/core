"""Place each bounded worker in its own delegated Linux cgroup v2 domain."""

from contextlib import contextmanager
import ctypes
import os
from time import monotonic, sleep
from pathlib import Path
from typing import NamedTuple
from uuid import uuid4

CGROUP2_SUPER_MAGIC = 0x63677270


class Limits(NamedTuple):
    tasks: int = 64
    memory_mib: int = 512
    cpu_percent: int = 100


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


def counters(path):
    return {key: int(value) for key, value in (line.split() for line in path.read_text().splitlines())}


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


@contextmanager
def worker_group(parent, record, limits):
    if parent is None:
        yield None
        return
    parent = Path(parent).resolve()
    check_cgroup_parent(parent)
    identity = record.data["machine_id"] if record else uuid4().hex
    group = parent / f"clavenar-{identity}"
    group.mkdir()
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
            record.update(record.data["state"], resources={"pids_max": limits.tasks, "memory_bytes": memory_bytes,
                                                          "swap_bytes": 0, "cpu_percent": limits.cpu_percent})
        with (group / "cgroup.procs").open("wb", buffering=0) as procs:
            try:
                yield procs.fileno()
            finally:
                drain(group)
                if record:
                    record.update(record.data["state"], resource_usage=final_usage(group))
    finally:
        group.rmdir()
