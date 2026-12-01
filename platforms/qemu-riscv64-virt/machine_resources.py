"""Place each bounded worker in its own delegated Linux cgroup v2 domain."""

from contextlib import contextmanager
import ctypes
import os
from pathlib import Path
from typing import NamedTuple
from uuid import uuid4

CGROUP2_SUPER_MAGIC = 0x63677270


class Limits(NamedTuple):
    tasks: int = 64
    memory_mib: int = 512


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
        memory_bytes = limits.memory_mib * 1024**2
        (group / "memory.max").write_text(str(memory_bytes))
        (group / "memory.swap.max").write_text("0")
        (group / "memory.oom.group").write_text("1")
        if record:
            record.update(record.data["state"], resources={"pids_max": limits.tasks, "memory_bytes": memory_bytes,
                                                          "swap_bytes": 0})
        with (group / "cgroup.procs").open("wb", buffering=0) as procs:
            yield procs.fileno()
    finally:
        group.rmdir()
