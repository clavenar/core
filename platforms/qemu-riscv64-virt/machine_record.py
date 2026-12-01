"""Durable owner-side state for one leased Goal Machine."""

import json
import os
from pathlib import Path
from time import time_ns
from uuid import uuid4


class MachineRecord:
    def __init__(self, directory, architecture, accelerator, lease_ms):
        self.directory = Path(directory).absolute()
        self.directory.mkdir(mode=0o700)
        self.data = {
            "schema": 1, "machine_id": uuid4().hex, "architecture": architecture,
            "accelerator": accelerator, "lease_ms": lease_ms, "created_unix_ns": time_ns(),
        }
        self.update("starting")

    def update(self, state, **values):
        self.data.update(state=state, **values)
        temporary = self.directory / ".machine.json.tmp"
        with temporary.open("w") as out:
            json.dump(self.data, out, sort_keys=True)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        temporary.replace(self.directory / "machine.json")
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def finish(self, state, code):
        self.update(state, exit_status=code, finished_unix_ns=time_ns())


def read_status(directory):
    data = json.loads((directory / "machine.json").read_bytes())
    if not isinstance(data, dict) or data.get("schema") != 1 or not isinstance(data.get("state"), str):
        raise ValueError("unrecognized machine record")
    return data
