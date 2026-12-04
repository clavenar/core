"""Boot one offline AMD64 guest through Firecracker's private configuration."""

import json
import os
from subprocess import Popen
import sys

from machine_lease import owned_command

MAX_FIRECRACKER_BYTES = 64 * 1024 * 1024


def run_firecracker(executable, directory, kernel, initrd, disks, on_ready):
    boot = {"kernel_image_path": str(kernel), "boot_args": "console=ttyS0 clavenar.no-rtc"}
    if initrd is not None:
        boot["initrd_path"] = str(initrd)
    config = directory / "firecracker.json"
    config.write_text(json.dumps({
        "boot-source": boot,
        "machine-config": {"vcpu_count": 1, "mem_size_mib": 128, "smt": False},
        "drives": [{"drive_id": kind, "path_on_host": str(path), "is_root_device": False,
                    "is_read_only": read_only, "cache_type": "Writeback"}
                   for kind, path, read_only in disks if path is not None],
    }))
    log = directory / "firecracker.log"
    log.touch(mode=0o600)
    command = [executable, "--id", "clavenar", "--no-api", "--config-file", config,
               "--log-path", log, "--level", "Warning"]
    environment = {"PATH": os.defpath, "LC_ALL": "C", "TMPDIR": str(directory)}
    with Popen(owned_command(command), cwd=directory, env=environment) as guest:
        try:
            on_ready(None, readiness="vmm-started")
            code = guest.wait()
        finally:
            if guest.poll() is None:
                guest.terminate()
                guest.wait()
    if code:
        with log.open("rb") as source:
            source.seek(max(0, log.stat().st_size - 4096))
            print(source.read(4096).decode(errors="replace").rstrip(), file=sys.stderr)
    return code
