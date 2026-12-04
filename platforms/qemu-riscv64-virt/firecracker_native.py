"""Boot and snapshot offline AMD64 guests through Firecracker."""

from http.client import HTTPException, HTTPResponse
import json
import os
import socket
from subprocess import PIPE, STDOUT, Popen
import sys
from time import monotonic, monotonic_ns, sleep

from machine_lease import owned_command
from qemu_shell import SerialShell

MAX_FIRECRACKER_BYTES = 64 * 1024 * 1024
FIRECRACKER_MEMORY_MIB = 128


def write_boot_configuration(directory, kernel, initrd, disks):
    boot = {"kernel_image_path": str(kernel), "boot_args": "console=ttyS0 clavenar.no-rtc"}
    if initrd is not None:
        boot["initrd_path"] = str(initrd)
    config = directory / "firecracker.json"
    config.write_text(json.dumps({
        "boot-source": boot,
        "machine-config": {"vcpu_count": 1, "mem_size_mib": FIRECRACKER_MEMORY_MIB, "smt": False},
        "drives": [{"drive_id": kind, "path_on_host": str(path), "is_root_device": False,
                    "is_read_only": read_only, "cache_type": "Writeback"}
                   for kind, path, read_only in disks if path is not None],
    }))
    return config


def firecracker_environment(directory):
    return {"PATH": os.defpath, "LC_ALL": "C", "TMPDIR": str(directory)}


def run_firecracker(executable, directory, kernel, initrd, disks, on_ready):
    config = write_boot_configuration(directory, kernel, initrd, disks)
    log = directory / "firecracker.log"
    log.touch(mode=0o600)
    command = [executable, "--id", "clavenar", "--no-api", "--config-file", config,
               "--log-path", log, "--level", "Warning"]
    with Popen(owned_command(command), cwd=directory, env=firecracker_environment(directory)) as guest:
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


class FirecrackerConsole(SerialShell):
    def __init__(self, executable, directory, name, *, config=None, cgroup_fd=None):
        self.control = directory / f"{name}.sock"
        log = directory / f"{name}.log"
        log.touch(mode=0o600)
        command = [executable, "--id", "clavenar", "--api-sock", self.control, "--log-path", log, "--level", "Warning"]
        if config is not None:
            command.extend(("--config-file", config))
        process = Popen(owned_command(command, cgroup_fd=cgroup_fd), cwd=directory, start_new_session=True,
                        stdin=PIPE, stdout=PIPE, stderr=STDOUT, env=firecracker_environment(directory),
                        pass_fds=() if cgroup_fd is None else (cgroup_fd,))
        super().__init__(process)

    def _request(self, method, endpoint, data):
        deadline = monotonic() + 5
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as control:
            control.settimeout(20)
            while True:
                try:
                    control.connect(str(self.control))
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    if self.guest.poll() is not None or monotonic() >= deadline:
                        raise RuntimeError("Firecracker did not start its private snapshot API") from None
                    sleep(0.01)
            body = json.dumps(data).encode("ascii")
            header = (f"{method} {endpoint} HTTP/1.1\r\nHost: localhost\r\n"
                      f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n")
            control.sendall(header.encode("ascii") + body)
            try:
                with HTTPResponse(control) as response:
                    response.begin()
                    if response.status != 204:
                        detail = response.read(4096).decode(errors="replace").strip()
                        raise RuntimeError(f"Firecracker {endpoint} returned {response.status}: {detail}")
            except HTTPException as error:
                raise RuntimeError(f"Firecracker returned an invalid response for {endpoint}") from error

    def save(self, state, memory):
        self._request("PATCH", "/vm", {"state": "Paused"})
        started = monotonic_ns()
        self._request("PUT", "/snapshot/create", {"snapshot_type": "Full", "snapshot_path": str(state),
                                                  "mem_file_path": str(memory)})
        return monotonic_ns() - started

    def load(self, state, memory):
        started = monotonic_ns()
        self._request("PUT", "/snapshot/load", {"snapshot_path": str(state), "resume_vm": False,
                                                "mem_backend": {"backend_path": str(memory), "backend_type": "File"}})
        elapsed = monotonic_ns() - started
        self._request("PATCH", "/vm", {"state": "Resumed"})
        return elapsed
