"""Drive the serial console of an owned native guest."""

from contextlib import suppress
import os
from pathlib import Path
from select import select
from signal import SIGKILL
from subprocess import PIPE, STDOUT, Popen, TimeoutExpired
import sys
from time import monotonic

from machine_goal import PROMPT
from machine_lease import owned_command
from qemu_native import MODERN_MMIO_ARGS, TARGETS, machine, virtio

ROOT = Path(__file__).resolve().parents[2]
TARGET_DIR = ROOT / "target"
HOST_BRIDGE = Path(__file__).with_name("host_bridge.py")
ARCH = os.getenv("CLV_TEST_ARCH", "rv64")
SHELL_TIMEOUT = 12


class SerialShell:
    def __init__(self, process, *, with_broker=False):
        self.guest = process
        self.pending = bytearray()
        self.broker_pending = bytearray()
        self.with_broker = with_broker

    def read_prompt(self, action):
        return self.read_until(PROMPT, action)

    def read_until(self, marker, action, *, broker=False):
        target = self.guest.stderr if broker else self.guest.stdout
        streams = {self.guest.stdout: self.pending}
        if self.guest.stderr is not None:
            streams[self.guest.stderr] = self.broker_pending
        pending = streams[target]
        deadline = monotonic() + SHELL_TIMEOUT
        while (end := pending.find(marker)) < 0:
            remaining = deadline - monotonic()
            if remaining <= 0 or target not in streams:
                raise AssertionError(
                    f"Missing {marker!r} after {action}\n"
                    f"Console output {bytes(self.pending)!r}\n"
                    f"Broker output {bytes(self.broker_pending)!r}"
                )
            for stream in select(streams, [], [], remaining)[0]:
                chunk = os.read(stream.fileno(), 4096)
                if chunk:
                    streams[stream].extend(chunk)
                else:
                    del streams[stream]

        # Preserve any output that followed the marker in this read.
        output = bytes(pending[:end])
        del pending[:end + len(marker)]
        return output

    def send(self, data):
        self.guest.stdin.write(data)
        self.guest.stdin.flush()

    def command(self, command):
        self.send(command.encode("ascii") + b"\n")
        return self.read_prompt(repr(command))

    def stop_abruptly(self):
        # QEMU inherits the session owned by the broker.
        os.killpg(self.guest.pid, SIGKILL)
        return self.guest.wait(timeout=5)

    def close(self):
        # Ctrl+a, x lets the broker finish and reap its QEMU process.
        exit_input = b"\x01x" if self.with_broker and self.guest.poll() is None else None
        try:
            if not self.with_broker:
                self.guest.terminate()
            self.guest.communicate(input=exit_input, timeout=5)
        except TimeoutExpired:
            with suppress(ProcessLookupError):
                os.killpg(self.guest.pid, SIGKILL)
            self.guest.communicate(timeout=5)
        finally:
            self.guest.stdin.close()
            self.guest.stdout.close()
            if self.guest.stderr is not None:
                self.guest.stderr.close()


class QemuShell(SerialShell):
    def __init__(self, journal=None, *, read_only=False, broker_args=(), kernel=None,
                 boot_args=(), qemu_args=(), pass_fds=(), env=None, arch=ARCH, accel=None,
                 qemu_executable=None, opensbi=None, qboot=None, board=None, memory_mib=128, owned=False, cgroup_fd=None,
                 rv64_vector_bits=None):
        if accel is None:
            accel = os.getenv("CLV_AMD64_ACCEL", "tcg") if arch == "amd64" else "tcg"
        kernel = kernel or TARGET_DIR / TARGETS[arch] / "release" / "clavenar-kernel"
        with_broker = bool(broker_args)
        if with_broker:
            if boot_args or any(option is not None for option in (qemu_executable, opensbi, qboot, board, rv64_vector_bits)):
                raise ValueError("use broker arguments to select QEMU, CPU or firmware for a brokered launch")
            args = [sys.executable, "-B", HOST_BRIDGE, "--arch", arch, "--accel", accel, *broker_args]
        else:
            platform = machine(arch, accel, board=board, opensbi=opensbi, qboot=qboot, rv64_vector_bits=rv64_vector_bits)
            if qemu_executable is not None:
                platform[0] = qemu_executable
            args = [
                *platform, "-smp", "1", "-m", f"{memory_mib}M",
                "-display", "none", "-monitor", "none",
                "-serial", "stdio", "-nic", "none", *(boot_args or ("-kernel", kernel)),
                *qemu_args,
            ]
            if journal is not None:
                filename = str(journal).replace(",", ",,")
                mode = "on" if read_only else "off"
                if board == "microvm":
                    args.extend(MODERN_MMIO_ARGS)
                args.extend([
                    "-drive", f"file={filename},format=raw,if=none,id=journal,cache=writeback,readonly={mode}",
                    "-device", virtio(arch, "blk", "drive=journal", board=board),
                ])
        self.launch_arguments = args
        if cgroup_fd is not None:
            pass_fds = (*pass_fds, cgroup_fd)
            owned = True
        process = Popen(
            owned_command(args, cgroup_fd=cgroup_fd) if owned else args,
            cwd=ROOT,
            stdin=PIPE,
            stdout=PIPE,
            stderr=PIPE if with_broker else STDOUT,
            pass_fds=pass_fds,
            start_new_session=True, env=env,
        )
        super().__init__(process, with_broker=with_broker)
