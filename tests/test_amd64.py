"""Boot the AMD64 PC and verify a separately linked native SDK program."""

import os
from pathlib import Path
from select import select
from subprocess import DEVNULL, PIPE, STDOUT, Popen, run
import sys
from time import monotonic
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "platforms" / "qemu-riscv64-virt"))
from qemu_artifacts import build_cargo_example

TARGET = "x86_64-unknown-none"
BUILD = ROOT / "target"
KERNEL = BUILD / TARGET / "release" / "clavenar-kernel"


def boot_until(payload, marker):
    command = [
        "qemu-system-x86_64", "-machine", "pc", "-accel", os.getenv("CLV_AMD64_ACCEL", "tcg"),
        "-m", "128M", "-smp", "1", "-display", "none", "-monitor", "none",
        "-serial", "stdio", "-nic", "none", "-no-reboot", "-kernel", KERNEL, "-initrd", payload,
    ]
    with Popen(command, stdin=DEVNULL, stdout=PIPE, stderr=STDOUT) as guest:
        data = bytearray()
        deadline = monotonic() + 15
        try:
            while marker not in data:
                if not select([guest.stdout], [], [], max(0, deadline - monotonic()))[0]:
                    break
                chunk = os.read(guest.stdout.fileno(), 4096)
                if not chunk:
                    break
                data.extend(chunk)
                if monotonic() >= deadline:
                    break
        finally:
            guest.kill()
        if marker not in data:
            raise AssertionError(f"Missing {marker!r} in AMD64 serial output {bytes(data)!r}")
        return bytes(data)


class Amd64Boot(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        run(["cargo", "build", "--locked", "-p", "clavenar-kernel", "--target", TARGET,
             "--target-dir", BUILD, "--release"], cwd=ROOT, check=True)

    def test_native_abi(self):
        image = build_cargo_example(BUILD, "abi_probe", target=TARGET)
        output = boot_until(image, b"AMD64 user exited status=0\r\n")
        with (ROOT / "native/kernel/Cargo.toml").open("rb") as source:
            version = tomllib.load(source)["package"]["version"]
        self.assertIn(f"Clavenar kernel booted (v{version})".encode(), output)
        self.assertIn(b"W^X enabled", output)


if __name__ == "__main__":
    unittest.main()
