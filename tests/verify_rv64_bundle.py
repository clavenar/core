"""Verify a packaged RV64 ELF and run both boot paths in QEMU."""

import argparse
from contextlib import closing
import json
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory

from test_qemu_guest_only import HELLO_TEXT, TARGET, QemuShell, build_external_probe


def verify(bundle, revision):
    run(["sha256sum", "--strict", "-c", "SHA256SUMS"], cwd=bundle, check=True)
    metadata = json.loads((bundle / "build.json").read_text())
    if metadata["target"] != TARGET or (revision and metadata["git_revision"] != revision):
        raise SystemExit("The bundle target or Git revision differs from the requested build.")

    version = metadata["kernel_version"]
    banner = f"Clavenar kernel booted (v{version})".encode()
    kernel = bundle / f"clavenar-riscv64-{version}.elf"
    with closing(QemuShell(kernel=kernel)) as guest:
        boot = guest.read_prompt("boot").splitlines()
        assert banner in boot and b"Sv39 paging enabled" in boot, boot
        read = guest.command("cat /hello.txt").splitlines()
        assert HELLO_TEXT in read, read

    with TemporaryDirectory(prefix="clavenar-boot-bundle-") as directory:
        program = Path(directory) / "external.elf"
        build_external_probe(program, writable=True)
        with closing(QemuShell(kernel=kernel, qemu_args=("-initrd", str(program)))) as guest:
            boot = guest.read_prompt("external ELF boot")
            assert banner in boot.splitlines() and b" program=external" in boot, boot
            for _ in range(2):
                guest.command("run external")
                result = guest.command("wait external").splitlines()
                assert b"external exited 0x000000000000002a" in result, result
    print(f"RV64 bundle {version} booted and ran a separately compiled ELF twice.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--revision", help="expected full Git commit ID")
    args = parser.parse_args()
    verify(args.bundle.resolve(), args.revision)


if __name__ == "__main__":
    main()
