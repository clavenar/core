"""Exercise compatible RV64 and AMD64 release bundles in both directions."""

import argparse
from contextlib import closing
import json
from pathlib import Path
from subprocess import run
from typing import NamedTuple

from test_qemu_guest_only import QemuShell
from boot_bundle import boot_bundle


class Release(NamedTuple):
    arch: str
    kernel: Path
    initrd: Path
    metadata: dict

    def boot(self, journal=None, *, read_only=False, initrd=None):
        args = ("-initrd", initrd or self.initrd)
        return closing(QemuShell(journal, arch=self.arch, kernel=self.kernel, qemu_args=args, read_only=read_only))


def release(directory):
    arch, kernel, _, initrd, _, _ = boot_bundle(directory)
    run(["sha256sum", "--strict", "-c", "SHA256SUMS"], cwd=directory, check=True)
    metadata = json.loads((directory / "build.json").read_bytes())
    return Release(arch, kernel, initrd, metadata)


def require(guest, command, expected):
    output = guest.command(command)
    assert expected in output, (command, output)
    return output


def verify_pair(first, second, revision=None):
    if {first.arch, second.arch} != {"rv64", "amd64"}:
        raise ValueError("the pair requires one RV64 bundle and one AMD64 bundle")
    for field in ("git_revision", "kernel_version", "abi_version"):
        if first.metadata[field] != second.metadata[field]:
            raise ValueError(f"release pair differs in {field}")
    if revision is not None and first.metadata["git_revision"] != revision:
        raise ValueError("release pair differs from the requested revision")
    for source, target in ((first, second), (second, first)):
        with source.boot() as guest:
            banner = f"Clavenar kernel booted (v{source.metadata['kernel_version']})".encode()
            assert banner in guest.read_prompt("paired release boot").splitlines()
            require(guest, "cat /hello.txt", b"Hello from RamFS")
    print("Verified both native releases at", first.metadata["git_revision"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    parser.add_argument("--revision", help="expected full source revision for both releases")
    args = parser.parse_args()
    verify_pair(release(args.first.resolve()), release(args.second.resolve()), args.revision)
