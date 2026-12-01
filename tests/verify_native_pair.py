"""Exercise compatible RV64 and AMD64 release bundles in both directions."""

import argparse
from contextlib import closing
import json
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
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


def create_file(guest, name, text):
    require(guest, "goal create --durable --publish-under /work", b"goal created")
    require(guest, f"goal stage-create {name} {text}", b"creation staged")
    require(guest, "goal run hello", b"child=0x")
    require(guest, "wait hello", b"hello exited 0x0000000000000000")
    require(guest, "goal diff --via echo", b"ready to commit")
    require(guest, "goal commit", b"creation committed")
    require(guest, "goal close", b"goal closed")
    lines = require(guest, "goal status --durable", b"batch_sha256=").splitlines()
    return next(row for row in lines if row.startswith(b"durable_format="))


def verify_tree(source, target, directory):
    disk = directory / "tree.img"
    disk.write_bytes(b"CLVRNM07".ljust(9 * 512, b"\0"))
    with source.boot(disk) as guest:
        guest.read_prompt("tree producer")
        guest.command("mkdir /work")
        original = create_file(guest, "origin.txt", source.arch)
    frozen = disk.read_bytes()
    with target.boot(disk, read_only=True) as guest:
        guest.read_prompt("foreign tree reader")
        require(guest, "goal status --durable", original.replace(b"writes=available", b"writes=unavailable"))
        require(guest, "cat /work/origin.txt", source.arch.encode())
    assert disk.read_bytes() == frozen

    with target.boot(disk) as guest:
        guest.read_prompt("foreign tree writer")
        updated = create_file(guest, "next.txt", target.arch)
        assert b"generation=0x0000000000000002" in updated and updated != original
    frozen = disk.read_bytes()
    with source.boot(disk, read_only=True) as guest:
        guest.read_prompt("return tree reader")
        require(guest, "goal status --durable", updated.replace(b"writes=available", b"writes=unavailable"))
        require(guest, "cat /work/origin.txt", source.arch.encode())
        require(guest, "cat /work/next.txt", target.arch.encode())
    assert disk.read_bytes() == frozen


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
        with TemporaryDirectory(prefix="clavenar-paired-") as directory:
            verify_tree(source, target, Path(directory))
    print("Verified both native releases at", first.metadata["git_revision"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    parser.add_argument("--revision", help="expected full source revision for both releases")
    args = parser.parse_args()
    verify_pair(release(args.first.resolve()), release(args.second.resolve()), args.revision)
