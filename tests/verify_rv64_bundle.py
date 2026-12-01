"""Verify a packaged RV64 ELF and launch independently built programs in QEMU."""

import argparse
from contextlib import closing
import json
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
import tomllib

from test_qemu_guest_only import HELLO_TEXT, ROOT, TARGET, QemuShell, build_external_probe


def verify(bundle, revision):
    run(["sha256sum", "--strict", "-c", "SHA256SUMS"], cwd=bundle, check=True)
    metadata = json.loads((bundle / "build.json").read_text())
    if metadata["target"] != TARGET or (revision and metadata["git_revision"] != revision):
        raise SystemExit("The bundle target or Git revision differs from the requested build.")
    abi_manifest = ROOT / "crates/clv-abi/Cargo.toml"
    with abi_manifest.open("rb") as source:
        abi_version = tomllib.load(source)["package"]["version"]
    if metadata["abi_version"] != abi_version:
        raise SystemExit("The bundle differs from the checkout's native ABI version.")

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

        target_dir = Path(directory) / "cargo"
        run([
            "cargo", "rustc", "--locked", "-p", "clv", "--example", "read_grant",
            "--target", TARGET, "--target-dir", target_dir, "--release", "--",
            "-C", f"link-arg=-T{ROOT / 'userspace' / 'user.ld'}",
            "-C", "link-arg=--defsym=USER_IMAGE_MAX_BYTES=65536",
            "-C", "link-arg=--no-relax", "-C", "link-arg=--strip-all",
        ], cwd=ROOT, check=True)
        program = target_dir / TARGET / "release" / "examples" / "read_grant"
        verify_external_grants(kernel, program)
    print(f"RV64 bundle {version} booted and ran two separately compiled ELF programs.")


def verify_external_grants(kernel, program):
    with closing(QemuShell(kernel=kernel, qemu_args=("-initrd", str(program)))) as guest:
        boot = guest.read_prompt("external grant boot")
        assert b" program=external" in boot, boot
        guest.command("run external")
        result = guest.command("wait external").splitlines()
        assert b"external exited 0x0000000000000002" in result, result

        created = guest.command("goal create --read-bytes 18 --reply-bytes 18")
        assert b"goal created 0x" in created, created
        grant = guest.command("goal grant-file /hello.txt").splitlines()
        assert b"file granted" in grant, grant
        launch = guest.command("goal run external")
        assert b"goal child=0x" in launch, launch
        result = guest.command("recv external").splitlines()
        assert HELLO_TEXT in result, result
        result = guest.command("wait external").splitlines()
        assert b"external exited 0x0000000000000000" in result, result
        budget = guest.command("goal budget").splitlines()
        assert b"read_bytes=18 read_limit_bytes=18 read_remaining_bytes=0" in budget, budget
        assert b"available=0 reserved=0 spent=18" in budget, budget
        closed = guest.command("goal close").splitlines()
        assert b"goal closed" in closed, closed

        guest.command("mkdir /work")
        guest.command("mkdir /private")
        guest.command("write /work/message.txt inside the grant")
        guest.command("write /private/message.txt outside the grant")
        result = guest.command("askat --read external /work message.txt").splitlines()
        assert b"inside the grant" in result, result
        result = guest.command("wait external").splitlines()
        assert b"external exited 0x0000000000000000" in result, result
        result = guest.command("cat /private/message.txt").splitlines()
        assert b"outside the grant" in result, result
        for path in ("/private/message.txt", "../private/message.txt"):
            result = guest.command(f"askat external /work {path}").splitlines()
            assert b"cannot read requested file" in result and b"outside the grant" not in result, result
            result = guest.command("wait external").splitlines()
            assert b"external exited 0x0000000000000001" in result, result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--revision", help="expected full Git commit ID")
    args = parser.parse_args()
    verify(args.bundle.resolve(), args.revision)


if __name__ == "__main__":
    main()
