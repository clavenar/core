"""Build the default RV64 release ELF and optionally assemble a boot bundle."""

import argparse
from hashlib import file_digest
import json
import os
from pathlib import Path
from shutil import copyfile
from subprocess import check_output, run
from tempfile import TemporaryDirectory
import tomllib


ROOT = Path(__file__).resolve().parents[1]
TARGET = "riscv64gc-unknown-none-elf"


def build(target_dir):
    env = os.environ.copy()
    env.pop("CLV_NET_PROFILE", None)
    cargo_home = ROOT / Path(env.get("CARGO_HOME", Path.home() / ".cargo"))
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join((
        f"--remap-path-prefix={ROOT}=/clavenar",
        f"--remap-path-prefix={cargo_home.resolve()}=/cargo",
        f"--remap-path-prefix={target_dir}=/build",
    ))
    run([
        "cargo", "rustc", "--locked", "--manifest-path", "native/kernel/Cargo.toml",
        "--target", TARGET, "--target-dir", str(target_dir), "--release",
        "--", "-C", f"link-arg=-T{ROOT / 'native/linker/riscv64.ld'}",
        "-C", "link-arg=--no-relax", "-C", "strip=symbols",
    ], cwd=ROOT, env=env, check=True)
    return target_dir / TARGET / "release" / "clavenar-kernel"


def source_revision():
    if check_output(["git", "status", "--porcelain"], cwd=ROOT):
        raise SystemExit("Build the boot bundle from a clean Git checkout.")
    return check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()


def package_version(manifest):
    with (ROOT / manifest).open("rb") as source:
        return tomllib.load(source)["package"]["version"]


def bundle(image, directory, revision):
    version = package_version("native/kernel/Cargo.toml")
    name = f"clavenar-riscv64-{version}"
    destination = directory / name
    if destination.exists():
        raise SystemExit(f"Bundle already exists at {destination}")
    directory.mkdir(parents=True, exist_ok=True)
    with (ROOT / "rust-toolchain.toml").open("rb") as source:
        toolchain = tomllib.load(source)["toolchain"]["channel"]
    metadata = {
        "abi_version": package_version("crates/clv-abi/Cargo.toml"),
        "git_revision": revision,
        "kernel_version": version,
        "rust_toolchain": toolchain,
        "target": TARGET,
    }

    with TemporaryDirectory(prefix=".clavenar-release-", dir=directory) as staging:
        output = Path(staging) / name
        output.mkdir()
        elf = output / f"{name}.elf"
        copyfile(image, elf)
        (output / "build.json").write_text(json.dumps(metadata, indent=2) + "\n")
        (output / "BOOT.txt").write_text(
            "Run these commands from this directory on a host with QEMU and OpenSBI.\n\n"
            "sha256sum -c SHA256SUMS\n"
            "qemu-system-riscv64 -machine virt -smp 1 -m 128M -bios default -nographic \\\n"
            f"  -nic none -kernel {elf.name}\n\n"
            f"Expect Clavenar kernel booted (v{version}) and the clsh> prompt.\n"
            "Type help for shell commands. Press Ctrl+a, then x, to exit QEMU.\n"
        )
        checksums = []
        for path in sorted(output.iterdir()):
            with path.open("rb") as artifact:
                checksums.append(f"{file_digest(artifact, 'sha256').hexdigest()}  {path.name}\n")
        (output / "SHA256SUMS").write_text("".join(checksums))
        output.rename(destination)
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path, default=ROOT / "target/rv64-release")
    parser.add_argument("--bundle-dir", type=Path, help="directory for the versioned boot bundle")
    args = parser.parse_args()
    revision = source_revision() if args.bundle_dir else None
    image = build(args.target_dir.resolve())
    if args.bundle_dir:
        if source_revision() != revision:
            raise SystemExit("The Git revision changed during the release build.")
        image = bundle(image, args.bundle_dir.resolve(), revision)
    print(image)


if __name__ == "__main__":
    main()
