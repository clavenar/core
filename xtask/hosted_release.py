"""Build a versioned Hosted Linux bundle from a clean Core checkout."""

import argparse
from hashlib import file_digest
import json
import os
from pathlib import Path
import platform
from shutil import copyfile
from subprocess import check_output, run
from tempfile import TemporaryDirectory
import tomllib

from native_release import ROOT, package_version, source_revision


TARGET = "x86_64-unknown-linux-gnu"
BROKER_FILES = (
    "hosted/broker_effect.py",
    "platforms/qemu-riscv64-virt/bridge_protocol.py",
    "platforms/qemu-riscv64-virt/host_json.py",
    "platforms/qemu-riscv64-virt/mcp_backend.py",
    "platforms/qemu-riscv64-virt/ollama_backend.py",
)
NATIVE_BRIDGE_FILES = tuple(f"platforms/qemu-riscv64-virt/{name}.py" for name in (
    "boot_bundle", "boot_images", "host_bridge", "machine_account",
    "machine_artifact", "machine_checkpoint", "machine_goal", "machine_lease", "machine_record",
    "machine_resources", "qemu_native", "replay_backend",
))
BINARIES = {
    "clavenard": [],
    "clavenar-wasm-worker": ["-C", "target-feature=+crt-static"],
}


def digest(path):
    with path.open("rb") as source:
        return file_digest(source, "sha256").hexdigest()


def build(target):
    env = os.environ.copy()
    cargo_home = Path(env.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join((
        f"--remap-path-prefix={ROOT}=/clavenar",
        f"--remap-path-prefix={cargo_home}=/cargo",
        f"--remap-path-prefix={target}=/build",
    ))
    env["CFLAGS"] = env.get("CFLAGS", "") + f" -ffile-prefix-map={cargo_home}=/cargo -ffile-prefix-map={target}=/build"
    binaries = {}
    for name, options in BINARIES.items():
        run(["cargo", "rustc", "--locked", "-p", "clavenard", "--bin", name, "--release",
             "--target", TARGET, "--target-dir", target, "--", "-C", "strip=symbols", *options],
            cwd=ROOT, env=env, check=True)
        binaries[name] = target / TARGET / "release" / name
    return binaries


def package_sources(directory, paths):
    for relative in paths:
        destination = directory / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        copyfile(ROOT / relative, destination)
        destination.chmod(0o644)


def write_manifest(directory):
    paths = sorted(path for path in directory.rglob("*") if path.is_file())
    data = "".join(f"{digest(path)}  {path.relative_to(directory).as_posix()}\n" for path in paths)
    (directory / "SHA256SUMS").write_text(data, encoding="ascii")


def assemble(parent, revision, binaries):
    hosted_version = package_version("hosted/clavenard/Cargo.toml")
    kernel_version = package_version("native/kernel/Cargo.toml")
    name = f"clavenar-hosted-{hosted_version}-core-{kernel_version}-linux-amd64"
    destination = parent / name
    if destination.exists():
        raise ValueError(f"bundle already exists at {destination}")
    with (ROOT / "rust-toolchain.toml").open("rb") as source:
        toolchain = tomllib.load(source)["toolchain"]["channel"]
    version = check_output([binaries["clavenard"], "--version"], text=True).strip()
    if not version.startswith(f"clavenard {hosted_version} (protocol "):
        raise ValueError("the Hosted binary version differs from its manifest")
    metadata = {"schema": 1, "target": TARGET, "hosted_version": hosted_version,
                "core_kernel_version": kernel_version, "git_revision": revision,
                "rust_toolchain": toolchain, "daemon_version": version}
    parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".clavenar-hosted-", dir=parent) as staging:
        directory = Path(staging) / name
        bindir = directory / "bin"
        bindir.mkdir(parents=True)
        for binary, source in binaries.items():
            copyfile(source, bindir / binary)
            (bindir / binary).chmod(0o755)
        package_sources(directory, (*BROKER_FILES, *NATIVE_BRIDGE_FILES))
        (directory / "build.json").write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n")
        write_manifest(directory)
        directory.rename(destination)
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path, default=ROOT / "target/hosted-release")
    parser.add_argument("--bundle-dir", type=Path, required=True)
    args = parser.parse_args()
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        parser.error("build the Hosted prototype on AMD64 Linux")
    bundle_dir = args.bundle_dir.resolve()
    try:
        revision = source_revision(bundle_dir)
        print(assemble(bundle_dir, revision, build(args.target_dir.resolve())))
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
