"""Build an RV64 release ELF and optionally assemble a boot bundle."""

import argparse
from fcntl import LOCK_EX, flock
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
from shutil import copyfile
from subprocess import check_output, run
import sys
from tempfile import TemporaryDirectory
import tomllib


ROOT = Path(__file__).resolve().parents[1]
TARGET = "riscv64gc-unknown-none-elf"
sys.path.insert(0, str(ROOT / "platforms" / "qemu-riscv64-virt"))
from qemu_artifacts import build_wasm_fixture


def build(target_dir, profile, network):
    env = os.environ.copy()
    env.pop("CLV_NET_PROFILE", None)
    env.pop("CLV_RELEASE_NET_INPUTS", None)
    features = []
    if profile is not None:
        env["CLV_NET_PROFILE"] = str(profile)
        env["CLV_RELEASE_NET_INPUTS"] = ":".join(
            (network["profile_sha256"], *network["trust_anchor_sha256"].values())
        )
        features = ["--features", "tls-probe"]
    cargo_home = ROOT / Path(env.get("CARGO_HOME", Path.home() / ".cargo"))
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join((
        f"--remap-path-prefix={ROOT}=/clavenar",
        f"--remap-path-prefix={cargo_home.resolve()}=/cargo",
        f"--remap-path-prefix={target_dir}=/build",
    ))
    run([
        "cargo", "rustc", "--locked", "--manifest-path", "native/kernel/Cargo.toml",
        "--target", TARGET, "--target-dir", str(target_dir), "--release", *features,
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


def network_inputs(profile):
    profile_bytes = profile.read_bytes()
    settings = tomllib.loads(profile_bytes.decode())
    sections = ("https", "https_secondary", "https_tertiary", "https_quaternary")
    anchors = {}
    for section in sections:
        if section in settings:
            path = profile.parent / settings[section]["ca_der"]
            with path.open("rb") as certificate:
                anchors[section] = file_digest(certificate, "sha256").hexdigest()
    return {"profile_sha256": sha256(profile_bytes).hexdigest(), "trust_anchor_sha256": anchors}


def confirm_rebuild(image, profile, network):
    with TemporaryDirectory(prefix="clavenar-rebuild-") as directory:
        second = build(Path(directory), profile, network)
        with image.open("rb") as first_elf, second.open("rb") as second_elf:
            if file_digest(first_elf, "sha256").digest() != file_digest(second_elf, "sha256").digest():
                raise SystemExit("The ELF differs from an independent release build.")
    print("The independent build produced the same ELF.", file=sys.stderr)


def bundle(image, directory, revision, network, rebuild_verified):
    version = package_version("native/kernel/Cargo.toml")
    suffix = "-tls" if network is not None else ""
    name = f"clavenar-riscv64-{version}{suffix}"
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
        "wasm_fixture": "lookup.wasm",
        "wasi_stdout_fixture": "stdout.wasm",
        "wasi_stream_fixture": "stream.wasm",
        "wasi_stream_input": "stdin.bin",
        "ramfs_journal_template": "ramfs-tree.img",
    }
    if network is not None:
        metadata["kernel_features"] = ["tls-probe"]
        metadata["network_profile"] = network
    if rebuild_verified:
        metadata["rebuild_verified"] = True

    with TemporaryDirectory(prefix=".clavenar-release-", dir=directory) as staging:
        output = Path(staging) / name
        output.mkdir()
        elf = output / f"{name}.elf"
        copyfile(image, elf)
        (output / metadata["ramfs_journal_template"]).write_bytes(b"CLVRNM07".ljust(9 * 512, b"\0"))
        modules = {name: build_wasm_fixture(output, name) for name in ("lookup", "stdout", "stream")}
        module_pins = {name: sha256(module.read_bytes()).hexdigest() for name, module in modules.items()}
        stream_input = b"AB\n"
        stream_input_pin = sha256(stream_input).hexdigest()
        (output / metadata["wasi_stream_input"]).write_bytes(stream_input)
        metadata["wasm_fixture_sha256"] = module_pins["lookup"]
        metadata["wasi_stdout_fixture_sha256"] = module_pins["stdout"]
        metadata["wasi_stream_fixture_sha256"] = module_pins["stream"]
        metadata["wasi_stream_input_sha256"] = stream_input_pin
        if rebuild_verified:
            with TemporaryDirectory(prefix="clavenar-wasm-rebuild-") as rebuild_dir:
                for fixture, module in modules.items():
                    second = build_wasm_fixture(Path(rebuild_dir), fixture)
                    if module.read_bytes() != second.read_bytes():
                        raise SystemExit(f"{module.name} differs from an independent release build.")
        (output / "build.json").write_text(json.dumps(metadata, indent=2) + "\n")
        instructions = (
            "Run these commands from this directory on a host with QEMU and OpenSBI.\n\n"
            "sha256sum -c SHA256SUMS\n"
            "qemu-system-riscv64 -machine virt -smp 1 -m 128M -bios default -nographic \\\n"
            f"  -nic none -kernel {elf.name}\n\n"
            f"Expect Clavenar kernel booted (v{version}) and the clsh> prompt.\n"
            "Type help for shell commands. Press Ctrl+a, then x, to exit QEMU.\n"
            "\nUse this host command to print the line that loads the lookup module.\n"
            "python3 -c \"from pathlib import Path; print('write --hex /wasm/lookup.wasm', "
            "Path('lookup.wasm').read_bytes().hex())\"\n"
            "\nAt clsh>, run mkdir /wasm and paste the printed line. Then run these commands.\n"
            f"goal create --read-under /wasm --read-bytes {modules['lookup'].stat().st_size} --reply-bytes 4\n"
            "goal grant-file --directory /wasm\n"
            f"agent run hello --wasm-file lookup.wasm --module-sha256 {module_pins['lookup']} --fuel 16 0\n"
            "wait hello\n"
            "recv hello\n"
            "goal close\n"
            "\nExpect Wasm result 42.\n"
            "\nFor the WASI stdout demo, print and paste its write command in the same way.\n"
            "python3 -c \"from pathlib import Path; print('write --hex /wasm/stdout.wasm', "
            "Path('stdout.wasm').read_bytes().hex())\"\n"
            f"\ngoal create --read-under /wasm --read-bytes {modules['stdout'].stat().st_size} --reply-bytes 8\n"
            "goal grant-file --directory /wasm\n"
            f"agent run hello --wasm-file stdout.wasm --module-sha256 {module_pins['stdout']} --wasi-stdout --fuel 64 1\n"
            "wait hello\n"
            "recv hello\n"
            "goal close\n"
            '\nExpect Wasm result 4 and Wasm stdout "Hi\\x1b\\n".\n'
            "\nUse this host command to prepare the pinned stdin-to-stdout demo.\n"
            "python3 -c \"from pathlib import Path; "
            "[print('write --hex /wasm/' + name, Path(name).read_bytes().hex()) "
            "for name in ('stream.wasm', 'stdin.bin')]\"\n"
            "\nPaste both lines at clsh>, then run these commands.\n"
            f"goal create --read-under /wasm --read-bytes {modules['stream'].stat().st_size + len(stream_input)} --reply-bytes 7\n"
            "goal grant-file --directory /wasm\n"
            f"agent run hello --wasm-file stream.wasm --module-sha256 {module_pins['stream']} --fuel 96 "
            f"--wasi-stdin stdin.bin --stdin-sha256 {stream_input_pin} --wasi-stdout\n"
            "wait hello\n"
            "recv hello\n"
            "goal close\n"
            '\nExpect Wasm result 0 and Wasm stdout "AB\\n".\n'
            "\nUse a copy of the blank RamFS journal for reviewed durable publication.\n"
            "cp ramfs-tree.img ramfs-work.img\n"
            "qemu-system-riscv64 -machine virt -smp 1 -m 128M -bios default -nographic \\\n"
            f"  -nic none -kernel {elf.name} -global virtio-mmio.force-legacy=off \\\n"
            "  -drive file=ramfs-work.img,format=raw,if=none,id=journal,cache=writeback \\\n"
            "  -device virtio-blk-device,drive=journal\n"
            "\nExpect durable rename journal ready. Keep ramfs-work.img for the next boot.\n"
        )
        if network is not None:
            instructions += (
                "\nFor native HTTPS, attach VirtIO-net and VirtIO RNG and route the configured peers.\n"
                "See Call MCP across a Linux route in docs/qemu-walkthroughs.md.\n"
            )
        (output / "BOOT.txt").write_text(instructions)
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
    parser.add_argument("--network-profile", type=Path, help="TOML profile for a native TLS build")
    parser.add_argument("--verify-reproducible", action="store_true",
                        help="compare the ELF and any bundled Wasm module with independent builds")
    args = parser.parse_args()
    revision = source_revision() if args.bundle_dir else None
    profile = args.network_profile.absolute() if args.network_profile is not None else None
    network = network_inputs(profile) if profile is not None else None
    target_dir = args.target_dir.resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    # Cargo releases its lock before the packager copies the ELF.
    with (target_dir / ".clavenar-release.lock").open("a") as lock:
        flock(lock, LOCK_EX)
        image = build(target_dir, profile, network)
        if args.verify_reproducible:
            confirm_rebuild(image, profile, network)
        if profile is not None and network_inputs(profile) != network:
            raise SystemExit("The network profile or a trust anchor changed during the release build.")
        if args.bundle_dir:
            if source_revision() != revision:
                raise SystemExit("The Git revision changed during the release build.")
            image = bundle(image, args.bundle_dir.resolve(), revision, network, args.verify_reproducible)
    print(image)


if __name__ == "__main__":
    main()
