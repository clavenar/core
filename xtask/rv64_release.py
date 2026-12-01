"""Build the default RV64 release ELF from the pinned Rust toolchain."""

import argparse
import os
from pathlib import Path
from subprocess import run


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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path, default=ROOT / "target/rv64-release")
    args = parser.parse_args()
    print(build(args.target_dir.resolve()))


if __name__ == "__main__":
    main()
