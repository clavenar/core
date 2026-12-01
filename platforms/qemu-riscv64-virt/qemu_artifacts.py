"""Build independently linked programs and boot archives for RV64 checks."""

from pathlib import Path
from subprocess import run

ROOT = Path(__file__).resolve().parents[2]
TARGET = "riscv64gc-unknown-none-elf"


def build_cargo_example(target_dir, example):
    run([
        "cargo", "rustc", "--locked", "-p", "clv", "--example", example,
        "--target", TARGET, "--target-dir", target_dir, "--release", "--",
        "-C", f"link-arg=-T{ROOT / 'userspace' / 'user.ld'}",
        "-C", "link-arg=--defsym=USER_IMAGE_MAX_BYTES=65536",
        "-C", "link-arg=--no-relax", "-C", "link-arg=--strip-all",
    ], cwd=ROOT, check=True)
    return target_dir / TARGET / "release" / "examples" / example


def newc_archive(files):
    archive = bytearray()

    def append(name, contents, mode, inode):
        fields = (inode, mode, 0, 0, 1, 0, len(contents), 0, 0, 0, 0, len(name) + 1, 0)
        archive.extend(b"070701")
        archive.extend("".join(f"{word:08x}" for word in fields).encode("ascii"))
        archive.extend(name + b"\0")
        archive.extend(b"\0" * (-len(archive) % 4))
        archive.extend(contents)
        archive.extend(b"\0" * (-len(archive) % 4))

    for inode, (name, contents) in enumerate(files, 1):
        append(name, contents, 0o100755, inode)
    append(b"TRAILER!!!", b"", 0, 0)
    archive.extend(b"\0" * (-len(archive) % 512))
    return bytes(archive)
