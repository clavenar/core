"""Build independently linked programs and boot archives for native QEMU checks."""

from hashlib import sha256
from pathlib import Path
import re
from subprocess import check_output, run

ROOT = Path(__file__).resolve().parents[2]
TARGET = "riscv64gc-unknown-none-elf"
USER_IMAGE_MAX_BYTES = 112 * 1024  # Match the mapped image limit in clv-abi.


def native_abi_sha256(root=ROOT):
    tracked = check_output(["git", "ls-files", "-z", "crates/clv-abi"], cwd=root)
    files = tracked.split(b"\0")[:-1]
    if not files:
        raise ValueError("could not find the tracked native ABI sources")
    digest = sha256(b"clavenar-abi-sources-v1\0")
    for name in sorted(files):
        digest.update(name + b"\0" + sha256((root / name.decode("utf-8")).read_bytes()).digest())
    return digest.hexdigest()


def native_network_cases_sha256(root=ROOT):
    return sha256((root / "tests/native_network_cases.txt").read_bytes()).hexdigest()


def native_policy_cases(root=ROOT):
    cases = tuple((root / "tests/native_policy_cases.txt").read_text(encoding="ascii").splitlines())
    if not valid_policy_case_names(cases):
        raise ValueError("native policy case names must be distinct lowercase method suffixes")
    return cases


def valid_policy_case_names(cases):
    return (bool(cases) and all(isinstance(case, str) and re.fullmatch(r"[a-z0-9_]+", case) for case in cases)
            and len(set(cases)) == len(cases))


def policy_cases_sha256(cases):
    return sha256(b"clavenar-native-policy-v1\0" + "\n".join(cases).encode("ascii")).hexdigest()


def build_cargo_example(target_dir, example, *, target=TARGET, root=ROOT, offline=False):
    amd64 = target == "x86_64-unknown-none"
    script = "external.ld" if amd64 else "user.ld"
    run([
        "cargo", "rustc", "--locked", *(["--offline"] if offline else []), "-p", "clv", "--example", example,
        "--target", target, "--target-dir", target_dir, "--release", "--",
        "-C", f"link-arg=-T{root / 'userspace' / script}",
        "-C", f"link-arg=--defsym=USER_IMAGE_MAX_BYTES={USER_IMAGE_MAX_BYTES}",
        *(["-C", "relocation-model=static"] if amd64 else []),
        "-C", "link-arg=--no-relax", "-C", "link-arg=--strip-all",
    ], cwd=root, check=True)
    return target_dir / target / "release" / "examples" / example


def build_wasm_fixture(directory, name):
    return build_wasm_module(directory, name, f"tests/fixtures/wasm_{name}.rs")


def build_wasm_module(directory, name, source, *, root=ROOT, cfg=()):
    module = directory / f"{name}.wasm"
    source = Path(source)
    # Keep compiler-generated file names stable in an extracted SDK.
    if source.is_relative_to(root):
        source = source.relative_to(root)
    compiler_cfg = [value for flag in cfg for value in ("--cfg", flag)]
    run([
        "rustc", "--edition", "2024", "--target", "wasm32-unknown-unknown", "--crate-type", "cdylib",
        "-C", "panic=abort", "-C", "opt-level=s", "-Clink-arg=-z", "-Clink-arg=stack-size=1024",
        "-Clink-arg=--max-memory=65536", "-Clink-arg=--strip-all", "-Clink-arg=--compress-relocations",
        *compiler_cfg, source, "-o", str(module),
    ], cwd=root, check=True)
    return module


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
