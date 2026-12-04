"""Assemble the dependency-free source workspace for native SDK programs."""

from io import BytesIO
from pathlib import Path
from subprocess import check_output, run
from tarfile import TarInfo, USTAR_FORMAT, open as open_tar
from tempfile import TemporaryDirectory

from boot_bundle import PORTABLE_SCORE_INPUTS
from qemu_artifacts import ROOT, build_cargo_example, build_wasm_module


WORKSPACE = """\
[workspace]
members = ["crates/clv-abi", "crates/clv-wasm", "native/kernel/portable", "userspace/libclv"]
resolver = "3"

[profile.release]
panic = "abort"

[profile.release.package.clv]
opt-level = "z"

[profile.release.package.clv-wasm]
opt-level = "z"
"""

SOURCES = (
    "crates/clv-abi", "crates/clv-wasm", "native/kernel/portable", "userspace/libclv",
    "userspace/portable/linear_score.rs", "userspace/portable/quantized_network.rs",
    "userspace/user.ld", "userspace/external.ld", "rust-toolchain.toml",
    "tests/fixtures/abi_probe.rs", "tests/fixtures/goal_layout_probe.rs",
    "tests/fixtures/fault_hello.rs", "tests/fixtures/simd_probe.rs",
)


def build_score_module(directory, name, *, root=ROOT):
    cfg = {"float_score": ("float_model", "float_dot"), "simd_score": ("simd_model",),
           "network_score": ("compact_network",)}.get(name, ())
    return build_wasm_module(directory, name, root / "userspace/portable/linear_score.rs", root=root, cfg=cfg)


def build_sdk(root, destination, *, example_target=None, examples=()):
    tracked = check_output(["git", "ls-files", "-z", "--", *SOURCES], cwd=root)
    files = [Path(name.decode("utf-8")) for name in tracked.split(b"\0")[:-1]]
    with TemporaryDirectory(prefix="clv-native-sdk-") as temporary:
        sdk = Path(temporary)
        for path in files:
            target = sdk / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((root / path).read_bytes())
        (sdk / "Cargo.toml").write_text(WORKSPACE, encoding="ascii")
        run(["cargo", "generate-lockfile", "--offline"], cwd=sdk, check=True)
        with open_tar(destination, "w", format=USTAR_FORMAT) as archive:
            for path in sorted([*files, Path("Cargo.toml"), Path("Cargo.lock")]):
                contents = (sdk / path).read_bytes()
                entry = TarInfo(path.as_posix())
                entry.mode = 0o644
                entry.size = len(contents)
                archive.addfile(entry, BytesIO(contents))
        if example_target is not None:
            rebuilt = {
                name: build_cargo_example(sdk / "build", name, target=example_target,
                                          root=sdk, offline=True).read_bytes()
                for name in examples
            }
            for name in PORTABLE_SCORE_INPUTS:
                rebuilt[name] = build_score_module(sdk, name, root=sdk).read_bytes()
            return rebuilt
