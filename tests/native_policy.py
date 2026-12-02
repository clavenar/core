"""Goal and user-mode behavior required on both native architectures."""

from hashlib import file_digest
import json
from pathlib import Path
from subprocess import check_output
import tomllib

CASES = tuple((Path(__file__).with_name("native_policy_cases.txt")).read_text().splitlines())


def source_identity(root):
    revision = check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    if check_output(["git", "status", "--porcelain", "--untracked-files=no"], cwd=root):
        raise ValueError("a native policy receipt requires a clean tracked checkout")
    versions = {}
    for key, path in (("core_version", "native/kernel/Cargo.toml"), ("abi_version", "crates/clv-abi/Cargo.toml")):
        with (root / path).open("rb") as manifest:
            versions[key] = tomllib.load(manifest)["package"]["version"]
    from qemu_artifacts import native_abi_sha256

    return {"revision": revision, "abi_source_sha256": native_abi_sha256(root), **versions}


def write_report(root, destination, identity, kernel, arch, accel):
    if source_identity(root) != identity:
        raise ValueError("source identity changed during native policy verification")
    with kernel.open("rb") as executable:
        boot = file_digest(executable, "sha256").hexdigest()
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    report = {"schema": 1, **identity, "architecture": arch, "accelerator": accel,
              "base_kernel_sha256": boot, "cases": list(CASES)}
    destination.write_text(json.dumps(report, sort_keys=True) + "\n")
