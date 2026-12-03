"""Goal and user-mode behavior required on both native architectures."""

from hashlib import file_digest
import json
from os import uname
from pathlib import Path
from platform import freedesktop_os_release
from subprocess import check_output
import tomllib

from qemu_artifacts import native_abi_sha256, native_policy_cases

CASES = native_policy_cases()


def verification_host():
    kernel = uname()
    result = {"system": kernel.sysname, "kernel_release": kernel.release, "architecture": kernel.machine}
    try:
        release = freedesktop_os_release()
    except OSError:
        return result
    result["distribution"] = {key.lower(): release[key] for key in ("ID", "VERSION_ID") if key in release}
    return result


def receipt_verification_host(report, fields, label):
    schema = report.get("schema") if isinstance(report, dict) else None
    if type(schema) is not int or schema not in (1, 2):
        raise ValueError(f"the {label} receipt has an unexpected schema")
    expected = set(fields) | {"schema"}
    if schema == 2:
        expected.add("verification_host")
    if report.keys() != expected:
        raise ValueError(f"the {label} receipt has an unexpected schema")
    if schema == 1:
        return None
    host = report["verification_host"]
    required = {"system", "kernel_release", "architecture"}
    if not isinstance(host, dict) or not required <= host.keys() <= required | {"distribution"}:
        raise ValueError(f"the {label} receipt has an invalid verification host")
    distribution = host.get("distribution", {})
    if not isinstance(distribution, dict) or distribution.keys() - {"id", "version_id"}:
        raise ValueError(f"the {label} receipt has an invalid verification distribution")
    values = [host[key] for key in required] + list(distribution.values())
    if any(not isinstance(value, str) or not 1 <= len(value) <= 128 or not value.isprintable() for value in values):
        raise ValueError(f"the {label} receipt has an invalid verification host value")
    return host


def source_identity(root):
    revision = check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    if check_output(["git", "status", "--porcelain", "--untracked-files=no"], cwd=root):
        raise ValueError("a native policy receipt requires a clean tracked checkout")
    versions = {}
    for key, path in (("core_version", "native/kernel/Cargo.toml"), ("abi_version", "crates/clv-abi/Cargo.toml")):
        with (root / path).open("rb") as manifest:
            versions[key] = tomllib.load(manifest)["package"]["version"]
    return {"revision": revision, "abi_source_sha256": native_abi_sha256(root), **versions}


def write_report(root, destination, identity, kernel, arch, accel):
    if source_identity(root) != identity:
        raise ValueError("source identity changed during native policy verification")
    with kernel.open("rb") as executable:
        boot = file_digest(executable, "sha256").hexdigest()
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    report = {"schema": 2, **identity, "architecture": arch, "accelerator": accel,
              "base_kernel_sha256": boot, "cases": list(CASES), "verification_host": verification_host()}
    destination.write_text(json.dumps(report, sort_keys=True) + "\n")
