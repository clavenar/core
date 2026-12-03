"""Compare pinned QEMU policy receipts from one native source revision."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

PLATFORM = Path(__file__).resolve().parents[1] / "platforms/qemu-riscv64-virt"
sys.path.insert(0, str(PLATFORM))
from boot_bundle import read_limited
from host_json import decode_json
from native_policy import CASES, receipt_verification_host
from qemu_artifacts import policy_cases_sha256, valid_policy_case_names

IDENTITY = ("revision", "core_version", "abi_version", "abi_source_sha256")
MATRIX = {("rv64", "tcg"), ("amd64", "tcg")}


def verified_report(path, expected, expected_cases):
    raw = read_limited(path, 32768)
    if sha256(raw).hexdigest() != expected:
        raise ValueError("native policy receipt differs from its manifest pin")
    report = decode_json(raw)
    receipt_verification_host(report, (*IDENTITY, "architecture", "accelerator", "base_kernel_sha256", "cases"),
                              "native policy")
    cases = report["cases"]
    if (not isinstance(cases, list) or not valid_policy_case_names(cases)
            or policy_cases_sha256(cases) != expected_cases):
        raise ValueError("native policy receipt has an unexpected case set")
    for key, pattern in (("revision", r"[0-9a-f]{40}"), ("core_version", r"[0-9]+\.[0-9]+\.[0-9]+"),
                         ("abi_version", r"[0-9]+\.[0-9]+\.[0-9]+"), ("abi_source_sha256", r"[0-9a-f]{64}"),
                         ("base_kernel_sha256", r"[0-9a-f]{64}")):
        if not isinstance(report[key], str) or re.fullmatch(pattern, report[key]) is None:
            raise ValueError(f"invalid native policy {key}")
    return report


def qualify(artifacts, *, revision=None, require_kvm=False, expected_cases=None):
    case_set = expected_cases if expected_cases is not None else policy_cases_sha256(CASES)
    identities = []
    platforms = {}
    boot_images = {}
    for path, pin in artifacts:
        report = verified_report(path, pin, case_set)
        platform = (report["architecture"], report["accelerator"])
        if (platform not in MATRIX | {("amd64", "kvm")} or platform in platforms):
            raise ValueError("unexpected or repeated native policy platform")
        identity = {key: report[key] for key in IDENTITY}
        if (identities and identity != identities[0]) or (revision and report["revision"] != revision):
            raise ValueError("native policy receipts do not share the approved source and ABI")
        identities.append(identity)
        kernel = report["base_kernel_sha256"]
        if boot_images.setdefault(platform[0], kernel) != kernel:
            raise ValueError("native policy receipts used different base kernels for one architecture")
        platforms[platform] = {"architecture": platform[0], "accelerator": platform[1],
                               "receipt_sha256": pin, "base_kernel_sha256": report["base_kernel_sha256"]}
        if "verification_host" in report:
            platforms[platform]["verification_host"] = report["verification_host"]
    required = MATRIX | ({("amd64", "kvm")} if require_kvm else set())
    if not required <= platforms.keys():
        raise ValueError("native policy receipts do not cover the required platform matrix")
    return {**identities[0], "cases": len(report["cases"]), "case_set_sha256": case_set,
            "platforms": [platforms[key] for key in sorted(platforms)]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", metavar=("FILE", "SHA256"), nargs=2, action="append", required=True)
    parser.add_argument("--revision")
    parser.add_argument("--require-kvm", action="store_true")
    parser.add_argument("--case-set-sha256", help="approve an archived conformance roster")
    args = parser.parse_args()
    try:
        report = qualify(((Path(path), pin) for path, pin in args.receipt),
                         revision=args.revision, require_kvm=args.require_kvm,
                         expected_cases=args.case_set_sha256)
    except (OSError, ValueError, TypeError) as error:
        parser.error(str(error))
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
