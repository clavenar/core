"""Run native network checks and retain host-observed, revision-bound evidence."""

import argparse
from hashlib import file_digest, sha256
from itertools import product
import json
from pathlib import Path
import re
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "platforms" / "qemu-riscv64-virt"))
import network_fixture as fixture
from boot_bundle import read_limited
from host_json import decode_json
from native_policy import CASES, receipt_verification_host, source_identity, verification_host
from qemu_artifacts import policy_cases_sha256, valid_policy_case_names
from verify_native_policy import IDENTITY, verified_report

CASE_FILE = ROOT / "tests/native_network_cases.txt"
ARCHIVED_ROSTERS = ROOT / "tests/native_network_rosters"
TCG_MATRIX = {("rv64", "tcg"), ("amd64", "tcg")}
MATRIX = TCG_MATRIX | {("amd64", "kvm")}


def load_roster(expected_sha256=None):
    raw = CASE_FILE.read_bytes()
    digest = sha256(raw).hexdigest()
    if expected_sha256 is not None and digest != expected_sha256:
        if not isinstance(expected_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
            raise ValueError("invalid measured network case roster digest")
        try:
            raw = (ARCHIVED_ROSTERS / f"{expected_sha256}.txt").read_bytes()
        except FileNotFoundError as error:
            raise ValueError("the measured network case roster is unavailable") from error
        digest = sha256(raw).hexdigest()
        if digest != expected_sha256:
            raise ValueError("the archived network case roster differs from its measured digest")
    rows = {mode: [] for mode in fixture.MODES}
    for line in raw.decode("ascii").splitlines():
        mode, case = line.split()
        rows[mode].append(case)
    if not any(rows.values()) or any(cases and not valid_policy_case_names(cases) for cases in rows.values()):
        raise ValueError("the native network roster contains invalid case names")
    return {mode: set(cases) for mode, cases in rows.items()}, digest


def pinned_observation(path, pin, identity, roster, roster_sha256):
    raw = read_limited(path, 32768)
    if sha256(raw).hexdigest() != pin:
        raise ValueError("the native network receipt differs from its manifest pin")
    report = decode_json(raw)
    host = receipt_verification_host(report, (*IDENTITY, "architecture", "accelerator", "mode", "cases",
                                             "booted_kernel_sha256", "roster_sha256"), "native network")
    if {key: report[key] for key in IDENTITY} != identity:
        raise ValueError("the native network receipt identifies a different release or ABI")
    if report["roster_sha256"] != roster_sha256:
        raise ValueError("the native network receipt identifies a different case roster")
    mode = report["mode"]
    if not isinstance(mode, str) or mode not in roster:
        raise ValueError("the native network receipt has an unknown mode")
    profile = (report["architecture"], report["accelerator"])
    if not all(isinstance(item, str) for item in profile) or profile not in MATRIX:
        raise ValueError("the native network receipt has an unsupported architecture or accelerator")
    cases = report["cases"]
    if (not isinstance(cases, list) or not valid_policy_case_names(cases)
            or not roster[mode] <= set(cases)):
        raise ValueError(f"{mode} has missing or invalid native network cases")
    images = report["booted_kernel_sha256"]
    if (not isinstance(images, list) or not images
            or any(not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest) for digest in images)
            or len(images) != len(set(images))):
        raise ValueError("the native network receipt lacks a valid boot image inventory")
    observation = {
        "mode": mode, "architecture": profile[0], "accelerator": profile[1],
        "receipt_sha256": pin, "booted_kernel_sha256": images,
        "observed_cases": len(cases),
    }
    if host is not None:
        observation["verification_host"] = host
    return (mode, *profile), observation


def qualify(receipts, identity, *, require_kvm=False, expected_roster=None):
    roster, roster_sha256 = load_roster(expected_roster)
    observations = {}
    for path, pin in receipts:
        key, observation = pinned_observation(path, pin, identity, roster, roster_sha256)
        if key in observations:
            raise ValueError("a native network mode and platform appear more than once")
        observations[key] = observation
    modes = {mode for mode, cases in roster.items() if cases} | {key[0] for key in observations}
    profiles = MATRIX if require_kvm else TCG_MATRIX
    required = {(mode, *profile) for mode, profile in product(modes, profiles)}
    missing = required - observations.keys()
    if missing:
        detail = ", ".join("/".join(key) for key in sorted(missing))
        raise ValueError(f"the native network receipt matrix is incomplete: {detail}")
    return {
        **identity,
        "required_cases": sum(len(cases) for cases in roster.values()),
        "roster_sha256": roster_sha256,
        "profiles": [observations[key] for key in sorted(observations)],
    }


def reuse_coverage(downloads, output, attempt):
    identity = source_identity(ROOT)
    arch, accel = fixture.arch, fixture.accel
    roster, roster_sha256 = load_roster()
    case_set = policy_cases_sha256(CASES)
    directories = [downloads / f"native-coverage-{arch}-{accel}-attempt-{number}"
                   for number in range(attempt - 1, 0, -1)]
    # The artifact action extracts a single matching archive directly into the destination.
    directories.append(downloads)
    files = {"policy.json": None} | {f"network-{mode}.json": mode for mode, cases in roster.items() if cases}
    for directory in directories:
        for name, mode in files.items():
            path, destination = directory / name, output / name
            if not path.is_file() or destination.exists():
                continue
            try:
                content = read_limited(path, 32768)
                pin = sha256(content).hexdigest()
                if mode is None:
                    report = verified_report(path, pin, case_set)
                    if any(report[field] != identity[field] for field in IDENTITY):
                        raise ValueError("different source revision or ABI")
                    profile = None, report["architecture"], report["accelerator"]
                else:
                    profile, _ = pinned_observation(path, pin, identity, roster, roster_sha256)
                if profile != (mode, arch, accel):
                    raise ValueError("different native profile or network mode")
            except (OSError, ValueError, TypeError) as error:
                print(f"Rerunning {name} after rejecting a prior receipt: {error}", file=sys.stderr)
                continue
            with destination.open("xb") as retained:
                retained.write(content)
            print(f"Reused {name} from an earlier attempt")


def run_profile(mode):
    identity = source_identity(ROOT)
    roster, roster_sha256 = load_roster()
    architecture, accelerator = fixture.arch, fixture.accel
    if (architecture, accelerator) not in MATRIX:
        raise ValueError("unsupported native network profile")
    cases, boot_images = set(), set()
    original_verified, original_boot = fixture.verified, fixture.boot

    def observe(case, message):
        cases.add(case.replace("-", "_"))
        original_verified(case, message)

    def boot(image, **options):
        with Path(image).open("rb") as kernel:
            boot_images.add(file_digest(kernel, "sha256").hexdigest())
        return original_boot(image, **options)

    # These hooks capture host assertions and the boot artifact. The guest transcript
    # cannot write its own evidence record.
    with patch.object(fixture, "verified", observe), patch.object(fixture, "boot", boot):
        fixture.run_mode(mode)
    if source_identity(ROOT) != identity:
        raise ValueError("source identity changed during native network verification")
    if not boot_images or not valid_policy_case_names(cases):
        raise ValueError("native network checks did not confirm a boot and host observations")
    missing = roster[mode] - cases
    if missing:
        raise ValueError(f"{mode} did not verify {', '.join(sorted(missing))}")
    return {
        "schema": 2, **identity, "architecture": architecture, "accelerator": accelerator,
        "mode": mode, "cases": sorted(cases), "booted_kernel_sha256": sorted(boot_images),
        "roster_sha256": roster_sha256, "verification_host": verification_host(),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=fixture.MODES)
    parser.add_argument("--receipt", required=True, type=Path)
    args = parser.parse_args()
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    evidence = run_profile(args.mode)
    with args.receipt.open("x", encoding="utf-8") as file:
        json.dump(evidence, file, sort_keys=True)
        file.write("\n")


if __name__ == "__main__":
    main()
