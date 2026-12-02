"""Run native network checks and retain host-observed, revision-bound evidence."""

import argparse
from hashlib import file_digest
import json
from pathlib import Path
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "platforms" / "qemu-riscv64-virt"))
import network_fixture as fixture
from native_policy import source_identity
from qemu_artifacts import valid_policy_case_names

CASE_FILE = ROOT / "tests/native_network_cases.txt"
MATRIX = {("rv64", "tcg"), ("amd64", "tcg"), ("amd64", "kvm")}


def required_cases():
    rows = {mode: [] for mode in fixture.MODES}
    for line in CASE_FILE.read_text(encoding="ascii").splitlines():
        mode, case = line.split()
        rows[mode].append(case)
    if not any(rows.values()) or any(cases and not valid_policy_case_names(cases) for cases in rows.values()):
        raise ValueError("the native network roster contains invalid case names")
    return {mode: set(cases) for mode, cases in rows.items()}


def require_observations(mode, observed):
    missing = required_cases()[mode] - observed
    if missing:
        raise ValueError(f"{mode} did not verify {', '.join(sorted(missing))}")


def run_profile(mode):
    identity = source_identity(ROOT)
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
    require_observations(mode, cases)
    return {
        "schema": 1, **identity, "architecture": architecture, "accelerator": accelerator,
        "mode": mode, "cases": sorted(cases), "booted_kernel_sha256": sorted(boot_images),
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
