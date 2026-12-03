"""Read an approved signed QEMU and Linux deployment qualification."""

from hashlib import sha256
import json
import re

from boot_bundle import read_limited
from boot_images import snapshot
from bundle_archive import MAX_RELEASE_ARCHIVE_BYTES
from host_json import decode_json
from ssh_signatures import MAX_SIGNATURE_BYTES, verify as verify_ssh


QUALIFICATION_NAMESPACE = "deployment-qualification-v1@clavenar.com"
QUALIFICATION_SIGNER = "clavenar-qualification"
MAX_QUALIFICATION_BYTES = 1024 * 1024
PAIRED_CHECKS = {
    "amd64_uefi", "hosted_kvm", "hosted_upgrade", "installed", "native_abi", "native_device_io",
    "native_network", "native_organizer", "native_policy", "native_recovery", "native_upgrade", "portable",
}


def qualification_bytes(report):
    return json.dumps(report, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def qualification_digest(report):
    return sha256(qualification_bytes(report)).hexdigest()


def read_signed_qualification(path, publisher_key):
    return decode_signed_qualification(read_limited(path, MAX_QUALIFICATION_BYTES), publisher_key)


def decode_signed_qualification(data, publisher_key):
    envelope = decode_json(data)
    if (not isinstance(envelope, dict) or set(envelope) != {"version", "report", "signature"}
            or type(envelope["version"]) is not int or envelope["version"] != 1):
        raise ValueError("expected a signed version 1 deployment qualification")
    report, signature = envelope["report"], envelope["signature"]
    if (not isinstance(report, dict) or not isinstance(signature, str) or not signature.isascii()
            or not 1 <= len(signature) <= MAX_SIGNATURE_BYTES
            or not verify_ssh(qualification_bytes(report), signature.encode("ascii"), QUALIFICATION_SIGNER,
                              publisher_key, QUALIFICATION_NAMESPACE)):
        raise ValueError("the deployment qualification differs from the approved signer")
    qualification = report.get("qualification")
    checks = qualification.get("checks") if isinstance(qualification, dict) else None
    if (not isinstance(checks, list) or not all(isinstance(check, str) for check in checks)
            or qualification.get("profile") != "paired-qemu-linux"
            or qualification.get("amd64_accelerator") != "kvm"
            or qualification.get("revision") != report.get("revision")
            or qualification.get("core_version") != report.get("core_version")
            or not PAIRED_CHECKS <= set(checks)):
        raise ValueError("the signed report lacks the paired QEMU and Linux qualification")
    return report


def verify_native_qualification(bundle, report):
    release = bundle.identity
    expected = {"revision": release["revision"], "core_version": release["version"],
                "core_abi_version": release.get("abi_version"), "abi_source_sha256": release.get("abi_source_sha256"),
                "cargo_lock_sha256": release.get("cargo_lock_sha256")}
    pins = {"manifest_sha256": release["manifest_sha256"], "kernel_sha256": bundle.kernel_sha256,
            "initrd_sha256": bundle.initrd_sha256}
    if "publisher_key_sha256" in release:
        pins["publisher_key_sha256"] = release["publisher_key_sha256"]
    native = report.get("native")
    candidate = native.get(bundle.arch) if isinstance(native, dict) else None
    if (any(report.get(field) != value for field, value in expected.items())
            or not isinstance(candidate, dict) or any(candidate.get(field) != value for field, value in pins.items())):
        raise ValueError("the signed qualification differs from the approved native release")
    return qualification_digest(report)


def measured_digest(report, description, *fields):
    pin = report
    for field in fields:
        pin = pin.get(field) if isinstance(pin, dict) else None
    if not isinstance(pin, str) or re.fullmatch(r"[0-9a-f]{64}", pin) is None:
        raise ValueError(f"the signed qualification lacks a {description}")
    return pin


def qualified_snapshot_digest(report, profile, artifact, *fields):
    return measured_digest(report, f"{artifact} digest for {profile}",
                           "acceptance", "native_snapshots", profile, "snapshot", *fields)


def qualified_qemu_digest(report, profile):
    if profile == "hosted-kvm":
        return measured_digest(report, "QEMU executable digest for hosted-kvm",
                               "acceptance", "linear_score", "hosted_kvm", "qemu_sha256")
    return qualified_snapshot_digest(report, profile, "QEMU executable", "runtime", "qemu_sha256")


def archive_approval(archives, label):
    approval = archives.get(label) if isinstance(archives, dict) else None
    if not isinstance(approval, dict):
        raise ValueError(f"the signed {label} archive requires a recorded digest")
    pin, size = approval.get("sha256"), approval.get("bytes")
    if (set(approval) != {"sha256", "bytes"} or not isinstance(pin, str) or re.fullmatch(r"[0-9a-f]{64}", pin) is None
            or type(size) is not int or not 0 < size <= MAX_RELEASE_ARCHIVE_BYTES):
        raise ValueError(f"the signed {label} archive measurement is invalid")
    return approval


def stage_qualified_archive(source, destination, report, labels):
    if source.is_dir():
        raise ValueError("a signed archive measurement requires a compressed release archive")
    archives = report.get("release_archives")
    if not isinstance(archives, dict):
        raise ValueError("the signed report lacks release archive measurements")
    approved = {label: archive_approval(archives, label) for label in labels if label in archives}
    if not approved:
        raise ValueError("the signed report lacks the requested release archive measurement")
    private = snapshot(source, destination, None, maximum=MAX_RELEASE_ARCHIVE_BYTES)
    measured = {"sha256": private.digest, "bytes": private.path.stat().st_size}
    matched = [label for label, approval in approved.items() if measured == approval]
    if len(matched) != 1:
        raise ValueError("the release archive differs from the signed measurement")
    return private.path, matched[0], measured
