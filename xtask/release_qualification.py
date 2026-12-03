"""Read an approved signed QEMU and Linux deployment qualification."""

import json

from boot_bundle import read_limited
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


def read_signed_qualification(path, publisher_key):
    envelope = decode_json(read_limited(path, MAX_QUALIFICATION_BYTES))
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
