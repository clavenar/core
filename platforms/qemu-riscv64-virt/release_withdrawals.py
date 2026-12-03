"""Verify publisher-signed withdrawals of release checksum manifests."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import re

from boot_bundle import load_publisher_key, read_limited
from boot_images import digest_argument
from host_json import decode_json
from ssh_signatures import MAX_SIGNATURE_BYTES, verify as verify_ssh


WITHDRAWALS_NAMESPACE = "release-withdrawals-v1@clavenar.com"
WITHDRAWALS_SIGNER = "clavenar-release-withdrawals"
MAX_WITHDRAWALS_BYTES = 128 * 1024


@dataclass(frozen=True)
class ReleaseWithdrawals:
    manifests: frozenset[str]
    sha256: str
    path: Path
    signature_path: Path
    signature_sha256: str
    publisher_key: str

    def check(self, manifest):
        if manifest in self.manifests:
            raise ValueError(f"release manifest {manifest} is withdrawn")


def add_withdrawal_options(parser):
    parser.add_argument("--release-withdrawals", type=Path, help="signed list of withdrawn release manifests")
    parser.add_argument("--release-withdrawals-publisher-key", type=Path, help="approved Ed25519 key for release withdrawals")
    parser.add_argument("--release-withdrawals-sha256", type=digest_argument, help="approved SHA-256 of the withdrawal list")


def load_withdrawals(path, key_path, *, expected_sha256=None):
    if (path is None) != (key_path is None):
        raise ValueError("--release-withdrawals and --release-withdrawals-publisher-key are used together")
    if path is None:
        if expected_sha256 is not None:
            raise ValueError("--release-withdrawals-sha256 requires a signed withdrawal list")
        return None
    key = load_publisher_key(key_path)
    signature_path = path.with_name(path.name + ".sig").resolve()
    path = path.resolve()
    payload = read_limited(path, MAX_WITHDRAWALS_BYTES)
    digest = sha256(payload).hexdigest()
    if expected_sha256 is not None and digest != expected_sha256:
        raise ValueError("the release withdrawals differ from the approved SHA-256 digest")
    signature = read_limited(signature_path, MAX_SIGNATURE_BYTES)
    if not verify_ssh(payload, signature, WITHDRAWALS_SIGNER, key, WITHDRAWALS_NAMESPACE):
        raise ValueError("the release withdrawals differ from the approved signer")
    record = decode_json(payload)
    if (not isinstance(record, dict) or set(record) != {"version", "withdrawn_manifests"}
            or type(record["version"]) is not int or record["version"] != 1):
        raise ValueError("expected a version 1 release withdrawal list")
    manifests = record["withdrawn_manifests"]
    if (not isinstance(manifests, list)
            or not all(isinstance(pin, str) and re.fullmatch(r"[a-f0-9]{64}", pin) for pin in manifests)
            or len(manifests) != len(set(manifests))):
        raise ValueError("expected distinct withdrawn release manifest digests")
    return ReleaseWithdrawals(manifests=frozenset(manifests), sha256=digest,
                              path=path, signature_path=signature_path, signature_sha256=sha256(signature).hexdigest(),
                              publisher_key=key)
