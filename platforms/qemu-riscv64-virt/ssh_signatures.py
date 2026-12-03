"""Sign and verify measured artifacts with OpenSSH Ed25519 keys."""

from base64 import b64decode
from pathlib import Path
from subprocess import TimeoutExpired, run
from tempfile import TemporaryDirectory

MAX_SIGNATURE_BYTES = 2048
ED25519_KEY_PREFIX = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"


def valid_public_key(key):
    if not isinstance(key, str):
        return False
    algorithm, _, encoded = key.partition(" ")
    if algorithm != "ssh-ed25519" or len(encoded) != 68:
        return False
    try:
        blob = b64decode(encoded, validate=True)
    except ValueError:
        return False
    return blob.startswith(ED25519_KEY_PREFIX) and len(blob) == len(ED25519_KEY_PREFIX) + 32


def parse_public_key(data):
    """Normalize a single OpenSSH public key and discard its optional comment."""
    lines = data.decode("ascii").splitlines()
    parts = lines[0].split(None, 2) if len(lines) == 1 else ()
    key = " ".join(parts[:2])
    return key if valid_public_key(key) else None


def sign(data, key_path, namespace):
    try:
        result = run(["ssh-keygen", "-Y", "sign", "-f", key_path, "-n", namespace],
                     input=data, capture_output=True, timeout=30)
    except (OSError, TimeoutExpired) as error:
        raise ValueError(f"OpenSSH signing failed: {error}") from error
    if result.returncode or not 1 <= len(result.stdout) <= MAX_SIGNATURE_BYTES:
        raise ValueError("OpenSSH did not produce an artifact signature")
    return result.stdout


def verify(data, signature, identity, public_key, namespace):
    if (not valid_public_key(public_key) or not identity or any(char.isspace() for char in identity)
            or not 1 <= len(signature) <= MAX_SIGNATURE_BYTES):
        return False
    with TemporaryDirectory(prefix="clv-ssh-signature-") as work:
        signature_path = Path(work) / "artifact.sig"
        allowed = Path(work) / "allowed_signers"
        signature_path.write_bytes(signature)
        allowed.write_text(f"{identity} {public_key}\n", encoding="ascii")
        try:
            result = run(["ssh-keygen", "-Y", "verify", "-I", identity, "-f", allowed,
                          "-n", namespace, "-s", signature_path],
                         input=data, capture_output=True, timeout=5)
        except (OSError, TimeoutExpired) as error:
            raise ValueError(f"OpenSSH verification failed: {error}") from error
    return result.returncode == 0
