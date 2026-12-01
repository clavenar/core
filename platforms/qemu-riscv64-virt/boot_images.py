"""Measure the private boot files that the QEMU worker will actually open."""

from argparse import ArgumentTypeError
from hashlib import sha256
from pathlib import Path
from typing import NamedTuple


class BootFile(NamedTuple):
    path: Path
    digest: str


def digest_argument(value):
    if len(value) != 64 or any(c not in "0123456789abcdefABCDEF" for c in value):
        raise ArgumentTypeError("expected a 64-digit SHA-256 digest")
    return value.lower()


def snapshot(source, destination, expected):
    digest = sha256()
    with source.open("rb") as original, destination.open("xb") as image:
        while chunk := original.read(1024 * 1024):
            image.write(chunk)
            digest.update(chunk)
    destination.chmod(0o400)
    measured = digest.hexdigest()
    if expected is not None and measured != expected:
        raise ValueError(f"{destination.name} SHA-256 mismatch")
    return BootFile(destination, measured)
