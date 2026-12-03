"""Measure the private boot files that the QEMU worker will actually open."""

from argparse import ArgumentTypeError
from hashlib import sha256
import os
from pathlib import Path
import stat
from typing import NamedTuple


class BootFile(NamedTuple):
    path: Path
    digest: str


def digest_argument(value):
    if len(value) != 64 or any(c not in "0123456789abcdefABCDEF" for c in value):
        raise ArgumentTypeError("expected a 64-digit SHA-256 digest")
    return value.lower()


def snapshot(source, destination, expected, *, maximum=None, executable=False):
    digest = sha256()
    size = 0
    with os.fdopen(os.open(source, os.O_RDONLY | os.O_NONBLOCK), "rb") as original:
        info = os.fstat(original.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"{source.name} must be a regular boot file")
        if maximum is not None and info.st_size > maximum:
            raise ValueError(f"{source.name} exceeds its boot file size limit")
        with destination.open("xb") as image:
            while chunk := original.read(1024 * 1024):
                size += len(chunk)
                if maximum is not None and size > maximum:
                    raise ValueError(f"{source.name} exceeds its boot file size limit")
                image.write(chunk)
                digest.update(chunk)
    measured = digest.hexdigest()
    if expected is not None and measured != expected:
        raise ValueError(f"{destination.name} SHA-256 mismatch")
    destination.chmod(0o500 if executable else 0o400)
    return BootFile(destination, measured)
