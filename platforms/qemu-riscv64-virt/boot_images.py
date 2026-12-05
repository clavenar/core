"""Measure the private boot files that the QEMU worker will actually open."""

from argparse import ArgumentTypeError
from contextlib import contextmanager
import fcntl
from hashlib import file_digest, sha256
import os
from pathlib import Path
import stat
from typing import NamedTuple


class BootFile(NamedTuple):
    path: Path
    digest: str


def boot_file_seals():
    if not hasattr(os, "memfd_create"):
        raise OSError("the Secret initrd requires Linux memory files")
    return fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE


@contextmanager
def sealed_boot_file(data):
    seals = boot_file_seals()
    fd = os.memfd_create("clavenar-initrd", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    with os.fdopen(fd, "wb") as file:
        file.write(data)
        file.flush()
        os.fchmod(fd, 0o400)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
        yield BootFile(Path(f"/proc/{os.getpid()}/fd/{fd}"), sha256(data).hexdigest())


def verify_sealed_boot_file(source, expected):
    required = boot_file_seals()
    with os.fdopen(os.open(source, os.O_RDONLY | os.O_NONBLOCK), "rb") as file:
        seals = fcntl.fcntl(file.fileno(), fcntl.F_GET_SEALS)
        if seals & required != required:
            raise ValueError("the Secret initrd must be a sealed memory file")
        measured = file_digest(file, "sha256").hexdigest()
    if measured != expected:
        raise ValueError("the Secret initrd differs from its approval")
    return BootFile(source, measured)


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
