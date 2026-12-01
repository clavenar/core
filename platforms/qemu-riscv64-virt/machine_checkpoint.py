"""Bounded local checkpoint images for standalone native machines."""

import os
import stat


SECTOR = 512
HEADER = b"CLVCHK01".ljust(SECTOR, b"\0")
MIN_BYTES = 3 * SECTOR
MAX_BYTES = 1024 * 1024


EMPTY_CHECKPOINT = HEADER.ljust(MIN_BYTES, b"\0")


def checkpoint_image(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not MIN_BYTES <= info.st_size <= MAX_BYTES or info.st_size % SECTOR:
            raise ValueError("expected a sector-aligned local checkpoint image between 1536 bytes and 1 MiB")
        data = source.read(MAX_BYTES + 1)
    if len(data) != info.st_size or data[:SECTOR] != HEADER:
        raise ValueError("invalid native local checkpoint image")
    return data
