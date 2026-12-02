"""Open one preconfigured Linux TAP interface for a native QEMU guest."""

from argparse import ArgumentTypeError
from contextlib import contextmanager
from fcntl import ioctl
import os
import re
from socket import if_nametoindex
from struct import pack_into
import sys


# Linux if_tun.h and if.h. TUNSETIFF accepts an ifreq with a 16-byte name.
TUNSETIFF = 0x400454CA
IFF_TAP = 0x0002
IFF_NO_PI = 0x1000


def tap_name(value):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", value):
        raise ArgumentTypeError("expected a Linux TAP interface name")
    return value


def validate_tap(name):
    if sys.platform != "linux" or not if_nametoindex(name):
        raise ValueError("native TAP requires an existing Linux interface")


@contextmanager
def tap_descriptor(name):
    if name is None:
        yield None
        return
    validate_tap(name)
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        # Keep the trailing ifreq union and architecture padding available.
        request = bytearray(64)
        pack_into("16sH", request, 0, name.encode("ascii"), IFF_TAP | IFF_NO_PI)
        ioctl(fd, TUNSETIFF, request)
        yield fd
    finally:
        os.close(fd)
