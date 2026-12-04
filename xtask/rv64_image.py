"""Assemble the native RV64 flat image and optional U-Boot volume."""

import os
from pathlib import Path
from shutil import copyfile
from struct import Struct
from subprocess import run
from tempfile import TemporaryDirectory

from boot_bundle import RV64_BOOT_VOLUME
from uboot_media import SD_INPUT_FILE, extlinux_config


ELF_HEADER = Struct("<16sHHIQQQIHHHHHH")
PROGRAM_HEADER = Struct("<IIQQQQQQ")
IMAGE_HEADER = Struct("<IIQQQIIQQII")
KERNEL_BASE = 0x80200000
MAX_IMAGE_BYTES = 8 * 1024 * 1024


def build_rv64_image(elf):
    data = elf.read_bytes()
    if len(data) < ELF_HEADER.size:
        raise ValueError("the RV64 ELF header is truncated")
    ident, kind, machine, version, entry, headers, _, _, header_size, segment_size, count, *_ = (
        ELF_HEADER.unpack_from(data)
    )
    if (ident[:7] != b"\x7fELF\x02\x01\x01" or (kind, machine, version) != (2, 243, 1)
            or entry != KERNEL_BASE or header_size != ELF_HEADER.size
            or segment_size != PROGRAM_HEADER.size or not 1 <= count <= 16
            or not header_size <= headers <= len(data) - count * segment_size):
        raise ValueError("invalid native RV64 ELF layout for a flat boot image")
    spans = []
    for index in range(count):
        segment, _, file_start, base, physical, file_size, memory_size, _ = PROGRAM_HEADER.unpack_from(
            data, headers + index * segment_size
        )
        if segment != 1:
            continue
        start = base - KERNEL_BASE
        if (physical != base or not 0 <= start < start + memory_size <= MAX_IMAGE_BYTES
                or not file_size <= memory_size or file_start + file_size > len(data)):
            raise ValueError("invalid native RV64 load segment")
        spans.append((start, start + memory_size, file_start, file_size))
    spans.sort()
    if not spans or spans[0][0] != 0:
        raise ValueError("the RV64 boot image must start at the kernel entry")
    if any(first[1] > second[0] for first, second in zip(spans, spans[1:])):
        raise ValueError("overlapping load segments in the RV64 kernel")
    image = bytearray(spans[-1][1])
    for start, _, file_start, size in spans:
        image[start:start + size] = data[file_start:file_start + size]
    if len(image) < IMAGE_HEADER.size:
        raise ValueError("the RV64 Image boot header is truncated")
    _, _, offset, size, flags, version, reserved1, reserved2, magic, magic2, reserved3 = IMAGE_HEADER.unpack_from(image)
    if ((offset, size, flags, version, reserved1, reserved2, reserved3)
            != (0x200000, len(image), 0, 2, 0, 0, 0) or (magic, magic2) != (0x5643534952, 0x05435352)):
        raise ValueError("the kernel does not contain its matching RISC-V Image v0.2 header")
    return image


def build_uboot_media(directory, kernel, initrd, *, source_date, revision, sd_input=None, gem_loopback=False,
                      gem_network=False, gem_boot_data=False):
    volume = directory / RV64_BOOT_VOLUME
    environment = os.environ | {"SOURCE_DATE_EPOCH": str(source_date), "TZ": "UTC"}
    with TemporaryDirectory(prefix="uboot-volume-", dir=directory.parent) as scratch:
        work = Path(scratch)
        config = work / "extlinux.conf"
        config.write_bytes(extlinux_config(gem_loopback=gem_loopback, gem_network=gem_network,
                                           gem_boot_data=gem_boot_data))
        assets = [work / "clavenar.Image", work / "portable.cpio"]
        for asset, destination in zip((kernel, initrd), assets, strict=True):
            copyfile(asset, destination)
        if sd_input is not None:
            boot_input = work / SD_INPUT_FILE
            boot_input.write_bytes(sd_input)
            assets.append(boot_input)
        for asset in work.iterdir():
            os.utime(asset, (source_date, source_date))
        commands = (
            ["mformat", "-i", volume, "-t", "64", "-h", "16", "-n", "32",
             "-v", "CLAVENAR", "-N", "0x" + revision[:8], "-C", "::"],
            ["mmd", "-i", volume, "::/extlinux"],
            ["mcopy", "-m", "-i", volume, config, "::/extlinux/extlinux.conf"],
            ["mcopy", "-m", "-i", volume, *assets, "::/"],
        )
        for command in commands:
            run(command, env=environment, check=True)
    return volume
