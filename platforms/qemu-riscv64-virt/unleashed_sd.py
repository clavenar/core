"""Compose the HiFive Unleashed SD boot partitions and check their contents."""

from hashlib import file_digest, sha256
from struct import Struct, pack
from uuid import NAMESPACE_URL, UUID, uuid5
from zlib import crc32

from uboot_media import VOLUME_BYTES


SD_IMAGE = "clavenar-sifive-unleashed-sd.img"
SD_SPL = "sifive-unleashed-spl.bin"
SD_FORMAT = "sifive-unleashed-gpt"
SD_BYTES = 32 * 1024 * 1024
SECTOR_BYTES = 512
SPL_MAX_BYTES = 1024 * 1024
FIT_MAX_BYTES = 8 * 1024 * 1024
FDT_MAGIC = b"\xd0\x0d\xfe\xed"

ENTRY = Struct("<16s16sQQQ72s")
HEADER = Struct("<8sIIIIQQQQ16sQIII")
ENTRY_COUNT = 128
ENTRY_BYTES = ENTRY.size * ENTRY_COUNT
ENTRY_SECTORS = ENTRY_BYTES // SECTOR_BYTES
LAST_SECTOR = SD_BYTES // SECTOR_BYTES - 1
FIRST_USABLE = 2 + ENTRY_SECTORS
BACKUP_ENTRIES = LAST_SECTOR - ENTRY_SECTORS

# The HiFive Unleashed ROM loads SPL from sector 34.
SPL_START = FIRST_USABLE
FIT_START = SPL_START + SPL_MAX_BYTES // SECTOR_BYTES
VOLUME_START = 10 * 1024 * 1024 // SECTOR_BYTES
PARTITIONS = (
    (SPL_START, FIT_START - 1, "5b193300-fc78-40cd-8002-e86c45580b47", "u-boot-spl", 0),
    (FIT_START, VOLUME_START - 1, "2e54b353-1271-4842-806f-e436d6af6985", "u-boot-fit", 0),
    (VOLUME_START, VOLUME_START + VOLUME_BYTES // SECTOR_BYTES - 1,
     "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", "clavenar", 4),
)


def valid_gem_loopback(receipt):
    return (isinstance(receipt, dict) and receipt.keys() == {"frames", "bytes", "elapsed_ns"}
            and all(type(value) is int for value in receipt.values())
            and (receipt["frames"], receipt["bytes"]) == (4, 2213)
            and 0 < receipt["elapsed_ns"] < 2**64)


def boot_firmware(release):
    media = release.get("unleashed_sd")
    if media is None:
        return None
    return {"medium": "unleashed-sd", "code_sha256": media["spl_sha256"], "fit_sha256": media["fit_sha256"],
            "image_sha256": media["sha256"], "kernel_image_sha256": release["uboot_media"]["kernel_image_sha256"]}


def partition_tables(pins):
    domain = "https://clavenar.io/sifive-unleashed-sd/"
    disk = uuid5(NAMESPACE_URL, domain + "/".join(pins))
    entries = b"".join(
        ENTRY.pack(UUID(kind).bytes_le, uuid5(disk, name).bytes_le, first, last,
                   attributes, name.encode("utf-16-le"))
        for first, last, kind, name, attributes in PARTITIONS
    ).ljust(ENTRY_BYTES, b"\0")

    def header(sector, backup, entry_sector):
        body = HEADER.pack(b"EFI PART", 0x10000, HEADER.size, 0, 0,
                           sector, backup, FIRST_USABLE, BACKUP_ENTRIES - 1,
                           disk.bytes_le, entry_sector, ENTRY_COUNT, ENTRY.size, crc32(entries))
        return (body[:16] + pack("<I", crc32(body)) + body[20:]).ljust(SECTOR_BYTES, b"\0")

    protective = pack("<B3sB3sII", 0, b"\x00\x02\x00", 0xee, b"\xff\xff\xff", 1, LAST_SECTOR)
    mbr = (bytes(446) + protective).ljust(510, b"\0") + b"\x55\xaa"
    return mbr + header(1, LAST_SECTOR, 2) + entries, entries + header(LAST_SECTOR, 1, BACKUP_ENTRIES)


def build_image(path, spl, fit, volume):
    if not 0 < len(spl) <= SPL_MAX_BYTES or not 0 < len(fit) <= FIT_MAX_BYTES or not fit.startswith(FDT_MAGIC):
        raise ValueError("the HiFive Unleashed SD image requires a bounded SPL and U-Boot FIT")
    if len(volume) != VOLUME_BYTES:
        raise ValueError("the HiFive Unleashed SD image requires the measured Extlinux volume")
    pins = tuple(sha256(part).hexdigest() for part in (spl, fit, volume))
    primary, backup = partition_tables(pins)
    with path.open("xb") as image:
        image.write(primary)
        for start, contents in ((SPL_START, spl), (FIT_START, fit), (VOLUME_START, volume),
                                (BACKUP_ENTRIES, backup)):
            image.seek(start * SECTOR_BYTES)
            image.write(contents)
    with path.open("rb") as image:
        digest = file_digest(image, "sha256").hexdigest()
    return {"file": SD_IMAGE, "format": SD_FORMAT, "sha256": digest,
            "spl_sha256": pins[0], "spl_bytes": len(spl), "fit_sha256": pins[1], "fit_bytes": len(fit),
            "boot_volume_sha256": pins[2]}


def verify_image(path, metadata):
    if path.stat().st_size != SD_BYTES:
        raise ValueError("the HiFive Unleashed SD image differs from its fixed disk size")
    pins = tuple(metadata[name] for name in ("spl_sha256", "fit_sha256", "boot_volume_sha256"))
    primary, backup = partition_tables(pins)
    with path.open("rb") as image:
        if image.read(len(primary)) != primary:
            raise ValueError("the HiFive Unleashed SD image has a different primary partition table")
        image.seek(BACKUP_ENTRIES * SECTOR_BYTES)
        if image.read(len(backup)) != backup:
            raise ValueError("the HiFive Unleashed SD image has a different backup partition table")
        for start, size, pin in zip((SPL_START, FIT_START, VOLUME_START),
                                    (metadata["spl_bytes"], metadata["fit_bytes"], VOLUME_BYTES), pins, strict=True):
            image.seek(start * SECTOR_BYTES)
            payload = image.read(size)
            if len(payload) != size or sha256(payload).hexdigest() != pin:
                raise ValueError("the HiFive Unleashed SD partition differs from its approved payload")
