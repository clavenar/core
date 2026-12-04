"""Compose the HiFive Unleashed SD boot partitions and check their contents."""

from hashlib import file_digest, sha256
import re
from struct import Struct, pack
from uuid import NAMESPACE_URL, UUID, uuid5
from zlib import crc32

from machine_artifact import EMPTY_EXTENDED_TREE, EXTENDED_TREE, parse_tree_format, tree_slots
from uboot_media import VOLUME_BYTES


SD_IMAGE = "clavenar-sifive-unleashed-sd.img"
SD_PRIVATE_COPY = "unleashed-scratch.img"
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
TREE_START = 27 * 1024 * 1024 // SECTOR_BYTES
TREE_BYTES = len(EMPTY_EXTENDED_TREE)
EMPTY_TREE_RECEIPT = {"bytes": TREE_BYTES, "sha256": sha256(EMPTY_EXTENDED_TREE).hexdigest(), "empty": True}
SCRATCH_START = 28 * 1024 * 1024 // SECTOR_BYTES
SCRATCH_INITIAL = b"CLVDEMO1".ljust(2 * SECTOR_BYTES, b"\0")
SCRATCH_INITIAL_SHA256 = sha256(SCRATCH_INITIAL).hexdigest()
SCRATCH_MARKER = b"CLVSAVE1".ljust(SECTOR_BYTES, b"\0")
SCRATCH_MARKER_OFFSET = (SCRATCH_START + 1) * SECTOR_BYTES
TREE_PARTITION = (TREE_START, TREE_START + TREE_BYTES // SECTOR_BYTES - 1,
                  "b99b1a2e-a07e-5d1c-b6f1-b445481d084f", "clavenar-tree", 0)
WRITABLE_TREE_PARTITION = (TREE_START, TREE_START + TREE_BYTES // SECTOR_BYTES - 1,
                           "596f17f4-8413-5f8a-b080-3cb0da17df69", "clavenar-tree-rw", 0)
SCRATCH_PARTITION = (SCRATCH_START, SCRATCH_START + 1,
                     "a14f32d9-b9ff-5033-9c46-eec529ffbf02", "clavenar-scratch", 0)
PARTITIONS = (
    (SPL_START, FIT_START - 1, "5b193300-fc78-40cd-8002-e86c45580b47", "u-boot-spl", 0),
    (FIT_START, VOLUME_START - 1, "2e54b353-1271-4842-806f-e436d6af6985", "u-boot-fit", 0),
    (VOLUME_START, VOLUME_START + VOLUME_BYTES // SECTOR_BYTES - 1,
     "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", "clavenar", 4),
)


def tree_journal_receipt(tree, *, writable=False):
    if writable and tree == EMPTY_EXTENDED_TREE:
        return EMPTY_TREE_RECEIPT.copy()
    if parse_tree_format(tree) != EXTENDED_TREE or not (slots := tree_slots(tree, EXTENDED_TREE)):
        raise ValueError("the HiFive Unleashed SD tree requires a committed extended journal")
    latest = slots[-1]
    return {"bytes": len(tree), "sha256": sha256(tree).hexdigest(),
            "generation": latest.generation, "checksum": f"{latest.checksum:08x}",
            "revision": latest.contents.revision, "batch_sha256": latest.contents.batch_digest}


def valid_tree_receipt(receipt, *, writable=False):
    if (writable and isinstance(receipt, dict) and receipt.get("empty") is True
            and type(receipt.get("bytes")) is int and receipt == EMPTY_TREE_RECEIPT):
        return True
    sizes = {"sha256": 64, "batch_sha256": 64, "checksum": 8}
    return (isinstance(receipt, dict)
            and receipt.keys() == sizes.keys() | {"bytes", "generation", "revision"}
            and type(receipt["bytes"]) is int and receipt["bytes"] == TREE_BYTES
            and all(type(receipt[key]) is int and 0 < receipt[key] < 2**64 for key in ("generation", "revision"))
            and all(isinstance(receipt[key], str) and len(receipt[key]) == length
                    and re.fullmatch(r"[a-f0-9]+", receipt[key]) for key, length in sizes.items()))


def valid_gem_loopback(receipt):
    return (isinstance(receipt, dict) and receipt.keys() == {"frames", "bytes", "elapsed_ns"}
            and all(type(value) is int for value in receipt.values())
            and (receipt["frames"], receipt["bytes"]) == (4, 2213)
            and 0 < receipt["elapsed_ns"] < 2**64)


def boot_firmware(release):
    media = release.get("unleashed_sd")
    if media is None:
        return None
    firmware = {"medium": "unleashed-sd", "code_sha256": media["spl_sha256"], "fit_sha256": media["fit_sha256"],
                "image_sha256": media["sha256"], "kernel_image_sha256": release["uboot_media"]["kernel_image_sha256"]}
    if "tcg_thread" in media:
        firmware["tcg_thread"] = media["tcg_thread"]
    return firmware


def derived_tree_firmware(firmware, image_sha256, tree_sha256, *, read_only=False):
    derived = firmware | {"base_image_sha256": firmware["image_sha256"], "image_sha256": image_sha256,
                          "tree_sha256": tree_sha256}
    if read_only:
        derived["tree_read_only"] = True
    return derived


def partition_tables(pins, *, include_tree=False, include_scratch=False, writable_tree=False):
    domain = "https://clavenar.io/sifive-unleashed-sd/"
    disk = uuid5(NAMESPACE_URL, domain + "/".join(pins))
    partitions = PARTITIONS
    if writable_tree:
        partitions += (WRITABLE_TREE_PARTITION,)
    elif include_tree:
        partitions += (TREE_PARTITION,)
    if include_scratch:
        partitions += (SCRATCH_PARTITION,)
    entries = b"".join(
        ENTRY.pack(UUID(kind).bytes_le, uuid5(disk, name).bytes_le, first, last,
                   attributes, name.encode("utf-16-le"))
        for first, last, kind, name, attributes in partitions
    ).ljust(ENTRY_BYTES, b"\0")

    def header(sector, backup, entry_sector):
        body = HEADER.pack(b"EFI PART", 0x10000, HEADER.size, 0, 0,
                           sector, backup, FIRST_USABLE, BACKUP_ENTRIES - 1,
                           disk.bytes_le, entry_sector, ENTRY_COUNT, ENTRY.size, crc32(entries))
        return (body[:16] + pack("<I", crc32(body)) + body[20:]).ljust(SECTOR_BYTES, b"\0")

    protective = pack("<B3sB3sII", 0, b"\x00\x02\x00", 0xee, b"\xff\xff\xff", 1, LAST_SECTOR)
    mbr = (bytes(446) + protective).ljust(510, b"\0") + b"\x55\xaa"
    return mbr + header(1, LAST_SECTOR, 2) + entries, entries + header(LAST_SECTOR, 1, BACKUP_ENTRIES)


def build_image(path, spl, fit, volume, *, tree=None, scratch=False, writable_tree=False):
    if not 0 < len(spl) <= SPL_MAX_BYTES or not 0 < len(fit) <= FIT_MAX_BYTES or not fit.startswith(FDT_MAGIC):
        raise ValueError("the HiFive Unleashed SD image requires a bounded SPL and U-Boot FIT")
    if len(volume) != VOLUME_BYTES:
        raise ValueError("the HiFive Unleashed SD image requires the measured Extlinux volume")
    pins = tuple(sha256(part).hexdigest() for part in (spl, fit, volume))
    if writable_tree and tree is None:
        tree = EMPTY_EXTENDED_TREE
    tree_receipt = tree_journal_receipt(tree, writable=writable_tree) if tree is not None else None
    payloads = [(SPL_START, spl), (FIT_START, fit), (VOLUME_START, volume)]
    if tree_receipt is not None:
        pins += (tree_receipt["sha256"],)
        payloads.append((TREE_START, tree))
    if scratch:
        pins += (SCRATCH_INITIAL_SHA256,)
        payloads.append((SCRATCH_START, SCRATCH_INITIAL))
    primary, backup = partition_tables(pins, include_tree=tree_receipt is not None, include_scratch=scratch,
                                       writable_tree=writable_tree)
    with path.open("xb") as image:
        image.write(primary)
        for start, contents in (*payloads, (BACKUP_ENTRIES, backup)):
            image.seek(start * SECTOR_BYTES)
            image.write(contents)
    with path.open("rb") as image:
        digest = file_digest(image, "sha256").hexdigest()
    receipt = {"file": SD_IMAGE, "format": SD_FORMAT, "sha256": digest,
               "spl_sha256": pins[0], "spl_bytes": len(spl), "fit_sha256": pins[1], "fit_bytes": len(fit),
               "boot_volume_sha256": pins[2]}
    if tree_receipt is not None:
        receipt["writable_tree" if writable_tree else "tree"] = tree_receipt
    if scratch:
        receipt["scratch"] = True
    return receipt


def verify_image(path, metadata):
    if path.stat().st_size != SD_BYTES:
        raise ValueError("the HiFive Unleashed SD image differs from its fixed disk size")
    writable = "writable_tree" in metadata
    tree_key = "writable_tree" if writable else "tree"
    tree = metadata.get(tree_key)
    if (writable and "tree" in metadata) or (tree_key in metadata and not valid_tree_receipt(tree, writable=writable)):
        raise ValueError("invalid HiFive Unleashed SD tree journal measurement")
    scratch = metadata.get("scratch", False)
    if "scratch" in metadata and scratch is not True:
        raise ValueError("invalid HiFive Unleashed SD scratch setting")
    primary, backup = image_tables(metadata)
    pins = (metadata["spl_sha256"], metadata["fit_sha256"], metadata["boot_volume_sha256"])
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
        if tree is not None:
            image.seek(TREE_START * SECTOR_BYTES)
            payload = image.read(TREE_BYTES)
            if sha256(payload).hexdigest() != tree["sha256"] or tree_journal_receipt(payload, writable=writable) != tree:
                raise ValueError("the HiFive Unleashed SD tree journal differs from its approval")
        if scratch:
            image.seek(SCRATCH_START * SECTOR_BYTES)
            if image.read(len(SCRATCH_INITIAL)) != SCRATCH_INITIAL:
                raise ValueError("the HiFive Unleashed SD scratch partition differs from its initial contents")


def image_tables(metadata, *, read_only=False):
    pins = (metadata["spl_sha256"], metadata["fit_sha256"], metadata["boot_volume_sha256"])
    tree = metadata.get("writable_tree", metadata.get("tree"))
    if tree is not None:
        pins += (tree["sha256"],)
    scratch = metadata.get("scratch", False)
    if scratch:
        pins += (SCRATCH_INITIAL_SHA256,)
    return partition_tables(pins, include_tree=tree is not None, include_scratch=scratch,
                            writable_tree="writable_tree" in metadata and not read_only)


def read_writable_tree(path, receipt):
    with path.open("rb") as image:
        image.seek(TREE_START * SECTOR_BYTES)
        tree = image.read(TREE_BYTES)
    if tree_journal_receipt(tree, writable=True) != receipt:
        raise ValueError("the initial writable SD tree differs from the signed journal")
    return tree


def replace_writable_tree(path, tree, metadata, *, read_only=False):
    if len(tree) != TREE_BYTES:
        raise ValueError("a writable SD tree requires an extended journal")
    with path.open("r+b") as image:
        if read_only:
            primary, backup = image_tables(metadata, read_only=True)
            image.write(primary)
            image.seek(BACKUP_ENTRIES * SECTOR_BYTES)
            image.write(backup)
        image.seek(TREE_START * SECTOR_BYTES)
        image.write(tree)
        image.flush()
        image.seek(0)
        return file_digest(image, "sha256").hexdigest()


def read_private_image(path):
    with path.open("rb") as image:
        raw = image.read(SD_BYTES + 1)
    if len(raw) != SD_BYTES:
        raise ValueError("the private SD image differs from its fixed disk size")
    return memoryview(raw)


def confirm_scratch_write(path, initial_sha256):
    contents = read_private_image(path)
    offset = SCRATCH_MARKER_OFFSET
    end = offset + SECTOR_BYTES
    if contents[offset:end] != SCRATCH_MARKER:
        raise ValueError("the private SD image lacks the verified scratch marker")
    initial = sha256(contents[:offset])
    initial.update(bytes(SECTOR_BYTES))
    initial.update(contents[end:])
    if initial.hexdigest() != initial_sha256:
        raise ValueError("the private SD image changed outside the scratch marker sector")
    return sha256(contents).hexdigest()


def confirm_tree_write(path, initial_sha256, initial_tree, *, scratch=False):
    contents = read_private_image(path)
    start = TREE_START * SECTOR_BYTES
    end = start + TREE_BYTES
    initial = sha256(contents[:start])
    initial.update(initial_tree)
    if scratch:
        marker = SCRATCH_MARKER_OFFSET
        marker_end = marker + SECTOR_BYTES
        if contents[marker:marker_end] != SCRATCH_MARKER:
            raise ValueError("the scratch marker differs after SD tree publication")
        initial.update(contents[end:marker])
        initial.update(bytes(SECTOR_BYTES))
        end_of_change = marker_end
    else:
        end_of_change = end
    initial.update(contents[end_of_change:])
    if initial.hexdigest() != initial_sha256:
        raise ValueError("the private SD image changed outside the approved journal and scratch sectors")
    return bytes(contents[start:end])


def confirm_derived_tree(path, metadata, initial_tree, *, read_only=False):
    if not read_only:
        return confirm_tree_write(path, metadata["sha256"], initial_tree)
    contents = read_private_image(path)
    primary, backup = image_tables(metadata, read_only=True)
    backup_offset = BACKUP_ENTRIES * SECTOR_BYTES
    if contents[:len(primary)] != primary or contents[backup_offset:] != backup:
        raise ValueError("the private SD image lacks the approved read-only partition layout")
    base_primary, base_backup = image_tables(metadata)
    start = TREE_START * SECTOR_BYTES
    end = start + TREE_BYTES
    initial = sha256(base_primary)
    initial.update(contents[len(primary):start])
    initial.update(initial_tree)
    initial.update(contents[end:backup_offset])
    initial.update(base_backup)
    if initial.hexdigest() != metadata["sha256"]:
        raise ValueError("the private SD image changed outside the approved journal and GPTs")
    return bytes(contents[start:end])
