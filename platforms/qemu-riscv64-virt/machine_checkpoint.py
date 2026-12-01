"""Bounded local checkpoint images for standalone native machines."""

from fcntl import LOCK_EX, LOCK_SH, flock
from hashlib import sha256
import os
import stat
from struct import pack_into, unpack_from
from zlib import crc32

from machine_record import load_state, read_status, sync_directory, write_state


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


def pause_receipt(data):
    # The managed recipe starts with a fresh disk and pauses a built-in search once.
    if len(data) != MIN_BYTES or data[:SECTOR] != HEADER or any(data[2 * SECTOR:]):
        raise ValueError("expected an initial local checkpoint")
    slot = data[SECTOR:2 * SECTOR]
    version, length, generation = unpack_from("<IIQ", slot)
    if (version != 1 or generation != 1 or length not in (93, 125, 133) or slot[16] != 0x81
            or any(slot[16 + length:-4]) or crc32(slot[:-4]) != unpack_from("<I", slot, SECTOR - 4)[0]):
        raise ValueError("expected a verified guest-only pause in generation one")
    return {"state": "retained", "phase": "paused", "generation": generation,
            "bytes": len(data), "sha256": sha256(data).hexdigest()}


def retain_pause(path, directory):
    receipt = pause_receipt(checkpoint_image(path))
    with path.open("rb") as source:
        os.fchmod(source.fileno(), 0o400)
        os.fsync(source.fileno())
    retained = directory / "checkpoint.img"
    os.link(path, retained)
    try:
        sync_directory(directory)
    except OSError:
        retained.unlink()
        raise
    return receipt


def checkpoint_seed(directory, expected):
    if read_status(directory)["state"] != "finished":
        raise ValueError("the checkpoint producer must have finished")
    with (directory / "lease.lock").open("rb") as lock:
        flock(lock, LOCK_SH)
        machine = load_state(directory)
        receipt = machine.get("checkpoint", {})
        if (machine["state"] != "finished" or receipt.get("state") != "retained"
                or receipt.get("sha256") != expected):
            raise ValueError("expected an available checkpoint with the specified SHA-256")
        data = checkpoint_image(directory / "checkpoint.img")
        if pause_receipt(data) != receipt:
            raise ValueError("checkpoint bytes differ from the producer receipt")
        return data, {"machine_id": machine["machine_id"], "architecture": machine["architecture"],
                      "sha256": expected, "generation": receipt["generation"]}


def claim_checkpoint(directory, source, consumer, definition):
    # A durable claim precedes guest execution. A lost consumer cannot replay a reservation.
    with (directory / "lease.lock").open("rb") as lock:
        flock(lock, LOCK_EX)
        machine = load_state(directory)
        receipt = machine.get("checkpoint", {})
        if (machine["machine_id"] != source["machine_id"] or machine["state"] != "finished"
                or receipt.get("state") != "retained" or receipt.get("sha256") != source["sha256"]):
            raise ValueError("the source checkpoint is no longer available")
        receipt.update(state="claimed", consumer_id=consumer, operation=definition)
        write_state(directory, machine)


def confirm_terminal(image, original, phase):
    # The second slot must settle the identical paused definition, reply and budgets.
    if len(image) != MIN_BYTES or image[:2 * SECTOR] != original[:2 * SECTOR]:
        raise ValueError("the checkpoint lost its original pause")
    slot = image[2 * SECTOR:]
    version, length, generation = unpack_from("<IIQ", slot)
    if phase == "cancelled":
        expected = b"\x04"  # Durable cancellation tombstone.
    else:
        original_length = unpack_from("<I", original, SECTOR + 4)[0]
        expected = bytearray(original[SECTOR + 16:SECTOR + 16 + original_length])
        expected[0] = 0x83  # Guest-only completed record.
        # After the tag and 34-byte definition pin come five little-endian budget words.
        pack_into("<QQ", expected, 35 + 3 * 8, 36, 0)
    if (version != 1 or generation != 2 or length != len(expected) or slot[16:16 + length] != expected
            or any(slot[16 + length:-4]) or crc32(slot[:-4]) != unpack_from("<I", slot, SECTOR - 4)[0]):
        raise ValueError("unconfirmed local checkpoint transition")
    return {"state": "discarded", "phase": phase, "generation": generation}


def revoke_checkpoint(directory, machine):
    receipt = machine.get("checkpoint", {})
    if receipt.get("state") not in ("retained", "claimed", "revoked"):
        return
    if receipt["state"] != "revoked":
        receipt["state"] = "revoked"
        write_state(directory, machine)
    # Durable revocation precedes unlink so a restarted owner cannot reissue the image.
    (directory / "checkpoint.img").unlink(missing_ok=True)
    sync_directory(directory)
