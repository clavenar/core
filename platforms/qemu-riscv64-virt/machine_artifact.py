"""Host representation of the bounded native full-tree journal image."""

from base64 import b64decode, b64encode
from fcntl import LOCK_EX, LOCK_SH, flock
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
from tempfile import NamedTemporaryFile
import time
from time import time_ns
from struct import pack, pack_into, unpack_from
from typing import NamedTuple
from zlib import crc32

from machine_checkpoint import (
    MIN_BYTES as NATIVE_CHECKPOINT_BYTES, MODEL_PLAN, NATIVE_PEERS, model_search_reply,
    native_checkpoint_receipt, revoke_checkpoint,
)
from machine_record import cancel_machine, load_state, read_status, retain_read_only, sync_directory, write_state

SECTOR_BYTES = 512
TREE_FILE_MAX_BYTES = 256
SHELL_PATH_COMPONENT = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}"
WORK_FILE_PATH = rf"/work(?:/{SHELL_PATH_COMPONENT}){{1,4}}"


class TreeFormat(NamedTuple):
    name: str
    magic: bytes
    slot_sectors: int
    max_files: int

    @property
    def slot_size(self):
        return self.slot_sectors * SECTOR_BYTES

    def slot_start_sector(self, generation):
        return 1 + self.slot_sectors * ((generation - 1) % 2)

    def empty_image(self):
        return self.magic.ljust(SECTOR_BYTES + 2 * self.slot_size, b"\0")


FULL_TREE = TreeFormat("full-tree", b"CLVRNM07", 4, 4)
EXTENDED_TREE = TreeFormat("extended-tree", b"CLVRNM08", 8, 8)
TREE_FORMATS = (FULL_TREE, EXTENDED_TREE)
EMPTY_TREE = FULL_TREE.empty_image()
EMPTY_EXTENDED_TREE = EXTENDED_TREE.empty_image()
TREE_MAX_BYTES = len(EMPTY_EXTENDED_TREE)


def parse_tree_format(image):
    header = image[:SECTOR_BYTES]
    for format in TREE_FORMATS:
        if len(image) == SECTOR_BYTES + 2 * format.slot_size and header == format.magic.ljust(SECTOR_BYTES, b"\0"):
            return format
    raise ValueError("invalid full-tree journal header")



class TreeContents(NamedTuple):
    revision: int
    batch_digest: str
    files: dict
    directories: frozenset


class Record(NamedTuple):
    generation: int
    checksum: int
    contents: TreeContents
    payload: bytes


def tree_slots(image, format):
    slot_size = format.slot_size
    footer_offset = slot_size - 12
    slots = []
    for index in range(2):
        start = SECTOR_BYTES + index * slot_size
        slot = image[start:start + slot_size]
        if not any(slot):
            continue
        version, length, generation = unpack_from("<IIQ", slot)
        footer, checksum = unpack_from("<QI", slot, footer_offset)
        end = 16 + length
        if (version != format.slot_sectors or not generation or generation % 2 == index or end > footer_offset
                or any(slot[end:footer_offset]) or footer != generation or checksum != crc32(slot[:-4])):
            raise ValueError("unconfirmed full-tree journal slot")
        payload = slot[16:end]
        slots.append(Record(generation, checksum, published_tree(payload, format), payload))
    slots.sort(key=lambda slot: slot.generation)
    if len(slots) == 2:
        older, newer = slots
        if older.generation + 1 != newer.generation or older.contents.revision >= newer.contents.revision:
            raise ValueError("inconsistent full-tree journal history")
    return slots


def latest_tree(image):
    slots = tree_slots(image, parse_tree_format(image))
    return slots[-1] if slots else None


def encode_tree_slot(format, generation, payload):
    footer_offset = format.slot_size - 12
    if not 0 < generation < 2**64 or len(payload) > footer_offset - 16:
        raise ValueError("publication does not fit its journal slot")
    slot = bytearray(format.slot_size)
    pack_into("<IIQ", slot, 0, format.slot_sectors, len(payload), generation)
    slot[16:16 + len(payload)] = payload
    pack_into("<Q", slot, footer_offset, generation)
    pack_into("<I", slot, footer_offset + 8, crc32(slot[:-4]))
    return slot


def upgraded_tree_image(image):
    if parse_tree_format(image) != FULL_TREE:
        raise ValueError("tree format upgrades start from a legacy full-tree image")
    old_slots = tree_slots(image, FULL_TREE)
    if not old_slots:
        raise ValueError("tree format upgrades require a committed snapshot")
    converted = bytearray(EMPTY_EXTENDED_TREE)
    slot_size = EXTENDED_TREE.slot_size
    for record in old_slots:
        start = EXTENDED_TREE.slot_start_sector(record.generation) * SECTOR_BYTES
        converted[start:start + slot_size] = encode_tree_slot(EXTENDED_TREE, record.generation, record.payload)
    return bytes(converted)


def pruned_tree_image(image):
    format = parse_tree_format(image)
    slots = tree_slots(image, format)
    if len(slots) != 2:
        raise ValueError("the snapshot has no previous committed generation to prune")
    return without_tree_slot(image, format, slots[0])


def previous_tree_image(image, generation):
    format = parse_tree_format(image)
    slots = tree_slots(image, format)
    if len(slots) != 2 or slots[0].generation != generation:
        raise ValueError("the backup lacks the requested earlier committed tree generation")
    return without_tree_slot(image, format, slots[1]), slots[0]


def without_tree_slot(image, format, slot):
    start = format.slot_start_sector(slot.generation) * SECTOR_BYTES
    return image[:start] + bytes(format.slot_size) + image[start + format.slot_size:]


def tree_image(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError("expected a regular full-tree image")
        return source.read(TREE_MAX_BYTES + 1)


def valid_name(name):
    return 0 < len(name) <= 64 and name not in (b".", b"..") and b"/" not in name and b"\0" not in name


def artifact_path(value):
    parts = value.encode("utf-8").split(b"/")
    if parts[0] or not 1 <= len(parts) - 1 <= 5 or not all(map(valid_name, parts[1:])):
        raise ValueError("expected an absolute guest file path with canonical components")
    return value


class TreeBase(NamedTuple):
    image: bytes
    digest: str
    format: TreeFormat
    generation: int
    revision: int
    files: dict
    directories: frozenset


def tree_base(image, expected=None):
    digest = sha256(image).hexdigest()
    if expected is not None and digest != expected:
        raise ValueError("scratch base SHA-256 mismatch")
    format = parse_tree_format(image)
    latest = latest_tree(image)
    if latest is None:
        return TreeBase(image, digest, format, 0, 0, {}, frozenset())
    revision, _, files, directories = latest.contents
    return TreeBase(image, digest, format, latest.generation, revision, files, directories)


def load_base(path, expected=None):
    return tree_base(tree_image(path), expected)


class Payload:
    def __init__(self, data):
        self.rest = data

    def take(self, count):
        if count > len(self.rest):
            raise ValueError("truncated full-tree publication")
        data, self.rest = self.rest[:count], self.rest[count:]
        return data

    def number(self, width):
        return int.from_bytes(self.take(width), "little")


def published_tree(payload, format):
    reader = Payload(payload)
    digest = reader.take(32).hex()
    revision = reader.number(8)
    count, directory_count = reader.number(2), reader.number(1)
    if not revision or count > format.max_files or directory_count > 4:
        raise ValueError("invalid full-tree publication limits")
    directories = {}
    for tag in range(1, directory_count + 1):
        parent, length = reader.number(1), reader.number(1)
        name = reader.take(length)
        if name:
            directories[tag] = (parent, name)
        elif parent:
            raise ValueError("invalid unused directory slot")

    def absolute(parent, name):
        parts = [name]
        seen = set()
        while parent:
            if parent in seen or parent not in directories:
                raise ValueError("invalid directory ancestry")
            seen.add(parent)
            parent, name = directories[parent]
            parts.append(name)
        if not all(map(valid_name, parts)) or parts[-1] in (b"hello.txt", b"about.txt", b"guest-only.txt"):
            raise ValueError("invalid durable tree name")
        return b"/" + b"/".join(reversed(parts))

    occupied = {absolute(parent, name) for parent, name in directories.values()}
    if len(occupied) != len(directories):
        raise ValueError("duplicate durable directory")
    files = {}
    for _ in range(count):
        parent, namesize, size = reader.number(1), reader.number(2), reader.number(2)
        path = absolute(parent, reader.take(namesize))
        if path in occupied or path in files or size > TREE_FILE_MAX_BYTES:
            raise ValueError("invalid durable file")
        files[path] = reader.take(size)
    if reader.rest:
        raise ValueError("trailing durable publication data")
    return TreeContents(revision, digest, files, frozenset(occupied))


def renamed_files(base, source, destination):
    source_path = source.encode("utf-8")
    output_path = destination.encode("utf-8")
    if output_path in base.files or output_path in base.directories:
        raise ValueError("the rename destination already exists in the approved tree")
    files = base.files.copy()
    files[output_path] = files.pop(source_path)
    return files


def deleted_file(base, source):
    files = base.files.copy()
    del files[source.encode("utf-8")]
    return files


def replaced_file(base, source, data):
    path = source.encode("utf-8")
    if base.files[path] == data:
        raise ValueError("replacement bytes match the existing approved file")
    return {**base.files, path: data}


def added_file(base, destination, data):
    path = destination.encode("utf-8")
    if len(base.files) >= base.format.max_files:
        raise ValueError("the approved tree has no vacant file slots")
    directory = path.rpartition(b"/")[0] or b"/"
    if directory != b"/" and directory not in base.directories:
        raise ValueError("the publication directory is absent from the approved tree")
    if path in base.files or path in base.directories:
        raise ValueError("the approved tree needs an unused publication name")
    return {**base.files, path: data}


def verify_successor(image, generation, initial):
    slot_size = initial.format.slot_size
    previous = initial.format.slot_start_sector(initial.generation) * SECTOR_BYTES
    prior_slot = slice(previous, previous + slot_size)
    if (parse_tree_format(image) != initial.format or generation != initial.generation + 1
            or image[prior_slot] != initial.image[prior_slot]):
        raise ValueError("the journal did not preserve the previous committed generation")


def committed_tree_storage(record):
    return {"state": "committed", "generation": record.generation, "checksum": f"{record.checksum:08x}",
            "revision": record.contents.revision, "batch_sha256": record.contents.batch_digest}


def observe_tree_attempt(path, base, attempt, expected_files):
    image = tree_image(path)
    generation = attempt["generation"]
    verify_successor(image, generation, base)
    sector = base.format.slot_start_sector(generation)
    start = sector * SECTOR_BYTES
    end = start + base.format.slot_size
    slot = image[start:end]
    populated = any(slot)
    footer, checksum = unpack_from("<8sI", slot, len(slot) - 12)
    invalid = populated and (slot[8:16] != footer or crc32(slot[:-4]) != checksum)
    if slot == base.image[start:end] or not populated or invalid:
        record = latest_tree(base.image)
    else:
        record = latest_tree(image)
        if (record.generation != generation or record.contents.revision != base.revision + 1
                or record.contents.batch_digest != attempt["batch_sha256"]
                or f"{record.checksum:08x}" != attempt["checksum"] or record.contents.files != expected_files
                or record.contents.directories != base.directories):
            raise ValueError("the observed tree differs from the reviewed attempt")
    receipt = {"journal_sha256": sha256(image).hexdigest(), "generation": record.generation,
               "checksum": f"{record.checksum:08x}", "revision": record.contents.revision,
               "batch_sha256": record.contents.batch_digest}
    if invalid:
        receipt["invalid_slot_sector"] = sector
    return receipt


def inspect_scratch(path, directory, requested, expected_sha256=None, initial=None, expected_batch=None,
                    expected_files=None, expected_revision=None):
    image = tree_image(path)
    latest = latest_tree(image)
    if latest is None:
        return {"state": "empty"}, None
    revision, digest, files, directories = latest.contents
    if expected_revision is not None and revision != expected_revision:
        raise ValueError("durable revision differs from the reviewed batch")
    if expected_batch is not None and digest != expected_batch:
        raise ValueError("durable batch differs from the reviewed guest transaction")
    receipt = committed_tree_storage(latest)
    if initial is not None and latest.generation <= initial.generation:
        if image != initial.image:
            raise ValueError("scratch journal rolled back or changed its base generation")
        return {**receipt, "state": "unchanged"}, None
    if expected_files is not None:
        verify_successor(image, latest.generation, initial)
        if directories != initial.directories:
            raise ValueError("the journal changed directories outside the declared update")
        if files != expected_files:
            raise ValueError("the journal changed files outside the declared update")
    if requested is None or requested.encode() not in files:
        return receipt, None
    data = files[requested.encode()]
    if initial is not None and initial.files.get(requested.encode()) == data:
        return receipt, None
    digest = sha256(data).hexdigest()
    if expected_sha256 is not None and digest != expected_sha256:
        raise ValueError("committed file differs from the publication grant")
    temporary = path.parent / "candidate.data"
    with temporary.open("xb") as candidate:
        candidate.write(data)
        candidate.flush()
        os.fsync(candidate.fileno())
    temporary.chmod(0o400)
    # Linking keeps an existing destination intact and publishes the completed file atomically.
    os.link(temporary, directory / "candidate.bin")
    sync_directory(directory)
    return receipt, {"state": "pending", "guest_path": requested, "bytes": len(data),
                     "sha256": digest}

def tree_receipt(image, storage):
    latest = latest_tree(image)
    if latest is None or storage.get("state") != "committed":
        raise ValueError("the retained tree requires a confirmed guest commit")
    revision, batch, files, _ = latest.contents
    receipt = {"generation": latest.generation, "checksum": f"{latest.checksum:08x}",
               "revision": revision, "batch_sha256": batch, "bytes": len(image),
               "sha256": sha256(image).hexdigest(), "files": len(files)}
    if any(receipt[key] != storage.get(key) for key in ("generation", "checksum", "revision", "batch_sha256")):
        raise ValueError("the retained tree differs from the confirmed guest commit")
    return receipt


def retain_tree(path, directory, storage, review_ms=None):
    receipt = tree_receipt(tree_image(path), storage)
    retain_read_only(path, directory / "tree.img")
    deadline = review_deadline(review_ms) if review_ms is not None else {}
    return {"state": "pending", **receipt, **deadline}


def verified_tree(path, expected, storage):
    image = tree_image(path)
    receipt = tree_receipt(image, storage)
    if any(value != expected.get(key) for key, value in receipt.items()):
        raise ValueError("retained tree differs from the recorded snapshot")
    return image


def decide_tree(directory, digest, approve):
    if read_status(directory)["state"] != "finished":
        raise ValueError("machine must finish successfully before tree review")
    with (directory / "lease.lock").open("rb") as lock:
        flock(lock, LOCK_EX)
        machine = load_state(directory)
        tree = machine.get("tree", {})
        if machine["state"] != "finished" or tree.get("sha256") != digest:
            raise ValueError("tree digest differs from the requested review")
        expire_tree(directory, machine)
        goal = "approved" if approve else "rejected"
        if tree["state"] not in ("pending", goal):
            raise ValueError("the tree already has a different decision")
        path = directory / "tree.img"
        if approve:
            verified_tree(path, tree, machine["storage"])
        if tree["state"] != goal:
            tree.update(state=goal, decision_unix_ns=time_ns())
            write_state(directory, machine)
        if not approve:
            unlink_tree(directory)
        return machine


def verified_bytes(path, artifact):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as source:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("expected a regular artifact file")
        data = source.read(TREE_FILE_MAX_BYTES + 1)
    if (len(data) > TREE_FILE_MAX_BYTES or len(data) != artifact["bytes"]
            or sha256(data).hexdigest() != artifact["sha256"]):
        raise ValueError("artifact contents differ from the recorded candidate")
    return data


def install_verified(final, data, verify_existing, mode):
    directory = final.parent
    if final.exists():
        verify_existing(final)
        return
    with NamedTemporaryFile(dir=directory, prefix=".approval-", delete=False) as out:
        temporary = Path(out.name)
        try:
            out.write(data)
            out.flush()
            os.fchmod(out.fileno(), mode)
            os.fsync(out.fileno())
            try:
                os.link(temporary, final)
            except FileExistsError:
                verify_existing(final)
        finally:
            temporary.unlink(missing_ok=True)
    sync_directory(directory)


def export_wasi_result(destination, reply):
    receipt = {"sha256": sha256(reply).hexdigest(), "bytes": len(reply)}
    install_verified(destination, reply, lambda path: verified_bytes(path, receipt), 0o600)
    return receipt


def review_deadline(milliseconds):
    duration = milliseconds * 1_000_000
    deadline = {"expires_unix_ns": time_ns() + duration}
    boot = boot_clock()
    if boot:
        deadline.update(review_boot_id=boot[0], expires_boottime_ns=boot[1] + duration)
    return deadline


def boot_clock():
    if hasattr(time, "CLOCK_BOOTTIME"):
        try:
            return Path("/proc/sys/kernel/random/boot_id").read_text().strip(), time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        except OSError:
            pass
    return None


def review_due(artifact):
    if "expires_unix_ns" not in artifact:
        return False
    if time_ns() >= artifact["expires_unix_ns"]:
        return True
    boot = boot_clock() if "expires_boottime_ns" in artifact else None
    return bool(boot and boot[0] == artifact.get("review_boot_id") and boot[1] >= artifact["expires_boottime_ns"])


def discard_review(directory, machine, *, revoke=False):
    artifact = machine.get("artifact", {})
    if artifact.get("state") == "pending":
        if review_due(artifact):
            artifact.update(state="expiring", decision_unix_ns=time_ns())
        elif revoke:
            artifact.update(state="revoking", decision_unix_ns=time_ns())
        else:
            return
        write_state(directory, machine)
    completed = {"expiring": "expired", "revoking": "revoked"}.get(artifact.get("state"))
    if completed:
        (directory / "candidate.bin").unlink(missing_ok=True)
        artifact["state"] = completed
        write_state(directory, machine)


def unlink_tree(directory):
    (directory / "tree.img").unlink(missing_ok=True)
    sync_directory(directory)


def expire_tree(directory, machine):
    tree = machine.get("tree", {})
    if tree.get("state") == "pending" and review_due(tree):
        tree.update(state="expired", decision_unix_ns=time_ns())
        write_state(directory, machine)
        unlink_tree(directory)


def revoke_tree(directory, machine):
    tree = machine.get("tree", {})
    expire_tree(directory, machine)
    if tree.get("state") not in ("pending", "approved", "revoked"):
        return
    if tree["state"] != "revoked":
        tree.update(state="revoked", revoked_unix_ns=time_ns())
        write_state(directory, machine)
    unlink_tree(directory)


def cancel_and_revoke(directory):
    machine = cancel_machine(directory)
    finished = machine["state"] == "finished"
    expired_checkpoint = (machine["state"] == "expired"
                          and machine.get("checkpoint", {}).get("phase") == "native-pending")
    if finished or expired_checkpoint:
        with (directory / "lease.lock").open("rb") as lock:
            flock(lock, LOCK_EX)
            machine = load_state(directory)
            if finished:
                discard_review(directory, machine, revoke=True)
            revoke_checkpoint(directory, machine)
            if finished:
                revoke_tree(directory, machine)
    return machine


def decide_artifact(directory, digest, approve):
    if read_status(directory)["state"] != "finished":
        raise ValueError("machine must finish successfully before artifact review")
    with (directory / "lease.lock").open("rb") as lock:
        flock(lock, LOCK_EX)
        machine = load_state(directory)
        artifact = machine.get("artifact", {})
        if machine["state"] != "finished" or artifact.get("sha256") != digest:
            raise ValueError("artifact digest differs from the requested review")
        discard_review(directory, machine)
        goal, intent = ("approved", "approving") if approve else ("rejected", "rejecting")
        if artifact["state"] == goal:
            return machine
        if artifact["state"] not in ("pending", intent):
            raise ValueError("artifact already has a different decision")
        candidate = directory / "candidate.bin"
        if approve:
            source = candidate if candidate.exists() else directory / "approved.bin"
            data = verified_bytes(source, artifact)
        if artifact["state"] != intent:
            artifact.update(state=intent, decision_unix_ns=time_ns())
            write_state(directory, machine)
        if approve:
            install_verified(directory / "approved.bin", data, lambda path: verified_bytes(path, artifact), 0o400)
        candidate.unlink(missing_ok=True)
        artifact["state"] = goal
        write_state(directory, machine)
        return machine


def owner_status(directory):
    machine = read_status(directory)
    if machine.get("checkpoint", {}).get("state") == "revoked" and (directory / "checkpoint.img").exists():
        with (directory / "lease.lock").open("rb") as lock:
            flock(lock, LOCK_EX)
            machine = load_state(directory)
            revoke_checkpoint(directory, machine)
    tree = machine.get("tree", {})
    if (tree.get("state") == "pending" and review_due(tree)
            or tree.get("state") in ("rejected", "revoked", "expired") and (directory / "tree.img").exists()):
        with (directory / "lease.lock").open("rb") as lock:
            flock(lock, LOCK_EX)
            machine = load_state(directory)
            expire_tree(directory, machine)
            if machine.get("tree", {}).get("state") in ("rejected", "revoked", "expired") and (directory / "tree.img").exists():
                unlink_tree(directory)
    artifact = machine.get("artifact", {})
    state = artifact.get("state")
    if machine["state"] == "finished" and (state in ("expiring", "revoking") or state == "pending" and "expires_unix_ns" in artifact):
        with (directory / "lease.lock").open("rb") as lock:
            flock(lock, LOCK_EX)
            machine = load_state(directory)
            discard_review(directory, machine)
        artifact = machine["artifact"]
        state = artifact["state"]
    if machine["state"] == "finished" and state in ("approving", "rejecting"):
        return decide_artifact(directory, artifact["sha256"], state == "approving")
    return machine


def approved_seed(directory, expected):
    machine = owner_status(directory)
    artifact = machine.get("artifact", {})
    if machine["state"] != "finished" or artifact.get("state") != "approved" or artifact.get("sha256") != expected:
        raise ValueError("machine input requires a digest-bound approved artifact")
    data = verified_bytes(directory / "approved.bin", artifact)
    parts = artifact_path(artifact["guest_path"]).encode().split(b"/")[1:]
    # A new one-file tree starts at revision/generation one. Only the original
    # guest path and approved bytes cross the machine boundary.
    source_batch = machine["storage"]["batch_sha256"]
    path = artifact["guest_path"].encode()
    projection = sha256(b"clavenar-approved-input-v1\x00" + bytes.fromhex(machine["machine_id"])
                        + bytes.fromhex(source_batch) + bytes.fromhex(expected) + pack("<H", len(path)) + path)
    payload = bytearray(projection.digest())
    payload.extend(pack("<QHB", 1, 1, len(parts) - 1))
    for parent, name in enumerate(parts[:-1]):
        payload.extend(bytes((parent, len(name))) + name)
    name = parts[-1]
    payload.extend(pack("<BHH", len(parts) - 1, len(name), len(data)) + name + data)
    image = bytearray(EMPTY_TREE)
    image[SECTOR_BYTES:SECTOR_BYTES + FULL_TREE.slot_size] = encode_tree_slot(FULL_TREE, 1, payload)
    base = tree_base(bytes(image))
    provenance = {"machine_id": machine["machine_id"], "guest_path": artifact["guest_path"], "sha256": expected,
                  "source_batch_sha256": source_batch, "seed_sha256": projection.hexdigest()}
    return base, provenance


def export_artifact(directory, digest, destination):
    machine = read_status(directory)
    artifact = machine.get("artifact", {})
    if machine["state"] != "finished" or artifact.get("state") != "approved" or artifact.get("sha256") != digest:
        raise ValueError("export requires an approved artifact with the requested digest")
    data = verified_bytes(directory / "approved.bin", artifact)
    install_verified(destination, data, lambda path: verified_bytes(path, artifact), 0o600)
    return {"machine_id": machine["machine_id"], "guest_path": artifact["guest_path"],
            "sha256": digest, "bytes": len(data)}


def checked_tree(directory, digest, states, requirement):
    if owner_status(directory)["state"] != "finished":
        raise ValueError("a tree receipt requires a finished machine")
    with (directory / "lease.lock").open("rb") as lock:
        flock(lock, LOCK_SH)
        machine = load_state(directory)
        tree = machine.get("tree", {})
        if (machine["state"] != "finished" or tree.get("state") not in states or tree.get("sha256") != digest
                or tree["state"] == "pending" and review_due(tree)):
            raise ValueError(requirement)
        image = verified_tree(directory / "tree.img", tree, machine["storage"])
        return image, machine


def approved_tree(directory, digest):
    return checked_tree(directory, digest, ("approved",),
                        "tree transfer requires an approved snapshot with the requested digest")


def contents_inventory(files, directories):
    return {
        "directories": [path.hex() for path in sorted(directories)],
        "files": [{"path_hex": path.hex(), **file_measurement(data)}
                  for path, data in sorted(files.items())],
    }


def file_measurement(data):
    return {"bytes": len(data), "sha256": sha256(data).hexdigest()}


def tree_changes(previous, current):
    files = []
    for path in sorted(previous.files.keys() | current.files.keys()):
        before, after = previous.files.get(path), current.files.get(path)
        if before == after:
            continue
        if before is None:
            operation = "create"
        elif after is None:
            operation = "delete"
        else:
            operation = "replace"
        files.append({"path_hex": path.hex(), "operation": operation,
                      "before": file_measurement(before) if before is not None else None,
                      "after": file_measurement(after) if after is not None else None})
    directories = [{"path_hex": path.hex(), "operation": "create" if path in current.directories else "delete"}
                   for path in sorted(previous.directories ^ current.directories)]
    return {"files": files, "directories": directories}


def image_inventory(image):
    slots = tree_slots(image, parse_tree_format(image))
    latest = slots[-1].contents if slots else None
    inventory = contents_inventory(latest.files, latest.directories) if latest else contents_inventory({}, ())
    inventory["previous"] = None
    if len(slots) == 2:
        older = slots[0]
        contents = older.contents
        inventory["previous"] = {
            "generation": older.generation, "revision": contents.revision,
            "batch_sha256": contents.batch_digest, "checksum": f"{older.checksum:08x}",
            **contents_inventory(contents.files, contents.directories),
        }
        inventory["changes"] = tree_changes(contents, latest)
    return inventory


def verified_organizer_publication(image, publication):
    fields = {"schema", "machine_id", "source_path", "path", "sha256", "batch_sha256",
              "revision", "network", "launch"}
    if (not isinstance(publication, dict) or set(publication) - {"release"} != fields
            or type(publication["schema"]) is not int or publication["schema"] != 1
            or not text_matches(publication["machine_id"], r"[a-f0-9]{32}")):
        raise ValueError("unrecognized native organizer publication")
    source, path = publication["source_path"], publication["path"]
    for name in (source, path):
        if not text_matches(name, r"/work/[A-Za-z0-9][A-Za-z0-9_.-]{0,31}"):
            raise ValueError("the organizer publication has an invalid workspace path")
    record = latest_tree(image)
    if record is None:
        raise ValueError("the organizer publication requires a committed tree")
    latest = record.contents
    data = latest.files.get(path.encode("ascii"))
    if (source == path or source.encode("ascii") in latest.files or data is None
            or sha256(data).hexdigest() != publication["sha256"]
            or latest.batch_digest != publication["batch_sha256"]
            or type(publication["revision"]) is not int or latest.revision != publication["revision"]):
        raise ValueError("the organizer publication differs from its reviewed tree")
    network = publication["network"]
    if (not isinstance(network, dict)
            or set(network) != {"peer", "peer_policy_sha256", "reply_sha256", "request_id",
                                "tx_bytes", "rx_bytes", "tx_limit", "rx_limit"}
            or network["peer"] not in NATIVE_PEERS
            or not text_matches(network["request_id"], r"0x[0-9a-f]{16}")
            or not all(text_matches(network[key], r"[a-f0-9]{64}") for key in ("peer_policy_sha256", "reply_sha256"))
            or not all(type(network[key]) is int for key in ("tx_bytes", "rx_bytes", "tx_limit", "rx_limit"))
            or not 0 < network["tx_bytes"] <= network["tx_limit"] <= 32768
            or not 0 < network["rx_bytes"] <= network["rx_limit"] <= 32768):
        raise ValueError("invalid native organizer network provenance")
    launch = publication["launch"]
    roles = {"child_id", "search_helper", "reviewer_id", "monitor_id"}
    if (not isinstance(launch, dict) or set(launch) != roles | {"goal_id"}
            or not all(text_matches(handle, r"0x[0-9a-f]{16}") for handle in launch.values())
            or len({launch[key] for key in roles}) != len(roles)):
        raise ValueError("the native publication requires distinct observed guest roles")
    if "release" in publication:
        release = publication["release"]
        pins = {"manifest_sha256", "plan_sha256", "kernel_sha256", "initrd_sha256"}
        if (not isinstance(release, dict) or set(release) - {"worker_sha256"} != pins | {"architecture"}
                or release["architecture"] not in ("rv64", "amd64")
                or not all(text_matches(value, r"[a-f0-9]{64}")
                           for key, value in release.items() if key != "architecture")):
            raise ValueError("invalid native organizer release provenance")
    return publication


def text_matches(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def organizer_publication(image, machine):
    if "publication" in machine:
        return verified_organizer_publication(image, machine["publication"])
    goal = machine.get("goal", {})
    if (machine.get("transport") != "native-network" or goal.get("definition") != "native-organize"
            or "input_sha256" not in goal):
        return None
    publication = {"schema": 1, "machine_id": machine["machine_id"], "source_path": goal["source_path"],
                   "path": goal["publication_path"], "sha256": goal["input_sha256"],
                   "batch_sha256": goal["batch_sha256"], "revision": goal["publication_revision"]}
    if "definition_sha256" in goal:
        release = {"architecture": machine["architecture"],
                   "manifest_sha256": machine["release"]["manifest_sha256"],
                   "plan_sha256": goal["definition_sha256"],
                   "kernel_sha256": machine["kernel_sha256"], "initrd_sha256": machine["initrd_sha256"]}
        if "worker_sha256" in goal:
            release["worker_sha256"] = goal["worker_sha256"]
        publication["release"] = release
    network = {"peer": goal["peer"], "peer_policy_sha256": goal["peer_policy_sha256"],
               "reply_sha256": goal["reply_sha256"], "request_id": goal["network_request"],
               "tx_bytes": goal["network_tx"], "rx_bytes": goal["network_rx"],
               "tx_limit": goal["tx_limit"], "rx_limit": goal["rx_limit"]}
    if goal["operation"] != "mcp-call" or goal["network_reply_sha256"] != network["reply_sha256"]:
        raise ValueError("the native publication differs from its approved MCP result or allowance")
    publication["network"] = network
    launch = {key: goal[key] for key in ("goal_id", "child_id", "search_helper", "reviewer_id", "monitor_id")}
    publication["launch"] = launch
    return verified_organizer_publication(image, publication)


def verified_model_publication(image, publication):
    fields = {"schema", "machine_id", "source_path", "source_tree_sha256",
              "batch_sha256", "revision", "launch", "checkpoint"}
    schema = publication.get("schema") if isinstance(publication, dict) else None
    if schema != 4:
        fields.update(("path", "sha256"))
    if schema in (2, 3, 4):
        fields.add("release")
    if schema in (3, 4):
        fields.update(("operation", "input_sha256", "search_reply_sha256"))
    if (type(schema) is not int or schema not in (1, 2, 3, 4) or set(publication) != fields
            or not text_matches(publication["machine_id"], r"[a-f0-9]{32}")
            or not text_matches(publication["source_tree_sha256"], r"[a-f0-9]{64}")):
        raise ValueError("unrecognized reviewed model publication")
    if schema in (2, 3, 4):
        release = publication["release"]
        if (not isinstance(release, dict) or set(release) != {"architecture", "manifest_sha256", "search_elf_sha256"}
                or release["architecture"] not in ("rv64", "amd64")
                or not all(text_matches(release[key], r"[a-f0-9]{64}") for key in ("manifest_sha256", "search_elf_sha256"))):
            raise ValueError("invalid reviewed model publication release provenance")
    source = publication["source_path"]
    path = publication.get("path", source)
    if not isinstance(source, str) or not isinstance(path, str) or source.rpartition("/")[0] != path.rpartition("/")[0]:
        raise ValueError("invalid reviewed model publication paths")
    source, path = artifact_path(source).encode("utf-8"), artifact_path(path).encode("utf-8")
    slots = tree_slots(image, parse_tree_format(image))
    if not slots:
        raise ValueError("a reviewed model publication requires a committed tree")
    latest = slots[-1]
    data = latest.contents.files.get(path)
    if (latest.contents.batch_digest != publication["batch_sha256"]
            or type(publication["revision"]) is not int or latest.contents.revision != publication["revision"]):
        raise ValueError("the reviewed model publication differs from its committed tree")
    if schema == 4:
        if data is not None:
            raise ValueError("the reviewed deletion still contains its source path")
    elif data is None or sha256(data).hexdigest() != publication["sha256"]:
        raise ValueError("the reviewed model publication differs from its committed file")
    if schema in (3, 4):
        operation = "delete" if schema == 4 else "replace"
        if (publication["operation"] != operation or source != path
                or not text_matches(publication["input_sha256"], r"[a-f0-9]{64}")
                or not text_matches(publication["search_reply_sha256"], r"[a-f0-9]{64}")
                or publication["search_reply_sha256"] == sha256(b"").hexdigest()):
            raise ValueError("invalid reviewed model file update evidence")
        if len(slots) == 2:
            previous = slots[0].contents
            original = previous.files.get(path)
            expected = previous.files.copy()
            if operation == "delete":
                expected.pop(path, None)
            else:
                expected[path] = data
            if (original is None or sha256(original).hexdigest() != publication["input_sha256"]
                    or sha256(model_search_reply(original)).hexdigest() != publication["search_reply_sha256"]
                    or expected != latest.contents.files
                    or previous.revision + 1 != latest.contents.revision
                    or previous.directories != latest.contents.directories):
                raise ValueError("the reviewed file update differs from its previous tree or search result")
    elif source in latest.contents.files:
        raise ValueError("the reviewed model rename still contains its source path")
    launch = publication["launch"]
    roles = {"goal_id", "child_id", "search_helper", "reviewer_id"}
    if schema in (3, 4):
        roles.update(("search_goal_id", "search_child_id"))
    if (not isinstance(launch, dict) or set(launch) != roles
            or not all(text_matches(handle, r"0x[0-9a-f]{16}") for handle in launch.values())
            or len(set(launch.values())) != len(roles)):
        raise ValueError("the reviewed model publication requires distinct guest roles")
    checkpoint = publication["checkpoint"]
    if (not isinstance(checkpoint, dict)
            or set(checkpoint) != {"source_machine_id", "trust_anchor_sha256", "sha256", "image_base64"}
            or not text_matches(checkpoint["source_machine_id"], r"[a-f0-9]{32}")
            or checkpoint["source_machine_id"] == publication["machine_id"]
            or not text_matches(checkpoint["trust_anchor_sha256"], r"[a-f0-9]{64}")
            or not isinstance(checkpoint["image_base64"], str)
            or len(checkpoint["image_base64"]) != 4 * ((NATIVE_CHECKPOINT_BYTES + 2) // 3)):
        raise ValueError("invalid reviewed model checkpoint source")
    journal = b64decode(checkpoint["image_base64"], validate=True)
    receipt = native_checkpoint_receipt(journal)
    if (b64encode(journal).decode("ascii") != checkpoint["image_base64"] or receipt["sha256"] != checkpoint["sha256"]
            or receipt.get("checkpoint_operation") != MODEL_PLAN or receipt.get("model_action") != "search"):
        raise ValueError("the publication requires the verified model search decision")
    return publication


def model_publication_release(machine, goal):
    release = machine.get("release")
    if not isinstance(release, dict) or not isinstance(goal, dict):
        raise ValueError("the publication requires the original release and goal measurements")
    return {"architecture": machine.get("architecture"), "manifest_sha256": release.get("manifest_sha256"),
            "search_elf_sha256": goal.get("search_elf_sha256")}


def capture_model_publication(image, checkpoint, machine, goal):
    update = goal["file_update"]
    source = machine["checkpoint_source"]
    origin = source.get("restored_from", source)
    proof = {
        "schema": 2, "machine_id": machine["machine_id"], "source_path": update["source"],
        "source_tree_sha256": machine["input_tree"]["sha256"],
        "batch_sha256": goal["batch_sha256"], "revision": goal["base_revision"] + 1,
        "launch": {key: goal[key] for key in ("goal_id", "child_id", "search_helper", "reviewer_id")},
        "release": model_publication_release(machine, goal),
        "checkpoint": {"source_machine_id": origin["machine_id"], "trust_anchor_sha256": source["trust_anchor_sha256"],
                       "sha256": source["sha256"], "image_base64": b64encode(checkpoint).decode("ascii")},
    }
    operation = update["operation"]
    if operation != "delete":
        proof.update(path=update["destination"], sha256=update["output_sha256"])
    if operation in ("replace", "delete"):
        proof.update(schema=4 if operation == "delete" else 3, operation=operation, input_sha256=update["input_sha256"],
                     search_reply_sha256=goal["search_reply_sha256"])
        proof["launch"].update(search_goal_id=goal["search_goal_id"], search_child_id=goal["search_child_id"])
    return verified_model_publication(image, proof)


def model_publication(image, machine):
    if "model_publication" not in machine:
        return None
    proof = verified_model_publication(image, machine["model_publication"])
    if (proof["schema"] in (2, 3, 4) and proof["machine_id"] == machine["machine_id"]
            and proof["release"] != model_publication_release(machine, machine.get("goal"))):
        raise ValueError("the publication release differs from the original measured machine")
    return proof


def tree_inventory(directory, digest):
    image, machine = checked_tree(directory, digest, ("pending", "approved"),
                                  "tree inventory requires a retained snapshot with the requested digest")
    inventory = {"machine_id": machine["machine_id"], "tree": machine["tree"], **image_inventory(image)}
    publication = organizer_publication(image, machine)
    if publication is not None:
        inventory["publication"] = publication
    if (model := model_publication(image, machine)) is not None:
        inventory["model_publication"] = model
    return inventory


def approved_tree_seed(directory, digest):
    image, machine = approved_tree(directory, digest)
    tree = machine["tree"]
    base = tree_base(image, digest)
    provenance = {
        "format": base.format.name, "machine_id": machine["machine_id"], "sha256": digest, "generation": tree["generation"],
        "revision": tree["revision"], "batch_sha256": tree["batch_sha256"], "checksum": tree["checksum"],
    }
    provenance["source_machine_id"] = tree_origin_machine(machine)
    restored = machine.get("restored_from")
    if restored is not None:
        provenance["backup_sha256"] = restored["backup_sha256"]
    publication = organizer_publication(image, machine)
    if publication is not None:
        provenance["publication"] = publication
    if (model := model_publication(image, machine)) is not None:
        provenance["model_publication"] = model
    return base, provenance


def select_tree_file(base, path, tree):
    data = base.files.get(path.encode("utf-8"))
    if data is None:
        raise ValueError("the selected file is absent from the approved tree")
    return {"guest_path": path, "sha256": sha256(data).hexdigest(), "bytes": len(data),
            "tree_sha256": tree["sha256"], "machine_id": tree["machine_id"]}


def model_publication_checkpoint(tree, artifact):
    publication = tree.get("model_publication", {})
    if (publication.get("operation") == "replace" or publication.get("path") != artifact["guest_path"]
            or publication.get("sha256") != artifact["sha256"]):
        return None
    saved = publication["checkpoint"]
    journal = b64decode(saved["image_base64"], validate=True)
    source = {"machine_id": saved["source_machine_id"], "trust_anchor_sha256": saved["trust_anchor_sha256"],
              "publication_machine_id": publication["machine_id"], "tree_sha256": tree["sha256"],
              **native_checkpoint_receipt(journal)}
    return journal, source


def tree_origin_machine(machine):
    for operation in ("restored_from", "upgraded_from", "pruned_from"):
        if operation in machine:
            provenance = machine[operation]
            return provenance.get("origin_machine_id", provenance["source_machine_id"])
    return machine["machine_id"]


def export_tree_file(directory, digest, path, destination, expected=None):
    image, machine = approved_tree(directory, digest)
    base = tree_base(image, digest)
    receipt = select_tree_file(base, path, machine["tree"] | {"machine_id": machine["machine_id"]})
    if expected is not None and receipt["sha256"] != expected:
        raise ValueError("the approved tree file differs from the requested digest")
    publication = organizer_publication(image, machine)
    if publication is not None and publication["path"] == path:
        receipt["publication"] = publication
    model = model_publication(image, machine)
    if model is not None and model.get("path") == path:
        receipt["model_publication"] = model
    if re.fullmatch(WORK_FILE_PATH, path):
        restored = machine.get("restored_from", {})
        selected_publication = receipt.get("publication") or receipt.get("model_publication")
        source = selected_publication["machine_id"] if selected_publication else tree_origin_machine(machine)
        native_tree = {"source_machine_id": source, "approved_machine_id": machine["machine_id"],
                       "tree_sha256": digest, "guest_path": path, "file_sha256": receipt["sha256"]}
        if restored:
            native_tree["backup_sha256"] = restored["backup_sha256"]
        receipt["native_tree"] = native_tree
    data = base.files[path.encode("utf-8")]
    install_verified(destination, data, lambda file: verified_bytes(file, receipt), 0o600)
    return receipt


def export_tree(directory, digest, destination):
    image, machine = approved_tree(directory, digest)
    tree = machine["tree"]
    publication = organizer_publication(image, machine)
    model = model_publication(image, machine)
    install_verified(destination, image, lambda path: verified_tree(path, tree, machine["storage"]), 0o600)
    exported = {"machine_id": machine["machine_id"], "sha256": digest, "bytes": len(image),
                "generation": tree["generation"], "batch_sha256": tree["batch_sha256"]}
    if publication is not None:
        exported["publication"] = publication
    if model is not None:
        exported["model_publication"] = model
    return exported
