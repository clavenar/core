"""Transfer a native HTTPS checkpoint for offline inspection."""

from base64 import b64decode, b64encode
from hashlib import sha256
import json
import os
import re
import stat

from host_json import decode_json
from machine_artifact import install_verified
from machine_checkpoint import MIN_BYTES, MODEL_PLAN, native_checkpoint_receipt, native_checkpoint_seed


from machine_record import MachineRecord, retain_read_only, runtime_directory


MAX_BACKUP_BYTES = 8192
SOURCE_FIELDS = ("machine_id", "architecture", "trust_anchor_sha256")


def backup_kind(checkpoint):
    return "native-model-checkpoint" if checkpoint.get("checkpoint_operation") == MODEL_PLAN else "native-mcp-checkpoint"


def read_private_backup(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > MAX_BACKUP_BYTES):
            raise ValueError("expected a bounded private owner-controlled native checkpoint backup")
        encoded = source.read(MAX_BACKUP_BYTES + 1)
    if len(encoded) != info.st_size:
        raise ValueError("the native checkpoint backup changed while being read")
    return encoded


def load_native_backup(path, pin):
    encoded = read_private_backup(path)
    if sha256(encoded).hexdigest() != pin:
        raise ValueError("native checkpoint backup SHA-256 mismatch")
    document = decode_json(encoded)
    if (not isinstance(document, dict)
            or set(document) != {"schema", "kind", "source", "checkpoint", "image_base64"}
            or type(document["schema"]) is not int or document["schema"] != 1):
        raise ValueError("unrecognized native checkpoint backup")
    source = document["source"]
    if (not isinstance(source, dict) or set(source) != set(SOURCE_FIELDS)
            or source["architecture"] not in ("rv64", "amd64")
            or any(not isinstance(source[key], str) for key in SOURCE_FIELDS)
            or not re.fullmatch(r"[a-f0-9]{32}", source["machine_id"])
            or not re.fullmatch(r"[a-f0-9]{64}", source["trust_anchor_sha256"])):
        raise ValueError("invalid native checkpoint source proof")
    body = document["image_base64"]
    if not isinstance(body, str) or len(body) != 4 * ((MIN_BYTES + 2) // 3):
        raise ValueError("invalid native checkpoint backup image")
    image = b64decode(body, validate=True)
    if body != b64encode(image).decode("ascii"):
        raise ValueError("noncanonical native checkpoint backup image")
    saved = document["checkpoint"]
    measured = native_checkpoint_receipt(image, allow_pending=True)
    if document["kind"] != backup_kind(measured):
        raise ValueError("native checkpoint backup kind differs from the journal operation")
    if (not isinstance(saved, dict) or set(saved) != set(measured)
            or any(type(saved[key]) is not type(value) or saved[key] != value for key, value in measured.items())):
        raise ValueError("native checkpoint backup receipt differs from the journal")
    return image, source, measured


def verify_native_backup(path, pin):
    _, source, checkpoint = load_native_backup(path, pin)
    return {"backup_sha256": pin, "source": source, "checkpoint": checkpoint}


def native_backup_bytes(image, origin):
    checkpoint = native_checkpoint_receipt(image, allow_pending=True)
    document = {
        "schema": 1,
        "kind": backup_kind(checkpoint),
        "source": {key: origin[key] for key in SOURCE_FIELDS},
        "checkpoint": checkpoint,
        "image_base64": b64encode(image).decode("ascii"),
    }
    return (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def backup_native_checkpoint(directory, digest, output):
    image, source = native_checkpoint_seed(directory, digest)
    origin = source.get("restored_from", source)
    encoded = native_backup_bytes(image, origin)

    pin = sha256(encoded).hexdigest()
    if "restored_from" in source and source["restored_from"]["backup_sha256"] != pin:
        raise ValueError("the restored checkpoint differs from its original backup")

    def confirm(path):
        if read_private_backup(path) != encoded:
            raise ValueError("existing file differs from the requested native checkpoint backup")

    install_verified(output, encoded, confirm, 0o600)
    return {"source_machine_id": origin["machine_id"], "checkpoint_sha256": digest,
            "backup_sha256": pin}


def restore_native_backup(path, pin, directory):
    image, source, checkpoint = load_native_backup(path, pin)
    record = MachineRecord(directory, source["architecture"], None, None)
    section = "https" if checkpoint["peer"] == "primary" else "https_" + checkpoint["peer"]
    try:
        record.update("starting", transport="offline-native-checkpoint-restore",
                      network={"trust_anchor_sha256": {section: source["trust_anchor_sha256"]}},
                      restored_from={**source, "backup_sha256": pin})
        with runtime_directory(record):
            scratch = record.directory / "runtime" / "checkpoint.img"
            scratch.write_bytes(image)
            retain_read_only(scratch, record.directory / "checkpoint.img")
            record.update("starting", checkpoint={"state": "retained-native", **checkpoint})
            record.finish("finished", 0)
        return record.data
    finally:
        record.close()
