"""Transfer one approved native tree with its guest commit receipt."""

from base64 import b64decode, b64encode
from hashlib import sha256
import json
import re

from boot_bundle import read_limited
from host_json import decode_json

from machine_artifact import (
    TREE_MAX_BYTES, approved_tree, committed_tree_storage, image_inventory, install_verified, latest_tree, model_publication,
    organizer_publication, previous_tree_image, pruned_tree_image, retain_tree, tree_base, tree_origin_machine, tree_receipt,
    upgraded_tree_image, verified_model_publication, verified_organizer_publication, verify_successor,
)
from machine_checkpoint import MIN_BYTES as NATIVE_CHECKPOINT_BYTES
from machine_record import MachineRecord, runtime_directory


STORAGE_RECEIPT = ("state", "generation", "checksum", "revision", "batch_sha256")
MAX_BACKUP_BYTES = 4 * ((TREE_MAX_BYTES + 2) // 3
                        + (max(TREE_MAX_BYTES, NATIVE_CHECKPOINT_BYTES) + 2) // 3) + 4096
TREE_RECEIPT = ("generation", "checksum", "revision", "batch_sha256", "bytes", "sha256", "files")


def load_tree_backup(path, pin):
    return decode_tree_backup(read_limited(path, MAX_BACKUP_BYTES), pin)


def decode_tree_image(encoded):
    if not isinstance(encoded, str):
        raise ValueError("invalid native tree backup image")
    image = b64decode(encoded, validate=True)
    if len(image) > TREE_MAX_BYTES or b64encode(image).decode("ascii") != encoded:
        raise ValueError("invalid native tree backup image")
    return image


def confirm_tree_recovery(image, storage, recovery):
    if (storage["state"] != "observed" or not isinstance(recovery, dict)
            or recovery.keys() != {"attempt", "base_sha256", "base_image_base64"}):
        raise ValueError("invalid native tree recovery receipt")
    attempt = recovery["attempt"]
    expected = {key: storage[key] for key in ("generation", "checksum", "batch_sha256")}
    if (not isinstance(attempt, dict) or attempt != expected or type(attempt["generation"]) is not int
            or not isinstance(recovery["base_sha256"], str)):
        raise ValueError("the recovered tree differs from the publication attempt")
    base = tree_base(decode_tree_image(recovery["base_image_base64"]), recovery["base_sha256"])
    verify_successor(image, storage["generation"], base)
    if not base.generation or storage["revision"] != base.revision + 1 or latest_tree(image).contents.directories != base.directories:
        raise ValueError("the recovered tree differs from the approved base")


def decode_tree_backup(encoded, pin):
    if len(encoded) > MAX_BACKUP_BYTES:
        raise ValueError("native tree backup exceeds its size limit")
    if sha256(encoded).hexdigest() != pin:
        raise ValueError("tree backup SHA-256 mismatch")
    document = decode_json(encoded)
    schema = document.get("schema") if isinstance(document, dict) else None
    fields = {"schema", "source_machine_id", "storage", "tree", "image_base64"}
    if schema == 2:
        fields.add("publication")
    if schema == 3:
        fields.add("origin_machine_id")
    if schema == 4:
        fields.add("model_publication")
    if schema == 5:
        fields.add("recovery")
    if (type(schema) is not int or schema not in (1, 2, 3, 4, 5) or set(document) != fields
            or not isinstance(document["source_machine_id"], str)
            or not re.fullmatch(r"[a-f0-9]{32}", document["source_machine_id"])):
        raise ValueError("unrecognized native tree backup")
    if schema == 3:
        origin = document["origin_machine_id"]
        if (not isinstance(origin, str) or not re.fullmatch(r"[a-f0-9]{32}", origin)
                or origin == document["source_machine_id"]):
            raise ValueError("invalid native tree backup origin")
    image = decode_tree_image(document["image_base64"])
    storage, tree = document["storage"], document["tree"]
    if not isinstance(storage, dict) or set(storage) != set(STORAGE_RECEIPT) or not isinstance(tree, dict):
        raise ValueError("invalid native tree backup receipt")
    verified = tree_receipt(image, storage | {"state": "committed"} if schema == 5 else storage)
    if (set(tree) != set(verified)
            or any(type(value) is not type(tree[key]) or value != tree[key] for key, value in verified.items())
            or any(type(storage[key]) is not type(verified[key]) for key in STORAGE_RECEIPT if key != "state")):
        raise ValueError("native tree backup receipt differs from the journal")
    if schema == 2:
        verified_organizer_publication(image, document["publication"])
    if schema == 4:
        verified_model_publication(image, document["model_publication"])
    if schema == 5:
        confirm_tree_recovery(image, storage, document["recovery"])
    return image, document


def verify_tree_backup(path, pin):
    image, document = load_tree_backup(path, pin)
    result = {"backup_sha256": pin, "source_machine_id": document["source_machine_id"],
              "tree": document["tree"], **image_inventory(image)}
    if document["schema"] == 2:
        result["publication"] = document["publication"]
    if document["schema"] == 3:
        result["origin_machine_id"] = document["origin_machine_id"]
    if document["schema"] == 4:
        result["model_publication"] = document["model_publication"]
    if document["schema"] == 5:
        result["recovery"] = {key: document["recovery"][key] for key in ("attempt", "base_sha256")}
    return result


def retain_offline_tree(directory, image, storage, transport, review_ms, **provenance):
    record = MachineRecord(directory, None, None, None)
    try:
        record.update("starting", transport=transport, **provenance)
        with runtime_directory(record):
            scratch = record.directory / "runtime" / "scratch-tree.img"
            scratch.write_bytes(image)
            tree = retain_tree(scratch, record.directory, storage, review_ms)
            record.update("starting", storage=storage, tree=tree)
            record.finish("finished", 0)
        return record.data
    finally:
        record.close()


def restore_tree_backup(path, pin, directory, review_ms=None, *, generation=None):
    image, document = load_tree_backup(path, pin)
    restored_from = {"source_machine_id": document["source_machine_id"], "backup_sha256": pin}
    storage = document["storage"]
    if document["schema"] == 5:
        restored_from["recovery"] = {key: document["recovery"][key] for key in ("attempt", "base_sha256")}
        storage = storage | {"state": "committed"}
    if generation is not None and generation != document["tree"]["generation"]:
        previous, slot = previous_tree_image(image, generation)
        restored_from.update(generation=slot.generation, source_tree_sha256=document["tree"]["sha256"])
        return retain_offline_tree(directory, previous, committed_tree_storage(slot), "offline-restore", review_ms,
                                   restored_from=restored_from)
    provenance = {"publication": document["publication"]} if document["schema"] == 2 else {}
    if document["schema"] == 3:
        restored_from["origin_machine_id"] = document["origin_machine_id"]
    if document["schema"] == 4:
        provenance["model_publication"] = document["model_publication"]
        restored_from["origin_machine_id"] = document["model_publication"]["machine_id"]
    return retain_offline_tree(directory, image, storage, "offline-restore", review_ms,
                               restored_from=restored_from, **provenance)


def upgrade_tree(directory, digest, target, review_ms=None):
    original, machine = approved_tree(directory, digest)
    image = upgraded_tree_image(original)
    latest = latest_tree(image)
    storage = {**machine["storage"], "checksum": f"{latest.checksum:08x}"}
    publication = organizer_publication(original, machine)
    provenance = {}
    if publication is not None:
        provenance["publication"] = verified_organizer_publication(image, publication)
    if (model := model_publication(original, machine)) is not None:
        provenance["model_publication"] = verified_model_publication(image, model)
    lineage = {"source_machine_id": machine["machine_id"], "tree_sha256": digest,
               "origin_machine_id": tree_origin_machine(machine)}
    return retain_offline_tree(target, image, storage, "offline-format-upgrade", review_ms,
                               upgraded_from=lineage, **provenance)


def prune_tree_history(directory, digest, target, review_ms=None):
    original, machine = approved_tree(directory, digest)
    image = pruned_tree_image(original)
    lineage = {"source_machine_id": machine["machine_id"], "tree_sha256": digest,
               "origin_machine_id": tree_origin_machine(machine)}
    provenance = {}
    if (model := model_publication(original, machine)) is not None:
        provenance["model_publication"] = verified_model_publication(image, model)
    return retain_offline_tree(target, image, machine["storage"], "offline-history-prune", review_ms,
                               pruned_from=lineage, **provenance)


def install_tree_backup(document, output, mode):
    encoded = (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    if len(encoded) > MAX_BACKUP_BYTES:
        raise ValueError("native tree backup exceeds its size limit")

    def confirm(path):
        if read_limited(path, len(encoded)) != encoded:
            raise ValueError("existing file differs from the requested tree backup")

    install_verified(output, encoded, confirm, mode)
    return sha256(encoded).hexdigest()


def retain_observed_tree(image, base, attempt, observed, machine_id, output):
    storage = {"state": "observed", **{key: observed[key] for key in STORAGE_RECEIPT if key != "state"}}
    recovery = {"attempt": {key: attempt[key] for key in ("generation", "checksum", "batch_sha256")},
                "base_sha256": base.digest, "base_image_base64": b64encode(base.image).decode("ascii")}
    confirm_tree_recovery(image, storage, recovery)
    tree = tree_receipt(image, storage | {"state": "committed"})
    if tree["sha256"] != observed["journal_sha256"]:
        raise ValueError("the backed-up tree differs from the observed journal")
    document = {"schema": 5, "source_machine_id": machine_id, "storage": storage, "tree": tree,
                "image_base64": b64encode(image).decode("ascii"), "recovery": recovery}
    return {"sha256": install_tree_backup(document, output, 0o400), "tree_sha256": tree["sha256"]}


def backup_tree(directory, digest, output):
    image, machine = approved_tree(directory, digest)
    document = {
        "schema": 1,
        "source_machine_id": machine["machine_id"],
        "storage": {key: machine["storage"][key] for key in STORAGE_RECEIPT},
        "tree": {key: machine["tree"][key] for key in TREE_RECEIPT},
        "image_base64": b64encode(image).decode("ascii"),
    }
    publication = organizer_publication(image, machine)
    if publication is not None:
        document.update(schema=2, publication=publication)
    elif (model := model_publication(image, machine)) is not None:
        document.update(schema=4, model_publication=model)
    elif (origin := tree_origin_machine(machine)) != machine["machine_id"]:
        document.update(schema=3, origin_machine_id=origin)
    pin = install_tree_backup(document, output, 0o600)
    return {"source_machine_id": machine["machine_id"], "tree_sha256": digest, "backup_sha256": pin}
