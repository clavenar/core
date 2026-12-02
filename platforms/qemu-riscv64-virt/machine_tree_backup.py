"""Transfer one approved native tree with its guest commit receipt."""

from base64 import b64encode
from hashlib import sha256
import json

from machine_artifact import approved_tree, install_verified


STORAGE_RECEIPT = ("state", "generation", "checksum", "revision", "batch_sha256")
TREE_RECEIPT = ("generation", "checksum", "revision", "batch_sha256", "bytes", "sha256", "files")


def backup_tree(directory, digest, output):
    image, machine = approved_tree(directory, digest)
    document = {
        "schema": 1,
        "source_machine_id": machine["machine_id"],
        "storage": {key: machine["storage"][key] for key in STORAGE_RECEIPT},
        "tree": {key: machine["tree"][key] for key in TREE_RECEIPT},
        "image_base64": b64encode(image).decode("ascii"),
    }
    encoded = (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    pin = sha256(encoded).hexdigest()

    def confirm(path):
        with path.open("rb") as source:
            if source.read(len(encoded) + 1) != encoded:
                raise ValueError("existing file differs from the requested tree backup")

    install_verified(output, encoded, confirm, 0o600)
    return {"source_machine_id": machine["machine_id"], "tree_sha256": digest, "backup_sha256": pin}
