"""Transfer a settled native MCP checkpoint for offline inspection."""

from base64 import b64encode
from hashlib import sha256
import json

from boot_bundle import read_limited
from machine_artifact import install_verified
from machine_checkpoint import native_checkpoint_receipt, native_checkpoint_seed


SOURCE_FIELDS = ("machine_id", "architecture", "trust_anchor_sha256")


def backup_native_checkpoint(directory, digest, output):
    image, source = native_checkpoint_seed(directory, digest)
    document = {
        "schema": 1,
        "kind": "native-mcp-checkpoint",
        "source": {key: source[key] for key in SOURCE_FIELDS},
        "checkpoint": native_checkpoint_receipt(image),
        "image_base64": b64encode(image).decode("ascii"),
    }
    encoded = (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")

    def confirm(path):
        if read_limited(path, len(encoded)) != encoded:
            raise ValueError("existing file differs from the requested native checkpoint backup")

    install_verified(output, encoded, confirm, 0o600)
    return {"source_machine_id": source["machine_id"], "checkpoint_sha256": digest,
            "backup_sha256": sha256(encoded).hexdigest()}
