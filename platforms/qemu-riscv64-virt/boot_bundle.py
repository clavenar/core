"""Resolve native boot inputs from a release checksum manifest."""

from hashlib import sha256
import re

from host_json import decode_json
from qemu_native import TARGETS


def read_limited(path, limit):
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path.name} exceeds its release format limit")
    return data


def boot_bundle(directory, expected=None):
    raw = read_limited(directory / "SHA256SUMS", 16384)
    manifest = sha256(raw).hexdigest()
    if expected is not None and manifest != expected:
        raise ValueError("release checksum manifest SHA-256 mismatch")
    sums = {}
    for line in raw.splitlines():
        match = re.fullmatch(rb"([0-9a-f]{64})  ([A-Za-z0-9_.-]+)", line)
        if not match:
            raise ValueError("invalid release checksum entry")
        name = match[2].decode("ascii")
        if name in sums or name in (".", ".."):
            raise ValueError("ambiguous release checksum entry")
        sums[name] = match[1].decode("ascii")
    raw = read_limited(directory / "build.json", 65536)
    if sha256(raw).hexdigest() != sums.get("build.json"):
        raise ValueError("release metadata SHA-256 mismatch")
    metadata = decode_json(raw)
    if not isinstance(metadata, dict):
        raise ValueError("invalid release metadata")
    arch = next((name for name, triple in TARGETS.items() if triple == metadata.get("target")), None)
    if arch is None or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", str(metadata.get("kernel_version"))):
        raise ValueError("unsupported release platform or version")
    label = "riscv64" if arch == "rv64" else arch
    base = f"clavenar-{label}-{metadata['kernel_version']}"
    images = [name for name in (base + ".elf", base + "-tls.elf") if name in sums]
    if len(images) != 1 or "portable.cpio" not in sums:
        raise ValueError("release requires one platform ELF and a portable initrd")
    revision = metadata.get("git_revision")
    if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("missing release source revision")
    return (arch, directory / images[0], sums[images[0]], directory / "portable.cpio", sums["portable.cpio"],
            {"manifest_sha256": manifest, "revision": revision, "version": metadata["kernel_version"]})
