"""Boot a verified AMD64 release through its UEFI boot medium."""

import argparse
from hashlib import file_digest
import json
from pathlib import Path
from shutil import copyfile
from subprocess import run
from tempfile import TemporaryDirectory

from test_amd64 import boot_until

ISO_NAME = "clavenar-amd64-uefi.iso"


def firmware_args(code, variables):
    code = str(code.resolve()).replace(",", ",,")
    variables = str(variables.resolve()).replace(",", ",,")
    return ("-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={code}",
            "-drive", f"if=pflash,unit=1,format=raw,file={variables}")


def verify_media(directory, code, initial_variables, revision=None):
    run(["sha256sum", "--strict", "-c", "SHA256SUMS"], cwd=directory, check=True)
    metadata = json.loads((directory / "build.json").read_bytes())
    if metadata.get("target") != "x86_64-unknown-none" or (revision and metadata.get("git_revision") != revision):
        raise ValueError("the UEFI bundle differs from its expected target or revision")
    image = directory / ISO_NAME
    with image.open("rb") as source:
        digest = file_digest(source, "sha256").hexdigest()
    if metadata.get("boot_media") != {"file": ISO_NAME, "firmware": "uefi", "sha256": digest}:
        raise ValueError("the UEFI image differs from its measured release metadata")
    banner = f"Clavenar kernel booted (v{metadata['kernel_version']})".encode()
    with TemporaryDirectory(prefix="clavenar-uefi-") as directory:
        variables = Path(directory) / "vars.fd"
        copyfile(initial_variables, variables)
        args = (*firmware_args(code, variables), "-boot", "order=d", "-cdrom", image)
        boot_until(None, b"Hello from RamFS", kernel=None, qemu_args=args, timeout=40,
                   interactions=[(b"clsh> ", b"cat /hello.txt\n")],
                   required=[banner, b"Multiboot2 usable RAM=", b"W^X enabled"])
    print("Verified AMD64 UEFI boot for kernel", metadata["kernel_version"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--firmware-code", type=Path, default=Path("/usr/share/OVMF/OVMF_CODE_4M.fd"))
    parser.add_argument("--firmware-vars", type=Path, default=Path("/usr/share/OVMF/OVMF_VARS_4M.fd"))
    parser.add_argument("--revision", help="expected full Git revision of the release")
    args = parser.parse_args()
    verify_media(args.bundle.resolve(), args.firmware_code, args.firmware_vars, args.revision)
