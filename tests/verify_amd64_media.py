"""Boot a verified AMD64 release through its UEFI boot medium."""

import argparse
from hashlib import file_digest, sha256
import os
import json
from pathlib import Path
import re
from shutil import copyfile
from subprocess import run
from tempfile import TemporaryDirectory

from test_amd64 import boot_until, pci_disk
from boot_bundle import boot_bundle, verify_release_files

ISO_NAME = "clavenar-amd64-uefi.iso"


def firmware_args(code, variables):
    code = str(code.resolve()).replace(",", ",,")
    variables = str(variables.resolve()).replace(",", ",,")
    return ("-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={code}",
            "-drive", f"if=pflash,unit=1,format=raw,file={variables}")


def boot_media(image, code, initial_variables, directory, banner, *, commands, disk=(), usb=False):
    variables = directory / "vars.fd"
    copyfile(initial_variables, variables)
    if usb:
        path = str(image).replace(",", ",,")
        media = ("-drive", f"if=none,id=uefiusb,file={path},format=raw,readonly=on",
                 "-device", "qemu-xhci,id=xhci", "-device", "usb-storage,bus=xhci.0,drive=uefiusb,bootindex=1")
    else:
        media = ("-boot", "order=d", "-cdrom", image)
    args = (*firmware_args(code, variables), *media, *disk)
    interactions = []
    for command, marker in commands:
        interactions.append((b"clsh> ", command.encode("ascii") + b"\n"))
        if marker is not None:
            interactions.append((marker, None))
    return boot_until(None, b"clsh> ", kernel=None, qemu_args=args, timeout=40, interactions=interactions,
                      required=[banner, b"Multiboot2 usable RAM=", b"W^X enabled"])


def checked_media_contents(image, directory, kernel_pin, initrd_pin):
    files = ("boot/clavenar.elf", "boot/portable.cpio", "boot/efi.img", "EFI/BOOT/BOOTX64.EFI")
    arguments = []
    for name in files:
        arguments.extend(("-extract", "/" + name, directory / Path(name).name))
    run(["xorriso", "-osirrox", "on", "-indev", image, *arguments], check=True, capture_output=True, timeout=30)
    for name, expected in zip(files, (kernel_pin, initrd_pin)):
        with (directory / Path(name).name).open("rb") as extracted:
            if file_digest(extracted, "sha256").hexdigest() != expected:
                raise ValueError(f"the UEFI image contains a different {name}")
    loader = directory / "esp-bootx64.efi"
    run(["mcopy", "-i", directory / "efi.img", "::/EFI/BOOT/BOOTX64.EFI", loader],
        check=True, capture_output=True, timeout=15)
    if loader.read_bytes() != (directory / "BOOTX64.EFI").read_bytes():
        raise ValueError("the EFI partition loader differs from the ISO boot loader")


def verify_journal(image, code, initial_variables, directory, banner, template, *, usb_recovery=False):
    journal = directory / "uefi-tree.img"
    copyfile(template, journal)
    output = boot_media(image, code, initial_variables, directory, banner, disk=pci_disk(journal), commands=(
        ("mkdir /work", None),
        ("goal create --durable --publish-under /work", b"goal created"),
        ("goal stage-create firmware.txt durable-via-uefi", b"creation staged"),
        ("goal run hello", b"child=0x"),
        ("wait hello", b"hello exited 0x0000000000000000"),
        ("goal diff --via echo", b"ready to commit"),
        ("goal commit", b"creation committed"),
        ("goal close", b"goal closed"),
        ("goal status --durable", b"writes=available"),
    ))
    receipt = re.search(rb"durable_format=[^\r\n]+", output)
    assert receipt and b"generation=0x0000000000000001" in receipt[0], output
    batch = re.search(rb"batch_sha256=([a-f0-9]{64})", receipt[0])
    assert batch, output
    frozen = journal.read_bytes()
    recovered = boot_media(image, code, initial_variables, directory, banner,
                           disk=pci_disk(journal, readonly=True), usb=usb_recovery, commands=(
        ("goal status --durable", receipt[0].replace(b"writes=available", b"writes=unavailable")),
        ("cat /work/firmware.txt", b"durable-via-uefi"),
    ))
    assert b"durable rename recovered generation=0x0000000000000001" in recovered, recovered
    assert journal.read_bytes() == frozen, "read-only recovery changed the journal"
    return {"generation": 1, "batch_sha256": batch[1].decode("ascii"),
            "image_sha256": sha256(frozen).hexdigest(),
            "read_only_recovery": "usb" if usb_recovery else "optical"}


def verify_media(directory, code, initial_variables, revision=None, *,
                 require_reproducible=False, usb=False, manifest_sha256=None, check_contents=False):
    manifest, sums = verify_release_files(directory, manifest_sha256)
    target, _, kernel_pin, _, initrd_pin, identity = boot_bundle(directory, manifest)
    metadata = json.loads((directory / "build.json").read_bytes())
    if target != "amd64" or (revision and identity["revision"] != revision):
        raise ValueError("the UEFI bundle differs from its expected target or revision")
    image = directory / ISO_NAME
    digest = sums.get(ISO_NAME)
    if digest is None or metadata.get("boot_media") != {"file": ISO_NAME, "firmware": "uefi", "sha256": digest}:
        raise ValueError("the UEFI image differs from its measured release metadata")
    if require_reproducible and metadata.get("boot_media_rebuild_verified") is not True:
        raise ValueError("the UEFI image requires a verified independent media build")
    banner = f"Clavenar kernel booted (v{metadata['kernel_version']})".encode()
    with TemporaryDirectory(prefix="clavenar-uefi-") as scratch:
        scratch = Path(scratch)
        if check_contents:
            checked_media_contents(image, scratch, kernel_pin, initrd_pin)
        model_size = (image.parent / "text_rank.wasm").stat().st_size
        launch = (
            f"agent run external --wasm-file text_rank.wasm --module-sha256 {metadata['local_rank_model_sha256']} "
            "--fuel 32 4 1"
        )
        commands = (
            ("cat /hello.txt", b"Hello from RamFS"),
            ("ls /initrd", b"text_rank.wasm"),
            (f"goal create --agent-sha256 {metadata['portable_worker_sha256']} --read-under /initrd "
             f"--read-bytes {model_size} --reply-bytes 4", b"goal created"),
            ("goal grant-file --directory /initrd", b"file granted"),
            (launch, b"child=0x"),
            ("wait external", b"external exited 0x0000000000000000"),
            ("recv external", b"Wasm result 9"),
            ("goal close", b"goal closed"),
        )
        boot_media(image, code, initial_variables, scratch, banner, commands=commands)
        journal = verify_journal(image, code, initial_variables, scratch, banner,
                                 directory / metadata["ramfs_journal_template"], usb_recovery=usb)
        if usb:
            boot_media(image, code, initial_variables, scratch, banner, commands=commands, usb=True)
    return {"version": identity["version"], "revision": identity["revision"], "manifest_sha256": manifest,
            "image_sha256": digest, "kernel_sha256": kernel_pin, "initrd_sha256": initrd_pin,
            "accelerator": os.getenv("CLV_AMD64_ACCEL", "tcg"), "usb": usb, "checked_contents": check_contents,
            "score": 9, "journal": journal}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--firmware-code", type=Path, default=Path("/usr/share/OVMF/OVMF_CODE_4M.fd"))
    parser.add_argument("--firmware-vars", type=Path, default=Path("/usr/share/OVMF/OVMF_VARS_4M.fd"))
    parser.add_argument("--manifest-sha256", help="pin the exact AMD64 checksum manifest")
    parser.add_argument("--revision", help="expected full Git revision of the release")
    parser.add_argument("--require-reproducible", action="store_true", help="require a verified independent build")
    parser.add_argument("--check-contents", action="store_true", help="measure the kernel, archive and EFI loaders inside the ISO with xorriso and mtools")
    parser.add_argument("--usb", action="store_true", help="also boot the same image as USB mass storage")
    parser.add_argument("--json", action="store_true", help="print the measured firmware acceptance result")
    args = parser.parse_args()
    receipt = verify_media(args.bundle.resolve(), args.firmware_code, args.firmware_vars, args.revision,
                 require_reproducible=args.require_reproducible, usb=args.usb,
                           manifest_sha256=args.manifest_sha256, check_contents=args.check_contents)
    if args.json:
        print(json.dumps(receipt, sort_keys=True))
    else:
        print("Verified AMD64 UEFI boot for kernel", receipt["version"])
