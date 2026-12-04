"""Verify the kernel, archive and loaders inside a pinned AMD64 boot image."""

from hashlib import file_digest, sha256
from pathlib import Path
from subprocess import SubprocessError, run


def verify_payloads(image, directory, kernel_pin, initrd_pin):
    files = ("boot/clavenar.elf", "boot/portable.cpio", "boot/efi.img", "EFI/BOOT/BOOTX64.EFI")
    arguments = []
    for name in files:
        arguments.extend(("-extract", "/" + name, directory / Path(name).name))
    try:
        run(["xorriso", "-osirrox", "on", "-indev", f"stdio:{image}", *arguments],
            check=True, capture_output=True, timeout=30)
        loader = directory / "esp-bootx64.efi"
        run(["mcopy", "-i", directory / "efi.img", "::/EFI/BOOT/BOOTX64.EFI", loader],
            check=True, capture_output=True, timeout=15)
    except SubprocessError as error:
        raise ValueError(f"could not measure the UEFI image payloads ({error})") from error
    for name, expected in zip(files, (kernel_pin, initrd_pin)):
        with (directory / Path(name).name).open("rb") as extracted:
            if file_digest(extracted, "sha256").hexdigest() != expected:
                raise ValueError(f"the UEFI image contains a different {name}")
    efi = loader.read_bytes()
    if efi != (directory / "BOOTX64.EFI").read_bytes():
        raise ValueError("the EFI partition loader differs from the ISO boot loader")
    return sha256(efi).hexdigest()
