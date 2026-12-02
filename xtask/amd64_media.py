"""Assemble the AMD64 EFI boot medium with the packaged kernel and boot archive."""

from pathlib import Path
from shutil import copyfile
from subprocess import run
from tempfile import TemporaryDirectory

GRUB_MODULES = "/usr/lib/grub/x86_64-efi"
UEFI_IMAGE = "clavenar-amd64-uefi.iso"

GRUB_CONFIG = """serial --unit=0 --speed=115200
terminal_input serial
terminal_output serial
set timeout=0

menuentry 'Clavenar AMD64' {
    multiboot2 /boot/clavenar.elf
    module2 /boot/portable.cpio
    boot
}
"""


def build_uefi_media(directory, kernel, initrd):
    image = directory / UEFI_IMAGE
    with TemporaryDirectory(prefix="uefi-tree-", dir=directory.parent) as tree:
        boot = Path(tree) / "boot"
        grub = boot / "grub"
        grub.mkdir(parents=True)
        copyfile(kernel, boot / "clavenar.elf")
        copyfile(initrd, boot / "portable.cpio")
        (grub / "grub.cfg").write_text(GRUB_CONFIG)
        run(["grub-mkrescue", "--directory", GRUB_MODULES, "--output", image, tree], check=True)
    return image
