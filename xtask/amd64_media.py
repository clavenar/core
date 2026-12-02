"""Assemble reproducible AMD64 EFI media from the packaged kernel and archive."""

from datetime import datetime, timezone
import os
from pathlib import Path
from shutil import copyfile
from subprocess import run
from tempfile import TemporaryDirectory

GRUB_MODULES = "/usr/lib/grub/x86_64-efi"
UEFI_IMAGE = "clavenar-amd64-uefi.iso"
GRUB_FORMAT = "x86_64-efi"
GRUB_BOOT_MODULES = (
    "part_gpt", "part_msdos", "fat", "iso9660", "search", "search_fs_file",
    "serial", "terminal", "multiboot2", "boot", "normal",
)

GRUB_CONFIG = """serial --unit=0 --speed=115200
terminal_input serial
terminal_output serial
search --file --set=root /boot/clavenar.elf
multiboot2 /boot/clavenar.elf
module2 /boot/portable.cpio
boot
"""


def build_uefi_media(directory, kernel, initrd, *, source_date, revision):
    image = directory / UEFI_IMAGE
    stamp = datetime.fromtimestamp(source_date, timezone.utc).strftime("%Y%m%d%H%M%S00")
    environment = os.environ | {"SOURCE_DATE_EPOCH": str(source_date), "TZ": "UTC"}
    with TemporaryDirectory(prefix="uefi-tree-", dir=directory.parent) as scratch:
        work = Path(scratch)
        tree = work / "iso"
        boot = tree / "boot"
        efi = tree / "EFI/BOOT/BOOTX64.EFI"
        boot.mkdir(parents=True)
        efi.parent.mkdir(parents=True)
        copyfile(kernel, boot / "clavenar.elf")
        copyfile(initrd, boot / "portable.cpio")
        config = work / "grub.cfg"
        config.write_text(GRUB_CONFIG)
        esp = boot / "efi.img"
        serial = "0x" + revision[:8]
        commands = (
            ["grub-mkimage", "-d", GRUB_MODULES, "-O", GRUB_FORMAT, "-p", "/boot/grub",
             "-c", config, "-o", efi, *GRUB_BOOT_MODULES],
            ["mformat", "-i", esp, "-f", "2880", "-N", serial, "-C", "::"],
            ["mmd", "-i", esp, "::/EFI", "::/EFI/BOOT"],
            ["mcopy", "-i", esp, efi, "::/EFI/BOOT/BOOTX64.EFI"],
            ["xorriso", "-as", "mkisofs", "-o", image, "-V", "CLAVENAR",
             "--modification-date=" + stamp, "--set_all_file_dates", stamp,
             "-e", "boot/efi.img", "-no-emul-boot", "-efi-boot-part", "--efi-boot-image", tree],
        )
        for command in commands:
            run(command, env=environment, check=True)
    return image
