"""Verify the payloads and Extlinux entry inside a pinned RV64 boot volume."""

from hashlib import sha256
from subprocess import SubprocessError, check_output


EXTLINUX = b"""default clavenar
label clavenar
    linux /clavenar.Image
    initrd /portable.cpio
"""

VOLUME_BYTES = 16 * 1024 * 1024
SD_INPUT_FILE = "CLVINPUT.TXT"
SD_INPUT_MAX_BYTES = 4096
SD_GUEST_INPUT_NAME = "board-input.txt"


def gem_boot_options(release):
    return {f"gem_{name}": release.get(f"unleashed_gem_{name}", False)
            for name in ("loopback", "network", "boot_data")}


def extlinux_config(*, gem_loopback=False, gem_network=False, gem_boot_data=False):
    if gem_loopback and gem_network:
        raise ValueError("the HiFive Unleashed GEM network and loopback modes are mutually exclusive")
    if gem_boot_data and not gem_network:
        raise ValueError("the HiFive Unleashed boot record requires GEM network mode")
    if gem_network:
        boot_data = b" clavenar.gem-boot-data" if gem_boot_data else b""
        return EXTLINUX + b"    append clavenar.gem-network" + boot_data + b"\n"
    if gem_loopback:
        return EXTLINUX + b"    append clavenar.gem-loopback\n"
    return EXTLINUX


def contents(volume, filename):
    try:
        return check_output(["mtype", "-i", volume, "::/" + filename], timeout=10)
    except (OSError, SubprocessError) as error:
        raise ValueError(f"could not measure {filename} from the U-Boot volume with Mtools") from error


def verify_sd_input(volume, expected):
    data = contents(volume, SD_INPUT_FILE)
    if len(data) != expected["bytes"] or sha256(data).hexdigest() != expected["sha256"]:
        raise ValueError("the U-Boot volume contains a different HiFive Unleashed input file")


def verify_payloads(volume, kernel_pin, initrd_pin, *, gem_loopback=False, gem_network=False, gem_boot_data=False):
    if volume.stat().st_size != VOLUME_BYTES:
        raise ValueError("the U-Boot volume differs from its fixed FAT size")
    config = extlinux_config(gem_loopback=gem_loopback, gem_network=gem_network, gem_boot_data=gem_boot_data)
    if contents(volume, "extlinux/extlinux.conf") != config:
        raise ValueError("the U-Boot volume contains a different Extlinux entry")
    for filename, pin in (("clavenar.Image", kernel_pin), ("portable.cpio", initrd_pin)):
        if sha256(contents(volume, filename)).hexdigest() != pin:
            raise ValueError(f"the U-Boot volume contains a different {filename}")
