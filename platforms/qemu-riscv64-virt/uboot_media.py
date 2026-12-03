"""Verify the payloads and Extlinux entry inside a pinned RV64 boot volume."""

from hashlib import sha256
from subprocess import SubprocessError, check_output


EXTLINUX = b"""default clavenar
label clavenar
    linux /clavenar.Image
    initrd /portable.cpio
"""

VOLUME_BYTES = 16 * 1024 * 1024


def verify_payloads(volume, kernel_pin, initrd_pin):
    def contents(filename):
        try:
            return check_output(["mtype", "-i", volume, "::/" + filename], timeout=10)
        except (OSError, SubprocessError) as error:
            raise ValueError(f"could not measure {filename} from the U-Boot volume with Mtools") from error

    if volume.stat().st_size != VOLUME_BYTES:
        raise ValueError("the U-Boot volume differs from its fixed FAT size")
    if contents("extlinux/extlinux.conf") != EXTLINUX:
        raise ValueError("the U-Boot volume contains a different Extlinux entry")
    for filename, pin in (("clavenar.Image", kernel_pin), ("portable.cpio", initrd_pin)):
        if sha256(contents(filename)).hexdigest() != pin:
            raise ValueError(f"the U-Boot volume contains a different {filename}")
