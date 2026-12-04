"""Boot settings for the supported native QEMU machines."""
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
from platform import freedesktop_os_release
from struct import pack
from subprocess import run
from time import time_ns

TARGETS = {"rv64": "riscv64gc-unknown-none-elf", "amd64": "x86_64-unknown-none"}
# Ordering matches the native ABI selectors and persisted checkpoint records.
NETWORK_PEERS = {
    "primary": "https",
    "secondary": "https_secondary",
    "tertiary": "https_tertiary",
    "quaternary": "https_quaternary",
    "peer5": "https_peer5",
    "peer6": "https_peer6",
    "peer7": "https_peer7",
    "peer8": "https_peer8",
}
RV64_VECTOR_WIDTHS = (128, 256)
UNLEASHED_SD_HARTS = 5
UNLEASHED_SD_MEMORY_MIB = 8192
UNLEASHED_SD_TCG_THREAD = "single"
QBOOT_ROM = "qboot.rom"
MAX_QBOOT_BYTES = 1 << 20
MODERN_MMIO_ARGS = ("-global", "virtio-mmio.force-legacy=off")
QEMU_SANDBOX_ARGS = ("-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny")
UEFI_OPTICAL_BOOT_INDEX = 1
UEFI_OPTICAL_CONTROLLER = "virtio-scsi"
UEFI_USB_CONTROLLER = "ehci"


def verification_host():
    kernel = os.uname()
    result = {"system": kernel.sysname, "kernel_release": kernel.release, "architecture": kernel.machine}
    try:
        release = freedesktop_os_release()
    except OSError:
        return result
    result["distribution"] = {key.lower(): release[key] for key in ("ID", "VERSION_ID") if key in release}
    return result


def kernel_path(arch):
    return Path("target") / TARGETS[arch] / "release" / "clavenar-kernel"


def machine(arch, accel="tcg", *, board=None, opensbi=None, qboot=None,
            rv64_vector_bits=None, sd_spl=None, sd_tcg_thread=None):
    bios = str(opensbi) if opensbi is not None else "default"
    if qboot is not None and board != "microvm":
        raise ValueError("qboot firmware requires the AMD64 microvm profile")
    if sd_spl is not None and (board != "sifive_u" or opensbi is not None):
        raise ValueError("the SD SPL requires the HiFive Unleashed firmware profile")
    if sd_tcg_thread is not None and (sd_spl is None or sd_tcg_thread != UNLEASHED_SD_TCG_THREAD):
        raise ValueError("the TCG thread setting requires the HiFive Unleashed SD profile")
    if rv64_vector_bits is not None and (
        (arch, accel, board) != ("rv64", "tcg", None)
        or type(rv64_vector_bits) is not int or rv64_vector_bits not in RV64_VECTOR_WIDTHS
    ):
        raise ValueError("the vector width requires a supported RV64 virt CPU")
    if board == "microvm":
        if arch != "amd64" or accel not in ("tcg", "kvm") or opensbi is not None:
            raise ValueError("microvm requires AMD64 TCG or KVM")
        platform = "microvm,acpi=off,pcie=off,rtc=off,pic=on,pit=on"
        options = ["qemu-system-x86_64", "-machine", platform, "-accel", accel, "-no-reboot"]
        if qboot is not None:
            options.extend(("-bios", str(qboot)))
        return options
    if board is not None:
        if (arch, accel, board) != ("rv64", "tcg", "sifive_u"):
            raise ValueError(f"unsupported native board {arch}/{accel}/{board}")
        if sd_spl is not None:
            board = "sifive_u,msel=11"
            bios = str(sd_spl)
            if sd_tcg_thread is not None:
                # SPL can stall with one TCG thread per hart on smaller hosts.
                accel = f"tcg,thread={sd_tcg_thread}"
        return ["qemu-system-riscv64", "-machine", board, "-accel", accel, "-bios", bios]
    if arch == "amd64":
        return ["qemu-system-x86_64", "-machine", "pc", "-accel", accel, "-no-reboot"]
    if arch != "rv64" or accel != "tcg":
        raise ValueError(f"unsupported native machine {arch}/{accel}")
    options = ["qemu-system-riscv64", "-machine", "virt", "-accel", accel, "-bios", bios, *MODERN_MMIO_ARGS]
    if rv64_vector_bits is not None:
        options.extend(("-cpu", f"rv64,v=true,vlen={rv64_vector_bits},elen=64"))
    return options


def dump_virt_dtb(path):
    run([
        "qemu-system-riscv64", "-machine", f"virt,dumpdtb={path}", "-smp", "1",
        "-m", "128M", "-display", "none", "-serial", "none", "-nic", "none",
    ], check=True, capture_output=True, timeout=5)
    return path.read_bytes()


def uefi_arguments(image, code, variables, medium, *, optical_boot_index=UEFI_OPTICAL_BOOT_INDEX,
                   optical_controller=UEFI_OPTICAL_CONTROLLER, usb_controller=UEFI_USB_CONTROLLER):
    if medium not in ("optical", "usb"):
        raise ValueError(f"unsupported UEFI boot medium {medium}")
    code = str(code.resolve()).replace(",", ",,")
    variables = str(variables.resolve()).replace(",", ",,")
    flash = ("-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={code}",
             "-drive", f"if=pflash,unit=1,format=raw,file={variables}")
    path = str(image.resolve()).replace(",", ",,")
    if medium == "optical":
        if optical_boot_index is None:
            return (*flash, "-boot", "order=d", "-cdrom", image)
        disc = (*flash, "-drive", f"if=none,id=ueficd,file={path},media=cdrom,format=raw,readonly=on")
        if optical_controller == "ide":
            return (*disc, "-device", f"ide-cd,bus=ide.1,unit=0,drive=ueficd,bootindex={optical_boot_index}")
        if optical_controller != UEFI_OPTICAL_CONTROLLER:
            raise ValueError(f"unsupported UEFI optical controller {optical_controller}")
        return (*disc, "-device", "virtio-scsi-pci,id=ueficd-controller,disable-legacy=on",
                "-device", f"scsi-cd,bus=ueficd-controller.0,drive=ueficd,bootindex={optical_boot_index}")
    drive = (*flash, "-drive", f"if=none,id=uefiusb,file={path},format=raw,readonly=on")
    if usb_controller == "xhci":
        return (*drive, "-device", "qemu-xhci,id=xhci", "-device", "usb-storage,bus=xhci.0,drive=uefiusb,bootindex=1")
    if usb_controller != UEFI_USB_CONTROLLER:
        raise ValueError(f"unsupported UEFI USB controller {usb_controller}")
    return (*drive, "-device", "ich9-usb-ehci1,id=ehci", "-device", "usb-storage,bus=ehci.0,drive=uefiusb,bootindex=1")


def sd_arguments(volume, *, private_copy=False):
    path = str(volume).replace(",", ",,")
    # The SD controller needs a writable backend. A leased private copy can be measured by the owner.
    protection = "cache=writethrough" if private_copy else "snapshot=on"
    return ("-drive", f"if=sd,file={path},format=raw,{protection}")


@contextmanager
def unleashed_gem_boot_data():
    """Supply the one-use, in-RAM boot record for managed Unleashed networking."""
    fd = os.memfd_create("clavenar-gem-boot-data", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        # Keep the seed out of the signed image, command line and machine record.
        data = pack(">8sq64s", b"CLVGEM01", time_ns(), os.urandom(64))
        if os.write(fd, data) != len(data):
            raise OSError("could not write the complete HiFive Unleashed boot record")
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS,
                    fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL)
        # Supplying no CPU index preserves the normal SPL reset entry.
        loader = f"loader,file=/proc/self/fd/{fd},addr=0x801ff000,force-raw=on"
        yield fd, ("-device", loader, "-no-reboot")
    finally:
        os.close(fd)


def uboot_arguments(volume, firmware, *, board=None):
    if board == "sifive_u":
        return ("-kernel", str(firmware), *sd_arguments(volume.resolve()))
    path = str(volume.resolve()).replace(",", ",,")
    return ("-kernel", str(firmware),
            "-drive", f"if=none,id=uboot,file={path},format=raw,readonly=on",
            "-device", virtio("rv64", "blk", "drive=uboot"))


def virtio(arch, kind, options, *, board=None):
    bus = "pci,disable-legacy=on" if arch == "amd64" and board != "microvm" else "device"
    return f"virtio-{kind}-{bus},{options}"

def worker_console(restricted):
    if not restricted:
        return ["-nographic"]
    return [
        "-no-user-config", "-nodefaults", "-display", "none", "-monitor", "none",
        "-chardev", "stdio,id=terminal,mux=on,signal=off", "-serial", "chardev:terminal",
        *QEMU_SANDBOX_ARGS,
    ]
