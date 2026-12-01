"""Boot settings for the supported single-CPU native QEMU machines."""
from pathlib import Path

TARGETS = {"rv64": "riscv64gc-unknown-none-elf", "amd64": "x86_64-unknown-none"}


def kernel_path(arch):
    return Path("target") / TARGETS[arch] / "release" / "clavenar-kernel"


def machine(arch, accel="tcg"):
    if arch == "amd64":
        return ["qemu-system-x86_64", "-machine", "pc", "-accel", accel, "-no-reboot"]
    if arch != "rv64" or accel != "tcg":
        raise ValueError(f"unsupported native machine {arch}/{accel}")
    return ["qemu-system-riscv64", "-machine", "virt", "-accel", accel, "-bios", "default",
            "-global", "virtio-mmio.force-legacy=off"]


def virtio(arch, kind, options):
    bus = "pci,disable-legacy=on" if arch == "amd64" else "device"
    return f"virtio-{kind}-{bus},{options}"

def worker_console(restricted):
    if not restricted:
        return ["-nographic"]
    return [
        "-no-user-config", "-nodefaults", "-display", "none", "-monitor", "none",
        "-chardev", "stdio,id=terminal,mux=on,signal=off", "-serial", "chardev:terminal",
        "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
    ]
