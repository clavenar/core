"""Verify an offline goal across a QEMU full-machine save and restore."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "platforms" / "qemu-riscv64-virt"))
from machine_snapshot import main as snapshot_main


def build_default_kernel(arch):
    from test_qemu_guest_only import TARGET_DIR, build_kernel

    return build_kernel(TARGET_DIR, arch=arch)


def main():
    snapshot_main(build_default_kernel=build_default_kernel)


if __name__ == "__main__":
    main()
