"""Save, inspect and recover an offline native VM snapshot."""

import argparse
from contextlib import closing
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
from select import select
from shutil import copyfile, copyfileobj, which
from stat import S_ISREG
from struct import pack
import sys
from tempfile import TemporaryDirectory
import termios
from time import monotonic, monotonic_ns, sleep
import tty

from qemu_monitor import approved_qemu_cpu, qemu_cpu_measurement, qmp_session
from boot_bundle import (
    APPROVED_WASI_COMMAND, APPROVED_WASI_INPUT, NATIVE_RELEASE_MAX_FILE_BYTES,
    PORTABLE_MAX_FUEL, PORTABLE_MODULE_BYTES, PORTABLE_SCORE_INPUTS, PORTABLE_STDIN_BYTES,
    boot_bundle, load_publisher_key, native_bundle_directory, portable_fuel_limit, resolve_wasi_import_approval,
    supports_wasi_import_inspection,
)
from boot_images import digest_argument, snapshot as copy_boot_input
from bundle_archive import package_archive, unpack_release_archive
from firecracker_native import FIRECRACKER_MEMORY_MIB, MAX_FIRECRACKER_BYTES, FirecrackerConsole, write_boot_configuration
from machine_artifact import TREE_MAX_BYTES, export_wasi_result, load_base
from machine_goal import (
    WASI_COMMAND_GOAL, WASI_MAX_REPLY_BYTES, WASI_REPLY_LINE, inspect_wasi_imports, packaged_wasi_command,
    wasi_command_options, wasi_console_reply, wasi_import_inspection_audit, wasi_result_bytes,
)
from machine_record import sync_directory
from machine_resources import Limits, configured_limits, final_usage, systemd_parent, worker_group
from qemu_native import (
    MAX_QBOOT_BYTES, QBOOT_ROM, RV64_VECTOR_WIDTHS,
    QEMU_SANDBOX_ARGS, UEFI_OPTICAL_BOOT_INDEX, UEFI_OPTICAL_CONTROLLER, UEFI_USB_CONTROLLER,
    machine, uboot_arguments, uefi_arguments,
)
from qemu_shell import ARCH, PROMPT, QemuShell
from release_qualification import (
    FIRECRACKER_SNAPSHOT_PROFILE, measured_digest, qualification_digest, read_signed_qualification, report_value,
    verify_snapshot_qboot_receipts,
)
from release_withdrawals import add_withdrawal_options, load_withdrawals
from uboot_media import VOLUME_BYTES, gem_boot_options, verify_payloads as verify_uboot_payloads
from uefi_media import verify_payloads as verify_uefi_payloads

ACCEL = os.getenv("CLV_AMD64_ACCEL", "tcg") if ARCH == "amd64" else "tcg"

MARKER = b"private RamFS marker before full-machine save"
MAX_KERNEL_BYTES = 64 << 20
MAX_SNAPSHOT_BYTES = 512 << 20
MAX_MANIFEST_BYTES = 16 << 10
MAX_OPENSBI_BYTES = 2 << 20
MAX_QEMU_BYTES = 64 << 20
MAX_QEMU_MAP_BYTES = 1 << 20
MAX_QEMU_LIBRARIES = 128
MAX_FIRECRACKER_STATE_BYTES = 1 << 20
FIRECRACKER_MEMORY_BYTES = FIRECRACKER_MEMORY_MIB << 20
FIRECRACKER_SNAPSHOT_VERSION = 7
MAX_OVMF_BYTES = 8 << 20
MAX_UBOOT_BYTES = 8 << 20
MAX_SNAPSHOT_ARCHIVE_BYTES = (MAX_KERNEL_BYTES + MAX_SNAPSHOT_BYTES + NATIVE_RELEASE_MAX_FILE_BYTES
                              + MAX_QEMU_BYTES + max(MAX_OPENSBI_BYTES + MAX_UBOOT_BYTES + VOLUME_BYTES,
                                                     NATIVE_RELEASE_MAX_FILE_BYTES + 2 * MAX_OVMF_BYTES)
                              + TREE_MAX_BYTES + MAX_MANIFEST_BYTES + (1 << 20))
INITRD = "portable.cpio"
FIRECRACKER_MEMORY = "vm.memory"
OPENSBI = "opensbi.bin"
TREE_JOURNAL = "ramfs-tree.img"
UEFI_IMAGE = "uefi.iso"
OVMF_CODE = "ovmf-code.fd"
OVMF_VARS = "ovmf-vars.fd"
UBOOT_ELF = "uboot.elf"
UBOOT_VOLUME = "uboot.img"
SNAPSHOT_PROFILE = re.compile(rf"rv64-tcg(-uboot)?|amd64-(tcg|kvm)(-(optical|usb|microvm))?|{FIRECRACKER_SNAPSHOT_PROFILE}")
MAX_SNAPSHOT_PROFILES = 11
WASI_SNAPSHOT_RESULTS = {
    "linear_score": pack("<Ii", 0, 159),
    "float_score": pack("<If", 0, 22.0),
    "simd_score": pack("<Ii", 0, 159),
    "network_score": pack("<Iiii", 0, 163, -5, 111),
}


def expect_line(guest, command, expected):
    output = guest.command(command)
    if expected not in output.splitlines():
        raise RuntimeError(f"{command!r} did not report {expected!r}: {output!r}")


def packaged_snapshot_sample(release, name, *, result_pin=None, arguments=(), fuel=None, reply_bytes=None,
                             imports_pin=None):
    command = packaged_wasi_command(release.identity, name)
    if command is None:
        raise ValueError("The bundle lacks an approved WASI command")
    inputs = command.get("input", {})
    fuel_limit = portable_fuel_limit(release.metadata)
    if fuel is not None and (type(fuel) is not int or not 1 <= fuel <= fuel_limit):
        raise ValueError("The WASI snapshot fuel exceeds the approved release allowance")
    sample = {"name": name or APPROVED_WASI_COMMAND, "module_sha256": command["sha256"], "module_bytes": command["bytes"],
              "input_sha256": inputs.get("sha256"), "input_bytes": inputs.get("bytes", 0),
              "worker_sha256": command["worker_sha256"], "fuel": fuel_limit if fuel is None else fuel,
              "result_sha256": sha256(WASI_SNAPSHOT_RESULTS[name]).hexdigest() if name is not None else result_pin}
    if inputs.get("format") == "newc":
        sample["input_format"] = "newc"
    if arguments:
        sample["arguments"] = list(arguments)
    if reply_bytes is not None:
        sample["reply_limit"] = reply_bytes
    if imports_pin := resolve_wasi_import_approval(release.identity, command["sha256"], imports_pin):
        sample["imports_sha256"] = imports_pin
    return sample


def snapshot_argument_options(arguments, *, hex_arguments=True):
    spec = {"schema": 1, "definition": WASI_COMMAND_GOAL, "arguments": arguments}
    _, _, options = wasi_command_options(spec, hex_arguments=hex_arguments)
    # The managed launcher escapes braces in its command templates.
    return "".join(options).format()


def verify_snapshot_sample(sample):
    if not isinstance(sample, dict) or set(sample) - {"arguments", "reply_limit", "imports_sha256", "input_format"} != {
        "name", "module_sha256", "module_bytes", "input_sha256", "input_bytes", "worker_sha256", "fuel", "result_sha256"
    }:
        raise ValueError("The snapshot has invalid WASI sample measurements")
    name = sample["name"]
    if not isinstance(name, str) or (name not in WASI_SNAPSHOT_RESULTS and name != APPROVED_WASI_COMMAND):
        raise ValueError("The snapshot names an unsupported WASI sample")
    pins = [sample[key] for key in ("module_sha256", "worker_sha256", "result_sha256")]
    if "imports_sha256" in sample:
        pins.append(sample["imports_sha256"])
    input_pin, input_bytes = sample["input_sha256"], sample["input_bytes"]
    if input_pin is not None:
        pins.append(input_pin)
    if (any(not isinstance(pin, str) or re.fullmatch(r"[0-9a-f]{64}", pin) is None for pin in pins)
            or any(type(sample[key]) is not int or not 0 < sample[key] <= limit for key, limit in (
                ("module_bytes", PORTABLE_MODULE_BYTES), ("fuel", PORTABLE_MAX_FUEL)))
            or type(input_bytes) is not int or not 0 <= input_bytes <= PORTABLE_STDIN_BYTES
            or (input_pin is None and input_bytes != 0)):
        raise ValueError("The snapshot differs from the approved WASI sample measurements")
    if "input_format" in sample and (sample["input_format"] != "newc" or name != APPROVED_WASI_COMMAND
                                     or input_pin is None or input_bytes == 0):
        raise ValueError("The snapshot has an invalid WASI file archive measurement")
    if name in WASI_SNAPSHOT_RESULTS and (input_pin is None or input_bytes == 0
                                         or sample["result_sha256"] != sha256(WASI_SNAPSHOT_RESULTS[name]).hexdigest()):
        raise ValueError("The snapshot differs from the approved WASI sample measurements")
    if "arguments" in sample:
        if name != APPROVED_WASI_COMMAND:
            raise ValueError("WASI arguments require an owner-approved command")
        snapshot_argument_options(sample["arguments"])
    if "reply_limit" in sample:
        limit = sample["reply_limit"]
        if name != APPROVED_WASI_COMMAND or type(limit) is not int or not 4 <= limit <= WASI_MAX_REPLY_BYTES:
            raise ValueError("The WASI snapshot has an invalid reply allowance")
    return sample


def snapshot_reply_limit(sample):
    expected = WASI_SNAPSHOT_RESULTS.get(sample["name"])
    return len(expected) if expected is not None else sample.get("reply_limit", WASI_MAX_REPLY_BYTES)


def snapshot_wasi_reply(reply, *, imports_pin=None):
    result = {"wasi_status": int.from_bytes(reply[:4], "little"), "stdout_hex": reply[4:].hex(),
              "result_sha256": sha256(reply).hexdigest()}
    if imports_pin is not None:
        result["imports_sha256"] = imports_pin
    return result


def verify_snapshot_wasi_reply(sample, reply):
    if sample is None or not isinstance(reply, dict):
        raise ValueError("The recovered WASI reply differs from its approved sample")
    data = wasi_result_bytes(reply.get("wasi_status"), reply.get("stdout_hex"))
    if (len(data) > snapshot_reply_limit(sample) or reply != snapshot_wasi_reply(data, imports_pin=sample.get("imports_sha256"))
            or reply["result_sha256"] != sample["result_sha256"]):
        raise ValueError("The recovered WASI reply differs from its approved sample")


def verify_snapshot_wasi_inspection(sample, inspection):
    if (sample is None or "imports_sha256" not in sample or not isinstance(inspection, dict)
            or set(inspection) != {"goal_id", "child_id", "imports_sha256", "reply_sha256"}
            or any(not isinstance(inspection[field], str) or re.fullmatch(r"0x[0-9a-f]{16}", inspection[field]) is None
                   for field in ("goal_id", "child_id"))
            or inspection["imports_sha256"] != sample["imports_sha256"]
            or inspection["reply_sha256"] != sha256(bytes.fromhex(sample["imports_sha256"])).hexdigest()):
        raise ValueError("The snapshot WASI inspection differs from its approved sample")


def snapshot_resource_receipt(report, *, required=False):
    if not required and "resources" not in report and "resource_usage" not in report:
        return None
    limits = report.get("resources")
    usage = report.get("resource_usage")
    counters = {"cpu_usec", "throttled_usec", "memory_limit_events", "oom_kills", "task_limit_events"}
    if (limits != configured_limits(Limits()) or any(type(value) is not int for value in limits.values())
            or not isinstance(usage, dict) or not counters <= usage.keys()
            or any(type(value) is not int or value < 0 for value in usage.values())
            or usage["cpu_usec"] == 0 or usage["oom_kills"] or usage["task_limit_events"]):
        raise ValueError("snapshot lacks confirmed delegated resource limits and usage")
    return {"resources": limits, "resource_usage": usage}


def start_offline_goal(guest, sample, arguments):
    if sample is None:
        guest.command("goal create --egress offline")
        return guest.command("agent run --suspended hello")
    reads = sample["module_bytes"] + sample["input_bytes"]
    allowance = snapshot_reply_limit(sample)
    result = guest.command(f"goal create --egress offline --agent-sha256 {sample['worker_sha256']} "
                           f"--read-under /initrd --read-bytes {reads} --reply-bytes {allowance}")
    if re.search(rb"(?m)^goal created 0x[0-9a-f]{16}\r?$", result) is None:
        raise RuntimeError(f"The offline WASI goal did not start: {result!r}")
    expect_line(guest, "goal grant-file --directory /initrd", b"file granted")
    name = sample["name"]
    inputs = ""
    if sample["input_sha256"] is not None:
        path = PORTABLE_SCORE_INPUTS.get(name, APPROVED_WASI_INPUT)
        kind = "files" if sample.get("input_format") == "newc" else "stdin"
        inputs = f" --wasi-{kind} {path} --stdin-sha256 {sample['input_sha256']}"
    imports = f" --wasi-imports-sha256 {sample['imports_sha256']}" if "imports_sha256" in sample else ""
    return guest.command(f"agent run --suspended external --wasm-file {name}.wasm "
                         f"--module-sha256 {sample['module_sha256']} --fuel {sample['fuel']} "
                         f"--wasi-command --wasi-stdout{inputs}{imports}{arguments}")


def wait_wasi_reply(guest):
    output = guest.command("wait external")
    if re.search(rb"(?m)^external exited 0x000000000000000[01]\r?$", output) is None:
        raise RuntimeError("The WASI command did not exit")


def verify_wasi_reply(guest, child, sample, *, collect):
    reply = None
    data = None
    if collect:
        output = guest.command("recv external")
        captured = list(re.finditer(WASI_REPLY_LINE, output))
        if len(captured) != 1 or (status := int(captured[0]["wasi_status"])) >= 2**32:
            raise RuntimeError("The snapshot did not recover a typed WASI reply")
        data = wasi_console_reply(status, captured[0]["wasi_stdout"] or b"")
        reply = snapshot_wasi_reply(data, imports_pin=sample.get("imports_sha256"))
        verify_snapshot_wasi_reply(sample, reply)
    audit = guest.command("goal audit --wasm")
    fields = [f"{name}={value}".encode("ascii") for name, value in (
        ("expected_sha256", sample["module_sha256"]), ("verified_module_bytes", sample["module_bytes"]),
        ("result_sha256", sample["result_sha256"]), ("fuel", sample["fuel"]),
        ("args", len(sample.get("arguments", ()))),
        ("reply", "wasi-exit"), ("queued", "yes"), ("collected", "yes" if collect else "no"), ("completion", "exited"),
        ("entry", "command"), ("stdout", "enabled"),
    )]
    input_kind = None
    if sample["input_sha256"] is not None:
        input_kind = "files" if sample.get("input_format") == "newc" else "stdin"
        fields.extend((f"expected_{input_kind}_sha256={sample['input_sha256']}".encode("ascii"),
                       f"verified_{input_kind}_bytes={sample['input_bytes']}".encode("ascii")))
    if "imports_sha256" in sample:
        fields.extend((f"expected_imports_sha256={sample['imports_sha256']}".encode("ascii"), b"imports=matched"))
    rows = [line for line in audit.splitlines() if b" child=" + child + b" " in line]
    if len(rows) != 1:
        raise RuntimeError(f"The WASI reply lacks the saved child's audit: {audit!r}")
    row = rows[0].split()
    size = re.search(rb"\breply_bytes=([0-9]{1,2})\b", rows[0])
    if (any(field not in row for field in fields) or (b"stdin=bound" in row) != (input_kind == "stdin")
            or (b"files=bound" in row) != (input_kind == "files")
            or size is None or not 4 <= int(size[1]) <= snapshot_reply_limit(sample)
            or (data is not None and int(size[1]) != len(data))):
        raise RuntimeError(f"The WASI reply differs from its approval: {audit!r}")
    if "reply_limit" in sample:
        spent = int(size[1])
        available = sample["reply_limit"] - spent
        expect_line(guest, "goal budget", f"available={available} reserved=0 spent={spent}".encode("ascii"))
    return reply


def qmp_options(socket):
    # Double commas so the option parser treats them as part of the socket name.
    name = str(socket).replace(",", ",,")
    return "-qmp", f"unix:{name},server=on,wait=off"


def wait_for_monitor(socket, guest):
    deadline = monotonic() + 5
    while not socket.is_socket():
        if guest.guest.poll() is not None or monotonic() >= deadline:
            raise RuntimeError("The destination QEMU monitor did not start")
        sleep(0.02)


def wait_for_migration(command):
    deadline = monotonic() + 10
    while True:
        progress = command("query-migrate")
        status = progress.get("status")
        if status == "completed":
            return
        if status in ("failed", "cancelled") or monotonic() >= deadline:
            raise RuntimeError(f"QEMU migration did not complete: {progress}")
        sleep(0.02)


def require_paused(command):
    status = command("query-status")
    if status["running"] or status["status"] != "paused":
        raise RuntimeError(f"Expected a paused VM: {status}")


def digest_file(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def require_qemu_sandbox(guest):
    status = Path(f"/proc/{guest.guest.pid}/status").read_text(encoding="utf-8")
    if re.search(r"(?m)^Seccomp:[ \t]+2$", status) is None:
        raise RuntimeError("The snapshot QEMU process is missing its seccomp sandbox")
    parent = Path("/proc/self/status").read_text(encoding="utf-8")
    pattern = r"(?m)^Seccomp_filters:[ \t]+([0-9]+)$"
    inherited, active = re.search(pattern, parent), re.search(pattern, status)
    if inherited is not None and (active is None or int(active[1]) <= int(inherited[1])):
        raise RuntimeError("The snapshot QEMU process did not add its seccomp filter")


def qemu_library_measurement(pid):
    with Path(f"/proc/{pid}/maps").open("rb") as stream:
        mappings = stream.read(MAX_QEMU_MAP_BYTES + 1)
    if len(mappings) > MAX_QEMU_MAP_BYTES:
        raise ValueError("The QEMU memory map exceeds its measurement limit")
    libraries = []
    seen = set()
    for line in mappings.splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) != 6 or b"x" not in fields[1] or not fields[5].startswith(b"/"):
            continue
        _, _, _, device, inode, filename = fields
        path = Path(os.fsdecode(filename.removesuffix(b" (deleted)")))
        if re.search(r"\.so(?:\.|$)", path.name) is None:
            continue
        mapping = (device, inode, path)
        if mapping in seen:
            continue
        if len(libraries) >= MAX_QEMU_LIBRARIES or filename.endswith(b" (deleted)"):
            raise ValueError("The QEMU shared libraries cannot be measured")
        seen.add(mapping)
        with open_regular(path) as library:
            info = os.fstat(library.fileno())
            measured = (os.major(info.st_dev), os.minor(info.st_dev), info.st_ino)
            major, minor = device.split(b":", 1)
            recorded = (int(major, 16), int(minor, 16), int(inode))
            if measured != recorded or not 0 < info.st_size <= MAX_QEMU_BYTES:
                raise ValueError(f"The mapped QEMU shared library differs from {path.name}")
            libraries.append((path.name, file_digest(library, "sha256").hexdigest()))
    payload = json.dumps(sorted(libraries), separators=(",", ":")).encode("ascii")
    return {"count": len(libraries), "sha256": sha256(payload).hexdigest()}


def approved_qemu_libraries(measurement):
    if (not isinstance(measurement, dict) or set(measurement) != {"count", "sha256"}
            or type(measurement["count"]) is not int or not 0 <= measurement["count"] <= MAX_QEMU_LIBRARIES
            or not isinstance(measurement["sha256"], str) or re.fullmatch(r"[0-9a-f]{64}", measurement["sha256"]) is None):
        raise ValueError("The snapshot has an invalid QEMU shared library measurement")
    return measurement


def runtime_identity(guest, command, opensbi, boot_args, *, qboot=None, pin_libraries=False, cpu_arch=None):
    executable = Path("/proc") / str(guest.guest.pid) / "exe"
    args = guest.launch_arguments
    arguments = args[1:args.index(boot_args[0] if boot_args else "-kernel")]
    firmware = opensbi if opensbi is not None else qboot
    if firmware is not None:
        index = arguments.index("-bios") + 1
        if arguments[index] != str(firmware):
            raise RuntimeError("QEMU did not start with the verified firmware")
        arguments[index] = firmware.name
    runtime = {
        "qemu_sha256": digest_file(executable),
        "qemu_version": command("query-version"),
        "machine_arguments": arguments,
    }
    if pin_libraries:
        runtime["qemu_libraries"] = qemu_library_measurement(guest.guest.pid)
    if cpu_arch is not None:
        runtime["qemu_cpu"] = qemu_cpu_measurement(command, cpu_arch)
    return runtime


def initrd_options(directory):
    initrd = directory / INITRD
    return ("-initrd", initrd) if initrd.is_file() else ()


def approved_qemu_digest(runtime):
    expected = runtime.get("qemu_sha256")
    if not isinstance(expected, str) or re.fullmatch(r"[0-9a-f]{64}", expected) is None:
        raise ValueError("The snapshot requires a measured QEMU executable SHA-256")
    return expected


def stage_qemu(directory, expected, *, arch=ARCH, accel=ACCEL):
    emulator = machine(arch, accel)[0]
    local = directory / emulator
    if local.is_file():
        if expected is not None and digest_file(local) != expected:
            raise ValueError("The staged QEMU executable differs from the snapshot")
        return local
    source = which(emulator)
    if source is None:
        raise ValueError(f"Could not locate {emulator} for the snapshot")
    return copy_boot_input(Path(source), local, expected, maximum=MAX_QEMU_BYTES, executable=True).path


def stage_uefi(release, directory, options):
    media = release.identity.get("boot_media")
    if media is None:
        raise ValueError("A UEFI snapshot requires a release with a measured boot image")
    image = copy_boot_input(release.directory / media["file"], directory / UEFI_IMAGE,
                            media["sha256"], maximum=NATIVE_RELEASE_MAX_FILE_BYTES)
    code = copy_boot_input(options.uefi_code, directory / OVMF_CODE,
                           options.uefi_code_sha256, maximum=MAX_OVMF_BYTES)
    variables = copy_boot_input(options.uefi_vars, directory / OVMF_VARS,
                                options.uefi_vars_sha256, maximum=MAX_OVMF_BYTES)
    variables.path.chmod(0o600)
    with TemporaryDirectory(prefix="uefi-payloads-", dir=directory) as work:
        loader = verify_uefi_payloads(image.path, Path(work), release.kernel_sha256, release.initrd_sha256)
    receipt = {"medium": options.uefi_boot, "image_sha256": image.digest, "code_sha256": code.digest,
               "initial_variables_sha256": variables.digest, "efi_loader_sha256": loader}
    if options.uefi_boot == "optical":
        receipt.update(optical_boot_index=UEFI_OPTICAL_BOOT_INDEX, optical_controller=UEFI_OPTICAL_CONTROLLER)
    elif options.uefi_boot == "usb":
        receipt["usb_controller"] = UEFI_USB_CONTROLLER
    return receipt


def stage_uboot(release, directory, options):
    media = release.identity.get("uboot_media")
    if media is None:
        raise ValueError("A U-Boot snapshot requires a release with a measured boot volume")
    volume = copy_boot_input(release.directory / media["file"], directory / UBOOT_VOLUME,
                             media["sha256"], maximum=VOLUME_BYTES)
    firmware = copy_boot_input(options.uboot_firmware, directory / UBOOT_ELF,
                                options.uboot_sha256, maximum=MAX_UBOOT_BYTES)
    verify_uboot_payloads(volume.path, media["kernel_image_sha256"], release.initrd_sha256,
                          **gem_boot_options(release.identity))
    return {"medium": "uboot-extlinux", "image_sha256": volume.digest, "code_sha256": firmware.digest,
            "kernel_image_sha256": media["kernel_image_sha256"]}


def snapshot_boot_options(directory, uefi, uboot, *, restoring=False):
    if uboot is not None:
        return uboot_arguments(directory / UBOOT_VOLUME, directory / UBOOT_ELF), 256
    if uefi is None:
        return (), 128
    variables = directory / OVMF_VARS
    if restoring:
        variables = copy_boot_input(variables, directory / "restore-vars.fd",
                                    uefi["variables_sha256"], maximum=MAX_OVMF_BYTES).path
        variables.chmod(0o600)
    return uefi_arguments(directory / UEFI_IMAGE, directory / OVMF_CODE, variables, uefi["medium"],
                          optical_boot_index=uefi.get("optical_boot_index"),
                          optical_controller=uefi.get("optical_controller", "ide"),
                          usb_controller=uefi.get("usb_controller", "xhci")), 128


def stage_tree_journal(source, directory, digest):
    journal = copy_boot_input(source, directory / TREE_JOURNAL, digest, maximum=TREE_MAX_BYTES)
    base = load_base(journal.path, journal.digest)
    if base.generation == 0:
        raise ValueError("A snapshot tree journal requires a committed generation")
    return {"sha256": journal.digest, "format": base.format.name, "generation": base.generation,
            "revision": base.revision, "read_only": True}


def verify_tree_journal(guest, journal):
    lines = guest.command("goal status --durable").splitlines()
    status = next((line for line in lines if line.startswith(b"durable_format=")), b"")
    expected = {f"durable_format={journal['format']}".encode(), b"journal_writes=unavailable",
                f"generation=0x{journal['generation']:016x}".encode(), f"revision={journal['revision']}".encode()}
    if not expected.issubset(status.split()):
        raise RuntimeError("The guest did not recover the approved tree journal read-only")


def prepare_snapshot_goal(source, release, sample, journal, pending_wasi_reply):
    source.read_prompt("boot the snapshot source")
    if journal is not None:
        verify_tree_journal(source, journal)
    source.command(f"write /snapshot-marker {MARKER.decode('ascii')}")
    expect_line(source, "cat /snapshot-marker", MARKER)
    inspection = None
    arguments = ""
    if sample is not None:
        arguments = snapshot_argument_options(sample.get("arguments", []), hex_arguments=release.identity.get("wasi_hex_arguments") == 1)
        if "imports_sha256" in sample and supports_wasi_import_inspection(release.identity):
            name = sample["name"] if sample["name"] != APPROVED_WASI_COMMAND else None
            inspection = inspect_wasi_imports(source, packaged_wasi_command(release.identity, name))
            verify_snapshot_wasi_inspection(sample, inspection)
    launch = start_offline_goal(source, sample, arguments)
    child = re.search(rb"(?m)^agent=0x[0-9a-f]{16} child=(0x[0-9a-f]{16})\r?$", launch)
    if child is None:
        raise RuntimeError(f"The offline agent did not launch: {launch!r}")
    expect_line(source, "agent status", b"Suspended child=" + child[1])
    expect_line(source, "goal status", b"egress=offline")
    if pending_wasi_reply:
        expect_line(source, "agent resume", b"agent resumed")
        wait_wasi_reply(source)
        verify_wasi_reply(source, child[1], sample, collect=False)
    return child[1], inspection


def restore_firecracker_goal(directory, executable, child, *, journal=None, console=False, wasi_sample=None,
                             wasi_inspection=None, pending_wasi_reply=False, cancel_goal=False, cgroup_fd=None):
    with closing(FirecrackerConsole(executable, directory, "restored", cgroup_fd=cgroup_fd)) as restored:
        elapsed = restored.load("vm.state", FIRECRACKER_MEMORY)
        recovery = verify_restored_goal(restored, child, journal=journal, console=console, wasi_sample=wasi_sample,
                                        wasi_inspection=wasi_inspection, pending_wasi_reply=pending_wasi_reply,
                                        cancel_goal=cancel_goal)
    if journal is not None and digest_file(directory / TREE_JOURNAL) != journal["sha256"]:
        raise ValueError("The Firecracker snapshot changed its read-only tree journal")
    return recovery | {"restore_ns": elapsed}


def verify_firecracker_snapshot(bundle, directory, executable, pin, *, sample=None, journal=None,
                                pending_wasi_reply=False, cgroup_fd=None):
    if bundle.identity.get("firecracker_pvh") is not True:
        raise ValueError("The release does not provide Firecracker PVH boot support")
    firecracker = copy_boot_input(executable, directory / "firecracker", pin, executable=True,
                                  maximum=MAX_FIRECRACKER_BYTES)
    kernel = copy_boot_input(bundle.kernel, directory / "clavenar-kernel", bundle.kernel_sha256, maximum=MAX_KERNEL_BYTES)
    initrd = copy_boot_input(bundle.initrd, directory / INITRD, bundle.initrd_sha256, maximum=NATIVE_RELEASE_MAX_FILE_BYTES)
    disks = (("journal", TREE_JOURNAL, True),) if journal is not None else ()
    config = write_boot_configuration(directory, kernel.path, initrd.path, disks)
    state, memory = directory / "vm.state", directory / FIRECRACKER_MEMORY
    with closing(FirecrackerConsole(firecracker.path, directory, "source", config=config, cgroup_fd=cgroup_fd)) as source:
        child, inspection = prepare_snapshot_goal(source, bundle, sample, journal, pending_wasi_reply)
        saved = source.save(state.name, memory.name)
    state_bytes, memory_bytes = state.stat().st_size, memory.stat().st_size
    if not 0 < state_bytes <= MAX_FIRECRACKER_STATE_BYTES or memory_bytes != FIRECRACKER_MEMORY_BYTES:
        raise ValueError("The Firecracker state or memory does not match the snapshot profile")
    state.chmod(0o400)
    memory.chmod(0o400)
    state_pin, memory_pin = digest_file(state), digest_file(memory)
    recovery = restore_firecracker_goal(directory, firecracker.path, child, journal=journal, wasi_sample=sample,
                                        wasi_inspection=inspection, pending_wasi_reply=pending_wasi_reply, cgroup_fd=cgroup_fd)
    boot = {field: bundle.identity[field] for field in ("manifest_sha256", "revision", "version", "publisher_key_sha256")
            if field in bundle.identity}
    child_field = "wasi_reply_child" if pending_wasi_reply else "suspended_child"
    report = {"version": FIRECRACKER_SNAPSHOT_VERSION, "arch": "amd64", "accel": "kvm", "vmm": "firecracker", "release": boot,
              "firecracker_sha256": firecracker.digest, "kernel_sha256": kernel.digest, "initrd_sha256": initrd.digest,
              "snapshot_sha256": state_pin, "snapshot_bytes": state_bytes, "memory_sha256": memory_pin,
              "memory_bytes": memory_bytes, "save_ns": saved,
              child_field: child.decode("ascii"), "offline_goal_recovered": True, **recovery}
    if sample is not None:
        report["wasi_sample"] = sample
    if inspection is not None:
        report["wasi_import_inspection"] = inspection
    if journal is not None:
        report["tree_journal"] = journal
    return report


def verify(kernel, directory, *, arch=ARCH, accel=ACCEL, release=None, qemu_sha256=None, opensbi=None, qboot=None,
           uefi=None, uboot=None,
           journal=None, retain_qemu=False, wasi_sample=None, wasi_result_pin=None, wasi_arguments=(), retain_wasi_reply=False,
           wasi_fuel=None, wasi_reply_bytes=None, wasi_imports_pin=None,
           pin_qemu_libraries=False, pin_qemu_cpu=False, cgroup_fd=None, rv64_vector_bits=None):
    guest_kernel = directory / "clavenar-kernel"
    boot = {"version": 1}
    if release is None:
        copyfile(kernel, guest_kernel)
    else:
        checked_copy(kernel, guest_kernel, release.kernel_sha256, MAX_KERNEL_BYTES)
        checked_copy(release.initrd, directory / INITRD, release.initrd_sha256, NATIVE_RELEASE_MAX_FILE_BYTES)
        boot = {"version": 2, "initrd_sha256": release.initrd_sha256,
                "release": {field: release.identity[field] for field in
                            ("manifest_sha256", "revision", "version", "publisher_key_sha256")
                            if field in release.identity}}
    if opensbi is not None:
        boot["opensbi_sha256"] = opensbi.digest
    if qboot is not None:
        boot.update(version=6, board="microvm", qboot_sha256=qboot.digest)
    sample = None
    if wasi_sample is not None or wasi_result_pin is not None:
        sample = verify_snapshot_sample(
            packaged_snapshot_sample(release, wasi_sample, result_pin=wasi_result_pin, arguments=wasi_arguments,
                                     fuel=wasi_fuel, reply_bytes=wasi_reply_bytes, imports_pin=wasi_imports_pin)
        )
        boot["wasi_sample"] = sample
    firmware = opensbi.path if opensbi is not None else None
    qboot_rom = qboot.path if qboot is not None else None
    boot_args, memory = snapshot_boot_options(directory, uefi, uboot)
    kernel_digest = digest_file(guest_kernel)
    snapshot = directory / "vm.state"
    source_monitor = directory / "source.qmp"
    uri = f"file:{snapshot}"

    options = (*QEMU_SANDBOX_ARGS, *qmp_options(source_monitor), *(() if boot_args else initrd_options(directory)))
    emulator = None
    if qemu_sha256 is not None or retain_qemu:
        emulator = stage_qemu(directory, qemu_sha256, arch=arch, accel=accel)
    if retain_qemu:
        boot["qemu_executable"] = emulator.name
    disk = directory / TREE_JOURNAL if journal is not None else None
    with closing(QemuShell(disk, read_only=True, kernel=guest_kernel, boot_args=boot_args, qemu_args=options,
                          arch=arch, accel=accel, qemu_executable=emulator, opensbi=firmware,
                          board=boot.get("board"), qboot=qboot_rom,
                          memory_mib=memory, owned=True, cgroup_fd=cgroup_fd, rv64_vector_bits=rv64_vector_bits)) as source:
        child, inspection = prepare_snapshot_goal(source, release, sample, journal, retain_wasi_reply)
        if inspection is not None:
            boot["wasi_import_inspection"] = inspection
        with qmp_session(source_monitor) as command:
            require_qemu_sandbox(source)
            command("stop")
            require_paused(command)
            measure_cpu = pin_qemu_cpu or rv64_vector_bits is not None
            runtime = runtime_identity(source, command, firmware, boot_args, qboot=qboot_rom, pin_libraries=pin_qemu_libraries,
                                       cpu_arch=arch if measure_cpu else None)
            if runtime.get("qemu_cpu", {}).get("rv64_vector_bits") != rv64_vector_bits:
                raise ValueError("The source QEMU CPU differs from the requested RV64 vector width")
            started = monotonic_ns()
            command("migrate", uri=uri)
            wait_for_migration(command)
            saved_ns = monotonic_ns() - started

    if uefi is not None:
        # QEMU writes pflash separately from the migration stream.
        uefi = uefi | {"variables_sha256": digest_file(directory / OVMF_VARS)}
        boot.update(version=3, uefi=uefi)
    if journal is not None:
        boot["tree_journal"] = journal
        if qboot is None:
            boot["version"] = 4
    if uboot is not None:
        boot.update(version=5, uboot=uboot)
    snapshot_digest = digest_file(snapshot)
    recovery = verify_restore(directory, runtime, child, arch=arch, accel=accel, opensbi=firmware, qboot=qboot_rom,
                              uefi=uefi, uboot=uboot,
                              journal=journal, wasi_sample=sample, wasi_inspection=inspection,
                              pending_wasi_reply=retain_wasi_reply, cgroup_fd=cgroup_fd)
    child_field = "wasi_reply_child" if retain_wasi_reply else "suspended_child"
    return {
        **boot,
        "arch": arch,
        "accel": accel,
        "runtime": runtime,
        "kernel_sha256": kernel_digest,
        "snapshot_sha256": snapshot_digest,
        "snapshot_bytes": snapshot.stat().st_size,
        child_field: child.decode("ascii"),
        "save_ns": saved_ns,
        **recovery,
        "offline_goal_recovered": True,
        "qemu_seccomp": True,
    }


def restored_console(guest):
    terminal = sys.stdin.fileno()
    output = sys.stdout.buffer
    serial = guest.guest.stdout.fileno()
    mode = termios.tcgetattr(terminal)
    try:
        tty.setcbreak(terminal)
        print("Restored offline guest. Press Ctrl+C to exit.", file=sys.stderr, flush=True)
        output.write(PROMPT)
        output.write(guest.pending)
        output.flush()
        while True:
            for source in select((serial, terminal), (), ())[0]:
                data = os.read(source, 4096)
                if not data:
                    return
                if source == serial:
                    output.write(data)
                    output.flush()
                else:
                    guest.send(data)
    except KeyboardInterrupt:
        print(file=sys.stderr)
    finally:
        termios.tcsetattr(terminal, termios.TCSADRAIN, mode)


def verify_restored_goal(guest, child, *, journal=None, console=False, wasi_sample=None, wasi_inspection=None,
                         pending_wasi_reply=False, cancel_goal=False):
    if journal is not None:
        verify_tree_journal(guest, journal)
    expect_line(guest, "cat /snapshot-marker", MARKER)
    expect_line(guest, "goal status", b"egress=offline")
    if wasi_inspection is not None:
        output = guest.command("goal audit --last-closed --wasm")
        audit = re.search(wasi_import_inspection_audit(wasi_sample["module_sha256"], wasi_sample["module_bytes"]), output)
        if (audit is None or child == audit["inspected_child"] or any(
            audit[measured].decode("ascii") != wasi_inspection[expected] for measured, expected in (
                ("inspected_goal", "goal_id"), ("inspected_child", "child_id"), ("inspection_reply_sha256", "reply_sha256")
            )
        )):
            raise RuntimeError("The recovered WASI inspection differs from its guest audit")
    if pending_wasi_reply:
        verify_wasi_reply(guest, child, wasi_sample, collect=False)
    else:
        expect_line(guest, "agent status", b"Suspended child=" + child)
    if console:
        restored_console(guest)
        return {}
    recovery = {}
    if cancel_goal:
        program = "hello" if wasi_sample is None else "external"
        expect_line(guest, "goal cancel", b"goal cancelled")
        expect_line(guest, f"wait {program}", f"{program} cancelled reason=requested".encode("ascii"))
        recovery["goal_cancellation"] = {"child": child.decode("ascii"), "reason": "requested"}
    else:
        if not pending_wasi_reply:
            expect_line(guest, "agent resume", b"agent resumed")
            if wasi_sample is None:
                expect_line(guest, "wait hello", b"hello exited 0x0000000000000000")
            else:
                wait_wasi_reply(guest)
        if wasi_sample is not None:
            recovery["wasi_reply"] = verify_wasi_reply(guest, child, wasi_sample, collect=True)
    expect_line(guest, "goal close", b"goal closed")
    return recovery


def verify_restore(directory, runtime, child, *, arch=ARCH, accel=ACCEL, opensbi=None, qboot=None, uefi=None, uboot=None,
                   journal=None, console=False, wasi_sample=None, wasi_inspection=None, pending_wasi_reply=False,
                   cancel_goal=False, cgroup_fd=None):
    destination_monitor = directory / "destination.qmp"
    boot_args, memory = snapshot_boot_options(directory, uefi, uboot, restoring=True)
    options = (*QEMU_SANDBOX_ARGS, *qmp_options(destination_monitor), *(() if boot_args else initrd_options(directory)),
               "-incoming", "defer", "-S")
    emulator = stage_qemu(directory, approved_qemu_digest(runtime), arch=arch, accel=accel)
    disk = directory / TREE_JOURNAL if journal is not None else None
    cpu = approved_qemu_cpu(runtime["qemu_cpu"], arch) if "qemu_cpu" in runtime else {}
    with closing(QemuShell(disk, read_only=True, kernel=directory / "clavenar-kernel", boot_args=boot_args,
                          qemu_args=options,
                          arch=arch, accel=accel, qemu_executable=emulator, opensbi=opensbi,
                          board="microvm" if qboot is not None else None, qboot=qboot,
                          memory_mib=memory, owned=True, cgroup_fd=cgroup_fd,
                          rv64_vector_bits=cpu.get("rv64_vector_bits"))) as restored:
        wait_for_monitor(destination_monitor, restored)
        with qmp_session(destination_monitor) as command:
            measured = runtime_identity(restored, command, opensbi, boot_args, qboot=qboot,
                                        pin_libraries="qemu_libraries" in runtime,
                                        cpu_arch=arch if "qemu_cpu" in runtime else None)
            if measured.get("qemu_libraries") != runtime.get("qemu_libraries"):
                raise RuntimeError("The destination QEMU shared libraries differ from the source")
            if measured.get("qemu_cpu") != runtime.get("qemu_cpu"):
                raise RuntimeError("The destination QEMU CPU configuration differs from the source")
            if measured != runtime:
                raise RuntimeError("The destination QEMU runtime differs from the source")
            require_qemu_sandbox(restored)
            started = monotonic_ns()
            command("migrate-incoming", uri=f"file:{directory / 'vm.state'}")
            wait_for_migration(command)
            recovery = {"restore_ns": monotonic_ns() - started}
            require_paused(command)
            command("cont")
        recovery.update(verify_restored_goal(restored, child, journal=journal, console=console, wasi_sample=wasi_sample,
                                             wasi_inspection=wasi_inspection, pending_wasi_reply=pending_wasi_reply,
                                             cancel_goal=cancel_goal))

    return recovery


def snapshot_files(report):
    files = {"clavenar-kernel": report.get("kernel_sha256"), "vm.state": report.get("snapshot_sha256")}
    if report["version"] >= 2:
        files[INITRD] = report.get("initrd_sha256")
    if report["version"] == FIRECRACKER_SNAPSHOT_VERSION:
        files[FIRECRACKER_MEMORY] = report.get("memory_sha256")
    if report["version"] in (3, 4) and "uefi" in report:
        firmware = report["uefi"]
        files.update({UEFI_IMAGE: firmware["image_sha256"], OVMF_CODE: firmware["code_sha256"],
                      OVMF_VARS: firmware["variables_sha256"]})
    if report["version"] in (4, 5, 6, FIRECRACKER_SNAPSHOT_VERSION) and "tree_journal" in report:
        files[TREE_JOURNAL] = report["tree_journal"]["sha256"]
    if report["version"] == 5:
        firmware = report["uboot"]
        files.update({UBOOT_VOLUME: firmware["image_sha256"], UBOOT_ELF: firmware["code_sha256"]})
    if "opensbi_sha256" in report:
        files[OPENSBI] = report["opensbi_sha256"]
    if report["version"] == 6:
        files[QBOOT_ROM] = report["qboot_sha256"]
    if "qemu_executable" in report:
        files[report["qemu_executable"]] = approved_qemu_digest(report["runtime"])
    return files


def retain(directory, destination, report):
    if (directory / "clavenar-kernel").stat().st_size > MAX_KERNEL_BYTES:
        raise ValueError("The kernel exceeds the snapshot package size limit")
    if report["snapshot_bytes"] > MAX_SNAPSHOT_BYTES:
        raise ValueError("The VM state exceeds the snapshot package size limit")
    destination.mkdir(mode=0o700)
    created = []
    try:
        for name, digest in snapshot_files(report).items():
            target = destination / name
            with (directory / name).open("rb") as source, target.open("xb") as output:
                created.append(target)
                os.fchmod(output.fileno(), 0o600)
                copyfileobj(source, output)
                output.flush()
                os.fsync(output.fileno())
            if digest_file(target) != digest:
                raise RuntimeError(f"The retained {name} differs from the verified copy")

        payload = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
        if len(payload) > MAX_MANIFEST_BYTES:
            raise ValueError("The snapshot manifest exceeds its allowed size")
        manifest = destination / "snapshot.json"
        with manifest.open("xb") as output:
            created.append(manifest)
            os.fchmod(output.fileno(), 0o600)
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        for path in (destination, destination.parent):
            sync_directory(path)
        return digest_file(manifest)
    except BaseException:
        for path in reversed(created):
            path.unlink()
        destination.rmdir()
        raise


def retain_archive(directory, destination, report):
    with TemporaryDirectory(prefix=".clavenar-snapshot-", dir=destination.parent) as work:
        retained = Path(work) / "snapshot"
        manifest_pin = retain(directory, retained, report)
        compressed = Path(work) / "snapshot.tar.gz"
        package_archive(retained, compressed, {path.name: path for path in retained.iterdir()})
        compressed.chmod(0o600)
        with compressed.open("rb") as archive:
            archive_pin = file_digest(archive, "sha256").hexdigest()
            os.fsync(archive.fileno())
        size = compressed.stat().st_size
        os.link(compressed, destination)
        try:
            sync_directory(destination.parent)
        except OSError:
            destination.unlink()
            raise
    return {"manifest_sha256": manifest_pin, "archive_sha256": archive_pin, "archive_bytes": size}


def open_regular(path):
    source = os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb")
    if not S_ISREG(os.fstat(source.fileno()).st_mode):
        source.close()
        raise ValueError(f"{path.name} must be a regular file")
    return source


def checked_copy(source, target, digest, limit, *, exact=False):
    with open_regular(source) as incoming, target.open("xb") as private:
        remaining = limit
        while chunk := incoming.read(min(remaining + 1, 1 << 20)):
            remaining -= len(chunk)
            if remaining < 0:
                raise ValueError(f"{source.name} exceeds its allowed size")
            private.write(chunk)
    if (exact and remaining != 0) or digest_file(target) != digest:
        raise ValueError(f"{source.name} differs from its manifest")


def restore(bundle, pin, directory, *, arch=ARCH, accel=ACCEL, archived=False, withdrawals=None,
            verify_only=False, console=False, require_wasi_reply=False, cancel_goal=False, cgroup_fd=None,
            expected_snapshot=None, firecracker_executable=None, firecracker_sha256=None):
    with open_regular(bundle / "snapshot.json") as source:
        payload = source.read(MAX_MANIFEST_BYTES + 1)
    if len(payload) > MAX_MANIFEST_BYTES or sha256(payload).hexdigest() != pin:
        raise ValueError("The snapshot manifest does not match the approved digest")
    report = json.loads(payload)
    if (not isinstance(report, dict) or type(report.get("version")) is not int
            or not 1 <= report["version"] <= FIRECRACKER_SNAPSHOT_VERSION):
        raise ValueError("Unsupported snapshot manifest version")
    if expected_snapshot is not None and any(report.get(field) != value for field, value in expected_snapshot.items()):
        raise ValueError("The archived snapshot differs from its signed receipt")
    resources = snapshot_resource_receipt(report)
    if verify_only:
        arch = report.get("arch") if arch is None else arch
        accel = report.get("accel") if accel is None else accel
    if (arch, accel) not in (("rv64", "tcg"), ("amd64", "tcg"), ("amd64", "kvm")):
        raise ValueError("The snapshot has an unsupported architecture or accelerator")
    if report.get("arch") != arch or report.get("accel") != accel:
        raise ValueError("The snapshot architecture or accelerator differs from this invocation")
    firecracker = report["version"] == FIRECRACKER_SNAPSHOT_VERSION
    firecracker_pin = None
    if firecracker:
        firecracker_pin = report.get("firecracker_sha256")
        if ((arch, accel) != ("amd64", "kvm") or report.get("vmm") != "firecracker"
                or not isinstance(firecracker_pin, str) or re.fullmatch(r"[0-9a-f]{64}", firecracker_pin) is None
                or type(report.get("memory_bytes")) is not int or report["memory_bytes"] != FIRECRACKER_MEMORY_BYTES
                or {"runtime", "qemu_executable", "uefi", "uboot", "opensbi_sha256"} & report.keys()):
            raise ValueError("The snapshot lacks its approved Firecracker configuration")
        if firecracker_sha256 not in (None, firecracker_pin):
            raise ValueError("The requested Firecracker digest differs from the snapshot")
        if not verify_only and firecracker_executable is None:
            raise ValueError("Firecracker restore requires the approved Firecracker executable and digest")
    elif firecracker_executable is not None:
        raise ValueError("The snapshot requires the approved QEMU runtime")
    qboot_pin = report.get("qboot_sha256")
    if report["version"] == 6:
        if (arch != "amd64" or report.get("board") != "microvm"
                or not isinstance(qboot_pin, str) or re.fullmatch(r"[0-9a-f]{64}", qboot_pin) is None
                or {"uefi", "uboot", "opensbi_sha256"} & report.keys()):
            raise ValueError("The snapshot lacks an approved AMD64 microvm boot configuration")
    elif {"board", "qboot_sha256"} & report.keys():
        raise ValueError("The snapshot format does not identify a microvm board or qboot ROM")
    release = None
    if report["version"] >= 2:
        release = report.get("release")
        if not isinstance(release, dict) or not re.fullmatch(r"[0-9a-f]{64}", release.get("manifest_sha256", "")):
            raise ValueError("The snapshot lacks its native release measurement")
    if withdrawals is not None:
        if release is None:
            raise ValueError("Release withdrawals require a snapshot with a native release measurement")
        withdrawals.check(release["manifest_sha256"])
    pending_wasi_reply = "wasi_reply_child" in report
    if cancel_goal and pending_wasi_reply:
        raise ValueError("Cancellation requires a snapshot with a suspended child")
    child = report.get("wasi_reply_child" if pending_wasi_reply else "suspended_child")
    size = report.get("snapshot_bytes")
    runtime = {} if firecracker else report.get("runtime")
    maximum = MAX_FIRECRACKER_STATE_BYTES if firecracker else MAX_SNAPSHOT_BYTES
    if (report.get("offline_goal_recovered") is not True
            or not isinstance(runtime, dict)
            or not isinstance(child, str) or re.fullmatch(r"0x[0-9a-f]{16}", child) is None
            or type(size) is not int or not 0 < size <= maximum):
        raise ValueError("The manifest does not describe a verified offline snapshot")
    if pending_wasi_reply and ("suspended_child" in report or "wasi_sample" not in report):
        raise ValueError("The manifest has inconsistent WASI reply state")
    qemu_pin = None if firecracker else approved_qemu_digest(runtime)
    if qboot_pin is not None:
        expected = machine(arch, accel, board="microvm", qboot=QBOOT_ROM)[1:]
        arguments = runtime.get("machine_arguments")
        if not isinstance(arguments, list) or arguments[:len(expected)] != expected:
            raise ValueError("The snapshot runtime differs from its approved microvm arguments")
    libraries = None
    if "qemu_libraries" in runtime:
        libraries = approved_qemu_libraries(runtime["qemu_libraries"])
    cpu = approved_qemu_cpu(runtime["qemu_cpu"], arch) if "qemu_cpu" in runtime else None
    emulator = report.get("qemu_executable")
    if "qemu_executable" in report and emulator != machine(arch, accel)[0]:
        raise ValueError("The snapshot has an unexpected QEMU executable name")
    uefi = None
    if report["version"] == 3 or (report["version"] == 4 and "uefi" in report):
        uefi = report.get("uefi")
        if (arch != "amd64" or "opensbi_sha256" in report or not isinstance(uefi, dict)
                or uefi.get("medium") not in ("optical", "usb")
                or any(not isinstance(uefi.get(field), str) or re.fullmatch(r"[0-9a-f]{64}", uefi[field]) is None
                       for field in ("image_sha256", "code_sha256", "variables_sha256",
                                     "initial_variables_sha256", "efi_loader_sha256"))):
            raise ValueError("The snapshot has invalid UEFI boot measurements")
        if "optical_boot_index" in uefi and (uefi["medium"] != "optical"
                or type(uefi["optical_boot_index"]) is not int or uefi["optical_boot_index"] != UEFI_OPTICAL_BOOT_INDEX):
            raise ValueError("The snapshot has an unsupported optical boot index")
        if "optical_controller" in uefi and ("optical_boot_index" not in uefi
                or uefi["optical_controller"] != UEFI_OPTICAL_CONTROLLER):
            raise ValueError("The snapshot has an unsupported UEFI optical controller")
        if "usb_controller" in uefi and (uefi["medium"] != "usb" or uefi["usb_controller"] != UEFI_USB_CONTROLLER):
            raise ValueError("The snapshot has an unsupported UEFI USB controller")
    journal = None
    if report["version"] == 4 or (report["version"] in (5, 6, FIRECRACKER_SNAPSHOT_VERSION) and "tree_journal" in report):
        journal = report.get("tree_journal")
        digest = journal.get("sha256") if isinstance(journal, dict) else None
        if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise ValueError("The snapshot lacks its approved tree journal measurement")
    uboot = None
    if report["version"] == 5:
        uboot = report.get("uboot")
        if (arch != "rv64" or "uefi" in report or not isinstance(uboot, dict) or uboot.get("medium") != "uboot-extlinux"
                or any(not isinstance(uboot.get(field), str) or re.fullmatch(r"[0-9a-f]{64}", uboot[field]) is None
                       for field in ("image_sha256", "code_sha256", "kernel_image_sha256"))):
            raise ValueError("The snapshot has invalid U-Boot boot measurements")
    if archived:
        expected_entries = snapshot_files(report).keys() | {"snapshot.json"}
        if {path.name for path in bundle.iterdir()} != expected_entries:
            raise ValueError("The snapshot archive entries differ from the approved manifest")
    checked_copy(bundle / "clavenar-kernel", directory / "clavenar-kernel",
                 report.get("kernel_sha256"), MAX_KERNEL_BYTES)
    boot = {}
    if release is not None:
        checked_copy(bundle / INITRD, directory / INITRD, report.get("initrd_sha256"), NATIVE_RELEASE_MAX_FILE_BYTES)
        boot = {"release": release, "initrd_sha256": report["initrd_sha256"]}
    sample = None
    if "wasi_sample" in report:
        if release is None:
            raise ValueError("A WASI sample requires a snapshot with an approved native release")
        sample = verify_snapshot_sample(report["wasi_sample"])
        boot["wasi_sample"] = sample
    inspection = report.get("wasi_import_inspection")
    if "wasi_import_inspection" in report:
        verify_snapshot_wasi_inspection(sample, inspection)
        if inspection["child_id"] == child:
            raise ValueError("The snapshot reused its WASI inspection child for execution")
        boot["wasi_import_inspection"] = inspection
    if "wasi_reply" in report:
        verify_snapshot_wasi_reply(sample, report["wasi_reply"])
    if require_wasi_reply and sample is None:
        raise ValueError("The snapshot has no approved WASI command")
    if pending_wasi_reply:
        boot["wasi_reply_child"] = child
    if journal is not None:
        measured = stage_tree_journal(bundle / TREE_JOURNAL, directory, journal["sha256"])
        if measured != journal:
            raise ValueError("The tree journal metadata differs from the restored image")
        boot["tree_journal"] = journal
    if uefi is not None:
        for name, field, limit in ((UEFI_IMAGE, "image_sha256", NATIVE_RELEASE_MAX_FILE_BYTES),
                                   (OVMF_CODE, "code_sha256", MAX_OVMF_BYTES),
                                   (OVMF_VARS, "variables_sha256", MAX_OVMF_BYTES)):
            copy_boot_input(bundle / name, directory / name, uefi[field], maximum=limit)
        boot["uefi"] = uefi
    if uboot is not None:
        copy_boot_input(bundle / UBOOT_VOLUME, directory / UBOOT_VOLUME, uboot["image_sha256"], maximum=VOLUME_BYTES)
        copy_boot_input(bundle / UBOOT_ELF, directory / UBOOT_ELF, uboot["code_sha256"], maximum=MAX_UBOOT_BYTES)
        boot["uboot"] = uboot
    opensbi = None
    if "opensbi_sha256" in report:
        expected = report["opensbi_sha256"]
        if arch != "rv64" or not isinstance(expected, str) or re.fullmatch(r"[0-9a-f]{64}", expected) is None:
            raise ValueError("The snapshot has an invalid OpenSBI firmware measurement")
        opensbi = copy_boot_input(bundle / OPENSBI, directory / OPENSBI, expected, maximum=MAX_OPENSBI_BYTES).path
        boot["opensbi_sha256"] = expected
    qboot = None
    if qboot_pin is not None:
        qboot = copy_boot_input(bundle / QBOOT_ROM, directory / QBOOT_ROM, qboot_pin, maximum=MAX_QBOOT_BYTES).path
        boot.update(board="microvm", qboot_sha256=qboot_pin)
    if emulator is not None:
        copy_boot_input(bundle / emulator, directory / emulator, qemu_pin,
                        maximum=MAX_QEMU_BYTES, executable=True)
        boot["qemu_executable"] = emulator
    checked_copy(bundle / "vm.state", directory / "vm.state",
                 report.get("snapshot_sha256"), size, exact=True)
    result = {"arch": arch, "accel": accel, "manifest_sha256": pin, **boot}
    if resources is not None:
        result["saved_resource_receipt"] = resources
    if firecracker:
        memory = directory / FIRECRACKER_MEMORY
        checked_copy(bundle / memory.name, memory, report.get("memory_sha256"), FIRECRACKER_MEMORY_BYTES, exact=True)
        memory.chmod(0o400)
        (directory / "vm.state").chmod(0o400)
        result.update(vmm="firecracker", kernel_sha256=report["kernel_sha256"],
                      snapshot_sha256=report["snapshot_sha256"], snapshot_bytes=size,
                      memory_sha256=report["memory_sha256"], memory_bytes=FIRECRACKER_MEMORY_BYTES)
        binary = directory / "firecracker"
        if firecracker_executable is not None:
            staged = copy_boot_input(firecracker_executable, binary, firecracker_pin,
                                     executable=True, maximum=MAX_FIRECRACKER_BYTES)
            result["firecracker_sha256"] = staged.digest
        if verify_only:
            return result | {"snapshot_verified": True, "required_firecracker_sha256": firecracker_pin}
        recovery = restore_firecracker_goal(directory, binary, child.encode("ascii"), journal=journal,
                                            console=console, wasi_sample=sample, wasi_inspection=inspection,
                                            pending_wasi_reply=pending_wasi_reply, cancel_goal=cancel_goal,
                                            cgroup_fd=cgroup_fd)
        outcome = "offline_console_opened" if console else "offline_goal_recovered"
        return result | recovery | {outcome: True}
    if libraries is not None:
        result["qemu_libraries"] = libraries
    if cpu is not None:
        result["qemu_cpu"] = cpu
    if verify_only:
        return result | {"snapshot_verified": True, "snapshot_sha256": report["snapshot_sha256"],
                         "snapshot_bytes": size, "kernel_sha256": report["kernel_sha256"],
                         "required_qemu_sha256": qemu_pin}
    recovery = verify_restore(directory, runtime, child.encode("ascii"), arch=arch, accel=accel,
                              opensbi=opensbi, qboot=qboot, uefi=uefi, uboot=uboot, journal=journal, console=console,
                              wasi_sample=sample, wasi_inspection=inspection,
                              pending_wasi_reply=pending_wasi_reply, cancel_goal=cancel_goal,
                              cgroup_fd=cgroup_fd)
    outcome = "offline_console_opened" if console else "offline_goal_recovered"
    return result | recovery | {"qemu_seccomp": True, outcome: True}


def restore_input(source, pin, directory, archive_pin, *, arch=ARCH, accel=ACCEL, withdrawals=None,
                  verify_only=False, console=False, require_wasi_reply=False, cancel_goal=False, cgroup_fd=None,
                  expected_snapshot=None, firecracker_executable=None, firecracker_sha256=None):
    options = dict(arch=arch, accel=accel, withdrawals=withdrawals, verify_only=verify_only, console=console,
                   require_wasi_reply=require_wasi_reply, cancel_goal=cancel_goal, cgroup_fd=cgroup_fd,
                   expected_snapshot=expected_snapshot, firecracker_executable=firecracker_executable,
                   firecracker_sha256=firecracker_sha256)
    if source.is_dir():
        if archive_pin is not None:
            raise ValueError("--archive-sha256 requires a compressed snapshot")
        return restore(source, pin, directory, **options)
    packed = copy_boot_input(source, directory / "snapshot.tar.gz", archive_pin, maximum=MAX_SNAPSHOT_ARCHIVE_BYTES)
    expanded = directory / "archive"
    expanded.mkdir()
    bundle = unpack_release_archive(packed.path, expanded, maximum_file_bytes=MAX_SNAPSHOT_BYTES, flat=True,
                                    maximum_archive_bytes=MAX_SNAPSHOT_ARCHIVE_BYTES)
    restored = restore(bundle, pin, directory, archived=True, **options)
    return restored | {"archive_sha256": packed.digest, "archive_bytes": packed.path.stat().st_size}


def saved_native_snapshot(snapshots, profile):
    entry = snapshots.get(profile) if isinstance(snapshots, dict) else None
    saved = entry.get("snapshot") if isinstance(entry, dict) else None
    return saved if isinstance(saved, dict) else {}


def measure_snapshot_archive(path):
    with path.open("rb") as archive:
        return {"sha256": file_digest(archive, "sha256").hexdigest(), "bytes": os.fstat(archive.fileno()).st_size}


def open_snapshot_collection(report, path, directory):
    acceptance = report.get("acceptance")
    receipts = acceptance.get("native_snapshots") if isinstance(acceptance, dict) else None
    approval = report.get("native_snapshot_archive")
    if not isinstance(approval, dict) or not isinstance(receipts, dict) or not 1 <= len(receipts) <= MAX_SNAPSHOT_PROFILES:
        raise ValueError("the signed report lacks the retained native snapshot archive")
    verify_snapshot_qboot_receipts(receipts, report.get("qualification", {}).get("qboot_sha256"))
    measurements = {}
    for profile in receipts:
        saved = saved_native_snapshot(receipts, profile)
        size = saved.get("archive_bytes")
        digest = saved.get("archive_sha256")
        if (SNAPSHOT_PROFILE.fullmatch(profile) is None
                or not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None
                or type(size) is not int or not 0 < size <= MAX_SNAPSHOT_ARCHIVE_BYTES):
            raise ValueError("the signed native snapshot receipt has an invalid archive measurement")
        measurements[f"{profile}.tar.gz"] = {"sha256": digest, "bytes": size}
    total = sum(item["bytes"] for item in measurements.values())
    # Allow for tar headers and gzip framing around already compressed files.
    maximum = total + total // 100 + (1 << 20)
    archive_pin = approval.get("sha256")
    size = approval.get("bytes")
    if (not isinstance(archive_pin, str) or re.fullmatch(r"[0-9a-f]{64}", archive_pin) is None
            or type(size) is not int or not 0 < size <= maximum):
        raise ValueError("the signed native snapshot archive has an invalid measurement")
    private = copy_boot_input(path, directory / "native-snapshots.tar.gz", archive_pin, maximum=maximum)
    if private.path.stat().st_size != size:
        raise ValueError("the retained native snapshot archive differs from its signed size")
    expanded = directory / "expanded"
    expanded.mkdir()
    largest = max(item["bytes"] for item in measurements.values())
    snapshots = unpack_release_archive(private.path, expanded, maximum_file_bytes=largest,
                                       flat=True, maximum_archive_bytes=maximum)
    if snapshots.name != "snapshots" or {item.name for item in snapshots.iterdir()} != measurements.keys():
        raise ValueError("the retained native snapshot archive has unexpected entries")
    for name, measurement in measurements.items():
        if measure_snapshot_archive(snapshots / name) != measurement:
            raise ValueError(f"the retained {name} differs from its signed snapshot receipt")
    return snapshots


def snapshot_import_required(report, kind):
    qualification = report.get("qualification")
    field = f"required_snapshot_wasi_import_{kind}"
    if not isinstance(qualification, dict) or field not in qualification:
        return False
    if qualification[field] is not True:
        raise ValueError(f"the signed snapshot WASI import {kind} requirement is invalid")
    return True


def required_snapshot_model(report):
    if "snapshot_wasi_sample" not in report:
        return None
    name = report["snapshot_wasi_sample"]
    if (not isinstance(name, str) or name not in WASI_SNAPSHOT_RESULTS
            or not isinstance(report.get(name), dict) or report.get("offline_goal_policy") != 1
            or "snapshot_wasi_command_result_sha256" in report):
        raise ValueError("the signed snapshot lacks the selected WASI scoring sample")
    return name


def restore_snapshot_profile(report, snapshots, directory, profile, *, withdrawals=None, verify_only=False,
                             console=False, require_wasi_reply=False, cancel_goal=False, cgroup_fd=None,
                             firecracker_executable=None, firecracker_sha256=None):
    arch, accel, *suffix = profile.split("-")
    acceptance = report.get("acceptance")
    receipts = acceptance.get("native_snapshots") if isinstance(acceptance, dict) else None
    saved = saved_native_snapshot(receipts, profile)
    require_inspection = snapshot_import_required(report, "inspection")
    require_approval = snapshot_import_required(report, "approval") or require_inspection
    model = required_snapshot_model(report)
    inspection = saved.get("wasi_import_inspection")
    check_inspection = require_inspection or "wasi_import_inspection" in saved
    native = report.get("native")
    approved = native.get(arch) if isinstance(native, dict) else None
    manifest = saved.get("manifest_sha256")
    firmware = saved.get("uefi") if arch == "amd64" else saved.get("uboot")
    firecracker = profile == FIRECRACKER_SNAPSHOT_PROFILE
    board = "microvm" if suffix == ["microvm"] else None
    medium = suffix[0] if suffix and board is None and not firecracker else None
    if medium == "uboot":
        medium = "uboot-extlinux"
    if (not isinstance(approved, dict) or not isinstance(manifest, str) or re.fullmatch(r"[0-9a-f]{64}", manifest) is None
            or saved.get("arch") != arch or saved.get("accel") != accel or saved.get("board") != board
            or saved.get("vmm") != ("firecracker" if firecracker else None)
            or (medium is not None and (not isinstance(firmware, dict) or firmware.get("medium") != medium))
            or (medium is None and firmware is not None)):
        raise ValueError("the signed qualification lacks the requested snapshot profile")
    if require_approval or check_inspection or model is not None:
        sample = verify_snapshot_sample(saved.get("wasi_sample"))
        if model is not None and (sample["name"] != model or any(
                sample[field] != report[model].get(field) for field in ("module_sha256", "input_sha256"))):
            raise ValueError("the archived WASI sample differs from the signed scoring sample")
        if require_approval and "imports_sha256" not in sample:
            raise ValueError("the signed snapshot lacks its required WASI import approval")
        if require_approval or model is not None:
            verify_snapshot_wasi_reply(sample, saved.get("wasi_reply"))
        if check_inspection:
            if approved.get("measures_wasi_import_digest") is not True:
                raise ValueError("the signed snapshot release lacks a WASI import digest probe")
            verify_snapshot_wasi_inspection(sample, inspection)
    release = {"manifest_sha256": approved.get("manifest_sha256"), "revision": report.get("revision"),
               "version": report.get("core_version"), "publisher_key_sha256": approved.get("publisher_key_sha256")}
    if (saved.get("release") != release or saved.get("kernel_sha256") != approved.get("kernel_sha256")
            or saved.get("initrd_sha256") != approved.get("initrd_sha256")):
        raise ValueError("the selected snapshot differs from the signed native release")
    if withdrawals is not None:
        withdrawals.check(release["manifest_sha256"])
    expected = {field: saved.get(field) for field in ("wasi_sample", "wasi_reply_child", "wasi_import_inspection")}
    if firecracker:
        if firecracker_sha256 not in (None, report_value(report, "qualification", "firecracker_sha256")):
            raise ValueError("the requested Firecracker digest differs from the signed qualification")
        expected.update({field: saved.get(field) for field in (
            "release", "vmm", "firecracker_sha256", "kernel_sha256", "initrd_sha256", "tree_journal",
            "snapshot_sha256", "memory_sha256", "snapshot_bytes", "memory_bytes",
        )})
    restored = restore_input(snapshots / f"{profile}.tar.gz", manifest, directory,
                             saved["archive_sha256"], arch=arch, accel=accel,
                             withdrawals=withdrawals, verify_only=verify_only, console=console,
                             require_wasi_reply=require_wasi_reply, cancel_goal=cancel_goal, cgroup_fd=cgroup_fd,
                             expected_snapshot=expected, firecracker_executable=firecracker_executable,
                             firecracker_sha256=firecracker_sha256)
    boot_fields = ("initrd_sha256", "opensbi_sha256", "uboot", "uefi", "tree_journal", "qemu_executable", "board", "qboot_sha256")
    if restored.get("release") != release or any(restored.get(field) != saved.get(field) for field in boot_fields):
        raise ValueError("the restored boot assets differ from the signed snapshot receipt")
    if restored.get("saved_resource_receipt") != snapshot_resource_receipt(saved):
        raise ValueError("the saved resource measurements differ from the signed snapshot receipt")
    if "wasi_reply" in saved:
        verify_snapshot_wasi_reply(restored.get("wasi_sample"), saved["wasi_reply"])
        if restored.get("offline_goal_recovered") and not cancel_goal and restored.get("wasi_reply") != saved["wasi_reply"]:
            raise ValueError("the restored WASI reply differs from the signed snapshot receipt")
    runtime = saved.get("runtime")
    if restored.get("qemu_libraries") != (runtime.get("qemu_libraries") if isinstance(runtime, dict) else None):
        raise ValueError("the restored QEMU libraries differ from the signed snapshot receipt")
    if restored.get("qemu_cpu") != (runtime.get("qemu_cpu") if isinstance(runtime, dict) else None):
        raise ValueError("the restored QEMU CPU differs from the signed snapshot receipt")
    if firecracker:
        field = "required_firecracker_sha256" if verify_only else "firecracker_sha256"
        if (restored.get(field) != saved.get("firecracker_sha256")
                or any(restored.get(key) != saved.get(key) for key in
                       ("kernel_sha256", "snapshot_sha256", "snapshot_bytes", "memory_sha256", "memory_bytes"))):
            raise ValueError("the restored Firecracker state, memory or executable differs from the signed receipt")
    elif verify_only and (any(restored.get(field) != saved.get(field)
                            for field in ("snapshot_sha256", "snapshot_bytes", "kernel_sha256"))
                        or restored.get("required_qemu_sha256") != approved_qemu_digest(runtime)):
        raise ValueError("the retained VM state or executable differs from the signed snapshot receipt")
    return restored


def verify_snapshot_collection(report, source, directory, *, withdrawals=None):
    snapshots = open_snapshot_collection(report, source, directory)
    profiles = sorted(report["acceptance"]["native_snapshots"])
    for profile in profiles:
        with TemporaryDirectory(prefix="snapshot-review-", dir=directory) as work:
            restore_snapshot_profile(report, snapshots, Path(work), profile, withdrawals=withdrawals, verify_only=True)
    return profiles


def qualified_snapshot_reply(report, profile, snapshot):
    receipt = report["acceptance"]["native_snapshots"][profile].get("restored")
    fields = ("arch", "accel", "manifest_sha256", "archive_sha256", "release", "qemu_libraries", "board", "qboot_sha256",
              "qemu_cpu", "wasi_sample", "wasi_reply_child")
    if (not isinstance(receipt, dict) or receipt.get("offline_goal_recovered") is not True
            or "wasi_reply" not in receipt
            or any(receipt.get(field) != snapshot.get(field) for field in fields)):
        raise ValueError("the signed qualification lacks a recovered WASI reply for this snapshot")
    if profile == FIRECRACKER_SNAPSHOT_PROFILE:
        if (receipt.get("vmm") != "firecracker"
                or receipt.get("firecracker_sha256") != snapshot.get("required_firecracker_sha256")):
            raise ValueError("the recovered WASI reply differs from its Firecracker snapshot receipt")
    elif receipt.get("qemu_seccomp") is not True:
        raise ValueError("the signed qualification lacks a QEMU restore with seccomp")
    reply = receipt["wasi_reply"]
    verify_snapshot_wasi_reply(snapshot["wasi_sample"], reply)
    return reply


def restore_qualified(options, directory, withdrawals, *, require_wasi_reply, cgroup_fd):
    publisher = load_publisher_key(options.qualification_publisher_key)
    report = read_signed_qualification(options.qualification, publisher, expected_sha256=options.qualification_sha256)
    firecracker_pin = options.firecracker_sha256
    if options.firecracker_from_qualification:
        firecracker_pin = measured_digest(report, "Firecracker executable digest", "qualification", "firecracker_sha256")
    snapshots = open_snapshot_collection(report, options.restore, directory)
    restored = restore_snapshot_profile(report, snapshots, directory, options.snapshot_profile,
                                        withdrawals=withdrawals, verify_only=options.verify_only,
                                        console=options.console, require_wasi_reply=require_wasi_reply,
                                        cancel_goal=options.cancel_goal, cgroup_fd=cgroup_fd,
                                        firecracker_executable=options.firecracker_executable,
                                        firecracker_sha256=firecracker_pin)
    if options.verify_only and require_wasi_reply:
        restored["wasi_reply"] = qualified_snapshot_reply(report, options.snapshot_profile, restored)
        restored["wasi_reply_source"] = "qualification"
    return restored | {"snapshot_profile": options.snapshot_profile, "qualification_sha256": qualification_digest(report),
                       "native_snapshot_archive_sha256": report["native_snapshot_archive"]["sha256"]}


def main(argv=None, *, build_default_kernel=None, prog=None):
    parser = argparse.ArgumentParser(description=__doc__, prog=prog)
    parser.add_argument("--arch", choices=("rv64", "amd64"), help="Native architecture for the snapshot")
    parser.add_argument("--accel", choices=("tcg", "kvm"), help="VM accelerator for the snapshot")
    parser.add_argument("--board", choices=("microvm",), help="Save an AMD64 microVM with its measured qboot ROM")
    parser.add_argument("--firecracker-executable", type=Path, help="Firecracker binary for a live save or restore")
    firecracker_options = parser.add_mutually_exclusive_group()
    firecracker_options.add_argument("--firecracker-sha256", type=digest_argument,
                                     help="Approved SHA-256 digest of the Firecracker binary")
    firecracker_options.add_argument("--firecracker-from-qualification", action="store_true",
                                     help="Use the Firecracker executable digest from the signed snapshot qualification")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--kernel", type=Path, help="Prebuilt native kernel for the selected architecture")
    source.add_argument("--bundle", type=Path, help="Native release directory or archive")
    parser.add_argument("--bundle-sha256", type=digest_argument, help="Approved SHA-256 digest of the release manifest")
    parser.add_argument("--bundle-publisher-key", type=Path, help="Approved publisher key for the native release")
    wasi = parser.add_mutually_exclusive_group()
    wasi.add_argument("--wasi-sample", choices=WASI_SNAPSHOT_RESULTS, help="Suspend a packaged WASI sample before saving")
    wasi.add_argument("--wasi-command-result-sha256", type=digest_argument,
                      help="Suspend the approved bundled WASI command with this expected typed reply digest")
    parser.add_argument("--wasi-arg", action="append", default=[], help="Pass a literal argument to the approved WASI command")
    parser.add_argument("--wasi-fuel", type=int, help="Limit the approved WASI command's instruction fuel")
    parser.add_argument("--wasi-reply-bytes", type=int, help="Limit the approved WASI command's typed reply bytes")
    parser.add_argument("--wasi-imports-sha256", type=digest_argument, help="Approve the saved WASI command's import list")
    parser.add_argument("--retain-wasi-reply", action="store_true", help="Save the completed WASI child with its reply still queued")
    parser.add_argument("--qemu-sha256", type=digest_argument, help="Pin the QEMU executable before saving a snapshot")
    parser.add_argument("--pin-qemu-libraries", action="store_true", help="Require the same QEMU shared libraries on restore")
    parser.add_argument("--pin-qemu-cpu", action="store_true", help="Require the same QEMU CPU configuration on restore")
    parser.add_argument("--rv64-vector-bits", type=int, choices=RV64_VECTOR_WIDTHS,
                        help="Save a snapshot of a measured RV64 vector CPU")
    parser.add_argument("--retain-qemu", action="store_true", help="Include the measured QEMU executable in the snapshot")
    parser.add_argument("--opensbi-firmware", type=Path, help="Save an RV64 snapshot using this OpenSBI firmware")
    parser.add_argument("--opensbi-sha256", type=digest_argument, help="Approved SHA-256 digest of the OpenSBI firmware")
    parser.add_argument("--qboot-firmware", type=Path, help="Save the approved qboot ROM with a microVM snapshot")
    parser.add_argument("--qboot-sha256", type=digest_argument, help="Approved SHA-256 digest of the qboot ROM")
    parser.add_argument("--uboot-firmware", type=Path, help="Save an RV64 snapshot booted with this U-Boot ELF")
    parser.add_argument("--uboot-sha256", type=digest_argument, help="Approved SHA-256 digest of the U-Boot ELF")
    parser.add_argument("--uefi-boot", choices=("optical", "usb"), help="Save an AMD64 snapshot booted with this medium")
    parser.add_argument("--uefi-code", type=Path, help="OVMF code image for the UEFI snapshot")
    parser.add_argument("--uefi-code-sha256", type=digest_argument, help="Approved SHA-256 of the OVMF code image")
    parser.add_argument("--uefi-vars", type=Path, help="Initial OVMF variable store for the UEFI snapshot")
    parser.add_argument("--uefi-vars-sha256", type=digest_argument, help="Approved SHA-256 of the initial OVMF variable store")
    parser.add_argument("--tree-journal", type=Path, help="Retain an approved full-tree journal as a read-only guest disk")
    parser.add_argument("--tree-journal-sha256", type=digest_argument, help="Approved SHA-256 digest of the tree journal")
    destination = parser.add_mutually_exclusive_group()
    destination.add_argument("--output", type=Path, help="New directory for the verified state and manifest")
    destination.add_argument("--output-archive", type=Path, help="New private compressed archive for the verified snapshot")
    parser.add_argument("--restore", type=Path, help="Verify and restore a retained snapshot directory or archive")
    operation = parser.add_mutually_exclusive_group()
    operation.add_argument("--verify-only", action="store_true", help="Check the approved snapshot files offline")
    operation.add_argument("--console", action="store_true", help="Inspect the restored guest in a terminal")
    operation.add_argument("--wasi-result", action="store_true", help="Write the recovered typed WASI reply to stdout")
    operation.add_argument("--cancel-goal", action="store_true", help="Cancel the restored goal while its child is suspended")
    parser.add_argument("--export-wasi-result", type=Path, help="Save the verified typed WASI reply to a private file")
    parser.add_argument("--manifest-sha256", help="Approved SHA-256 digest of snapshot.json")
    parser.add_argument("--archive-sha256", type=digest_argument, help="Approved SHA-256 digest of the compressed snapshot")
    parser.add_argument("--qualification", type=Path, help="Signed paired report approving the retained snapshot archive")
    parser.add_argument("--qualification-publisher-key", type=Path, help="Approved Ed25519 public key for the paired report")
    parser.add_argument("--qualification-sha256", type=digest_argument, help="Pin the reviewed qualification report")
    parser.add_argument("--snapshot-profile", help="Qualified deployment profile to restore, such as amd64-kvm-usb")
    parser.add_argument("--systemd-resources", action="store_true", help="isolate the live VM in a delegated cgroup v2 domain")
    add_withdrawal_options(parser)
    args = parser.parse_args(argv)
    firecracker = args.firecracker_executable is not None
    arch = args.arch or ("amd64" if firecracker or args.board == "microvm" else ARCH)
    default_accel = os.getenv("CLV_AMD64_ACCEL", "tcg") if arch == "amd64" else "tcg"
    accel = args.accel or ("kvm" if firecracker else default_accel)
    if args.firecracker_from_qualification and (args.qualification is None or args.snapshot_profile != FIRECRACKER_SNAPSHOT_PROFILE):
        parser.error("--firecracker-from-qualification requires the signed amd64-kvm-firecracker snapshot profile")
    if firecracker != (args.firecracker_sha256 is not None or args.firecracker_from_qualification):
        parser.error("Firecracker requires --firecracker-executable and an explicit or signed executable digest")
    if firecracker:
        if sys.platform != "linux" or (arch, accel) != ("amd64", "kvm") or (args.bundle is None and args.restore is None):
            parser.error("Firecracker snapshots require Linux KVM and an approved AMD64 release or snapshot")
        if args.qualification is not None and args.snapshot_profile != FIRECRACKER_SNAPSHOT_PROFILE:
            parser.error("Firecracker requires the signed amd64-kvm-firecracker snapshot profile")
        if any((args.board, args.qemu_sha256, args.pin_qemu_cpu, args.pin_qemu_libraries, args.retain_qemu,
                args.opensbi_firmware, args.qboot_firmware, args.uboot_firmware, args.uefi_boot)):
            parser.error("Firecracker snapshot verification uses direct boot with its own executable pin")
    if args.restore is None and args.bundle is None and args.kernel is None and build_default_kernel is None:
        parser.error("saving a snapshot requires an approved native bundle or a kernel")
    if args.verify_only and args.restore is None:
        parser.error("--verify-only requires --restore")
    if args.rv64_vector_bits is not None and (args.restore is not None or (arch, accel) != ("rv64", "tcg")):
        parser.error("--rv64-vector-bits requires saving an RV64 TCG snapshot")
    if args.systemd_resources and (args.verify_only or sys.platform != "linux"):
        parser.error("--systemd-resources requires live snapshot execution on Linux")
    if args.wasi_result and args.restore is None:
        parser.error("--wasi-result requires --restore")
    if args.cancel_goal and args.restore is None:
        parser.error("--cancel-goal requires --restore")
    if args.export_wasi_result is not None and args.restore is None:
        parser.error("--export-wasi-result requires --restore")
    if args.export_wasi_result is not None and (args.console or args.wasi_result or args.cancel_goal):
        parser.error("--export-wasi-result is mutually exclusive with --console, --wasi-result and --cancel-goal")
    if args.export_wasi_result is not None and args.verify_only and args.qualification is None:
        parser.error("offline WASI result export requires --qualification")
    require_wasi_reply = args.wasi_result or args.export_wasi_result is not None
    if args.console and (args.restore is None or not sys.stdin.isatty() or not sys.stdout.isatty()):
        parser.error("--console requires --restore and an interactive terminal")
    if args.restore is None and args.manifest_sha256 is not None:
        parser.error("--manifest-sha256 requires --restore")
    if (args.bundle is None) != (args.bundle_sha256 is None) or (args.bundle_publisher_key is not None and args.bundle is None):
        parser.error("release snapshots require --bundle and --bundle-sha256")
    wasi_launch = args.wasi_sample is not None or args.wasi_command_result_sha256 is not None
    if wasi_launch and (args.bundle is None or args.restore is not None):
        parser.error("WASI snapshots require saving from an approved native bundle")
    if (args.wasi_arg or args.wasi_fuel is not None or args.wasi_reply_bytes is not None) and args.wasi_command_result_sha256 is None:
        parser.error("WASI arguments and limits require --wasi-command-result-sha256")
    if args.retain_wasi_reply and not wasi_launch:
        parser.error("--retain-wasi-reply requires --wasi-sample or --wasi-command-result-sha256")
    if args.wasi_imports_sha256 is not None and not wasi_launch:
        parser.error("--wasi-imports-sha256 requires saving an approved WASI sample or command")
    if (args.opensbi_firmware is None) != (args.opensbi_sha256 is None):
        parser.error("--opensbi-firmware and --opensbi-sha256 are used together")
    if args.opensbi_firmware is not None and arch != "rv64":
        parser.error("OpenSBI firmware requires an RV64 snapshot")
    if args.board == "microvm":
        if (arch != "amd64" or args.bundle is None or args.restore is not None or args.uefi_boot is not None
                or args.qboot_firmware is None or args.qboot_sha256 is None):
            parser.error("microvm snapshots require a direct AMD64 release and pinned qboot ROM")
    elif args.qboot_firmware is not None or args.qboot_sha256 is not None:
        parser.error("qboot firmware options require --board microvm")
    if (args.uboot_firmware is None) != (args.uboot_sha256 is None) or (args.uboot_firmware and (
            arch != "rv64" or args.bundle is None)):
        parser.error("--uboot-firmware requires an RV64 release and --uboot-sha256")
    uefi_inputs = (args.uefi_code, args.uefi_vars, args.uefi_code_sha256, args.uefi_vars_sha256)
    if args.uefi_boot is not None and (arch != "amd64" or args.bundle is None or not all(uefi_inputs)):
        parser.error("--uefi-boot requires an AMD64 release and both pinned OVMF images")
    if args.uefi_boot is None and any(uefi_inputs):
        parser.error("OVMF inputs require --uefi-boot")
    if (args.tree_journal is None) != (args.tree_journal_sha256 is None) or (args.tree_journal and args.bundle is None):
        parser.error("--tree-journal requires a native release bundle and --tree-journal-sha256")
    if args.archive_sha256 is not None and args.restore is None:
        parser.error("--archive-sha256 requires --restore")
    if args.retain_qemu and args.output is None and args.output_archive is None:
        parser.error("--retain-qemu requires a snapshot output")
    approval = (args.qualification, args.qualification_publisher_key, args.snapshot_profile)
    if args.qualification_sha256 is not None and args.qualification is None:
        parser.error("--qualification-sha256 requires --qualification")
    if any(approval) and (args.restore is None or not all(approval)
                          or SNAPSHOT_PROFILE.fullmatch(args.snapshot_profile) is None
                          or args.manifest_sha256 is not None or args.archive_sha256 is not None):
        parser.error("qualified restore requires --restore, --qualification, its publisher key and a snapshot profile")
    if args.snapshot_profile:
        profile_arch, profile_accel, *_ = args.snapshot_profile.split("-")
        if args.arch not in (None, profile_arch) or args.accel not in (None, profile_accel):
            parser.error("the architecture or accelerator differs from the signed snapshot profile")
    elif not args.verify_only and (arch, accel) not in (("rv64", "tcg"), ("amd64", "tcg"), ("amd64", "kvm")):
        parser.error("the architecture and accelerator combination is unsupported")
    if args.restore is not None and (args.output is not None or args.output_archive is not None
                                     or args.kernel is not None or args.bundle is not None
                                     or args.qemu_sha256 is not None or args.pin_qemu_libraries or args.pin_qemu_cpu
                                     or args.opensbi_firmware is not None
                                     or (args.qualification is None and not re.fullmatch(r"[0-9a-f]{64}", args.manifest_sha256 or ""))):
        parser.error("--restore requires a manifest digest or a signed qualification and supplies its own boot inputs")
    try:
        withdrawals = load_withdrawals(args.release_withdrawals, args.release_withdrawals_publisher_key,
                                       expected_sha256=args.release_withdrawals_sha256)
        if withdrawals is not None and args.bundle is None and args.restore is None:
            raise ValueError("Release withdrawals require a native release bundle or a retained release snapshot")
        parent = systemd_parent() if args.systemd_resources else None
        limits = Limits()
        with (TemporaryDirectory(prefix="clavenar-vm-snapshot-") as work,
              worker_group(parent, None, limits) as domain):
            directory = Path(work)
            cgroup_fd = domain.procs_fd if domain is not None else None
            opensbi = None
            if args.opensbi_firmware is not None:
                opensbi = copy_boot_input(args.opensbi_firmware, directory / OPENSBI, args.opensbi_sha256,
                                          maximum=MAX_OPENSBI_BYTES)
            if args.qualification is not None:
                report = restore_qualified(args, directory, withdrawals, require_wasi_reply=require_wasi_reply,
                                           cgroup_fd=cgroup_fd)
            elif args.restore is not None:
                if args.verify_only:
                    arch, accel = args.arch, args.accel
                report = restore_input(args.restore, args.manifest_sha256, directory, args.archive_sha256,
                                       arch=arch, accel=accel, withdrawals=withdrawals,
                                       verify_only=args.verify_only, console=args.console, require_wasi_reply=require_wasi_reply,
                                       cancel_goal=args.cancel_goal, cgroup_fd=cgroup_fd,
                                       firecracker_executable=args.firecracker_executable,
                                       firecracker_sha256=args.firecracker_sha256)
            elif args.bundle is None:
                report = verify(args.kernel or build_default_kernel(arch), directory, arch=arch, accel=accel,
                                qemu_sha256=args.qemu_sha256, opensbi=opensbi, retain_qemu=args.retain_qemu,
                                pin_qemu_libraries=args.pin_qemu_libraries, pin_qemu_cpu=args.pin_qemu_cpu,
                                cgroup_fd=cgroup_fd, rv64_vector_bits=args.rv64_vector_bits)
            else:
                publisher = load_publisher_key(args.bundle_publisher_key) if args.bundle_publisher_key else None
                with native_bundle_directory(args.bundle, expected=args.bundle_sha256) as path:
                    bundle = boot_bundle(path, args.bundle_sha256, verify_files=True, publisher_key=publisher)
                    if withdrawals is not None:
                        withdrawals.check(bundle.identity["manifest_sha256"])
                    if bundle.arch != arch:
                        raise ValueError("The release architecture differs from this invocation")
                    if args.board == "microvm" and args.tree_journal is not None and (
                        bundle.identity.get("microvm_virtio_block") is not True
                    ):
                        raise ValueError("The release does not provide microvm VirtIO block support")
                    journal = (stage_tree_journal(args.tree_journal, directory, args.tree_journal_sha256)
                               if args.tree_journal is not None else None)
                    if firecracker:
                        sample = None
                        if wasi_launch:
                            sample = verify_snapshot_sample(packaged_snapshot_sample(
                                bundle, args.wasi_sample, result_pin=args.wasi_command_result_sha256, arguments=args.wasi_arg,
                                fuel=args.wasi_fuel, reply_bytes=args.wasi_reply_bytes, imports_pin=args.wasi_imports_sha256,
                            ))
                        report = verify_firecracker_snapshot(bundle, directory, args.firecracker_executable.resolve(),
                                                             args.firecracker_sha256, sample=sample, journal=journal,
                                                             pending_wasi_reply=args.retain_wasi_reply, cgroup_fd=cgroup_fd)
                    else:
                        uefi = stage_uefi(bundle, directory, args) if args.uefi_boot is not None else None
                        uboot = stage_uboot(bundle, directory, args) if args.uboot_firmware is not None else None
                        qboot = (copy_boot_input(args.qboot_firmware, directory / QBOOT_ROM, args.qboot_sha256,
                                                 maximum=MAX_QBOOT_BYTES) if args.qboot_firmware is not None else None)
                        report = verify(bundle.kernel, directory, arch=arch, accel=accel, release=bundle,
                                        qemu_sha256=args.qemu_sha256, opensbi=opensbi, qboot=qboot,
                                        uefi=uefi, uboot=uboot, journal=journal,
                                        retain_qemu=args.retain_qemu, wasi_sample=args.wasi_sample,
                                        wasi_result_pin=args.wasi_command_result_sha256, wasi_arguments=args.wasi_arg,
                                        wasi_fuel=args.wasi_fuel, wasi_reply_bytes=args.wasi_reply_bytes,
                                        wasi_imports_pin=args.wasi_imports_sha256,
                                        retain_wasi_reply=args.retain_wasi_reply, pin_qemu_libraries=args.pin_qemu_libraries,
                                        pin_qemu_cpu=args.pin_qemu_cpu, cgroup_fd=cgroup_fd,
                                        rv64_vector_bits=args.rv64_vector_bits)
            if domain is not None:
                report.update(resources=configured_limits(limits), resource_usage=final_usage(domain.path))
            if withdrawals is not None:
                report["release_withdrawals_sha256"] = withdrawals.sha256
            if args.output is not None:
                report["manifest_sha256"] = retain(directory, args.output, report)
            if args.output_archive is not None:
                report.update(retain_archive(directory, args.output_archive, report))
            if require_wasi_reply:
                result = report["wasi_reply"]
                reply = wasi_result_bytes(result["wasi_status"], result["stdout_hex"])
                if args.export_wasi_result is not None:
                    report["wasi_result"] = export_wasi_result(args.export_wasi_result, reply)
    except (OSError, RuntimeError, ValueError, TypeError) as error:
        parser.exit(1, f"{error}\n")
    if args.wasi_result:
        sys.stdout.buffer.write(reply)
    else:
        print(json.dumps(report, sort_keys=True))
