"""Validate a bounded standalone rank experiment against measured native releases."""

import argparse
from base64 import b64decode, b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
from fcntl import LOCK_EX, LOCK_NB, flock
from itertools import groupby
import json
import os
from pathlib import Path
from subprocess import TimeoutExpired, run
import re
import stat
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory
from time import monotonic_ns

ROOT = Path(__file__).resolve().parents[1]
PLATFORM = ROOT / "platforms/qemu-riscv64-virt"
sys.path.insert(0, str(PLATFORM))

from boot_bundle import (
    PORTABLE_MODULE_BYTES, PORTABLE_STDIN_BYTES, boot_bundle, command_boot_archive, load_publisher_key,
    native_bundle_directory, portable_fuel_limit,
    resolve_wasi_import_approval, supports_wasi_import_inspection,
)
from bundle_archive import MAX_RELEASE_ARCHIVE_BYTES
from firecracker_native import MAX_FIRECRACKER_BYTES
from host_json import decode_json
from machine_artifact import approved_tree_seed, export_wasi_result, install_verified
from machine_goal import (
    INPUT_METRICS, WASI_COMMAND_GOAL, packaged_wasi_command, public_rank_result, public_wasi_result,
    wasi_command_options,
)
from machine_record import read_status, sync_directory
from qemu_monitor import approved_qemu_cpu
from qemu_native import MAX_QBOOT_BYTES, RV64_VECTOR_WIDTHS, UNLEASHED_SD_TCG_THREAD, verification_host
from release_qualification import read_signed_qualification, stage_qualified_archive
from ssh_signatures import MAX_SIGNATURE_BYTES, parse_public_key, sign as sign_ssh, valid_public_key, verify as verify_ssh
from unleashed_sd import boot_firmware as unleashed_sd_firmware, valid_gem_loopback

MAX_PLAN_BYTES = 8192
MAX_TRIALS = 8
MAX_FEATURE_WINDOW_ROWS = 5
FEATURE_SCORE_BYTES = 12  # Three little-endian i32 scores per row.
MAX_REPORT_BYTES = 16384
MAX_MACHINE_RECORD_BYTES = 16384
MAX_SHARD_BYTES = 4 * (MAX_TRIALS * ((MAX_MACHINE_RECORD_BYTES + 2) // 3)
                       + (MAX_REPORT_BYTES + 2) // 3 + (MAX_SIGNATURE_BYTES + 2) // 3) + 4096
SHARD_SIGNATURE_NAMESPACE = "rank-shard-v1@clavenar.com"
PLAN_SIGNATURE_NAMESPACE = "rank-plan-v1@clavenar.com"
PLAN_SIGNER = "clavenar-rank-coordinator"
WORD_COUNTER, MAX_WORD_INPUT_BYTES = INPUT_METRICS["words"]
HOST_LIMITS = {"pids_max": 32, "memory_bytes": 384 * 1024**2, "swap_bytes": 0, "cpu_percent": 100}
DIGEST = re.compile(r"[0-9a-f]{64}")
MACHINE_ID = re.compile(r"[a-f0-9]{32}")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
BUNDLE_BOOT_PINS = {"kernel_sha256", "initrd_sha256"}
ARCHIVE_BOOT_PINS = {"qualification_report_sha256", "release_archive_sha256", "release_archive_bytes",
                     "release_publisher_key_sha256"}
FIRECRACKER_PIN = "firecracker_sha256"
WORKER_BOOT_PINS = {"qemu_sha256", "opensbi_sha256", FIRECRACKER_PIN}
CPU_BOOT_PINS = {"qemu_cpu_sha256", "rv64_vector_bits"}
UBOOT_BOOT_PINS = {"uboot_volume_sha256": "image_sha256", "uboot_code_sha256": "code_sha256",
                   "uboot_kernel_image_sha256": "kernel_image_sha256"}
UEFI_BOOT_PINS = {"uefi_image_sha256": "image_sha256", "uefi_code_sha256": "code_sha256",
                  "uefi_vars_sha256": "variables_sha256", "uefi_medium": "medium"}
UNLEASHED_SD_BOOT_PINS = {"unleashed_sd_sha256": "image_sha256", "unleashed_spl_sha256": "code_sha256",
                          "unleashed_fit_sha256": "fit_sha256", "unleashed_kernel_image_sha256": "kernel_image_sha256"}
UNLEASHED_TCG_PIN = "unleashed_tcg_thread"
QBOOT_PIN = "qboot_code_sha256"
FIRMWARE_BOOT_PINS = (UBOOT_BOOT_PINS.keys() | UEFI_BOOT_PINS.keys() | UNLEASHED_SD_BOOT_PINS.keys()
                      | {UNLEASHED_TCG_PIN, QBOOT_PIN})
FIRMWARE_RUNTIME_PINS = {"uboot_code_sha256", "uefi_code_sha256", "uefi_vars_sha256", QBOOT_PIN}
FIRMWARE_MEDIA_PINS = FIRMWARE_BOOT_PINS - FIRMWARE_RUNTIME_PINS - {"uefi_medium"}
RUNTIME_BOOT_PINS = (WORKER_BOOT_PINS | CPU_BOOT_PINS | FIRMWARE_BOOT_PINS
                     | {"unleashed_input_sha256", "unleashed_gem_loopback"})
OPTIONAL_BOOT_PINS = RUNTIME_BOOT_PINS | ARCHIVE_BOOT_PINS
UEFI_MEDIA = ("optical", "usb")
RETRYABLE_TRIAL_STATES = {"cancelled", "expired", "failed", "interrupted"}


def valid_counts(counts):
    return (isinstance(counts, list) and len(counts) == 2
            and all(type(count) is int and 0 <= count <= 127 for count in counts))


def valid_digest(value):
    return isinstance(value, str) and DIGEST.fullmatch(value) is not None


def valid_machine_id(value):
    return isinstance(value, str) and MACHINE_ID.fullmatch(value) is not None


@dataclass(frozen=True)
class FeatureWindow:
    first: int
    count: int
    result_sha256: str | None = None

    @classmethod
    def from_json(cls, value, *, pinned):
        fields = {"first", "count"}
        if pinned:
            fields.add("result_sha256")
        if (not isinstance(value, dict) or set(value) != fields
                or type(value["first"]) is not int or not 0 <= value["first"] < MAX_TRIALS * MAX_FEATURE_WINDOW_ROWS
                or type(value["count"]) is not int or not 1 <= value["count"] <= MAX_FEATURE_WINDOW_ROWS
                or pinned and not valid_digest(value["result_sha256"])):
            raise ValueError("invalid feature window fields or row range for this plan version")
        return cls(**value)

    @property
    def reply_bytes(self):
        return 4 + FEATURE_SCORE_BYTES * self.count

    @property
    def bounds(self):
        return {"first": self.first, "count": self.count}


@dataclass(frozen=True)
class Trial:
    name: str
    arch: str
    accel: str
    counts: tuple[int, int] | None
    bundle_sha256: str
    boot: dict[str, str | int] | None = None
    executor: str | None = None
    board: str | None = None
    window: FeatureWindow | None = None

    @property
    def qemu_sha256(self):
        return self.boot.get("qemu_sha256") if self.boot is not None else None

    @property
    def firecracker_sha256(self):
        return self.boot.get(FIRECRACKER_PIN) if self.boot is not None else None

    @property
    def qualification_sha256(self):
        return (self.boot or {}).get("qualification_report_sha256")

    @property
    def release_archive(self):
        return {"sha256": self.boot["release_archive_sha256"], "bytes": self.boot["release_archive_bytes"]}

    @property
    def opensbi_sha256(self):
        return self.boot.get("opensbi_sha256") if self.boot is not None else None

    @property
    def unleashed_input_sha256(self):
        return self.boot.get("unleashed_input_sha256") if self.boot is not None else None

    @property
    def unleashed_gem_loopback(self):
        return self.boot is not None and self.boot.get("unleashed_gem_loopback") is True

    @property
    def uboot(self):
        if self.boot is None or "uboot_code_sha256" not in self.boot:
            return None
        return {"medium": "uboot-extlinux", **{field: self.boot[pin] for pin, field in UBOOT_BOOT_PINS.items()}}

    @property
    def unleashed_sd(self):
        if self.boot is None or "unleashed_sd_sha256" not in self.boot:
            return None
        firmware = {"medium": "unleashed-sd", **{field: self.boot[pin] for pin, field in UNLEASHED_SD_BOOT_PINS.items()}}
        if UNLEASHED_TCG_PIN in self.boot:
            firmware["tcg_thread"] = self.boot[UNLEASHED_TCG_PIN]
        return firmware

    @property
    def uefi(self):
        if self.boot is None or "uefi_medium" not in self.boot:
            return None
        return {field: self.boot[pin] for pin, field in UEFI_BOOT_PINS.items()}

    @property
    def qboot(self):
        if self.boot is None or QBOOT_PIN not in self.boot:
            return None
        return {"medium": "qboot", "code_sha256": self.boot[QBOOT_PIN]}

    @classmethod
    def from_json(cls, value, *, rank_counts=True, pinned_boot=False, named_executor=False, board_allowed=True,
                  derived_initrd=False, firmware_allowed=False, signed_plan=False, feature_windows=None):
        if not isinstance(value, dict):
            raise ValueError("expected a rank trial object")
        fields = {"name", "arch", "accel", "bundle_sha256"}
        if rank_counts:
            fields.add("counts")
        if board_allowed and "board" in value:
            fields.add("board")
        if pinned_boot:
            fields.add("boot")
        if named_executor:
            fields.add("executor")
        if feature_windows is not None:
            fields.add("window")
        if set(value) != fields:
            raise ValueError("unexpected rank trial fields")
        name, arch, accel, counts, digest = (
            value["name"], value["arch"], value["accel"], value.get("counts"), value["bundle_sha256"],
        )
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise ValueError("invalid rank trial name")
        if (arch, accel) not in (("rv64", "tcg"), ("amd64", "tcg"), ("amd64", "kvm")):
            raise ValueError("unsupported rank trial platform")
        board = value.get("board")
        if "board" in value and (arch, accel, board) not in (
                ("rv64", "tcg", "sifive_u"), ("amd64", "tcg", "microvm"), ("amd64", "kvm", "microvm")):
            raise ValueError("unsupported rank trial board")
        if rank_counts and not valid_counts(counts):
            raise ValueError("two integer counts from zero through 127 are required")
        if not valid_digest(digest):
            raise ValueError("a lowercase native manifest SHA-256 is required")
        boot = value.get("boot")
        required_boot = BUNDLE_BOOT_PINS | ({"derived_initrd_sha256"} if derived_initrd else set())
        if pinned_boot and (not isinstance(boot, dict) or set(boot) - OPTIONAL_BOOT_PINS != required_boot
                            or not all(valid_digest(pin) for key, pin in boot.items()
                                       if key not in ("uefi_medium", "rv64_vector_bits", "release_archive_bytes",
                                                      "unleashed_gem_loopback", UNLEASHED_TCG_PIN))):
            raise ValueError("a measured trial requires kernel and initrd SHA-256 pins")
        if pinned_boot and (archive_pins := boot.keys() & ARCHIVE_BOOT_PINS):
            size = boot.get("release_archive_bytes")
            if (not signed_plan or archive_pins != ARCHIVE_BOOT_PINS
                    or type(size) is not int or not 0 < size <= MAX_RELEASE_ARCHIVE_BYTES):
                raise ValueError("a qualified trial requires the report, archive and publisher pins in a signed plan")
        if pinned_boot and "opensbi_sha256" in boot and arch != "rv64":
            raise ValueError("an OpenSBI pin requires an RV64 trial")
        if pinned_boot and FIRECRACKER_PIN in boot and (
            not signed_plan or (arch, accel, board) != ("amd64", "kvm", None)
            or boot.keys() & (CPU_BOOT_PINS | FIRMWARE_BOOT_PINS | {"qemu_sha256", "opensbi_sha256"})
        ):
            raise ValueError("a Firecracker pin requires a signed direct AMD64 KVM trial")
        if board == "microvm" and (not pinned_boot or not {QBOOT_PIN, "qemu_sha256"} <= boot.keys()
                                   or boot.keys() & (FIRMWARE_BOOT_PINS - {QBOOT_PIN})):
            raise ValueError("a microvm trial requires a direct boot with pinned qboot and QEMU")
        if pinned_boot and QBOOT_PIN in boot and board != "microvm":
            raise ValueError("a qboot pin requires an AMD64 microvm trial")
        if pinned_boot and boot.keys() & CPU_BOOT_PINS:
            if not signed_plan or board not in (None, "microvm") or not {"qemu_sha256", "qemu_cpu_sha256"} <= boot.keys():
                raise ValueError("a trial CPU pin requires a signed virt, PC or microvm trial with pinned QEMU")
            if "rv64_vector_bits" in boot:
                width = boot["rv64_vector_bits"]
                if arch != "rv64" or type(width) is not int or width not in RV64_VECTOR_WIDTHS:
                    raise ValueError("a trial vector width requires a supported RV64 virt CPU")
        if pinned_boot and (pins := boot.keys() & UBOOT_BOOT_PINS.keys()):
            if pins != UBOOT_BOOT_PINS.keys() or not firmware_allowed or arch != "rv64":
                raise ValueError("all U-Boot pins require an RV64 trial with a packaged WASI command")
        if pinned_boot and (pins := boot.keys() & UEFI_BOOT_PINS.keys()):
            if (pins != UEFI_BOOT_PINS.keys() or not firmware_allowed or arch != "amd64"
                    or boot["uefi_medium"] not in UEFI_MEDIA):
                raise ValueError("UEFI media and all three pins require an AMD64 packaged WASI trial")
        if pinned_boot and (pins := boot.keys() & UNLEASHED_SD_BOOT_PINS.keys()):
            if (pins != UNLEASHED_SD_BOOT_PINS.keys() or not firmware_allowed or board != "sifive_u"
                    or "qemu_sha256" not in boot or boot.keys() & (UBOOT_BOOT_PINS.keys() | {"opensbi_sha256"})):
                raise ValueError("all SD pins require a packaged Unleashed WASI trial with pinned QEMU and bundled firmware")
        if pinned_boot and "unleashed_input_sha256" in boot and "unleashed_sd_sha256" not in boot:
            raise ValueError("a trial SD input requires the full packaged Unleashed boot path")
        if pinned_boot and UNLEASHED_TCG_PIN in boot and (
                "unleashed_sd_sha256" not in boot or boot[UNLEASHED_TCG_PIN] != UNLEASHED_SD_TCG_THREAD):
            raise ValueError("Unleashed single-threaded TCG requires the full packaged SD boot path")
        if pinned_boot and "unleashed_gem_loopback" in boot and (
                boot["unleashed_gem_loopback"] is not True or "unleashed_sd_sha256" not in boot):
            raise ValueError("a trial Ethernet loopback requires the full packaged Unleashed boot path")
        executor = value.get("executor")
        if named_executor and (not isinstance(executor, str) or not NAME.fullmatch(executor)):
            raise ValueError("invalid rank trial executor name")
        window = (FeatureWindow.from_json(value["window"], pinned=feature_windows == "pinned")
                  if feature_windows is not None else None)
        return cls(name, arch, accel, tuple(counts) if counts is not None else None, digest, boot, executor, board, window)


def read_regular(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError("expected a regular rank record")
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError("rank record exceeds its byte limit")
    return data


def confirm_coordinator(path, data, key_path):
    public = parse_public_key(read_regular(key_path, 1024))
    if public is None:
        raise ValueError("the rank coordinator key must be one OpenSSH Ed25519 public key")
    signature = read_regular(path.with_name(path.name + ".sig"), MAX_SIGNATURE_BYTES)
    if not verify_ssh(data, signature, PLAN_SIGNER, public, PLAN_SIGNATURE_NAMESPACE):
        raise ValueError("the rank plan signature differs from the approved coordinator key")
    return sha256(public.encode("ascii")).hexdigest()


def wasi_source(command, *, version):
    if not isinstance(command, dict) or {"schema", "definition"} & command.keys():
        raise ValueError("a WASI experiment requires a command object")
    agreement = version == 9
    partitioned = version >= 10
    replicated = version == 11
    packaged = command.get("packaged") is True
    if "packaged" in command and not (partitioned and packaged):
        raise ValueError("packaged feature windows require a version 10 or 11 plan with packaged set to true")
    if agreement and "expected_result_sha256" in command:
        raise ValueError("omit expected_result_sha256 to compare signed version 9 replies")
    if partitioned and "expected_result_sha256" in command:
        raise ValueError("a feature plan handles reply approval per window")
    if not (agreement or partitioned) and not valid_digest(command.get("expected_result_sha256")):
        raise ValueError("this WASI plan version requires an expected reply digest")
    if "packaged_sample" in command and (version != 6 or "input" not in command):
        raise ValueError("a named WASI sample requires a version 6 plan with a measured input")
    input_format = None
    if "input" in command:
        source = command["input"]
        if (not isinstance(source, dict) or set(source) - {"format"} != {"sha256", "bytes"} or not valid_digest(source["sha256"])
                or type(source["bytes"]) is not int or not 0 <= source["bytes"] <= PORTABLE_STDIN_BYTES):
            raise ValueError("WASI experiment input requires a digest and byte count")
        if "format" in source:
            input_format = source["format"]
            if (input_format != "newc" or source["bytes"] == 0
                    or "packaged_sample" in command or "upstream" in command or version == 8):
                raise ValueError("invalid WASI file archive input for this experiment")
    if version == 8 or agreement and "upstream" in command:
        upstream = command.get("upstream")
        if ("input" not in command or not isinstance(upstream, dict)
                or set(upstream) != {"plan_sha256", "report_sha256", "coordinator_key_sha256"}
                or not all(valid_digest(pin) for pin in upstream.values())):
            raise ValueError("a chained WASI plan requires input and three upstream evidence pins")
    elif "upstream" in command:
        raise ValueError("upstream evidence requires a version 8 or 9 plan")
    if "require_import_inspection" in command and (
            command["require_import_inspection"] is not True or not valid_digest(command.get("expected_imports_sha256"))):
        raise ValueError("required WASI import inspection requires a signed import digest")
    metadata = {"input", "upstream", "require_import_inspection"}
    if partitioned:
        args = command.get("arguments")
        if (input_format != "newc" or not isinstance(args, list) or len(args) != 2
                or command.get("require_import_inspection") is not True):
            raise ValueError("a feature batch needs a sealed archive, two paths and import inspection")
        if replicated and "expected_batch_sha256" in command:
            raise ValueError("replicated feature windows derive the batch digest from their signed replies")
        if not replicated and not valid_digest(command.get("expected_batch_sha256")):
            raise ValueError("a version 10 feature batch requires an approved combined reply digest")
        metadata.update(("expected_batch_sha256", "packaged"))
    spec = {"schema": 1, "definition": WASI_COMMAND_GOAL,
            **{key: value for key, value in command.items() if key not in metadata}}
    wasi_command_options(spec, hex_arguments=True)
    encoded = report_bytes(spec)
    result = {"command": command, "spec": encoded, "spec_sha256": sha256(encoded).hexdigest(),
              "external": version >= 7 and not packaged, "agreement": agreement, "input_format": input_format,
              "partitioned": partitioned, "replicated": replicated}
    if version == 6 and "input" in command and input_format is None:
        sd_spec = report_bytes(spec | {"unleashed_input_sha256": command["input"]["sha256"]})
        result["sd_goal"] = {"spec": sd_spec, "spec_sha256": sha256(sd_spec).hexdigest()}
    return result


def wasi_trial_spec(trial, source):
    if trial.window is not None:
        return source["trial_goals"][trial.name]
    return source["sd_goal"] if trial.unleashed_input_sha256 is not None else source


def feature_window_goals(trials, command):
    first = 0
    for (start, count), group in groupby(trials, key=lambda trial: (trial.window.first, trial.window.count)):
        if start != first:
            raise ValueError("feature windows must cover consecutive rows from zero in plan order")
        executors = [trial.executor for trial in group]
        if command["replicated"]:
            if len(executors) < 2 or len(set(executors)) != len(executors):
                raise ValueError("each feature window requires two or more distinct executors")
        elif len(executors) != 1:
            raise ValueError("a version 10 plan requires one trial per feature window")
        first += count
    base = decode_json(command["spec"])
    goals = {}
    for trial in trials:
        window = trial.window
        spec = base | {"arguments": base["arguments"] + [str(window.first), str(window.count)],
                       "reply_bytes": window.reply_bytes}
        if window.result_sha256 is not None:
            spec["expected_result_sha256"] = window.result_sha256
        if base.get("reply_bytes", 64) < window.reply_bytes:
            raise ValueError("the reply allowance is too small for a feature window")
        wasi_command_options(spec, hex_arguments=True)
        encoded = report_bytes(spec)
        goals[trial.name] = {"spec": encoded, "spec_sha256": sha256(encoded).hexdigest()}
    return goals


def matches_wasi_input(command, model):
    expected, actual = command.get("input"), model.get("input")
    if expected is None:
        return actual is None
    return isinstance(actual, dict) and expected == {key: value for key, value in actual.items() if key != "name"}


def parse_plan(data):
    value = decode_json(data)
    version = value.get("version") if isinstance(value, dict) else None
    if type(version) is not int or not 1 <= version <= 11:
        raise ValueError("expected a version 1 through 11 experiment plan")
    file_input = 2 <= version <= 5
    wasm_command = version >= 6
    measured = version >= 3
    named = version >= 4
    fields = {"version", "trials"}
    if file_input or wasm_command:
        fields.update(("module_sha256", "input" if file_input else "command"))
    keys = set(value) if version != 1 else set(value) - {"module_sha256"}
    if measured:
        fields.add("resources")
        if value.get("resources") is not True:
            raise ValueError("a measured plan requires delegated resources")
    if version >= 5:
        fields.add("executor_keys")
        if "executor_hosts" in value:
            fields.add("executor_hosts")
    if keys != fields or not isinstance(value["trials"], list) or not 2 <= len(value["trials"]) <= MAX_TRIALS:
        raise ValueError("expected a rank plan with two to eight trials")
    selected = value.get("input") if file_input else None
    command = wasi_source(value["command"], version=version) if wasm_command else None
    external = command is not None and command["external"]
    if file_input:
        if (not isinstance(selected, dict)
                or set(selected) - {"backup_sha256"} != {"guest_path", "tree_sha256", "sha256"}
                or not isinstance(selected["guest_path"], str)
                or not re.fullmatch(r"/work/[A-Za-z0-9][A-Za-z0-9_.-]{0,31}", selected["guest_path"])
                or not all(valid_digest(pin) for key, pin in selected.items() if key != "guest_path")):
            raise ValueError("the rank input requires a pinned native tree and a scoped file")
        if measured and "backup_sha256" not in selected:
            raise ValueError("a measured plan requires a pinned native archive")
    declared = value.get("module_sha256")
    if "module_sha256" in value and not valid_digest(declared):
        raise ValueError("the rank plan module SHA-256 must be lowercase hexadecimal")
    feature_windows = {10: "pinned", 11: "agreement"}.get(version)
    trials = [Trial.from_json(item, rank_counts=not (file_input or wasm_command), pinned_boot=measured,
                              named_executor=named, board_allowed=not file_input, derived_initrd=external,
                              firmware_allowed=version == 6, signed_plan=version >= 5, feature_windows=feature_windows)
              for item in value["trials"]]
    for trial in trials:
        pin = trial.unleashed_input_sha256
        if pin is not None and (command is None or "sd_goal" not in command or pin != command["command"]["input"]["sha256"]):
            raise ValueError("the trial SD input pin differs from the signed WASI input")
        if pin is not None:
            command["compare_input_transports"] = True
    if len({trial.name for trial in trials}) != len(trials):
        raise ValueError("rank trial names must be distinct")
    if feature_windows is not None:
        command["trial_goals"] = feature_window_goals(trials, command)
    if len({trial.qualification_sha256 for trial in trials}) != 1:
        raise ValueError("all trials must use the same deployment qualification")
    if named and len(executor_names(trials)) < 2:
        raise ValueError("a worker-assigned plan requires at least two executors")
    executor_keys = {}
    if version >= 5:
        executor_keys = value["executor_keys"]
        if (not isinstance(executor_keys, dict) or set(executor_keys) != set(executor_names(trials))
                or not all(valid_public_key(key) for key in executor_keys.values())
                or len(set(executor_keys.values())) != len(executor_keys)):
            raise ValueError("a signed plan requires one distinct Ed25519 public key per executor")
    executor_hosts = value.get("executor_hosts", {})
    if "executor_hosts" in value and (
            not isinstance(executor_hosts, dict) or executor_hosts.keys() != executor_keys.keys()
            or any(not isinstance(host, dict) or host.keys() - {"boot_id_sha256"} != {"id", "version_id"}
                   or any(not isinstance(host[key], str) or not 1 <= len(host[key]) <= 128 or not host[key].isprintable()
                          for key in ("id", "version_id"))
                   or "boot_id_sha256" in host and not valid_digest(host["boot_id_sha256"])
                   for host in executor_hosts.values())):
        raise ValueError("an executor host pin requires a distribution and version for every signed executor")
    boot_ids = [host["boot_id_sha256"] for host in executor_hosts.values() if "boot_id_sha256" in host]
    if boot_ids and (len(boot_ids) != len(executor_hosts) or len(set(boot_ids)) != len(boot_ids)):
        raise ValueError("a host-bound plan requires a different Linux boot pin for each executor")
    if measured:
        admitted = {}
        emulators = {}
        opensbi = {}
        images = {}
        firmware = {}
        for trial in trials:
            base_boot = {name: pin for name, pin in trial.boot.items() if name not in RUNTIME_BOOT_PINS}
            inputs = (trial.bundle_sha256, base_boot)
            if admitted.setdefault(trial.arch, inputs) != inputs:
                raise ValueError("measured trials on one architecture require identical release and base boot pins")
            worker = (trial.arch, trial.executor)
            emulator = "Firecracker" if trial.firecracker_sha256 is not None else "QEMU"
            pin = trial.firecracker_sha256 or trial.qemu_sha256
            if emulators.setdefault((*worker, emulator), pin) != pin:
                raise ValueError(f"trials for one executor and architecture require identical {emulator} pins")
            sd = trial.unleashed_sd is not None
            if not sd and opensbi.setdefault(worker, trial.opensbi_sha256) != trial.opensbi_sha256:
                raise ValueError("trials with external firmware require identical OpenSBI pins for each executor")
            media = {name: pin for name, pin in trial.boot.items() if name in FIRMWARE_MEDIA_PINS}
            if media and images.setdefault((trial.arch, sd), media) != media:
                raise ValueError("firmware trials on one architecture and boot path require identical release media pins")
            pins = {name: pin for name, pin in trial.boot.items() if name in FIRMWARE_RUNTIME_PINS}
            if pins and firmware.setdefault((*worker, trial.board == "microvm"), pins) != pins:
                raise ValueError("firmware trials for one executor and architecture require identical firmware pins")
    return sha256(data).hexdigest(), trials, declared, selected, measured, executor_keys, command, executor_hosts


def stage_release_archives(trials, bundles, options, stack):
    publisher = load_publisher_key(options.bundle_publisher_key)
    publisher_pin = sha256(publisher.encode("ascii")).hexdigest()
    qualifier = load_publisher_key(options.qualification_publisher_key)
    qualification = read_signed_qualification(options.qualification, qualifier,
                                             expected_sha256=trials[0].qualification_sha256)
    directory = Path(stack.enter_context(TemporaryDirectory(prefix="clv-rank-release-")))
    archives, extracted = {}, {}
    for trial in trials:
        arch = trial.arch
        if arch in archives:
            continue
        if arch not in bundles or trial.boot["release_publisher_key_sha256"] != publisher_pin:
            raise ValueError(f"{arch} trials require their approved compressed release and publisher")
        archive, _, proof = stage_qualified_archive(bundles[arch], directory / f"{arch}.tar.gz", qualification, (arch,))
        if proof != trial.release_archive:
            raise ValueError(f"the {arch} release archive differs from the signed trial plan")
        archives[arch] = archive
        extracted[arch] = stack.enter_context(native_bundle_directory(archive, expected=trial.bundle_sha256))
    return extracted, archives, publisher


def approve(trials, bundles, source=None, *, publisher_key=None):
    checked = {}
    modules = set()
    command = source["command"] if source is not None else None
    for trial in trials:
        bundle = bundles.get(trial.arch)
        if bundle is None:
            raise ValueError(f"{trial.arch} trials require a native bundle")
        if trial.arch not in checked:
            native = boot_bundle(bundle, trial.bundle_sha256, publisher_key=publisher_key, verify_files=True)
            if native.arch != trial.arch:
                raise ValueError("trial bundle architecture differs")
            if command is not None:
                wasi_command_options(decode_json(source["spec"]),
                                     hex_arguments=native.identity.get("wasi_hex_arguments") == 1,
                                     fuel_limit=portable_fuel_limit(native.identity))
                if source["input_format"] == "newc" and native.identity.get("portable_command_files") != 1:
                    raise ValueError(f"the {native.arch} release lacks WASI file archive support")
            if source is not None and source["external"]:
                if "portable_worker" not in native.identity:
                    raise ValueError(f"{native.arch} release lacks the standalone portable worker")
                pin = source["module_sha256"]
                if "module_path" in source:
                    archive, model = command_boot_archive(native, source["module_path"], pin, source["input_path"],
                                                          command.get("input", {}).get("sha256"),
                                                          preopened_files=source["input_format"] == "newc")
                    if (not matches_wasi_input(command, model)
                            or sha256(archive).hexdigest() != trial.boot["derived_initrd_sha256"]):
                        raise ValueError(f"the derived {native.arch} WASI archive differs from the plan")
            else:
                if command is not None:
                    model = packaged_wasi_command(native.identity, command.get("packaged_sample"))
                    workload = command.get("packaged_sample", "approved_wasi_command")
                else:
                    workload = WORD_COUNTER if trial.counts is None else "local_rank"
                    model = native.identity.get(workload)
                if model is None:
                    raise ValueError(f"{native.arch} release lacks the measured {workload} module")
                if command is not None and source.get("partitioned") and not matches_wasi_input(command, model):
                    raise ValueError(f"the {native.arch} packaged feature archive differs from the signed plan")
                pin = model["sha256"]
            if command is not None:
                requested = command.get("expected_imports_sha256")
                if resolve_wasi_import_approval(native.identity, pin, requested) != requested:
                    raise ValueError("the signed plan must include the release's WASI import approval")
                if (command.get("require_import_inspection") is True
                        and not supports_wasi_import_inspection(native.identity)):
                    raise ValueError(f"the {native.arch} release lacks the required WASI import inspection")
            checked[native.arch] = native.identity | {"kernel_sha256": native.kernel_sha256,
                                                     "initrd_sha256": native.initrd_sha256}
            modules.add(pin)
        approved = checked[trial.arch]
        if trial.bundle_sha256 != approved["manifest_sha256"]:
            raise ValueError("trials on one platform must use the approved release")
        if trial.boot is not None and (approved.get("offline_goal_policy") != 1
                                      or any(approved[key] != trial.boot[key] for key in BUNDLE_BOOT_PINS)):
            raise ValueError("the trial boot pins or offline policy differ from its release")
        if trial.firecracker_sha256 is not None and approved.get("firecracker_pvh") is not True:
            raise ValueError("the trial requires a native release with Firecracker PVH support")
        if trial.uboot is not None:
            media = approved.get("uboot_media")
            if (media is None or media["sha256"] != trial.boot["uboot_volume_sha256"]
                    or media["kernel_image_sha256"] != trial.boot["uboot_kernel_image_sha256"]):
                raise ValueError("the trial U-Boot volume or flat Image differs from its release")
        if trial.uefi is not None and approved.get("boot_media", {}).get("sha256") != trial.boot["uefi_image_sha256"]:
            raise ValueError("the trial UEFI image differs from its release")
        if trial.unleashed_sd is not None and unleashed_sd_firmware(approved) != trial.unleashed_sd:
            raise ValueError("the trial Unleashed SD image or firmware differs from its release")
        if trial.unleashed_gem_loopback and approved.get("unleashed_gem_loopback") is not True:
            raise ValueError("the trial requires a release with a measured Unleashed Ethernet loopback setting")
        if command is not None and not source["external"]:
            if trial.unleashed_input_sha256 is not None:
                if approved.get("unleashed_input") != command["input"]:
                    raise ValueError("the trial SD input differs from its approved release")
            elif not matches_wasi_input(command, packaged_wasi_command(approved, command.get("packaged_sample"))):
                raise ValueError(f"{trial.arch} release does not provide the approved sealed WASI input")
    if len(modules) != 1:
        raise ValueError("rank trials must use identical portable module bytes")
    module, = modules
    return module, checked


def admit_file(directory, selected):
    if directory is None:
        raise ValueError("executing a file experiment requires --tree-from-machine")
    base, approval = approved_tree_seed(directory, selected["tree_sha256"])
    if "backup_sha256" in selected and approval.get("backup_sha256") != selected["backup_sha256"]:
        raise ValueError("the approved rank input differs from its pinned archive")
    data = base.files.get(selected["guest_path"].encode("ascii"))
    if data is None or len(data) > MAX_WORD_INPUT_BYTES or sha256(data).hexdigest() != selected["sha256"]:
        raise ValueError(f"the approved rank input differs from its file pin or {MAX_WORD_INPUT_BYTES}-byte limit")
    return {"directory": directory, "input": selected, "bytes": len(data),
            "words": len(re.findall(rb"[\x21-\xff]+", data)), "approval": approval}


def measure(trial, bundle, module, directory, resources, boot, source, boot_paths):
    record = directory / trial.name
    sd = trial.unleashed_sd is not None
    lease_ms = 75000 if sd else 12000
    command = [sys.executable, "-B", PLATFORM / "host_bridge.py",
               "--arch", trial.arch, "--accel", trial.accel, "--standalone",
               "--bundle", bundle, "--bundle-sha256", trial.bundle_sha256,
               "--lease-ms", str(lease_ms), "--machine-dir", record]
    if trial.qualification_sha256 is not None:
        command.extend(["--qualification", boot_paths["qualification"],
                        "--qualification-sha256", trial.qualification_sha256,
                        "--qualification-publisher-key", boot_paths["qualification_publisher"],
                        "--bundle-publisher-key", boot_paths["bundle_publisher"], "--require-archive-digest"])
    if sd:
        command.append("--unleashed-sd")
    elif trial.board is not None:
        command.extend(["--board", trial.board])
    if trial.qemu_sha256 is not None:
        command.extend(["--qemu-sha256", trial.qemu_sha256])
        executable = boot_paths[f"{trial.arch}_qemu"]
        if executable is not None:
            command.extend(["--qemu-executable", executable])
    if trial.firecracker_sha256 is not None:
        command.extend(["--firecracker-executable", boot_paths["firecracker"],
                        "--firecracker-sha256", trial.firecracker_sha256])
    planned_cpu = trial.boot or {}
    if "qemu_cpu_sha256" in planned_cpu:
        command.extend(["--qemu-cpu-sha256", planned_cpu["qemu_cpu_sha256"]])
    if "rv64_vector_bits" in planned_cpu:
        command.extend(["--rv64-vector-bits", str(planned_cpu["rv64_vector_bits"])])
    if trial.opensbi_sha256 is not None:
        command.extend(["--opensbi-firmware", boot_paths["opensbi"], "--opensbi-sha256", trial.opensbi_sha256])
    if trial.uboot is not None:
        command.extend(["--uboot-firmware", boot_paths["uboot"], "--uboot-firmware-sha256", trial.boot["uboot_code_sha256"]])
    if (uefi := trial.uefi) is not None:
        command.extend(["--uefi-boot", uefi["medium"], "--uefi-code", boot_paths["uefi_code"],
                        "--uefi-vars", boot_paths["uefi_vars"], "--uefi-code-sha256", uefi["code_sha256"],
                        "--uefi-vars-sha256", uefi["variables_sha256"]])
    if (qboot := trial.qboot) is not None:
        command.extend(["--qboot-firmware", boot_paths["qboot"], "--qboot-sha256", qboot["code_sha256"]])
    if source is None:
        command.extend(["--run-goal", "local-rank", "--rank-result", "--rank-counts", *map(str, trial.counts)])
    elif "command" in source:
        spec = wasi_trial_spec(trial, source)
        command.extend(["--goal-spec", spec["spec_path"], "--goal-sha256", spec["spec_sha256"], "--wasi-result"])
        if source["external"]:
            command.extend(["--wasi-command", source["module_path"], "--module-sha256", source["module_sha256"]])
            if source["input_path"] is not None:
                option = "--wasi-files" if source["input_format"] == "newc" else "--wasi-stdin-file"
                command.extend([option, source["input_path"], "--stdin-sha256", source["command"]["input"]["sha256"]])
    else:
        selected = source["input"]
        command.extend(["--run-goal", "measure-input", "--input-metric", "words",
                        "--tree-from-machine", source["directory"], "--tree-sha256", selected["tree_sha256"],
                        "--tree-file", selected["guest_path"]])
    if resources:
        command.extend(["--systemd-resources", "--max-tasks", str(HOST_LIMITS["pids_max"]),
                        "--memory-mib", str(HOST_LIMITS["memory_bytes"] // 1024**2),
                        "--cpu-percent", str(HOST_LIMITS["cpu_percent"])])
    started = monotonic_ns()
    result = run(command, capture_output=True, timeout=lease_ms / 1000 + 4, check=False)
    elapsed = monotonic_ns() - started
    if result.returncode:
        summary = f"rank trial {trial.name} ended with status {result.returncode}"
        lines = result.stderr[-4096:].decode(errors="replace").splitlines()
        for line in reversed(lines):
            if line.startswith(("host bridge: ", "host_bridge.py: error: ")) and line.isprintable():
                raise ValueError(f"{summary}\n{line[:240]}")
        raise ValueError(summary)
    return confirm_record(trial, record, module, resources, elapsed, boot, source, result.stdout)


def confirm_record(trial, directory, module, resources, elapsed, boot, source, stdout=None):
    data = read_regular(directory / "machine.json", MAX_MACHINE_RECORD_BYTES)
    return confirm_record_bytes(trial, data, module, resources, elapsed, boot, source, stdout)


def confirm_record_bytes(trial, data, module, resources, elapsed, boot, source, stdout=None):
    receipt = decode_json(data)
    observed = confirm(trial, receipt, module, resources, elapsed, boot, source, stdout)
    return observed | {"machine_record_sha256": sha256(data).hexdigest()}


def valid_host_usage(usage):
    required = {"cpu_usec", "throttled_usec", "memory_limit_events", "oom_kills", "task_limit_events"}
    optional = {"peak_memory_bytes", "peak_tasks"}
    return (isinstance(usage, dict) and required <= usage.keys() <= required | optional
            and all(type(value) is int and value >= 0 for value in usage.values())
            and usage["cpu_usec"] > 0)


def confirm_input_approval(observed, expected):
    if observed == expected:
        return observed
    # Earlier machine records carry the approval identity and tree fields.
    legacy = {key: value for key, value in expected.items() if key not in ("source_machine_id", "backup_sha256")}
    if observed == legacy:
        return expected
    if observed.get("backup_sha256") is not None and observed | {"machine_id": expected["machine_id"]} == expected:
        return observed
    raise ValueError("the file trial's tree approval differs from the admitted input")


def confirm(trial, receipt, module, resources, elapsed, boot, source, stdout=None):
    goal = receipt["goal"]
    if source is None:
        output = public_rank_result(receipt)
        counts = goal["counts"]
        if not valid_counts(counts) or counts != list(trial.counts) or goal["read_bytes"] != goal["module_bytes"]:
            raise ValueError(f"rank trial {trial.name} differs from the admitted counts")
        workload = {"counts": counts, "score": goal["score"]}
    elif "command" in source:
        output = public_wasi_result(receipt)
        command = source["command"]
        spec = wasi_trial_spec(trial, source)
        window = trial.window
        expected = window.result_sha256 if window is not None else command.get("expected_result_sha256")
        release = receipt["release"]
        fuel, _, _ = wasi_command_options(decode_json(source["spec"]),
                                          hex_arguments=release.get("wasi_hex_arguments") == 1,
                                          fuel_limit=portable_fuel_limit(release))
        if source["external"]:
            worker = release["portable_worker"]["sha256"]
            module_bytes = goal["module_bytes"]
            approved = type(module_bytes) is int and 0 < module_bytes <= PORTABLE_MODULE_BYTES
        else:
            model = packaged_wasi_command(release, command.get("packaged_sample"))
            if model is None:
                raise ValueError(f"WASI trial {trial.name} lacks the measured command")
            worker, module_bytes = model["worker_sha256"], model["bytes"]
            approved = model["sha256"] == module and goal["module_bytes"] == module_bytes
            if trial.unleashed_input_sha256 is not None:
                approved &= (release.get("unleashed_input") == command["input"]
                             and goal.get("input_source") == "unleashed-sd"
                             and goal.get("boot_input_sha256") == trial.unleashed_input_sha256)
            else:
                approved &= matches_wasi_input(command, model) and not {"input_source", "boot_input_sha256"} & goal.keys()
        inputs = command.get("input", {})
        input_format = source["input_format"]
        if (not approved or goal["spec_sha256"] != spec["spec_sha256"] or goal.get("fuel_limit") != fuel
                or goal.get("packaged_sample") != command.get("packaged_sample")
                or goal.get("imports_sha256") != command.get("expected_imports_sha256")
                or expected is not None and goal["result_sha256"] != expected
                or goal.get("expected_result_sha256") != expected or goal["worker_sha256"] != worker
                or goal.get("input_sha256") != inputs.get("sha256")
                or goal.get("input_bytes") != inputs.get("bytes")
                or goal.get("input_format") != input_format
                or ("input_format" in goal) != (input_format is not None)
                or input_format == "newc" and release.get("portable_command_files") != 1
                or goal["read_bytes"] != module_bytes + inputs.get("bytes", 0)):
            raise ValueError(f"WASI trial {trial.name} differs from the approved command or reply")
        workload = {"goal_spec_sha256": spec["spec_sha256"], "wasi_status": goal["wasi_status"],
                    "reply_bytes": len(output)}
        if window is not None:
            if goal["wasi_status"] != 0 or len(output) != window.reply_bytes:
                raise ValueError(f"WASI trial {trial.name} did not return every approved feature score")
            workload["window"] = window.bounds
        if input_format is not None:
            workload["input_format"] = input_format
        if trial.unleashed_input_sha256 is not None:
            workload.update(unleashed_input_sha256=trial.unleashed_input_sha256, input_source="unleashed-sd")
        if command.get("require_import_inspection") is True or "inspected_imports_sha256" in goal:
            inspected = goal.get("inspected_imports_sha256")
            if (not valid_digest(inspected) or inspected != command.get("expected_imports_sha256")
                    or not supports_wasi_import_inspection(release)
                    or goal.get("inspection_reply_sha256") != sha256(bytes.fromhex(inspected)).hexdigest()):
                raise ValueError(f"WASI trial {trial.name} differs from its required import inspection")
            workload["inspected_imports_sha256"] = inspected
        if "packaged_sample" in command:
            workload["packaged_sample"] = command["packaged_sample"]
    else:
        output = b""
        selected = source["input"]
        words = source["words"]
        approval = confirm_input_approval(receipt["input_tree"], source["approval"])
        if (receipt["state"] != "finished" or receipt["exit_status"] != 0
                or receipt["transport"] != "standalone" or receipt["broker_session"] is not None
                or receipt["storage"]["state"] != "unchanged"
                or goal["definition"] != "measure-input" or goal["state"] != "completed"
                or goal["metric"] != "words" or goal["private"] is not False
                or goal["tree_sha256"] != selected["tree_sha256"] or goal["input_sha256"] != selected["sha256"]
                or receipt["input_artifact"]["guest_path"] != selected["guest_path"]
                or goal["input_bytes"] != source["bytes"] or goal["measured_words"] != words
                or goal["read_bytes"] != goal["module_bytes"] + source["bytes"]
                or goal["result_sha256"] != sha256(words.to_bytes(4, "little")).hexdigest()):
            raise ValueError(f"rank trial {trial.name} differs from the approved word measurement")
        workload = {"input": selected, "word_count": words, "input_bytes": source["bytes"],
                    "approved_machine_id": approval["machine_id"], "source_machine_id": approval["source_machine_id"]}
        if "backup_sha256" in approval:
            workload["backup_sha256"] = approval["backup_sha256"]

    if trial.boot is not None and source is not None and "input" in source:
        saved = receipt["input_tree"]
        if (saved.get("source_machine_id") != source["approval"]["source_machine_id"]
                or saved.get("backup_sha256") != source["input"]["backup_sha256"]):
            raise ValueError("measured machine receipt lacks its original archive identity")
    if boot.get("offline_goal_policy") == 1 and goal.get("egress_policy") != "offline":
        raise ValueError(f"rank trial {trial.name} lacks an offline goal confirmation")
    runtime = {name: pin for name, pin in (trial.boot or {}).items() if name in WORKER_BOOT_PINS}
    for name, pin in runtime.items():
        request = name.removesuffix("_sha256") + "_request_sha256"
        if (receipt.get(request), receipt.get(name)) != (pin, pin):
            raise ValueError(f"rank trial {trial.name} differs from the admitted {name} measurement")
    if (receipt.get("vmm") != ("firecracker" if trial.firecracker_sha256 is not None else None)
            or receipt.get(FIRECRACKER_PIN) != trial.firecracker_sha256):
        raise ValueError(f"rank trial {trial.name} differs from the admitted VMM")
    if trial.qualification_sha256 is not None:
        archive = receipt.get("qualified_archive")
        publisher = receipt["release"].get("publisher_key_sha256")
        if (archive != trial.release_archive or type(archive["bytes"]) is not int
                or receipt.get("qualification_report_sha256") != trial.qualification_sha256
                or publisher != trial.boot["release_publisher_key_sha256"]):
            raise ValueError(f"rank trial {trial.name} differs from the approved release archive")
        runtime.update(qualification_report_sha256=receipt["qualification_report_sha256"],
                       release_archive_sha256=archive["sha256"], release_archive_bytes=archive["bytes"],
                       release_publisher_key_sha256=publisher)
    cpu_pins = {name: pin for name, pin in (trial.boot or {}).items() if name in CPU_BOOT_PINS}
    if cpu_pins:
        cpu = approved_qemu_cpu(receipt.get("qemu_cpu"), trial.arch)
        cpu_pin, width = cpu_pins["qemu_cpu_sha256"], cpu_pins.get("rv64_vector_bits")
        if ((receipt.get("qemu_cpu_request_sha256"), cpu["sha256"]) != (cpu_pin, cpu_pin)
                or receipt.get("rv64_vector_bits") != width or cpu.get("rv64_vector_bits") != width
                or (width is not None and type(receipt["rv64_vector_bits"]) is not int)):
            raise ValueError(f"rank trial {trial.name} differs from the approved CPU configuration")
        runtime.update(cpu_pins)
    elif "qemu_cpu" in receipt or "rv64_vector_bits" in receipt:
        raise ValueError(f"rank trial {trial.name} recorded a CPU outside its approval")
    uefi = trial.uefi
    firmware = trial.unleashed_sd or trial.uboot or uefi or trial.qboot
    measured_firmware = firmware
    if uefi is not None:
        measured_firmware = receipt.get("firmware")
        loader = measured_firmware.get("efi_loader_sha256") if isinstance(measured_firmware, dict) else None
        if not valid_digest(loader):
            raise ValueError(f"rank trial {trial.name} lacks an EFI loader measurement")
        measured_firmware = uefi | {"efi_loader_sha256": loader}
        runtime["efi_loader_sha256"] = loader
    if (receipt.get("firmware_request"), receipt.get("firmware")) != (firmware, measured_firmware):
        raise ValueError(f"rank trial {trial.name} differs from the admitted firmware measurement")
    runtime.update({name: pin for name, pin in (trial.boot or {}).items() if name in FIRMWARE_BOOT_PINS})
    if trial.unleashed_gem_loopback:
        loopback = goal.get("gem_loopback")
        if receipt["release"].get("unleashed_gem_loopback") is not True or not valid_gem_loopback(loopback):
            raise ValueError(f"rank trial {trial.name} lacks the admitted Unleashed Ethernet loopback")
        runtime.update(unleashed_gem_loopback=True, gem_loopback=loopback)
    derived = (trial.boot or {}).get("derived_initrd_sha256")
    if receipt.get("derived_initrd_sha256") != derived:
        raise ValueError(f"trial {trial.name} used a different derived initrd")
    if (receipt["architecture"] != trial.arch or receipt["accelerator"] != trial.accel
            or receipt.get("board") != trial.board
            or receipt["release"]["manifest_sha256"] != trial.bundle_sha256
            or receipt["kernel_sha256"] != boot["kernel_sha256"]
            or receipt["initrd_sha256"] != (derived or boot["initrd_sha256"])
            or goal["module_sha256"] != module or goal["cpu_ns"] <= 0
            or stdout is not None and stdout != output):
        raise ValueError(f"rank trial {trial.name} differs from the admitted plan")
    host_usage = receipt.get("resource_usage") if resources else None
    if resources and (not valid_host_usage(host_usage) or receipt["cgroup"]["state"] != "released"):
        raise ValueError(f"rank trial {trial.name} did not finish its delegated accounting")
    if resources and receipt.get("resources") != HOST_LIMITS:
        raise ValueError(f"rank trial {trial.name} used different cgroup limits")
    lease_elapsed = receipt.get("lease_elapsed_ns")
    if lease_elapsed is not None and (type(lease_elapsed) is not int or lease_elapsed <= 0):
        raise ValueError("invalid measured machine lease duration")
    duration = {} if lease_elapsed is None else {"lease_elapsed_ns": lease_elapsed}
    policy = {"egress": "offline"} if boot.get("offline_goal_policy") == 1 else {}
    limits = {"host_limits": HOST_LIMITS} if resources else {}
    board = {} if trial.board is None else {"board": trial.board}
    derived_boot = {"derived_initrd_sha256": derived} if derived is not None else {}
    return {"name": trial.name, "architecture": trial.arch, "accelerator": trial.accel, **board, **derived_boot,
            **duration, **policy, **limits, **runtime,
            **workload, "machine_id": receipt["machine_id"],
            "bundle_sha256": trial.bundle_sha256, "kernel_sha256": receipt["kernel_sha256"],
            "initrd_sha256": boot["initrd_sha256"],
            "guest_cpu_ns": goal["cpu_ns"], "elapsed_ns": elapsed, "host_usage": host_usage,
            "result_sha256": goal["result_sha256"]}


def compare(results, source):
    groups = {}
    shared_command = (sha256(report_bytes(source["command"])).hexdigest()
                      if source and source.get("compare_input_transports") else None)
    for trial in results:
        if "counts" in trial:
            key = "counts", tuple(trial["counts"])
        elif "goal_spec_sha256" in trial:
            key = ("command_sha256", shared_command) if shared_command else ("goal_spec_sha256", trial["goal_spec_sha256"])
        else:
            key = "input_sha256", trial["input"]["sha256"]
        groups.setdefault(key, []).append(trial)
    comparisons = []
    for (field, value), trials in groups.items():
        digests = {trial["result_sha256"] for trial in trials}
        if len(digests) != 1:
            raise ValueError(f"rank result differs for admitted {field} {value}")
        if len(trials) > 1:
            comparisons.append({field: list(value) if field == "counts" else value,
                                "result_sha256": trials[0]["result_sha256"],
                                "trials": [trial["name"] for trial in trials]})
    return comparisons


def repeated_measurements(entries):
    platforms = {}
    boot_media = {}
    runtimes = {}
    for entry in entries:
        platform = (entry["architecture"], entry["accelerator"])
        if "unleashed_sd_sha256" in entry:
            medium = "unleashed-sd"
        elif "uboot_code_sha256" in entry:
            medium = "uboot-extlinux-sd" if entry.get("board") == "sifive_u" else "uboot-extlinux"
        elif FIRECRACKER_PIN in entry:
            medium = "firecracker"
        elif QBOOT_PIN in entry:
            medium = "microvm"
        else:
            medium = entry.get("uefi_medium", "direct-elf")
        pins = (WORKER_BOOT_PINS | CPU_BOOT_PINS | FIRMWARE_RUNTIME_PINS) & entry.keys()
        runtime = tuple((name, entry[name]) for name in sorted(pins))
        boot = (*platform, medium, entry.get("input_source"), "gem_loopback" in entry)
        platforms.setdefault((*boot, runtime), []).append(entry)
        boot_media.setdefault(platform, set()).add(medium)
        runtimes.setdefault(boot, set()).add(runtime)
    results = []
    for (arch, accel, medium, input_source, gem_loopback, runtime), trials in platforms.items():
        if len(trials) < 2:
            continue
        guest = [trial["guest_cpu_ns"] for trial in trials]
        lease = [trial["lease_elapsed_ns"] for trial in trials]
        host = [trial["host_usage"]["cpu_usec"] for trial in trials]
        result = {"architecture": arch, "accelerator": accel, "trials": [trial["name"] for trial in trials],
                  "guest_cpu_ns": [min(guest), max(guest)], "lease_elapsed_ns": [min(lease), max(lease)],
                  "host_cpu_usec": [min(host), max(host)]}
        if medium in ("unleashed-sd", "uboot-extlinux-sd", "microvm", "firecracker") or len(boot_media[arch, accel]) > 1:
            result["boot_medium"] = medium
        if input_source is not None:
            result["input_source"] = input_source
        if gem_loopback:
            times = [trial["gem_loopback"]["elapsed_ns"] for trial in trials]
            result["gem_loopback_ns"] = [min(times), max(times)]
        variants = runtimes[arch, accel, medium, input_source, gem_loopback]
        if len(variants) > 1:
            result["runtime_pins"] = {
                name: pin for name, pin in runtime
                if name in WORKER_BOOT_PINS | CPU_BOOT_PINS or any((name, pin) not in variant for variant in variants)
            }
        results.append(result)
    return results


def archive_trial_attempt(record, trial, state):
    machine = state.get("machine_id")
    if (state["state"] not in RETRYABLE_TRIAL_STATES or not valid_machine_id(machine)
            or state.get("transport") != "standalone" or state.get("broker_session") is not None
            or state.get("cgroup", {}).get("state") != "released"
            or state.get("architecture") != trial.arch or state.get("accelerator") != trial.accel
            or state.get("board") != trial.board
            or state.get("firecracker_request_sha256") != trial.firecracker_sha256
            or state.get("release", {}).get("manifest_sha256") != trial.bundle_sha256):
        raise ValueError(f"trial {trial.name} lacks a reconciled offline attempt to retry")
    history = record.parent / ".attempts"
    history.mkdir(mode=0o700, exist_ok=True)
    private_directory(history)
    destination = history / f"{trial.name}-{machine}"
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(record / "lease.lock", flags), "rb") as owner:
        if not stat.S_ISREG(os.fstat(owner.fileno()).st_mode):
            raise ValueError("expected a regular machine lease lock")
        flock(owner, LOCK_EX | LOCK_NB)
        if decode_json(read_regular(record / "machine.json", MAX_MACHINE_RECORD_BYTES)) != state:
            raise ValueError(f"trial {trial.name} changed during reconciliation")
        if os.path.lexists(destination):
            raise ValueError(f"an archived attempt already exists for {trial.name}")
        record.rename(destination)
        sync_directory(history)
        sync_directory(record.parent)


def complete_trial(trial, bundles, module, directory, resources, boots, source, boot_paths, retry):
    record = directory / trial.name
    if record.exists():
        state = read_status(record)
        if trial.name != retry or state["state"] == "finished":
            return confirm_record(trial, record, module, resources, None, boots[trial.arch], source)
        archive_trial_attempt(record, trial, state)
    return measure(trial, bundles[trial.arch], module, directory, resources, boots[trial.arch], source, boot_paths)


def execute(trials, bundles, module, directory, workers, resources, boots, source, boot_paths, retry):
    def launch(trial):
        return complete_trial(trial, bundles, module, directory, resources, boots, source, boot_paths, retry)

    started = monotonic_ns()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(launch, trials))
    return {"workers": workers, "elapsed_ns": monotonic_ns() - started,
            "trials": results, "comparisons": compare(results, source)}


def write_record(directory, name, data):
    output = directory / name
    with NamedTemporaryFile(dir=directory, delete=False) as pending:
        temporary = Path(pending.name)
        try:
            pending.write(data)
            pending.flush()
            os.fsync(pending.fileno())
            os.replace(temporary, output)
            sync_directory(directory)
        finally:
            temporary.unlink(missing_ok=True)


def report_bytes(report):
    return json.dumps(report, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def private_directory(directory):
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("expected a private, owner-controlled experiment directory")


def run_experiment(options, report, trials, bundles, module, boots, source):
    directory = options.output.absolute()
    if options.resume:
        private_directory(directory)
    else:
        directory.mkdir(mode=0o700)
        sync_directory(directory.parent)
    lock = directory / "experiment.lock"
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
    if not options.resume:
        flags |= os.O_CREAT | os.O_EXCL
    with os.fdopen(os.open(lock, flags, 0o600), "rb") as owner:
        if not stat.S_ISREG(os.fstat(owner.fileno()).st_mode):
            raise ValueError("expected a regular experiment lock")
        flock(owner, LOCK_EX | LOCK_NB)
        identity = {"version": 1, **report, "resources": options.resources}
        if options.resume:
            if decode_json(read_regular(directory / "plan.json", MAX_PLAN_BYTES)) != identity:
                raise ValueError("experiment plan or resource mode differs")
            if (directory / "report.json").exists():
                raise ValueError("the experiment already has a completed report")
        else:
            write_record(directory, "plan.json", json.dumps(identity, sort_keys=True).encode())
        if source is not None and "command" in source:
            if source.get("partitioned"):
                goals = {}
                for trial in trials:
                    spec = wasi_trial_spec(trial, source)
                    filename = f"wasi-goal-{trial.name}.json"
                    write_record(directory, filename, spec["spec"])
                    goals[trial.name] = spec | {"spec_path": directory / filename}
                source = source | {"trial_goals": goals}
            else:
                write_record(directory, "wasi-goal.json", source["spec"])
                source = source | {"spec_path": directory / "wasi-goal.json"}
                if any(trial.unleashed_input_sha256 is not None for trial in trials):
                    sd_spec = source["sd_goal"]
                    write_record(directory, "wasi-sd-goal.json", sd_spec["spec"])
                    source["sd_goal"] = sd_spec | {"spec_path": directory / "wasi-sd-goal.json"}
        approved = report.copy()
        boot_paths = {"opensbi": options.opensbi_firmware, "uboot": options.uboot_firmware, "qboot": options.qboot_firmware,
                      "firecracker": options.firecracker_executable,
                      "qualification": options.qualification, "qualification_publisher": options.qualification_publisher_key,
                      "bundle_publisher": options.bundle_publisher_key,
                      "uefi_code": options.uefi_code, "uefi_vars": options.uefi_vars,
                      "rv64_qemu": options.rv64_qemu_executable, "amd64_qemu": options.amd64_qemu_executable}
        report.update(execute(trials, bundles, module, directory, options.workers, options.resources,
                              boots, source, boot_paths, options.retry_trial))
        if report.get("measured_resources") is True:
            report["repeated_measurements"] = repeated_measurements(report["trials"])
        encoded = report_bytes(report)
        report_pin = sha256(encoded).hexdigest()
        verify_report(report, approved, trials, boots, source)
        write_record(directory, "report.json", encoded)
        report["report_sha256"] = report_pin


def read_pinned_report(path, expected):
    data = read_regular(path, MAX_REPORT_BYTES)
    if sha256(data).hexdigest() != expected:
        raise ValueError("rank report SHA-256 differs")
    return data


def parse_report(data):
    record = decode_json(data)
    if not isinstance(record, dict):
        raise ValueError("expected a rank report object")
    return record


def load_report(path, expected):
    return parse_report(read_pinned_report(path, expected))


def decode_shard_bytes(encoded, limit):
    if not isinstance(encoded, str) or len(encoded) > 4 * ((limit + 2) // 3):
        raise ValueError("invalid encoded rank shard evidence")
    data = b64decode(encoded, validate=True)
    if len(data) > limit or b64encode(data).decode("ascii") != encoded:
        raise ValueError("invalid encoded rank shard evidence")
    return data


def verify_shard_signature(document, signature, executor, public_key):
    if not verify_ssh(report_bytes(document), signature, executor, public_key, SHARD_SIGNATURE_NAMESPACE):
        raise ValueError("the rank shard signature differs from the executor's approved key")


def load_shard(path, expected, executor_keys):
    data = read_regular(path, MAX_SHARD_BYTES)
    if sha256(data).hexdigest() != expected:
        raise ValueError("rank shard SHA-256 differs")
    document = decode_json(data)
    fields = {"version", "report", "machine_records"}
    version = 2 if executor_keys else 1
    if executor_keys:
        fields.add("signature")
    if (not isinstance(document, dict) or set(document) != fields
            or type(document["version"]) is not int or document["version"] != version):
        raise ValueError(f"expected a version {version} rank shard package")
    encoded = document["machine_records"]
    if not isinstance(encoded, dict) or not 1 <= len(encoded) <= MAX_TRIALS:
        raise ValueError("invalid rank shard machine records")
    encoded_report = decode_shard_bytes(document["report"], MAX_REPORT_BYTES)
    report = parse_report(encoded_report)
    if executor_keys:
        shard = report.get("shard")
        executor = shard.get("executor") if isinstance(shard, dict) else None
        if not isinstance(executor, str) or executor not in executor_keys:
            raise ValueError("the signed rank shard names an unapproved executor")
        signature = decode_shard_bytes(document.pop("signature"), MAX_SIGNATURE_BYTES)
        verify_shard_signature(document, signature, executor, executor_keys[executor])
    records = {name: decode_shard_bytes(data, MAX_MACHINE_RECORD_BYTES) for name, data in encoded.items()}
    return report, sha256(encoded_report).hexdigest(), records, data


def export_shard(path, report, records, *, signer=None):
    document = {
        "version": 2 if signer else 1,
        "report": b64encode(report).decode("ascii"),
        "machine_records": {name: b64encode(data).decode("ascii") for name, data in records.items()},
    }
    if signer:
        key_path, executor, public_key = signer
        signature = sign_ssh(report_bytes(document), key_path, SHARD_SIGNATURE_NAMESPACE)
        verify_shard_signature(document, signature, executor, public_key)
        document["signature"] = b64encode(signature).decode("ascii")
    encoded = report_bytes(document)

    def confirm(existing):
        if read_regular(existing, MAX_SHARD_BYTES) != encoded:
            raise ValueError("existing file differs from the requested rank shard")

    install_verified(path, encoded, confirm, 0o600)
    return sha256(encoded).hexdigest()


def valid_file_result(receipt, selected, source):
    if receipt["input"] != selected:
        return False
    length = MAX_WORD_INPUT_BYTES
    if "approved_machine_id" in receipt:
        length = receipt.get("input_bytes")
        if (not valid_machine_id(receipt["approved_machine_id"])
                or type(length) is not int or not 0 <= length <= MAX_WORD_INPUT_BYTES):
            return False
    # Each word after the first needs a separator.
    maximum_words = (length + 1) // 2
    words = receipt["word_count"]
    if type(words) is not int or not 0 <= words <= maximum_words:
        return False
    if "source_machine_id" in receipt and not valid_machine_id(receipt["source_machine_id"]):
        return False
    backup = receipt.get("backup_sha256")
    if "backup_sha256" in receipt and (not valid_digest(backup)
                                       or not {"source_machine_id", "approved_machine_id"} <= receipt.keys()):
        return False
    if "backup_sha256" in selected and backup != selected["backup_sha256"]:
        return False
    if source is None:
        return True
    if words != source["words"] or receipt.get("input_bytes", source["bytes"]) != source["bytes"]:
        return False
    if "source_machine_id" in receipt:
        approval = source["approval"]
        return receipt["source_machine_id"] == approval["source_machine_id"] and backup == approval.get("backup_sha256")
    return True


def verify_trial_evidence(receipt, pinned_boot, approved_boot):
    host_usage = receipt.get("host_usage")
    elapsed = receipt.get("elapsed_ns")
    lease = receipt.get("lease_elapsed_ns")
    limits = receipt.get("host_limits")
    record_pin = receipt.get("machine_record_sha256")
    if pinned_boot is not None and (receipt.get("egress") != "offline" or lease is None or host_usage is None
                                    or limits != HOST_LIMITS or record_pin is None):
        raise ValueError("the pinned trial is missing measured lease, resource or policy evidence")
    if "host_limits" in receipt and (limits != HOST_LIMITS or host_usage is None):
        raise ValueError("the rank report does not match the delegated resource limits")
    if (host_usage is not None and not valid_host_usage(host_usage)
            or any(value is not None and (type(value) is not int or value <= 0) for value in (elapsed, lease))):
        raise ValueError("the rank trial has invalid resource measurements")
    if "machine_record_sha256" in receipt and not valid_digest(record_pin):
        raise ValueError("invalid machine receipt measurement")
    if pinned_boot is not None and any(receipt.get(key) != value for key, value in pinned_boot.items()):
        raise ValueError("the pinned trial boot differs from the measured report")
    if "egress" in receipt and receipt["egress"] != "offline":
        raise ValueError("rank report lacks the approved offline policy")
    initrd = receipt.get("initrd_sha256")
    if ("initrd_sha256" in receipt and not valid_digest(initrd)
            or approved_boot is not None and (receipt.get("kernel_sha256") != approved_boot["kernel_sha256"]
                                              or initrd is not None and initrd != approved_boot["initrd_sha256"])):
        raise ValueError("rank report boot inputs differ from the approved release")


def linux_boot_pin():
    identifier = read_regular(Path("/proc/sys/kernel/random/boot_id"), 37)
    if re.fullmatch(rb"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\n", identifier) is None:
        raise ValueError("expected a Linux boot identifier")
    return sha256(identifier).hexdigest()


def verify_executor_host(executor, host, approved):
    fields = {"system", "kernel_release", "architecture", "distribution"}
    distribution = {key: approved[key] for key in ("id", "version_id")}
    if "boot_id_sha256" in approved:
        fields.add("boot_id_sha256")
    if (not isinstance(host, dict) or host.keys() != fields
            or host["system"] != "Linux" or host["distribution"] != distribution
            or any(not isinstance(host[key], str) or not 1 <= len(host[key]) <= 128 or not host[key].isprintable()
                   for key in ("kernel_release", "architecture"))):
        raise ValueError(f"executor {executor} did not confirm the Linux distribution pinned in the experiment")
    if host.get("boot_id_sha256") != approved.get("boot_id_sha256"):
        raise ValueError(f"executor {executor} differs from its approved Linux boot")


def verify_report_hosts(confirmed, report):
    if not (expected := report.get("executor_hosts")):
        return
    if shard := report.get("shard"):
        executor = shard["executor"]
        verify_executor_host(executor, confirmed.get("verification_host"), expected[executor])
        return
    observed = confirmed.get("executor_verification_hosts")
    if not isinstance(observed, dict) or observed.keys() != expected.keys():
        raise ValueError("the merged experiment lacks an observation for each executor host")
    for executor, approval in expected.items():
        verify_executor_host(executor, observed[executor], approval)


def verify_report(confirmed, report, trials, boots=None, source=None):
    if ("measured_resources" in confirmed and confirmed["measured_resources"] is not True
            or confirmed.get("shard") != report.get("shard")
            or confirmed.get("coordinator_key_sha256") != report.get("coordinator_key_sha256")
            or any(confirmed.get(field) != value for field, value in report.items())):
        raise ValueError("rank report differs from the approved experiment")
    verify_report_hosts(confirmed, report)
    if "source_reports" in confirmed:
        sources = confirmed["source_reports"]
        if (not isinstance(sources, list) or not 2 <= len(sources) <= len(trials)
                or not all(valid_digest(pin) for pin in sources)
                or len(set(sources)) != len(sources) or "shard" in confirmed
                or {"workers", "elapsed_ns"} & confirmed.keys()):
            raise ValueError("invalid pinned rank shard sources")
    else:
        workers, elapsed = confirmed.get("workers"), confirmed.get("elapsed_ns")
        if type(workers) is not int or workers not in (1, 2) or type(elapsed) is not int or elapsed <= 0:
            raise ValueError("invalid rank report execution measurements")
    if "source_shards" in confirmed:
        shards = confirmed["source_shards"]
        if (report.get("measured_resources") is not True or "source_reports" not in confirmed
                or not isinstance(shards, list) or len(shards) != len(confirmed["source_reports"])
                or not all(valid_digest(pin) for pin in shards) or len(set(shards)) != len(shards)):
            raise ValueError("invalid rank shard package pins")
    merged_batch = source and source.get("partitioned") and "source_shards" in confirmed
    if merged_batch:
        batch = confirmed.get("wasi_batch_result")
        if (not isinstance(batch, dict) or not valid_digest(batch.get("sha256"))
                or batch != feature_batch_result(source, trials, batch["sha256"])):
            raise ValueError("the rank report differs from the approved combined feature result")
    elif "wasi_batch_result" in confirmed:
        raise ValueError("a combined feature result requires a merged feature plan")
    entries = confirmed["trials"]
    if not isinstance(entries, list) or len(entries) != len(trials):
        raise ValueError("rank report has missing or extra trials")
    selected = report.get("input")
    command = report.get("command")
    boots = boots or {}
    machines = set()
    for trial, receipt in zip(trials, entries, strict=True):
        if not isinstance(receipt, dict):
            raise ValueError("expected a rank trial receipt object")
        verify_trial_evidence(receipt, trial.boot, boots.get(trial.arch))
        if (FIRECRACKER_PIN in receipt) != (trial.firecracker_sha256 is not None):
            raise ValueError("the rank report contains an unplanned Firecracker measurement")
        if receipt.keys() & FIRMWARE_BOOT_PINS != (trial.boot or {}).keys() & FIRMWARE_BOOT_PINS:
            raise ValueError("the rank report contains unplanned firmware measurements")
        if receipt.keys() & ARCHIVE_BOOT_PINS != (trial.boot or {}).keys() & ARCHIVE_BOOT_PINS:
            raise ValueError("the rank report contains unplanned release archive measurements")
        sd_input = trial.unleashed_input_sha256 is not None
        if (("unleashed_input_sha256" in receipt) != sd_input
                or receipt.get("input_source") != ("unleashed-sd" if sd_input else None)):
            raise ValueError("the rank report differs from the planned input transport")
        if trial.unleashed_gem_loopback:
            if receipt.get("unleashed_gem_loopback") is not True or not valid_gem_loopback(receipt.get("gem_loopback")):
                raise ValueError("the rank report lacks the planned Unleashed Ethernet loopback")
        elif {"unleashed_gem_loopback", "gem_loopback"} & receipt.keys():
            raise ValueError("the rank report contains an unplanned Ethernet loopback")
        if (receipt.keys() & CPU_BOOT_PINS != (trial.boot or {}).keys() & CPU_BOOT_PINS
                or ("rv64_vector_bits" in receipt and type(receipt["rv64_vector_bits"]) is not int)):
            raise ValueError("the rank report contains unplanned CPU measurements")
        if trial.uefi is not None and not valid_digest(receipt.get("efi_loader_sha256")):
            raise ValueError("the UEFI trial is missing its EFI loader measurement")
        if command is not None:
            status, size = receipt["wasi_status"], receipt["reply_bytes"]
            input_format = source["input_format"]
            if command.get("require_import_inspection") is True or "inspected_imports_sha256" in receipt:
                inspected = receipt.get("inspected_imports_sha256")
                if not valid_digest(inspected) or inspected != command.get("expected_imports_sha256"):
                    raise ValueError("rank report differs from the signed WASI import inspection")
            workload_matches = (receipt["goal_spec_sha256"] == wasi_trial_spec(trial, source)["spec_sha256"]
                                and receipt.get("packaged_sample") == command.get("packaged_sample")
                                and receipt.get("input_format") == input_format
                                and ("input_format" in receipt) == (input_format is not None)
                                and type(status) is int and 0 <= status < 2**32
                                and type(size) is int and 4 <= size <= command.get("reply_bytes", 64))
            digest = command.get("expected_result_sha256", receipt["result_sha256"])
            if trial.window is not None:
                workload_matches &= (status == 0 and size == trial.window.reply_bytes
                                     and receipt.get("window") == trial.window.bounds)
                if trial.window.result_sha256 is not None:
                    digest = trial.window.result_sha256
        elif selected is None:
            value = receipt["score"]
            counts = receipt["counts"]
            workload_matches = (valid_counts(counts) and counts == list(trial.counts)
                                and type(value) is int and -(2**31) <= value < 2**31)
            digest = sha256(value.to_bytes(4, "little", signed=True)).hexdigest() if workload_matches else None
        else:
            value = receipt["word_count"]
            workload_matches = valid_file_result(receipt, selected, source)
            digest = sha256(value.to_bytes(4, "little", signed=True)).hexdigest() if workload_matches else None
        machine = receipt["machine_id"]
        if (not workload_matches or not valid_machine_id(machine) or machine in machines
                or receipt["name"] != trial.name or receipt["bundle_sha256"] != trial.bundle_sha256
                or receipt["architecture"] != trial.arch or receipt["accelerator"] != trial.accel
                or receipt.get("board") != trial.board
                or type(receipt["guest_cpu_ns"]) is not int or receipt["guest_cpu_ns"] <= 0
                or not valid_digest(receipt["kernel_sha256"])
                or not valid_digest(receipt["result_sha256"]) or receipt["result_sha256"] != digest):
            raise ValueError("rank report trial attribution differs")
        machines.add(machine)
    if confirmed["comparisons"] != compare(entries, source):
        raise ValueError("rank report comparisons differ")
    if (("repeated_measurements" in confirmed or any(trial.unleashed_gem_loopback for trial in trials))
            and (report.get("measured_resources") is not True
                 or confirmed.get("repeated_measurements") != repeated_measurements(entries))):
        raise ValueError("the repeated platform measurements differ from their trials")


def read_machine_records(directories, trials):
    if len(directories) > len(trials):
        raise ValueError("too many machine receipt directories")
    directories = [directory.absolute() for directory in directories]
    for directory in directories:
        private_directory(directory)
    records = {}
    for trial in trials:
        matches = [directory / trial.name for directory in directories if os.path.lexists(directory / trial.name)]
        if len(matches) != 1:
            raise ValueError(f"expected one local machine receipt for {trial.name}")
        directory, = matches
        private_directory(directory)
        records[trial.name] = read_regular(directory / "machine.json", MAX_MACHINE_RECORD_BYTES)
    return records


def verify_machine_records(records, trials, report, source, boots=None):
    if records.keys() != {trial.name for trial in trials}:
        raise ValueError("rank shard has missing or extra machine records")
    boots = boots or {}
    for trial, receipt in zip(trials, report["trials"], strict=True):
        boot = boots.get(trial.arch)
        if trial.boot is not None:
            boot = trial.boot | {"offline_goal_policy": 1}
        if boot is None:
            raise ValueError("verify the native release bundles before confirming their machine records")
        resources = trial.boot is not None or receipt.get("host_usage") is not None
        local = confirm_record_bytes(trial, records[trial.name], report["module_sha256"], resources,
                                     receipt.get("elapsed_ns"), boot, source)
        if local != receipt:
            raise ValueError(f"the machine receipt for {trial.name} differs from the pinned report")


def executor_names(trials):
    return sorted({trial.executor for trial in trials if trial.executor is not None})


def shard_trials(trials, index, total):
    if not 1 <= total <= len(trials) or not 0 <= index < total:
        raise ValueError("rank shard requires a zero-based index below its shard count")
    executors = executor_names(trials)
    shard = {"index": index, "total": total}
    if not executors:
        return trials[index::total], shard
    if total != len(executors):
        raise ValueError("rank shard count differs from the planned executors")
    executor = executors[index]
    return [trial for trial in trials if trial.executor == executor], shard | {"executor": executor}


def feature_batch_result(source, trials, observed_digest):
    last = trials[-1].window
    rows = last.first + last.count
    return {"sha256": source["command"].get("expected_batch_sha256", observed_digest),
            "bytes": 4 + FEATURE_SCORE_BYTES * rows, "rows": rows}


def merge_reports(inputs, report, trials, *, packaged=False, source=None, executor_keys=None):
    total = len(inputs)
    if not 2 <= total <= len(trials):
        raise ValueError("merge requires one report per shard")
    pinned = {}
    packages = {}
    observed_hosts = {}
    seen_machines = set()
    merged = {}
    wasi_reply = None
    window_replies = {}
    partitioned = source is not None and source.get("partitioned")
    if partitioned and not packaged:
        raise ValueError("feature windows require signed shard packages")
    window_starts = {trial.name: trial.window.first for trial in trials} if partitioned else {}
    for path, pin in inputs:
        if packaged:
            record, digest, records, encoded = load_shard(Path(path), pin, executor_keys)
        else:
            record, digest = load_report(Path(path), pin), pin
        shard = record.get("shard")
        if (not isinstance(shard, dict) or type(shard.get("index")) is not int or type(shard.get("total")) is not int
                or shard["total"] != total):
            raise ValueError("rank report shard count differs")
        index = shard["index"]
        subset, expected_shard = shard_trials(trials, index, total)
        if index in pinned:
            raise ValueError("duplicate rank report shard")
        verify_report(record, report | {"shard": expected_shard}, subset, source=source)
        if "executor_hosts" in report:
            observed_hosts[expected_shard["executor"]] = record["verification_host"]
        if packaged:
            verify_machine_records(records, subset, record, source)
            packages[index] = (pin, encoded)
            if source is not None and "command" in source:
                # Each receipt already confirmed its result shape and any approved digest.
                for name, raw in records.items():
                    reply = public_wasi_result(decode_json(raw))
                    if partitioned:
                        first = window_starts[name]
                        scores = reply[4:]
                        if window_replies.setdefault(first, scores) != scores:
                            raise ValueError(f"signed feature replies differ for the window starting at row {first}")
                        continue
                    if wasi_reply is not None and reply != wasi_reply:
                        raise ValueError("signed WASI trials returned different reply bytes")
                    wasi_reply = reply
        pinned[index] = digest
        for result in record["trials"]:
            machine = result["machine_id"]
            if machine in seen_machines:
                raise ValueError("a machine receipt occurs in more than one shard")
            seen_machines.add(machine)
            merged[result["name"]] = result
    entries = [merged[trial.name] for trial in trials]
    result = report | {"source_reports": [pinned[i] for i in range(total)],
                       "trials": entries, "comparisons": compare(entries, source)}
    if partitioned:
        wasi_reply = bytes(4) + b"".join(window_replies[first] for first in sorted(window_replies))
        digest = sha256(wasi_reply).hexdigest()
        batch = feature_batch_result(source, trials, digest)
        if len(wasi_reply) != batch["bytes"] or digest != batch["sha256"]:
            raise ValueError("the ordered feature replies differ from the approved batch digest")
        result["wasi_batch_result"] = batch
    retained = [packages[i] for i in range(total)] if packaged else []
    if retained:
        result["source_shards"] = [pin for pin, _ in retained]
    if observed_hosts:
        result["executor_verification_hosts"] = observed_hosts
    if report.get("measured_resources") is True:
        result["repeated_measurements"] = repeated_measurements(entries)
    verify_report(result, report, trials, source=source)
    return result, [data for _, data in retained], wasi_reply


def planned_report(plan_sha256, trials, selected, measured, executor_keys, command, coordinator, *, executor_hosts):
    report = {"plan_sha256": plan_sha256}
    if coordinator is not None:
        report["coordinator_key_sha256"] = coordinator
    executors = executor_names(trials)
    if executors:
        report["executors"] = executors
    if executor_keys:
        report["signed_shards"] = True
    if executor_hosts:
        report["executor_hosts"] = executor_hosts
    if measured:
        report["measured_resources"] = True
    if selected is not None:
        report["input"] = selected
    if command is not None:
        report["command"] = command["command"]
        if command["external"]:
            report["external_wasi_command"] = True
        if command["agreement"]:
            report["wasi_result_policy"] = "agree"
        if command.get("partitioned"):
            report["wasi_result_policy"] = "partition-agreement" if command["replicated"] else "partition"
    return report


def verify_retained_packages(path, encoded, confirmed, report, trials, source, executor_keys):
    pins = confirmed.get("source_shards")
    if pins is None:
        raise ValueError("the rank report lacks retained shard package pins")
    inputs = [(path.parent / f"shard-{index}.json", pin) for index, pin in enumerate(pins)]
    rebuilt, _, reply = merge_reports(inputs, report, trials, packaged=True, source=source,
                                      executor_keys=executor_keys)
    if report_bytes(rebuilt) != encoded:
        raise ValueError("the retained shard packages do not reconstruct the merged report")
    return reply


def approved_upstream_reply(paths, command):
    upstream = command["upstream"]
    plan_path, report_path, key_path = paths
    plan = read_regular(plan_path, MAX_PLAN_BYTES)
    if sha256(plan).hexdigest() != upstream["plan_sha256"]:
        raise ValueError("the upstream WASI plan differs from its approval")
    coordinator = confirm_coordinator(plan_path, plan, key_path)
    if coordinator != upstream["coordinator_key_sha256"]:
        raise ValueError("the upstream WASI coordinator differs from its approval")
    plan_pin, trials, module_pin, selected, measured, keys, producer, executor_hosts = parse_plan(plan)
    if producer is None or not keys:
        raise ValueError("upstream input requires a signed WASI experiment")
    identity = planned_report(plan_pin, trials, selected, measured, keys, producer, coordinator,
                              executor_hosts=executor_hosts)
    identity["module_sha256"] = module_pin
    encoded = read_pinned_report(report_path, upstream["report_sha256"])
    confirmed = parse_report(encoded)
    verify_report(confirmed, identity, trials, source=producer)
    reply = verify_retained_packages(report_path, encoded, confirmed, identity, trials, producer, keys)
    expected = command["input"]
    if reply is None or len(reply) != expected["bytes"] or sha256(reply).hexdigest() != expected["sha256"]:
        raise ValueError("the verified upstream WASI reply differs from the approved input")
    return reply


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("--coordinator-key", type=Path, help="verify the adjacent plan signature against this public key")
    parser.add_argument("--rv64-qemu-executable", type=Path, help="supply the pinned QEMU binary for selected RV64 trials")
    parser.add_argument("--amd64-qemu-executable", type=Path, help="supply the pinned QEMU binary for selected AMD64 trials")
    parser.add_argument("--firecracker-executable", type=Path, help="supply the pinned executable for selected Firecracker trials")
    parser.add_argument("--opensbi-firmware", type=Path, help="supply the pinned firmware for selected RV64 trials")
    parser.add_argument("--uboot-firmware", type=Path, help="supply the pinned U-Boot ELF for selected RV64 trials")
    parser.add_argument("--qboot-firmware", type=Path, help="supply the pinned qboot ROM for selected microvm trials")
    parser.add_argument("--uefi-code", type=Path, help="supply the pinned OVMF code for selected AMD64 trials")
    parser.add_argument("--uefi-vars", type=Path, help="supply the pinned initial OVMF variables for selected AMD64 trials")
    parser.add_argument("--rv64-bundle", type=Path)
    parser.add_argument("--amd64-bundle", type=Path)
    parser.add_argument("--qualification", type=Path, help="supply the signed deployment report for qualified archive execution")
    parser.add_argument("--qualification-publisher-key", type=Path, help="trusted Ed25519 public key for the deployment report")
    parser.add_argument("--bundle-publisher-key", type=Path, help="trusted Ed25519 public key for the qualified release archives")
    parser.add_argument("--output", type=Path, help="execute into a new private experiment directory")
    parser.add_argument("--tree-from-machine", type=Path, help="use a re-approved native tree in a file experiment")
    parser.add_argument("--wasi-command", type=Path, help="supply the pinned command for an external WASI plan")
    external_input = parser.add_mutually_exclusive_group()
    external_input.add_argument("--wasi-stdin-file", type=Path, help="supply independently approved stdin for an external WASI plan")
    external_input.add_argument("--wasi-files", type=Path, help="supply independently approved newc files for an external WASI plan")
    parser.add_argument("--wasi-input-approval", type=Path, nargs=3, metavar=("PLAN", "REPORT", "KEY"),
                        help="verify the upstream plan, merged report and coordinator key for a chained plan")
    parser.add_argument("--workers", type=int, choices=(1, 2), default=1)
    parser.add_argument("--resources", action="store_true", help="measure each delegated machine cgroup")
    parser.add_argument("--resume", action="store_true", help="reuse confirmed runs in the exact incomplete experiment")
    parser.add_argument("--retry-trial", help="retry a named offline WASI trial from a reconciled failed lease")
    parser.add_argument("--verify-report", type=Path, help="verify a saved result against the approved plan")
    parser.add_argument("--report-sha256")
    parser.add_argument("--verify-records", type=Path, action="append",
                        help="verify the measured machine receipts from this local run directory")
    parser.add_argument("--verify-packages", action="store_true",
                        help="recheck the shard packages retained beside the merged report")
    parser.add_argument("--export-wasi-result", type=Path,
                        help="export the exact WASI status and stdout from verified signed packages")
    partition = parser.add_mutually_exclusive_group()
    partition.add_argument("--shard", nargs=2, type=int, metavar=("INDEX", "TOTAL"),
                           help="run one deterministic zero-based partition of the plan")
    partition.add_argument("--executor", help="select the trials assigned to this executor by the plan")
    parser.add_argument("--export-shard", type=Path, help="export a verified shard and its machine records")
    parser.add_argument("--signing-key", type=Path, help="sign a shard with an executor key enrolled in the plan")
    merge = parser.add_mutually_exclusive_group()
    merge.add_argument("--merge-report", action="append", nargs=2, metavar=("FILE", "SHA256"),
                       help="verify and merge one report per planned shard")
    merge.add_argument("--merge-shard", action="append", nargs=2, metavar=("FILE", "SHA256"),
                       help="verify and merge one transportable package per planned shard")
    parser.add_argument("--merge-output", type=Path, help="retain the merged receipt in a new private directory")
    options = parser.parse_args()
    executables = {"rv64": options.rv64_qemu_executable, "amd64": options.amd64_qemu_executable}
    if any(executables.values()) and options.output is None:
        parser.error("QEMU executable paths apply to local trial execution")
    if options.firecracker_executable is not None and options.output is None:
        parser.error("--firecracker-executable applies to local trial execution")
    if options.opensbi_firmware is not None and options.output is None:
        parser.error("--opensbi-firmware applies to local trial execution")
    if options.uboot_firmware is not None and options.output is None:
        parser.error("--uboot-firmware applies to local trial execution")
    if options.qboot_firmware is not None and options.output is None:
        parser.error("--qboot-firmware applies to local trial execution")
    if bool(options.uefi_code) != bool(options.uefi_vars) or options.uefi_code is not None and options.output is None:
        parser.error("--uefi-code and --uefi-vars are used together for local trial execution")
    if options.resume and options.output is None:
        parser.error("--resume requires the existing --output directory")
    if options.retry_trial is not None and not options.resume:
        parser.error("--retry-trial requires --resume")
    if bool(options.verify_report) != bool(options.report_sha256) or options.verify_report and options.output:
        parser.error("verify a saved report with its SHA-256 and without --output")
    if options.verify_records and options.verify_report is None:
        parser.error("--verify-records requires a pinned report")
    if options.verify_packages and options.verify_report is None:
        parser.error("--verify-packages requires a pinned merged report")
    if options.export_wasi_result and (not options.verify_packages or not options.coordinator_key):
        parser.error("--export-wasi-result requires --verify-packages and --coordinator-key")
    if options.export_shard and (not options.verify_records or (options.shard is None and not options.executor)):
        parser.error("--export-shard requires a verified partition of a multi-shard plan")
    if options.signing_key and not options.export_shard:
        parser.error("--signing-key requires --export-shard")
    merge_inputs = options.merge_report or options.merge_shard
    if options.merge_output and not merge_inputs:
        parser.error("--merge-output requires --merge-report or --merge-shard")
    if merge_inputs and (options.output or options.verify_report or options.shard or options.executor):
        parser.error("merge reports independently of local execution")
    bundles = {name: path.resolve() for name, path in (
        ("rv64", options.rv64_bundle), ("amd64", options.amd64_bundle),
    ) if path is not None}
    input_directory = None
    archive_sources = ExitStack()
    try:
        plan_bytes = read_regular(options.plan, MAX_PLAN_BYTES)
        coordinator = (confirm_coordinator(options.plan, plan_bytes, options.coordinator_key)
                       if options.coordinator_key else None)
        plan_sha256, trials, declared, selected, measured, executor_keys, command, executor_hosts = parse_plan(plan_bytes)
        if any(trial.firecracker_sha256 is not None for trial in trials) and coordinator is None:
            raise ValueError("a Firecracker trial requires its approved coordinator key")
        qualified = trials[0].qualification_sha256 is not None
        if qualified and coordinator is None:
            raise ValueError("qualified archive trials require their approved coordinator key")
        if coordinator is None and any("boot_id_sha256" in host for host in executor_hosts.values()):
            raise ValueError("Linux boot pins require their approved coordinator key")
        release_options = (options.qualification, options.qualification_publisher_key, options.bundle_publisher_key)
        if options.output is not None and qualified:
            if not all(release_options):
                raise ValueError("qualified archive execution requires its report and both publisher keys")
        elif any(release_options):
            raise ValueError("qualification options apply to local execution of qualified archives")
        if options.export_wasi_result and (command is None or not executor_keys):
            raise ValueError("exporting a WASI reply requires a WASI plan with signed shards")
        if executor_keys and options.merge_report:
            raise ValueError("a signed plan requires one signed package from each executor")
        if options.export_shard and bool(options.signing_key) != bool(executor_keys):
            raise ValueError("use --signing-key for shard exports from a signed plan")
        if measured:
            options.resources = True
        elif options.verify_packages or options.merge_shard or options.export_shard:
            raise ValueError("shard packages require a measured plan")
        if (options.verify_records or options.merge_shard or options.verify_packages) and selected is not None and options.tree_from_machine is None:
            raise ValueError("verify file trial records with the approved input")
        if selected is None and options.tree_from_machine is not None:
            raise ValueError("--tree-from-machine requires a file experiment plan")
        chained = command is not None and "upstream" in command["command"]
        if chained and coordinator is None:
            raise ValueError("a chained WASI plan requires its approved coordinator key")
        if command is not None and command["agreement"] and coordinator is None:
            raise ValueError("WASI result agreement requires its approved coordinator key")
        if command is not None and command.get("partitioned") and coordinator is None:
            raise ValueError("a feature batch requires its approved coordinator key")
        input_path = options.wasi_files or options.wasi_stdin_file
        if chained and input_path is not None:
            raise ValueError("chained WASI stdin comes from the approved upstream report")
        if (chained and (options.output or options.verify_records or options.merge_shard or options.verify_packages)
                and options.wasi_input_approval is None):
            raise ValueError("supply --wasi-input-approval for the chained WASI plan")
        upstream_reply = None
        if options.wasi_input_approval is not None:
            if not chained:
                raise ValueError("--wasi-input-approval requires a chained WASI plan")
            upstream_reply = approved_upstream_reply(options.wasi_input_approval, command["command"])
        source = command
        if selected is not None and (options.output or options.tree_from_machine):
            source = admit_file(options.tree_from_machine, selected)
        if command is not None and command["external"]:
            command["module_sha256"] = declared
            if options.output is not None:
                if options.wasi_command is None:
                    raise ValueError("supply --wasi-command for the external WASI plan")
                if input_path is not None and (options.wasi_files is not None) != (command["input_format"] == "newc"):
                    raise ValueError("the WASI input option differs from the signed plan format")
                if upstream_reply is not None:
                    input_directory = TemporaryDirectory(prefix="clv-wasi-input-")
                    directory = Path(input_directory.name)
                    write_record(directory, "reply.bin", upstream_reply)
                    input_path = directory / "reply.bin"
                if bool(input_path) != ("input" in command["command"]):
                    raise ValueError("supply the input specified by the external WASI plan")
                command.update(module_path=options.wasi_command.resolve(),
                               input_path=input_path.resolve() if input_path is not None else None)
        if (options.wasi_command is not None or input_path is not None) and (
                command is None or not command["external"] or options.output is None):
            raise ValueError("external WASI files apply to local execution of an external WASI plan")
        report = planned_report(plan_sha256, trials, selected, measured, executor_keys, command, coordinator,
                                executor_hosts=executor_hosts)
        executors = report.get("executors", [])
        if merge_inputs:
            if declared is None:
                raise ValueError("merging shards requires the approved plan module SHA-256")
            report["module_sha256"] = declared
            merged, retained, _ = merge_reports(merge_inputs, report, trials, packaged=bool(options.merge_shard),
                                               source=source, executor_keys=executor_keys)
            if options.merge_output:
                directory = options.merge_output.absolute()
                directory.mkdir(mode=0o700)
                sync_directory(directory.parent)
                for index, package in enumerate(retained):
                    write_record(directory, f"shard-{index}.json", package)
                encoded = report_bytes(merged)
                write_record(directory, "report.json", encoded)
                merged["report_sha256"] = sha256(encoded).hexdigest()
            print(json.dumps(merged, sort_keys=True))
            return
        selected_shard = options.shard
        if options.executor is not None:
            if options.executor not in executors:
                raise ValueError("the executor is absent from the approved plan")
            selected_shard = (executors.index(options.executor), len(executors))
        elif executors and (options.shard or options.output):
            raise ValueError("a worker-assigned plan selects trials by --executor")
        if selected_shard is not None:
            if declared is None:
                raise ValueError("a distributed shard requires an explicit plan module SHA-256")
            trials, report["shard"] = shard_trials(trials, *selected_shard)
            if options.export_shard and report["shard"]["total"] < 2:
                raise ValueError("--export-shard requires a partition of a multi-shard plan")
        if options.retry_trial is not None and (command is None or options.retry_trial not in {trial.name for trial in trials}):
            raise ValueError("--retry-trial requires one WASI trial assigned to this executor")
        if options.output is not None:
            for arch, executable in executables.items():
                if executable is not None:
                    selected_platform = [trial for trial in trials if trial.arch == arch and trial.firecracker_sha256 is None]
                    if not selected_platform or any(trial.qemu_sha256 is None for trial in selected_platform):
                        raise ValueError(f"--{arch}-qemu-executable requires a QEMU pin for each selected {arch} trial")
            firecracker = next((trial.firecracker_sha256 for trial in trials if trial.firecracker_sha256 is not None), None)
            if bool(firecracker) != bool(options.firecracker_executable):
                raise ValueError("--firecracker-executable is used exactly when selected trials pin Firecracker")
            if firecracker is not None:
                options.firecracker_executable = options.firecracker_executable.resolve()
                if sha256(read_regular(options.firecracker_executable, MAX_FIRECRACKER_BYTES)).hexdigest() != firecracker:
                    raise ValueError("the Firecracker executable differs from the signed trial plan")
            if executor_hosts:
                host = verification_host()
                approval = executor_hosts[options.executor]
                if "boot_id_sha256" in approval:
                    host["boot_id_sha256"] = linux_boot_pin()
                verify_executor_host(options.executor, host, approval)
                report["verification_host"] = host
            pinned_opensbi = any(trial.opensbi_sha256 is not None for trial in trials)
            if pinned_opensbi != bool(options.opensbi_firmware):
                raise ValueError("--opensbi-firmware is used exactly when selected RV64 trials have an OpenSBI pin")
            uboot = next((trial.uboot for trial in trials if trial.uboot is not None), None)
            if bool(uboot) != bool(options.uboot_firmware):
                raise ValueError("--uboot-firmware is used exactly when selected RV64 trials have U-Boot pins")
            if uboot is not None:
                options.uboot_firmware = options.uboot_firmware.resolve()
                contents = read_regular(options.uboot_firmware, 8 * 1024 * 1024)
                if sha256(contents).hexdigest() != uboot["code_sha256"]:
                    raise ValueError("the U-Boot firmware differs from the signed trial plan")
            qboot = next((trial.qboot for trial in trials if trial.qboot is not None), None)
            if bool(qboot) != bool(options.qboot_firmware):
                raise ValueError("--qboot-firmware is used exactly when selected trials pin a qboot ROM")
            if qboot is not None:
                options.qboot_firmware = options.qboot_firmware.resolve()
                if sha256(read_regular(options.qboot_firmware, MAX_QBOOT_BYTES)).hexdigest() != qboot["code_sha256"]:
                    raise ValueError("the qboot ROM differs from the signed trial plan")
            uefi = next((trial.uefi for trial in trials if trial.uefi is not None), None)
            if bool(uefi) != bool(options.uefi_code):
                raise ValueError("--uefi-code and --uefi-vars are used exactly when selected AMD64 trials have UEFI pins")
            if uefi is not None:
                options.uefi_code = options.uefi_code.resolve()
                options.uefi_vars = options.uefi_vars.resolve()
                for path, key in [(options.uefi_code, "code_sha256"), (options.uefi_vars, "variables_sha256")]:
                    if sha256(read_regular(path, 8 * 1024 * 1024)).hexdigest() != uefi[key]:
                        raise ValueError(f"the OVMF {key} differs from the signed trial plan")
        boots = {}
        launch_bundles = bundles
        publisher = None
        if options.output is not None and qualified:
            bundles, launch_bundles, publisher = stage_release_archives(trials, bundles, options, archive_sources)
        if options.verify_report is not None and declared is not None and not bundles:
            module = declared
        else:
            module, boots = approve(trials, bundles, command, publisher_key=publisher)
        if declared is not None and declared != module:
            raise ValueError("native release module SHA-256 differs from the rank plan")
        report["module_sha256"] = module
        if options.verify_report is not None:
            encoded = read_pinned_report(options.verify_report, options.report_sha256)
            confirmed = parse_report(encoded)
            verify_report(confirmed, report, trials, boots, source)
            reply = None
            if options.verify_packages:
                reply = verify_retained_packages(options.verify_report, encoded, confirmed, report, trials,
                                                 source, executor_keys)
            report = confirmed | {"report_sha256": options.report_sha256}
            if options.verify_records:
                records = read_machine_records(options.verify_records, trials)
                verify_machine_records(records, trials, report, source, boots)
                if options.export_shard:
                    signer = None
                    if executor_keys:
                        signer = options.signing_key.absolute(), options.executor, executor_keys[options.executor]
                    report["shard_sha256"] = export_shard(options.export_shard.absolute(), encoded, records, signer=signer)
            if options.export_wasi_result:
                if reply is None:
                    raise ValueError("the verified report lacks a WASI reply")
                report["wasi_result"] = export_wasi_result(options.export_wasi_result.absolute(), reply)
        elif options.output is None:
            report["trials"] = [trial.name for trial in trials]
        else:
            run_experiment(options, report, trials, launch_bundles, module, boots, source)
        print(json.dumps(report, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, RecursionError, TimeoutExpired) as error:
        parser.error(str(error))
    finally:
        archive_sources.close()
        if input_directory is not None:
            input_directory.cleanup()


if __name__ == "__main__":
    main()
