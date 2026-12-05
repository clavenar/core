"""Resolve native boot inputs from a release checksum manifest."""

from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import file_digest, sha256
import os
from pathlib import Path
import re
import stat
from struct import pack
from tempfile import TemporaryDirectory

from bundle_archive import unpack_release_archive
from host_json import decode_json, measured_digest, qualification_bytes, report_value
from machine_artifact import EMPTY_EXTENDED_TREE, TREE_FILE_MAX_BYTES
from machine_checkpoint import EMPTY_CHECKPOINT
from qemu_artifacts import newc_archive
from qemu_native import NETWORK_PEERS, TARGETS, UNLEASHED_SD_TCG_THREAD
from ssh_signatures import MAX_SIGNATURE_BYTES, parse_public_key, verify as verify_ssh
from uboot_media import SD_INPUT_MAX_BYTES, gem_boot_options, verify_payloads as verify_uboot_payloads, verify_sd_input
from unleashed_sd import (
    FIT_MAX_BYTES, SD_FORMAT, SD_IMAGE, SD_SPL, SPL_MAX_BYTES, valid_tree_receipt,
    verify_image as verify_unleashed_sd,
)

RELEASE_SIGNATURE = "SHA256SUMS.sig"
RELEASE_SIGNATURE_NAMESPACE = "native-release-v1@clavenar.com"
RELEASE_SIGNER = "clavenar-native-release"
PORTABLE_MODULE_BYTES = 16384
PORTABLE_STDIN_BYTES = 8192
PORTABLE_DEFAULT_FUEL = 1024
PORTABLE_MAX_FUEL = 16383
WASM_LAUNCH_LIMIT_FIELDS = ("module_bytes", "stdin_bytes", "default_fuel", "max_fuel")
LINEAR_SCORE_INPUT = "linear_score.bin"
PORTABLE_SCORE_INPUTS = {
    "linear_score": LINEAR_SCORE_INPUT,
    "float_score": "float_score.bin",
    "simd_score": "simd_score.bin",
    "network_score": "network_score.bin",
}
APPROVED_WASI_COMMAND = "approved-command"
APPROVED_WASI_INPUT = "approved-input.bin"
PORTABLE_WORKER_ELF = "portable-worker.elf"
NATIVE_ABI_PROBE_ELF = "abi-probe.elf"
NATIVE_READ_GRANT_ELF = "read-grant.elf"
PUBLICATION_PROGRAMS = {"stage_rename": "stage-rename.elf", "review_publication": "review-publication.elf"}
NATIVE_SDK_ARCHIVE = "native-sdk.tar"
NATIVE_SDK_MAX_BYTES = 2 * 1024 * 1024
NATIVE_RELEASE_MAX_FILE_BYTES = 64 * 1024 * 1024
RV64_BOOT_VOLUME = "clavenar-riscv64-uboot.img"
HOSTED_RETRY_EXPECTED_REPLY = pack("<Iiii", 0, 163, -5, 111)
HOSTED_SUPERVISOR_CPU_MS = 200
HOSTED_CHILD_MEMORY_MIB = 64
HOSTED_SUPERVISOR_DEADLINE_MS = 6000
HOSTED_CHILD_CPU_MS = 100


@dataclass(frozen=True)
class BootBundle:
    """Boot paths and digests derived from the verified release metadata."""

    directory: Path
    arch: str
    kernel: Path
    kernel_sha256: str
    initrd: Path
    initrd_sha256: str
    identity: dict
    metadata: dict


def read_limited(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError(f"{path.name} must be a regular file")
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path.name} exceeds its release format limit")
    return data


def verified_network_profile(metadata, kernel_name):
    profile = metadata.get("network_profile")
    if profile is None and not kernel_name.endswith("-tls.elf"):
        return None
    if (not kernel_name.endswith("-tls.elf") or metadata.get("kernel_features") != ["tls-probe"]
            or not isinstance(profile, dict) or set(profile) != {"profile_sha256", "trust_anchor_sha256"}):
        raise ValueError("inconsistent native TLS build metadata")
    anchors = profile["trust_anchor_sha256"]
    if not isinstance(anchors, dict) or "https" not in anchors or anchors.keys() - NETWORK_PEERS.values():
        raise ValueError("native TLS bundle is missing its configured trust anchors")
    for value in (profile["profile_sha256"], *anchors.values()):
        if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value):
            raise ValueError("invalid native TLS profile measurement")
    return profile


def load_publisher_key(path):
    key = parse_public_key(read_limited(path, 1024))
    if key is None:
        raise ValueError("the publisher key must be one OpenSSH Ed25519 public key")
    return key


def release_measurements(directory, expected=None, *, publisher_key=None):
    raw = read_limited(directory / "SHA256SUMS", 16384)
    manifest = sha256(raw).hexdigest()
    if expected is not None and manifest != expected:
        raise ValueError("release checksum manifest SHA-256 mismatch")
    if publisher_key is not None:
        signature = read_limited(directory / RELEASE_SIGNATURE, MAX_SIGNATURE_BYTES)
        if not verify_ssh(raw, signature, RELEASE_SIGNER, publisher_key, RELEASE_SIGNATURE_NAMESPACE):
            raise ValueError("the release signature differs from the approved publisher key")
    sums = {}
    for line in raw.splitlines():
        match = re.fullmatch(rb"([0-9a-f]{64})  ([A-Za-z0-9_.-]+)", line)
        if not match:
            raise ValueError("invalid release checksum entry")
        name = match[2].decode("ascii")
        if name in sums or name in (".", "..", "SHA256SUMS"):
            raise ValueError("ambiguous release checksum entry")
        sums[name] = match[1].decode("ascii")
    return manifest, sums


@contextmanager
def native_bundle_directory(path, *, expected=None):
    if path.is_dir():
        yield path
        return
    with TemporaryDirectory(prefix="clv-native-archive-") as temporary:
        directory = unpack_release_archive(path, Path(temporary), maximum_file_bytes=NATIVE_RELEASE_MAX_FILE_BYTES,
                                           flat=True)
        _, sums = release_measurements(directory, expected)
        admitted = sums.keys() | {"SHA256SUMS"}
        if (directory / RELEASE_SIGNATURE).is_file():
            admitted.add(RELEASE_SIGNATURE)
        if {entry.name for entry in directory.iterdir()} != admitted:
            raise ValueError("the archive contents differ from the signed native bundle")
        yield directory


def verify_release_files(directory, expected=None, *, publisher_key=None):
    manifest, sums = release_measurements(directory, expected, publisher_key=publisher_key)
    for name, pin in sums.items():
        path = directory / name
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > NATIVE_RELEASE_MAX_FILE_BYTES:
                raise ValueError(f"{name} must be a bounded regular release file")
            if file_digest(source, "sha256").hexdigest() != pin:
                raise ValueError(f"release SHA-256 differs for {name}")
    return manifest, sums


def read_build_metadata(directory, expected_sha256):
    raw = read_limited(directory / "build.json", 65536)
    if sha256(raw).hexdigest() != expected_sha256:
        raise ValueError("release metadata SHA-256 mismatch")
    metadata = decode_json(raw)
    if not isinstance(metadata, dict):
        raise ValueError("invalid release metadata")
    return metadata


AMD64_UEFI_IMAGE = "clavenar-amd64-uefi.iso"


def boot_media_metadata(arch, metadata, sums):
    media = metadata.get("boot_media")
    digest = sums.get(AMD64_UEFI_IMAGE)
    if "boot_media" not in metadata and digest is None:
        return None
    if (arch != "amd64" or digest is None
            or media != {"file": AMD64_UEFI_IMAGE, "firmware": "uefi", "sha256": digest}):
        raise ValueError("the UEFI image differs from its measured release metadata")
    rebuilt = metadata.get("boot_media_rebuild_verified", False)
    if type(rebuilt) is not bool:
        raise ValueError("invalid UEFI media rebuild verification receipt")
    return media | {"rebuild_verified": rebuilt}


def portable_module_limit(metadata):
    limit = metadata.get("portable_module_max_bytes", 512)
    if type(limit) is not int or limit not in (512, 1024, 2048, 4096, 8192, PORTABLE_MODULE_BYTES):
        raise ValueError("unrecognized portable module size limit")
    return limit


def portable_stdin_limit(metadata):
    limit = metadata.get("portable_stdin_max_bytes", 64)
    if type(limit) is not int or limit not in (64, 256, 512, 1024, 2048, 4096, PORTABLE_STDIN_BYTES):
        raise ValueError("unrecognized portable stdin size limit")
    return limit


def portable_fuel_limit(metadata):
    limit = metadata.get("portable_fuel_max_steps", PORTABLE_DEFAULT_FUEL)
    if type(limit) is not int or limit not in (PORTABLE_DEFAULT_FUEL, 2047, 8191, PORTABLE_MAX_FUEL):
        raise ValueError("unrecognized portable fuel limit")
    return limit


def portable_launch_limits(metadata):
    return {"module_bytes": portable_module_limit(metadata), "stdin_bytes": portable_stdin_limit(metadata),
            "default_fuel": PORTABLE_DEFAULT_FUEL, "max_fuel": portable_fuel_limit(metadata)}


def verify_wasm_launch_limits(limits):
    if (not isinstance(limits, dict) or set(limits) != set(WASM_LAUNCH_LIMIT_FIELDS)
            or any(type(value) is not int or value <= 0 for value in limits.values())
            or limits["default_fuel"] > limits["max_fuel"]):
        raise ValueError("invalid Wasm launch limits")
    return limits


WASI_IMPORT_DIGEST_PROBE_SHA256 = sha256(b'["fd_read","fd_write","proc_exit","proc_exit"]\n').hexdigest()


def verify_wasi_command_imports(imports, *, declarations=False):
    if (not isinstance(imports, list) or len(imports) > 64 or not declarations and not imports
            or any(not isinstance(name, str) or re.fullmatch(r"[a-z][a-z0-9_]{0,62}", name) is None
                   for name in imports)
            or imports != sorted(imports if declarations else set(imports))):
        raise ValueError("invalid WASI command import inventory")
    return imports


GOAL_CREATE_SUPPORT_FIELDS = ("layout_bitmap", "egress_bitmap", "maximum_request_bytes")


def verify_goal_create_support(support):
    if (not isinstance(support, dict) or set(support) != set(GOAL_CREATE_SUPPORT_FIELDS)
            or any(type(value) is not int or not 0 < value < 1 << 64 for value in support.values())
            or support["maximum_request_bytes"] < 88 or support["maximum_request_bytes"] % 8):
        raise ValueError("invalid native goal creation support measurement")
    return support


def supports_model_token_ceiling(release):
    return bool(release.get("goal_create_support", {}).get("layout_bitmap", 0) & (1 << 11))


def supports_goal_egress(release, bit):
    support = release.get("goal_create_support")
    bitmap = support.get("egress_bitmap") if isinstance(support, dict) else None
    return type(bitmap) is int and bool(bitmap & (1 << bit))


def supports_confidential_goals(release):
    return supports_goal_egress(release, 3)


def supports_secret_goals(release):
    return supports_goal_egress(release, 4)


def supports_internal_goals(release):
    return supports_goal_egress(release, 5)


def hosted_workspace_sample():
    files = [(b"left.txt", b"Approved "), (b"nested/right.txt", b"workspace\n")]
    candidate = newc_archive(files)
    source_files = [(b"left.txt", candidate), (b"nested/right.txt", b"")]
    base = newc_archive(source_files)

    def measure(data):
        return {"bytes": len(data), "sha256": sha256(data).hexdigest()}

    changes = [
        {"path": name.decode("ascii"), "path_hex": name.hex(), "kind": "replaced",
         "before": measure(before), "after": measure(after)}
        for (_, before), (name, after) in zip(source_files, files, strict=True)
    ]
    return base, candidate, b"".join(contents for _, contents in files), changes


def confirm_hosted_outcome_retry(report):
    field = "hosted_outcome_retry"
    core = tuple(map(int, report["core_version"].split(".")))
    requires_deadline = core >= (0, 11, 264)
    requires_archive = core >= (0, 11, 270)
    requires_memory = core >= (0, 11, 282)
    requires_supervisor_deadline = core >= (0, 11, 284)
    acceptance = report["acceptance"]
    checks = report["qualification"]["checks"]
    if not requires_deadline and field not in report and field not in acceptance and field not in checks:
        return
    approved = report.get(field)
    programs = {"daemon_sha256", "worker_sha256"}
    provider_programs = programs | {"broker_sha256"}
    backup_programs = provider_programs | {"worker_backup_schema"}
    owner_programs = backup_programs | {"owner_provider_ceilings"}
    sealed_programs = owner_programs | {"internal_checkpoint_seal"}
    deadline_programs = sealed_programs | {"worker_deadline_event"}
    archive_programs = deadline_programs | {"supervised_archive_recovery"}
    memory_programs = archive_programs | {"supervised_memory_recovery"}
    supervisor_deadline_programs = memory_programs | {"supervisor_deadline_recovery"}
    if not isinstance(approved, dict) or set(approved) not in (
            programs, provider_programs, backup_programs, owner_programs, sealed_programs, deadline_programs,
            archive_programs, memory_programs, supervisor_deadline_programs):
        raise ValueError("the signed report lacks the approved Hosted outcome programs")
    if requires_deadline and "worker_deadline_event" not in approved:
        raise ValueError("the signed report lacks the approved Hosted deadline event")
    if requires_archive and "supervised_archive_recovery" not in approved:
        raise ValueError("the signed report lacks the approved Hosted supervised archive recovery")
    if requires_memory and "supervised_memory_recovery" not in approved:
        raise ValueError("the signed report lacks the approved Hosted supervisor memory recovery")
    if requires_supervisor_deadline and "supervisor_deadline_recovery" not in approved:
        raise ValueError("the signed report lacks the approved Hosted supervisor deadline recovery")
    for key in approved.keys() & provider_programs:
        measured_digest(report, "Hosted outcome program digest", field, key)
    expected = approved | {
        "manifest_sha256": report["hosted_manifest_sha256"],
        "worker": {"state_before_commit": "running", "state_after_restart": "succeeded",
                   "result_visible_before_commit": False, "bytes": len(HOSTED_RETRY_EXPECTED_REPLY),
                   "result_sha256": sha256(HOSTED_RETRY_EXPECTED_REPLY).hexdigest()},
        "model": {"state_before_commit": "dispatched", "state_after_restart": "completed",
                  "charged_tokens": 12, "http_calls": 1, "action": "search"},
    }
    if "broker_sha256" in approved:
        expected["model"]["state_at_restart"] = "dispatched"
        expected["mcp"] = {"state_before_commit": "dispatched", "state_at_restart": "dispatched",
                           "state_after_restart": "completed", "charged_calls": 1, "tool_calls": 1,
                           "result_sha256": sha256(b"Hello from MCP").hexdigest()}
    if "worker_backup_schema" in approved:
        schema = approved["worker_backup_schema"]
        if type(schema) is not int or not 18 <= schema <= 2**31 - 1:
            raise ValueError("the signed report lacks the approved Hosted worker backup schema")
        backup = measured_digest(acceptance, "Hosted pending worker backup digest", field, "worker", "backup_manifest_sha256")
        expected["worker"].update(state_at_restart="running", backup_manifest_sha256=backup, backup_schema=schema)
    if "owner_provider_ceilings" in approved:
        if approved["owner_provider_ceilings"] is not True or approved["worker_backup_schema"] < 21:
            raise ValueError("the signed report lacks the approved Hosted owner ceilings")
        expected["model"]["owner_ceilings"] = {"model_tokens": 2080, "inference_requests": 1,
                                                "held_at_restart": 1, "charged_requests": 1,
                                                "refused_token_reservation": 2081, "refused_second_request": True}
        expected["mcp"]["owner_ceilings"] = {"tool_calls": 1, "held_at_restart": 1, "refused_second_call": True}
    if "internal_checkpoint_seal" in approved:
        expected["internal_checkpoint"] = confirm_hosted_internal_checkpoint(
            report_value(acceptance, field, "internal_checkpoint"), approved)
    if "worker_deadline_event" in approved:
        schema = approved["worker_backup_schema"]
        if approved["worker_deadline_event"] is not True or schema < 30:
            raise ValueError("the approved Hosted ledger does not record worker deadline events")
        deadline = report_value(acceptance, field, "worker_deadline")
        expected["worker_deadline"] = {
            "backup_schema": schema,
            "backup_sha256": measured_digest(deadline, "Hosted deadline backup digest", "backup_sha256"),
            "fixture_sha256": measured_digest(deadline, "Hosted deadline fixture digest", "fixture_sha256"),
            "state_before_commit": "running", "state_at_restart": "running", "state_after_commit": "timed-out",
            "events_before_commit": 0, "event": {"sequence": 1, "category": "worker-deadline", "reason": "limit"},
            "events_after_commit": 1, "watch_after_commit": "triggered", "restart_preserved": True,
        }
    if "supervised_archive_recovery" in approved:
        schema = approved["worker_backup_schema"]
        if approved["supervised_archive_recovery"] is not True or schema < 33:
            raise ValueError("the approved Hosted ledger does not retain child archive grants")
        memory = "supervised_memory_recovery" in approved
        if memory and (approved["supervised_memory_recovery"] is not True or schema < 34):
            raise ValueError("the approved Hosted ledger does not retain supervisor memory reservations")
        supervisor_deadline = "supervisor_deadline_recovery" in approved
        if supervisor_deadline and (approved["supervisor_deadline_recovery"] is not True or schema < 35):
            raise ValueError("the approved Hosted ledger does not retain supervisor deadlines")
        archive = report_value(acceptance, field, "supervised_archive")
        expected["supervised_archive"] = confirmed_child_archive(archive, schema, memory=memory,
                                                                 supervisor_deadline=supervisor_deadline)
        if expected["supervised_archive"]["fixture_sha256"] != expected["worker_deadline"]["fixture_sha256"]:
            raise ValueError("the Hosted supervised archive used a different worker fixture")
    if field not in checks or qualification_bytes(acceptance.get(field)) != qualification_bytes(expected):
        raise ValueError("the signed report lacks the approved Hosted outcome recovery evidence")


def confirmed_child_archive(archive, schema, *, memory=False, supervisor_deadline=False):
    elapsed = report_value(archive, "measured_cpu_usec")
    if type(elapsed) is not int or not 1 <= elapsed <= (HOSTED_CHILD_CPU_MS - 1) * 1000:
        raise ValueError("the signed report lacks a bounded child CPU measurement")
    _, input_bytes, result, _ = hosted_workspace_sample()
    proof = {
        "backup_sha256": measured_digest(archive, "Hosted supervised backup digest", "backup_sha256"),
        "backup_schema": schema,
        "fixture_sha256": measured_digest(archive, "Hosted supervised fixture digest", "fixture_sha256"),
        "archive_sha256": sha256(input_bytes).hexdigest(), "result_sha256": sha256(result).hexdigest(),
        "supervisor_cpu_ms": HOSTED_SUPERVISOR_CPU_MS, "reserved_cpu_ms": HOSTED_CHILD_CPU_MS,
        "measured_cpu_usec": elapsed, "settled_cpu_ms": (elapsed + 999) // 1000,
        "grant_ids_preserved": True,
        "refusals": {"missing_source": "invalid-request", "duplicate_entry": "invalid-request",
                     "oversize_archive": "forbidden", "overcommit": "limit", "launch_before_reissue": "invalid-state"},
    }
    if memory:
        proof["memory"] = {
            "limit_mib": HOSTED_CHILD_MEMORY_MIB, "worker_mib": HOSTED_CHILD_MEMORY_MIB,
            "reserved_before_backup_mib": HOSTED_CHILD_MEMORY_MIB,
            "reserved_after_restore_mib": HOSTED_CHILD_MEMORY_MIB,
            "reserved_after_outcome_mib": 0, "reserved_after_restart_mib": 0,
        }
        proof["refusals"]["memory_overcommit"] = "limit"
    if supervisor_deadline:
        proof["deadline"] = {
            "lifetime_ms": HOSTED_SUPERVISOR_DEADLINE_MS,
            "sha256": measured_digest(archive, "Hosted supervisor deadline digest", "deadline", "sha256"),
            "restored_before_deadline": True,
            "expired_restore": {
                "supervisor_state": "timed-out", "child_state": "timed-out",
                "charged_cpu_ms": 0, "reserved_memory_mib": 0, "input_state": "discarded",
                "start_refusal": "invalid-state", "reissue_refusal": "invalid-state",
            },
        }
    return proof


def confirm_hosted_internal_checkpoint(evidence, approved):
    schema = approved.get("worker_backup_schema")
    if approved.get("internal_checkpoint_seal") is not True or type(schema) is not int or schema < 26:
        raise ValueError("the approved Hosted ledger does not seal Internal checkpoints")
    expected = {"classification": "internal", "schema": schema, "checkpoint_version": 2, "audit_version": 2,
                "model_operations": 1, "tool_operations": 0, "model_calls": 1, "tool_calls": 0, "charged_tokens": 12}
    pins = ("checkpoint_sha256", "restored_checkpoint_sha256", "model_evidence_sha256", "audit_sha256", "backup_sha256")
    if (not isinstance(evidence, dict) or set(evidence) != set(expected) | set(pins)
            or any(type(evidence[name]) is not type(value) or evidence[name] != value for name, value in expected.items())
            or any(not isinstance(evidence[name], str) or re.fullmatch(r"[a-f0-9]{64}", evidence[name]) is None
                   for name in pins)
            or evidence["checkpoint_sha256"] != evidence["restored_checkpoint_sha256"]):
        raise ValueError("the signed report lacks the protected Hosted Internal checkpoint recovery evidence")
    return evidence


WASM_MODULE_LIMIT_FIELDS = ("imports", "functions", "types", "locals", "operands", "control_blocks", "call_frames")


def verify_wasm_module_limits(limits):
    if (not isinstance(limits, dict) or set(limits) != set(WASM_MODULE_LIMIT_FIELDS)
            or any(type(value) is not int or not 0 <= value <= 255 for value in limits.values())
            or limits["imports"] > limits["functions"]
            or not all(limits[name] > 0 for name in ("functions", "types", "call_frames"))):
        raise ValueError("invalid Wasm module limits")
    return limits


def validate_compatible_abi_versions(versions, current):
    def components(version):
        if not isinstance(version, str) or re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) is None:
            raise ValueError("invalid version in the ABI compatibility list")
        return tuple(map(int, version.split(".")))

    if not isinstance(versions, list):
        raise ValueError("expected a list of compatible ABI versions")
    current_version = components(current)
    numbers = [components(version) for version in versions]
    if numbers != sorted(set(numbers)) or any(version >= current_version for version in numbers):
        raise ValueError("compatible ABI versions must be distinct earlier versions in ascending order")
    return versions


def portable_module(directory, metadata, sums, identifier, limit, *, field=None):
    field = field or f"{identifier}_module"
    if field not in metadata:
        return None
    name = f"{identifier}.wasm"
    module = read_limited(directory / name, limit)
    digest = sha256(module).hexdigest()
    if (metadata[field] != name or not module
            or digest != sums.get(name) or digest != metadata.get(f"{field}_sha256")):
        raise ValueError(f"{name} differs from its portable release measurement")
    return {"name": name, "sha256": digest, "bytes": len(module)}


def portable_input(directory, metadata, sums, name, field, limit):
    data = read_limited(directory / name, limit)
    digest = sha256(data).hexdigest()
    if metadata.get(field) != name or digest != sums.get(name) or digest != metadata.get(f"{field}_sha256"):
        raise ValueError(f"{name} differs from its portable input measurement")
    return {"name": name, "sha256": digest, "bytes": len(data)}


def read_approved_command(path, expected, *, limit=PORTABLE_MODULE_BYTES):
    code = read_limited(path, limit)
    if sha256(code).hexdigest() != expected:
        raise ValueError("the WASI command module SHA-256 differs from its approval")
    if not code.startswith(b"\0asm\x01\0\0\0"):
        raise ValueError("the WASI command must be a WebAssembly binary module")
    return code


def read_approved_stdin(path, expected, *, limit=PORTABLE_STDIN_BYTES, preopened_files=False):
    data = read_limited(path, limit)
    if sha256(data).hexdigest() != expected:
        kind = "file archive" if preopened_files else "stdin"
        raise ValueError(f"the WASI {kind} SHA-256 differs from its approval")
    return data


def supports_wasi_import_approval(release):
    return release.get("wasi_command_import_approval") in (1, 2)


def supports_wasi_import_inspection(release):
    probe = release.get("native_abi_probe")
    return isinstance(probe, dict) and probe.get("measures_wasi_import_digest") is True


def resolve_wasi_import_approval(release, module_sha256, requested=None):
    packaged = release.get("approved_wasi_command", {})
    required = packaged.get("imports_sha256") if packaged.get("sha256") == module_sha256 else None
    if required is not None and requested not in (None, required):
        raise ValueError("the WASI import approval differs from the signed release")
    approval = required if required is not None else requested
    if approval is not None and not supports_wasi_import_approval(release):
        raise ValueError("the native release does not support a WASI import approval")
    return approval


def command_boot_archive(bundle, module_path, module_pin, input_path, input_pin, *, preopened_files=False,
                         input_classification=None):
    if preopened_files and (input_path is None or bundle.identity.get("portable_command_files") != 1):
        raise ValueError("WASI file archives require an approved archive and a release that supports preopened files")
    if input_classification is not None:
        if input_classification not in ("internal", "confidential", "secret"):
            raise ValueError("unknown WASI input classification")
        if input_path is None or bundle.identity.get(f"{input_classification}_boot_input") != 1:
            label = input_classification.capitalize()
            raise ValueError(f"{label} input requires a pinned release that supports {label} boot files")
    worker = bundle.identity.get("portable_worker")
    if worker is None:
        raise ValueError("an external WASI command or input requires a bundle with a separate portable worker")
    if module_path is None:
        command = bundle.identity.get("approved_wasi_command")
        if command is None:
            raise ValueError("a per-run input requires a packaged command or --wasi-command")
        module_path, module_pin = bundle.directory / command["name"], command["sha256"]
    code = read_approved_command(module_path, module_pin, limit=portable_module_limit(bundle.metadata))
    executable = read_limited(bundle.directory / worker["name"], 128 * 1024)
    if not executable.startswith(b"\x7fELF") or sha256(executable).hexdigest() != worker["sha256"]:
        raise ValueError("the portable worker differs from its approved release")
    name = f"{APPROVED_WASI_COMMAND}.wasm"
    command = {"name": name, "sha256": module_pin, "bytes": len(code), "worker_sha256": worker["sha256"]}
    if imports_pin := resolve_wasi_import_approval(bundle.identity, module_pin):
        command["imports_sha256"] = imports_pin
    files = [(b"external.elf", executable), (f"wasm/{name}".encode("ascii"), code)]
    if input_path is not None:
        data = read_approved_stdin(input_path, input_pin, limit=portable_stdin_limit(bundle.metadata),
                                   preopened_files=preopened_files)
        stdin = {"name": APPROVED_WASI_INPUT, "sha256": input_pin, "bytes": len(data)}
        if preopened_files:
            stdin["format"] = "newc"
        directory = "wasm"
        if input_classification is not None:
            stdin["classification"] = input_classification
            directory = f"wasm/{input_classification}"
        files.append((f"{directory}/{APPROVED_WASI_INPUT}".encode("ascii"), data))
        command["input"] = stdin
    return newc_archive(files), command


def classified_score_boot(bundle, module_pin, input_pin, classification):
    sample = bundle.identity.get("linear_score")
    stdin = sample.get("input") if isinstance(sample, dict) else None
    if stdin is None or sample["sha256"] != module_pin or stdin["sha256"] != input_pin:
        raise ValueError(f"the {classification.title()} boot input differs from the signed classifier sample")
    module, data = bundle.directory / sample["name"], bundle.directory / stdin["name"]
    archive, command = command_boot_archive(bundle, module, module_pin, data, input_pin,
                                            input_classification=classification)
    return (module, data), sha256(archive).hexdigest(), command


def confirm_classified_score_boot(bundle, workload, classification):
    proof = workload[classification]
    _, initrd, command = classified_score_boot(bundle, workload["module_sha256"], workload["input_sha256"], classification)
    runs = [run for run in proof["native"] if run["architecture"] == bundle.arch]
    if (command["bytes"] != proof["module_bytes"] or command["input"]["bytes"] != proof["input_bytes"]
            or not runs or any(run["initrd_sha256"] != initrd for run in runs)):
        raise ValueError(f"the signed {classification.title()} boot archive differs from the packaged sample and worker")


def boot_bundle(directory, expected=None, *, verify_files=False, publisher_key=None):
    """Resolve pinned boot inputs and retain the metadata that passed verification."""
    if verify_files or publisher_key is not None:
        manifest, sums = verify_release_files(directory, expected, publisher_key=publisher_key)
    else:
        manifest, sums = release_measurements(directory, expected)
    metadata = read_build_metadata(directory, sums.get("build.json"))
    module_limit = portable_module_limit(metadata)
    stdin_limit = portable_stdin_limit(metadata)
    fuel_limit = portable_fuel_limit(metadata)
    arch = next((name for name, triple in TARGETS.items() if triple == metadata.get("target")), None)
    if arch is None or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", str(metadata.get("kernel_version"))):
        raise ValueError("unsupported release platform or version")
    label = "riscv64" if arch == "rv64" else arch
    base = f"clavenar-{label}-{metadata['kernel_version']}"
    images = [name for name in (base + ".elf", base + "-tls.elf") if name in sums]
    if len(images) != 1 or "portable.cpio" not in sums:
        raise ValueError("release requires one platform ELF and a portable initrd")
    raw_image = images[0].removesuffix(".elf") + ".Image"
    if "rv64_image" in metadata or raw_image in sums:
        checksum = sums.get(raw_image)
        if (arch != "rv64" or checksum is None or metadata.get("rv64_image")
                != {"file": raw_image, "format": "riscv-image-v0.2", "sha256": checksum}):
            raise ValueError("the flat RV64 Image differs from its release metadata")
    uboot_media = None
    if "uboot_media" in metadata or RV64_BOOT_VOLUME in sums:
        checksum = sums.get(RV64_BOOT_VOLUME)
        if (arch != "rv64" or raw_image not in sums or checksum is None
                or metadata.get("uboot_media") != {"file": RV64_BOOT_VOLUME, "format": "extlinux-fat", "sha256": checksum}
                or type(metadata.get("uboot_media_rebuild_verified", False)) is not bool):
            raise ValueError("the RV64 U-Boot volume differs from its release metadata")
        uboot_media = metadata["uboot_media"] | {"kernel_image_sha256": sums[raw_image]}
    revision = metadata.get("git_revision")
    if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("missing release source revision")
    release = {"manifest_sha256": manifest, "revision": revision, "version": metadata["kernel_version"]}
    if "Cargo.lock" in sums:
        release["cargo_lock_sha256"] = sums["Cargo.lock"]
    if "portable_stdin_max_bytes" in metadata:
        release["portable_stdin_max_bytes"] = stdin_limit
    if "portable_fuel_max_steps" in metadata:
        release["portable_fuel_max_steps"] = fuel_limit
    if "portable_command_files" in metadata:
        value = metadata["portable_command_files"]
        if type(value) is not int or value != 1:
            raise ValueError("unrecognized native WASI preopened file capability")
        release["portable_command_files"] = value
    if "wasi_hex_arguments" in metadata:
        value = metadata["wasi_hex_arguments"]
        if type(value) is not int or value != 1:
            raise ValueError("unrecognized hex WASI argument capability")
        release["wasi_hex_arguments"] = value
    if "microvm_virtio_block" in metadata:
        if arch != "amd64" or metadata["microvm_virtio_block"] is not True:
            raise ValueError("unrecognized AMD64 microvm VirtIO block capability")
        release["microvm_virtio_block"] = True
    if "firecracker_pvh" in metadata:
        if arch != "amd64" or metadata["firecracker_pvh"] is not True:
            raise ValueError("unrecognized AMD64 Firecracker PVH capability")
        release["firecracker_pvh"] = True
    if uboot_media is not None:
        release["uboot_media"] = uboot_media
    gem_loopback = metadata.get("unleashed_gem_loopback", False)
    gem_network = metadata.get("unleashed_gem_network", False)
    gem_boot_data = metadata.get("unleashed_gem_boot_data", False)
    if "unleashed_gem_loopback" in metadata and (gem_loopback is not True or "unleashed_sd" not in metadata):
        raise ValueError("the HiFive Unleashed loopback setting requires packaged SD media")
    if "unleashed_gem_network" in metadata and (gem_network is not True or "unleashed_sd" not in metadata or gem_loopback):
        raise ValueError("the HiFive Unleashed network setting requires packaged SD media in network mode")
    if "unleashed_gem_boot_data" in metadata and (gem_boot_data is not True or not gem_network):
        raise ValueError("the HiFive Unleashed boot record requires packaged GEM network mode")
    if "unleashed_sd" in metadata or SD_IMAGE in sums or SD_SPL in sums:
        sd = metadata.get("unleashed_sd")
        rebuilt = metadata.get("unleashed_sd_rebuild_verified", False)
        fields = {"file", "format", "sha256", "spl_sha256", "spl_bytes", "fit_sha256", "fit_bytes", "boot_volume_sha256"}
        if (uboot_media is None or not isinstance(sd, dict)
                or sd.keys() - {"tree", "tcg_thread", "scratch", "writable_tree"} != fields
                or "tcg_thread" in sd and sd["tcg_thread"] != UNLEASHED_SD_TCG_THREAD
                or "scratch" in sd and sd["scratch"] is not True
                or "tree" in sd and not valid_tree_receipt(sd["tree"])
                or "writable_tree" in sd and ("tree" in sd or not valid_tree_receipt(sd["writable_tree"], writable=True))
                or sd["file"] != SD_IMAGE or sd["format"] != SD_FORMAT or sd["sha256"] != sums.get(SD_IMAGE)
                or SD_IMAGE not in sums or SD_SPL not in sums or sd["spl_sha256"] != sums[SD_SPL]
                or sd["boot_volume_sha256"] != uboot_media["sha256"] or type(rebuilt) is not bool
                or type(sd["spl_bytes"]) is not int or not 0 < sd["spl_bytes"] <= SPL_MAX_BYTES
                or type(sd["fit_bytes"]) is not int or not 0 < sd["fit_bytes"] <= FIT_MAX_BYTES
                or not isinstance(sd["fit_sha256"], str) or re.fullmatch(r"[a-f0-9]{64}", sd["fit_sha256"]) is None):
            raise ValueError("the HiFive Unleashed SD image differs from its release metadata")
        if verify_files or publisher_key is not None:
            verify_unleashed_sd(directory / SD_IMAGE, sd)
            if gem_loopback or gem_network:
                verify_uboot_payloads(directory / RV64_BOOT_VOLUME, sums[raw_image], sums["portable.cpio"],
                                      **gem_boot_options(metadata))
        release["unleashed_sd"] = sd | {"rebuild_verified": rebuilt}
        if gem_loopback:
            release["unleashed_gem_loopback"] = True
        if gem_network:
            release["unleashed_gem_network"] = True
        if gem_boot_data:
            release["unleashed_gem_boot_data"] = True
    if "unleashed_tree_audit" in metadata:
        audit = metadata["unleashed_tree_audit"]
        if type(audit) is not int or audit not in (1, 2) or "tree" not in release.get("unleashed_sd", {}):
            raise ValueError("the Unleashed tree audit requires a measured SD journal")
        release["unleashed_tree_audit"] = audit
    if "unleashed_input" in metadata:
        boot_input = metadata["unleashed_input"]
        if ("unleashed_sd" not in release or not isinstance(boot_input, dict)
                or boot_input.keys() != {"bytes", "sha256"} or type(boot_input["bytes"]) is not int
                or not 0 <= boot_input["bytes"] <= SD_INPUT_MAX_BYTES
                or not isinstance(boot_input["sha256"], str) or re.fullmatch(r"[a-f0-9]{64}", boot_input["sha256"]) is None):
            raise ValueError("invalid HiFive Unleashed boot input measurement")
        if verify_files or publisher_key is not None:
            verify_sd_input(directory / RV64_BOOT_VOLUME, boot_input)
        release["unleashed_input"] = boot_input
    if publisher_key is not None:
        release["publisher_key_sha256"] = sha256(publisher_key.encode("ascii")).hexdigest()
    media = boot_media_metadata(arch, metadata, sums)
    if media is not None:
        release["boot_media"] = media
    if "rebuild_verified" in metadata:
        if type(metadata["rebuild_verified"]) is not bool:
            raise ValueError("invalid native rebuild verification receipt")
        release["rebuild_verified"] = metadata["rebuild_verified"]
    if "abi_version" in metadata:
        abi = metadata["abi_version"]
        if not isinstance(abi, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", abi):
            raise ValueError("invalid native release ABI version")
        release["abi_version"] = abi
    if "compatible_abi_versions" in metadata:
        release["compatible_abi_versions"] = validate_compatible_abi_versions(
            metadata["compatible_abi_versions"], release.get("abi_version")
        )
    for field in ("abi_source_sha256", "native_policy_cases_sha256", "native_network_cases_sha256"):
        if field in metadata:
            pin = metadata[field]
            if not isinstance(pin, str) or re.fullmatch(r"[0-9a-f]{64}", pin) is None:
                raise ValueError(f"invalid native {field} measurement")
            release[field] = pin
    if NATIVE_ABI_PROBE_ELF in sums or "native_abi_probe_sha256" in metadata:
        probe = sums.get(NATIVE_ABI_PROBE_ELF)
        if (probe is None or probe != metadata.get("native_abi_probe_sha256")
                or not {"abi_version", "abi_source_sha256"} <= release.keys()):
            raise ValueError("the native ABI probe differs from its release metadata")
        release["native_abi_probe"] = {"name": NATIVE_ABI_PROBE_ELF, "sha256": probe}
    if "native_wasm_interpreter_probe" in metadata:
        capability = metadata["native_wasm_interpreter_probe"]
        if type(capability) is not int or capability != 1 or "native_abi_probe" not in release:
            raise ValueError("invalid native Wasm interpreter probe capability")
        release["native_abi_probe"]["measures_wasm_interpreter"] = True
    if "native_wasm_module_limits_probe" in metadata:
        capability = metadata["native_wasm_module_limits_probe"]
        if type(capability) is not int or capability != 1 or "native_abi_probe" not in release:
            raise ValueError("invalid native Wasm module limits probe capability")
        release["native_abi_probe"]["measures_wasm_module_limits"] = True
    if "native_wasm_launch_limits_probe" in metadata:
        capability = metadata["native_wasm_launch_limits_probe"]
        if type(capability) is not int or capability != 1 or "native_abi_probe" not in release:
            raise ValueError("invalid native Wasm launch limits probe capability")
        release["native_abi_probe"]["measures_wasm_launch_limits"] = True
    if "native_wasi_command_imports_probe" in metadata:
        capability = metadata["native_wasi_command_imports_probe"]
        if type(capability) is not int or capability != 1 or "native_abi_probe" not in release:
            raise ValueError("invalid native WASI command import probe capability")
        release["native_abi_probe"]["measures_wasi_command_imports"] = True
    if "native_wasi_import_digest_probe" in metadata:
        capability = metadata["native_wasi_import_digest_probe"]
        if type(capability) is not int or capability != 1 or "native_abi_probe" not in release:
            raise ValueError("invalid native WASI import digest probe capability")
        release["native_abi_probe"]["measures_wasi_import_digest"] = True
    if NATIVE_SDK_ARCHIVE in sums or {"native_sdk_sha256", "native_sdk_rebuild_verified"} & metadata.keys():
        sdk = sums.get(NATIVE_SDK_ARCHIVE)
        rebuilt = metadata.get("native_sdk_rebuild_verified", False)
        if (sdk is None or sdk != metadata.get("native_sdk_sha256") or "native_abi_probe" not in release
                or type(rebuilt) is not bool):
            raise ValueError("the native SDK archive differs from its release metadata")
        release["native_sdk"] = {"name": NATIVE_SDK_ARCHIVE, "sha256": sdk, "rebuild_verified": rebuilt}
    if NATIVE_READ_GRANT_ELF in sums or "native_read_grant_sha256" in metadata:
        reader = sums.get(NATIVE_READ_GRANT_ELF)
        if reader is None or reader != metadata.get("native_read_grant_sha256") or "native_sdk" not in release:
            raise ValueError("the read-grant executable differs from its native SDK measurement")
        release["native_read_grant"] = {"name": NATIVE_READ_GRANT_ELF, "sha256": reader}
    if "publication_programs" in metadata or any(file in sums for file in PUBLICATION_PROGRAMS.values()):
        programs = {file: sums.get(file) for file in PUBLICATION_PROGRAMS.values()}
        if ("native_sdk" not in release or any(pin is None for pin in programs.values())
                or metadata.get("publication_programs") != programs):
            raise ValueError("the publication programs differ from their native SDK measurements")
        release["publication_programs"] = programs
    if "goal_create_layouts" in metadata:
        capability = metadata["goal_create_layouts"]
        if type(capability) is not int or capability != 1:
            raise ValueError("unrecognized native goal creation capability")
        release["goal_create_layouts"] = capability
    if "goal_create_support" in metadata:
        if not {"goal_create_layouts", "native_abi_probe"} <= release.keys():
            raise ValueError("the native goal creation support requires a packaged ABI probe")
        support = verify_goal_create_support(metadata["goal_create_support"])
        release["goal_create_support"] = support
        release["native_abi_probe"]["goal_create_support"] = support
    network = verified_network_profile(metadata, images[0])
    if gem_boot_data and network is None:
        raise ValueError("the HiFive Unleashed boot record requires a native TLS profile")
    if network is not None:
        release["native_network"] = network
    for field, revision, filename, optional in (
        ("native_organizer", "organize-file@5", "organize-file-v5.toml", {"worker_sha256"}),
        ("native_model_search", "find-greeting@9", "find-greeting-v9.toml", set()),
    ):
        if field not in metadata:
            continue
        plan = metadata[field]
        if (network is None or not isinstance(plan, dict)
                or set(plan) - optional != {"definition", "plan_file", "plan_sha256"}
                or plan["definition"] != revision or plan["plan_file"] != filename
                or sums.get(filename) is None or sums[filename] != plan["plan_sha256"]
                or sha256(read_limited(directory / filename, 4096)).hexdigest() != sums[filename]):
            raise ValueError(f"the {revision} plan differs from its measured native release")
        if "worker_sha256" in plan:
            worker = plan["worker_sha256"]
            if not isinstance(worker, str) or not re.fullmatch(r"[a-f0-9]{64}", worker):
                raise ValueError("invalid native organizer worker measurement")
        release[field] = plan
    version = tuple(map(int, metadata["kernel_version"].split(".")))
    if "local_checkpoint_template" in metadata or version >= (0, 4, 198):
        name = "local-checkpoint.img"
        if (metadata.get("local_checkpoint_template") != name or sums.get(name) != sha256(EMPTY_CHECKPOINT).hexdigest()
                or read_limited(directory / name, len(EMPTY_CHECKPOINT)) != EMPTY_CHECKPOINT):
            raise ValueError("the packaged local checkpoint template must be an empty native journal")
    if "extended_tree_template" in metadata:
        name = "ramfs-extended.img"
        if (metadata["extended_tree_template"] != name or sums.get(name) != sha256(EMPTY_EXTENDED_TREE).hexdigest()
                or read_limited(directory / name, len(EMPTY_EXTENDED_TREE)) != EMPTY_EXTENDED_TREE):
            raise ValueError("the packaged extended tree template must be an empty native journal")
        release["extended_tree_template"] = name
    if "native_checkpoint_status" in metadata:
        status = metadata["native_checkpoint_status"]
        if type(status) is not int or status != 1:
            raise ValueError("unrecognized native checkpoint status version")
        release["native_checkpoint_status"] = status
    if "native_resource_checkpoint" in metadata:
        if metadata["native_resource_checkpoint"] is not True:
            raise ValueError("invalid native resource checkpoint support")
        release["native_resource_checkpoint"] = True
    if "native_model_checkpoint" in metadata:
        if metadata["native_model_checkpoint"] is not True or release.get("native_checkpoint_status") != 1:
            raise ValueError("invalid native model checkpoint support")
        release["native_model_checkpoint"] = True
    if "native_model_checkpoint_usage" in metadata:
        if metadata["native_model_checkpoint_usage"] is not True or release.get("native_model_checkpoint") is not True:
            raise ValueError("invalid native model checkpoint usage support")
        release["native_model_checkpoint_usage"] = True
    if "native_model_checkpoint_ceiling" in metadata:
        if (metadata["native_model_checkpoint_ceiling"] is not True
                or release.get("native_model_checkpoint_usage") is not True or not supports_model_token_ceiling(release)):
            raise ValueError("invalid native model checkpoint ceiling support")
        release["native_model_checkpoint_ceiling"] = True
    if "protected_wasm_reply" in metadata:
        support = metadata["protected_wasm_reply"]
        if type(support) is not int or support != 1:
            raise ValueError("unrecognized protected Wasm audit representation")
        release["protected_wasm_reply"] = support
    for label, supports_goals in (
        ("confidential", supports_confidential_goals),
        ("secret", supports_secret_goals),
        ("internal", supports_internal_goals),
    ):
        field = f"{label}_boot_input"
        if field in metadata:
            support = metadata[field]
            if type(support) is not int or support != 1 or not supports_goals(release):
                raise ValueError(f"invalid {label.capitalize()} boot input support")
            release[field] = support
    if "offline_goal_policy" in metadata:
        policy = metadata["offline_goal_policy"]
        if type(policy) is not int or policy != 1:
            raise ValueError("unrecognized native offline goal policy version")
        release["offline_goal_policy"] = policy
    if "hex_file_grants" in metadata:
        if metadata["hex_file_grants"] is not True:
            raise ValueError("unrecognized native hexadecimal file grants")
        release["hex_file_grants"] = True
    if "relative_file_creation" in metadata:
        if metadata["relative_file_creation"] is not True or release.get("hex_file_grants") is not True:
            raise ValueError("unrecognized native relative file creation")
        release["relative_file_creation"] = True
    if "reflex_recipe" in metadata:
        if type(metadata["reflex_recipe"]) is not int or metadata["reflex_recipe"] != 1:
            raise ValueError("unrecognized native reflex recipe version")
        release["reflex_recipe"] = metadata["reflex_recipe"]
    if "local_rank_model" in metadata:
        name = metadata["local_rank_model"]
        if name != "text_rank.wasm" or name not in sums:
            raise ValueError("unrecognized local model in the release")
        model = read_limited(directory / name, module_limit)
        pin = sha256(model).hexdigest()
        worker = metadata.get("portable_worker_sha256")
        if not model or pin != sums[name] or pin != metadata.get("local_rank_model_sha256"):
            raise ValueError("local model differs from its release measurement")
        if not isinstance(worker, str) or not re.fullmatch(r"[a-f0-9]{64}", worker):
            raise ValueError("release is missing a measured portable worker")
        release["local_rank"] = {"name": name, "sha256": pin, "bytes": len(model), "worker_sha256": worker}
    if PORTABLE_WORKER_ELF in sums:
        worker = sums[PORTABLE_WORKER_ELF]
        if worker != metadata.get("portable_worker_sha256"):
            raise ValueError("the standalone portable worker differs from its release measurement")
        release["portable_worker"] = {"name": PORTABLE_WORKER_ELF, "sha256": worker}
    if "wasi_command_import_approval" in metadata:
        approval = metadata["wasi_command_import_approval"]
        if type(approval) is not int or approval not in (1, 2) or "portable_worker" not in release:
            raise ValueError("invalid native WASI command import approval capability")
        release["wasi_command_import_approval"] = approval
    for identifier in ("text_bytes", "text_words"):
        module = portable_module(directory, metadata, sums, identifier, module_limit)
        if module is not None:
            release[identifier] = module
    if "file_counter_input_bytes" in metadata:
        counter_limit = metadata["file_counter_input_bytes"]
        if type(counter_limit) is not int or counter_limit != TREE_FILE_MAX_BYTES or "text_bytes" not in release:
            raise ValueError("unrecognized native file counter input limit")
        release["file_counter_input_bytes"] = counter_limit
    for model_name, input_name in PORTABLE_SCORE_INPUTS.items():
        model = portable_module(directory, metadata, sums, model_name, module_limit)
        input_field = f"{model_name}_input"
        if model is not None:
            model["input"] = portable_input(directory, metadata, sums, input_name, input_field, stdin_limit)
            release[model_name] = model
        elif (input_name in sums or f"{model_name}.wasm" in sums
              or any(field in metadata for field in (f"{model_name}_module_sha256", input_field, f"{input_field}_sha256"))):
            raise ValueError(f"{model_name} requires a measured module and input")
        rebuild_field = f"{model_name}_rebuild_verified"
        if f"native_sdk_{rebuild_field}" in metadata:
            sdk = release.get("native_sdk")
            if (metadata[f"native_sdk_{rebuild_field}"] is not True
                    or not sdk or not sdk["rebuild_verified"] or model is None):
                raise ValueError(f"{model_name} rebuild receipt requires a measured SDK and model")
            sdk[rebuild_field] = True
    command = portable_module(directory, metadata, sums, APPROVED_WASI_COMMAND, module_limit,
                              field="approved_wasi_command")
    imports_field = "approved_wasi_command_imports_sha256"
    if release.get("wasi_command_import_approval") == 2 or imports_field in metadata:
        imports_pin = metadata.get(imports_field)
        if (release.get("wasi_command_import_approval") != 2 or command is None
                or not isinstance(imports_pin, str) or re.fullmatch(r"[0-9a-f]{64}", imports_pin) is None):
            raise ValueError("invalid packaged WASI command import approval")
        command["imports_sha256"] = imports_pin
    if (APPROVED_WASI_INPUT in sums or "approved_wasi_input" in metadata
            or "approved_wasi_input_sha256" in metadata or "approved_wasi_input_format" in metadata):
        if command is None:
            raise ValueError("a packaged WASI input requires an approved command")
        command["input"] = portable_input(directory, metadata, sums, APPROVED_WASI_INPUT, "approved_wasi_input", stdin_limit)
        if "approved_wasi_input_format" in metadata:
            if metadata["approved_wasi_input_format"] != "newc" or release.get("portable_command_files") != 1:
                raise ValueError("the packaged WASI file archive requires newc support")
            command["input"]["format"] = "newc"
    if command is not None:
        if "local_rank" not in release:
            raise ValueError("a packaged WASI command requires a measured portable worker")
        release["approved_wasi_command"] = command | {"worker_sha256": release["local_rank"]["worker_sha256"]}
    stream = portable_module(directory, metadata, sums, "stream", module_limit, field="wasi_stream_fixture")
    if stream is not None:
        stream["input"] = portable_input(directory, metadata, sums, "stdin.bin", "wasi_stream_input", stdin_limit)
        release["wasi_stream"] = stream
    return BootBundle(
        directory=directory,
        arch=arch,
        kernel=directory / images[0],
        kernel_sha256=sums[images[0]],
        initrd=directory / "portable.cpio",
        initrd_sha256=sums["portable.cpio"],
        identity=release,
        metadata=metadata,
    )
