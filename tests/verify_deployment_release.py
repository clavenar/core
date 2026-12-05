"""Check that the Hosted and two native release bundles share one Core build."""

import argparse
import ast
from contextlib import ExitStack, nullcontext
from hashlib import file_digest, sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
from shutil import which
from struct import pack
from subprocess import run
from tarfile import REGTYPE, TarError, open as open_tar
import sys
from tempfile import TemporaryDirectory

from test_clavenard import ROOT
from machine_snapshot import (
    FIRECRACKER_SNAPSHOT_VERSION, WASI_SNAPSHOT_RESULTS, approved_qemu_cpu, approved_qemu_libraries,
    measure_snapshot_archive, packaged_snapshot_sample,
    required_snapshot_model, saved_native_snapshot, snapshot_import_required, snapshot_resource_receipt,
    verify_snapshot_collection, verify_snapshot_sample,
    verify_snapshot_wasi_inspection, verify_snapshot_wasi_reply,
)
from boot_images import digest_argument, snapshot
from boot_bundle import (
    APPROVED_WASI_COMMAND, NATIVE_SDK_ARCHIVE, NATIVE_SDK_MAX_BYTES, PORTABLE_DEFAULT_FUEL, PORTABLE_SCORE_INPUTS,
    WASI_IMPORT_DIGEST_PROBE_SHA256,
    boot_bundle, classified_score_boot, command_boot_archive, load_publisher_key,
    portable_fuel_limit,
    native_bundle_directory, portable_launch_limits, read_approved_command, read_approved_stdin, read_limited,
    resolve_wasi_import_approval, supports_wasi_import_approval, supports_wasi_import_inspection,
    validate_compatible_abi_versions, verify_wasi_command_imports, verify_wasm_launch_limits, verify_wasm_module_limits,
)
from bundle_archive import MAX_RELEASE_ARCHIVE_BYTES, package_archive
from host_json import decode_json
from machine_artifact import latest_tree
from machine_checkpoint import MIN_BYTES as LOCAL_CHECKPOINT_BYTES
from machine_goal import (
    INTERNAL_WASI_DEFINITION, INTERNAL_WASI_DEFINITION_SHA256, NATIVE_MAX_TRAFFIC,
    classified_machine_wasi_limits, classified_wasi_spec, confirm_classified_wasi, packaged_wasi_command,
    requires_classified_machines, requires_confidential_boot_wasi, requires_internal_wasi,
)
from machine_record import SECRET_MACHINE_FIELDS, sync_directory
from native_policy import verification_host
from qemu_native import NETWORK_PEERS, RV64_VECTOR_WIDTHS, machine
from ssh_signatures import sign as sign_ssh

sys.path.insert(0, str(ROOT / "xtask"))
from hosted_release import (
    LAUNCHER_DIRECTORY, hosted_bundle_directory, machine_profile, measure_wasi_command_imports, verify_bundle,
    verify_interpreter_limits, wasm_profile,
)
from native_release import release_signer
from machine_checkpoint import MODEL_PLAN_ACTIONS
from release_qualification import (
    FIRECRACKER_CHECKPOINT_HANDOFFS, FIRECRACKER_SNAPSHOT_PROFILE, NATIVE_ABI_PROFILES, NATIVE_WASI_REUSE_ROUNDS,
    QUALIFICATION_NAMESPACE, SECRET_WASI_RECEIPT_FIELDS,
    RETAINED_WASI_RESULT_SHA256, STORAGE_FILESYSTEM,
    archive_approval, compare_native_device_io,
    confirm_firecracker_checkpoint, confirm_firecracker_publication, confirm_firecracker_snapshot,
    confirm_firecracker_wasi_receipts,
    confirm_hosted_outcome_retry, confirm_hosted_reflex_expiry, confirm_hosted_workspace_review,
    confirm_native_abi_receipt, confirm_native_checkpoint_classification, confirm_native_device_profile,
    confirm_native_mcp_checkpoint,
    confirm_native_mcp_resource, confirm_native_model_checkpoint, confirm_native_tree_rollbacks,
    confirm_retained_sdk_result, confirm_retained_wasi_results,
    confirm_rv64_vector_receipts,
    confirm_secret_wasi,
    confirm_wasi_command_import_receipts, confirm_wasi_file_receipts,
    measured_digest, native_model_checkpoint_request, qualified_unleashed_qemu_digest,
    qualification_bytes, qualification_digest, read_signed_qualification, report_value, require_native_journal_filesystems,
    require_native_journal_retirement, require_native_publication_retirement, require_wasi_command_imports,
    requires_secret_wasi, retained_worker_import_receipt, verify_native_qualification, verify_snapshot_qboot_receipts,
    verify_wasi_command_import_observation,
)
from release_withdrawals import add_withdrawal_options, load_withdrawals
from unleashed_sd import (
    EMPTY_TREE_RECEIPT, SD_BYTES, TREE_BYTES, boot_firmware as unleashed_sd_firmware, derived_tree_firmware,
    replace_writable_tree, tree_journal_receipt,
)


SNAPSHOT_RESTORE_FIELDS = ("arch", "accel", "uefi", "uboot", "release", "tree_journal", "manifest_sha256",
                           "archive_sha256", "archive_bytes", "opensbi_sha256")
UNLEASHED_MCP_GOAL = json.dumps({"schema": 1, "definition": "native-search", "peer": "primary",
                                "reply": "Hello from MCP", "timeout_ms": 12000}).encode("ascii")
ABI_REGISTER_SELECTORS = {
    "lib.rs": (rb"PROBE_[A-Z0-9_]+|READ_CONSOLE_WAIT|SPAWN_[A-Z0-9_]+|PIPE_SELF|WAIT_SHOW_PROTECTED|"
               rb"NO_CHILD_HANDLE|NO_RAMFS_HANDLE|SYSCALL_ERROR|OPEN_[A-Z0-9_]+|"
               rb"READ_SHOW_PROTECTED|READ_VERIFY_SHA256"),
    "agent.rs": rb"AGENT_STATUS_[A-Z0-9_]+",
    "bridge.rs": rb"SUBMIT|POLL|SUBMIT_TOOL|WAIT_FOR_REPLY",
    "goal.rs": (rb"PROBE_[A-Z0-9_]+|GOAL_STATUS_[A-Z0-9_]+|GOAL_CANCEL_CHECKPOINT|"
                rb"FILE_BATCH_DIGEST|COMMIT_EXPECTED_DIGEST|GRANT_[A-Z0-9_]+|"
                rb"(?:APPROVE|PREVIEW|READ|REJECT|STAGE)_GRANTED_[A-Z0-9_]+|"
                rb"STAGE_FILE_[A-Z0-9_]+|STAGE_PROPOSED_REPLACEMENT|DISCARDED_[A-Z0-9_]+"),
    "net.rs": (rb"READ_UNIX_TIME|SUBMIT_HTTPS_PROBE|POLL_HTTPS_PROBE|HTTPS_RESULT_WAIT|HTTPS_RESULT_BODY|"
               rb"TAKE_HTTPS_PROBE|COMPLETE_HTTPS_PROBE|ACK_NETD_READY|SET_MCP_TOKEN"),
    "tool.rs": rb"FILE_TOOL_STDIO|FILE_TOOL_MCP",
    "wasm.rs": rb"PROBE_[A-Z0-9_]+|GOAL_AUDIT_WASM|WASM_AUDIT_WITH_(?:STDIN|IMPORTS)|READ_VERIFY_WASI_STDIN",
}
# These fieldless enums encode values in registers, messages and durable records.
ABI_WIRE_ENUMS = set(b"""
    AgentLaunchError BridgeFailure CancelResult CheckpointCancelError CheckpointResumeError CheckpointState
    ChildCancelReason CloseResult CommitResult CompletionKind ControlResult DelegationDenial DenialAction DenialWatchPhase
    DiscardResult EgressDenial EgressOperation EgressPolicy FileGrantAction FileGrantDenial FileReadError FileSearchExit
    FrameOperation GoalBudgetScope GoalCancelReason GrantKind GrantedFileChange HttpsPeer HttpsRequest
    HttpsStatus JournalFailureCause JournalWriteState ModuleSource NativeCheckpointFailure PipeStream PlanIntent
    PublicationAuditView PublicationError ReadAuditView ReadLimitScope RenameDenial RenameJournalFormat
    ReplyKind RequestKind
""".split())
ABI_INTEGER_LITERAL = rb"(?:0x[0-9a-fA-F_]+|[0-9][0-9_]*)"
ABI_SHIFT = ABI_INTEGER_LITERAL + rb"[ \t]*<<[ \t]*" + ABI_INTEGER_LITERAL
ABI_WORD = (rb"(?:" + ABI_SHIFT + rb"|(?:usize::MAX|" + ABI_INTEGER_LITERAL +
            rb")(?:[ \t]*-[ \t]*" + ABI_INTEGER_LITERAL + rb")?)")
ABI_ENUM_REFERENCES = rb"WAIT_EXITED|WAIT_FAULTED|WAIT_CANCELLED|SYSCALL_ERROR"
# Fixed fields in the request, audit record and import query exported by the native SDK.
ABI_WASI_FIELDS = (rb"CAPTURE_STDOUT|PIN_MODULE|BIND_STDIN|PIN_STDIN|COMMAND_ENTRY|"
                   rb"PIN_IMPORTS|INSPECT_IMPORTS|AUDIT_COMMAND|LAUNCH_AUDIT_WORDS|"
                   rb"VERIFIED_BYTES|QUEUED|PROTECTED|COLLECTED|"
                   rb"MAX_WASI_COMMAND_IMPORTS|WASI_COMMAND_IMPORT_NAME_BYTES")
ABI_WASI_RANGES = rb"MODULE_DIGEST|RESULT_DIGEST"
ABI_BRIDGE_TAGS = (
    "VERSION", "PLAN_REQUEST", "PLAN_REPLY", "TOOL_REQUEST", "TOOL_REPLY", "CHECKPOINT_REPLY", "SEARCH_FIXTURE",
    "COMBINED_PLAN", "COMBINED_TOOL", "CHECKPOINT_SEARCH", "CHECKPOINT_LOOKUP", "ORGANIZER_PLAN",
    "ORGANIZER_MCP_PLAN", "ORGANIZER_MCP_TOOL", "TOOL_OK", "TOOL_INVALID_REPLY", "TOOL_UNAVAILABLE",
    "OUTCOME_UNKNOWN", "BUDGET_EXHAUSTED", "SEARCH_GREETING", "SKIP", "MODEL_UNAVAILABLE",
)
ABI_BRIDGE_FIELDS = "|".join((*ABI_BRIDGE_TAGS, "HEADER_BYTES")).encode("ascii")
HOSTED_BRIDGE_ALIASES = {"SEARCH_FIXTURE": "MCP_SEARCH", "TOOL_INVALID_REPLY": "INVALID_REPLY",
                         "TOOL_UNAVAILABLE": "SERVICE_UNAVAILABLE", "MODEL_UNAVAILABLE": "SERVICE_UNAVAILABLE"}
ABI_MEASUREMENTS = {
    "syscall_numbers": ("calls", "syscall numbers"),
    "operation_selectors": ("selectors", "operation selectors"),
    "wire_enum_values": ("variants", "ABI enum values or representations"),
    "program_selectors": ("programs", "native launch selectors"),
    "wasi_wire_fields": ("fields", "WASI launch, audit and import query encodings"),
    "bridge_wire_fields": ("fields", "host bridge frame encodings"),
}
WASM_LIMIT_QUERIES = {
    "wasm_interpreter_limits": ("--limits", verify_interpreter_limits, "Wasm interpreter limits"),
    "wasm_module_limits": ("--module-limits", verify_wasm_module_limits, "Wasm module limits"),
    "wasm_launch_limits": ("--launch-limits", verify_wasm_launch_limits, "Wasm launch limits"),
}
NATIVE_UPGRADE_DIRECTIONS = (("rv64", "rv64"), ("amd64", "amd64"), ("rv64", "amd64"), ("amd64", "rv64"))


def sign_qualification(report, key_path):
    key, _ = release_signer(key_path, None)
    signature = sign_ssh(qualification_bytes(report), key, QUALIFICATION_NAMESPACE)
    return {"version": 1, "report": report, "signature": signature.decode("ascii")}


def read_pinned_qualification(options):
    publisher = load_publisher_key(options.qualification_publisher_key)
    report = read_signed_qualification(options.verify_qualification, publisher, expected_sha256=options.qualification_sha256)
    if report.get("revision") != options.revision or options.core_version not in (None, report.get("core_version")):
        raise ValueError("the signed qualification differs from the approved release revision or version")
    native = report.get("native")
    if not isinstance(native, dict):
        raise ValueError("the signed qualification lacks native release measurements")
    sources = (
        ("RV64", "rv64_sha256", native.get("rv64"), "manifest_sha256"),
        ("AMD64", "amd64_sha256", native.get("amd64"), "manifest_sha256"),
        ("Hosted", "manifest_sha256", report, "hosted_manifest_sha256"),
    )
    for label, option, release, field in sources:
        pin = release.get(field) if isinstance(release, dict) else None
        if not isinstance(pin, str) or re.fullmatch(r"[0-9a-f]{64}", pin) is None:
            raise ValueError(f"the signed qualification lacks a valid {label} checksum manifest digest")
        if getattr(options, option) not in (None, pin):
            raise ValueError(f"the signed {label} checksum manifest differs from its approval")
        setattr(options, option, pin)
    return report, sha256(publisher.encode("ascii")).hexdigest()


def confirm_native_abi_measurement(acceptance, field, expected, description):
    profiles = acceptance.get("native_abi") if isinstance(acceptance, dict) else None
    if (not isinstance(profiles, dict) or profiles.keys() != NATIVE_ABI_PROFILES.keys()
            or any(not isinstance(proof, dict) or proof.get(field) != expected for proof in profiles.values())):
        raise ValueError(f"the signed native ABI probes differ from {description}")


def verify_qualification(report, identity, *, previous_hosted_pin=None, previous_qualification=None, hosted_bundle=None):
    if any(report.get(field) != value for field, value in identity.items()):
        raise ValueError("the signed qualification differs from the approved deployment")
    if "previous_qualification" in report and (previous_qualification is None
                                                or report["previous_qualification"] != previous_qualification):
        raise ValueError("the signed upgrade requires its approved previous qualification")
    acceptance = report.get("acceptance")
    if not isinstance(acceptance, dict):
        raise ValueError("the signed qualification lacks deployment observations")
    for field, (_, _, description) in WASM_LIMIT_QUERIES.items():
        hosted_field = f"hosted_{field}"
        if hosted_field not in identity:
            continue
        limits = identity[hosted_field]
        if acceptance.get(hosted_field) != limits:
            raise ValueError(f"the signed report lacks the approved Hosted {description}")
        confirm_native_abi_measurement(acceptance, field, limits, f"the Hosted {description}")
    if "hosted_wasi_command_imports" in identity:
        verify_wasi_command_import_observation(report, identity["hosted_wasi_command_imports"])
    if hosted_bundle is not None and "hosted_wasi_command_import_probe" in identity:
        verify_bundle(hosted_bundle, identity["hosted_manifest_sha256"], qualification=report)
    if "goal_create_support" in identity["native"]["rv64"]:
        support = identity["native"]["rv64"]["goal_create_support"]
        confirm_native_abi_measurement(acceptance, "goal_create_support", support, "the approved goal creation support")
    if previous_hosted_pin is not None:
        confirm_hosted_transition(identity, acceptance.get("hosted_upgrade"), previous_hosted_pin,
                                  identity.get("previous_hosted_publisher_key_sha256"))
        confirm_hosted_reflex_expiry(report)
    if "previous_native" in identity:
        confirm_signed_native_upgrades(identity, acceptance.get("native_upgrade"), acceptance.get("native_abi", {}))
    if "retained_hosted_migration" in identity:
        confirm_retained_hosted_migration(report, acceptance.get("retained_hosted_migration"),
                                          identity["retained_hosted_migration"])
    if "retained_hosted_migrations" in identity:
        approved = identity["retained_hosted_migrations"]
        transitions = acceptance.get("retained_hosted_migrations")
        if not isinstance(transitions, dict) or transitions.keys() != approved.keys():
            raise ValueError("the signed report lacks the retained Hosted migrations")
        for pin, migration in approved.items():
            confirm_retained_hosted_migration(report, transitions[pin], migration)


def verify_additional_qualifications(primary, identity, archives, options, *,
                                     snapshot_archives, coverage_directories, boot_pins, withdrawals=None,
                                     previous_qualification=None):
    seen = {qualification_digest(primary)}
    results = []
    publication = (require_native_publication_retirement(primary["native_device_io"])
                   if options.require_native_publication_retirement else None)
    for path, key in options.additional_qualification:
        path = path.resolve()
        publisher = load_publisher_key(key)
        report = read_signed_qualification(path, publisher)
        digest = qualification_digest(report)
        if digest in seen:
            raise ValueError("the same deployment qualification was supplied more than once")
        verify_qualification(report, identity, previous_hosted_pin=options.previous_hosted_sha256,
                             previous_qualification=previous_qualification, hosted_bundle=options.hosted_bundle)
        scoped_pins = boot_pins.get(path, {})
        verify_saved_boot_pins(report, argparse.Namespace(**(vars(options) | scoped_pins)))
        if report["native_device_equivalence"] != primary["native_device_equivalence"]:
            raise ValueError("the deployment qualifications disagree on logical journal writes and flushes")
        if options.require_archive_digests:
            approved = report.get("release_archives")
            for label, measured in archives.items():
                if archive_approval(approved, label) != measured:
                    raise ValueError(f"the additional qualification differs from the measured {label} archive")
        host = report["qualification"].get("verification_host")
        if (not isinstance(host, dict)
                or any(not isinstance(host.get(field), str) or not host[field]
                       for field in ("system", "architecture", "kernel_release"))):
            raise ValueError("the additional qualification lacks a verification host record")
        seen.add(digest)
        result = {"report_sha256": digest, "verification_host": host,
                  "publisher_key_sha256": sha256(publisher.encode("ascii")).hexdigest()}
        if options.required_journal_filesystems:
            result["verified_native_journal_filesystems"] = require_native_journal_filesystems(
                report["native_device_io"], options.required_journal_filesystems
            )
        if options.require_native_journal_retirement:
            require_native_journal_retirement(report["native_device_io"])
            result["verified_native_journal_retirement"] = True
        if publication is not None:
            if require_native_publication_retirement(report["native_device_io"]) != publication:
                raise ValueError("the deployment qualifications disagree on the recovered publication receipt")
            result["verified_native_publication_retirement"] = True
        if options.required_wasi_command_imports:
            result["verified_wasi_command_imports"] = require_wasi_command_imports(
                report, options.required_wasi_command_imports
            )
        if options.require_wasi_import_approval:
            result["verified_wasi_import_approval"] = True
        if options.require_wasi_import_inspection:
            result["verified_wasi_import_inspection"] = True
        if options.require_snapshot_wasi_import_approval:
            result["verified_snapshot_wasi_import_approval"] = True
        if options.require_snapshot_wasi_import_inspection:
            result["verified_snapshot_wasi_import_inspection"] = True
        if scoped_pins:
            result["verified_boot_pins"] = scoped_pins
        if path in coverage_directories:
            coverage_options = argparse.Namespace(**vars(options))
            coverage_options.native_coverage_directory = coverage_directories[path]
            result["verified_native_coverage"] = verify_saved_native_coverage(report, identity, coverage_options)
        elif options.require_native_coverage_host:
            verify_native_coverage_host(report, host)
        if path in snapshot_archives:
            with TemporaryDirectory(prefix="clv-retained-snapshots-") as work:
                result["verified_native_snapshot_profiles"] = verify_snapshot_collection(
                    report, snapshot_archives[path], Path(work), withdrawals=withdrawals
                )
        results.append(result)
    return results


def linux_distribution(host):
    if not isinstance(host, dict) or host.get("system") != "Linux":
        return None
    distribution = host.get("distribution")
    if not isinstance(distribution, dict):
        return None
    identifier, version = distribution.get("id"), distribution.get("version_id")
    if all(isinstance(value, str) and value for value in (identifier, version)):
        return identifier, version
    return None


def require_qualification_distributions(primary, additional, required):
    hosts = [primary["qualification"].get("verification_host"),
             *(entry["verification_host"] for entry in additional)]
    measured = {distribution for host in hosts if (distribution := linux_distribution(host)) is not None}
    missing = {tuple(pair) for pair in required} - measured
    if missing:
        names = ", ".join(f"{identifier} {version}" for identifier, version in sorted(missing))
        raise ValueError(f"the approved release lacks a signed qualification for {names}")
    return [{"id": identifier, "version_id": version} for identifier, version in sorted(measured)]


def open_deployment_sources(options, sources, *, approved_archives=None, previous_qualification=None):
    archive_receipts = {}
    archive_dir = None
    if options.qualify_paired or approved_archives is not None or previous_qualification is not None:
        archive_dir = Path(sources.enter_context(TemporaryDirectory(prefix="clv-release-archives-")))

    def open_bundle(label, path, unpack, **kwargs):
        is_directory = path.is_dir()
        approval = None if approved_archives is None else archive_approval(approved_archives, label)
        if previous_qualification is not None and label.startswith("previous-"):
            previous = archive_approval(previous_qualification.get("release_archives"), label.removeprefix("previous-"))
            if approval not in (None, previous):
                raise ValueError(f"the signed {label} archive differs from the previous qualification")
            approval = previous
        if is_directory and approval is not None:
            raise ValueError(f"the signed {label} archive requires a compressed archive")
        if archive_dir is not None and not is_directory:
            private = snapshot(path, archive_dir / f"{label}.tar.gz", None if approval is None else approval["sha256"],
                               maximum=MAX_RELEASE_ARCHIVE_BYTES)
            path = private.path
            measured = {"sha256": private.digest, "bytes": path.stat().st_size}
            if approval is not None and approval != measured:
                raise ValueError(f"the {label} archive differs from the signed measurement")
            archive_receipts[label] = measured
        return sources.enter_context(unpack(path, **kwargs))

    options.rv64_bundle = open_bundle("rv64", options.rv64_bundle, native_bundle_directory, expected=options.rv64_sha256)
    options.amd64_bundle = open_bundle("amd64", options.amd64_bundle, native_bundle_directory, expected=options.amd64_sha256)
    options.hosted_bundle = open_bundle("hosted", options.hosted_bundle, hosted_bundle_directory)
    if options.previous_native:
        previous = []
        for arch, bundle, pin in options.previous_native:
            if arch not in ("rv64", "amd64"):
                raise ValueError("expected rv64 or amd64 for a previous native release")
            path = open_bundle(f"previous-{arch}", Path(bundle), native_bundle_directory, expected=pin)
            previous.append((arch, path, pin))
        options.previous_native = previous
    if options.previous_hosted_bundle is not None:
        options.previous_hosted_bundle = open_bundle("previous-hosted", options.previous_hosted_bundle, hosted_bundle_directory)
    if options.retained_hosted_migration:
        migrations = options.retained_hosted_migration
        if len({pin for _, pin in migrations}) != len(migrations):
            raise ValueError("the same retained Hosted manifest was supplied more than once")
        retained = []
        for bundle, pin in migrations:
            if re.fullmatch(r"[a-f0-9]{64}", pin) is None:
                raise ValueError("a retained Hosted migration requires an approved manifest digest")
            label = "retained-hosted-migration" if len(migrations) == 1 else f"retained-hosted-migration-{pin}"
            path = open_bundle(label, Path(bundle), hosted_bundle_directory)
            retained.append((path, pin))
        options.retained_hosted_migration = retained
    if options.retained_native_sdk:
        retained = []
        targets = set()
        for abi, arch, bundle, pin in options.retained_native_sdk:
            if arch not in ("rv64", "amd64") or re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", abi) is None:
                raise ValueError("a retained SDK requires an ABI version and a native architecture")
            if (abi, arch) in targets:
                raise ValueError(f"duplicate retained SDK for {abi} {arch}")
            targets.add((abi, arch))
            label = f"sdk-{abi}-{arch}"
            path = open_bundle(label, Path(bundle), native_bundle_directory, expected=pin)
            retained.append((abi, arch, path, pin))
        options.retained_native_sdk = retained
    return archive_receipts


def native_qemu_profiles(kvm):
    profiles = [("rv64", "tcg"), ("amd64", "tcg")]
    if kvm:
        profiles.append(("amd64", "kvm"))
    return profiles


def verify_uefi_snapshot_receipts(acceptance):
    snapshots = acceptance.get("native_snapshots")
    if not isinstance(snapshots, dict):
        return
    uefi = {name for name in snapshots if re.fullmatch(r"amd64-(tcg|kvm)-(optical|usb)", name)}
    if not uefi:
        return
    expected = {f"amd64-{accel}-{medium}" for accel in ("tcg", "kvm") if f"amd64-{accel}" in snapshots
                for medium in ("optical", "usb")}
    firmware = acceptance.get("amd64_uefi")
    if uefi != expected or not isinstance(firmware, dict):
        raise ValueError("the deployment lacks matching UEFI snapshot and boot receipts")
    measurements = {"image_sha256": firmware.get("image_sha256"), "efi_loader_sha256": firmware.get("efi_loader_sha256"),
                    "code_sha256": firmware.get("firmware_code_sha256"),
                    "initial_variables_sha256": firmware.get("firmware_variables_sha256")}
    if any(not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None
           for digest in measurements.values()):
        raise ValueError("the AMD64 firmware boot lacks matching snapshot measurements")
    for name in sorted(uefi):
        _, accel, medium = name.split("-")
        saved = saved_native_snapshot(snapshots, name)
        restored = snapshots[name].get("restored") if isinstance(snapshots[name], dict) else None
        boot = saved.get("uefi")
        if (saved.get("version") not in (3, 4) or saved.get("accel") != accel or saved.get("arch") != "amd64"
                or not isinstance(boot, dict) or boot.get("medium") != medium
                or any(boot.get(field) != digest for field, digest in measurements.items())
                or not isinstance(boot.get("variables_sha256"), str)
                or re.fullmatch(r"[0-9a-f]{64}", boot["variables_sha256"]) is None
                or not isinstance(restored, dict) or restored.get("offline_goal_recovered") is not True
                or any(restored.get(field) != saved.get(field) for field in SNAPSHOT_RESTORE_FIELDS)):
            raise ValueError(f"the {name} snapshot differs from the measured UEFI boot or restore")


def verify_uboot_snapshot_receipt(acceptance):
    snapshots = acceptance.get("native_snapshots")
    if not isinstance(snapshots, dict) or "rv64-tcg-uboot" not in snapshots:
        return
    entry = snapshots["rv64-tcg-uboot"]
    saved = saved_native_snapshot(snapshots, "rv64-tcg-uboot")
    restored = entry.get("restored") if isinstance(entry, dict) else None
    firmware = saved.get("uboot")
    if (saved.get("version") != 5 or saved.get("arch") != "rv64" or saved.get("accel") != "tcg"
            or not isinstance(firmware, dict) or firmware.get("medium") != "uboot-extlinux"
            or any(not isinstance(firmware.get(field), str) or re.fullmatch(r"[0-9a-f]{64}", firmware[field]) is None
                   for field in ("code_sha256", "image_sha256", "kernel_image_sha256"))
            or not isinstance(restored, dict) or restored.get("offline_goal_recovered") is not True
            or any(restored.get(field) != saved.get(field) for field in SNAPSHOT_RESTORE_FIELDS)):
        raise ValueError("the RV64 U-Boot snapshot differs from its measured restore")
    for name in ("wasi_command", *PORTABLE_SCORE_INPUTS):
        sample = acceptance.get(name)
        boot = sample.get("rv64_uboot") if isinstance(sample, dict) else None
        if isinstance(boot, dict) and (boot.get("firmware") != firmware
                                      or boot.get("opensbi_sha256") != saved.get("opensbi_sha256")):
            raise ValueError("the RV64 U-Boot snapshot differs from the measured WASI boot")


def verify_snapshot_tree_receipts(snapshots, expected, *, microvm_block=False):
    if not isinstance(snapshots, dict) or not snapshots:
        raise ValueError("the deployment lacks its approved tree journal snapshots")
    for profile, entry in snapshots.items():
        saved = saved_native_snapshot(snapshots, profile)
        restored = entry.get("restored") if isinstance(entry, dict) else None
        if saved.get("board") == "microvm" and not microvm_block:
            if "tree_journal" in saved or isinstance(restored, dict) and "tree_journal" in restored:
                raise ValueError(f"the {profile} snapshot has an unexpected tree journal")
            continue
        journal = saved.get("tree_journal")
        if (saved.get("version") not in (4, 5, 6, FIRECRACKER_SNAPSHOT_VERSION)
                or not isinstance(journal, dict) or journal.get("sha256") != expected
                or journal.get("read_only") is not True or not isinstance(restored, dict)
                or restored.get("tree_journal") != journal or restored.get("offline_goal_recovered") is not True):
            raise ValueError(f"the {profile} snapshot differs from the approved read-only tree journal")


def requested_snapshot_limits(options):
    return {name: value for name, value in (("fuel", options.snapshot_wasi_fuel),
                                            ("reply_bytes", options.snapshot_wasi_reply_bytes)) if value is not None}


def snapshot_command_samples(report, options):
    field = "snapshot_wasi_command_result_sha256"
    imports_field = "snapshot_wasi_imports_sha256"
    pin = report.get(field)
    imports_pin = report.get(imports_field)
    requested_imports = getattr(options, imports_field, None)
    if (field not in report and "snapshot_wasi_arguments" not in report
            and "snapshot_wasi_limits" not in report and imports_field not in report
            and options.snapshot_wasi_command_result_sha256 is None and requested_imports is None):
        return None
    if (not isinstance(pin, str) or re.fullmatch(r"[0-9a-f]{64}", pin) is None
            or options.snapshot_wasi_command_result_sha256 not in (None, pin)):
        raise ValueError("the deployment lacks the approved WASI command snapshot digest")
    if (imports_field in report and (not isinstance(imports_pin, str) or re.fullmatch(r"[0-9a-f]{64}", imports_pin) is None)
            or requested_imports not in (None, imports_pin)):
        raise ValueError("the deployment differs from the approved WASI snapshot imports")
    if report.get("offline_goal_policy") != 1:
        raise ValueError("WASI command snapshots require the offline goal policy")
    arguments = report.get("snapshot_wasi_arguments", [])
    if not isinstance(arguments, list) or options.snapshot_wasi_arg not in ([], arguments):
        raise ValueError("the deployment differs from the approved WASI snapshot arguments")
    limits = report.get("snapshot_wasi_limits", {})
    if (not isinstance(limits, dict) or set(limits) - {"fuel", "reply_bytes"}
            or any(type(value) is not int for value in limits.values())
            or any(limits.get(name) != value for name, value in requested_snapshot_limits(options).items())):
        raise ValueError("the deployment differs from the approved WASI snapshot limits")
    samples = {}
    for arch, bundle in (("rv64", options.rv64_bundle), ("amd64", options.amd64_bundle)):
        release = boot_bundle(bundle, report["native"][arch]["manifest_sha256"])
        samples[arch] = verify_snapshot_sample(
            packaged_snapshot_sample(release, None, result_pin=pin, arguments=arguments, imports_pin=imports_pin, **limits)
        )
    if any(samples["rv64"].get(key) != samples["amd64"].get(key)
           for key in ("module_sha256", "module_bytes", "input_sha256", "input_bytes", "input_format")):
        raise ValueError("the native bundles differ in their approved WASI command or input")
    return samples


def snapshot_model_import_pin(report, model, arch):
    acceptance = report.get("acceptance")
    score = acceptance.get(model) if isinstance(acceptance, dict) else None
    runs = score.get("native") if isinstance(score, dict) else None
    if isinstance(runs, list):
        for run in runs:
            if isinstance(run, dict) and run.get("architecture") == arch and "runtime_imports_sha256" in run:
                return measured_digest(run, f"{arch} {model} WASI import digest", "runtime_imports_sha256")
    return None


def verify_wasi_snapshot_receipts(report, snapshots, *, require_queued=False, command_samples=None,
                                  require_import_approval=False, require_import_inspection=False):
    model = required_snapshot_model(report)
    require_import_inspection = snapshot_import_required(report, "inspection") or require_import_inspection
    require_import_approval = snapshot_import_required(report, "approval") or require_import_approval or require_import_inspection
    if not isinstance(snapshots, dict) or not snapshots:
        if command_samples is not None:
            raise ValueError("the deployment lacks snapshots of the approved WASI command")
        if model is not None:
            raise ValueError("the deployment lacks snapshots of the selected WASI scoring sample")
        if require_queued:
            raise ValueError("the deployment lacks snapshots with queued WASI replies")
        if require_import_approval:
            raise ValueError("the deployment lacks snapshots with approved WASI imports")
        return
    measured = 0
    for profile, entry in snapshots.items():
        saved = saved_native_snapshot(snapshots, profile)
        restored = entry.get("restored") if isinstance(entry, dict) else None
        restored_sample = restored.get("wasi_sample") if isinstance(restored, dict) else None
        inspection = saved.get("wasi_import_inspection")
        restored_inspection = restored.get("wasi_import_inspection") if isinstance(restored, dict) else None
        has_inspection = ("wasi_import_inspection" in saved
                          or isinstance(restored, dict) and "wasi_import_inspection" in restored)
        child = saved.get("wasi_reply_child")
        if require_queued or "wasi_reply_child" in saved:
            if (not isinstance(child, str) or re.fullmatch(r"0x[0-9a-f]{16}", child) is None
                    or "suspended_child" in saved or "wasi_sample" not in saved):
                raise ValueError(f"the {profile} snapshot lacks a verified queued WASI reply")
        has_reply = "wasi_reply" in saved or isinstance(restored, dict) and "wasi_reply" in restored
        if ("wasi_sample" not in saved and restored_sample is None and not has_reply
                and model is None and command_samples is None and not require_import_approval and not has_inspection):
            continue
        sample = verify_snapshot_sample(saved.get("wasi_sample"))
        if (not isinstance(restored, dict) or sample != restored_sample or restored.get("offline_goal_recovered") is not True
                or child != restored.get("wasi_reply_child")):
            raise ValueError(f"the {profile} snapshot differs from its measured WASI sample")
        if require_import_approval and "imports_sha256" not in sample:
            raise ValueError(f"the {profile} snapshot lacks a required WASI import approval")
        if require_import_inspection or has_inspection:
            arch = profile.partition("-")[0]
            if (report["native"][arch].get("measures_wasi_import_digest") is not True
                    or inspection != restored_inspection):
                raise ValueError(f"the {profile} snapshot differs from its saved WASI inspection")
            verify_snapshot_wasi_inspection(sample, inspection)
            if inspection["child_id"] == saved.get("suspended_child", child):
                raise ValueError(f"the {profile} snapshot reused its WASI inspection child")
        if command_samples is not None:
            arch = profile.split("-", 1)[0]
            if sample != command_samples.get(arch) or saved.get("arch") != arch or restored.get("arch") != arch:
                raise ValueError(f"the {profile} snapshot differs from the approved WASI command")
        else:
            approved = report.get(sample["name"])
            if (sample["name"] == APPROVED_WASI_COMMAND or not isinstance(approved, dict)
                    or (model is not None and sample["name"] != model)
                    or any(sample[field] != approved.get(field) for field in ("module_sha256", "input_sha256"))):
                raise ValueError(f"the {profile} snapshot differs from its measured WASI sample")
            if ("imports_sha256" in sample and sample["imports_sha256"]
                    != snapshot_model_import_pin(report, sample["name"], profile.partition("-")[0])):
                raise ValueError(f"the {profile} snapshot imports differ from the qualified model")
        if has_reply or model is not None or command_samples is not None or require_import_approval:
            verify_snapshot_wasi_reply(sample, saved.get("wasi_reply"))
            verify_snapshot_wasi_reply(sample, restored.get("wasi_reply"))
        measured += 1
    if measured not in (0, len(snapshots)):
        raise ValueError("the deployment lacks a WASI sample receipt for every snapshot profile")


def verify_snapshot_library_receipts(snapshots, *, required=False):
    if not isinstance(snapshots, dict) or not snapshots:
        if required:
            raise ValueError("the deployment lacks snapshots with QEMU library measurements")
        return
    for profile, entry in snapshots.items():
        if profile == FIRECRACKER_SNAPSHOT_PROFILE:
            continue
        runtime = saved_native_snapshot(snapshots, profile).get("runtime")
        restored = entry.get("restored") if isinstance(entry, dict) else None
        saved = runtime.get("qemu_libraries") if isinstance(runtime, dict) else None
        recovered = restored.get("qemu_libraries") if isinstance(restored, dict) else None
        if required or saved is not None or recovered is not None:
            if saved is None or approved_qemu_libraries(saved) != recovered:
                raise ValueError(f"the {profile} snapshot lacks matching QEMU library measurements")


def verify_snapshot_cpu_receipts(snapshots, *, required=False):
    if not isinstance(snapshots, dict) or not snapshots:
        if required:
            raise ValueError("the deployment lacks snapshots with QEMU CPU measurements")
        return
    for profile, entry in snapshots.items():
        if profile == FIRECRACKER_SNAPSHOT_PROFILE:
            continue
        saved = saved_native_snapshot(snapshots, profile)
        runtime = saved.get("runtime")
        restored = entry.get("restored") if isinstance(entry, dict) else None
        original = runtime.get("qemu_cpu") if isinstance(runtime, dict) else None
        recovered = restored.get("qemu_cpu") if isinstance(restored, dict) else None
        if required or original is not None or recovered is not None:
            arch = profile.partition("-")[0]
            if original is None or saved.get("arch") != arch or approved_qemu_cpu(original, arch) != recovered:
                raise ValueError(f"the {profile} snapshot lacks matching QEMU CPU measurements")


def verify_snapshot_resource_receipts(snapshots, *, required=False):
    if not isinstance(snapshots, dict) or not snapshots:
        if required:
            raise ValueError("the deployment lacks snapshots with delegated resource limits")
        return
    for profile, entry in snapshots.items():
        saved = saved_native_snapshot(snapshots, profile)
        restored = entry.get("restored") if isinstance(entry, dict) else None
        try:
            original = snapshot_resource_receipt(saved, required=required)
            recovery = snapshot_resource_receipt(restored if isinstance(restored, dict) else {}, required=required)
            if (original is None) != (recovery is None):
                raise ValueError("snapshot lacks one resource measurement")
        except ValueError as error:
            raise ValueError(f"the {profile} {error}") from error


def check_wasi_import_approval_bundles(report, options, *, require_native_inspection=False):
    build = verify_bundle(options.hosted_bundle, report["hosted_manifest_sha256"])["build"]
    if build.get("wasi_command_import_approval") != 1 or build.get("native_wasi_import_approval") not in (1, 2):
        raise ValueError("the packaged Hosted sandbox and Goal Machine must support WASI import approval")
    for arch, bundle in (("rv64", options.rv64_bundle), ("amd64", options.amd64_bundle)):
        release = boot_bundle(bundle, report["native"][arch]["manifest_sha256"])
        if not supports_wasi_import_approval(release.identity):
            raise ValueError(f"the packaged {arch} worker must support WASI import approval")
        if require_native_inspection and report["native"][arch].get("measures_wasi_import_digest") is not True:
            raise ValueError(f"the packaged {arch} worker must support WASI import inspection")


def verify_unleashed_boot_receipt(report, options):
    qemu_pin = getattr(options, "rv64_unleashed_qemu_sha256", None)
    if (qemu_pin is None and report_value(report, "acceptance", "simd_score", "rv64_unleashed_sd") is None
            and report_value(report, "acceptance", "unleashed_network") is None):
        return
    native = report["native"]["rv64"]
    publisher = load_publisher_key(options.native_publisher_key) if options.native_publisher_key is not None else None
    bundle = boot_bundle(options.rv64_bundle, native["manifest_sha256"], verify_files=True, publisher_key=publisher)
    approved = qualified_unleashed_qemu_digest(report, bundle, require_reproducible=options.require_reproducible)
    if qemu_pin not in (None, approved):
        raise ValueError("the signed Unleashed SD boot differs from the approved QEMU executable")
    verify_unleashed_publication_receipt(report, bundle, approved)
    verify_unleashed_network_receipt(report, bundle, approved)


def verify_unleashed_network_receipt(report, bundle, qemu_pin):
    observed = report_value(report, "acceptance", "unleashed_network")
    release = bundle.identity
    if "unleashed_gem_boot_data" not in release and observed is None:
        return
    if release.get("unleashed_gem_boot_data") is not True or not isinstance(observed, dict):
        raise ValueError("the approved GEM SD release requires a measured native MCP call")
    firmware = unleashed_sd_firmware(release)
    expected = {"architecture": "rv64", "accelerator": "tcg", "board": "sifive_u", "transport": "native-network",
                "state": "finished", "readiness": "guest-shell", "qemu_sha256": qemu_pin, "broker_session": None,
                "kernel_sha256": bundle.kernel_sha256, "initrd_sha256": bundle.initrd_sha256,
                "firmware": firmware, "firmware_request": firmware}
    network = observed.get("network")
    if (any(observed.get(key) != value for key, value in expected.items())
            or observed.get("release") != release
            or not isinstance(network, dict)
            or not isinstance(network.get("interface"), str)
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", network["interface"]) is None
            or network != release["native_network"] | {"interface": network["interface"],
                                                        "controller": "gem", "boot_data": "host-ram"}):
        raise ValueError("the signed GEM network receipt differs from the approved SD boot or TLS profile")
    goal = observed.get("goal")
    reply = b"Hello from MCP"
    pin = sha256(reply).hexdigest()
    result = {"definition": "native-search", "operation": "mcp-call", "peer": "primary", "state": "completed",
              "spec_sha256": sha256(UNLEASHED_MCP_GOAL).hexdigest(), "expected_reply_sha256": pin,
              "reply_sha256": pin, "network_reply_sha256": pin, "network_reply_bytes": len(reply),
              "reply_bytes": len(reply), "timeout_ms": 12000,
              "tx_limit": NATIVE_MAX_TRAFFIC, "rx_limit": NATIVE_MAX_TRAFFIC}
    if (not isinstance(goal, dict) or any(goal.get(key) != value for key, value in result.items())
            or any(type(goal.get(f"network_{kind}")) is not int or not 1 <= goal[f"network_{kind}"] <= goal[f"{kind}_limit"]
                   for kind in ("tx", "rx"))):
        raise ValueError("the signed GEM network receipt lacks a completed MCP call with measured traffic")


def verify_unleashed_publication_receipt(report, bundle, qemu_pin):
    sd = bundle.identity["unleashed_sd"]
    evidence = report_value(report, "acceptance", "unleashed_publication")
    if "writable_tree" not in sd and evidence is None:
        return
    if sd.get("writable_tree") != EMPTY_TREE_RECEIPT or not isinstance(evidence, dict):
        raise ValueError("the signed Unleashed qualification lacks a publication from its blank SD journal")
    journal_hex = evidence.get("journal_hex")
    if (not isinstance(journal_hex, str) or len(journal_hex) != 2 * TREE_BYTES
            or re.fullmatch(r"[a-f0-9]+", journal_hex) is None):
        raise ValueError("the signed Unleashed publication lacks its extended journal bytes")
    journal = bytes.fromhex(journal_hex)
    tree = tree_journal_receipt(journal)
    result_pin = sha256(b"approved").hexdigest()
    if tree["generation"] != 1 or tree["revision"] != 2 or latest_tree(journal).contents.files != {b"/work/note.txt": b"approved"}:
        raise ValueError("the qualified Unleashed SD journal differs from the reviewed fixture publication")

    published, restored = (evidence.get(label) for label in ("published", "restored"))
    boot = unleashed_sd_firmware(bundle.identity)
    with TemporaryDirectory(prefix="clv-unleashed-publication-") as temporary:
        copy = snapshot(bundle.directory / sd["file"], Path(temporary) / sd["file"], sd["sha256"], maximum=SD_BYTES)
        copy.path.chmod(0o600)
        derived_pin = replace_writable_tree(copy.path, journal, sd, read_only=True)
    derived = derived_tree_firmware(boot, derived_pin, tree["sha256"], read_only=True)
    common = {"architecture": "rv64", "accelerator": "tcg", "board": "sifive_u", "transport": "standalone",
              "state": "finished", "readiness": "guest-shell", "qemu_sha256": qemu_pin,
              "kernel_sha256": bundle.kernel_sha256, "initrd_sha256": bundle.initrd_sha256}
    storage = {key: tree[key] for key in ("batch_sha256", "checksum", "generation", "revision")}
    for row, firmware, state in ((published, boot, "committed"), (restored, derived, "unchanged")):
        if (not isinstance(row, dict) or any(row.get(key) != value for key, value in common.items())
                or report_value(row, "release", "manifest_sha256") != bundle.identity["manifest_sha256"]
                or row.get("firmware") != firmware or row.get("firmware_request") != firmware
                or report_value(row, "goal", "state") != "completed"
                or row.get("storage") != storage | {"state": state, "medium": "unleashed-sd"}):
            raise ValueError("the Unleashed publication boot receipt differs from the approved SD release or tree")
    owner = published.get("machine_id")
    if (not isinstance(owner, str) or re.fullmatch(r"[a-f0-9]{32}", owner) is None or owner == restored.get("machine_id")
            or report_value(published, "goal", "definition") != "publish-note"
            or report_value(published, "goal", "batch_sha256") != tree["batch_sha256"]
            or report_value(published, "goal", "file_update", "output_sha256") != result_pin
            or report_value(published, "artifact", "sha256") != result_pin
            or any(report_value(published, "tree", key) != value for key, value in tree.items())
            or report_value(published, "tree", "state") != "approved"
            or report_value(restored, "input_tree", "machine_id") != owner
            or report_value(restored, "input_tree", "sha256") != tree["sha256"]
            or report_value(restored, "goal", "definition") != "inspect-tree"
            or report_value(restored, "goal", "sd_tree") != tree):
        raise ValueError("the Unleashed restore differs from the approved publication and journal bytes")


def verify_saved_boot_pins(report, options):
    requested_sample = getattr(options, "snapshot_wasi_sample", None)
    if requested_sample is not None and requested_sample != required_snapshot_model(report):
        raise ValueError("the qualification differs from the selected WASI snapshot sample")
    inspection = getattr(options, "require_wasi_import_inspection", False)
    if inspection or getattr(options, "require_wasi_import_approval", False):
        confirm_wasi_command_import_receipts(report, require_runtime_approval=True, require_native_inspection=inspection)
    if expected_imports := getattr(options, "wasi_imports_sha256", None):
        if report.get("hosted_wasi_command_import_probe") != 1:
            raise ValueError("the signed release lacks measured WASI command import inspection")
        pin = measured_digest(report, "WASI command import digest", "acceptance", "wasi_command",
                              "import_validation", "reply_sha256")
        if pin != expected_imports:
            raise ValueError("the signed WASI command imports differ from their approved digest")
    qemu_pins = {"rv64": options.rv64_qemu_sha256, "amd64": options.amd64_qemu_sha256}
    verify_unleashed_boot_receipt(report, options)
    for sample in report.get("native_device_io", ()):
        arch = sample["architecture"]
        pin = qemu_pins[arch]
        if sample["schema"] >= 2 and pin is not None and sample["qemu_sha256"] != pin:
            raise ValueError(f"the signed {arch} journal measurement differs from the approved QEMU executable")
    acceptance = report.get("acceptance")
    if isinstance(acceptance, dict):
        verify_uefi_snapshot_receipts(acceptance)
        verify_uboot_snapshot_receipt(acceptance)
        command = acceptance.get("wasi_command")
        if requires_confidential_boot_wasi(report) or (isinstance(command, dict) and "packaged_command" in command):
            for arch, directory in (("rv64", options.rv64_bundle), ("amd64", options.amd64_bundle)):
                verify_native_qualification(boot_bundle(directory, report["native"][arch]["manifest_sha256"]), report)
    snapshots = acceptance.get("native_snapshots") if isinstance(acceptance, dict) else None
    qboot_pin = report_value(report, "qualification", "qboot_sha256")
    if getattr(options, "qboot_sha256", None) not in (None, qboot_pin):
        raise ValueError("the signed deployment differs from the approved qboot ROM")
    verify_snapshot_qboot_receipts(snapshots, qboot_pin)
    confirm_firecracker_wasi_receipts(report, expected=getattr(options, "firecracker_sha256", None))
    if report_value(report, "qualification", "firecracker_sha256") is not None:
        amd64 = boot_bundle(options.amd64_bundle, report["native"]["amd64"]["manifest_sha256"])
        if amd64.identity.get("firecracker_pvh") is not True:
            raise ValueError("the AMD64 release does not provide Firecracker PVH support")
    verify_wasi_snapshot_receipts(report, snapshots, require_queued=options.snapshot_wasi_replies,
                                  command_samples=snapshot_command_samples(report, options),
                                  require_import_approval=getattr(options, "require_snapshot_wasi_import_approval", False),
                                  require_import_inspection=getattr(options, "require_snapshot_wasi_import_inspection", False))
    verify_snapshot_library_receipts(snapshots, required=options.pin_snapshot_qemu_libraries)
    verify_snapshot_cpu_receipts(snapshots, required=options.pin_snapshot_qemu_cpu)
    verify_snapshot_resource_receipts(snapshots, required=options.snapshot_systemd_resources)
    if options.tree_journal_sha256 is not None:
        verify_snapshot_tree_receipts(snapshots, options.tree_journal_sha256,
                                      microvm_block=report["native"]["amd64"].get("microvm_virtio_block") is True)
    if not any((options.uefi_code_sha256, options.uefi_vars_sha256,
                options.rv64_uboot_sha256, options.rv64_opensbi_sha256, *qemu_pins.values())):
        return
    if not isinstance(acceptance, dict):
        raise ValueError("the signed report lacks deployment measurements")
    uefi = acceptance.get("amd64_uefi")
    for field, pin in (("firmware_code_sha256", options.uefi_code_sha256),
                       ("firmware_variables_sha256", options.uefi_vars_sha256)):
        if pin is not None and (not isinstance(uefi, dict) or uefi.get(field) != pin):
            raise ValueError("the signed AMD64 UEFI firmware differs from its approval")

    samples = [acceptance[name] for name in ("wasi_command", *PORTABLE_SCORE_INPUTS)
               if isinstance(acceptance.get(name), dict)]
    retained_wasi = acceptance.get("retained_wasi")
    if isinstance(retained_wasi, dict):
        samples.extend(sample for sample in retained_wasi.values() if isinstance(sample, dict))
    direct = [run for sample in samples if isinstance(sample.get("native"), list)
              for run in sample["native"] if isinstance(run, dict)]
    uboot = [sample["rv64_uboot"] for sample in samples if isinstance(sample.get("rv64_uboot"), dict)]
    has_snapshots = "native_snapshots" in acceptance
    snapshots = acceptance.get("native_snapshots")
    uboot_snapshot = saved_native_snapshot(snapshots, "rv64-tcg-uboot")
    firmware = [run.get("firmware") for run in uboot]
    if uboot_snapshot:
        firmware.append(uboot_snapshot.get("uboot"))
    if options.rv64_uboot_sha256 is not None and (not firmware or any(
        not isinstance(boot, dict) or boot.get("code_sha256") != options.rv64_uboot_sha256 for boot in firmware
    )):
        raise ValueError("the signed RV64 U-Boot firmware differs from its approval")
    if options.rv64_opensbi_sha256 is not None:
        runs = [run for run in direct if run.get("architecture") == "rv64"] + uboot
        snapshot_run = saved_native_snapshot(snapshots, "rv64-tcg")
        if "opensbi_sha256" in snapshot_run:
            runs.append(snapshot_run)
        if uboot_snapshot:
            runs.append(uboot_snapshot)
        if not runs or any(run.get("opensbi_sha256") != options.rv64_opensbi_sha256 for run in runs):
            raise ValueError("the signed RV64 OpenSBI firmware differs from its approval")
    for arch, accel in native_qemu_profiles(kvm=True):
        pin = qemu_pins[arch]
        if not has_snapshots or pin is None:
            continue
        name = f"{arch}-{accel}"
        profiles = [name]
        if isinstance(snapshots, dict):
            profiles.extend(f"{name}-{medium}" for medium in ("optical", "usb", "uboot", "microvm")
                            if f"{name}-{medium}" in snapshots)
        for profile in profiles:
            runtime = saved_native_snapshot(snapshots, profile).get("runtime")
            if not isinstance(runtime, dict) or runtime.get("qemu_sha256") != pin:
                raise ValueError(f"the signed {profile} snapshot differs from the approved QEMU executable")
    for arch, pin in qemu_pins.items():
        if pin is None or has_snapshots and not samples:
            continue
        runs = [run for run in direct if run.get("architecture") == arch]
        if arch == "rv64":
            runs.extend(uboot)
        else:
            for sample in samples:
                runs.extend(sample[name] for name in ("amd64_uefi", "hosted_kvm") if isinstance(sample.get(name), dict))
                if isinstance(media := sample.get("amd64_uefi_media"), dict):
                    runs.extend(media.values())
        if not runs or any(not isinstance(run, dict) or run.get("qemu_sha256") != pin for run in runs):
            raise ValueError(f"the signed {arch} WASI runs differ from the approved QEMU executable")


def check_identity(hosted, manifest_sha256, rv64, amd64, expected_revision=None, expected_version=None, *,
                   rv64_pin=None, amd64_pin=None, require_reproducible=False,
                   native_publisher=None, hosted_publisher=None):
    hosted_receipt = verify_bundle(hosted, manifest_sha256, publisher_key=hosted_publisher)
    build = hosted_receipt["build"]
    if require_reproducible and build.get("rebuild_verified") is not True:
        raise ValueError("Hosted lacks an independently verified rebuild")
    revision = build["git_revision"]
    version = build["core_kernel_version"]
    if expected_revision is not None and revision != expected_revision:
        raise ValueError("the deployment source revision differs")
    if expected_version is not None and version != expected_version:
        raise ValueError("the deployment kernel version differs")
    module = build.get("portable_classifier_sha256")
    if module is None:
        raise ValueError("the Hosted release lacks its portable classifier")
    counter = build.get("portable_file_counter_sha256")
    counter_limit = build.get("file_counter_input_bytes")
    words = build.get("portable_word_counter_sha256")
    stream = build.get("portable_stream_sha256")
    score_models = {
        name: {"module_sha256": build.get(f"{name}_module_sha256"), "input_sha256": build.get(f"{name}_input_sha256")}
        for name in PORTABLE_SCORE_INPUTS
    }
    offline = build.get("offline_goal_policy")
    abi = build.get("core_abi_version")
    abi_source = build.get("core_abi_source_sha256")
    cargo_lock = hosted_receipt.get("cargo_lock_sha256")
    compatible = build.get("compatible_abi_versions")
    case_set = build.get("native_policy_cases_sha256")
    network_cases = build.get("native_network_cases_sha256")
    launch_limits = portable_launch_limits(build)
    identities = {}
    for expected, bundle, approved in (("rv64", rv64, rv64_pin), ("amd64", amd64, amd64_pin)):
        native = boot_bundle(bundle, approved, verify_files=True, publisher_key=native_publisher)
        release = native.identity
        if require_reproducible and release.get("rebuild_verified") is not True:
            raise ValueError(f"{expected} lacks an independently verified rebuild")
        if native.arch != expected:
            raise ValueError(f"{expected} bundle target differs")
        if (release["revision"] != revision or release["version"] != version
                or release.get("local_rank", {}).get("sha256") != module):
            raise ValueError(f"{expected} bundle source, version or portable module differs")
        if (counter is not None and release.get("text_bytes", {}).get("sha256") != counter
                or release.get("file_counter_input_bytes") != counter_limit):
            raise ValueError(f"{expected} portable file counter differs from the Hosted release")
        if words is not None and release.get("text_words", {}).get("sha256") != words:
            raise ValueError(f"{expected} portable word counter differs from the Hosted release")
        if stream is not None and release.get("wasi_stream", {}).get("sha256") != stream:
            raise ValueError(f"{expected} portable stdio module differs from the Hosted release")
        for name, approved_model in score_models.items():
            native_model = release.get(name, {})
            if (native_model.get("sha256") != approved_model["module_sha256"]
                    or native_model.get("input", {}).get("sha256") != approved_model["input_sha256"]):
                raise ValueError(f"{expected} packaged {name} differs from the Hosted release")
        if offline is not None and release.get("offline_goal_policy") != offline:
            raise ValueError(f"{expected} offline goal policy differs from the Hosted release")
        if abi is not None and release.get("abi_version") != abi:
            raise ValueError(f"{expected} shared ABI differs from the Hosted release")
        if abi_source is not None and release.get("abi_source_sha256") != abi_source:
            raise ValueError(f"{expected} ABI sources differ from the Hosted release")
        if release.get("cargo_lock_sha256") != cargo_lock:
            raise ValueError(f"{expected} workspace Cargo.lock differs from the Hosted release")
        if release.get("compatible_abi_versions") != compatible:
            raise ValueError(f"{expected} ABI compatibility differs from the Hosted release")
        if case_set is not None and release.get("native_policy_cases_sha256") != case_set:
            raise ValueError(f"{expected} policy case roster differs from the Hosted release")
        if release.get("native_network_cases_sha256") != network_cases:
            raise ValueError(f"{expected} network case roster differs from the Hosted release")
        if portable_launch_limits(native.metadata) != launch_limits:
            raise ValueError(f"{expected} portable launch limits differ from the Hosted release")
        identity = {"manifest_sha256": release["manifest_sha256"], "kernel_sha256": native.kernel_sha256,
                    "initrd_sha256": native.initrd_sha256}
        if "publisher_key_sha256" in release:
            identity["publisher_key_sha256"] = release["publisher_key_sha256"]
        if stream is not None:
            identity["wasi_stream_input_sha256"] = release["wasi_stream"]["input"]["sha256"]
        for field in ("goal_create_layouts", "goal_create_support", "microvm_virtio_block",
                      "native_model_checkpoint_ceiling", "confidential_boot_input"):
            if field in release:
                identity[field] = release[field]
        if requires_internal_wasi({"core_version": version}) and "internal_boot_input" in release:
            identity["internal_boot_input"] = release["internal_boot_input"]
        if requires_secret_wasi(version) and "secret_boot_input" in release:
            identity["secret_boot_input"] = release["secret_boot_input"]
        if "native_abi_probe" in release:
            probe = release["native_abi_probe"]
            identity["native_abi_probe_sha256"] = probe["sha256"]
            for field in ("measures_wasi_command_imports", "measures_wasi_import_digest"):
                if probe.get(field) is True:
                    identity[field] = True
        if "native_read_grant" in release:
            identity["native_read_grant_sha256"] = release["native_read_grant"]["sha256"]
        if "publication_programs" in release:
            identity["publication_programs"] = release["publication_programs"]
        if "native_sdk" in release:
            sdk = release["native_sdk"]
            if require_reproducible and not sdk["rebuild_verified"]:
                raise ValueError(f"{expected} lacks an independently verified native SDK")
            identity["native_sdk_sha256"] = sdk["sha256"]
            for name in score_models:
                if sdk.get(f"{name}_rebuild_verified"):
                    identity[f"native_sdk_{name}_rebuild_verified"] = True
        if "native_network" in release:
            identity["network"] = release["native_network"]
        if "native_organizer" in release:
            identity["organizer_plan_sha256"] = release["native_organizer"]["plan_sha256"]
        identities[native.arch] = identity
    if stream is not None and len({item["wasi_stream_input_sha256"] for item in identities.values()}) != 1:
        raise ValueError("the native releases have different sealed stdio inputs")
    if len({"native_abi_probe_sha256" in item for item in identities.values()}) != 1:
        raise ValueError("both native releases must publish their ABI probes together")
    import_probes = {"measures_wasi_command_imports" in item for item in identities.values()}
    if len(import_probes) != 1 or True in import_probes and "wasi_command_imports" not in build:
        raise ValueError("the paired releases must publish a common WASI command import measurement")
    if len({"measures_wasi_import_digest" in item for item in identities.values()}) != 1:
        raise ValueError("both native releases must publish their WASI import digest query together")
    if identities["rv64"].get("goal_create_support") != identities["amd64"].get("goal_create_support"):
        raise ValueError("the native releases declare different goal creation support")
    if len({"native_read_grant_sha256" in item for item in identities.values()}) != 1:
        raise ValueError("both native releases must publish their read-grant executables together")
    native_sdks = {item.get("native_sdk_sha256") for item in identities.values()}
    if len(native_sdks) != 1:
        raise ValueError("the paired native releases must carry the same SDK archive")
    if len({"publication_programs" in entry for entry in identities.values()}) != 1:
        raise ValueError("the paired native releases must agree on packaged publication programs")
    launcher_manifest = build.get("launcher_manifest_sha256")
    publication_backup = build.get("publication_backup")
    report = {"core_version": version, "revision": revision, "hosted_version": build["hosted_version"],
            "hosted_manifest_sha256": hosted_receipt["manifest_sha256"], "module_sha256": module,
            "core_abi_version": abi, "abi_source_sha256": abi_source,
            "native_policy_cases_sha256": case_set, "native_network_cases_sha256": network_cases,
            "file_counter_sha256": counter, "word_counter_sha256": words,
            "launcher_manifest_sha256": launcher_manifest, "wasi_stream_sha256": stream,
            "publication_input": build.get("publication_input"), "offline_goal_policy": offline,
            "native_tree_input": build.get("native_tree_input"),
            "publication_backup": publication_backup, "native": identities}
    if counter_limit is not None:
        report["file_counter_input_bytes"] = counter_limit
    if "publisher_key_sha256" in hosted_receipt:
        report["hosted_publisher_key_sha256"] = hosted_receipt["publisher_key_sha256"]
    if "outcome_programs" in hosted_receipt:
        report["hosted_outcome_retry"] = hosted_receipt["outcome_programs"]
    if "workspace_programs" in hosted_receipt:
        report["hosted_workspace_review"] = hosted_receipt["workspace_programs"]
    if cargo_lock is not None:
        report["cargo_lock_sha256"] = cargo_lock
    if compatible is not None:
        report["compatible_abi_versions"] = compatible
    if build.get("native_wasi_sample") == 1:
        report["hosted_native_wasi_sample"] = 1
    if "portable_interpreter_limits" in build:
        report["hosted_wasm_interpreter_limits"] = build["portable_interpreter_limits"]
    if "portable_module_limits" in build:
        report["hosted_wasm_module_limits"] = build["portable_module_limits"]
    if "portable_launch_limits_probe" in build:
        report["hosted_wasm_launch_limits"] = launch_limits
    if "wasi_command_imports" in build:
        report["hosted_wasi_command_imports"] = build["wasi_command_imports"]
    if "wasi_command_import_probe" in build:
        report["hosted_wasi_command_import_probe"] = build["wasi_command_import_probe"]
    if build.get("confidential_goal_policy") == 1:
        report["hosted_confidential_goal_policy"] = 1
    if build.get("native_confidential_wasi") == 1:
        report["hosted_confidential_wasi"] = 1
    if requires_internal_wasi(report) and build.get("native_internal_wasi") == 1:
        report["hosted_internal_wasi"] = 1
    for name, model in score_models.items():
        sdk_checks = {f"native_sdk_{name}_rebuild_verified" in item for item in identities.values()}
        if len(sdk_checks) != 1:
            raise ValueError(f"the paired native releases differ in {name} rebuild evidence")
        if model["module_sha256"] is not None:
            report[name] = model
            if True in sdk_checks:
                model["sdk_rebuild_verified"] = True
    sdk, = native_sdks
    if sdk is not None:
        report["native_sdk_sha256"] = sdk
    return report


def previous_native_identity(report, inputs, *, publisher_key=None, qualification=None):
    paired = {}
    identities = set()
    for architecture, directory, pin in inputs:
        if architecture not in report["native"] or architecture in paired:
            raise ValueError("expected one previous bundle for each native architecture")
        bundle = boot_bundle(Path(directory).resolve(), pin, verify_files=True, publisher_key=publisher_key)
        if qualification is not None:
            verify_native_qualification(bundle, qualification)
        if bundle.arch != architecture:
            raise ValueError("the previous native bundle has a different architecture")
        identity = bundle.identity
        compatible = identity.get("compatible_abi_versions")
        identities.add((identity["revision"], identity["version"], identity.get("abi_version"),
                        identity.get("abi_source_sha256"), identity.get("cargo_lock_sha256"),
                        None if compatible is None else tuple(compatible)))
        paired[architecture] = {"manifest_sha256": identity["manifest_sha256"],
                                "kernel_sha256": bundle.kernel_sha256, "initrd_sha256": bundle.initrd_sha256,
                                "offline_goal_policy": identity.get("offline_goal_policy"),
                                "extended_tree": bool(bundle.metadata.get("extended_tree_template"))}
        if "native_abi_probe" in identity:
            probe = identity["native_abi_probe"]
            paired[architecture]["native_abi_probe_sha256"] = probe["sha256"]
            if identity["abi_version"] == report["core_abi_version"] and probe.get("measures_wasi_command_imports") is True:
                paired[architecture]["measures_wasi_command_imports"] = True
            if probe.get("measures_wasi_import_digest") is True:
                paired[architecture]["measures_wasi_import_digest"] = True
        if "native_read_grant" in identity:
            paired[architecture]["native_read_grant_sha256"] = identity["native_read_grant"]["sha256"]
        if "publication_programs" in identity:
            paired[architecture]["publication_programs"] = identity["publication_programs"]
        if "goal_create_support" in identity:
            paired[architecture]["goal_create_support"] = identity["goal_create_support"]
        if "publisher_key_sha256" in identity:
            paired[architecture]["publisher_key_sha256"] = identity["publisher_key_sha256"]
    if (paired.keys() != report["native"].keys() or len(identities) != 1
            or len({"publication_programs" in entry for entry in paired.values()}) != 1):
        raise ValueError("the previous native bundles must come from one paired release")
    if paired["rv64"].get("goal_create_support") != paired["amd64"].get("goal_create_support"):
        raise ValueError("the previous native bundles declare different goal creation support")
    (revision, version, abi, abi_source, cargo_lock, compatible), = identities
    if revision == report["revision"]:
        raise ValueError("the previous native bundles must differ from the candidate revision")
    previous = {"revision": revision, "core_version": version, "abi_version": abi,
                "abi_source_sha256": abi_source, "native": paired}
    if cargo_lock is not None:
        previous["cargo_lock_sha256"] = cargo_lock
    if compatible is not None:
        previous["compatible_abi_versions"] = list(compatible)
    return previous


def preserve_goal_create_support(candidate, previous):
    old = previous["native"]["rv64"].get("goal_create_support")
    if old is None:
        return None
    new = candidate["native"]["rv64"].get("goal_create_support")
    if new is None:
        raise ValueError("the candidate drops the published goal creation support measurement")
    if old["layout_bitmap"] & new["layout_bitmap"] != old["layout_bitmap"]:
        raise ValueError("the candidate drops previously advertised goal creation layouts")
    if old["egress_bitmap"] & new["egress_bitmap"] != old["egress_bitmap"]:
        raise ValueError("the candidate drops previously advertised goal egress policies")
    if new["maximum_request_bytes"] < old["maximum_request_bytes"]:
        raise ValueError("the candidate reduces the advertised goal creation request capacity")
    return {"previous": old, "candidate": new}


def verify_abi_continuity(candidate, previous):
    old, new = previous["abi_version"], candidate["core_abi_version"]
    old_source, new_source = previous["abi_source_sha256"], candidate["abi_source_sha256"]
    if not all((old, new, old_source, new_source)):
        raise ValueError("ABI continuity requires versioned ABI sources in both releases")
    if old == new and old_source != new_source:
        raise ValueError("the ABI sources changed without an ABI version change")
    previous_versions = [*previous.get("compatible_abi_versions", ()), old]
    candidate_versions = {*candidate.get("compatible_abi_versions", ()), new}
    dropped = [version for version in previous_versions if version not in candidate_versions]
    if dropped:
        raise ValueError(f"the candidate drops previously advertised ABI versions {', '.join(dropped)}")
    result = {"previous_abi_version": old, "candidate_abi_version": new, "preserved_abi_versions": previous_versions}
    if support := preserve_goal_create_support(candidate, previous):
        result["goal_create_support"] = support
    probes = sorted(arch for arch, release in previous["native"].items()
                    if release.get("measures_wasi_import_digest") is True)
    if any(candidate["native"][arch].get("measures_wasi_import_digest") is not True for arch in probes):
        raise ValueError("the candidate drops a previously measured WASI import digest query")
    if probes:
        result["preserved_wasi_import_digest_architectures"] = probes
    return result


def abi_version_argument(value):
    try:
        validate_compatible_abi_versions([], value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected a three-part native ABI version") from error
    return value


def require_abi_versions(release, versions):
    advertised = [*release.get("compatible_abi_versions", ()), release["core_abi_version"]]
    if missing := sorted(set(versions) - set(advertised)):
        raise ValueError(f"the approved release lacks required native ABI versions {', '.join(missing)}")
    if any("native_abi_probe_sha256" not in boot for boot in release["native"].values()):
        raise ValueError("requiring native ABI versions needs a measured ABI probe on both architectures")
    return [version for version in advertised if version in versions]


def preserve_wasm_profile(candidate, previous_build):
    published = {
        "wasm_interpreter_limits": previous_build.get("portable_interpreter_limits"),
        "wasm_module_limits": previous_build.get("portable_module_limits"),
        "wasm_launch_limits": (portable_launch_limits(previous_build)
                               if "portable_launch_limits_probe" in previous_build else None),
    }
    comparisons = {}
    for field, previous in published.items():
        if previous is None:
            continue
        current = candidate.get(f"hosted_{field}")
        description = WASM_LIMIT_QUERIES[field][2]
        if current is None:
            raise ValueError(f"the candidate drops the published {description}")
        reduced = [name for name, limit in previous.items() if current[name] < limit]
        if reduced:
            raise ValueError(f"the candidate reduces {description}: {', '.join(reduced)}")
        comparisons[field] = {"previous": previous, "candidate": current}
    if "wasi_command_imports" in previous_build:
        previous = previous_build["wasi_command_imports"]
        current = candidate.get("hosted_wasi_command_imports")
        if current is None:
            raise ValueError("the candidate drops the published WASI command import inventory")
        if missing := sorted(set(previous) - set(current)):
            raise ValueError(f"the candidate drops published WASI command imports: {', '.join(missing)}")
        comparisons["wasi_command_imports"] = {"previous": previous, "candidate": current}
    return comparisons


def sdk_abi_sources(bundle, expected):
    archive = read_limited(Path(bundle) / NATIVE_SDK_ARCHIVE, NATIVE_SDK_MAX_BYTES)
    if sha256(archive).hexdigest() != expected:
        raise ValueError("the native SDK differs from its approved archive")
    prefix = "crates/clv-abi/src/"
    sources = {}
    try:
        with open_tar(fileobj=BytesIO(archive), mode="r:") as sdk:
            for entry in sdk:
                if not entry.name.startswith(prefix) or not entry.name.endswith(".rs"):
                    continue
                name = entry.name.removeprefix(prefix)
                if name in sources or entry.type != REGTYPE or entry.sparse is not None:
                    raise ValueError(f"the native SDK has an invalid ABI source {entry.name}")
                with sdk.extractfile(entry) as source:
                    sources[name] = source.read()
    except TarError as error:
        raise ValueError("invalid native SDK archive") from error
    if "lib.rs" not in sources:
        raise ValueError("the native SDK lacks its canonical ABI source")
    return sources


def abi_integer(literal):
    return int(literal.replace(b"_", b""), 16 if literal.startswith(b"0x") else 10)


def abi_word(expression):
    value, _, shift = expression.partition(b"<<")
    if shift:
        bits = abi_integer(shift.strip())
        if bits >= 64:
            raise ValueError("a native SDK register flag shifts outside a 64-bit word")
        return abi_integer(value.strip()) << bits
    base, _, offset = expression.partition(b"-")
    base = base.strip()
    number = (1 << 64) - 1 if base == b"usize::MAX" else abi_integer(base)
    return number - (abi_integer(offset.strip()) if offset else 0)


def register_constants(data, pattern):
    declaration = rb"(?m)^[ \t]*pub[ \t]+const[ \t]+(" + pattern + rb")\b"
    names = re.findall(declaration, data)
    entries = re.findall(declaration + rb"[ \t]*:[ \t]*usize[ \t]*=[ \t]*(" + ABI_WORD + rb")[ \t]*;", data)
    numbers = {name.decode("ascii"): abi_word(expression) for name, expression in entries}
    if len(names) != len(numbers) or any(not 0 <= number < 1 << 64 for number in numbers.values()):
        raise ValueError("the native SDK register values must use unique names and numeric constants")
    return numbers


def wire_enum_values(sources):
    declaration = rb"(?m)^#\[repr\((usize|u8|u16|u32|u64)\)\]\s*pub enum (\w+)\s*\{([^{}]*)\}"
    variant = rb"\s*([A-Z][a-zA-Z0-9_]*)\s*(?:=\s*(" + ABI_WORD + rb"|" + ABI_ENUM_REFERENCES + rb"))?\s*"
    references = register_constants(sources.get("lib.rs", b""), ABI_ENUM_REFERENCES)
    enums, values = set(), {}
    for data in sources.values():
        for representation, name, body in re.findall(declaration, data):
            if name not in ABI_WIRE_ENUMS:
                continue
            enum = name.decode("ascii")
            if enum in enums:
                raise ValueError(f"the native SDK declares the ABI enum {enum} twice")
            enums.add(enum)
            body = re.sub(rb"(?m)//[^\r\n]*|^[ \t]*#\[default\]", b"", body)
            bits = 64 if representation == b"usize" else int(representation[1:])
            number, assigned = -1, set()
            for entry in body.strip().removesuffix(b",").split(b","):
                match = re.fullmatch(variant, entry)
                if match is None:
                    raise ValueError(f"the native SDK has an unrecognized variant in {enum}")
                member, expression = match.groups()
                if expression is None:
                    number += 1
                else:
                    reference = references.get(expression.decode("ascii"))
                    number = abi_word(expression) if reference is None else reference
                key = f"{enum}::{member.decode('ascii')}"
                if key in values or number in assigned or not 0 <= number < 1 << bits:
                    raise ValueError(f"the native SDK has an invalid ABI value for {key}")
                values[key] = (representation, number)
                assigned.add(number)
    return values


def program_selectors(data):
    tables = re.findall(rb"(?m)^programs!\s*\{([^{}]*)\}", data)
    if not tables:
        return {}
    if len(tables) != 1:
        raise ValueError("the native SDK declares the program selector table twice")
    table = re.sub(rb"//[^\r\n]*", b"", tables[0]).strip().removesuffix(b",")
    selectors, labels = {}, set()
    for number, row in enumerate(table.split(b",")):
        match = re.fullmatch(rb'\s*([A-Z][A-Za-z0-9_]*)\s*=>\s*"([a-z0-9_-]+)"\s*', row)
        if match is None or number >= 256:
            raise ValueError("the native SDK has an invalid program selector table")
        variant, label = (item.decode("ascii") for item in match.groups())
        if variant in selectors or label in labels:
            raise ValueError(f"the native SDK repeats program {label}")
        labels.add(label)
        selectors[variant] = (number, label)
    return selectors


def numeric_wire_fields(data, pattern):
    declaration = rb"(?m)^[ \t]*(?:pub[ \t]+)?const[ \t]+(" + pattern + rb")\b"
    names = re.findall(declaration, data)
    numeric = declaration + rb"\s*:\s*(u8|u16|usize)\s*=\s*(" + ABI_WORD + rb")\s*;"
    fields = {}
    for name, representation, expression in re.findall(numeric, data):
        value = abi_word(expression)
        bits = 64 if representation == b"usize" else int(representation[1:])
        if not 0 <= value < 1 << bits:
            raise ValueError(f"the native SDK field {name.decode('ascii')} is outside its wire width")
        fields[name.decode("ascii")] = (representation, value)
    if len(fields) != len(names):
        raise ValueError("the native SDK has duplicate or unrecognized numeric wire fields")
    return fields


def wasi_wire_fields(data):
    fields = numeric_wire_fields(data, ABI_WASI_FIELDS)
    declaration = rb"(?m)^[ \t]*(?:pub[ \t]+)?const[ \t]+(" + ABI_WASI_RANGES + rb")\b"
    names = re.findall(declaration, data)
    ranges = {}
    for name, start, end in re.findall(
        declaration + rb"\s*:\s*core::ops::Range<usize>\s*=\s*([0-9]+)\s*\.\.\s*([0-9]+)\s*;", data
    ):
        first, last = int(start), int(end)
        if first >= last:
            raise ValueError(f"the native SDK WASI range {name.decode('ascii')} is empty")
        ranges[name.decode("ascii")] = ("range", first, last)
    if len(ranges) != len(names):
        raise ValueError("the native SDK has duplicate or unrecognized WASI audit ranges")
    return fields | ranges


def verify_hosted_bridge_tags(source, fields):
    expected = {name: (HOSTED_BRIDGE_ALIASES.get(name, name), fields[name][1]) for name in ABI_BRIDGE_TAGS if name in fields}
    hosted_tags = {tag for tag, _ in expected.values()}
    try:
        declarations = ast.parse(read_limited(source, 64 * 1024)).body
    except SyntaxError as error:
        raise ValueError("the packaged Hosted bridge protocol is invalid Python") from error
    observed = {}
    for declaration in declarations:
        if not isinstance(declaration, ast.Assign) or len(declaration.targets) != 1:
            continue
        target, = declaration.targets
        if not isinstance(target, ast.Name) or target.id not in hosted_tags:
            continue
        value = declaration.value
        if target.id in observed or not isinstance(value, ast.Constant) or type(value.value) is not int:
            raise ValueError(f"the packaged Hosted bridge has an invalid tag for {target.id}")
        observed[target.id] = value.value
    if changed := sorted(name for name, (tag, value) in expected.items() if observed.get(tag) != value):
        raise ValueError(f"the packaged Hosted bridge changes native wire tags: {', '.join(changed)}")
    return {"matching_tags": len(expected)}


def sdk_abi_contract(bundle, expected):
    sources = sdk_abi_sources(bundle, expected)
    numbers = register_constants(sources["lib.rs"], rb"SYS_[A-Z0-9_]+")
    if not numbers or len(numbers) != len(set(numbers.values())):
        raise ValueError("the native SDK syscall numbers must be unique numeric constants")
    selectors = {f"{name}::{selector}": value for name, data in sources.items()
                 if name in ABI_REGISTER_SELECTORS
                 for selector, value in register_constants(data, ABI_REGISTER_SELECTORS[name]).items()}
    return {"syscall_numbers": numbers, "operation_selectors": selectors, "wire_enum_values": wire_enum_values(sources),
            "program_selectors": program_selectors(sources.get("program.rs", b"")),
            "wasi_wire_fields": wasi_wire_fields(sources.get("wasm.rs", b"")),
            "bridge_wire_fields": numeric_wire_fields(sources.get("bridge.rs", b""), ABI_BRIDGE_FIELDS)}


def paired_sdk_contract(inputs):
    sdks = {arch: boot_bundle(path, pin).identity.get("native_sdk") for arch, path, pin in inputs}
    if all(sdk is None for sdk in sdks.values()):
        return None
    if any(sdk is None for sdk in sdks.values()) or len({sdk["sha256"] for sdk in sdks.values()}) != 1:
        raise ValueError("the native SDK pair differs in its archive")
    rv64 = next(path for arch, path, _ in inputs if arch == "rv64")
    return sdk_abi_contract(rv64, sdks["rv64"]["sha256"])


def verify_preserved_abi_values(old, new, release, description):
    if changed := sorted(name for name, number in old.items() if new.get(name) != number):
        raise ValueError(f"the candidate changes {description} from {release}: {', '.join(changed)}")


def verify_sdk_continuity(report, options):
    inputs = {"the previous release": options.previous_native}
    for version, arch, path, pin in options.retained_native_sdk or ():
        inputs.setdefault(version, []).append((arch, path, pin))
    sources = {}
    for release, pair in inputs.items():
        if contract := paired_sdk_contract(pair):
            sources[release] = contract
    if not sources:
        return {}
    if "native_sdk_sha256" not in report:
        raise ValueError("the candidate lacks the native SDK needed to compare ABI values")
    candidate = sdk_abi_contract(options.rv64_bundle, report["native_sdk_sha256"])
    result = {}
    if candidate["bridge_wire_fields"] and report.get("launcher_manifest_sha256") is not None:
        bridge = options.hosted_bundle / LAUNCHER_DIRECTORY / "bridge_protocol.py"
        result["hosted_bridge"] = verify_hosted_bridge_tags(bridge, candidate["bridge_wire_fields"])
    for field, (unit, description) in ABI_MEASUREMENTS.items():
        current = candidate[field]
        counts = {}
        for release, contract in sources.items():
            previous = contract[field]
            verify_preserved_abi_values(previous, current, release, description)
            counts[release] = {f"preserved_{unit}": len(previous), f"candidate_{unit}": len(current)}
        if previous := counts.pop("the previous release", None):
            result[field] = previous
        if counts:
            result[f"retained_{field}"] = counts
    return result


def retained_native_identity(report, inputs, *, publisher_key=None, expected_refusals=()):
    groups = {abi: [] for abi in report.get("compatible_abi_versions", ())}
    if not set(expected_refusals) <= groups.keys():
        raise ValueError("an expected SDK refusal must name an advertised compatible ABI")
    for abi, arch, bundle, pin in inputs:
        if abi not in groups:
            raise ValueError(f"ABI {abi} is outside the candidate's advertised compatibility list")
        groups[abi].append((arch, bundle, pin))
    releases = {}
    for abi, group in groups.items():
        if len(group) != 2:
            raise ValueError(f"ABI {abi} requires one retained RV64 SDK and one retained AMD64 SDK")
        release = previous_native_identity(report, group, publisher_key=publisher_key)
        if release["abi_version"] != abi or any("native_read_grant_sha256" not in entry for entry in release["native"].values()):
            raise ValueError(f"the retained {abi} bundles must match the ABI and contain measured readers")
        release["reader_expectation"] = "abi-version-refused" if abi in expected_refusals else "file-grant"
        releases[abi] = release
    return releases


def retained_wasi_inputs(inputs, *, worker_refusals=None, measure_worker_imports=False):
    identities = {}
    sources = {}
    workers = {}
    for abi, arch, directory, pin in inputs:
        bundle = boot_bundle(directory, pin)
        sample = bundle.identity.get("linear_score")
        if sample is None:
            raise ValueError(f"the retained {abi} {arch} bundle lacks its measured WASI sample")
        stdin = sample["input"]
        identity = {"module_sha256": sample["sha256"], "input_sha256": stdin["sha256"]}
        if identities.setdefault(abi, identity) != identity:
            raise ValueError(f"the retained {abi} WASI samples differ between architectures")
        sources[abi] = bundle.directory / sample["name"], bundle.directory / stdin["name"]
        if worker_refusals is not None:
            worker = bundle.identity.get("portable_worker")
            if worker is None:
                raise ValueError(f"the retained {abi} {arch} package lacks its original native WASI worker")
            expected_reads = 0 if abi in worker_refusals else sample["bytes"] + stdin["bytes"]
            plan = workers.setdefault(abi, {"expectation": "abi-version-refused" if abi in worker_refusals else "completed",
                                            "read_bytes": expected_reads, "native": {}})
            if plan["read_bytes"] != expected_reads:
                raise ValueError(f"the retained {abi} WASI sample sizes differ between architectures")
            plan["native"][arch] = worker["sha256"]
            if measure_worker_imports and expected_reads and supports_wasi_import_approval(bundle.identity):
                plan.setdefault("import_approval_architectures", []).append(arch)
                if supports_wasi_import_inspection(bundle.identity):
                    plan.setdefault("import_inspection_architectures", []).append(arch)
    if worker_refusals is not None and not set(worker_refusals) <= workers.keys():
        raise ValueError("a WASI worker refusal requires a retained SDK pair for that ABI")
    for plan in workers.values():
        for field in ("import_approval_architectures", "import_inspection_architectures"):
            if field in plan:
                plan[field].sort()
    return identities, sources, workers


def verify_policy_receipts(report, options):
    from verify_native_policy import qualify

    cases = report["native_policy_cases_sha256"]
    if cases is None or report["abi_source_sha256"] is None:
        raise ValueError("policy qualification requires measured ABI and case inputs in the deployment")
    measured = qualify(((Path(path), pin) for path, pin in options.policy_receipt),
                       revision=report["revision"], require_kvm=options.require_policy_kvm,
                       expected_cases=cases)
    if (measured["core_version"] != report["core_version"]
            or measured["abi_version"] != report["core_abi_version"]
            or measured["abi_source_sha256"] != report["abi_source_sha256"]):
        raise ValueError("policy evidence differs from the measured deployment")
    return measured


def verify_network_receipts(report, options):
    from verify_native_network import qualify

    roster = report["native_network_cases_sha256"]
    if roster is None:
        raise ValueError("network qualification requires a measured network case roster")
    identity = {"revision": report["revision"], "core_version": report["core_version"],
                "abi_version": report["core_abi_version"], "abi_source_sha256": report["abi_source_sha256"]}
    expected = roster if options.verify_qualification else None
    measured = qualify(((Path(path), pin) for path, pin in options.native_network_receipt),
                       identity, require_kvm=options.require_network_kvm, expected_roster=expected)
    if measured["roster_sha256"] != roster:
        raise ValueError("the verified network case roster differs from the approved deployment")
    return measured


def saved_native_receipt_arguments(directory, qualified):
    approved_profiles = set(NATIVE_ABI_PROFILES.values())
    inputs = []
    for field, roster in (("native_policy", "platforms"), ("native_network", "profiles")):
        measured = qualified.get(field)
        rows = measured.get(roster) if isinstance(measured, dict) else None
        if not isinstance(rows, list) or not rows:
            raise ValueError(f"the signed report lacks the {field.replace('_', ' ')} receipt inventory")
        receipts = []
        for row in rows:
            if not isinstance(row, dict):
                raise ValueError("the signed report has an invalid native receipt entry")
            arch, accel, pin = (row.get(key) for key in ("architecture", "accelerator", "receipt_sha256"))
            if (not all(isinstance(value, str) for value in (arch, accel, pin)) or (arch, accel) not in approved_profiles
                    or re.fullmatch(r"[0-9a-f]{64}", pin) is None):
                raise ValueError("the signed report has an invalid native receipt profile or digest")
            filename = "policy.json"
            if field == "native_network":
                mode = row.get("mode")
                if not isinstance(mode, str) or re.fullmatch(r"[a-z0-9-]{1,48}", mode) is None:
                    raise ValueError("the signed report has an invalid native network receipt mode")
                filename = f"network-{mode}.json"
            receipts.append((directory / f"{arch}-{accel}" / filename, pin))
        inputs.append(receipts)
    return tuple(inputs)


def verify_saved_native_coverage(qualified, report, options):
    if options.native_coverage_directory is not None:
        options.policy_receipt, options.native_network_receipt = saved_native_receipt_arguments(
            options.native_coverage_directory, qualified
        )
        options.require_policy_kvm = options.require_network_kvm = True
    coverage = (("native_policy", options.policy_receipt, verify_policy_receipts),
                ("native_network", options.native_network_receipt, verify_network_receipts))
    verified = {}
    for field, receipts, verify in coverage:
        if not receipts:
            continue
        if qualified.get(field) != verify(report, options):
            raise ValueError(f"the saved {field.replace('_', ' ')} receipts differ from the signed qualification")
        verified[field] = len(receipts)
    if options.require_native_coverage_host:
        verify_native_coverage_host(qualified, qualified["qualification"].get("verification_host"))
    return verified


def verify_native_coverage_host(report, host):
    expected = linux_distribution(host)
    if expected is None:
        raise ValueError("native coverage verification requires a measured Linux distribution and version")
    distribution = " ".join(expected)
    for field, roster in (("native_policy", "platforms"), ("native_network", "profiles")):
        evidence = report.get(field)
        rows = evidence.get(roster) if isinstance(evidence, dict) else None
        if (not isinstance(rows, list) or not rows or any(
                not isinstance(row, dict) or linux_distribution(row.get("verification_host")) != expected
                for row in rows)):
            raise ValueError(f"the {field.replace('_', ' ')} receipts must record execution on {distribution}")


def verify_firmware(report, result_sha256, options):
    amd64 = report["native"]["amd64"]
    command = [sys.executable, "-B", ROOT / "tests/verify_amd64_media.py", options.amd64_bundle,
               "--firmware-code", options.uefi_code, "--firmware-vars", options.uefi_vars,
               "--revision", report["revision"], "--manifest-sha256", amd64["manifest_sha256"],
               "--require-reproducible", "--check-contents", "--usb", "--json"]
    if options.uefi_code_sha256 is not None:
        command.extend(["--firmware-code-sha256", options.uefi_code_sha256])
    if options.uefi_vars_sha256 is not None:
        command.extend(["--firmware-vars-sha256", options.uefi_vars_sha256])
    if options.managed_uefi:
        command.extend(["--managed", "--rv64-bundle", options.rv64_bundle,
                        "--rv64-sha256", report["native"]["rv64"]["manifest_sha256"]])
    if options.file_experiment:
        command.append("--file-experiment")
    if options.experiment_resources:
        command.append("--experiment-resources")
    hosted_input = (options.managed_uefi and report["native_tree_input"] == 1
                    and report["file_counter_sha256"] is not None)
    if hosted_input:
        command.extend(["--hosted-bundle", options.hosted_bundle, "--hosted-sha256",
                        report["hosted_manifest_sha256"], "--bubblewrap", options.bubblewrap])
    environment = os.environ | {"CLV_AMD64_ACCEL": "kvm" if options.kvm else "tcg"}
    executed = run(command, capture_output=True, timeout=160, env=environment)
    if executed.returncode:
        raise ValueError(f"AMD64 firmware acceptance failed {executed.stderr.decode(errors='replace').strip()}")
    observed = json.loads(executed.stdout)
    score = observed["score"].to_bytes(4, "little", signed=True)
    if (observed["manifest_sha256"] != amd64["manifest_sha256"]
            or observed["initrd_sha256"] != amd64["initrd_sha256"]
            or observed["kernel_sha256"] != amd64["kernel_sha256"]
            or sha256(score).hexdigest() != result_sha256):
        raise ValueError("the UEFI deployment differs from the measured AMD64 release and portable result")
    if options.managed_uefi:
        ranks = observed["managed_rank"]
        tree = observed["managed_tree"]
        recovered = tree["rv64"]
        if (set(ranks) != {"optical", "usb"}
                or any(result["result_sha256"] != result_sha256 for result in ranks.values())
                or recovered["kernel_sha256"] != report["native"]["rv64"]["kernel_sha256"]
                or recovered["tree_sha256"] != tree["tree_sha256"]):
            raise ValueError("managed UEFI goal or journal recovery differs from the paired deployment")
        if recovered["file_measurements"] != tree["file_measurements"]:
            raise ValueError("the paired native guests measured different recovered firmware bytes")
    if hosted_input:
        modules = {"bytes": report["file_counter_sha256"], "words": report["word_counter_sha256"]}
        for metric, module in modules.items():
            measured = tree["file_measurements"].get(metric)
            if module is not None and (measured is None or measured["module_sha256"] != module):
                raise ValueError(f"the firmware input result lacks the approved {metric} module")
        origin = tree["hosted_input_source"]
        if (tree["hosted_file_measurements"] != tree["file_measurements"]
                or origin["backup_sha256"] != tree["backup_sha256"]
                or origin["tree_sha256"] != tree["tree_sha256"]
                or origin["approved_machine_id"] != tree["approved_source"]
                or origin["source_machine_id"] != tree["producer"]):
            raise ValueError("the Hosted measurement does not bind the recovered firmware file")
    if options.file_experiment:
        experiment = observed["managed_tree"]["file_experiment"]
        required = {("rv64", "tcg"), ("amd64", "tcg")}
        if options.kvm:
            required.add(("amd64", "kvm"))
        platforms = {(trial["architecture"], trial["accelerator"]) for trial in experiment["trials"]}
        tree = observed["managed_tree"]
        measured = tree["file_measurements"]["words"]
        for trial in experiment["trials"]:
            native = report["native"][trial["architecture"]]
            if (trial["bundle_sha256"] != native["manifest_sha256"]
                    or trial["kernel_sha256"] != native["kernel_sha256"]
                    or trial["initrd_sha256"] != native["initrd_sha256"]
                    or trial["approved_machine_id"] != tree["approved_source"]
                    or trial["source_machine_id"] != tree["producer"]
                    or trial["backup_sha256"] != tree["backup_sha256"]
                    or trial["result_sha256"] != measured["result_sha256"]
                    or options.experiment_resources and trial["host_usage"] is None):
                raise ValueError("the file experiment trial differs from its measured release or input")
        measured_mode = experiment.get("measured_resources") is True
        samples = 2 if measured_mode else 1
        if measured_mode:
            repeats = experiment["repeated_measurements"]
            covered = {(sample["architecture"], sample["accelerator"]) for sample in repeats}
            if (not options.experiment_resources or experiment.get("signed_shards") is not True
                    or len(experiment["source_reports"]) != len(required)
                    or len(experiment["source_shards"]) != len(required)
                    or covered != required or len(repeats) != len(required)
                    or any(len(sample["trials"]) != samples for sample in repeats)):
                raise ValueError("measured firmware acceptance requires one signed shard and two trials per profile")
        if (platforms != required or len(experiment["trials"]) != samples * len(required)
                or experiment["module_sha256"] != report["word_counter_sha256"]):
            raise ValueError("the file experiment differs from the paired native release matrix")
    return observed


def measure_native_devices(report, options):
    from verify_native_device_io import verify

    qemu_pins = {"rv64": options.rv64_qemu_sha256, "amd64": options.amd64_qemu_sha256}
    samples = []
    for arch, directory in (("rv64", options.rv64_bundle), ("amd64", options.amd64_bundle)):
        boot = report["native"][arch]
        accelerators = ("tcg", "kvm") if arch == "amd64" and options.kvm else ("tcg",)
        for accelerator in accelerators:
            try:
                result = verify(directory, boot["manifest_sha256"], accelerator, qemu_pin=qemu_pins[arch],
                                work_dir=options.native_journal_work_dir,
                                approved_filesystems=options.required_journal_filesystems,
                                require_retirement=options.require_native_journal_retirement,
                                require_publication_retirement=options.require_native_publication_retirement)
                confirm_native_device_profile(report, result, arch, accelerator)
            except (AssertionError, ValueError) as error:
                raise ValueError(f"native journal measurement failed on {arch}-{accelerator}: {error}") from error
            samples.append(result)
    return samples


def verify_native_recovery(report, options):
    pins = {arch: entry["manifest_sha256"] for arch, entry in report["native"].items()}
    command = [sys.executable, "-B", ROOT / "tests/verify_native_pair.py", options.rv64_bundle,
               options.amd64_bundle, "--first-sha256", pins["rv64"], "--second-sha256", pins["amd64"],
               "--revision", report["revision"], "--json"]
    if options.native_publisher_key is not None:
        command.extend(("--first-publisher-key", options.native_publisher_key,
                        "--second-publisher-key", options.native_publisher_key))
    accelerator = "kvm" if options.kvm else "tcg"
    environment = os.environ | {"CLV_AMD64_ACCEL": accelerator}
    if options.qualify_standalone:
        environment["CARGO_NET_OFFLINE"] = "true"
    result = run(command, capture_output=True, timeout=160, env=environment)
    if result.returncode:
        raise ValueError(f"native recovery acceptance failed {result.stderr.decode(errors='replace').strip()}")
    evidence = json.loads(result.stdout)
    publisher_keys = {arch: entry["publisher_key_sha256"] for arch, entry in report["native"].items()
                      if "publisher_key_sha256" in entry}
    directions = {(row["source"], row["target"]) for row in evidence["directions"]}
    if (evidence["revision"] != report["revision"] or evidence["core_version"] != report["core_version"]
            or evidence["manifests"] != pins or evidence.get("publisher_keys", {}) != publisher_keys
            or evidence["amd64_accelerator"] != accelerator
            or directions != {("rv64", "amd64"), ("amd64", "rv64")}):
        raise ValueError("the native recovery evidence differs from the paired release")
    qualified = report | {"acceptance": {"native_recovery": evidence}}
    confirm_native_tree_rollbacks(qualified)
    confirm_native_checkpoint_classification(qualified)
    return evidence


def managed_bridge_command(phase, args, timeout, *, machine=None, expected_status=0):
    bridge = [sys.executable, "-Bu", ROOT / "platforms/qemu-riscv64-virt/host_bridge.py"]
    result = run([*bridge, *args], capture_output=True, timeout=timeout)
    if result.returncode != expected_status:
        detail = result.stderr.decode(errors="replace").strip()[-4096:]
        state = ""
        if machine is not None:
            path = machine / "machine.json"
            if path.is_file():
                receipt = decode_json(read_limited(path, 64 * 1024))
                summary = {"state": receipt.get("state"), "readiness": receipt.get("readiness"),
                           "steps": report_value(receipt, "goal", "steps_completed"),
                           "failure": report_value(receipt, "goal", "failure"), "storage": receipt.get("storage")}
                state = "\n" + json.dumps(summary, sort_keys=True)
        raise ValueError(f"the {phase} exited with status {result.returncode}{state}\n{detail}")
    return result


def unleashed_goal(phase, bundle, options, machine, *args):
    launch = ["--unleashed-sd", "--standalone", "--bundle", bundle.directory.resolve(),
              "--bundle-sha256", bundle.identity["manifest_sha256"],
              "--qemu-executable", options.rv64_unleashed_qemu.resolve(), "--qemu-sha256", options.rv64_unleashed_qemu_sha256,
              "--lease-ms", "75000", "--machine-dir", machine]
    if options.native_publisher_key is not None:
        launch.extend(("--bundle-publisher-key", options.native_publisher_key.resolve()))
    managed_bridge_command(f"Unleashed SD {phase}", [*launch, *args], 79, machine=machine)
    return decode_json(read_limited(machine / "machine.json", 64 * 1024))


def qualify_unleashed_publication(report, options):
    manifest = report["native"]["rv64"]["manifest_sha256"]
    publisher = load_publisher_key(options.native_publisher_key) if options.native_publisher_key is not None else None
    bundle = boot_bundle(options.rv64_bundle, manifest, publisher_key=publisher, verify_files=True)
    sd = bundle.identity["unleashed_sd"]
    if "writable_tree" not in sd:
        return None
    if sd["writable_tree"] != EMPTY_TREE_RECEIPT:
        raise ValueError("Unleashed publication qualification requires a blank writable SD journal")
    with TemporaryDirectory(prefix="clv-unleashed-publication-") as temporary:
        directory = Path(temporary)
        producer, reader = directory / "producer", directory / "reader"
        saved = unleashed_goal("publication", bundle, options, producer, "--run-goal", "publish-note", "--retain-tree")
        pin = measured_digest(saved, "retained SD tree", "tree", "sha256")
        exported = directory / "tree.img"
        approve_and_export_tree("Unleashed SD", producer, pin, exported)
        restored = unleashed_goal("read-only handoff", bundle, options, reader, "--run-goal", "inspect-tree",
                                  "--tree-from-machine", producer, "--tree-sha256", pin)
        return {"published": decode_json(read_limited(producer / "machine.json", 64 * 1024)),
                "restored": restored,
                "journal_hex": read_limited(exported, TREE_BYTES).hex()}


def approve_and_export_tree(phase, producer, pin, exported):
    managed_bridge_command(f"{phase} tree approval", ["--approve-tree", producer, "--tree-sha256", pin], 8, machine=producer)
    managed_bridge_command(f"{phase} tree export", ["--export-tree", producer, "--tree-sha256", pin, "--output", exported], 8,
                           machine=producer)


def firecracker_comparison_launches(report, options):
    manifest = report["native"]["amd64"]["manifest_sha256"]
    publisher = load_publisher_key(options.native_publisher_key)
    bundle = boot_bundle(options.amd64_bundle, manifest, publisher_key=publisher, verify_files=True)
    if bundle.identity.get("firecracker_pvh") is not True:
        raise ValueError("Firecracker requires a release with PVH boot support")
    pc = next(sample for sample in report["native_device_io"]
              if (sample["architecture"], sample["accelerator"]) == ("amd64", "kvm"))
    firecracker = ["--firecracker-executable", options.firecracker_executable.resolve(),
                   "--firecracker-sha256", options.firecracker_sha256]
    qemu = ["--qemu-sha256", pc["qemu_sha256"]]
    launch = ["--arch", "amd64", "--accel", "kvm", "--standalone", "--bundle", bundle.directory.resolve(),
              "--bundle-sha256", manifest, "--bundle-publisher-key", options.native_publisher_key.resolve(),
              "--lease-ms", "12000", "--systemd-resources"]

    return {"firecracker": [*launch, *firecracker], "qemu": [*launch, *qemu]}


def firecracker_comparison_goal(launch, machine, definition, *args):
    managed_bridge_command(definition, [*launch, "--machine-dir", machine, "--run-goal", definition, *args],
                           16, machine=machine)
    return decode_json(read_limited(machine / "machine.json", 64 * 1024))


def qualify_firecracker_publication(launches):

    with TemporaryDirectory(prefix="clv-firecracker-publication-") as temporary:
        root = Path(temporary)
        producer = root / "producer"
        saved = firecracker_comparison_goal(launches["firecracker"], producer, "publish-note", "--retain-tree", "--extended-tree")
        pin = measured_digest(saved, "retained Firecracker journal digest", "tree", "sha256")
        exported = root / "tree.img"
        approve_and_export_tree("Firecracker", producer, pin, exported)
        inspect = ("inspect-tree", "--tree-from-machine", producer, "--tree-sha256", pin)
        return {"published": decode_json(read_limited(producer / "machine.json", 64 * 1024)),
                "restored": firecracker_comparison_goal(launches["firecracker"], root / "firecracker", *inspect),
                "qemu_restored": firecracker_comparison_goal(launches["qemu"], root / "qemu", *inspect),
                "journal_hex": read_limited(exported, TREE_BYTES).hex()}


def qualify_firecracker_checkpoint(launches):
    evidence = {}
    with TemporaryDirectory(prefix="clv-firecracker-checkpoint-") as temporary:
        root = Path(temporary)
        for phase, operation, source, target in FIRECRACKER_CHECKPOINT_HANDOFFS:
            producer, inspector, consumer = (root / f"{phase}-{name}" for name in ("producer", "inspector", "consumer"))
            paused = firecracker_comparison_goal(launches[source], producer, "pause-search",
                                                 "--scratch-checkpoint", "--retain-checkpoint")
            pin = measured_digest(paused, "paused Firecracker checkpoint digest", "checkpoint", "sha256")
            transfer = ("--checkpoint-from-machine", producer, "--checkpoint-sha256", pin)
            inspected = firecracker_comparison_goal(launches[target], inspector, "inspect-search", *transfer)
            settled = firecracker_comparison_goal(launches[target], consumer, operation, *transfer)
            result = managed_bridge_command("reconcile checkpoint", ["--reconcile-checkpoint", producer,
                                            "--consumer-machine", consumer, "--checkpoint-sha256", pin], 8)
            claim = decode_json(result.stdout)["checkpoint"]
            retry = root / f"{phase}-repeat"
            refused = managed_bridge_command("repeat checkpoint claim", [*launches[source], "--machine-dir", retry,
                                             "--run-goal", operation, *transfer], 16, machine=retry, expected_status=2)
            if (retry.exists() or b"expected an available checkpoint with the specified SHA-256" not in refused.stderr
                    or (consumer / "checkpoint.img").exists()
                    or sha256(read_limited(producer / "checkpoint.img", LOCAL_CHECKPOINT_BYTES)).hexdigest() != pin):
                raise ValueError(f"the Firecracker checkpoint {phase} handoff did not preserve its single claim")
            evidence[phase] = {"paused": paused, "inspected": inspected, "settled": settled,
                               "claim": claim, "repeat_refused": True}
    return evidence


def qualify_unleashed_network(report, options):
    manifest = report["native"]["rv64"]["manifest_sha256"]
    publisher = load_publisher_key(options.native_publisher_key) if options.native_publisher_key is not None else None
    bundle = boot_bundle(options.rv64_bundle, manifest, publisher_key=publisher, verify_files=True)
    if bundle.identity.get("unleashed_gem_boot_data") is not True:
        return None
    if options.native_tap is None:
        raise ValueError("GEM SD qualification requires the configured native TAP fixture")
    with TemporaryDirectory(prefix="clv-unleashed-network-") as temporary:
        directory = Path(temporary)
        goal = directory / "mcp.json"
        goal.write_bytes(UNLEASHED_MCP_GOAL)
        return unleashed_goal("native MCP call", bundle, options, directory / "machine",
                              "--native-tap", options.native_tap, "--goal-spec", goal)


def confirm_native_upgrade_receipt(report, observed, source, target, accelerator, native_abi):
    previous = report["previous_native"]
    current = report["native"][target]
    for name, release, arch in (("previous", previous, source), ("candidate", report, target)):
        identity = observed[name]
        boot = release["native"][arch]
        if (identity["architecture"] != arch or identity["revision"] != release["revision"]
                or identity["core_version"] != release["core_version"]
                or identity["abi_version"] != release["abi_version" if name == "previous" else "core_abi_version"]
                or identity["abi_source_sha256"] != release["abi_source_sha256"]
                or identity.get("publisher_key_sha256") != boot.get("publisher_key_sha256")
                or any(identity[key] != boot[key] for key in ("manifest_sha256", "kernel_sha256", "initrd_sha256"))):
            raise ValueError("native upgrade evidence differs from its pinned boot images")
    if observed["amd64_accelerator"] != accelerator:
        raise ValueError("native upgrade evidence has a different accelerator")
    required = {"tree", "checkpoint-resume", "checkpoint-cancel", "managed-publication", "tree-backup",
                "managed-checkpoint", "interrupted-checkpoint"}
    old_boot = previous["native"][source]
    same_abi = previous["abi_version"] == report["core_abi_version"]
    probe = same_abi and "native_abi_probe_sha256" in old_boot
    reader = "native_read_grant_sha256" in old_boot
    compatible = report.get("compatible_abi_versions", ())
    publication = "publication_programs" in old_boot and (same_abi or previous["abi_version"] in compatible)
    if source == target and (probe or reader):
        expected = {"architecture": target, "accelerator": accelerator if target == "amd64" else "tcg",
                    "abi_version": report["core_abi_version"], "abi_source_sha256": report["abi_source_sha256"],
                    "kernel_sha256": current["kernel_sha256"], "manifest_sha256": current["manifest_sha256"],
                    "sdk_manifest_sha256": old_boot["manifest_sha256"]}
        if probe:
            required.add("retained-sdk-abi")
            evidence = "retained_sdk_abi_probe"
            expected["probe_sha256"] = old_boot["native_abi_probe_sha256"]
            if "compatible_abi_versions" in previous:
                expected["compatible_abi_versions"] = previous["compatible_abi_versions"]
            if support := old_boot.get("goal_create_support"):
                if current.get("goal_create_support") not in (None, support):
                    raise ValueError("the candidate's goal creation support differs from the retained SDK")
                expected["goal_create_support"] = support
        else:
            evidence = "retained_sdk_file_grant"
            expected.update(sdk_abi_version=previous["abi_version"], sdk_abi_source_sha256=previous["abi_source_sha256"])
        retained = observed.get(evidence, {})
        if probe:
            for field, (_, _, description) in WASM_LIMIT_QUERIES.items():
                if field in retained:
                    limits = retained[field]
                    candidate_limits = native_abi.get(target, {}).get(field)
                    if limits is None or candidate_limits not in (None, limits):
                        raise ValueError(f"the retained SDK probe measured different {description}")
                    expected[field] = limits
            if old_boot.get("measures_wasi_command_imports") is True:
                imports = verify_wasi_command_imports(report.get("hosted_wasi_command_imports"))
                if (retained.get("wasi_command_imports") != imports
                        or native_abi.get(target, {}).get("wasi_command_imports") != imports):
                    raise ValueError("the retained SDK probe measured different WASI command imports")
                expected["wasi_command_imports"] = imports
            if old_boot.get("measures_wasi_import_digest") is True:
                field = "wasi_import_digest_probe_sha256"
                if native_abi.get(target, {}).get(field) != WASI_IMPORT_DIGEST_PROBE_SHA256:
                    raise ValueError("the candidate ABI probe lacks the retained WASI import digest query")
                expected[field] = WASI_IMPORT_DIGEST_PROBE_SHA256
        if reader:
            refused = (previous["abi_version"] != report["core_abi_version"]
                       and retained.get("read_grant", {}).get("abi_version_refused") is True)
            required.add("retained-sdk-abi-refusal" if refused else "retained-sdk-file-grant")
            charges = {"abi_version_refused": True} if refused else {"read_bytes": 18, "reply_bytes": 18}
            expected["read_grant"] = {"sha256": old_boot["native_read_grant_sha256"], **charges}
        if retained != expected:
            raise ValueError("the retained SDK program differs from the approved upgrade")
    if source == target and publication:
        required.add("retained-sdk-publication")
        expected = {"architecture": target, "accelerator": accelerator if target == "amd64" else "tcg",
                    "kernel_sha256": current["kernel_sha256"], "manifest_sha256": current["manifest_sha256"],
                    "sdk_manifest_sha256": old_boot["manifest_sha256"], "sdk_abi_version": previous["abi_version"],
                    "programs": old_boot["publication_programs"]}
        if observed.get("retained_sdk_publication") != expected:
            raise ValueError("the retained SDK publication programs differ from the approved upgrade")
    if report["native"][target].get("goal_create_layouts") == 1:
        required.add("goal-layout-probe")
        probes = observed["goal_layout_probe"]
        if probes["candidate"]["support"] != "available" or probes["previous"]["support"] not in ("legacy", "available"):
            raise ValueError("the booted candidate lacks its declared goal creation capability")
    compact = observed["compact_tree"]
    local_checkpoints = observed["local_checkpoints"]
    if (compact["original_generation"] != 1 or compact["updated_generation"] != 2
            or compact["original_sha256"] == compact["updated_sha256"]
            or [receipt["phase"] for receipt in local_checkpoints] != ["completed", "cancelled"]
            or any(receipt["paused_sha256"] == receipt["terminal_sha256"] for receipt in local_checkpoints)):
        raise ValueError("the native upgrade did not retain the compact journal and checkpoint transitions")
    if previous["native"][source]["extended_tree"]:
        required.update(("extended-tree", "extended-conversion", "pruned-tree", "reviewed-updates"))
        extended = observed["extended_tree"]
        converted, pruned, updates = (observed[key] for key in ("converted_tree", "pruned_tree", "reviewed_updates"))
        if (extended["files"] != 8 or extended["generation"] != 8 or converted["generation"] != 1
                or converted["legacy_sha256"] == converted["converted_sha256"]
                or pruned["original_sha256"] == pruned["pruned_sha256"] or pruned["next_generation"] != 3
                or updates["generations"] != [1, 2, 3]
                or len({updates[key] for key in ("initial_sha256", "replacement_sha256", "deletion_sha256")}) != 3):
            raise ValueError("the native upgrade did not retain the confirmed extended journal transitions")
    if report["offline_goal_policy"] == 1:
        required.add("offline-rollback")
        rollback = "read-only" if previous["native"][source]["offline_goal_policy"] == 1 else "unsupported"
        receipt = observed["offline_rollback_evidence"]
        if (observed["offline_rollback"] != rollback or receipt["inspection"] != rollback
                or receipt["paused_sha256"] == receipt["completed_sha256"]):
            raise ValueError("the native rollback observation differs from the previous release capabilities")
    if not required <= set(observed["checks"]):
        raise ValueError("native upgrade evidence is missing required recovery checks")


def confirm_signed_native_upgrades(report, observations, native_abi):
    if not isinstance(observations, list) or len(observations) != len(NATIVE_UPGRADE_DIRECTIONS):
        raise ValueError("the signed report lacks the four native upgrade handoffs")
    try:
        by_direction = {(row["previous"]["architecture"], row["candidate"]["architecture"]): row
                        for row in observations}
        if by_direction.keys() != set(NATIVE_UPGRADE_DIRECTIONS):
            raise ValueError("the signed report lacks the four native upgrade handoffs")
        for source, target in NATIVE_UPGRADE_DIRECTIONS:
            confirm_native_upgrade_receipt(report, by_direction[source, target], source, target, "kvm", native_abi)
    except (AttributeError, KeyError, TypeError) as error:
        raise ValueError("the signed report has malformed native upgrade evidence") from error


def verify_native_upgrade(report, options, native_abi):
    roots = {arch: (Path(directory).resolve(), pin) for arch, directory, pin in options.previous_native}
    candidates = {"rv64": options.rv64_bundle, "amd64": options.amd64_bundle}
    accelerator = "kvm" if options.kvm else "tcg"
    environment = os.environ | {"CLV_AMD64_ACCEL": accelerator}
    results = []
    for source, target in NATIVE_UPGRADE_DIRECTIONS:
        old, old_pin = roots[source]
        current = report["native"][target]
        command = [sys.executable, "-B", ROOT / "tests/verify_native_pair.py", old, candidates[target],
                   "--first-sha256", old_pin, "--second-sha256", current["manifest_sha256"],
                   "--revision", report["revision"], "--upgrade", "--json"]
        if options.previous_native_publisher_key is not None:
            command.extend(("--first-publisher-key", options.previous_native_publisher_key))
        if options.native_publisher_key is not None:
            command.extend(("--second-publisher-key", options.native_publisher_key))
        result = run(command, capture_output=True, timeout=160, env=environment)
        if result.returncode:
            raise ValueError(f"native upgrade acceptance failed {result.stderr.decode(errors='replace').strip()}")
        observed = json.loads(result.stdout)
        confirm_native_upgrade_receipt(report, observed, source, target, accelerator, native_abi)
        results.append(observed)
    return results


def check_standalone_inputs(report):
    rv64, amd64 = (report["native"][arch] for arch in ("rv64", "amd64"))
    if (not rv64.get("network") or rv64["network"] != amd64.get("network")
            or not rv64.get("organizer_plan_sha256")
            or rv64["organizer_plan_sha256"] != amd64.get("organizer_plan_sha256")):
        raise ValueError("standalone qualification requires matching native TLS profiles and organizer plans")
    if (report["native_tree_input"] != 1
            or not report["file_counter_sha256"] or not report["word_counter_sha256"]):
        raise ValueError("standalone qualification requires the paired Hosted native file profiles")


def check_standalone_results(report):
    acceptance = report["acceptance"]
    runs = acceptance["native_organizer"]
    if len(runs) != 2 or {(row["producer"], row["consumer"]) for row in runs} != {("rv64", "amd64"), ("amd64", "rv64")}:
        raise ValueError("standalone qualification requires both native organizer directions")
    for run in runs:
        origin = run["hosted_input_source"]
        if (run["file_measurement"] != run["hosted_file_measurement"]
                or run["file_word_measurement"] != run["hosted_word_measurement"]
                or origin["backup_sha256"] != run["backup_sha256"]
                or origin["tree_sha256"] != run["tree_sha256"]
                or run["private_word_measurement"]["result_visibility"] != "guest-only"):
            raise ValueError("the restored standalone organizer file differs from its paired measurements")
        refusals = run["refusals"]
        if (set(refusals) != {"transmit_limit", "local_miss"}
                or refusals["transmit_limit"]["tx_limit"] != 1
                or any((item["state"], item["storage"], item["artifact"]) != ("failed", "discarded", "unavailable")
                       for item in refusals.values())
                or len({item["machine_id"] for item in refusals.values()}) != len(refusals)):
            raise ValueError("the standalone organizer did not confirm both publication refusals")


def run_hosted_wasi(runtime, daemon, backend, profile, module_pin, data, input_pin, *,
                    qemu_pin=None, output_sizes=range(4, 65), egress="offline"):
    from test_clavenard import await_outcome, create, require, serve
    from verify_hosted_wasm import confirm_portable_audit

    runtime.mkdir(mode=0o700)
    config = runtime / "profile.json"
    config.write_text(json.dumps(profile))
    settings = [backend, config, "--state", runtime / "state"]
    internal = egress == "internal"
    protected = internal or egress == "confidential"
    if internal:
        agents = runtime / "agents.json"
        agents.write_text(json.dumps({"version": 1, "agents": [INTERNAL_WASI_DEFINITION]}))
        settings.extend(("--agents", agents))
    with serve(runtime, *settings, daemon=daemon):
        measured = require(runtime, "features", "features")["sandbox"]
        goal_fields = {"egress": egress}
        if internal:
            definition, = require(runtime, "definitions", "definitions")["agents"]
            if definition["pin"]["sha256"] != INTERNAL_WASI_DEFINITION_SHA256:
                raise ValueError("the Hosted daemon loaded a different inference definition")
            goal_fields.update(definition=definition["pin"], inference_requests=1)
        goal = create(runtime, "Verify the approved WASI command", **goal_fields)
        if internal:
            request_id = "1" * 32
            require(runtime, "model-reserve", "model-operation", id=goal, request_id=request_id,
                    tokens=INTERNAL_WASI_DEFINITION["model_tokens"])
            model = require(runtime, "model-dispatch", "model-operation", id=goal, request_id=request_id)["operation"]
            denied = require(runtime, "tool-reserve", "error", id=goal, request_id="2" * 32, plan_id=request_id)
            if model["state"] != "completed" or model["charged_tokens"] != 12 or "result" in model or denied["code"] != "forbidden":
                raise ValueError("the Internal WASI goal lacked protected inference or dispatched a tool")
        if data is not None:
            grant = require(runtime, "goal-grant-input", "goal-input", id=goal, data_hex=data.hex())["input"]
            if grant["sha256"] != input_pin or grant["bytes"] != len(data):
                raise ValueError("the Hosted grant differs from the approved WASI input")
        require(runtime, "goal-start", "goal", id=goal)
        summary = await_outcome(runtime, goal)
        completion = summary.get("exit_code", 0 if protected else None)
        if (summary["state"] != "succeeded" or completion != 0 or summary["egress"] != egress
                or summary["module_sha256"] != module_pin or summary["worker_sha256"] != measured["worker_sha256"]
                or summary["sandbox_sha256"] != measured["policy_sha256"]):
            raise ValueError("the Hosted worker did not confirm the approved WASI command")
        result_flags = {}
        if protected:
            denied = require(runtime, "goal-result", "error", id=goal)
            publication = require(runtime, "publication-stage", "error", id=goal, target="private.bin")
            if denied["code"] != "forbidden" or "stdout_hex" in denied or publication["code"] != "forbidden":
                raise ValueError(f"the Hosted goal exposed a {egress.title()} result through an ordinary output path")
            result_flags["show_protected"] = True
        output = bytes.fromhex(require(runtime, "goal-result", "goal-result", id=goal, **result_flags)["stdout_hex"])
        if len(output) not in output_sizes:
            raise ValueError("the Hosted WASI reply exceeds the portable command limits")
        audit = confirm_portable_audit(runtime, goal, summary)
        if data is not None and (audit["record"]["input"]["sha256"] != input_pin
                                 or audit["record"]["input"]["state"] != "dispatched"):
            raise ValueError("the Hosted audit lacks the approved WASI input")
        if protected and backend == "--machine":
            machine = summary["machine"]
            if ("exit_code" in summary or "wasi_status" in machine or machine.get("classification") != egress
                    or machine.get(f"{egress}_input_sha256") != input_pin):
                raise ValueError("the Hosted Goal Machine did not keep its WASI completion protected")
        if internal:
            record = audit["record"]
            if ("exit_code" in summary or record["version"] != 2 or record["model_operations"] != [model]
                    or record["tool_operations"] or record["goal"]["definition"] != definition["pin"]):
                raise ValueError("the Internal WASI audit lacks its protected inference receipt")
            summary["inference"] = {"definition_sha256": definition["pin"]["sha256"],
                                    "requests": len(record["model_operations"]), "charged_tokens": model["charged_tokens"]}
        if internal or protected and backend == "--machine":
            export = runtime / "protected-audit.json"
            export.write_bytes(qualification_bytes({"version": 1, "result": {"kind": "goal-audit", "packet": audit}}))
            run([daemon, "verify-audit", export, "--sha256", audit["sha256"]],
                capture_output=True, check=True, timeout=5)
            summary["audit_sha256"] = audit["sha256"]
        if qemu_pin is not None:
            path = runtime / "state" / "machines" / goal / "machine.json"
            record = decode_json(read_limited(path, 64 * 1024))
            machine = summary["machine"]
            if (record.get("machine_id") != machine["machine_id"]
                    or record.get("qemu_sha256") != qemu_pin):
                raise ValueError("the Hosted Goal Machine differs from the approved QEMU executable")
            summary["machine"] = machine | {"qemu_sha256": qemu_pin}
        return summary, output


def qualify_classified_wasi(runtime, report, options, profile, data, baseline, qemu_pins, classification):
    digest, imports = baseline["result_sha256"], baseline["runtime_imports_sha256"]
    module, input_pin = baseline["module_sha256"], baseline["input_sha256"]
    daemon = options.hosted_bundle.resolve() / "bin/clavenard"
    summary, output = run_hosted_wasi(runtime / f"hosted-{classification}", daemon, "--sandbox", profile,
                                      module, data, input_pin, egress=classification)
    reply_bytes = baseline["stdout_bytes"] + 4
    if sha256(output).hexdigest() != digest or len(output) != reply_bytes:
        raise ValueError(f"the Hosted {classification.title()} result differs from the approved workload")
    hosted = {"goal_id": summary["id"], "manifest_sha256": report["hosted_manifest_sha256"],
              "worker_sha256": summary["worker_sha256"], "policy_sha256": summary["sandbox_sha256"],
              "classification": summary["egress"], "result_sha256": digest, "reply_bytes": reply_bytes}
    internal = classification == "internal"
    if internal:
        hosted.update(audit_sha256=summary["audit_sha256"], inference=summary["inference"])

    boot_input = internal or requires_confidential_boot_wasi(report)
    spec = classified_wasi_spec(baseline, classification, boot_input=boot_input)
    pinned_spec = runtime / f"{classification}.json"
    encoded = qualification_bytes(spec)
    pinned_spec.write_bytes(encoded)
    spec_pin = sha256(encoded).hexdigest()
    profiles = (("rv64", "tcg"), ("amd64", "tcg"), ("amd64", "kvm")) if options.kvm else (("rv64", "tcg"), ("amd64", "tcg"))
    module_bytes = Path(profile["module"]["file"]).stat().st_size
    input_bytes = len(data)
    expected_goal = {"classification": classification, "egress_policy": classification, "result_sha256": digest,
                     "module_sha256": module, "input_sha256": input_pin, "spec_sha256": spec_pin,
                     "imports_sha256": imports, "inspected_imports_sha256": imports, "reply_bytes": reply_bytes,
                     "read_bytes": module_bytes + input_bytes}
    if boot_input:
        expected_goal["input_classification"] = classification
    native = []
    derived = {}
    publisher = load_publisher_key(options.native_publisher_key) if options.native_publisher_key is not None else None
    for arch, accelerator in profiles:
        approved = report["native"][arch]
        directory = runtime / f"{classification}-{arch}-{accelerator}"
        bundle = options.rv64_bundle if arch == "rv64" else options.amd64_bundle
        command = ["--arch", arch, "--accel", accelerator, "--bundle", bundle.resolve(),
                   "--bundle-sha256", approved["manifest_sha256"], "--standalone", "--lease-ms", "12000",
                   "--machine-dir", directory, "--goal-spec", pinned_spec, "--goal-sha256", spec_pin]
        if options.native_publisher_key is not None:
            command.extend(["--bundle-publisher-key", options.native_publisher_key.resolve()])
        if qemu_pins[arch] is not None:
            command.extend(["--qemu-sha256", qemu_pins[arch]])
        initrd = approved["initrd_sha256"]
        if boot_input:
            if arch not in derived:
                release = boot_bundle(bundle, approved["manifest_sha256"], verify_files=True, publisher_key=publisher)
                files, archive, inputs = classified_score_boot(release, module, input_pin, classification)
                if inputs["bytes"] != module_bytes or inputs["input"]["bytes"] != input_bytes:
                    raise ValueError(f"the Native {classification.title()} boot inputs differ from the approved workload")
                derived[arch] = files, archive
            (code, stdin), initrd = derived[arch]
            command.extend(["--wasi-command", code, "--module-sha256", module, "--wasi-stdin-file", stdin,
                            "--stdin-sha256", input_pin])
        launch = managed_bridge_command(f"{classification.title()} WASI command", command, 16, machine=directory)
        record = decode_json(read_limited(directory / "machine.json", 64 * 1024))
        goal = record["goal"]
        if (launch.stdout or b"Wasm stdout" in launch.stderr or record["state"] != "finished"
                or record["broker_session"] is not None
                or record["architecture"] != arch or record["accelerator"] != accelerator
                or record["release"]["manifest_sha256"] != approved["manifest_sha256"]
                or record["kernel_sha256"] != approved["kernel_sha256"] or record["initrd_sha256"] != initrd
                or boot_input and record.get("derived_initrd_sha256") != initrd
                or record.get("qemu_sha256") != qemu_pins[arch] or goal["state"] != "completed"
                or {"wasi_status", "worker_exit_status", "stdout_hex"} & goal.keys()
                or any(goal.get(field) != value for field, value in expected_goal.items())):
            raise ValueError(f"the Native {classification.title()} receipt differs from the approved workload or boot inputs")
        receipt = {"machine_id": record["machine_id"], "architecture": arch, "accelerator": accelerator,
                   "manifest_sha256": approved["manifest_sha256"], "kernel_sha256": record["kernel_sha256"],
                   "initrd_sha256": record["initrd_sha256"], **{field: goal[field] for field in expected_goal}}
        if internal and qemu_pins[arch] is not None:
            receipt["qemu_sha256"] = record["qemu_sha256"]
        native.append(receipt)
    proof = {"module_bytes": module_bytes, "input_bytes": input_bytes, "hosted": hosted, "native": native}
    if requires_classified_machines(report, classification):
        proof["machines"] = qualify_classified_machines(runtime, report, options, profile, data, baseline,
                                                        publisher, qemu_pins["amd64"], classification)
    return proof


def qualify_classified_machines(runtime, report, options, profile, data, baseline, publisher, qemu_pin, classification):
    hosted = options.hosted_bundle.resolve()
    daemon = hosted / "bin/clavenard"
    approved = report["native"]["amd64"]
    module, input_pin = baseline["module_sha256"], baseline["input_sha256"]
    limits = classified_machine_wasi_limits(baseline, classification)
    profiles = {"hosted_kvm": {"qemu_pin": qemu_pin}}
    if "hosted_firecracker" in baseline:
        profiles["hosted_firecracker"] = {"firecracker": options.firecracker_executable,
                                          "firecracker_pin": options.firecracker_sha256}
    result = {}
    for name, pins in profiles.items():
        config = machine_profile(hosted, report["hosted_manifest_sha256"], options.amd64_bundle, approved["manifest_sha256"],
                                 publisher_key=publisher, wasi_stdin=True, wasi_goal=limits,
                                 wasi_module=Path(profile["module"]["file"]), module_pin=module, **pins)
        directory = runtime / f"{classification}-{name}"
        summary, output = run_hosted_wasi(directory, daemon, "--machine", config, module, data, input_pin,
                                          qemu_pin=pins.get("qemu_pin"), egress=classification)
        machine = summary["machine"]
        record = decode_json(read_limited(directory / "state" / "machines" / summary["id"] / "machine.json", 64 * 1024))
        goal = record["goal"]
        if (len(output) != baseline["stdout_bytes"] + 4 or sha256(output).hexdigest() != baseline["result_sha256"]
                or record["machine_id"] != machine["machine_id"] or record["derived_initrd_sha256"] != machine["initrd_sha256"]
                or goal.get("input_classification") != classification
                or {"stdout_hex", "worker_exit_status", "wasi_status"} & goal.keys()):
            raise ValueError(f"the Hosted {classification.title()} Goal Machine differs from its approved workload")
        result[name] = machine | {"goal_id": summary["id"], "hosted_manifest_sha256": report["hosted_manifest_sha256"],
                                  "policy_sha256": summary["sandbox_sha256"], "audit_sha256": summary["audit_sha256"],
                                  "reply_bytes": len(output)}
        if classification == "internal":
            result[name]["inference"] = summary["inference"]
    return result


def qualify_secret_wasi(runtime, report, options, baseline, qemu_pins):
    module, input_pin = baseline["module_sha256"], baseline["input_sha256"]
    key = options.native_publisher_key
    publisher = load_publisher_key(key) if key is not None else None
    targets = [(arch, accel, "qemu") for arch, accel in native_qemu_profiles(options.kvm)]
    if "amd64_firecracker" in baseline:
        targets.append(("amd64", "kvm", "firecracker"))
    spec = classified_wasi_spec(baseline, "secret", boot_input=True)
    result = []
    specifications = {}
    for decision, permitted in (("matched", True), ("mismatched", False)):
        requested = spec if permitted else spec | {"expected_result_sha256": "0" * 64}
        encoded = qualification_bytes(requested)
        path = runtime / f"secret-{decision}.json"
        path.write_bytes(encoded)
        specifications[decision] = path, sha256(encoded).hexdigest(), 0 if permitted else 1
    bundles = {"rv64": options.rv64_bundle.resolve(), "amd64": options.amd64_bundle.resolve()}
    for arch, accel, vmm in targets:
        approved = report["native"][arch]
        bundle = boot_bundle(bundles[arch], approved["manifest_sha256"], verify_files=True, publisher_key=publisher)
        (code, stdin), initrd, _ = classified_score_boot(bundle, module, input_pin, "secret")
        pins = ["--bundle-publisher-key", key.resolve()] if key is not None else []
        if vmm == "firecracker":
            pins.extend(("--firecracker-executable", options.firecracker_executable,
                         "--firecracker-sha256", options.firecracker_sha256))
        elif qemu_pins[arch] is not None:
            pins.extend(("--qemu-sha256", qemu_pins[arch]))
        outcomes = {}
        for decision, (path, spec_pin, status) in specifications.items():
            directory = runtime / f"secret-{arch}-{accel}-{vmm}-{decision}"
            command = ["--arch", arch, "--accel", accel, "--bundle", bundle.directory, "--bundle-sha256",
                       approved["manifest_sha256"], "--standalone", "--lease-ms", "12000", "--machine-dir", directory,
                       "--goal-spec", path, "--goal-sha256", spec_pin, "--wasi-command", code, "--module-sha256", module,
                       "--wasi-stdin-file", stdin, "--stdin-sha256", input_pin, *pins]
            launch = managed_bridge_command("Secret WASI command", command, 16, machine=directory, expected_status=status)
            raw = read_limited(directory / "machine.json", 64 * 1024)
            record = decode_json(raw)
            if (launch.stdout or b"Wasm stdout" in launch.stderr or record.get("broker_session") is not None
                    or record.keys() - SECRET_MACHINE_FIELDS - {"goal", "release"}
                    or {entry.name for entry in directory.iterdir()} != {"lease.lock", "machine.json"}
                    or any(pin.encode("ascii") in raw for pin in (module, input_pin, spec_pin, initrd, baseline["result_sha256"]))):
                raise ValueError("the Secret WASI launch retained a protected measurement or runtime file")
            fields = (*SECRET_WASI_RECEIPT_FIELDS, "vmm", "qemu_sha256", "firecracker_sha256")
            outcomes[decision] = {field: record[field] for field in fields if field in record}
        result.append(outcomes)
    return result


def inspect_wasi_command(runtime, daemon, profile, report):
    module_pin = profile["module"]["sha256"]
    summary, output = run_hosted_wasi(runtime, daemon, "--sandbox", profile, module_pin, None, None,
                                     output_sizes=range(3, 2049))
    names = verify_wasi_command_imports(decode_json(output), declarations=True)
    if (len(names) > report["hosted_wasm_module_limits"]["imports"]
            or not set(names) <= set(report["hosted_wasi_command_imports"])
            or output != qualification_bytes(names) + b"\n"):
        raise ValueError("the approved WASI command imports differ from the measured runtime profile")
    return {"module_sha256": module_pin, "worker_sha256": summary["worker_sha256"],
            "policy_sha256": summary["sandbox_sha256"], "imports": names, "reply_sha256": sha256(output).hexdigest()}


def approved_packaged_wasi(report, options, arch, code, data, publisher, *, sample=None, input_format=None):
    native = report["native"][arch]
    directory = options.rv64_bundle if arch == "rv64" else options.amd64_bundle
    bundle = boot_bundle(directory, native["manifest_sha256"], verify_files=True, publisher_key=publisher)
    command = packaged_wasi_command(bundle.identity, sample)
    if command is None or command["sha256"] != options.module_sha256 or command["bytes"] != len(code):
        raise ValueError(f"the {arch} firmware bundle lacks the approved WASI command")
    packaged_input = command.get("input")
    actual_input = (None if packaged_input is None else
                    (packaged_input["sha256"], packaged_input["bytes"], packaged_input.get("format")))
    expected_input = None if data is None else (options.stdin_sha256, len(data), input_format)
    if actual_input != expected_input:
        raise ValueError(f"the {arch} firmware bundle differs from the approved WASI input")
    return bundle


def approved_wasi_uboot(report, options, code, data, publisher, *, sample=None, input_format=None):
    bundle = approved_packaged_wasi(report, options, "rv64", code, data, publisher,
                                    sample=sample, input_format=input_format)
    media = bundle.identity.get("uboot_media")
    if media is None or options.require_reproducible and bundle.metadata.get("uboot_media_rebuild_verified") is not True:
        raise ValueError("the RV64 release lacks the required U-Boot media")
    firmware = read_limited(options.rv64_uboot_firmware.resolve(), 8 * 1024 * 1024)
    if sha256(firmware).hexdigest() != options.rv64_uboot_sha256:
        raise ValueError("the RV64 U-Boot firmware differs from its approval")
    return {"medium": "uboot-extlinux", "image_sha256": media["sha256"],
            "code_sha256": options.rv64_uboot_sha256, "kernel_image_sha256": media["kernel_image_sha256"]}


def verify_wasi_command(report, options, *, packaged_sample=None, stock_command=False, preopened_files=False):
    import_pin = getattr(options, "wasi_imports_sha256", None)
    can_inspect_imports = report.get("hosted_wasi_command_import_probe") == 1
    if import_pin is not None and not can_inspect_imports:
        raise ValueError("approving WASI command imports requires a Hosted package with import inspection")
    code = read_approved_command(options.wasi_command, options.module_sha256)
    archive_path = getattr(options, "wasi_files", None)
    preopened_files = preopened_files or archive_path is not None
    input_path = archive_path or options.wasi_stdin_file
    data = (read_approved_stdin(input_path, options.stdin_sha256, preopened_files=preopened_files)
            if input_path is not None else None)
    file_receipt = {}
    if preopened_files:
        if not data:
            raise ValueError("a WASI file archive requires an approved nonempty newc input")
        file_receipt = {"input_format": "newc", "input_sha256": options.stdin_sha256, "input_bytes": len(data)}
    hosted = options.hosted_bundle.resolve()
    daemon = hosted / "bin/clavenard"
    publisher = load_publisher_key(options.hosted_publisher_key) if options.hosted_publisher_key is not None else None
    native_publisher = (load_publisher_key(options.native_publisher_key)
                        if options.native_publisher_key is not None else None)
    qemu_pins = {"rv64": getattr(options, "rv64_qemu_sha256", None),
                 "amd64": getattr(options, "amd64_qemu_sha256", None)}
    uboot = (approved_wasi_uboot(report, options, code, data, native_publisher, sample=packaged_sample,
                               input_format=file_receipt.get("input_format"))
             if options.rv64_uboot_firmware is not None else None)
    unleashed = None
    sd_qemu = getattr(options, "rv64_unleashed_qemu", None)
    if sd_qemu is not None and (packaged_sample == "simd_score" or stock_command and preopened_files):
        sd_bundle = approved_packaged_wasi(report, options, "rv64", code, data, native_publisher,
                                           sample=packaged_sample, input_format=file_receipt.get("input_format"))
        unleashed = unleashed_sd_firmware(sd_bundle.identity)
        if unleashed is None or (options.require_reproducible and
                                 sd_bundle.identity["unleashed_sd"]["rebuild_verified"] is not True):
            raise ValueError("the RV64 release lacks the required HiFive Unleashed SD media")
    uefi_modes = ()
    stock_workload = stock_command or packaged_sample is not None
    firecracker = getattr(options, "firecracker_executable", None) if stock_workload else None
    build = (verify_bundle(hosted, options.manifest_sha256, publisher_key=publisher)["build"]
             if can_inspect_imports or firecracker is not None else {})
    if stock_workload and options.qualify_paired:
        uefi_modes = ("optical", "usb")
    elif options.wasi_uefi is not None:
        uefi_modes = (options.wasi_uefi,)
    if uefi_modes:
        bundle = approved_packaged_wasi(report, options, "amd64", code, data, native_publisher,
                                        sample=packaged_sample, input_format=file_receipt.get("input_format"))
        media = bundle.identity.get("boot_media")
        if media is None or options.require_reproducible and not media["rebuild_verified"]:
            raise ValueError("the AMD64 release lacks the required UEFI media")
        uefi = {"image_sha256": media["sha256"],
                "code_sha256": options.uefi_code_sha256, "variables_sha256": options.uefi_vars_sha256}
    with TemporaryDirectory(prefix="clv-wasi-") as directory:
        runtime = Path(directory)
        opensbi = None
        if options.rv64_opensbi_firmware is not None:
            opensbi = snapshot(options.rv64_opensbi_firmware.resolve(), runtime / "opensbi.bin",
                               options.rv64_opensbi_sha256, maximum=2 * 1024 * 1024)
        if uefi_modes:
            efi_code = snapshot(options.uefi_code.resolve(), runtime / "ovmf-code.fd",
                                uefi["code_sha256"], maximum=8 * 1024 * 1024)
            efi_vars = snapshot(options.uefi_vars.resolve(), runtime / "ovmf-vars.fd",
                                uefi["variables_sha256"], maximum=8 * 1024 * 1024)
        module = runtime / "command.wasm"
        module.write_bytes(code)
        profile_args = hosted, options.manifest_sha256, options.bubblewrap.resolve()
        profile_options = dict(command=module, command_pin=options.module_sha256, command_args=options.wasi_arg,
                               command_stdin=data is not None and not preopened_files, command_files=preopened_files,
                               command_result=True,
                               command_fuel=options.wasi_fuel, publisher_key=publisher)
        profile = wasm_profile(*profile_args, **profile_options)
        imports = None
        if can_inspect_imports:
            inspection = wasm_profile(*profile_args, command=module, command_pin=options.module_sha256,
                                      inspect_imports=True, publisher_key=publisher)
            imports = inspect_wasi_command(runtime / "imports", daemon, inspection, report)
        runtime_imports_pin = None
        native_imports_pin = None
        kvm_supports_imports = False
        if imports is not None:
            measured_imports_pin = imports["reply_sha256"]
            if import_pin is not None and import_pin != measured_imports_pin:
                raise ValueError("the supplied WASI command imports differ from their approved digest")
            kvm_supports_imports = build.get("native_wasi_import_approval") in (1, 2)
            if build.get("wasi_command_import_approval") == 1:
                runtime_imports_pin = measured_imports_pin
                releases = [
                    boot_bundle(bundle, report["native"][arch]["manifest_sha256"], publisher_key=native_publisher)
                    for arch, bundle in (("rv64", options.rv64_bundle), ("amd64", options.amd64_bundle))
                ]
                if all(supports_wasi_import_approval(release.identity) for release in releases):
                    for release in releases:
                        resolve_wasi_import_approval(release.identity, options.module_sha256, runtime_imports_pin)
                    native_imports_pin = runtime_imports_pin
                profile = wasm_profile(*profile_args, command_imports_pin=runtime_imports_pin, **profile_options)
        summary, output = run_hosted_wasi(runtime / "hosted", daemon, "--sandbox", profile,
                                          options.module_sha256, data, options.stdin_sha256)
        if imports is not None and imports["worker_sha256"] != summary["worker_sha256"]:
            raise ValueError("the WASI command inspection and execution used different Hosted workers")
        digest = sha256(output).hexdigest()
        if options.wasi_result_sha256 not in (None, digest):
            raise ValueError("the Hosted WASI reply differs from its approval")
        status = int.from_bytes(output[:4], "little")

        wasi_goal = {"arguments": options.wasi_arg, "expected_result_sha256": digest}
        if options.wasi_fuel is not None:
            wasi_goal["fuel"] = options.wasi_fuel
        fuel = wasi_goal.get("fuel", PORTABLE_DEFAULT_FUEL)
        spec = runtime / "goal.json"
        native_goal = {"schema": 1, "definition": "wasi-command", **wasi_goal}
        if native_imports_pin is not None:
            native_goal["expected_imports_sha256"] = native_imports_pin
        if packaged_sample is not None:
            native_goal["packaged_sample"] = packaged_sample
        spec_bytes = json.dumps(native_goal, sort_keys=True).encode("ascii")
        spec.write_bytes(spec_bytes)
        spec_pin = sha256(spec_bytes).hexdigest()
        input_options = []
        staged_input = None
        if data is not None:
            staged_input = runtime / "input.bin"
            staged_input.write_bytes(data)
            input_options = ["--wasi-files" if preopened_files else "--wasi-stdin-file", staged_input,
                             "--stdin-sha256", options.stdin_sha256]

        native_results = {}
        derived_archives = {}
        targets = [("rv64", "rv64", options.rv64_bundle, None), ("amd64", "amd64", options.amd64_bundle, None)]
        if firecracker is not None:
            targets.append(("amd64_firecracker", "amd64", options.amd64_bundle, None))
        if uboot is not None:
            targets.append(("rv64_uboot", "rv64", options.rv64_bundle, uboot))
        if unleashed is not None:
            targets.append(("rv64_unleashed_sd", "rv64", options.rv64_bundle, unleashed))
        for medium in uefi_modes:
            targets.append((f"amd64_uefi_{medium}", "amd64", options.amd64_bundle, uefi | {"medium": medium}))
        for name, arch, bundle, firmware in targets:
            expected = report["native"][arch]
            stock_archive = firmware is not None or stock_workload
            if preopened_files and not stock_archive:
                release = boot_bundle(bundle, expected["manifest_sha256"], verify_files=True, publisher_key=native_publisher)
                archive, _ = command_boot_archive(release, module, options.module_sha256, staged_input, options.stdin_sha256,
                                                  preopened_files=True)
                derived_archives[arch] = sha256(archive).hexdigest()
            accelerator = "kvm" if arch == "amd64" and options.kvm else "tcg"
            directory = runtime / name
            sd = name == "rv64_unleashed_sd"
            firecracker_run = name == "amd64_firecracker"
            firecracker_pin = options.firecracker_sha256 if firecracker_run else None
            lease_ms = 75000 if sd else 12000
            launch = [sys.executable, "-B", ROOT / "platforms/qemu-riscv64-virt/host_bridge.py",
                      "--arch", arch, "--accel", accelerator, "--standalone", "--bundle", bundle.resolve(),
                      "--bundle-sha256", expected["manifest_sha256"], "--lease-ms", str(lease_ms), "--machine-dir", directory,
                      "--wasi-result", "--goal-spec", spec, "--goal-sha256", spec_pin]
            qemu_pin = options.rv64_unleashed_qemu_sha256 if sd else qemu_pins[arch]
            if firecracker_run:
                qemu_pin = None
                launch.extend(["--firecracker-executable", firecracker.resolve(), "--firecracker-sha256", firecracker_pin])
            elif qemu_pin is not None:
                launch.extend(["--qemu-sha256", qemu_pin])
            vector_bits = getattr(options, "rv64_vector_bits", None) if arch == "rv64" and not sd else None
            if vector_bits is not None:
                launch.extend(["--rv64-vector-bits", str(vector_bits)])
            if firmware is None:
                if not stock_workload:
                    launch.extend(["--wasi-command", module, "--module-sha256", options.module_sha256, *input_options])
            elif sd:
                launch.extend(["--unleashed-sd", "--qemu-executable", sd_qemu.resolve()])
            elif arch == "rv64":
                launch.extend(["--uboot-firmware", options.rv64_uboot_firmware.resolve(),
                               "--uboot-firmware-sha256", options.rv64_uboot_sha256])
            else:
                launch.extend(["--uefi-boot", firmware["medium"], "--uefi-code", efi_code.path,
                               "--uefi-vars", efi_vars.path, "--uefi-code-sha256", efi_code.digest,
                               "--uefi-vars-sha256", efi_vars.digest])
            opensbi_pin = None
            if arch == "rv64" and opensbi is not None and not sd:
                opensbi_pin = opensbi.digest
                launch.extend(["--opensbi-firmware", opensbi.path, "--opensbi-sha256", opensbi_pin])
            if options.native_publisher_key is not None:
                launch.extend(["--bundle-publisher-key", options.native_publisher_key.resolve()])
            result = run(launch, capture_output=True, timeout=lease_ms / 1000 + 4)
            record_path = directory / "machine.json"
            if result.returncode:
                detail = result.stderr.decode(errors="replace").strip()[-4096:]
                outcome = f"the {name} WASI launch exited with status {result.returncode}"
                if record_path.is_file():
                    stopped = decode_json(read_limited(record_path, 64 * 1024))
                    outcome += (f" in state {stopped.get('state')} after {stopped.get('lease_elapsed_ns')} ns"
                                f" with readiness {stopped.get('readiness')}")
                raise ValueError(f"{outcome}\n{detail}" if detail else outcome)
            if result.stdout != output:
                observed = sha256(result.stdout).hexdigest()
                raise ValueError(f"the {name} WASI reply SHA-256 {observed} differed from the Hosted result {digest}")
            record = json.loads(record_path.read_bytes())
            guest = record["goal"]
            derived = record.get("derived_initrd_sha256")
            initrd = expected["initrd_sha256"] if stock_archive else derived
            if arch == "amd64" and firmware is not None:
                loader = record.get("firmware", {}).get("efi_loader_sha256")
                if not isinstance(loader, str) or re.fullmatch(r"[0-9a-f]{64}", loader) is None:
                    raise ValueError("the AMD64 UEFI WASI receipt lacks the EFI loader measurement")
                firmware = firmware | {"efi_loader_sha256": loader}
            if (record["state"] != "finished" or record["transport"] != "standalone" or record["broker_session"] is not None
                    or record["architecture"] != arch or record["accelerator"] != accelerator
                    or record.get("board") != ("sifive_u" if sd else None)
                    or record["release"]["manifest_sha256"] != expected["manifest_sha256"]
                    or record["kernel_sha256"] != expected["kernel_sha256"]
                    or record["initrd_sha256"] != initrd or record.get("firmware") != firmware
                    or (stock_archive and "derived_initrd_sha256" in record)
                    or (preopened_files and not stock_archive and derived != derived_archives[arch])
                    or record.get("opensbi_sha256") != opensbi_pin
                    or record.get("qemu_sha256") != qemu_pin
                    or record.get("vmm") != ("firecracker" if firecracker_run else None)
                    or record.get("firecracker_sha256") != firecracker_pin
                    or record.get("firecracker_request_sha256") != firecracker_pin
                    or guest["state"] != "completed" or guest["egress_policy"] != "offline" or guest["spec_sha256"] != spec_pin
                    or guest["module_sha256"] != options.module_sha256 or guest.get("input_sha256") != options.stdin_sha256
                    or guest.get("input_format") != file_receipt.get("input_format")
                    or any(guest.get(field) != value for field, value in file_receipt.items())
                    or guest.get("packaged_sample") != packaged_sample
                    or guest.get("expected_imports_sha256") != native_imports_pin
                    or guest.get("imports_sha256") != native_imports_pin
                    or guest.get("fuel_limit") != fuel
                    or guest["result_sha256"] != digest or guest["read_bytes"] != len(code) + len(data or b"")):
                raise ValueError(f"the {name} WASI receipt differs from the approved command or boot inputs")
            measurement = {"architecture": arch, "accelerator": accelerator,
                           "kernel_sha256": record["kernel_sha256"], "initrd_sha256": record["initrd_sha256"],
                           "result_sha256": digest, "guest_cpu_ns": guest["cpu_ns"], **file_receipt}
            if vector_bits is not None:
                cpu = approved_qemu_cpu(record.get("qemu_cpu"), arch)
                if cpu.get("rv64_vector_bits") != vector_bits:
                    raise ValueError(f"the {name} WASI receipt differs from the requested RV64 vector CPU")
                measurement["qemu_cpu"] = cpu
            if native_imports_pin is not None:
                measurement["runtime_imports_sha256"] = guest["imports_sha256"]
                if expected.get("measures_wasi_import_digest") is True:
                    if guest.get("inspected_imports_sha256") != native_imports_pin:
                        raise ValueError(f"the {name} WASI receipt lacks the approved import inspection")
                    measurement["inspected_imports_sha256"] = guest["inspected_imports_sha256"]
            if firmware is not None:
                measurement["firmware"] = firmware
            if sd:
                measurement.update(board=record["board"], egress_policy=guest["egress_policy"])
            if firecracker_run:
                measurement.update(vmm=record["vmm"], firecracker_sha256=firecracker_pin,
                                   manifest_sha256=record["release"]["manifest_sha256"],
                                   module_sha256=guest["module_sha256"], input_sha256=guest.get("input_sha256"),
                                   egress_policy=guest["egress_policy"])
            if opensbi_pin is not None:
                measurement["opensbi_sha256"] = opensbi_pin
            if qemu_pin is not None:
                measurement["qemu_sha256"] = qemu_pin
            native_results[name] = measurement
        result = {"module_sha256": options.module_sha256, "input_sha256": options.stdin_sha256,
                  "arguments": options.wasi_arg, "wasi_status": status, "stdout_bytes": len(output) - 4,
                  "result_sha256": digest, "goal_spec_sha256": spec_pin,
                  "hosted": {"worker_sha256": summary["worker_sha256"], "policy_sha256": summary["sandbox_sha256"],
                             **file_receipt},
                  "native": [native_results["rv64"], native_results["amd64"]]}
        if file_receipt:
            result["hosted"]["output_sha256"] = digest
        if imports is not None:
            result["import_validation"] = imports
        if runtime_imports_pin is not None:
            result["runtime_imports_sha256"] = runtime_imports_pin
        if import_pin is not None:
            result["approved_imports_sha256"] = import_pin
        if packaged_sample is not None:
            result["packaged_sample"] = packaged_sample
        if stock_command:
            result["packaged_command"] = True
        result.update(file_receipt)
        if options.wasi_fuel is not None:
            result["fuel_limit"] = fuel
        if uboot is not None:
            result["rv64_uboot"] = native_results["rv64_uboot"]
        if unleashed is not None:
            result["rv64_unleashed_sd"] = native_results["rv64_unleashed_sd"]
        if firecracker is not None:
            result["amd64_firecracker"] = native_results["amd64_firecracker"]
        if options.wasi_uefi is not None:
            result["amd64_uefi"] = native_results[f"amd64_uefi_{options.wasi_uefi}"]
        elif uefi_modes:
            result["amd64_uefi_media"] = {medium: native_results[f"amd64_uefi_{medium}"] for medium in uefi_modes}
        machine_profiles = {}
        if options.hosted_kvm:
            machine_profiles["hosted_kvm"] = {"qemu_pin": qemu_pins["amd64"]}
        if firecracker is not None and build.get("native_firecracker") == 1:
            machine_profiles["hosted_firecracker"] = {"firecracker": firecracker,
                                                     "firecracker_pin": options.firecracker_sha256}
        for name, runtime_pins in machine_profiles.items():
            expected = report["native"]["amd64"]
            stock_sample = packaged_sample is not None and report.get("hosted_native_wasi_sample") == 1
            machine_goal = wasi_goal.copy()
            if stock_sample:
                machine_goal["packaged_sample"] = packaged_sample
            machine_imports_pin = None
            if native_imports_pin is not None and kvm_supports_imports:
                machine_imports_pin = native_imports_pin
                machine_goal["expected_imports_sha256"] = machine_imports_pin
            stock_machine = stock_command or stock_sample
            sealed_input = None if stock_machine else data
            vm_profile = machine_profile(
                hosted, options.manifest_sha256, options.amd64_bundle, expected["manifest_sha256"],
                publisher_key=native_publisher,
                wasi_stdin=sealed_input is not None and not preopened_files,
                wasi_files=sealed_input is not None and preopened_files,
                wasi_command=stock_command, wasi_module=None if stock_machine else module,
                module_pin=None if stock_machine else options.module_sha256,
                wasi_goal=machine_goal, **runtime_pins,
            )
            run_directory = runtime / name
            machine, machine_output = run_hosted_wasi(
                run_directory, daemon, "--machine", vm_profile, options.module_sha256,
                sealed_input, options.stdin_sha256, qemu_pin=runtime_pins.get("qemu_pin"),
            )
            receipt = machine["machine"]
            firecracker_pin = runtime_pins.get("firecracker_pin")
            if (machine_output != output or receipt["wasi_status"] != status or receipt["output_sha256"] != digest
                    or (preopened_files and receipt.get("input_format") != "newc")
                    or (preopened_files and not stock_machine and receipt["initrd_sha256"] != derived_archives["amd64"])
                    or receipt["kernel_sha256"] != expected["kernel_sha256"]
                    or (stock_machine and receipt["initrd_sha256"] != expected["initrd_sha256"])
                    or receipt["bundle_sha256"] != expected["manifest_sha256"]
                    or receipt["launcher_manifest_sha256"] != report["launcher_manifest_sha256"]
                    or receipt.get("firecracker_sha256") != firecracker_pin
                    or receipt["guest_cpu_ns"] <= 0):
                raise ValueError(f"the {name} WASI reply differs from the approved deployment")
            if machine_imports_pin is not None or file_receipt or firecracker_pin is not None:
                record_path = run_directory / "state" / "machines" / machine["id"] / "machine.json"
                record = decode_json(read_limited(record_path, 64 * 1024))
                goal = record["goal"]
                if (record.get("machine_id") != receipt["machine_id"] or goal.get("spec_sha256") != receipt["spec_sha256"]
                        or any(goal.get(field) != value for field, value in file_receipt.items())):
                    raise ValueError(f"the {name} WASI execution differs from the approved deployment")
            if machine_imports_pin is not None:
                if (goal.get("expected_imports_sha256") != machine_imports_pin
                        or goal.get("imports_sha256") != machine_imports_pin
                        or receipt.get("inspected_imports_sha256") != goal.get("inspected_imports_sha256")
                        or receipt.get("inspected_imports_sha256") not in (None, machine_imports_pin)):
                    raise ValueError(f"the {name} WASI import audit differs from the approved deployment")
                receipt = receipt | {"runtime_imports_sha256": goal["imports_sha256"]}
            if firecracker_pin is not None:
                if (record.get("vmm") != "firecracker" or record.get("firecracker_sha256") != firecracker_pin
                        or record.get("firecracker_request_sha256") != firecracker_pin
                        or any(record.get(field) is not None for field in ("qemu_sha256", "qemu_request_sha256", "qemu_cpu"))
                        or "derived_initrd_sha256" in record
                        or goal.get("egress_policy") != "offline" or goal.get("module_sha256") != options.module_sha256
                        or goal.get("input_sha256") != options.stdin_sha256):
                    raise ValueError("the Hosted Firecracker execution differs from its approved runtime or input")
                receipt = receipt.copy()
                receipt["manifest_sha256"] = receipt.pop("bundle_sha256")
                receipt["result_sha256"] = receipt.pop("output_sha256")
                receipt.update(architecture=record["architecture"], accelerator=record["accelerator"], vmm=record["vmm"],
                               module_sha256=goal["module_sha256"], input_sha256=goal.get("input_sha256"),
                               egress_policy=goal["egress_policy"])
            result[name] = receipt | {"policy_sha256": machine["sandbox_sha256"]} | file_receipt
        if packaged_sample == "linear_score" and options.qualify_paired:
            labels = []
            if report.get("hosted_confidential_goal_policy") == 1:
                labels.append("confidential")
            if requires_internal_wasi(report):
                labels.append("internal")
            for classification in labels:
                result[classification] = qualify_classified_wasi(runtime, report, options, profile, data, result,
                                                                qemu_pins, classification)
                if options.kvm:
                    confirm_classified_wasi(report | {"acceptance": {"linear_score": result}},
                                            classification, set(NATIVE_ABI_PROFILES.values()))
            if requires_secret_wasi(report["core_version"]):
                result["secret"] = qualify_secret_wasi(runtime, report, options, result, qemu_pins)
                if options.kvm:
                    confirm_secret_wasi(report | {"acceptance": {"linear_score": result}})
        return result


def packaged_wasi_requirements(options):
    return {field: value for field, value in (
        ("arguments", options.wasi_arg or None),
        ("fuel_limit", options.wasi_fuel),
        ("result_sha256", options.wasi_result_sha256),
    ) if value is not None}


def verify_saved_packaged_wasi(qualification, options):
    requirements = packaged_wasi_requirements(options)
    if not requirements:
        return
    command = qualification["acceptance"].get("wasi_command", {})
    observed = {"fuel_limit": PORTABLE_DEFAULT_FUEL} | command
    if command.get("packaged_command") is not True or any(
        observed.get(field) != value for field, value in requirements.items()
    ):
        raise ValueError("the signed qualification differs from the requested packaged WASI command run")


def verify_packaged_approved_command(report, options):
    publisher = load_publisher_key(options.native_publisher_key) if options.native_publisher_key else None
    rv64 = options.rv64_bundle
    packages = []
    for arch, directory in (("rv64", rv64), ("amd64", options.amd64_bundle)):
        native = boot_bundle(directory, report["native"][arch]["manifest_sha256"], publisher_key=publisher)
        command = native.identity.get("approved_wasi_command")
        if command is None or "imports_sha256" not in command:
            if packaged_wasi_requirements(options):
                raise ValueError(f"the {arch} release lacks a packaged WASI command with an approved import digest")
            return None
        packages.append({name: value for name, value in command.items() if name != "worker_sha256"})
    command, amd64_command = packages
    if command != amd64_command:
        raise ValueError("the packaged WASI command approvals differ across native releases")
    stdin = command.get("input")
    selected = argparse.Namespace(**(vars(options) | {
        "wasi_command": rv64 / command["name"],
        "module_sha256": command["sha256"],
        "wasi_stdin_file": rv64 / stdin["name"] if stdin else None,
        "wasi_files": None,
        "stdin_sha256": stdin["sha256"] if stdin else None,
        "wasi_imports_sha256": command["imports_sha256"],
    }))
    return verify_wasi_command(report, selected, stock_command=True,
                               preopened_files=stdin is not None and stdin.get("format") == "newc")


def verify_packaged_linear_score(report, options, *, name="linear_score", expected=pack("<Ii", 0, 159), fuel=None):
    assets = options.hosted_bundle.resolve() / "assets"
    model = report[name]
    sample = argparse.Namespace(**(vars(options) | {
        "wasi_command": assets / f"{name}.wasm",
        "module_sha256": model["module_sha256"],
        "wasi_stdin_file": assets / PORTABLE_SCORE_INPUTS[name],
        "wasi_files": None,
        "stdin_sha256": model["input_sha256"],
        "wasi_result_sha256": sha256(expected).hexdigest(),
        "wasi_imports_sha256": None,
        "wasi_arg": [],
        "wasi_fuel": fuel,
        "wasi_uefi": None,
    }))
    return verify_wasi_command(report, sample, packaged_sample=name)


def verify_native_abi(report, options):
    from verify_native_pair import verify_packaged_abi_probe, verify_packaged_publication

    amd64_accel = "kvm" if options.kvm else "tcg"
    targets = [("rv64", "rv64", options.rv64_bundle, "tcg"),
               ("amd64", "amd64", options.amd64_bundle, amd64_accel)]
    if options.qualify_paired:
        targets.append(("amd64_tcg", "amd64", options.amd64_bundle, "tcg"))
    evidence = {}
    for profile, arch, directory, accel in targets:
        approved = report["native"][arch]
        bundle = boot_bundle(directory, approved["manifest_sha256"])
        measured = verify_packaged_abi_probe(bundle, accel)
        if "publication_programs" in approved:
            measured["publication"] = verify_packaged_publication(bundle, accel)
        confirm_native_abi_receipt(report, arch, accel, measured)
        evidence[profile] = measured
    for field, (_, _, description) in WASM_LIMIT_QUERIES.items():
        limits = evidence["rv64"].get(field)
        if any(entry.get(field) != limits for entry in evidence.values()):
            raise ValueError(f"the native ABI probes measured different {description}")
        hosted_field = f"hosted_{field}"
        if hosted_field in report and limits != report[hosted_field]:
            raise ValueError(f"the native ABI probes differ from the Hosted {description}")
    return evidence


def verify_native_wasi_reuse(report, options, acceptance):
    from verify_native_pair import verify_wasi_goal_reuse

    stock = acceptance.get("wasi_command", {})
    name = "wasi_command" if stock.get("packaged_command") is True and stock["wasi_status"] == 0 else "network_score"
    bundles = {"rv64": options.rv64_bundle, "amd64": options.amd64_bundle}
    pins = {"rv64": options.rv64_qemu_sha256, "amd64": options.amd64_qemu_sha256}
    publisher = load_publisher_key(options.native_publisher_key) if options.native_publisher_key else None
    profiles = {}
    for label, (arch, accel) in NATIVE_ABI_PROFILES.items():
        emulator = which(machine(arch, accel)[0])
        if emulator is None:
            raise ValueError(f"the {label} WASI goal reuse check requires QEMU")
        bundle = boot_bundle(bundles[arch], report["native"][arch]["manifest_sha256"],
                             verify_files=True, publisher_key=publisher)
        rv64 = arch == "rv64"
        profiles[label] = verify_wasi_goal_reuse(
            bundle, accel, acceptance[name], NATIVE_WASI_REUSE_ROUNDS, qemu=Path(emulator), qemu_pin=pins[arch],
            opensbi=options.rv64_opensbi_firmware if rv64 else None,
            opensbi_pin=options.rv64_opensbi_sha256 if rv64 else None,
            rv64_vector_bits=getattr(options, "rv64_vector_bits", None) if rv64 else None,
        )
    return {"sample": name, "profiles": profiles}


def verify_native_snapshots(report, options, snapshot_directory=None):
    script = ROOT / "tests/verify_native_snapshot.py"
    resource_options = ("--systemd-resources",) if options.snapshot_systemd_resources else ()
    bundles = {"rv64": options.rv64_bundle, "amd64": options.amd64_bundle}
    qemu_pins = {"rv64": options.rv64_qemu_sha256, "amd64": options.amd64_qemu_sha256}
    command_samples = snapshot_command_samples(report, options)
    samples = command_samples or {}
    model = required_snapshot_model(report) or "linear_score"
    if command_samples is None and model in report and report["offline_goal_policy"] == 1:
        for arch, bundle in bundles.items():
            release = boot_bundle(bundle, report["native"][arch]["manifest_sha256"])
            imports_pin = snapshot_model_import_pin(report, model, arch)
            samples[arch] = packaged_snapshot_sample(release, model, imports_pin=imports_pin)
    if options.snapshot_wasi_replies and not samples:
        raise ValueError("queued WASI replies require an approved offline WASI command")
    require_import_approval = getattr(options, "require_snapshot_wasi_import_approval", False)
    require_import_inspection = getattr(options, "require_snapshot_wasi_import_inspection", False)
    if (require_import_approval or require_import_inspection) and any(
        "imports_sha256" not in samples.get(arch, {}) for arch in bundles
    ):
        raise ValueError("paired snapshots require a WASI import approval from both native releases")
    if require_import_inspection and any(
        report["native"][arch].get("measures_wasi_import_digest") is not True for arch in bundles
    ):
        raise ValueError("paired snapshots require a WASI import digest probe on both native releases")
    profiles = [(arch, accel, None) for arch, accel in native_qemu_profiles(options.kvm)]
    if options.rv64_uboot_firmware is not None:
        profiles.append(("rv64", "tcg", "uboot"))
    if all((options.uefi_code, options.uefi_vars, options.uefi_code_sha256, options.uefi_vars_sha256)):
        profiles.extend((arch, accel, medium) for arch, accel in native_qemu_profiles(options.kvm) if arch == "amd64"
                        for medium in ("optical", "usb"))
    qboot = getattr(options, "qboot_firmware", None)
    qboot_pin = getattr(options, "qboot_sha256", None)
    microvm_block = report["native"]["amd64"].get("microvm_virtio_block") is True
    if qboot is not None:
        profiles.extend((arch, accel, "microvm") for arch, accel in native_qemu_profiles(options.kvm) if arch == "amd64")
    firecracker = getattr(options, "firecracker_executable", None)
    if firecracker is not None:
        profiles.append(("amd64", "kvm", "firecracker"))
    results = {}
    work = (TemporaryDirectory(prefix="clv-paired-snapshots-") if snapshot_directory is None
            else nullcontext(snapshot_directory))
    with work as temporary:
        for arch, accel, medium in profiles:
            name = "-".join(filter(None, (arch, accel, medium)))
            use_firecracker = name == FIRECRACKER_SNAPSHOT_PROFILE
            firecracker_options = (("--firecracker-executable", firecracker, "--firecracker-sha256", options.firecracker_sha256)
                                   if use_firecracker else ())
            output = Path(temporary) / f"{name}.tar.gz"
            native = report["native"][arch]
            release = {"manifest_sha256": native["manifest_sha256"], "revision": report["revision"],
                       "version": report["core_version"]}
            command = [sys.executable, "-B", script, "--bundle", bundles[arch],
                       "--bundle-sha256", native["manifest_sha256"], "--output-archive", output]
            command.extend(firecracker_options if use_firecracker else ("--retain-qemu",))
            if options.native_publisher_key is not None:
                command.extend(("--bundle-publisher-key", options.native_publisher_key))
                release["publisher_key_sha256"] = native["publisher_key_sha256"]
            sample = samples.get(arch)
            if sample is not None:
                if command_samples is not None:
                    command.extend(("--wasi-command-result-sha256", sample["result_sha256"]))
                    command.extend(f"--wasi-arg={argument}" for argument in sample.get("arguments", ()))
                    command.extend(("--wasi-fuel", str(sample["fuel"])))
                    if "reply_limit" in sample:
                        command.extend(("--wasi-reply-bytes", str(sample["reply_limit"])))
                else:
                    command.extend(("--wasi-sample", sample["name"]))
                if "imports_sha256" in sample:
                    command.extend(("--wasi-imports-sha256", sample["imports_sha256"]))
                if options.snapshot_wasi_replies:
                    command.append("--retain-wasi-reply")
            qemu_pin = None if use_firecracker else qemu_pins[arch]
            if qemu_pin is not None:
                command.extend(("--qemu-sha256", qemu_pin))
            if options.pin_snapshot_qemu_libraries and not use_firecracker:
                command.append("--pin-qemu-libraries")
            if options.pin_snapshot_qemu_cpu and not use_firecracker:
                command.append("--pin-qemu-cpu")
            vector_bits = getattr(options, "rv64_vector_bits", None)
            if arch == "rv64" and vector_bits is not None:
                command.extend(("--rv64-vector-bits", str(vector_bits)))
            command.extend(resource_options)
            opensbi_pin = None
            if arch == "rv64" and options.rv64_opensbi_firmware is not None:
                opensbi_pin = options.rv64_opensbi_sha256
                command.extend(("--opensbi-firmware", options.rv64_opensbi_firmware, "--opensbi-sha256", opensbi_pin))
            if medium == "uboot":
                command.extend(("--uboot-firmware", options.rv64_uboot_firmware,
                                "--uboot-sha256", options.rv64_uboot_sha256))
            elif medium == "microvm":
                command.extend(("--board", medium, "--qboot-firmware", qboot, "--qboot-sha256", qboot_pin))
            elif medium is not None and not use_firecracker:
                command.extend(("--uefi-boot", medium, "--uefi-code", options.uefi_code,
                                "--uefi-code-sha256", options.uefi_code_sha256, "--uefi-vars", options.uefi_vars,
                                "--uefi-vars-sha256", options.uefi_vars_sha256))
            attach_journal = options.tree_journal is not None and (medium != "microvm" or microvm_block)
            if attach_journal:
                command.extend(("--tree-journal", options.tree_journal,
                                "--tree-journal-sha256", options.tree_journal_sha256))
            environment = os.environ | {"CLV_TEST_ARCH": arch, "CLV_AMD64_ACCEL": accel}
            saved = run(command, capture_output=True, timeout=45, env=environment)
            if saved.returncode:
                raise ValueError(f"{name} release snapshot failed {saved.stderr.decode(errors='replace').strip()}")
            snapshot = json.loads(saved.stdout)
            manifest = snapshot["manifest_sha256"]
            archive_pin = snapshot["archive_sha256"]
            common = {"arch": arch, "accel": accel, "release": release, "manifest_sha256": manifest,
                      "initrd_sha256": native["initrd_sha256"], "offline_goal_recovered": True,
                      "archive_sha256": archive_pin, "archive_bytes": snapshot["archive_bytes"]}
            if use_firecracker:
                common.update(vmm="firecracker", firecracker_sha256=options.firecracker_sha256,
                              kernel_sha256=native["kernel_sha256"], snapshot_sha256=snapshot["snapshot_sha256"],
                              snapshot_bytes=snapshot["snapshot_bytes"], memory_sha256=snapshot["memory_sha256"],
                              memory_bytes=snapshot["memory_bytes"])
            else:
                common.update(qemu_seccomp=True, qemu_executable=snapshot["qemu_executable"])
            if sample is not None:
                common["wasi_sample"] = sample
                if options.snapshot_wasi_replies:
                    common["wasi_reply_child"] = snapshot.get("wasi_reply_child")
            if opensbi_pin is not None:
                common["opensbi_sha256"] = opensbi_pin
            expected_version = 2
            if attach_journal:
                common["tree_journal"] = snapshot.get("tree_journal")
                expected_version = 4
            if medium == "uboot":
                firmware = snapshot.get("uboot")
                if not isinstance(firmware, dict) or firmware.get("code_sha256") != options.rv64_uboot_sha256:
                    raise ValueError("the RV64 snapshot differs from the approved U-Boot firmware")
                common["uboot"] = firmware
                expected_version = 5
            elif medium == "microvm":
                common.update(board=medium, qboot_sha256=qboot_pin)
                expected_version = 6
            elif use_firecracker:
                expected_version = FIRECRACKER_SNAPSHOT_VERSION
            elif medium is not None:
                common["uefi"] = snapshot.get("uefi")
                expected_version = max(expected_version, 3)
            if (snapshot["version"] != expected_version or snapshot["kernel_sha256"] != native["kernel_sha256"]
                    or any(snapshot.get(field) != value for field, value in common.items())):
                raise ValueError(f"{name} saved snapshot differs from the approved release")
            if qemu_pin is not None and snapshot["runtime"]["qemu_sha256"] != qemu_pin:
                raise ValueError(f"{name} saved snapshot differs from the approved QEMU executable")
            restored = run([sys.executable, "-B", script, "--restore", output, "--manifest-sha256", manifest,
                            "--archive-sha256", archive_pin, *resource_options, *firecracker_options],
                           capture_output=True, timeout=30, env=environment)
            if restored.returncode:
                raise ValueError(f"{name} snapshot restore failed {restored.stderr.decode(errors='replace').strip()}")
            recovery = json.loads(restored.stdout)
            if any(recovery.get(field) != value for field, value in common.items()):
                raise ValueError(f"{name} restored snapshot differs from the approved release")
            if recovery.get("saved_resource_receipt") != snapshot_resource_receipt(snapshot):
                raise ValueError(f"{name} restored snapshot differs from its saved resource measurements")
            if sample is not None:
                verify_snapshot_wasi_reply(sample, snapshot.get("wasi_reply"))
                verify_snapshot_wasi_reply(sample, recovery.get("wasi_reply"))
            results[name] = {"snapshot": snapshot, "restored": recovery}
    if options.tree_journal is not None:
        verify_snapshot_tree_receipts(results, options.tree_journal_sha256, microvm_block=microvm_block)
    verify_snapshot_qboot_receipts(results, qboot_pin)
    verify_wasi_snapshot_receipts(report, results, require_queued=options.snapshot_wasi_replies,
                                  command_samples=command_samples, require_import_approval=require_import_approval,
                                  require_import_inspection=require_import_inspection)
    verify_snapshot_library_receipts(results, required=options.pin_snapshot_qemu_libraries)
    verify_snapshot_cpu_receipts(results, required=options.pin_snapshot_qemu_cpu)
    verify_snapshot_resource_receipts(results, required=options.snapshot_systemd_resources)
    return results


def verify_retained_native_sdks(report, options):
    from verify_native_pair import verify_packaged_publication, verify_retained_file_grant, verify_retained_wasi_worker

    candidates = {"rv64": boot_bundle(options.rv64_bundle, report["native"]["rv64"]["manifest_sha256"]),
                  "amd64": boot_bundle(options.amd64_bundle, report["native"]["amd64"]["manifest_sha256"])}
    retained = {(abi, arch): boot_bundle(bundle, pin) for abi, arch, bundle, pin in options.retained_native_sdk}
    results = {}
    for abi, release in report["retained_native_sdk"].items():
        exercised = {}
        for arch, accel in native_qemu_profiles(options.kvm):
            sdk = retained[abi, arch]
            candidate = candidates[arch]
            proof = verify_retained_file_grant(candidate, accel, sdk)
            if "publication_programs" in sdk.identity:
                proof["publication"] = verify_packaged_publication(candidate, accel, sdk=sdk)
            if "retained_wasi_workers" in report:
                expected = report["retained_wasi_workers"][abi]
                proof["wasi_worker"] = verify_retained_wasi_worker(
                    candidate, accel, sdk, expect_refusal=expected["expectation"] == "abi-version-refused",
                    result_sha256=RETAINED_WASI_RESULT_SHA256,
                    imports_sha256=retained_worker_import_receipt(report, abi, arch).get("imports_sha256"),
                )
            confirm_retained_sdk_result(report, release, arch, accel, proof)
            exercised[f"{arch}-{accel}"] = proof
        results[abi] = exercised
    return results


def verify_retained_wasi(report, options):
    measured = {}
    results = {}
    for abi, pins in report["retained_wasi"].items():
        key = pins["module_sha256"], pins["input_sha256"]
        if key not in measured:
            module, stdin = options.retained_wasi_sources[abi]
            sample = argparse.Namespace(**(vars(options) | {
                "wasi_command": module, "module_sha256": pins["module_sha256"],
                "wasi_stdin_file": stdin, "wasi_files": None, "stdin_sha256": pins["input_sha256"],
                "wasi_result_sha256": RETAINED_WASI_RESULT_SHA256, "wasi_arg": [], "wasi_fuel": None,
                "wasi_imports_sha256": None,
                "wasi_uefi": None, "rv64_uboot_firmware": None,
            }))
            measured[key] = verify_wasi_command(report, sample)
        results[abi] = measured[key]
    confirm_retained_wasi_results(report, results)
    return results


def hosted_migration_evidence(migrations):
    if len(migrations) == 1:
        return {"retained_hosted_migration": next(iter(migrations.values()))}
    return {"retained_hosted_migrations": migrations}


def retained_hosted_identities(report, options, withdrawals):
    key_path = options.retained_hosted_migration_publisher_key
    publisher = load_publisher_key(key_path) if key_path is not None else None
    candidate = verify_bundle(options.hosted_bundle, report["hosted_manifest_sha256"])["build"]
    after = candidate.get("ledger_schema")
    migrations = {}
    for path, pin in options.retained_hosted_migration:
        previous = verify_bundle(path, pin, publisher_key=publisher, withdrawals=withdrawals)
        build = previous["build"]
        before = build.get("ledger_schema")
        if type(before) is not int or type(after) is not int or before >= after:
            raise ValueError("a retained Hosted migration requires a release with an earlier ledger schema")
        identity = {"manifest_sha256": pin, "revision": build["git_revision"], "core_version": build["core_kernel_version"],
                    "previous_ledger_schema": before, "candidate_ledger_schema": after,
                    "migration_rehearsal": candidate.get("backup_migration") == 1}
        if "publisher_key_sha256" in previous:
            identity["publisher_key_sha256"] = previous["publisher_key_sha256"]
        migrations[pin] = identity
    return hosted_migration_evidence(migrations)


def confirm_hosted_transition(report, transition, previous_pin, previous_publisher):
    current = report["hosted_manifest_sha256"]
    if (not isinstance(transition, dict) or transition.get("upgraded_manifest_sha256") != current
            or transition.get("restored_manifest_sha256") != previous_pin
            or transition.get("upgraded_publisher_key_sha256") != report.get("hosted_publisher_key_sha256")
            or transition.get("restored_publisher_key_sha256") != previous_publisher):
        raise ValueError("the Hosted service upgrade or rollback selected a different package")
    before, after = transition.get("previous_ledger_schema"), transition.get("upgraded_ledger_schema")
    if type(before) is not int or type(after) is not int or before > after:
        raise ValueError("the Hosted service transition reports invalid ledger schemas")
    if after > before:
        if (transition.get("rollback_state") != "pre-upgrade-backup"
                or not transition.get("pre_upgrade_backup_sha256") or not transition.get("post_upgrade_audit_sha256")
                or transition.get("preserved_upgrade_manifest_sha256") != current):
            raise ValueError("Hosted migration lacks the pinned pre-upgrade restore and preserved new ledger")
    elif transition.get("rollback_state") != "in-place":
        raise ValueError("Hosted rollback used a different ledger schema")


def confirm_retained_hosted_migration(report, transition, approved):
    confirm_hosted_transition(report, transition, approved["manifest_sha256"], approved.get("publisher_key_sha256"))
    if (transition.get("previous_ledger_schema") != approved["previous_ledger_schema"]
            or transition.get("upgraded_ledger_schema") != approved["candidate_ledger_schema"]
            or transition.get("state_backup_manifest_sha256") != transition.get("pre_upgrade_backup_sha256")
            or (approved["migration_rehearsal"]
                and transition.get("state_backup_migrated_schema") != approved["candidate_ledger_schema"])):
        raise ValueError("the retained Hosted migration differs from its approved ledger and backup")


def run_acceptance(report, options, snapshot_directory=None):
    from verify_hosted_service import verify_direct, verify_outcome_retry, verify_switch, verify_workspace_review
    from verify_hosted_wasm import verify as verify_wasm
    hosted = options.hosted_bundle.resolve()
    native_pins = {arch: entry["manifest_sha256"] for arch, entry in report["native"].items()}
    portable = verify_wasm(options.bubblewrap.resolve(), amd64=options.amd64_bundle,
                           rv64=options.rv64_bundle, kvm=options.kvm, hosted_bundle=hosted,
                           native_pins=native_pins, hosted_pin=options.manifest_sha256)
    native = {result["architecture"]: result for result in portable["native"]}
    if (portable["module_sha256"] != report["module_sha256"]
            or len(native) != len(portable["native"]) or native.keys() != report["native"].keys()):
        raise ValueError("portable result does not cover the approved deployment")
    result_sha256 = sha256(portable["result"].to_bytes(4, "little", signed=True)).hexdigest()
    for architecture, result in native.items():
        if (result["kernel_sha256"] != report["native"][architecture]["kernel_sha256"]
                or result["manifest_sha256"] != native_pins[architecture]
                or result["result_sha256"] != result_sha256):
            raise ValueError(f"{architecture} execution differs from the approved kernel or portable result")
    stream = portable.get("wasi_stream")
    if report["wasi_stream_sha256"] is not None:
        expected = report["native"]
        if (stream is None or stream.get("egress") != "offline"
                or stream["module_sha256"] != report["wasi_stream_sha256"]
                or len(stream["native"]) != len(expected)
                or {item["architecture"] for item in stream["native"]} != expected.keys()):
            raise ValueError("the WASI stream did not run on the approved deployment")
        for item in stream["native"]:
            boot = expected[item["architecture"]]
            if (stream["input_sha256"] != boot["wasi_stream_input_sha256"]
                    or item["result_sha256"] != stream["result_sha256"]
                    or item.get("fuel_exhausted_without_reply") is not True
                    or any(item[key] != boot[key] for key in ("manifest_sha256", "kernel_sha256", "initrd_sha256"))):
                raise ValueError("the WASI stream proof differs from its release or output")
    if report["publication_backup"] in (2, 3):
        archived = portable.get("publication_archive", {})
        if archived.get("output_sha256") != result_sha256:
            raise ValueError("the restored Hosted publication differs from the native portable results")
        if report["publication_input"] == 1:
            handoff = archived.get("handoff", {})
            if (handoff.get("input_sha256") != result_sha256
                    or handoff.get("source_review_sha256") != archived["review_sha256"]
                    or handoff.get("archive_manifest_sha256") != archived["manifest_sha256"]):
                raise ValueError("the Hosted Wasm handoff differs from the approved recovered result")
            if report["publication_backup"] == 3 and not handoff.get("inherited_backup_sha256"):
                raise ValueError("the updated Hosted ledger did not preserve the original publication archive")
    installed = verify_direct(hosted, options.manifest_sha256)
    if installed["manifest_sha256"] != report["hosted_manifest_sha256"]:
        raise ValueError("the installed daemon differs from the approved deployment")
    acceptance = {"portable": portable, "installed": installed}
    if options.qualify_paired and "hosted_outcome_retry" in report:
        acceptance["hosted_outcome_retry"] = verify_outcome_retry(
            hosted, report["hosted_manifest_sha256"], options.bubblewrap.resolve(),
            publisher_key=options.hosted_publisher_key,
        )
    if options.qualify_paired and "hosted_workspace_review" in report:
        acceptance["hosted_workspace_review"] = verify_workspace_review(
            hosted, report["hosted_manifest_sha256"], options.bubblewrap.resolve(),
            publisher_key=options.hosted_publisher_key,
        )
    if "native_abi_probe_sha256" in report["native"]["rv64"]:
        acceptance["native_abi"] = verify_native_abi(report, options)
    for field, (option, verify_limits, description) in WASM_LIMIT_QUERIES.items():
        hosted_field = f"hosted_{field}"
        if hosted_field not in report:
            continue
        worker = hosted / "bin/clavenar-wasm-worker"
        measured = run([worker, option], capture_output=True, check=True, timeout=5)
        limits = verify_limits(decode_json(measured.stdout))
        if limits != report[hosted_field]:
            raise ValueError(f"the packaged Hosted Wasm worker differs from its manifest {description}")
        acceptance[hosted_field] = limits
    if "hosted_wasi_command_imports" in report:
        imports = measure_wasi_command_imports(hosted / "bin/clavenar-wasm-worker")
        if imports != report["hosted_wasi_command_imports"]:
            raise ValueError("the packaged Hosted Wasm worker differs from its manifest WASI command imports")
        acceptance["hosted_wasi_command_imports"] = imports
    if options.wasi_command is not None:
        acceptance["wasi_command"] = verify_wasi_command(report, options)
    elif options.qualify_paired and (command := verify_packaged_approved_command(report, options)) is not None:
        acceptance["wasi_command"] = command
    if options.qualify_paired and "linear_score" in report:
        acceptance["linear_score"] = verify_packaged_linear_score(report, options)
    sd_qemu = getattr(options, "rv64_unleashed_qemu", None)
    if sd_qemu is not None and "simd_score" not in report:
        raise ValueError("the Unleashed SD boot check requires the packaged SIMD workload")
    if "simd_score" in report and (options.qualify_paired or sd_qemu is not None):
        acceptance["simd_score"] = verify_packaged_linear_score(report, options, name="simd_score")
    if sd_qemu is not None and (publication := qualify_unleashed_publication(report, options)) is not None:
        acceptance["unleashed_publication"] = publication
    if sd_qemu is not None and (network := qualify_unleashed_network(report, options)) is not None:
        acceptance["unleashed_network"] = network
    extended_samples = [name for name in ("float_score", "network_score") if name in report]
    if options.qualify_paired and extended_samples:
        fuel_limit = portable_fuel_limit(verify_bundle(hosted, options.manifest_sha256)["build"])
        for name in extended_samples:
            acceptance[name] = verify_packaged_linear_score(
                report, options, name=name, expected=WASI_SNAPSHOT_RESULTS[name], fuel=fuel_limit
            )
    if options.qualify_paired and options.kvm and "network_score" in acceptance:
        acceptance["native_wasi_reuse"] = verify_native_wasi_reuse(report, options, acceptance)
    if getattr(options, "firecracker_executable", None) is not None:
        launches = firecracker_comparison_launches(report, options)
        acceptance["firecracker_publication"] = qualify_firecracker_publication(launches)
        acceptance["firecracker_checkpoint"] = qualify_firecracker_checkpoint(launches)
    if options.native_tap is not None:
        from verify_native_tap import verify_pair, verify_resource_pair

        rv64 = options.rv64_bundle, report["native"]["rv64"]["manifest_sha256"]
        amd64 = options.amd64_bundle, report["native"]["amd64"]["manifest_sha256"]
        acceptance["native_organizer"] = verify_pair(
            rv64, amd64, tap=options.native_tap, reply="Hello from MCP", peer="primary",
            accel="kvm" if options.kvm else "tcg", revision=report["revision"], recover_backup=True,
            organizer=True, hosted=(hosted, options.manifest_sha256, options.bubblewrap.resolve()),
            progress=False,
        )
        if options.native_mcp_checkpoint:
            peer, reply = options.native_mcp_checkpoint
            acceptance["native_mcp_checkpoint"] = verify_pair(
                rv64, amd64, tap=options.native_tap, reply=reply, peer=peer,
                accel="kvm" if options.kvm else "tcg", revision=report["revision"],
                recover_backup=True, progress=False,
            )
        if options.native_mcp_resource:
            peer, reply = options.native_mcp_resource
            acceptance["native_mcp_resource"] = verify_resource_pair(
                rv64, amd64, tap=options.native_tap, reply=reply.encode("utf-8"), peer=peer,
                accel="kvm" if options.kvm else "tcg", revision=report["revision"],
            )
            if options.native_mcp_resource_recovery:
                acceptance["native_mcp_resource_checkpoint"] = verify_pair(
                    rv64, amd64, tap=options.native_tap, reply=reply, peer=peer,
                    accel="kvm" if options.kvm else "tcg", revision=report["revision"],
                    recover_backup=True, progress=False, resource_checkpoint=True,
                )
        if options.native_model_checkpoint:
            peer, action = options.native_model_checkpoint
            measured_hosted = (hosted, options.manifest_sha256, options.bubblewrap.resolve()) if options.native_model_publication else None
            acceptance["native_model_checkpoint"] = verify_pair(
                rv64, amd64, tap=options.native_tap, reply=action, peer=peer,
                accel="kvm" if options.kvm else "tcg", revision=report["revision"],
                recover_backup=True, progress=False, model_checkpoint=True, hosted=measured_hosted,
            )
    if options.native_recovery:
        acceptance["native_recovery"] = verify_native_recovery(report, options)
    if options.native_snapshots:
        acceptance["native_snapshots"] = verify_native_snapshots(
            report | {"acceptance": acceptance}, options, snapshot_directory
        )
    if options.require_retained_wasi:
        acceptance["retained_wasi"] = verify_retained_wasi(report, options)
    if options.retained_native_sdk:
        acceptance["retained_native_sdk"] = verify_retained_native_sdks(report | {"acceptance": acceptance}, options)
    if options.previous_native:
        acceptance["native_upgrade"] = verify_native_upgrade(report, options, acceptance.get("native_abi", {}))
    if options.hosted_kvm:
        from verify_hosted_machine import verify as verify_machine
        machine = verify_machine(options.amd64_bundle.resolve(), hosted,
                                 native_pin=native_pins["amd64"], hosted_pin=options.manifest_sha256,
                                 publisher_key=options.native_publisher_key)
        if (machine["bundle_sha256"] != report["native"]["amd64"]["manifest_sha256"]
                or machine.get("publisher_key_sha256") != report["native"]["amd64"].get("publisher_key_sha256")
                or machine["result_sha256"] != result_sha256
                or machine["launcher_manifest_sha256"] != report["launcher_manifest_sha256"]):
            raise ValueError("the Hosted Goal Machine differs from the measured paired deployment")
        if report["publication_backup"] in (2, 3):
            archived = machine.get("publication_archive") or {}
            if archived.get("output_sha256") != machine["result_sha256"]:
                raise ValueError("the restored Hosted Goal Machine artifact differs from its guest result")
        acceptance["hosted_kvm"] = machine
    if options.previous_hosted_bundle is not None:
        transition = verify_switch(hosted, options.manifest_sha256, options.previous_hosted_bundle.resolve(),
                                   options.previous_hosted_sha256,
                                   publisher_key=options.hosted_publisher_key,
                                   previous_publisher_key=options.previous_hosted_publisher_key)
        confirm_hosted_transition(report, transition, options.previous_hosted_sha256,
                                  report.get("previous_hosted_publisher_key_sha256"))
        acceptance["hosted_upgrade"] = transition
        confirm_hosted_reflex_expiry(report | {"acceptance": acceptance})
    if options.retained_hosted_migration:
        transitions = {}
        approved = report.get("retained_hosted_migrations")
        for previous, pin in options.retained_hosted_migration:
            transition = verify_switch(hosted, options.manifest_sha256, previous, pin,
                                       publisher_key=options.hosted_publisher_key,
                                       previous_publisher_key=options.retained_hosted_migration_publisher_key)
            migration = approved[pin] if approved is not None else report["retained_hosted_migration"]
            confirm_retained_hosted_migration(report, transition, migration)
            transitions[pin] = transition
        acceptance.update(hosted_migration_evidence(transitions))
    if options.uefi_code is not None:
        acceptance["amd64_uefi"] = verify_firmware(report, result_sha256, options)
    verify_uefi_snapshot_receipts(acceptance)
    verify_uboot_snapshot_receipt(acceptance)
    return acceptance


def additional_evidence_paths(parser, qualifications, inputs, flag):
    paths = {report.resolve(): artifact for report, artifact in inputs}
    if len(paths) != len(inputs):
        parser.error(f"supply {flag} once per additional qualification")
    if not paths.keys() <= qualifications:
        parser.error(f"{flag} requires a matching --additional-qualification report")
    return paths


def additional_boot_pins(parser, qualifications, inputs):
    names = {"rv64-qemu", "amd64-qemu", "rv64-unleashed-qemu", "rv64-opensbi", "rv64-uboot", "uefi-code",
             "uefi-vars", "qboot", "firecracker"}
    approved = {}
    for location, name, value in inputs:
        report = Path(location).resolve()
        if report not in qualifications:
            parser.error("--additional-boot-pin requires a matching --additional-qualification REPORT")
        if name not in names:
            parser.error(f"--additional-boot-pin INPUT must be one of {', '.join(sorted(names))}")
        try:
            digest = digest_argument(value)
        except argparse.ArgumentTypeError as error:
            parser.error(f"--additional-boot-pin {error}")
        pins = approved.setdefault(report, {})
        field = f"{name.replace('-', '_')}_sha256"
        if field in pins and pins[field] != digest:
            parser.error(f"conflicting {name} digests for the same additional qualification")
        pins[field] = digest
    return approved


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rv64-bundle", type=Path, required=True)
    parser.add_argument("--amd64-bundle", type=Path, required=True)
    parser.add_argument("--rv64-sha256", type=digest_argument, help="pin the RV64 checksum manifest")
    parser.add_argument("--amd64-sha256", type=digest_argument, help="pin the AMD64 checksum manifest")
    parser.add_argument("--hosted-bundle", type=Path, required=True)
    parser.add_argument("--manifest-sha256", type=digest_argument, help="pin the Hosted checksum manifest")
    parser.add_argument("--native-publisher-key", type=Path, help="trusted publisher key for both native bundles")
    parser.add_argument("--hosted-publisher-key", type=Path, help="trusted publisher key for the Hosted bundle")
    parser.add_argument("--require-reproducible", action="store_true", help="require independent rebuild evidence from all three packages")
    parser.add_argument("--revision")
    parser.add_argument("--cargo-lock-sha256", type=digest_argument, help="pin the workspace Cargo.lock from the approved source revision")
    parser.add_argument("--require-abi-version", type=abi_version_argument, action="append",
                        help="require a specified ABI version in the measured native compatibility list")
    parser.add_argument("--require-wasi-command-import", action="append", metavar="NAME",
                        dest="required_wasi_command_imports", default=[],
                        help="require a named WASI import in the measured Native and Hosted command inventories")
    parser.add_argument("--require-wasi-import-approval", action="store_true",
                        help="require the measured command imports to be enforced across the paired runtimes")
    parser.add_argument("--require-wasi-import-inspection", action="store_true",
                        help="require a separate pre-execution inspection on each Native and Hosted KVM WASI run")
    parser.add_argument("--policy-receipt", metavar=("FILE", "SHA256"), nargs=2, action="append",
                        help="bind qualified native policy evidence to this deployment")
    parser.add_argument("--require-policy-kvm", action="store_true", help="require an AMD64 KVM policy receipt")
    parser.add_argument("--core-version")
    parser.add_argument("--bubblewrap", type=Path, help="execute all three platforms after checking identity")
    from native_tap import tap_name

    parser.add_argument("--qualify-standalone", action="store_true", help="run the pinned Phase 15 deployment qualification")
    parser.add_argument("--qualify-paired", action="store_true", help="run the signed QEMU and Hosted deployment qualification")
    parser.add_argument("--sign-qualification", type=Path, help="sign the completed paired report with this Ed25519 key")
    parser.add_argument("--verify-qualification", type=Path, help="verify a saved signed paired report without booting guests")
    parser.add_argument("--qualification-publisher-key", type=Path, help="approved Ed25519 key for the saved report")
    parser.add_argument("--qualification-sha256", type=digest_argument, help="pin the reviewed qualification report")
    parser.add_argument("--additional-qualification", action="append", type=Path, nargs=2, metavar=("REPORT", "PUBLIC_KEY"),
                        help="verify another signed qualification for the same deployment")
    parser.add_argument("--additional-snapshot-archive", action="append", type=Path, nargs=2, default=[],
                        metavar=("REPORT", "ARCHIVE"), help="verify the saved VM snapshots of an additional qualification")
    parser.add_argument("--additional-native-coverage-directory", action="append", type=Path, nargs=2, default=[],
                        metavar=("REPORT", "DIR"), help="verify the native job receipts of an additional qualification")
    parser.add_argument("--additional-boot-pin", action="append", nargs=3, default=[], metavar=("REPORT", "INPUT", "SHA256"),
                        help="approve an emulator or firmware digest for one additional qualification")
    parser.add_argument("--require-qualification-distribution", action="append", nargs=2, metavar=("ID", "VERSION"),
                        help="require a signed Linux qualification from this distribution and version")
    add_withdrawal_options(parser)
    parser.add_argument("--require-archive-digests", action="store_true", help="match each supplied archive to its signed download digest")
    parser.add_argument("--native-recovery", action="store_true", help="qualify both native checkpoint and tree handoffs")
    parser.add_argument("--native-snapshots", action="store_true", help="verify saved native release VM snapshots")
    parser.add_argument("--native-snapshot-archive", type=Path,
                        help="retain the checked VM snapshots in one archive or verify it against a signed report")
    parser.add_argument("--snapshot-wasi-replies", action="store_true",
                        help="retain or require completed WASI replies in every native snapshot")
    parser.add_argument("--snapshot-wasi-sample", choices=PORTABLE_SCORE_INPUTS,
                        help="select the packaged scoring sample used in every native snapshot")
    parser.add_argument("--rv64-vector-bits", type=int, choices=RV64_VECTOR_WIDTHS,
                        help="qualify or require this RV64 vector width for WASI runs and snapshots")
    parser.add_argument("--snapshot-wasi-command-result-sha256", type=digest_argument,
                        help="approve the typed reply of the command packaged into both native releases")
    parser.add_argument("--snapshot-wasi-imports-sha256", type=digest_argument,
                        help="approve the import digest of the command restored in each snapshot")
    parser.add_argument("--require-snapshot-wasi-import-approval", action="store_true",
                        help="require an enforced WASI import approval in each snapshot recovery receipt")
    parser.add_argument("--require-snapshot-wasi-import-inspection", action="store_true",
                        help="require an audited WASI import inspection before saving every Virtual snapshot")
    parser.add_argument("--snapshot-wasi-arg", action="append", default=[],
                        help="pass or require a literal argument for the approved WASI snapshot command")
    parser.add_argument("--snapshot-wasi-fuel", type=int, help="approve the WASI snapshot command's instruction fuel")
    parser.add_argument("--snapshot-wasi-reply-bytes", type=int, help="approve the WASI snapshot command's typed reply limit")
    parser.add_argument("--pin-snapshot-qemu-libraries", action="store_true",
                        help="require matching QEMU library measurements for every snapshot")
    parser.add_argument("--pin-snapshot-qemu-cpu", action="store_true",
                        help="require matching QEMU CPU measurements for every snapshot")
    parser.add_argument("--snapshot-systemd-resources", action="store_true",
                        help="run or require snapshots with delegated QEMU resource limits")
    parser.add_argument("--tree-journal", type=Path, help="attach an approved read-only journal to the selected snapshots")
    parser.add_argument("--tree-journal-sha256", type=digest_argument, help="pin the tree journal used by the snapshots")
    parser.add_argument("--qboot-firmware", type=Path, help="include AMD64 microvm snapshots with this measured qboot ROM")
    parser.add_argument("--qboot-sha256", type=digest_argument, help="pin the qboot ROM for AMD64 microvm snapshots")
    parser.add_argument("--firecracker-executable", type=Path, help="include Firecracker in packaged WASI qualification")
    parser.add_argument("--firecracker-sha256", type=digest_argument, help="pin the qualified Firecracker executable")
    parser.add_argument("--native-tap", type=tap_name, help="qualify the standalone organizer with TLS release bundles")
    parser.add_argument("--native-mcp-checkpoint", nargs=2, metavar=("PEER", "REPLY"),
                        help="qualify an approved MCP checkpoint and cold recovery in both directions")
    parser.add_argument("--native-mcp-resource", nargs=2, metavar=("PEER", "REPLY"),
                        help="qualify an approved resource read and denied traffic on the Native profiles")
    parser.add_argument("--native-mcp-resource-recovery", action="store_true",
                        help="also retain and recover the approved MCP resource reply in both directions")
    parser.add_argument("--native-model-checkpoint", nargs=2, metavar=("PEER", "ACTION"),
                        help="qualify or require recovery of an approved Native model decision")
    parser.add_argument("--native-model-publication", action="store_true",
                        help="require reviewed publication, offline replay and Hosted input from the recovered search")
    parser.add_argument("--kvm", action="store_true", help="use KVM for the AMD64 guest in execution checks")
    parser.add_argument("--hosted-kvm", action="store_true", help="also check a delegated Hosted AMD64 Goal Machine")
    parser.add_argument("--wasi-command", type=Path, help="compare one approved WASI command across the three runtimes")
    parser.add_argument("--module-sha256", type=digest_argument, help="pin the WASI command module")
    parser.add_argument("--wasi-arg", action="append", default=[], help="append one explicit WASI command argument")
    parser.add_argument("--wasi-fuel", type=int, help="approve the same fuel allowance for each WASI command run")
    wasi_input = parser.add_mutually_exclusive_group()
    wasi_input.add_argument("--wasi-stdin-file", type=Path, help="supply one sealed stdin for the WASI runs")
    wasi_input.add_argument("--wasi-files", type=Path, help="supply an approved newc file archive for the WASI runs")
    parser.add_argument("--stdin-sha256", type=digest_argument, help="pin the sealed WASI input")
    parser.add_argument("--wasi-result-sha256", type=digest_argument, help="also require an approved binary reply digest")
    parser.add_argument("--wasi-imports-sha256", type=digest_argument, help="pin the exact sorted JSON import list of the supplied command")
    parser.add_argument("--rv64-qemu-sha256", type=digest_argument, help="pin QEMU for RV64 WASI, journal measurements or snapshots")
    parser.add_argument("--rv64-unleashed-qemu", type=Path, help="execute the HiFive Unleashed SD qualification with this QEMU")
    parser.add_argument("--rv64-unleashed-qemu-sha256", type=digest_argument, help="run or require an Unleashed SD boot with this QEMU pin")
    parser.add_argument("--amd64-qemu-sha256", type=digest_argument, help="pin QEMU for AMD64 WASI, journal measurements or snapshots")
    parser.add_argument("--rv64-uboot-firmware", type=Path, help="boot the approved RV64 U-Boot media for WASI or snapshots")
    parser.add_argument("--rv64-uboot-sha256", type=digest_argument, help="pin the U-Boot firmware")
    parser.add_argument("--rv64-opensbi-firmware", type=Path, help="use this OpenSBI binary for RV64 WASI or snapshots")
    parser.add_argument("--rv64-opensbi-sha256", type=digest_argument, help="pin the OpenSBI binary")
    parser.add_argument("--wasi-uefi", choices=("optical", "usb"), help="also run the packaged WASI command from AMD64 UEFI media")
    parser.add_argument("--previous-native", action="append", nargs=3, metavar=("ARCH", "DIRECTORY", "SHA256"),
                        help="pin one native bundle from the previous paired release")
    parser.add_argument("--previous-native-publisher-key", type=Path, help="verify the previous native release's publisher")
    parser.add_argument("--previous-qualification", type=Path, help="require the original qualified previous release archives")
    parser.add_argument("--previous-qualification-publisher-key", type=Path, help="approved Ed25519 key for the previous report")
    parser.add_argument("--previous-qualification-sha256", type=digest_argument, help="pin the reviewed previous qualification")
    parser.add_argument("--require-abi-continuity", action="store_true",
                        help="preserve the previous release's advertised versions and checked SDK ABI values")
    parser.add_argument("--retained-native-sdk", action="append", nargs=4, metavar=("ABI", "ARCH", "BUNDLE", "SHA256"),
                        help="verify original SDK programs for an advertised compatible native ABI")
    parser.add_argument("--require-retained-sdk-coverage", action="store_true",
                        help="require both SDK archives for every advertised compatible native ABI")
    parser.add_argument("--require-retained-wasi", action="store_true",
                        help="require execution evidence for the original WASI sample in every retained SDK pair")
    parser.add_argument("--require-retained-wasi-workers", action="store_true",
                        help="also run each SDK pair's original native WASI worker on the candidate kernel")
    parser.add_argument("--expect-retained-wasi-worker-refusal", action="append", default=[], metavar="ABI",
                        help="expect the corresponding original native WASI worker to refuse the newer ABI")
    parser.add_argument("--expect-retained-sdk-refusal", action="append", default=[], metavar="ABI",
                        help="expect the retained SDK reader to refuse a newer ABI before reading")
    parser.add_argument("--previous-hosted-bundle", type=Path, help="verify a systemd upgrade and rollback")
    parser.add_argument("--previous-hosted-sha256", help="pin the previous Hosted checksum manifest")
    parser.add_argument("--previous-hosted-publisher-key", type=Path, help="verify the previous Hosted release's publisher")
    parser.add_argument("--retained-hosted-migration", action="append", nargs=2, metavar=("BUNDLE", "SHA256"),
                        help="verify migration and rollback from an approved older Hosted ledger schema")
    parser.add_argument("--retained-hosted-migration-publisher-key", type=Path,
                        help="verify the publisher of the retained Hosted migration bundle")
    parser.add_argument("--uefi-code", type=Path, help="check the AMD64 ISO with this OVMF code image")
    parser.add_argument("--uefi-vars", type=Path, help="initial OVMF variable store")
    parser.add_argument("--uefi-code-sha256", type=digest_argument, help="pin the firmware code image")
    parser.add_argument("--uefi-vars-sha256", type=digest_argument, help="pin the initial firmware variable store")
    parser.add_argument("--managed-uefi", action="store_true", help="qualify the managed UEFI goals and RV64 journal recovery")
    parser.add_argument("--file-experiment", action="store_true", help="compare native word-count trials from the approved firmware archive")
    parser.add_argument("--experiment-resources", action="store_true", help="include delegated cgroup usage in the file trials")
    parser.add_argument("--native-network-receipt", action="append", nargs=2, metavar=("FILE", "SHA256"),
                        help="verify a pinned native network fixture receipt")
    parser.add_argument("--native-coverage-directory", type=Path,
                        help="verify the archived native job receipts against a signed qualification")
    parser.add_argument("--require-native-coverage-host", action="store_true",
                        help="require native receipts from each qualification's recorded Linux distribution and version")
    parser.add_argument("--require-network-kvm", action="store_true", help="require AMD64 KVM network receipts")
    parser.add_argument("--measure-native-devices", action="store_true",
                        help="measure native journal I/O across the approved QEMU targets")
    parser.add_argument("--native-journal-work-dir", type=Path,
                        help="directory for temporary native journal images during measurement")
    parser.add_argument("--require-native-journal-filesystem", action="append", metavar="FILESYSTEM",
                        dest="required_journal_filesystems", default=[],
                        help="require every native journal measurement to use an approved filesystem type")
    parser.add_argument("--require-native-journal-retirement", action="store_true",
                        help="require checkpoint flush timeout and late recovery evidence on each native profile")
    parser.add_argument("--require-native-publication-retirement", action="store_true",
                        help="require publication flush timeout and late recovery evidence on each native profile")
    options = parser.parse_args()
    if any(STORAGE_FILESYSTEM.fullmatch(value) is None for value in options.required_journal_filesystems):
        parser.error("--require-native-journal-filesystem expects a Linux filesystem type")
    options.required_journal_filesystems = sorted(set(options.required_journal_filesystems))
    if options.require_retained_wasi_workers:
        options.require_retained_wasi = True
    if options.expect_retained_wasi_worker_refusal and not options.require_retained_wasi_workers:
        parser.error("--expect-retained-wasi-worker-refusal requires --require-retained-wasi-workers")
    if options.sign_qualification is not None and not options.qualify_paired:
        parser.error("--sign-qualification requires --qualify-paired")
    if (options.verify_qualification is None) != (options.qualification_publisher_key is None):
        parser.error("--verify-qualification and --qualification-publisher-key are used together")
    reviewing = options.verify_qualification is not None
    if options.wasi_imports_sha256 is not None and options.wasi_command is None and not reviewing:
        parser.error("--wasi-imports-sha256 requires --wasi-command or --verify-qualification")
    if options.qualification_sha256 is not None and not reviewing:
        parser.error("--qualification-sha256 requires --verify-qualification")
    if options.additional_qualification and not reviewing:
        parser.error("--additional-qualification requires --verify-qualification")
    if options.require_native_coverage_host and not (options.qualify_paired or reviewing):
        parser.error("--require-native-coverage-host requires --qualify-paired or --verify-qualification")
    additional_reports = {report.resolve() for report, _ in options.additional_qualification or ()}
    boot_pins = additional_boot_pins(parser, additional_reports, options.additional_boot_pin)
    snapshot_archives = additional_evidence_paths(parser, additional_reports, options.additional_snapshot_archive,
                                                 "--additional-snapshot-archive")
    coverage_directories = additional_evidence_paths(parser, additional_reports, options.additional_native_coverage_directory,
                                                     "--additional-native-coverage-directory")
    if options.native_coverage_directory is not None and (not reviewing or options.policy_receipt or options.native_network_receipt):
        parser.error("--native-coverage-directory supplies the native receipts for --verify-qualification")
    if options.require_qualification_distribution:
        if not reviewing:
            parser.error("--require-qualification-distribution requires --verify-qualification")
        options.require_archive_digests = True
    if options.native_snapshot_archive is not None and not reviewing:
        if options.native_snapshot_archive.exists() or options.native_snapshot_archive.is_symlink():
            parser.error("--native-snapshot-archive requires a new output file")
        options.native_snapshots = True
    if options.snapshot_wasi_replies and not (options.native_snapshots or reviewing):
        parser.error("--snapshot-wasi-replies requires native snapshots or signed review")
    if options.snapshot_wasi_sample is not None:
        if not (options.native_snapshots or reviewing):
            parser.error("--snapshot-wasi-sample requires native snapshots or signed review")
        if options.snapshot_wasi_command_result_sha256 is not None:
            parser.error("choose either a packaged scoring sample or an approved snapshot command")
    if options.rv64_vector_bits is not None and not (reviewing or options.qualify_paired and options.native_snapshots):
        parser.error("--rv64-vector-bits requires paired qualification with native snapshots or signed review")
    if options.snapshot_wasi_command_result_sha256 is not None and not (options.native_snapshots or reviewing):
        parser.error("--snapshot-wasi-command-result-sha256 requires native snapshots or signed review")
    if options.snapshot_wasi_imports_sha256 is not None and not (
            reviewing or options.native_snapshots and options.snapshot_wasi_command_result_sha256 is not None):
        parser.error("--snapshot-wasi-imports-sha256 requires approved command snapshots or signed review")
    if options.require_snapshot_wasi_import_approval and not (options.native_snapshots or reviewing):
        parser.error("--require-snapshot-wasi-import-approval requires native snapshots or signed review")
    if options.require_snapshot_wasi_import_inspection and not (options.native_snapshots or reviewing):
        parser.error("--require-snapshot-wasi-import-inspection requires native snapshots or signed review")
    snapshot_limits = requested_snapshot_limits(options)
    if (options.snapshot_wasi_arg or snapshot_limits) and options.snapshot_wasi_command_result_sha256 is None:
        parser.error("WASI snapshot arguments and limits require --snapshot-wasi-command-result-sha256")
    if options.pin_snapshot_qemu_libraries and not (options.native_snapshots or reviewing):
        parser.error("--pin-snapshot-qemu-libraries requires native snapshots or signed review")
    if options.pin_snapshot_qemu_cpu and not (options.native_snapshots or reviewing):
        parser.error("--pin-snapshot-qemu-cpu requires native snapshots or signed review")
    if options.snapshot_systemd_resources and not (options.native_snapshots or reviewing):
        parser.error("--snapshot-systemd-resources requires native snapshots or signed review")
    if options.require_archive_digests and not reviewing:
        parser.error("--require-archive-digests requires --verify-qualification")
    if options.require_retained_sdk_coverage and not (options.qualify_paired or reviewing):
        parser.error("--require-retained-sdk-coverage requires --qualify-paired or --verify-qualification")
    if options.require_abi_version and not (options.qualify_paired or reviewing):
        parser.error("--require-abi-version requires --qualify-paired or --verify-qualification")
    if options.required_wasi_command_imports:
        if not (options.qualify_paired or reviewing):
            parser.error("--require-wasi-command-import requires --qualify-paired or --verify-qualification")
        try:
            options.required_wasi_command_imports = verify_wasi_command_imports(
                sorted(set(options.required_wasi_command_imports))
            )
        except ValueError as error:
            parser.error(str(error))
    if options.require_wasi_import_approval and not (options.qualify_paired or reviewing):
        parser.error("--require-wasi-import-approval requires --qualify-paired or --verify-qualification")
    if options.require_wasi_import_inspection and not (options.qualify_paired or reviewing):
        parser.error("--require-wasi-import-inspection requires --qualify-paired or --verify-qualification")
    if options.require_retained_wasi and (not (options.qualify_paired or reviewing) or not options.retained_native_sdk):
        parser.error("--require-retained-wasi requires retained native SDKs and paired qualification or signed review")
    if reviewing:
        if any((options.bubblewrap, options.qualify_paired, options.qualify_standalone,
                options.measure_native_devices, options.native_snapshots,
                options.uefi_code, options.uefi_vars, options.rv64_uboot_firmware, options.rv64_opensbi_firmware,
                options.rv64_unleashed_qemu, options.tree_journal, options.qboot_firmware, options.firecracker_executable)):
            parser.error("--verify-qualification checks the saved report without live execution inputs")
        if not (options.revision and options.native_publisher_key and options.hosted_publisher_key):
            parser.error("--verify-qualification requires the revision and bundle publisher keys")
        options.require_reproducible = True
        options.require_policy_kvm |= bool(options.policy_receipt)
        options.require_network_kvm |= bool(options.native_network_receipt)
    elif options.manifest_sha256 is None:
        parser.error("--manifest-sha256 is required unless reviewing a signed qualification")
    if not reviewing and ((options.rv64_unleashed_qemu is None) != (options.rv64_unleashed_qemu_sha256 is None)
                          or options.rv64_unleashed_qemu is not None and options.bubblewrap is None):
        parser.error("the Unleashed SD boot check requires --rv64-unleashed-qemu, its SHA-256 pin and --bubblewrap")
    if not reviewing and ((options.tree_journal is None) != (options.tree_journal_sha256 is None)
                          or (options.tree_journal is not None and not options.native_snapshots)):
        parser.error("--tree-journal requires a snapshot check and --tree-journal-sha256")
    if not reviewing and (options.qboot_firmware is None) != (options.qboot_sha256 is None):
        parser.error("--qboot-firmware and --qboot-sha256 are used together")
    if options.qboot_firmware is not None and not (options.native_snapshots or options.qualify_paired):
        parser.error("qboot firmware requires native snapshots")
    if not reviewing and ((options.firecracker_executable is None) != (options.firecracker_sha256 is None)
                          or options.firecracker_executable is not None and not options.qualify_paired):
        parser.error("--firecracker-executable and --firecracker-sha256 require paired qualification")
    if options.qualify_paired:
        required = {
            "--native-publisher-key": options.native_publisher_key,
            "--hosted-publisher-key": options.hosted_publisher_key,
            "--policy-receipt": options.policy_receipt,
            "--native-network-receipt": options.native_network_receipt,
            "--uefi-code": options.uefi_code,
            "--uefi-vars": options.uefi_vars,
            "--uefi-code-sha256": options.uefi_code_sha256,
            "--uefi-vars-sha256": options.uefi_vars_sha256,
            "--previous-native": options.previous_native,
            "--previous-hosted-bundle": options.previous_hosted_bundle,
            "--previous-hosted-sha256": options.previous_hosted_sha256,
        }
        missing = [flag for flag, value in required.items() if not value]
        if missing:
            parser.error(f"--qualify-paired requires {', '.join(missing)}")
        options.qualify_standalone = True
        options.require_policy_kvm = True
        options.require_network_kvm = True
        options.kvm = True
        options.hosted_kvm = True
        options.managed_uefi = True
        options.file_experiment = True
        options.experiment_resources = True
        options.measure_native_devices = True
    if options.wasi_command is not None:
        if options.bubblewrap is None or options.module_sha256 is None:
            parser.error("--wasi-command requires --bubblewrap and --module-sha256")
        if (options.wasi_stdin_file is None and options.wasi_files is None) != (options.stdin_sha256 is None):
            parser.error("a WASI input file and --stdin-sha256 are used together")
    elif any((options.module_sha256, options.wasi_stdin_file, options.wasi_files, options.stdin_sha256)):
        parser.error("external WASI module and input pins require --wasi-command")
    elif packaged_wasi_requirements(options) and not (options.qualify_paired or reviewing):
        parser.error("WASI arguments, fuel and reply approval require --wasi-command or a paired qualification")
    if not reviewing and (options.rv64_uboot_firmware is None) != (options.rv64_uboot_sha256 is None):
        parser.error("--rv64-uboot-firmware and --rv64-uboot-sha256 are used together")
    if options.rv64_uboot_firmware is not None and not (options.wasi_command or options.qualify_paired or options.native_snapshots):
        parser.error("the RV64 U-Boot check requires a WASI command, snapshot check or paired qualification")
    if not reviewing and (options.rv64_opensbi_firmware is None) != (options.rv64_opensbi_sha256 is None):
        parser.error("--rv64-opensbi-firmware and --rv64-opensbi-sha256 are used together")
    if options.rv64_opensbi_firmware is not None and not (options.wasi_command or options.qualify_paired or options.native_snapshots):
        parser.error("the RV64 OpenSBI pin requires a WASI command, snapshot check or paired qualification")
    if (options.rv64_qemu_sha256 is not None or options.amd64_qemu_sha256 is not None) and not (
            options.wasi_command or options.qualify_paired or options.native_snapshots
            or options.measure_native_devices or reviewing):
        parser.error("QEMU pins require a WASI command, snapshot check, journal measurement or signed qualification")
    if options.wasi_uefi and not (options.wasi_command and options.uefi_code and options.uefi_vars
                                 and options.uefi_code_sha256 and options.uefi_vars_sha256):
        parser.error("--wasi-uefi requires the WASI command and pinned OVMF code and variable files")
    if options.require_network_kvm and not (options.native_network_receipt or options.native_coverage_directory):
        parser.error("--require-network-kvm requires --native-network-receipt")
    if options.measure_native_devices and not (options.rv64_sha256 and options.amd64_sha256):
        parser.error("--measure-native-devices requires both native manifest pins")
    if options.native_journal_work_dir is not None and not options.measure_native_devices:
        parser.error("--native-journal-work-dir requires native journal measurement")
    if options.required_journal_filesystems and not (options.measure_native_devices or reviewing):
        parser.error("--require-native-journal-filesystem requires native journal measurement or signed review")
    if options.require_native_journal_retirement and not (options.measure_native_devices or reviewing):
        parser.error("--require-native-journal-retirement requires native journal measurement or signed review")
    if options.require_native_publication_retirement and not (options.measure_native_devices or reviewing):
        parser.error("--require-native-publication-retirement requires native journal measurement or signed review")
    if options.require_policy_kvm and not (options.policy_receipt or options.native_coverage_directory):
        parser.error("--require-policy-kvm requires --policy-receipt")
    if options.qualify_standalone:
        if not (options.revision and options.rv64_sha256 and options.amd64_sha256
                and options.native_tap and options.bubblewrap):
            parser.error("--qualify-standalone requires the source revision, both native pins, a TAP and Bubblewrap")
        options.require_reproducible = True
        options.native_recovery = True
    if (options.previous_hosted_bundle is None) != (options.previous_hosted_sha256 is None):
        parser.error("--previous-hosted-bundle and --previous-hosted-sha256 are used together")
    if options.previous_native_publisher_key is not None and not options.previous_native:
        parser.error("--previous-native-publisher-key requires the previous native bundles")
    if (options.previous_qualification is None) != (options.previous_qualification_publisher_key is None):
        parser.error("--previous-qualification and --previous-qualification-publisher-key are used together")
    if options.previous_qualification_sha256 is not None and options.previous_qualification is None:
        parser.error("--previous-qualification-sha256 requires --previous-qualification")
    if options.previous_qualification is not None and not ((options.qualify_paired or reviewing)
                                                           and options.previous_native and options.previous_hosted_bundle):
        parser.error("--previous-qualification requires paired qualification or review with all previous bundles")
    if options.require_abi_continuity and not options.previous_native:
        parser.error("--require-abi-continuity requires both previous native bundles")
    if options.previous_hosted_publisher_key is not None and options.previous_hosted_bundle is None:
        parser.error("--previous-hosted-publisher-key requires the previous Hosted bundle")
    if options.previous_hosted_bundle is not None and options.bubblewrap is None and options.verify_qualification is None:
        parser.error("the previous Hosted bundle requires --bubblewrap or --verify-qualification")
    if options.retained_hosted_migration is None and options.retained_hosted_migration_publisher_key is not None:
        parser.error("--retained-hosted-migration-publisher-key requires --retained-hosted-migration")
    if options.retained_hosted_migration is not None and options.bubblewrap is None and not reviewing:
        parser.error("retained Hosted migration requires --bubblewrap or --verify-qualification")
    if options.retained_native_sdk and options.bubblewrap is None and not reviewing:
        parser.error("retained SDK checks require --bubblewrap or --verify-qualification")
    if options.expect_retained_sdk_refusal and not options.retained_native_sdk:
        parser.error("--expect-retained-sdk-refusal requires --retained-native-sdk")
    if (options.uefi_code is None) != (options.uefi_vars is None):
        parser.error("--uefi-code and --uefi-vars are used together")
    if options.uefi_code is not None and options.bubblewrap is None:
        parser.error("UEFI acceptance requires deployment execution with --bubblewrap")
    if (not reviewing and options.uefi_code is None
            and (options.uefi_code_sha256 is not None or options.uefi_vars_sha256 is not None)):
        parser.error("firmware pins require the OVMF code and variable files")
    if options.managed_uefi and options.uefi_code is None:
        parser.error("--managed-uefi requires the OVMF code and variable files")
    if options.file_experiment and not options.managed_uefi:
        parser.error("--file-experiment requires --managed-uefi")
    if options.experiment_resources and not options.file_experiment:
        parser.error("--experiment-resources requires --file-experiment")
    if options.native_recovery and options.bubblewrap is None:
        parser.error("--native-recovery requires deployment execution with --bubblewrap")
    if options.native_snapshots and options.bubblewrap is None:
        parser.error("--native-snapshots requires deployment execution with --bubblewrap")
    if options.native_tap is not None and options.bubblewrap is None:
        parser.error("native organizer acceptance requires deployment execution with --bubblewrap")
    if options.native_mcp_checkpoint:
        peer, reply = options.native_mcp_checkpoint
        if not options.qualify_standalone or peer not in NETWORK_PEERS or not re.fullmatch(r"[ -~]{1,63}", reply):
            parser.error("--native-mcp-checkpoint requires standalone qualification, a configured peer and a printable reply of 1–63 bytes")
    if options.native_mcp_resource:
        peer, reply = options.native_mcp_resource
        if (not options.qualify_standalone or peer not in NETWORK_PEERS or not reply.isprintable()
                or not 1 <= len(reply.encode("utf-8")) <= 64):
            parser.error("--native-mcp-resource requires standalone qualification, a configured peer and a printable UTF-8 reply of 1–64 bytes")
    if options.native_mcp_resource_recovery and not options.native_mcp_resource:
        parser.error("--native-mcp-resource-recovery requires --native-mcp-resource")
    if options.native_model_checkpoint:
        peer, action = options.native_model_checkpoint
        if peer not in NETWORK_PEERS or action not in MODEL_PLAN_ACTIONS:
            parser.error("--native-model-checkpoint requires a configured peer and a search or skip decision")
        if options.verify_qualification is None and (not options.qualify_standalone or options.native_tap is None):
            parser.error("live model checkpoint qualification requires standalone qualification over TAP")
    if options.native_model_publication and (not options.native_model_checkpoint or options.native_model_checkpoint[1] != "search"):
        parser.error("--native-model-publication requires a Native model search checkpoint")
    if options.hosted_kvm and options.bubblewrap is None:
        parser.error("--hosted-kvm requires deployment execution with --bubblewrap")
    if options.kvm and options.bubblewrap is None and not options.measure_native_devices:
        parser.error("--kvm requires journal measurement or deployment execution with --bubblewrap")
    sources = ExitStack()
    try:
        withdrawals = load_withdrawals(options.release_withdrawals, options.release_withdrawals_publisher_key,
                                       expected_sha256=options.release_withdrawals_sha256)
        qualified, qualification_publisher = read_pinned_qualification(options) if reviewing else (None, None)
        previous_qualification = previous_approval = None
        if options.previous_qualification is not None:
            previous_key = load_publisher_key(options.previous_qualification_publisher_key)
            previous_qualification = read_signed_qualification(options.previous_qualification, previous_key,
                                                               expected_sha256=options.previous_qualification_sha256)
            previous_approval = {"report_sha256": qualification_digest(previous_qualification),
                                 "publisher_key_sha256": sha256(previous_key.encode("ascii")).hexdigest()}
        approved_archives = None
        if options.require_archive_digests:
            approved_archives = qualified.get("release_archives")
            if not isinstance(approved_archives, dict):
                raise ValueError("the signed report lacks release archive measurements")
        archives = open_deployment_sources(options, sources, approved_archives=approved_archives,
                                           previous_qualification=previous_qualification)
        report = check_identity(options.hosted_bundle.resolve(), options.manifest_sha256,
                                options.rv64_bundle.resolve(), options.amd64_bundle.resolve(),
                                options.revision, options.core_version,
                                rv64_pin=options.rv64_sha256, amd64_pin=options.amd64_sha256,
                                require_reproducible=options.require_reproducible,
                                native_publisher=(load_publisher_key(options.native_publisher_key)
                                                  if options.native_publisher_key is not None else None),
                                hosted_publisher=(load_publisher_key(options.hosted_publisher_key)
                                                  if options.hosted_publisher_key is not None else None))
        if options.cargo_lock_sha256 is not None and report.get("cargo_lock_sha256") != options.cargo_lock_sha256:
            raise ValueError("the packaged workspace Cargo.lock differs from the approved source")
        requirements = qualified["qualification"] if qualified is not None else {}
        inspection = options.require_wasi_import_inspection or requirements.get("required_wasi_import_inspection") is True
        if inspection or options.require_wasi_import_approval or requirements.get("required_wasi_import_approval") is True:
            check_wasi_import_approval_bundles(report, options, require_native_inspection=inspection)
        required_abi = require_abi_versions(report, options.require_abi_version) if options.require_abi_version else []
        required_imports = (require_wasi_command_imports(report, options.required_wasi_command_imports)
                            if options.required_wasi_command_imports else [])
        if withdrawals is not None:
            withdrawals.check(report["hosted_manifest_sha256"])
            for native in report["native"].values():
                withdrawals.check(native["manifest_sha256"])
        if options.previous_native:
            publisher = (load_publisher_key(options.previous_native_publisher_key)
                         if options.previous_native_publisher_key is not None else None)
            report["previous_native"] = previous_native_identity(report, options.previous_native, publisher_key=publisher,
                                                                 qualification=previous_qualification)
        continuity = None
        if options.require_abi_continuity:
            continuity = verify_abi_continuity(report, report["previous_native"])
        if options.retained_native_sdk or options.require_retained_sdk_coverage:
            publisher = load_publisher_key(options.native_publisher_key) if options.native_publisher_key is not None else None
            retained = retained_native_identity(report, options.retained_native_sdk or (), publisher_key=publisher,
                                                expected_refusals=options.expect_retained_sdk_refusal)
            if retained:
                report["retained_native_sdk"] = retained
        if continuity is not None:
            continuity.update(verify_sdk_continuity(report, options))
            retained_support = {}
            for abi, release in report.get("retained_native_sdk", {}).items():
                if support := preserve_goal_create_support(report, release):
                    retained_support[abi] = support
            if retained_support:
                continuity["retained_goal_create_support"] = retained_support
        measure_worker_imports = options.require_retained_wasi_workers and (
            requirements.get("required_retained_worker_import_approvals") is True if qualified is not None
            else options.require_wasi_import_approval or options.require_wasi_import_inspection
        )
        if options.require_retained_wasi:
            refusals = options.expect_retained_wasi_worker_refusal if options.require_retained_wasi_workers else None
            samples, options.retained_wasi_sources, workers = retained_wasi_inputs(options.retained_native_sdk,
                                                                                 worker_refusals=refusals,
                                                                                 measure_worker_imports=measure_worker_imports)
            report["retained_wasi"] = samples
            if workers:
                report["retained_wasi_workers"] = workers
            with (options.hosted_bundle / "bin/clavenar-wasm-worker").open("rb") as worker:
                report["retained_wasi_worker_sha256"] = file_digest(worker, "sha256").hexdigest()
        if options.previous_hosted_bundle is not None:
            publisher = (load_publisher_key(options.previous_hosted_publisher_key)
                         if options.previous_hosted_publisher_key is not None else None)
            previous_hosted = verify_bundle(options.previous_hosted_bundle.resolve(), options.previous_hosted_sha256,
                                            publisher_key=publisher, qualification=previous_qualification)
            host = previous_hosted["build"]
            if "publisher_key_sha256" in previous_hosted:
                report["previous_hosted_publisher_key_sha256"] = previous_hosted["publisher_key_sha256"]
            if "previous_native" in report:
                previous = report["previous_native"]
                if (host["git_revision"] != previous["revision"] or host["core_kernel_version"] != previous["core_version"]
                        or host.get("core_abi_version") != previous["abi_version"]
                        or host.get("compatible_abi_versions") != previous.get("compatible_abi_versions")
                        or host.get("core_abi_source_sha256") != previous["abi_source_sha256"]
                        or previous_hosted.get("cargo_lock_sha256") != previous.get("cargo_lock_sha256")):
                    raise ValueError("the previous Hosted and native bundles do not form the same release")
            if continuity is not None:
                continuity.update(preserve_wasm_profile(report, host))
        if options.retained_hosted_migration:
            report.update(retained_hosted_identities(report, options, withdrawals))
        if qualified is not None:
            if options.rv64_vector_bits is not None and qualified.get("rv64_vector_bits") != options.rv64_vector_bits:
                raise ValueError("the signed qualification differs from the requested RV64 vector width")
            if options.native_model_checkpoint:
                peer, action = options.native_model_checkpoint
                applied = report_value(qualified, "native_model_checkpoint", "offline_snapshot_search") is True
                published = report_value(qualified, "native_model_checkpoint", "reviewed_publication") is True
                expected = native_model_checkpoint_request(report["native"], peer, action, offline_snapshot_search=applied,
                                                           reviewed_publication=published)
                if (options.native_model_publication and not published) or qualified.get("native_model_checkpoint") != expected:
                    raise ValueError("the signed qualification lacks the requested Native model checkpoint recovery")
            verify_qualification(qualified, report, previous_hosted_pin=options.previous_hosted_sha256,
                                 previous_qualification=previous_approval, hosted_bundle=options.hosted_bundle)
            verify_saved_packaged_wasi(qualified, options)
            verify_saved_boot_pins(qualified, options)
            coverage = verify_saved_native_coverage(qualified, report, options)
            result = qualified | {"qualification_publisher_key_sha256": qualification_publisher,
                                  "qualification_report_sha256": qualification_digest(qualified)}
            if previous_approval is not None:
                result["verified_previous_qualification"] = previous_approval
            if required_abi:
                result["verified_abi_versions"] = required_abi
            if required_imports:
                result["verified_wasi_command_imports"] = required_imports
            if options.require_wasi_import_approval:
                result["verified_wasi_import_approval"] = True
            if options.require_wasi_import_inspection:
                result["verified_wasi_import_inspection"] = True
            if options.require_snapshot_wasi_import_approval:
                result["verified_snapshot_wasi_import_approval"] = True
            if options.require_snapshot_wasi_import_inspection:
                result["verified_snapshot_wasi_import_inspection"] = True
            if options.required_journal_filesystems:
                result["verified_native_journal_filesystems"] = require_native_journal_filesystems(
                    qualified["native_device_io"], options.required_journal_filesystems
                )
            if options.require_native_journal_retirement:
                require_native_journal_retirement(qualified["native_device_io"])
                result["verified_native_journal_retirement"] = True
            if options.require_native_publication_retirement:
                require_native_publication_retirement(qualified["native_device_io"])
                result["verified_native_publication_retirement"] = True
            if coverage:
                result["verified_native_coverage"] = coverage
            if withdrawals is not None:
                result["reviewed_release_withdrawals_sha256"] = withdrawals.sha256
            if options.native_snapshot_archive is not None:
                with TemporaryDirectory(prefix="clv-retained-snapshots-") as work:
                    result["verified_native_snapshot_profiles"] = verify_snapshot_collection(
                        qualified, options.native_snapshot_archive, Path(work), withdrawals=withdrawals
                    )
            if continuity is not None:
                result["abi_continuity"] = continuity
            additional = []
            if options.additional_qualification:
                additional = verify_additional_qualifications(qualified, report, archives, options,
                                                              snapshot_archives=snapshot_archives,
                                                              coverage_directories=coverage_directories,
                                                              boot_pins=boot_pins, withdrawals=withdrawals,
                                                              previous_qualification=previous_approval)
                result["additional_qualifications"] = additional
            if options.require_qualification_distribution:
                result["qualified_distributions"] = require_qualification_distributions(
                    qualified, additional, options.require_qualification_distribution)
            print(json.dumps(result, sort_keys=True))
            return
        if previous_approval is not None:
            report["previous_qualification"] = previous_approval
        if continuity is not None:
            report["abi_continuity"] = continuity
        if withdrawals is not None:
            report["release_withdrawals_sha256"] = withdrawals.sha256
        if archives:
            report["release_archives"] = archives
        if options.native_network_receipt:
            report["native_network"] = verify_network_receipts(report, options)
        if options.policy_receipt:
            report["native_policy"] = verify_policy_receipts(report, options)
        host = verification_host() if options.qualify_paired else None
        if options.require_native_coverage_host:
            verify_native_coverage_host(report, host)
        if options.qualify_standalone:
            check_standalone_inputs(report)
        if options.qualify_paired and not (report.get("native_sdk_sha256") and report["wasi_stream_sha256"]):
            raise ValueError("paired qualification requires the packaged native SDK and portable stdio fixture")
        firmware_check = options.rv64_uboot_firmware or (not options.native_snapshots and options.rv64_opensbi_firmware)
        qemu_wasi_check = not options.native_snapshots and (options.rv64_qemu_sha256 or options.amd64_qemu_sha256)
        if (options.qualify_paired and options.wasi_command is None and (firmware_check or qemu_wasi_check)
                and not any(name in report for name in PORTABLE_SCORE_INPUTS)):
            raise ValueError("the deployment lacks a packaged WASI sample for the firmware or QEMU check")
        if options.measure_native_devices:
            report["native_device_io"] = measure_native_devices(report, options)
            report["native_device_equivalence"] = compare_native_device_io(report["native_device_io"])
        snapshot_directory = packed_snapshots = None
        if options.native_snapshot_archive is not None:
            work = sources.enter_context(TemporaryDirectory(prefix=".clv-snapshots-", dir=options.native_snapshot_archive.parent))
            snapshot_directory = Path(work) / "snapshots"
            snapshot_directory.mkdir(mode=0o700)
            packed_snapshots = Path(work) / "native-snapshots.tar.gz"
        if options.bubblewrap is not None:
            if options.rv64_vector_bits is not None:
                report["rv64_vector_bits"] = options.rv64_vector_bits
            if options.snapshot_wasi_sample is not None:
                report["snapshot_wasi_sample"] = options.snapshot_wasi_sample
            if options.snapshot_wasi_command_result_sha256 is not None:
                report["snapshot_wasi_command_result_sha256"] = options.snapshot_wasi_command_result_sha256
                if options.snapshot_wasi_imports_sha256 is not None:
                    report["snapshot_wasi_imports_sha256"] = options.snapshot_wasi_imports_sha256
                if options.snapshot_wasi_arg:
                    report["snapshot_wasi_arguments"] = options.snapshot_wasi_arg
                if snapshot_limits:
                    report["snapshot_wasi_limits"] = snapshot_limits
            report["acceptance"] = run_acceptance(report, options, snapshot_directory)
            confirm_rv64_vector_receipts(report)
            verify_unleashed_boot_receipt(report, options)
        if options.qualify_standalone:
            check_standalone_results(report)
            report["qualification"] = {
                "phase": 15, "revision": report["revision"], "core_version": report["core_version"],
                "amd64_accelerator": "kvm" if options.kvm else "tcg",
                "checks": sorted(report["acceptance"]),
            }
            if options.native_mcp_checkpoint:
                peer, reply = options.native_mcp_checkpoint
                report["native_mcp_checkpoint"] = {"peer": peer, "reply_sha256": sha256(reply.encode("ascii")).hexdigest()}
                confirm_native_mcp_checkpoint(report)
            if options.native_mcp_resource:
                peer, reply = options.native_mcp_resource
                approved = reply.encode("utf-8")
                report["native_mcp_resource"] = {
                    "peer": peer, "reply_bytes": len(approved), "reply_sha256": sha256(approved).hexdigest(),
                }
                if options.native_mcp_resource_recovery:
                    report["native_mcp_resource"]["checkpoint_recovery"] = True
                confirm_native_mcp_resource(report)
            if options.native_model_checkpoint:
                peer, action = options.native_model_checkpoint
                observations = report["acceptance"]["native_model_checkpoint"]
                report["native_model_checkpoint"] = native_model_checkpoint_request(
                    report["native"], peer, action, offline_snapshot_search=any("offline_snapshot_search" in row for row in observations),
                    reviewed_publication=options.native_model_publication,
                )
                confirm_native_model_checkpoint(report)
            if options.qualify_paired:
                report["qualification"]["profile"] = "paired-qemu-linux"
                confirm_wasi_file_receipts(report)
                confirm_hosted_outcome_retry(report)
                confirm_hosted_workspace_review(report)
                report["qualification"]["verification_host"] = host
                report["qualification"]["checks"].extend(("native_device_io", "native_network", "native_policy"))
                report["qualification"]["checks"].sort()
                if required_abi:
                    report["qualification"]["required_abi_versions"] = required_abi
                if required_imports:
                    report["qualification"]["required_wasi_command_imports"] = required_imports
                if options.require_wasi_import_approval:
                    report["qualification"]["required_wasi_import_approval"] = True
                if options.require_wasi_import_inspection:
                    report["qualification"]["required_wasi_import_inspection"] = True
                if options.require_wasi_import_approval or options.require_wasi_import_inspection:
                    confirm_wasi_command_import_receipts(report)
                if measure_worker_imports:
                    report["qualification"]["required_retained_worker_import_approvals"] = True
                if options.require_snapshot_wasi_import_approval:
                    report["qualification"]["required_snapshot_wasi_import_approval"] = True
                if options.require_snapshot_wasi_import_inspection:
                    report["qualification"]["required_snapshot_wasi_import_inspection"] = True
                if options.qboot_sha256 is not None:
                    report["qualification"]["qboot_sha256"] = options.qboot_sha256
                if options.firecracker_sha256 is not None:
                    report["qualification"]["firecracker_sha256"] = options.firecracker_sha256
                    if "hosted_firecracker" in report["acceptance"]["simd_score"]:
                        report["qualification"]["hosted_firecracker"] = True
                    confirm_firecracker_wasi_receipts(report)
                    confirm_firecracker_publication(report)
                    confirm_firecracker_checkpoint(report)
                    if FIRECRACKER_SNAPSHOT_PROFILE in report["acceptance"].get("native_snapshots", {}):
                        report["qualification"]["firecracker_snapshot"] = True
                        confirm_firecracker_snapshot(report)
                if options.required_journal_filesystems:
                    report["qualification"]["required_native_journal_filesystems"] = options.required_journal_filesystems
                if options.require_native_journal_retirement:
                    report["qualification"]["required_native_journal_retirement"] = True
                if options.require_native_publication_retirement:
                    report["qualification"]["required_native_publication_retirement"] = True
        if packed_snapshots is not None:
            package_archive(snapshot_directory, packed_snapshots, {entry.name: entry for entry in snapshot_directory.iterdir()})
            packed_snapshots.chmod(0o600)
            report["native_snapshot_archive"] = measure_snapshot_archive(packed_snapshots)
        if options.sign_qualification is not None:
            report = sign_qualification(report, options.sign_qualification)
        payload = json.dumps(report, sort_keys=True)
        if packed_snapshots is not None:
            with packed_snapshots.open("rb") as archive:
                os.fsync(archive.fileno())
            os.link(packed_snapshots, options.native_snapshot_archive)
            try:
                sync_directory(options.native_snapshot_archive.parent)
            except OSError:
                options.native_snapshot_archive.unlink()
                raise
        print(payload)
    except (OSError, ValueError, TypeError, RecursionError) as error:
        parser.error(str(error))
    finally:
        sources.close()


if __name__ == "__main__":
    main()
