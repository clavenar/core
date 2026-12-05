"""Read an approved signed QEMU and Linux deployment qualification."""

from base64 import b64encode
from hashlib import sha256
import json
import re
from signal import SIGKILL
from struct import pack

from boot_bundle import (
    PORTABLE_MODULE_BYTES, PORTABLE_SCORE_INPUTS, PORTABLE_STDIN_BYTES, WASI_IMPORT_DIGEST_PROBE_SHA256,
    command_boot_archive, read_limited, validate_compatible_abi_versions,
    supports_confidential_goals, supports_model_token_ceiling, verify_wasi_command_imports, verify_wasm_module_limits,
)
from boot_images import snapshot
from bundle_archive import MAX_RELEASE_ARCHIVE_BYTES
from host_json import decode_json
from machine_artifact import (
    EMPTY_EXTENDED_TREE, EMPTY_TREE, EXTENDED_TREE, SECTOR_BYTES, committed_tree_storage,
    latest_tree, parse_tree_format, tree_receipt, tree_slots,
)
from machine_checkpoint import (
    MIN_BYTES as LOCAL_CHECKPOINT_BYTES, MODEL_PLAN, MODEL_PLAN_ACTIONS, MODEL_PLAN_FIELDS,
    MODEL_PLAN_RECORD, MODEL_TOKEN_BUDGET_EXHAUSTED, MODEL_TOKEN_RESERVATION, native_checkpoint_receipt,
)
from machine_checkpoint_backup import native_backup_bytes
from machine_tree_backup import decode_tree_backup
from qemu_artifacts import newc_archive
from qemu_monitor import approved_qemu_cpu
from qemu_native import NETWORK_PEERS, RV64_VECTOR_WIDTHS
from ssh_signatures import MAX_SIGNATURE_BYTES, verify as verify_ssh
from unleashed_sd import boot_firmware as unleashed_sd_firmware


QUALIFICATION_NAMESPACE = "deployment-qualification-v1@clavenar.com"
QUALIFICATION_SIGNER = "clavenar-qualification"
MAX_QUALIFICATION_BYTES = 1024 * 1024
FIRECRACKER_SNAPSHOT_PROFILE = "amd64-kvm-firecracker"
NATIVE_WASI_REUSE_ROUNDS = 128
HOSTED_RETRY_EXPECTED_REPLY = pack("<Iiii", 0, 163, -5, 111)
FIRECRACKER_CHECKPOINT_HANDOFFS = (
    ("completed", "resume-search", "firecracker", "qemu"),
    ("cancelled", "cancel-search", "qemu", "firecracker"),
)
PAIRED_CHECKS = {
    "amd64_uefi", "hosted_kvm", "hosted_upgrade", "installed", "native_abi", "native_device_io",
    "native_network", "native_organizer", "native_policy", "native_recovery", "native_upgrade", "portable",
}

COUNTERS = (
    "rd_bytes", "wr_bytes", "rd_operations", "wr_operations", "flush_operations",
    "rd_total_time_ns", "wr_total_time_ns", "flush_total_time_ns",
)
BLOCK_TRANSPORT = {"rv64": "virtio-mmio", "amd64": "virtio-pci"}
NATIVE_ABI_PROFILES = {"rv64": ("rv64", "tcg"), "amd64": ("amd64", "kvm"), "amd64_tcg": ("amd64", "tcg")}
NATIVE_DEVICE_PROFILES = set(NATIVE_ABI_PROFILES.values())
NATIVE_RESOURCE_FRAME_LIMIT = 32_768
STORAGE_FILESYSTEM = re.compile(r"[A-Za-z0-9._+-]{1,48}")
NATIVE_ABI_ALL_PROFILES_SINCE = (0, 10, 139)
NATIVE_JOURNAL_RETIREMENT_SINCE = (0, 10, 331)
NATIVE_INTERRUPTED_TREE_ROLLBACK_SINCE = (0, 11, 217)
NATIVE_UNCONFIRMED_TREE_RECOVERY_SINCE = (0, 11, 220)
NATIVE_CONFIDENTIAL_CHECKPOINT_SINCE = (0, 11, 223)
CONFIDENTIAL_WASI_QUALIFICATION_SINCE = (0, 11, 226)
CONFIDENTIAL_BOOT_QUALIFICATION_SINCE = (0, 11, 229)
RETAINED_WASI_RESULT_SHA256 = sha256(pack("<Ii", 0, 159)).hexdigest()


def qualification_bytes(report):
    return json.dumps(report, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def qualification_digest(report):
    return sha256(qualification_bytes(report)).hexdigest()


def read_signed_qualification(path, publisher_key, *, expected_sha256=None):
    return decode_signed_qualification(read_limited(path, MAX_QUALIFICATION_BYTES), publisher_key,
                                       expected_sha256=expected_sha256)


def decode_signed_qualification(data, publisher_key, *, expected_sha256=None):
    envelope = decode_json(data)
    if (not isinstance(envelope, dict) or set(envelope) != {"version", "report", "signature"}
            or type(envelope["version"]) is not int or envelope["version"] != 1):
        raise ValueError("expected a signed version 1 deployment qualification")
    report, signature = envelope["report"], envelope["signature"]
    if (not isinstance(report, dict) or not isinstance(signature, str) or not signature.isascii()
            or not 1 <= len(signature) <= MAX_SIGNATURE_BYTES):
        raise ValueError("the deployment qualification differs from the approved signer")
    payload = qualification_bytes(report)
    if not verify_ssh(payload, signature.encode("ascii"), QUALIFICATION_SIGNER, publisher_key, QUALIFICATION_NAMESPACE):
        raise ValueError("the deployment qualification differs from the approved signer")
    if expected_sha256 is not None and sha256(payload).hexdigest() != expected_sha256:
        raise ValueError("the signed deployment qualification differs from the approved report SHA-256")
    qualification = report.get("qualification")
    checks = qualification.get("checks") if isinstance(qualification, dict) else None
    if (not isinstance(checks, list) or not all(isinstance(check, str) for check in checks)
            or qualification.get("profile") != "paired-qemu-linux"
            or qualification.get("amd64_accelerator") != "kvm"
            or qualification.get("revision") != report.get("revision")
            or qualification.get("core_version") != report.get("core_version")
            or not PAIRED_CHECKS <= set(checks)):
        raise ValueError("the signed report lacks the paired QEMU and Linux qualification")
    confirm_signed_native_abi(report)
    if "hosted_wasi_command_imports" in report:
        verify_wasi_command_import_observation(report, verify_wasi_command_imports(report["hosted_wasi_command_imports"]))
    if "required_wasi_command_imports" in qualification:
        require_wasi_command_imports(report, verify_wasi_command_imports(qualification["required_wasi_command_imports"]))
    confirm_signed_retained_sdks(report)
    field = "retained_wasi"
    acceptance = report["acceptance"]
    if field in report or field in acceptance or field in checks:
        try:
            confirm_retained_wasi_results(report, acceptance.get(field))
        except (KeyError, TypeError) as error:
            raise ValueError("the signed report has malformed retained WASI evidence") from error
    confirm_wasi_file_receipts(report)
    confirm_wasi_command_import_receipts(report)
    confirm_hosted_outcome_retry(report)
    confirm_hosted_workspace_review(report)
    confirm_native_mcp_checkpoint(report)
    confirm_native_mcp_resource(report)
    confirm_native_model_checkpoint(report)
    confirm_native_tree_rollbacks(report)
    confirm_native_checkpoint_classification(report)
    confirm_confidential_wasi(report)
    confirm_native_wasi_reuse(report)
    confirm_signed_native_device_io(report)
    confirm_rv64_vector_receipts(report)
    confirm_firecracker_wasi_receipts(report)
    confirm_firecracker_publication(report)
    confirm_firecracker_checkpoint(report)
    verify_snapshot_qboot_receipts(report_value(report, "acceptance", "native_snapshots"),
                                   qualification.get("qboot_sha256"))
    confirm_firecracker_snapshot(report)
    return report


def confirm_native_tree_rollbacks(report):
    paired = report_value(report, "acceptance", "native_recovery")
    directions = report_value(paired, "directions")
    version = tuple(map(int, report["core_version"].split(".")))
    requires_interruption = version >= NATIVE_INTERRUPTED_TREE_ROLLBACK_SINCE
    if not isinstance(directions, list) or not any(
        report_value(row, "nested_file_restore", "tree_rollback") is not None for row in directions
    ):
        if requires_interruption:
            raise ValueError("the signed report lacks the paired interrupted tree rollback")
        return
    architectures = [(report_value(row, "source"), report_value(row, "target")) for row in directions]
    expected = [("rv64", "amd64"), ("amd64", "rv64")]
    if (architectures not in (expected, expected[::-1])
            or paired.get("revision") != report.get("revision") or paired.get("core_version") != report.get("core_version")):
        raise ValueError("the signed tree rollback differs from the paired Native release")
    interrupted = requires_interruption or any(
        report_value(row, "nested_file_restore", "tree_rollback", "interruption") is not None for row in directions
    )
    unconfirmed = version >= NATIVE_UNCONFIRMED_TREE_RECOVERY_SINCE or any(
        report_value(row, "nested_file_restore", "tree_rollback", "unconfirmed_recovery") is not None for row in directions
    )
    for row in directions:
        confirm_tree_rollback(report, row, require_interruption=interrupted, require_unconfirmed=unconfirmed)


def confirm_tree_rollback(report, row, *, require_interruption=False, require_unconfirmed=False):
    proof = report_value(row, "nested_file_restore", "tree_rollback")
    pin = measured_digest(proof, "rollback backup digest", "backup_sha256")
    base_image, archive = decode_tree_backup(qualification_bytes(report_value(proof, "backup")) + b"\n", pin)
    encoded = report_value(proof, "result_image_hex")
    if (not isinstance(encoded, str) or len(encoded) != len(EMPTY_EXTENDED_TREE) * 2
            or re.fullmatch(r"[a-f0-9]+", encoded) is None):
        raise ValueError("the signed rollback lacks its exact committed tree")
    image = bytes.fromhex(encoded)
    if parse_tree_format(base_image) != EXTENDED_TREE or parse_tree_format(image) != EXTENDED_TREE:
        raise ValueError("the signed rollback lacks the extended tree journals")
    original = tree_slots(base_image, EXTENDED_TREE)
    restored = tree_slots(image, EXTENDED_TREE)
    if len(original) != 2 or len(restored) != 2:
        raise ValueError("the signed rollback lacks the retained tree generations")
    earlier, deleted = original
    predecessor, latest = restored
    files = {b"/work/note.txt": b"approved", b"/work/saved/note.txt": bytes(range(256))}
    if (earlier.contents.files != files or deleted.contents.files or predecessor != deleted
            or latest.generation != deleted.generation + 1 or latest.contents.revision != deleted.contents.revision + 1
            or latest.contents.files != files or latest.contents.directories != earlier.contents.directories
            or deleted.contents.directories != earlier.contents.directories):
        raise ValueError("the signed rollback differs from the preceding committed tree")

    producer = report_value(proof, "publication")
    inspector = report_value(proof, "inspection")
    approval = report_value(proof, "restored_machine_id")
    published = report_value(producer, "machine_id")
    machines = (archive["source_machine_id"], approval, published, report_value(inspector, "machine_id"))
    if (any(not isinstance(item, str) or re.fullmatch(r"[a-f0-9]{32}", item) is None for item in machines)
            or len(set(machines)) != len(machines)):
        raise ValueError("the tree rollback lacks distinct machine and approval identities")
    base_pin, output_pin = archive["tree"]["sha256"], sha256(image).hexdigest()
    for record, arch in ((producer, row["target"]), (inspector, row["source"])):
        expected = measured_digest(report, "Native rollback release digest", "native", arch, "manifest_sha256")
        if report_value(record, "release", "manifest_sha256") != expected:
            raise ValueError("the signed tree rollback differs from the approved Native release")
    source = {"sha256": base_pin, "machine_id": approval, "source_machine_id": archive["source_machine_id"],
              "backup_sha256": pin, "generation": deleted.generation, "batch_sha256": deleted.contents.batch_digest}
    inspected = {"sha256": output_pin, "machine_id": published, "generation": latest.generation,
                 "batch_sha256": latest.contents.batch_digest}
    for record, expected in ((producer, source), (inspector, inspected)):
        if qualification_bytes({key: report_value(record, "input_tree", key) for key in expected}) != qualification_bytes(expected):
            raise ValueError("the signed rollback does not identify the approved journal it consumed")
    storage = committed_tree_storage(latest)
    if (qualification_bytes(report_value(producer, "storage")) != qualification_bytes(storage)
            or qualification_bytes(report_value(inspector, "storage")) != qualification_bytes(storage | {"state": "unchanged"})):
        raise ValueError("the signed rollback lacks the committed and cold recovery receipts")

    spec = {"schema": 1, "definition": "update-tree", "restore_generation": earlier.generation}
    updates = [{"operation": "create", "destination": path.decode("ascii"), "output_sha256": sha256(data).hexdigest()}
               for path, data in sorted(files.items())]
    history = {"tree_sha256": base_pin, "generation": earlier.generation,
               "checksum": f"{earlier.checksum:08x}", "batch_sha256": earlier.contents.batch_digest}
    audit = {"definition": "update-tree", "egress_policy": "offline", "base_revision": deleted.contents.revision,
             "batch_sha256": latest.contents.batch_digest, "spec_sha256": sha256(qualification_bytes(spec)).hexdigest(),
             "tree_restore": history, "file_updates": updates}
    confirm_tree_rollback_goal(report_value(producer, "goal"), audit)
    if require_interruption:
        slot = EXTENDED_TREE.slot_start_sector(latest.generation)
        footer = slot + EXTENDED_TREE.slot_sectors - 1
        start = footer * SECTOR_BYTES
        end = start + SECTOR_BYTES
        torn = image[:start] + base_image[start:end] + image[end:]
        expected = {"attempt": {"generation": latest.generation, "checksum": storage["checksum"],
                                "cause": "write-error", "batch_sha256": latest.contents.batch_digest},
                    "exit_status": -SIGKILL, "failed_sector": footer, "invalid_slot_sector": slot,
                    "journal_sha256": sha256(torn).hexdigest(),
                    "writer_manifest_sha256": producer["release"]["manifest_sha256"],
                    "reader_manifest_sha256": inspector["release"]["manifest_sha256"],
                    "recovered": committed_tree_storage(predecessor) | {"state": "unchanged"},
                    "absent_files": sorted(path.decode("ascii") for path in files)}
        if (torn in (image, base_image)
                or qualification_bytes(report_value(proof, "interruption")) != qualification_bytes(expected)):
            raise ValueError("the signed interrupted rollback lacks the intact preceding generation")
    if require_unconfirmed:
        confirm_unconfirmed_tree_recovery(proof, base_image, image, audit, machines)


def confirm_tree_rollback_goal(goal, audit):
    roles = tuple(report_value(goal, key) for key in ("goal_id", "child_id", "reviewer_id"))
    if (any(not isinstance(role, str) or re.fullmatch(r"0x[0-9a-f]{16}", role) is None for role in roles)
            or len(set(roles)) != len(roles)
            or qualification_bytes({key: report_value(goal, key) for key in audit}) != qualification_bytes(audit)):
        raise ValueError("the signed rollback lacks the exact independently reviewed batch")


def confirm_unconfirmed_tree_recovery(proof, base_image, image, audit, prior_machines):
    evidence = report_value(proof, "unconfirmed_recovery")
    pin = measured_digest(evidence, "unconfirmed rollback backup digest", "backup_sha256")
    recovered, backup = decode_tree_backup(qualification_bytes(report_value(evidence, "backup")) + b"\n", pin)
    if (backup["schema"] != 5 or recovered != image
            or backup["recovery"]["base_image_base64"] != b64encode(base_image).decode("ascii")):
        raise ValueError("the signed recovery archive differs from the reviewed tree rollback")

    failed = report_value(evidence, "failure")
    restore = report_value(evidence, "restore")
    inspection = report_value(evidence, "inspection")
    writer, owner, reader = (report_value(record, "machine_id") for record in (failed, restore, inspection))
    machines = (*prior_machines, writer, owner, reader)
    if (any(not isinstance(item, str) or re.fullmatch(r"[a-f0-9]{32}", item) is None for item in machines)
            or len(set(machines)) != len(machines) or backup["source_machine_id"] != writer):
        raise ValueError("the recovery lacks distinct machine and approval identities")

    confirm_tree_rollback_goal(report_value(failed, "goal"), audit | {"state": "failed", "failure": "publication-storage-unconfirmed"})
    storage = backup["storage"] | {"state": "committed"}
    tree = backup["tree"]
    tree_pin = tree["sha256"]
    recovery = {key: backup["recovery"][key] for key in ("attempt", "base_sha256")}
    observation = {key: storage[key] for key in ("generation", "checksum", "revision", "batch_sha256")}
    expected_storage = {"state": "unconfirmed", "attempt": recovery["attempt"] | {"cause": "flush-error"},
                        "observed_tree": observation | {"journal_sha256": tree_pin},
                        "recovery_backup": {"sha256": pin, "tree_sha256": tree_pin}}
    restored_from = {"source_machine_id": writer, "backup_sha256": pin, "recovery": recovery}
    input_tree = {"sha256": tree_pin, "machine_id": owner, "source_machine_id": writer, "backup_sha256": pin,
                  "generation": tree["generation"], "batch_sha256": tree["batch_sha256"]}
    expected = (
        (report_value(failed, "input_tree"), proof["publication"]["input_tree"]),
        (report_value(failed, "release", "manifest_sha256"), proof["publication"]["release"]["manifest_sha256"]),
        (report_value(failed, "storage"), expected_storage),
        (report_value(restore, "restored_from"), restored_from),
        (report_value(restore, "tree"), tree | {"state": "pending"}),
        ({key: report_value(evidence, "approval", key) for key in (*tree, "state")}, tree | {"state": "approved"}),
        ({key: report_value(inspection, "input_tree", key) for key in input_tree}, input_tree),
        (report_value(inspection, "release", "manifest_sha256"), proof["inspection"]["release"]["manifest_sha256"]),
        (report_value(inspection, "storage"), storage | {"state": "unchanged"}),
    )
    if any(qualification_bytes(observed) != qualification_bytes(approved) for observed, approved in expected):
        raise ValueError("the signed recovery differs from the unconfirmed lease and fresh owner approval")


def confirm_native_checkpoint_classification(report):
    paired = report_value(report, "acceptance", "native_recovery")
    directions = report_value(paired, "directions")
    present = isinstance(directions, list) and any(report_value(row, "confidential_checkpoint") is not None
                                                   for row in directions)
    if not present and tuple(map(int, report["core_version"].split("."))) < NATIVE_CONFIDENTIAL_CHECKPOINT_SINCE:
        return
    expected = [("rv64", "amd64"), ("amd64", "rv64")]
    if (not isinstance(directions, list)
            or [(report_value(row, "source"), report_value(row, "target")) for row in directions] not in (expected, expected[::-1])
            or paired.get("revision") != report["revision"] or paired.get("core_version") != report["core_version"]):
        raise ValueError("the signed report lacks the paired Confidential checkpoint evidence")

    identities = set()
    label = {"classification": "confidential"}
    for row in directions:
        if not all(supports_confidential_goals(report_value(report, "native", row[field]) or {})
                   for field in ("source", "target")):
            raise ValueError("a pinned Native release lacks the Confidential goal policy")
        evidence = report_value(row, "confidential_checkpoint")
        if not isinstance(evidence, dict) or set(evidence) != {"completed", "cancelled"}:
            raise ValueError("the signed report lacks both Confidential checkpoint outcomes")
        for phase, action in (("completed", "resume-search"), ("cancelled", "cancel-search")):
            proof = evidence[phase]
            records = (("pause", "pause-search", row["source"], "checkpoint"),
                       ("inspection", "inspect-search", row["target"], "checkpoint_source"),
                       ("terminal", action, row["target"], "checkpoint_source"))
            if not isinstance(proof, dict) or proof.keys() != {"pause", "inspection", "terminal", "claim"}:
                raise ValueError("the signed report has malformed Confidential checkpoint evidence")
            for name, definition, arch, field in records:
                record = report_value(proof, name)
                identity = report_value(record, "machine_id")
                manifest = measured_digest(report, "Confidential checkpoint release digest", "native", arch, "manifest_sha256")
                spec = {"schema": 1, "definition": definition}
                if name == "pause":
                    spec.update(label)
                goal = {"definition": definition, "state": "completed",
                        "spec_sha256": qualification_digest(spec), **label}
                if name == "pause" or definition == "resume-search":
                    goal["egress_policy"] = "confidential"
                fields = {"machine_id", "manifest_sha256", "goal", field}
                if name == "terminal":
                    fields.add("checkpoint_completion")
                if (not isinstance(identity, str) or re.fullmatch(r"[a-f0-9]{32}", identity) is None
                        or identity in identities or record.keys() != fields or record["manifest_sha256"] != manifest
                        or qualification_bytes(record["goal"]) != qualification_bytes(goal)):
                    raise ValueError("the Confidential checkpoint differs from the approved release and goal")
                identities.add(identity)
            paused, inspected, completed = (proof[key] for key in ("pause", "inspection", "terminal"))
            pin = measured_digest(paused, "Confidential checkpoint source digest", "checkpoint", "sha256")
            pause = {"state": "retained", "phase": "paused", "generation": 1, "bytes": LOCAL_CHECKPOINT_BYTES, "sha256": pin, **label}
            source = {"machine_id": paused["machine_id"], "architecture": row["source"], "generation": 1, "sha256": pin, **label}
            checksum = report_value(completed, "checkpoint_completion", "checksum")
            if not isinstance(checksum, str) or re.fullmatch(r"[a-f0-9]{8}", checksum) is None:
                raise ValueError("the Confidential checkpoint lacks its terminal checksum")
            terminal = {"state": "confirmed", "phase": phase, "generation": 2, "source_sha256": pin, "checksum": checksum, **label}
            claim = pause | {"state": "claimed", "operation": action, "consumer_id": completed["machine_id"], "completion": terminal}
            receipts = ((paused["checkpoint"], pause), (inspected["checkpoint_source"], source), (completed["checkpoint_source"], source),
                        (completed["checkpoint_completion"], terminal), (proof["claim"], claim))
            if any(qualification_bytes(actual) != qualification_bytes(approved) for actual, approved in receipts):
                raise ValueError("the Confidential checkpoint outcome differs from the classified source and claim")


def requires_confidential_boot_wasi(report):
    return tuple(map(int, report["core_version"].split("."))) >= CONFIDENTIAL_BOOT_QUALIFICATION_SINCE


def confidential_wasi_spec(workload, *, boot_input):
    spec = {"schema": 1, "definition": "wasi-command", "classification": "confidential",
            "arguments": workload["arguments"], "expected_imports_sha256": workload["runtime_imports_sha256"],
            "expected_result_sha256": workload["result_sha256"]}
    if not boot_input:
        spec["packaged_sample"] = "linear_score"
    if "fuel_limit" in workload:
        spec["fuel"] = workload["fuel_limit"]
    return spec


def confidential_score_boot(bundle, module_pin, input_pin):
    sample = bundle.identity.get("linear_score")
    stdin = sample.get("input") if isinstance(sample, dict) else None
    if stdin is None or sample["sha256"] != module_pin or stdin["sha256"] != input_pin:
        raise ValueError("the Confidential boot input differs from the signed classifier sample")
    module, data = bundle.directory / sample["name"], bundle.directory / stdin["name"]
    archive, command = command_boot_archive(bundle, module, module_pin, data, input_pin, confidential_input=True)
    return (module, data), sha256(archive).hexdigest(), command


def confirm_confidential_wasi(report):
    workload = report_value(report, "acceptance", "linear_score")
    proof = report_value(workload, "confidential")
    if proof is None and tuple(map(int, report["core_version"].split("."))) < CONFIDENTIAL_WASI_QUALIFICATION_SINCE:
        return
    if (report.get("hosted_confidential_goal_policy") != 1 or not isinstance(proof, dict)
            or proof.keys() != {"module_bytes", "input_bytes", "hosted", "native"}):
        raise ValueError("the signed report lacks the Confidential WASI qualification")
    digest = measured_digest(workload, "Confidential WASI expected result", "result_sha256")
    imports = measured_digest(workload, "Confidential WASI expected imports", "runtime_imports_sha256")
    module = measured_digest(report, "Confidential WASI module digest", "linear_score", "module_sha256")
    input_pin = measured_digest(report, "Confidential WASI input digest", "linear_score", "input_sha256")
    output_bytes = workload.get("stdout_bytes")
    if (workload.get("module_sha256") != module or workload.get("input_sha256") != input_pin
            or type(output_bytes) is not int or not 0 <= output_bytes <= 60
            or any(type(proof[field]) is not int or not 1 <= proof[field] <= limit
                   for field, limit in (("module_bytes", PORTABLE_MODULE_BYTES), ("input_bytes", PORTABLE_STDIN_BYTES)))):
        raise ValueError("the Confidential WASI qualification differs from the approved workload")
    reply_bytes = output_bytes + 4
    hosted = report_value(proof, "hosted")
    goal_id = report_value(hosted, "goal_id")
    hosted_goal = {"goal_id": goal_id, "manifest_sha256": report["hosted_manifest_sha256"],
                   "worker_sha256": measured_digest(workload, "Confidential Hosted worker", "hosted", "worker_sha256"),
                   "policy_sha256": measured_digest(workload, "Confidential Hosted sandbox", "hosted", "policy_sha256"),
                   "classification": "confidential", "result_sha256": digest, "reply_bytes": reply_bytes}
    if (not isinstance(goal_id, str) or re.fullmatch(r"[a-f0-9]{32}", goal_id) is None
            or qualification_bytes(hosted) != qualification_bytes(hosted_goal)):
        raise ValueError("the Confidential WASI result differs from the approved Hosted worker")

    boot_input = requires_confidential_boot_wasi(report)
    spec = confidential_wasi_spec(workload, boot_input=boot_input)
    expected_goal = {"classification": "confidential", "egress_policy": "confidential", "result_sha256": digest,
                     "module_sha256": module, "input_sha256": input_pin, "spec_sha256": qualification_digest(spec),
                     "imports_sha256": imports, "inspected_imports_sha256": imports, "reply_bytes": reply_bytes,
                     "read_bytes": proof["module_bytes"] + proof["input_bytes"]}
    if boot_input:
        expected_goal["input_classification"] = "confidential"
    records = proof["native"]
    if not isinstance(records, list) or len(records) != len(NATIVE_DEVICE_PROFILES):
        raise ValueError("the signed Confidential WASI qualification lacks the Native profiles")
    profiles, identities = set(), {goal_id}
    archives = {}
    for record in records:
        arch, accelerator = (report_value(record, key) for key in ("architecture", "accelerator"))
        identity = report_value(record, "machine_id")
        if (not isinstance(arch, str) or not isinstance(accelerator, str)
                or (arch, accelerator) not in NATIVE_DEVICE_PROFILES or (arch, accelerator) in profiles
                or not isinstance(identity, str) or re.fullmatch(r"[a-f0-9]{32}", identity) is None
                or identity in identities):
            raise ValueError("the Confidential WASI qualification lacks distinct Native measurements")
        boot = report["native"][arch]
        initrd = boot["initrd_sha256"]
        if boot_input:
            initrd = measured_digest(record, "Confidential boot archive", "initrd_sha256")
            feature = boot.get("confidential_boot_input")
            if type(feature) is not int or feature != 1 or initrd == boot["initrd_sha256"] or initrd == "0" * 64:
                raise ValueError("the Confidential WASI qualification lacks a classified boot archive")
            if archives.setdefault(arch, initrd) != initrd:
                raise ValueError("the Native profiles launched different Confidential boot archives")
        expected = expected_goal | {"machine_id": identity, "architecture": arch, "accelerator": accelerator,
                                    "manifest_sha256": boot["manifest_sha256"], "kernel_sha256": boot["kernel_sha256"],
                                    "initrd_sha256": initrd}
        if not supports_confidential_goals(boot) or qualification_bytes(record) != qualification_bytes(expected):
            raise ValueError("the Confidential WASI result differs from the approved Native deployment")
        profiles.add((arch, accelerator))
        identities.add(identity)


def confirm_confidential_wasi_boot(bundle, report):
    if not requires_confidential_boot_wasi(report):
        return
    workload = report["acceptance"]["linear_score"]
    proof = workload["confidential"]
    _, initrd, command = confidential_score_boot(bundle, workload["module_sha256"], workload["input_sha256"])
    runs = [run for run in proof["native"] if run["architecture"] == bundle.arch]
    if (command["bytes"] != proof["module_bytes"] or command["input"]["bytes"] != proof["input_bytes"]
            or not runs or any(run["initrd_sha256"] != initrd for run in runs)):
        raise ValueError("the signed Confidential boot archive differs from the packaged sample and worker")


def confirm_hosted_outcome_retry(report):
    field = "hosted_outcome_retry"
    acceptance = report["acceptance"]
    checks = report["qualification"]["checks"]
    if field not in report and field not in acceptance and field not in checks:
        return
    approved = report.get(field)
    programs = {"daemon_sha256", "worker_sha256"}
    provider_programs = programs | {"broker_sha256"}
    backup_programs = provider_programs | {"worker_backup_schema"}
    if not isinstance(approved, dict) or set(approved) not in (
            programs, provider_programs, backup_programs, backup_programs | {"owner_provider_ceilings"}):
        raise ValueError("the signed report lacks the approved Hosted outcome programs")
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
    if field not in checks or qualification_bytes(acceptance.get(field)) != qualification_bytes(expected):
        raise ValueError("the signed report lacks the approved Hosted outcome recovery evidence")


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


def confirm_hosted_workspace_review(report):
    field = "hosted_workspace_review"
    acceptance = report["acceptance"]
    checks = report["qualification"]["checks"]
    if field not in report and field not in acceptance and field not in checks:
        return
    daemon = measured_digest(report, "Hosted workspace daemon digest", field, "daemon_sha256")
    evidence = acceptance.get(field)
    fields = ("worker_sha256", "producer_policy_sha256", "consumer_policy_sha256",
              "producer_audit_sha256", "consumer_audit_sha256", "review_sha256")
    measured = {name: measured_digest(evidence, f"Hosted workspace {name}", name) for name in fields}
    base, candidate, result, changes = hosted_workspace_sample()
    archive = sha256(candidate).hexdigest()
    expected = measured | {
        "manifest_sha256": report["hosted_manifest_sha256"], "daemon_sha256": daemon,
        "base_sha256": sha256(base).hexdigest(), "archive_sha256": archive, "archive_diff": changes,
        "consumer_input_sha256": archive, "consumer_result_sha256": sha256(result).hexdigest(),
        "consumer_source_review_sha256": measured["review_sha256"],
        "recovered_review": True,
    }
    if (set(report[field]) != {"daemon_sha256"} or field not in checks
            or measured["producer_policy_sha256"] == measured["consumer_policy_sha256"]
            or measured["producer_audit_sha256"] == measured["consumer_audit_sha256"]
            or qualification_bytes(evidence) != qualification_bytes(expected)):
        raise ValueError("the signed report lacks the approved Hosted workspace review and handoff")


def native_mcp_resource_profiles(accelerator):
    if accelerator not in ("tcg", "kvm"):
        raise ValueError("unknown accelerator for the Native resource check")
    return {profile for profile in NATIVE_ABI_PROFILES.values() if accelerator == "kvm" or profile[1] == "tcg"}


def confirm_native_mcp_resource(report):
    field = "native_mcp_resource"
    recovery = "native_mcp_resource_checkpoint"
    acceptance = report["acceptance"]
    qualification = report["qualification"]
    checks = qualification["checks"]
    if field not in report and field not in acceptance and field not in checks:
        if recovery in acceptance or recovery in checks:
            raise ValueError("Native MCP resource recovery requires the approved live resource check")
        return
    requested = report_value(report, field)
    peer = report_value(requested, "peer")
    reply_bytes = report_value(requested, "reply_bytes")
    reply_digest = measured_digest(requested, "Native MCP resource reply", "reply_sha256")
    remaining = native_mcp_resource_profiles(qualification["amd64_accelerator"])
    rows = acceptance.get(field)
    if (set(requested) - {"checkpoint_recovery"} != {"peer", "reply_bytes", "reply_sha256"}
            or ("checkpoint_recovery" in requested and requested["checkpoint_recovery"] is not True)
            or not isinstance(peer, str)
            or peer not in NETWORK_PEERS or type(reply_bytes) is not int or not 1 <= reply_bytes <= 64
            or field not in checks or not isinstance(rows, list) or len(rows) != len(remaining)):
        raise ValueError("the signed report lacks the approved Native MCP resource checks")

    policies = set()
    denials = {name: {"tx_bytes": 0, "rx_bytes": 0} for name in ("missing-grant", "offline")}
    for row in rows:
        arch, accel = (report_value(row, name) for name in ("architecture", "accelerator"))
        if not isinstance(arch, str) or not isinstance(accel, str) or (arch, accel) not in remaining:
            raise ValueError("unexpected Native MCP resource profile")
        remaining.remove((arch, accel))
        release = report_value(report, "native", arch)
        network = report_value(release, "network")
        profile = measured_digest(network, "Native resource network profile", "profile_sha256")
        anchor = measured_digest(network, "Native resource trust anchor", "trust_anchor_sha256", NETWORK_PEERS[peer])
        policy = measured_digest(row, "Native resource peer policy", "peer_policy_sha256")
        tx, rx = (report_value(row, name) for name in ("tx_bytes", "rx_bytes"))
        if any(type(value) is not int or not 1 <= value <= NATIVE_RESOURCE_FRAME_LIMIT for value in (tx, rx)):
            raise ValueError("invalid Native MCP resource frame charges")
        expected = {
            "architecture": arch, "accelerator": accel, "peer": peer,
            "manifest_sha256": measured_digest(release, "Native resource manifest", "manifest_sha256"),
            "kernel_sha256": measured_digest(release, "Native resource kernel", "kernel_sha256"),
            "initrd_sha256": measured_digest(release, "Native resource boot archive", "initrd_sha256"),
            "profile_sha256": profile, "trust_anchor_sha256": anchor, "peer_policy_sha256": policy,
            "reply_bytes": reply_bytes, "reply_sha256": reply_digest, "tx_bytes": tx, "rx_bytes": rx,
            "denials": denials, "audit_retained": True,
        }
        if qualification_bytes(row) != qualification_bytes(expected):
            raise ValueError("Native MCP resource evidence differs from the signed bundle or reply")
        policies.add((profile, anchor, policy))
    if len(policies) != 1:
        raise ValueError("Native MCP resource profiles do not share the approved peer policy")
    if requested.get("checkpoint_recovery") is True:
        if recovery not in checks:
            raise ValueError("the signed report lacks the approved Native MCP resource recovery")
        _, _, policy = policies.pop()
        confirm_native_checkpoint_recovery(report, acceptance.get(recovery), peer, reply_digest, resource_policy=policy)
    elif recovery in acceptance or recovery in checks:
        raise ValueError("the signed report lacks the Native MCP resource recovery approval")


def confirm_native_mcp_checkpoint(report):
    field = "native_mcp_checkpoint"
    acceptance = report["acceptance"]
    checks = report["qualification"]["checks"]
    if field not in report and field not in acceptance and field not in checks:
        return
    requested = report_value(report, field)
    peer = report_value(requested, "peer")
    reply = measured_digest(requested, "native MCP reply digest", "reply_sha256")
    rows = acceptance.get(field)
    if (not isinstance(requested, dict) or set(requested) != {"peer", "reply_sha256"}
            or not isinstance(peer, str) or peer not in NETWORK_PEERS or field not in checks):
        raise ValueError("the signed report lacks approved paired native MCP recovery")
    confirm_native_checkpoint_recovery(report, rows, peer, reply)


MODEL_SNAPSHOT_PATH = "/work/note.txt"
MODEL_SNAPSHOT_TEXT = "Hello_paired_model_search"
MODEL_PUBLICATION_PATH = "/work/reviewed-note.txt"


def native_model_checkpoint_request(native, peer, action, *, offline_snapshot_search=False, reviewed_publication=False):
    request = {"peer": peer, "action": action}
    if all(supports_model_token_ceiling(report_value(native, arch) or {}) for arch in ("rv64", "amd64")):
        request["model_token_ceiling"] = MODEL_TOKEN_RESERVATION
    if offline_snapshot_search and action == "search":
        request["offline_snapshot_search"] = True
    if reviewed_publication:
        if "offline_snapshot_search" not in request:
            raise ValueError("a reviewed model publication requires an offline snapshot search")
        request["reviewed_publication"] = True
    return request


def model_snapshot_search_spec(path=MODEL_SNAPSHOT_PATH):
    return {"schema": 1, "definition": "inspect-native-search", "apply_model_action": "search",
            "source": path, "input_sha256": sha256(MODEL_SNAPSHOT_TEXT.encode("ascii")).hexdigest()}


def model_publication_spec():
    return model_snapshot_search_spec() | {"definition": "rename-input", "destination": MODEL_PUBLICATION_PATH.rsplit("/", 1)[1]}


def confirm_native_model_checkpoint(report):
    field = "native_model_checkpoint"
    acceptance = report["acceptance"]
    checks = report["qualification"]["checks"]
    if field not in report and field not in acceptance and field not in checks:
        return
    requested = report_value(report, field)
    peer, action = (report_value(requested, key) for key in ("peer", "action"))
    if (not isinstance(peer, str) or peer not in NETWORK_PEERS
            or not isinstance(action, str) or action not in MODEL_PLAN_ACTIONS or field not in checks):
        raise ValueError("the signed report lacks the approved Native model checkpoint recovery")
    # Keep signed reports created before the token ceiling check readable.
    legacy = {"peer": peer, "action": action}
    offline_search = requested.get("offline_snapshot_search") is True
    publication = requested.get("reviewed_publication") is True
    if requested != legacy and qualification_bytes(requested) != qualification_bytes(
        native_model_checkpoint_request(report["native"], peer, action, offline_snapshot_search=offline_search,
                                        reviewed_publication=publication)
    ):
        raise ValueError("the signed report differs from the approved Native model recovery requirements")
    confirm_native_checkpoint_recovery(report, acceptance.get(field), peer, None, model_action=action,
                                       model_ceiling=requested.get("model_token_ceiling"), offline_search=offline_search,
                                       reviewed_publication=publication)


def confirm_model_snapshot_search(row):
    observed = report_value(row, "offline_snapshot_search")
    image_hex = report_value(observed, "tree_hex")
    if (not isinstance(image_hex, str) or len(image_hex) != 2 * len(EMPTY_TREE)
            or re.fullmatch(r"[a-f0-9]+", image_hex) is None):
        raise ValueError("invalid measured snapshot for the recovered Native model search")
    image = bytes.fromhex(image_hex)
    tree = latest_tree(image)
    path, data = MODEL_SNAPSHOT_PATH, MODEL_SNAPSHOT_TEXT.encode("ascii")
    if tree is None or tree.generation != 1 or tree.contents.files != {path.encode("ascii"): data}:
        raise ValueError("the approved Native model search snapshot differs from its file and generation")
    publisher = report_value(observed, "publisher_machine_id")
    tree_sha256, file_sha256 = sha256(image).hexdigest(), sha256(data).hexdigest()
    tree_state = {"generation": tree.generation, "revision": tree.contents.revision,
                  "checksum": f"{tree.checksum:08x}", "batch_sha256": tree.contents.batch_digest}
    expected_tree = tree_state | {"format": "full-tree", "sha256": tree_sha256,
                                  "machine_id": publisher, "source_machine_id": publisher}
    expected_file = {"guest_path": path, "bytes": len(data), "sha256": file_sha256,
                     "tree_sha256": tree_sha256, "machine_id": publisher}
    if (report_value(observed, "publisher_manifest_sha256") != row.get("producer_manifest_sha256")
            or report_value(observed, "approval") != "approved"
            or qualification_bytes(report_value(observed, "input_tree")) != qualification_bytes(expected_tree)
            or qualification_bytes(report_value(observed, "input_artifact")) != qualification_bytes(expected_file)
            or qualification_bytes(report_value(observed, "storage")) != qualification_bytes(tree_state | {"state": "unchanged"})):
        raise ValueError("the read-only snapshot search differs from the approved Native tree")
    confirm_model_search_goal(report_value(row, "inspection", "goal"), path, tree_sha256, data)
    return publisher


def confirm_model_search_goal(goal, path, tree_sha256, data):
    file_sha256 = sha256(data).hexdigest()
    expected_goal = {"apply_model_action": "search", "egress_policy": "offline", "search_source_path": path,
                     "search_input_sha256": file_sha256, "search_read_bytes": len(data),
                     "search_reply_bytes": len(data), "search_reply_sha256": file_sha256,
                     "search_tree_sha256": tree_sha256,
                     "spec_sha256": sha256(qualification_bytes(model_snapshot_search_spec(path))).hexdigest()}
    handles = tuple(report_value(goal, key) for key in ("goal_id", "child_id", "search_helper"))
    limit, available, spent = (report_value(goal, "search_reply_" + key) for key in ("limit", "available", "spent"))
    if (qualification_bytes({key: report_value(goal, key) for key in expected_goal}) != qualification_bytes(expected_goal)
            or any(not isinstance(handle, str) or re.fullmatch(r"0x[0-9a-f]{16}", handle) is None for handle in handles)
            or len(set(handles)) != len(handles)
            or any(type(value) is not int for value in (limit, available, spent))
            or limit != 1024 + len(data) or available + spent != limit or not len(data) <= spent <= limit):
        raise ValueError("the recovered Native model search differs from the approved file and budgets")
    measured_digest(goal, "local search tool digest", "search_elf_sha256")


def confirm_model_publication(report, row, journal, checkpoint, anchor, checkpoint_goal):
    observed = report_value(row, "reviewed_publication")
    encoded = qualification_bytes(report_value(observed, "backup")) + b"\n"
    pin = measured_digest(observed, "reviewed tree backup digest", "backup_sha256")
    image, archive = decode_tree_backup(encoded, pin)
    if archive["schema"] != 4:
        raise ValueError("the reviewed Native publication requires a model tree backup")
    proof = archive["model_publication"]
    path, data = MODEL_PUBLICATION_PATH, MODEL_SNAPSHOT_TEXT.encode("ascii")
    tree_hash, file_hash = archive["tree"]["sha256"], sha256(data).hexdigest()
    previous = bytes.fromhex(row["offline_snapshot_search"]["tree_hex"])
    slots = tree_slots(image, parse_tree_format(image))
    expected_checkpoint = {"source_machine_id": row["producer_machine_id"], "trust_anchor_sha256": anchor,
                           "sha256": checkpoint["sha256"], "image_base64": b64encode(journal).decode("ascii")}
    if (len(slots) != 2 or slots[0] != latest_tree(previous) or slots[1].generation != 2
            or slots[1].contents.files != {path.encode("ascii"): data}
            or proof["machine_id"] != archive["source_machine_id"] or proof["source_path"] != MODEL_SNAPSHOT_PATH
            or proof["path"] != path or proof["sha256"] != file_hash
            or proof["source_tree_sha256"] != sha256(previous).hexdigest() or proof["checkpoint"] != expected_checkpoint
            or observed.get("publisher_manifest_sha256") != row["consumer_manifest_sha256"]):
        raise ValueError("the reviewed publication differs from the approved snapshot or model decision")
    audit = report_value(observed, "publication_goal")
    update = {"operation": "rename", "source": MODEL_SNAPSHOT_PATH, "destination": path,
              "input_sha256": file_hash, "output_sha256": file_hash}
    expected_audit = checkpoint_goal | proof["launch"] | {
        "definition": "rename-input", "egress_policy": "offline", "apply_model_action": "search",
        "file_update": update, "search_read_bytes": len(data), "search_tree_sha256": proof["source_tree_sha256"],
        "base_revision": slots[0].contents.revision, "batch_sha256": proof["batch_sha256"],
        "publication_revision": proof["revision"],
        "spec_sha256": sha256(qualification_bytes(model_publication_spec())).hexdigest(),
    }
    if qualification_bytes({key: report_value(audit, key) for key in expected_audit}) != qualification_bytes(expected_audit):
        raise ValueError("the signed publication lacks the exact offline rename audit")
    search_elf = measured_digest(audit, "local search tool digest", "search_elf_sha256")
    if proof["schema"] == 2 and proof["release"] != {"architecture": row["consumer"],
                                                    "manifest_sha256": row["consumer_manifest_sha256"],
                                                    "search_elf_sha256": search_elf}:
        raise ValueError("the reviewed publication differs from its measured release or search worker")

    replay = report_value(observed, "replay")
    goal = report_value(replay, "goal")
    source = checkpoint | {"machine_id": row["producer_machine_id"], "trust_anchor_sha256": anchor,
                           "publication_machine_id": proof["machine_id"], "tree_sha256": tree_hash}
    if (report_value(replay, "manifest_sha256") != row["producer_manifest_sha256"]
            or report_value(replay, "transport") != "standalone" or report_value(replay, "broker_session") is not None
            or report_value(replay, "checkpoint") != {"state": "discarded", "phase": "read-only-inspection"}
            or qualification_bytes(report_value(replay, "checkpoint_source")) != qualification_bytes(source)
            or qualification_bytes(report_value(replay, "storage")) != qualification_bytes(archive["storage"] | {"state": "unchanged"})
            or qualification_bytes({key: report_value(goal, key) for key in checkpoint_goal}) != qualification_bytes(checkpoint_goal)):
        raise ValueError("the model replay lacks the approved read-only publication and checkpoint")
    confirm_model_search_goal(goal, path, tree_hash, data)

    native_tree = {"source_machine_id": proof["machine_id"], "approved_machine_id": observed.get("approved_machine_id"),
                   "tree_sha256": tree_hash, "guest_path": path, "file_sha256": file_hash, "backup_sha256": pin}
    file_counter = measured_digest(report, "Hosted file counter digest", "file_counter_sha256")
    expected_measurement = {"input_sha256": file_hash, "input_bytes": len(data), "module_sha256": file_counter,
                            "result_sha256": sha256(pack("<I", len(data))).hexdigest()}
    if (report.get("native_tree_input") != 1 or report_value(observed, "hosted_input_source") != native_tree
            or qualification_bytes(report_value(observed, "hosted_file_measurement")) != qualification_bytes(expected_measurement)):
        raise ValueError("the Hosted measurement differs from the exact published file and approval")


def confirm_native_checkpoint_recovery(report, rows, peer, reply, *, resource_policy=None, model_action=None,
                                       model_ceiling=None, offline_search=False, reviewed_publication=False):
    if reviewed_publication and (model_action != "search" or not offline_search):
        raise ValueError("a reviewed model publication requires a recovered search")
    if not isinstance(rows, list) or len(rows) != 2:
        raise ValueError("the signed report lacks both Native HTTPS recovery directions")
    operation = MODEL_PLAN if model_action is not None else "mcp-read" if resource_policy is not None else None
    directions = {("rv64", "amd64"), ("amd64", "rv64")}
    machines = set()
    model_policies = set()
    for row in rows:
        producer, consumer = (report_value(row, name) for name in ("producer", "consumer"))
        if not isinstance(producer, str) or not isinstance(consumer, str) or (producer, consumer) not in directions:
            raise ValueError("unexpected Native HTTPS recovery direction")
        directions.remove((producer, consumer))
        release = report_value(report, "native", producer)
        target = report_value(report, "native", consumer)
        network = report_value(release, "network")
        profile = measured_digest(network, "Native HTTPS profile digest", "profile_sha256")
        if (row.get("producer_manifest_sha256") != measured_digest(release, "producer manifest", "manifest_sha256")
                or row.get("consumer_manifest_sha256") != measured_digest(target, "consumer manifest", "manifest_sha256")
                or row.get("profile_sha256") != profile or target.get("network") != network):
            raise ValueError("Native HTTPS recovery differs from the signed bundles")

        journal_hex = row.get("journal_hex")
        if (not isinstance(journal_hex, str) or len(journal_hex) != 2 * LOCAL_CHECKPOINT_BYTES
                or re.fullmatch(r"[a-f0-9]+", journal_hex) is None):
            raise ValueError("invalid measured Native HTTPS journal")
        journal = bytes.fromhex(journal_hex)
        receipt = native_checkpoint_receipt(journal)
        reply_digest = receipt.get("reply_sha256") if model_action is not None else reply
        if (receipt["peer"] != peer or receipt.get("checkpoint_operation") != operation
                or model_action is None and receipt.get("reply_sha256") != reply_digest):
            raise ValueError("the Native HTTPS journal differs from the approved reply or operation")
        if resource_policy is not None and (receipt["peer_policy_sha256"] != resource_policy
                or max(receipt["network_tx"], receipt["network_rx"]) > NATIVE_RESOURCE_FRAME_LIMIT):
            raise ValueError("the native MCP resource journal differs from the live peer policy or limits")

        inspection = report_value(row, "inspection")
        source = report_value(inspection, "checkpoint_source")
        goal = report_value(inspection, "goal")
        refused = report_value(row, "transmit_refusal")
        if not all(isinstance(value, dict) for value in (inspection, source, goal, refused)):
            raise ValueError("invalid Native HTTPS inspection or refusal receipt")
        ids = (row.get("producer_machine_id"), inspection.get("machine_id"), source.get("machine_id"),
               refused.get("machine_id"))
        token_refusal = row.get("model_token_refusal")
        if model_ceiling is not None:
            refusal_id = report_value(token_refusal, "machine_id")
            expected_refusal = {
                "machine_id": refusal_id, "state": "failed", "checkpoint_operation": MODEL_PLAN,
                "model_token_ceiling": model_ceiling - 1, "failure": MODEL_TOKEN_BUDGET_EXHAUSTED,
                "checkpoint": {"state": "discarded", "phase": "not-dispatched"},
            }
            if qualification_bytes(token_refusal) != qualification_bytes(expected_refusal):
                raise ValueError("the signed report lacks the pre-dispatch model token refusal")
            ids += (refusal_id,)
        elif "model_token_refusal" in row:
            raise ValueError("unexpected model token refusal without an approved ceiling")
        if offline_search:
            ids += (confirm_model_snapshot_search(row),)
        elif "offline_snapshot_search" in row:
            raise ValueError("unexpected search of an approved snapshot in Native checkpoint evidence")
        if reviewed_publication:
            publication = row.get("reviewed_publication")
            ids += (report_value(publication, "backup", "source_machine_id"), report_value(publication, "approved_machine_id"),
                    report_value(publication, "replay", "machine_id"))
        elif "reviewed_publication" in row:
            raise ValueError("unexpected reviewed publication in Native checkpoint evidence")
        if (any(not isinstance(value, str) or re.fullmatch(r"[a-f0-9]{32}", value) is None for value in ids)
                or len(set(ids)) != len(ids) or machines.intersection(ids)):
            raise ValueError("Native HTTPS recovery requires distinct machine identities")
        machines.update(ids)

        anchor = measured_digest(network, "Native HTTPS trust anchor", "trust_anchor_sha256", NETWORK_PEERS[peer])
        origin = {"machine_id": ids[0], "architecture": producer, "trust_anchor_sha256": anchor}
        backup = origin | {"backup_sha256": sha256(native_backup_bytes(journal, origin)).hexdigest()}
        expected_source = receipt | {"machine_id": ids[2], "architecture": producer,
                                     "trust_anchor_sha256": anchor, "restored_from": backup}
        expected_goal = {"definition": "inspect-native-search", "state": "completed",
                         "checkpoint_peer": peer, "checkpoint_policy": receipt["peer_policy_sha256"],
                         "checkpoint_generation": f"{receipt['generation']:#018x}",
                         "checkpoint_tx": str(receipt["network_tx"]), "checkpoint_rx": str(receipt["network_rx"]),
                         "reply_sha256": reply_digest, "checkpoint_operation": operation}
        if model_action is not None:
            if (receipt.get("model_action") != model_action or receipt["phase"] != "native-completed"
                    or max(receipt["network_tx"], receipt["network_rx"]) > NATIVE_RESOURCE_FRAME_LIMIT):
                raise ValueError("the Native model journal differs from the approved decision or traffic limits")
            saved_ceiling = model_ceiling if release.get("native_model_checkpoint_ceiling") is True else None
            if receipt.get("model_token_ceiling") != saved_ceiling:
                raise ValueError("the Native model journal differs from the approved token ceiling")
            measured_plan = {key: receipt[key] for key in MODEL_PLAN_FIELDS}
            live = report_value(row, "producer_goal")
            expected_live = {
                **measured_plan, "state": "completed", "definition": "native-record-search",
                "peer": peer, "operation": MODEL_PLAN, "checkpoint_operation": MODEL_PLAN,
                "expected_model_action": model_action, "peer_policy_sha256": receipt["peer_policy_sha256"],
                "reply_bytes": MODEL_PLAN_RECORD.size, "reply_sha256": reply_digest,
                "network_reply_bytes": MODEL_PLAN_RECORD.size, "network_reply_sha256": reply_digest,
                "network_tx": receipt["network_tx"], "network_rx": receipt["network_rx"],
                "tx_limit": NATIVE_RESOURCE_FRAME_LIMIT, "rx_limit": NATIVE_RESOURCE_FRAME_LIMIT,
            }
            if model_ceiling is not None:
                expected_live["model_token_ceiling"] = model_ceiling
                expected_live["model_tokens_spent"] = receipt["model_prompt_tokens"] + receipt["model_generated_tokens"]
            if saved_ceiling is not None:
                expected_live["checkpoint_model_token_ceiling"] = saved_ceiling
                expected_goal["checkpoint_model_token_ceiling"] = saved_ceiling
            if (not isinstance(live, dict)
                    or qualification_bytes({key: live.get(key) for key in expected_live}) != qualification_bytes(expected_live)
                    or qualification_bytes({key: goal.get(key) for key in measured_plan}) != qualification_bytes(measured_plan)):
                raise ValueError("the Native model audit or recovered token usage differs from the journal")
            model_policies.add(receipt["peer_policy_sha256"])
        if (row.get("backup") != backup or qualification_bytes(source) != qualification_bytes(expected_source)
                or inspection.get("checkpoint") != {"state": "discarded", "phase": "read-only-inspection"}
                or inspection.get("transport") != "standalone" or inspection.get("broker_session") is not None
                or any(goal.get(key) != value for key, value in expected_goal.items())
                or refused.get("state") != "failed" or type(refused.get("tx_limit")) is not int
                or refused["tx_limit"] != 1 or refused.get("checkpoint_operation") != operation):
            raise ValueError("Native HTTPS recovery lacks the verified read-only result and transmit refusal")
        if reviewed_publication:
            confirm_model_publication(report, row, journal, receipt, anchor, expected_goal | measured_plan)
    if model_action is not None and len(model_policies) != 1:
        raise ValueError("the Native model checkpoints do not share the approved peer policy")


def verify_wasi_command_import_observation(report, expected):
    acceptance = report.get("acceptance")
    if not isinstance(acceptance, dict) or acceptance.get("hosted_wasi_command_imports") != expected:
        raise ValueError("the signed report lacks the approved Hosted WASI command imports")


def confirm_wasi_file_receipts(report):
    command = report["acceptance"].get("wasi_command")
    if not isinstance(command, dict):
        return
    native = wasi_native_executions(command)
    hosted = command.get("hosted")
    if not any(isinstance(run, dict) and "input_format" in run for run in (command, hosted, *native)):
        return
    pin, length = command.get("input_sha256"), command.get("input_bytes")
    result = command.get("result_sha256")
    expected = {"input_format": "newc", "input_sha256": pin, "input_bytes": length}
    if (not isinstance(pin, str) or re.fullmatch(r"[a-f0-9]{64}", pin) is None
            or not isinstance(result, str) or re.fullmatch(r"[a-f0-9]{64}", result) is None
            or type(length) is not int or not 0 < length <= PORTABLE_STDIN_BYTES
            or not isinstance(command.get("hosted_kvm"), dict)
            or [run.get("architecture") for run in command.get("native", [])] != ["rv64", "amd64"]
            or any(not isinstance(run, dict) or type(run.get("input_bytes")) is not int
                   or any(run.get(field) != value for field, value in expected.items())
                   for run in (command, hosted, *native))
            or any(run.get("result_sha256", run.get("output_sha256")) != result for run in (hosted, *native))):
        raise ValueError("the signed WASI file archive differs across the qualified runs")


def wasi_native_executions(command):
    direct = command.get("native", [])
    media = command.get("amd64_uefi_media", {})
    if not isinstance(direct, list) or not isinstance(media, dict):
        raise ValueError("the signed WASI result has malformed native runs")
    runs = [*direct, *media.values()]
    runs.extend(command[name] for name in
                ("rv64_uboot", "rv64_unleashed_sd", "amd64_uefi", "amd64_firecracker", "hosted_kvm", "hosted_firecracker")
                if name in command)
    if any(not isinstance(run, dict) for run in runs):
        raise ValueError("the signed WASI result has malformed native runs")
    return runs


def confirm_firecracker_wasi_receipts(report, expected=None):
    pin = report_value(report, "qualification", "firecracker_sha256")
    if expected not in (None, pin):
        raise ValueError("the deployment differs from the approved Firecracker executable")
    acceptance = report.get("acceptance")
    names = (*PORTABLE_SCORE_INPUTS, "wasi_command")
    backends = ("amd64_firecracker", "hosted_firecracker")
    receipts = {name: tuple(report_value(acceptance, name, backend) for backend in backends) for name in names}
    hosted = report_value(report, "qualification", "hosted_firecracker")
    if hosted is not None and hosted is not True:
        raise ValueError("the deployment has an invalid Hosted Firecracker qualification")
    if pin is None and hosted is None and not any(run is not None for pair in receipts.values() for run in pair):
        return
    amd64 = report_value(report, "native", "amd64")
    if (not isinstance(pin, str) or re.fullmatch(r"[a-f0-9]{64}", pin) is None
            or not isinstance(amd64, dict) or not isinstance(acceptance, dict)
            or not isinstance(acceptance.get("simd_score"), dict)):
        raise ValueError("the deployment lacks approved Firecracker WASI measurements")
    boot = {field: measured_digest(amd64, f"AMD64 {field}", field)
            for field in ("manifest_sha256", "kernel_sha256", "initrd_sha256")}
    for name in names:
        command = acceptance.get(name)
        direct, machine = receipts[name]
        stock = isinstance(command, dict) and (name in PORTABLE_SCORE_INPUTS or command.get("packaged_command") is True)
        if not stock:
            if direct is not None or machine is not None:
                raise ValueError("the deployment has an unexpected Firecracker WASI measurement")
            continue
        for field in ("module_sha256", "result_sha256"):
            measured_digest(command, f"{name} {field}", field)
        workload = {field: command.get(field) for field in
                    ("module_sha256", "input_sha256", "input_format", "result_sha256", "runtime_imports_sha256")}
        workload["inspected_imports_sha256"] = (command.get("runtime_imports_sha256")
                                               if amd64.get("measures_wasi_import_digest") is True else None)
        approved = boot | workload | {"architecture": "amd64", "accelerator": "kvm", "vmm": "firecracker",
                                      "firecracker_sha256": pin, "egress_policy": "offline"}
        if (not isinstance(direct, dict) or any(direct.get(key) != value for key, value in approved.items())
                or type(direct.get("guest_cpu_ns")) is not int or direct["guest_cpu_ns"] <= 0):
            raise ValueError(f"the Firecracker {name} receipt differs from the approved release or result")
        if hosted is not True:
            if machine is not None:
                raise ValueError("the deployment has a Hosted Firecracker receipt without its qualification")
            continue
        launcher = measured_digest(report, "Hosted launcher digest", "launcher_manifest_sha256")
        approved.update(launcher_manifest_sha256=launcher, wasi_status=command.get("wasi_status"))
        if (not isinstance(machine, dict) or any(machine.get(key) != value for key, value in approved.items())
                or type(machine.get("guest_cpu_ns")) is not int or machine["guest_cpu_ns"] <= 0
                or type(machine.get("wasi_status")) is not int or not isinstance(machine.get("machine_id"), str)
                or re.fullmatch(r"[a-f0-9]{32}", machine["machine_id"]) is None):
            raise ValueError(f"the Hosted Firecracker {name} receipt differs from the approved deployment")
        for field in ("policy_sha256", "spec_sha256"):
            measured_digest(machine, f"Hosted Firecracker {name} {field}", field)


def firecracker_comparison_boot(report):
    pin = measured_digest(report, "Firecracker executable digest", "qualification", "firecracker_sha256")
    pc = next((sample for sample in report["native_device_io"]
               if (sample["architecture"], sample["accelerator"]) == ("amd64", "kvm")), None)
    pc_pin = measured_digest(pc, "AMD64 KVM QEMU executable digest", "qemu_sha256")
    amd64 = report["native"]["amd64"]
    publisher = measured_digest(amd64, "AMD64 publisher digest", "publisher_key_sha256")
    release = {"manifest_sha256": amd64["manifest_sha256"], "publisher_key_sha256": publisher,
               "version": report["core_version"], "revision": report["revision"], "firecracker_pvh": True}
    boot = {"architecture": "amd64", "accelerator": "kvm", "transport": "standalone", "broker_session": None,
            "state": "finished", "exit_status": 0, "readiness": "guest-shell", "board": None, "firmware": None,
            "kernel_sha256": amd64["kernel_sha256"], "initrd_sha256": amd64["initrd_sha256"]}
    firecracker = {"vmm": "firecracker", "firecracker_sha256": pin, "firecracker_request_sha256": pin,
                   "qemu_sha256": None, "qemu_request_sha256": None}
    qemu = {"vmm": None, "firecracker_sha256": None, "firecracker_request_sha256": None,
            "qemu_sha256": pc_pin, "qemu_request_sha256": pc_pin}
    return release, {"firecracker": boot | firecracker, "qemu": boot | qemu}


def confirm_firecracker_publication(report):
    check = "firecracker_publication"
    evidence = report_value(report, "acceptance", check)
    checks = report_value(report, "qualification", "checks") or ()
    if check not in checks and evidence is None:
        return
    if check not in checks or not isinstance(evidence, dict):
        raise ValueError("the deployment lacks Firecracker publication evidence")
    release, runtimes = firecracker_comparison_boot(report)
    journal_hex = evidence.get("journal_hex")
    if (not isinstance(journal_hex, str) or len(journal_hex) != 2 * len(EMPTY_EXTENDED_TREE)
            or re.fullmatch(r"[a-f0-9]+", journal_hex) is None):
        raise ValueError("the Firecracker publication lacks its extended journal bytes")
    journal = bytes.fromhex(journal_hex)
    latest = latest_tree(journal)
    if (latest is None or latest.generation != 1 or latest.contents.revision != 2
            or latest.contents.files != {b"/work/note.txt": b"approved"}):
        raise ValueError("the Firecracker journal differs from the reviewed fixture publication")
    storage = {"generation": latest.generation, "checksum": f"{latest.checksum:08x}",
               "revision": latest.contents.revision, "batch_sha256": latest.contents.batch_digest}
    tree = tree_receipt(journal, storage | {"state": "committed"})
    ids = set()
    for label, backend in (("published", "firecracker"), ("restored", "firecracker"), ("qemu_restored", "qemu")):
        row = evidence.get(label)
        machine = report_value(row, "machine_id")
        cpu = report_value(row, "resource_usage", "cpu_usec")
        expected_storage = storage | {"state": "committed" if label == "published" else "unchanged"}
        if backend == "firecracker":
            expected_storage["medium"] = "virtio-mmio"
        if (not isinstance(row, dict) or any(row.get(key) != value for key, value in runtimes[backend].items())
                or any(report_value(row, "release", key) != value for key, value in release.items())
                or row.get("storage") != expected_storage or report_value(row, "goal", "state") != "completed"
                or not isinstance(machine, str) or re.fullmatch(r"[a-f0-9]{32}", machine) is None or machine in ids
                or report_value(row, "cgroup", "state") != "released" or type(cpu) is not int or cpu <= 0):
            raise ValueError(f"the Firecracker {label} receipt differs from the approved release or journal")
        ids.add(machine)
    source = evidence["published"]
    decision = report_value(source, "tree", "decision_unix_ns")
    result_pin = sha256(b"approved").hexdigest()
    update = {"operation": "create", "destination": "/work/note.txt", "output_sha256": result_pin}
    if (source.get("scratch_base") != {"generation": 0, "sha256": sha256(EMPTY_EXTENDED_TREE).hexdigest()}
            or report_value(source, "goal", "definition") != "publish-note"
            or report_value(source, "goal", "egress_policy") != "offline"
            or report_value(source, "goal", "base_revision") != 1
            or report_value(source, "goal", "batch_sha256") != tree["batch_sha256"]
            or report_value(source, "goal", "file_update") != update
            or report_value(source, "artifact", "sha256") != result_pin
            or type(decision) is not int or decision <= 0
            or source.get("tree") != tree | {"state": "approved", "decision_unix_ns": decision}):
        raise ValueError("the Firecracker publication does not bind the reviewed update and approved journal")
    origin = storage | {"format": "extended-tree", "sha256": tree["sha256"],
                        "machine_id": source["machine_id"], "source_machine_id": source["machine_id"]}
    for label in ("restored", "qemu_restored"):
        row = evidence[label]
        if (row.get("input_tree") != origin or row.get("scratch_base") != {"generation": 1, "sha256": tree["sha256"]}
                or report_value(row, "goal", "definition") != "inspect-tree"
                or report_value(row, "goal", "tree_sha256") != tree["sha256"]):
            raise ValueError(f"the Firecracker {label} receipt differs from the approved journal handoff")


def confirm_firecracker_checkpoint(report):
    check = "firecracker_checkpoint"
    evidence = report_value(report, "acceptance", check)
    checks = report_value(report, "qualification", "checks") or ()
    if check not in checks and evidence is None:
        return
    if (check not in checks or not isinstance(evidence, dict)
            or evidence.keys() != {phase for phase, *_ in FIRECRACKER_CHECKPOINT_HANDOFFS}):
        raise ValueError("the deployment lacks both Firecracker checkpoint handoffs")
    release, runtimes = firecracker_comparison_boot(report)
    machines, cgroups = set(), set()
    for phase, operation, source, target in FIRECRACKER_CHECKPOINT_HANDOFFS:
        handoff = evidence[phase]
        stages = (("paused", source, "pause-search", "guest-only"),
                  ("inspected", target, "inspect-search", None),
                  ("settled", target, operation, "guest-only" if operation == "resume-search" else None))
        for label, backend, definition, egress in stages:
            row = report_value(handoff, label)
            machine = report_value(row, "machine_id")
            cgroup = report_value(row, "cgroup", "id")
            cpu = report_value(row, "resource_usage", "cpu_usec")
            goal = report_value(row, "goal")
            if (not isinstance(row, dict) or any(row.get(key) != value for key, value in runtimes[backend].items())
                    or any(report_value(row, "release", key) != value for key, value in release.items())
                    or not isinstance(goal, dict) or goal.get("state") != "completed"
                    or goal.get("definition") != definition or goal.get("egress_policy") != egress
                    or any(key in goal for key in ("reply", "reply_sha256", "stdout_hex", "result_sha256"))
                    or not isinstance(machine, str) or re.fullmatch(r"[a-f0-9]{32}", machine) is None or machine in machines
                    or report_value(row, "cgroup", "state") != "released"
                    or not isinstance(cgroup, list) or len(cgroup) != 2
                    or any(type(value) is not int or value <= 0 for value in cgroup) or tuple(cgroup) in cgroups
                    or type(cpu) is not int or cpu <= 0):
                raise ValueError(f"the Firecracker checkpoint {phase} {label} receipt differs from its lease or release")
            machines.add(machine)
            cgroups.add(tuple(cgroup))
        paused, inspected, settled = (handoff[label] for label, *_ in stages)
        pin = measured_digest(paused, "paused Firecracker checkpoint digest", "checkpoint", "sha256")
        checkpoint = {"state": "retained", "phase": "paused", "generation": 1, "bytes": LOCAL_CHECKPOINT_BYTES, "sha256": pin}
        origin = {"machine_id": paused["machine_id"], "architecture": "amd64", "generation": 1, "sha256": pin}
        checksum = report_value(settled, "checkpoint_completion", "checksum")
        completion = {"state": "confirmed", "phase": phase, "generation": 2, "source_sha256": pin, "checksum": checksum}
        claim = checkpoint | {"state": "claimed", "operation": operation, "consumer_id": settled["machine_id"],
                              "completion": completion}
        if (paused.get("checkpoint") != checkpoint or inspected.get("checkpoint_source") != origin
                or inspected.get("checkpoint") != {"state": "discarded"} or "checkpoint_completion" in inspected
                or settled.get("checkpoint_source") != origin or settled.get("checkpoint_completion") != completion
                or settled.get("checkpoint") != {"state": "discarded", "phase": phase, "generation": 2}
                or not isinstance(checksum, str) or re.fullmatch(r"[a-f0-9]{8}", checksum) is None
                or handoff.get("claim") != claim or handoff.get("repeat_refused") is not True):
            raise ValueError(f"the Firecracker checkpoint {phase} handoff lacks a single confirmed disposition")


def confirm_firecracker_snapshot(report):
    profile = report_value(report, "acceptance", "native_snapshots", FIRECRACKER_SNAPSHOT_PROFILE)
    required = report_value(report, "qualification", "firecracker_snapshot")
    if profile is None and required is None:
        return
    if not isinstance(profile, dict) or required is not True:
        raise ValueError("the deployment lacks its signed Firecracker snapshot")
    saved, restored = profile.get("snapshot"), profile.get("restored")
    pin = measured_digest(report, "Firecracker executable digest", "qualification", "firecracker_sha256")
    if not isinstance(saved, dict) or not isinstance(restored, dict):
        raise ValueError("the deployment lacks the Firecracker snapshot save and restore")
    amd64 = report["native"]["amd64"]
    publisher = measured_digest(amd64, "AMD64 publisher digest", "publisher_key_sha256")
    release = {"manifest_sha256": amd64["manifest_sha256"], "publisher_key_sha256": publisher,
               "version": report["core_version"], "revision": report["revision"]}
    digests = {field: measured_digest(saved, f"Firecracker {field}", field)
               for field in ("snapshot_sha256", "memory_sha256", "manifest_sha256", "archive_sha256")}
    common = digests | {"arch": "amd64", "accel": "kvm", "vmm": "firecracker", "offline_goal_recovered": True,
                        "firecracker_sha256": pin, "release": release,
                        "kernel_sha256": amd64["kernel_sha256"], "initrd_sha256": amd64["initrd_sha256"]}
    if (any(record.get(field) != value for record in (saved, restored) for field, value in common.items())
            or any(type(saved.get(field)) is not int or saved[field] <= 0 or saved[field] != restored.get(field)
                   for field in ("snapshot_bytes", "memory_bytes", "archive_bytes"))
            or any(saved.get(field) != restored.get(field) for field in (
                "tree_journal", "wasi_sample", "wasi_reply_child", "wasi_import_inspection", "wasi_reply"
            ))):
        raise ValueError("the Firecracker snapshot differs from the signed release, executable or recovery")


def confirm_wasi_command_import_receipts(report, *, worker_sha256=None, runtime_approval=None,
                                         require_runtime_approval=False, require_native_inspection=False):
    qualification = report.get("qualification")
    checks = qualification.get("checks", ()) if isinstance(qualification, dict) else ()
    if isinstance(qualification, dict) and "required_wasi_import_approval" in qualification:
        if qualification["required_wasi_import_approval"] is not True:
            raise ValueError("the signed WASI import approval requirement is invalid")
        require_runtime_approval = True
    if isinstance(qualification, dict) and "required_wasi_import_inspection" in qualification:
        if qualification["required_wasi_import_inspection"] is not True:
            raise ValueError("the signed WASI import inspection requirement is invalid")
        require_native_inspection = True
    require_runtime_approval = require_runtime_approval or require_native_inspection
    if "hosted_wasi_command_import_probe" not in report:
        if require_runtime_approval:
            raise ValueError("WASI import approval requires measured Hosted command imports")
        return
    probe = report["hosted_wasi_command_import_probe"]
    if type(probe) is not int or probe != 1:
        raise ValueError("the signed report has an invalid WASI command import probe")
    inventory = set(verify_wasi_command_imports(report.get("hosted_wasi_command_imports")))
    limit = verify_wasm_module_limits(report.get("hosted_wasm_module_limits"))["imports"]
    acceptance = report.get("acceptance")
    if not isinstance(acceptance, dict) or not isinstance(acceptance.get("retained_wasi", {}), dict):
        raise ValueError("the signed report lacks its WASI command observations")
    commands = {name: acceptance.get(name) for name in ("wasi_command", *PORTABLE_SCORE_INPUTS)
                if name in acceptance or name in report or name in checks}
    commands.update({f"retained ABI {abi}": result for abi, result in acceptance.get("retained_wasi", {}).items()})
    native = report.get("native")
    if require_runtime_approval and not {"linear_score", "float_score"} <= commands.keys():
        raise ValueError("WASI import approval requires the packaged scoring commands")
    for label, command in commands.items():
        receipt = command.get("import_validation") if isinstance(command, dict) else None
        if not isinstance(receipt, dict):
            raise ValueError(f"the signed {label} result lacks the measured WASI command imports")
        names = verify_wasi_command_imports(receipt.get("imports"), declarations=True)
        module = measured_digest(command, f"{label} module digest", "module_sha256")
        worker = measured_digest(command, f"{label} Hosted worker digest", "hosted", "worker_sha256")
        execution_policy = measured_digest(command, f"{label} execution policy digest", "hosted", "policy_sha256")
        inspection_policy = measured_digest(receipt, f"{label} import inspection policy digest", "policy_sha256")
        reply = sha256(qualification_bytes(names) + b"\n").hexdigest()
        if (len(names) > limit or not set(names) <= inventory
                or receipt.get("module_sha256") != module
                or receipt.get("worker_sha256") != worker or worker_sha256 not in (None, worker)
                or inspection_policy == execution_policy
                or receipt.get("reply_sha256") != reply or command.get("approved_imports_sha256", reply) != reply):
            raise ValueError(f"the signed {label} WASI import inspection differs from its approved module or worker")
        if "runtime_imports_sha256" in command and (runtime_approval is False or command["runtime_imports_sha256"] != reply):
            raise ValueError(f"the signed {label} WASI runtime import approval differs from its inspection or worker")
        executions = wasi_native_executions(command)
        for execution in executions:
            if ("runtime_imports_sha256" in execution and (
                    command.get("runtime_imports_sha256") != reply or execution["runtime_imports_sha256"] != reply)):
                raise ValueError(f"the signed {label} native WASI import approval differs from the measured digest")
            if require_native_inspection or "inspected_imports_sha256" in execution:
                hosted_kvm = execution is command.get("hosted_kvm")
                arch = "amd64" if hosted_kvm else execution.get("architecture")
                approved = native.get(arch) if isinstance(native, dict) and isinstance(arch, str) else None
                if (not isinstance(approved, dict) or approved.get("measures_wasi_import_digest") is not True
                        or execution.get("runtime_imports_sha256") != reply
                        or execution.get("inspected_imports_sha256") != reply):
                    raise ValueError(f"the signed {label} native WASI inspection differs from its approval")
                kernel = measured_digest(approved, f"approved {arch} WASI inspection kernel", "kernel_sha256")
                initrd = measured_digest(execution, f"signed {label} WASI inspection boot archive", "initrd_sha256")
                sample = command.get("packaged_sample")
                stock = (command.get("packaged_command") is True or "firmware" in execution
                         or (isinstance(sample, str) and sample in PORTABLE_SCORE_INPUTS
                             and (not hosted_kvm or report.get("hosted_native_wasi_sample") == 1)))
                if (execution.get("kernel_sha256") != kernel
                        or hosted_kvm and execution.get("bundle_sha256") != approved.get("manifest_sha256")
                        or stock and initrd != approved.get("initrd_sha256")):
                    raise ValueError(f"the signed {label} WASI inspection differs from its approved boot assets")
        if require_runtime_approval:
            direct = command.get("native", [])
            if (command.get("runtime_imports_sha256") != reply or len(direct) != 2 or "hosted_kvm" not in command
                    or not all(any(run.get("architecture") == arch for run in direct) for arch in ("rv64", "amd64"))
                    or any(execution.get("runtime_imports_sha256") != reply for execution in executions)):
                raise ValueError(f"the signed {label} lacks WASI import approval across the recorded runtimes")
        if label in PORTABLE_SCORE_INPUTS and label in report:
            if module != measured_digest(report, f"packaged {label} module digest", label, "module_sha256"):
                raise ValueError(f"the signed {label} import inspection differs from its approved sample")


def require_wasi_command_imports(report, required):
    native = report.get("native")
    if not isinstance(native, dict) or any(
        not isinstance(release, dict) or release.get("measures_wasi_command_imports") is not True
        for release in (native.get("rv64"), native.get("amd64"))
    ):
        raise ValueError("requiring WASI command imports needs a measured ABI query on both native architectures")
    published = verify_wasi_command_imports(report.get("hosted_wasi_command_imports"))
    if missing := sorted(set(required) - set(published)):
        raise ValueError(f"the approved release lacks required WASI command imports {', '.join(missing)}")
    return [name for name in published if name in required]


def confirm_native_abi_receipt(report, arch, accel, receipt):
    approved = report["native"][arch]
    boot = {"architecture": arch, "accelerator": accel, "kernel_sha256": approved["kernel_sha256"],
            "manifest_sha256": approved["manifest_sha256"], "sdk_manifest_sha256": approved["manifest_sha256"]}
    expected = boot | {"probe_sha256": approved["native_abi_probe_sha256"], "abi_version": report["core_abi_version"],
                       "abi_source_sha256": report["abi_source_sha256"],
                       "compatible_abi_versions": report.get("compatible_abi_versions"),
                       "goal_create_support": approved.get("goal_create_support")}
    if not isinstance(receipt, dict) or any(receipt.get(field) != value for field, value in expected.items()):
        raise ValueError(f"the {arch} {accel} ABI probe evidence differs from the paired release")
    if approved.get("measures_wasi_command_imports") is True:
        imports = verify_wasi_command_imports(report.get("hosted_wasi_command_imports"))
        if receipt.get("wasi_command_imports") != imports:
            raise ValueError(f"the {arch} {accel} WASI command imports differ from the Hosted release")
    if approved.get("measures_wasi_import_digest") is True:
        if receipt.get("wasi_import_digest_probe_sha256") != WASI_IMPORT_DIGEST_PROBE_SHA256:
            raise ValueError(f"the {arch} {accel} lacks the measured WASI import digest")
    if "native_read_grant_sha256" in approved:
        reader = receipt.get("read_grant")
        expected_reader = {"sha256": approved["native_read_grant_sha256"], "read_bytes": 18, "reply_bytes": 18}
        if not isinstance(reader, dict) or any(reader.get(field) != value for field, value in expected_reader.items()):
            raise ValueError(f"the {arch} {accel} file grant differs from the approved SDK and reply charges")
    if "publication_programs" in approved:
        publication = receipt.get("publication")
        expected_publication = boot | {"programs": approved["publication_programs"], "sdk_abi_version": report["core_abi_version"]}
        if (not isinstance(publication, dict)
                or any(publication.get(field) != value for field, value in expected_publication.items())):
            raise ValueError(f"the {arch} {accel} publication evidence differs from the paired release")


def confirm_signed_native_abi(report):
    acceptance = report.get("acceptance")
    profiles = acceptance.get("native_abi") if isinstance(acceptance, dict) else None
    qualification = report["qualification"]
    core_version = report.get("core_version")
    if not isinstance(core_version, str) or re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", core_version) is None:
        raise ValueError("the signed report has an invalid Core version")
    legacy = (tuple(map(int, core_version.split("."))) < NATIVE_ABI_ALL_PROFILES_SINCE
              and "required_abi_versions" not in qualification
              and "required_wasi_command_imports" not in qualification)
    required_profiles = NATIVE_ABI_PROFILES.keys()
    if (not isinstance(profiles, dict) or profiles.keys() != required_profiles
            and not (legacy and profiles.keys() == required_profiles - {"amd64_tcg"})):
        raise ValueError("the signed qualification lacks the three native ABI execution profiles")
    try:
        for profile, receipt in profiles.items():
            arch, accel = NATIVE_ABI_PROFILES[profile]
            confirm_native_abi_receipt(report, arch, accel, receipt)
        current = report["core_abi_version"]
        compatible = report.get("compatible_abi_versions")
        supported = [*validate_compatible_abi_versions([] if compatible is None else compatible, current), current]
    except (KeyError, TypeError) as error:
        raise ValueError("the signed report has malformed native ABI evidence") from error
    if "required_abi_versions" in qualification:
        required = qualification["required_abi_versions"]
        if (not isinstance(required, list) or not required
                or required != [version for version in supported if version in required]):
            raise ValueError("the signed qualification does not confirm its required native ABI versions")


def retained_worker_import_receipt(report, abi, arch):
    worker = report["retained_wasi_workers"][abi]
    if arch not in worker.get("import_approval_architectures", ()):
        return {}
    pin = measured_digest(report, f"retained {abi} WASI import approval",
                          "acceptance", "retained_wasi", abi, "runtime_imports_sha256")
    receipt = {"imports_sha256": pin}
    if (arch in worker.get("import_inspection_architectures", ())
            and report["native"][arch].get("measures_wasi_import_digest") is True):
        receipt["inspected_imports_sha256"] = pin
    return receipt


def confirm_retained_sdk_result(report, release, arch, accel, proof):
    candidate = report["native"][arch]
    sdk = release["native"][arch]
    read_grant = {"sha256": sdk["native_read_grant_sha256"]}
    if release["reader_expectation"] == "abi-version-refused":
        read_grant["abi_version_refused"] = True
    else:
        read_grant.update(read_bytes=18, reply_bytes=18)
    boot = {"architecture": arch, "accelerator": accel, "kernel_sha256": candidate["kernel_sha256"],
            "manifest_sha256": candidate["manifest_sha256"], "sdk_manifest_sha256": sdk["manifest_sha256"],
            "sdk_abi_version": release["abi_version"]}
    expected = boot | {"abi_version": report["core_abi_version"], "abi_source_sha256": report["abi_source_sha256"],
                       "sdk_abi_source_sha256": release["abi_source_sha256"], "read_grant": read_grant}
    if "publication_programs" in sdk:
        expected["publication"] = boot | {"programs": sdk["publication_programs"]}
    if workers := report.get("retained_wasi_workers"):
        abi = release["abi_version"]
        worker = workers[abi]
        refused = worker["expectation"] == "abi-version-refused"
        expected["wasi_worker"] = report["retained_wasi"][abi] | {
            "worker_sha256": worker["native"][arch], "exit_status": 3 if refused else 0,
            "read_bytes": worker["read_bytes"], "result_sha256": None if refused else RETAINED_WASI_RESULT_SHA256,
        } | retained_worker_import_receipt(report, abi, arch)
    if not isinstance(proof, dict) or any(proof.get(field) != value for field, value in expected.items()):
        raise ValueError(f"the retained {release['abi_version']} SDK differs from its approval on {arch} {accel}")


def confirm_signed_retained_sdks(report):
    field = "retained_native_sdk"
    acceptance = report["acceptance"]
    if "required_retained_worker_import_approvals" in report["qualification"] and (
            report["qualification"]["required_retained_worker_import_approvals"] is not True
            or "retained_wasi_workers" not in report):
        raise ValueError("the signed retained WASI worker import approval requirement is invalid")
    if (field not in report and field not in acceptance and field not in report["qualification"]["checks"]
            and "retained_wasi_workers" not in report):
        return
    approved = report.get(field)
    measured = acceptance.get(field)
    compatible = report.get("compatible_abi_versions") or ()
    if (not isinstance(approved, dict) or not approved or approved.keys() != set(compatible)
            or not isinstance(measured, dict) or measured.keys() != approved.keys()):
        raise ValueError("the signed report lacks the retained native SDK results")
    profiles = {f"{arch}-{accel}": (arch, accel) for arch, accel in NATIVE_ABI_PROFILES.values()}
    try:
        if "retained_wasi_workers" in report:
            workers = report["retained_wasi_workers"]
            if not isinstance(workers, dict) or workers.keys() != approved.keys():
                raise ValueError("the signed report lacks the retained WASI worker approvals")
            for abi, worker in workers.items():
                if (worker["expectation"] not in ("completed", "abi-version-refused")
                        or type(worker["read_bytes"]) is not int or worker["read_bytes"] < 0
                        or (worker["read_bytes"] == 0) != (worker["expectation"] == "abi-version-refused")):
                    raise ValueError(f"the retained {abi} WASI worker has an invalid expected outcome")
                approvals = worker.get("import_approval_architectures", [])
                inspections = worker.get("import_inspection_architectures", [])
                if (any(not isinstance(names, list) or any(arch not in ("amd64", "rv64") for arch in names)
                        or names != sorted(set(names)) for names in (approvals, inspections))
                        or not set(inspections) <= set(approvals) or approvals and worker["expectation"] != "completed"):
                    raise ValueError(f"the retained {abi} WASI worker has invalid import capabilities")
                for arch in ("rv64", "amd64"):
                    measured_digest(worker, f"retained {abi} {arch} WASI worker digest", "native", arch)
        for abi, release in approved.items():
            proofs = measured[abi]
            if (release["abi_version"] != abi or release["reader_expectation"] not in ("file-grant", "abi-version-refused")
                    or not isinstance(proofs, dict) or proofs.keys() != profiles.keys()):
                raise ValueError(f"the signed report lacks the retained {abi} SDK execution profiles")
            for profile, (arch, accel) in profiles.items():
                confirm_retained_sdk_result(report, release, arch, accel, proofs[profile])
    except (KeyError, TypeError) as error:
        raise ValueError("the signed report has malformed retained native SDK evidence") from error


def confirm_retained_wasi_results(report, results):
    approved = report["retained_wasi"]
    if (not isinstance(approved, dict) or not approved
            or approved.keys() != report.get("retained_native_sdk", {}).keys()):
        raise ValueError("the signed report lacks the retained WASI sample measurements")
    worker = measured_digest(report, "retained WASI worker digest", "retained_wasi_worker_sha256")
    if not isinstance(results, dict) or results.keys() != approved.keys():
        raise ValueError("the signed report lacks the retained WASI results")
    for abi, sample in approved.items():
        for name in ("module", "input"):
            measured_digest(sample, f"retained {abi} WASI {name} digest", f"{name}_sha256")
        proof = results[abi]
        expected = sample | {"arguments": [], "wasi_status": 0, "stdout_bytes": 4,
                             "result_sha256": RETAINED_WASI_RESULT_SHA256}
        if (not isinstance(proof, dict) or type(proof.get("wasi_status")) is not int
                or any(proof.get(field) != value for field, value in expected.items())
                or "packaged_sample" in proof):
            raise ValueError(f"the retained {abi} WASI result differs from the approved original sample")
        native = proof.get("native")
        if not isinstance(native, list) or len(native) != 2:
            raise ValueError(f"the retained {abi} WASI result requires two native runs")
        for run, (arch, accel) in zip(native, (("rv64", "tcg"), ("amd64", "kvm")), strict=True):
            measured = {"architecture": arch, "accelerator": accel, "kernel_sha256": report["native"][arch]["kernel_sha256"],
                        "result_sha256": RETAINED_WASI_RESULT_SHA256}
            if not isinstance(run, dict) or any(run.get(field) != value for field, value in measured.items()):
                raise ValueError(f"the retained {abi} WASI result differs from the approved {arch} kernel")
        hosted = proof.get("hosted")
        if not isinstance(hosted, dict) or hosted.get("worker_sha256") != worker:
            raise ValueError(f"the retained {abi} WASI result differs from the approved Hosted Wasm worker")
        machine = proof.get("hosted_kvm")
        amd64 = report["native"]["amd64"]
        measured = {"kernel_sha256": amd64["kernel_sha256"], "bundle_sha256": amd64["manifest_sha256"],
                    "launcher_manifest_sha256": report["launcher_manifest_sha256"], "wasi_status": 0,
                    "output_sha256": RETAINED_WASI_RESULT_SHA256}
        if not isinstance(machine, dict) or any(machine.get(field) != value for field, value in measured.items()):
            raise ValueError(f"the retained {abi} WASI result differs from the approved Hosted KVM deployment")


def confirm_native_device_profile(release, sample, arch, accel):
    boot = release["native"][arch]
    expected = {
        "architecture": arch, "accelerator": accel, "block_transport": BLOCK_TRANSPORT[arch],
        "clock": "host_monotonic_ns", "block_cache": "writeback",
        "bundle_sha256": boot["manifest_sha256"], "revision": release["revision"],
        "core_version": release["core_version"], "abi_version": release["core_abi_version"],
        "abi_source_sha256": release["abi_source_sha256"], "kernel_sha256": boot["kernel_sha256"],
        "initrd_sha256": boot["initrd_sha256"],
    }
    schema = sample.get("schema")
    if (any(sample.get(field) != value for field, value in expected.items())
            or type(schema) is not int or schema not in (1, 2, 3)
            or not isinstance(sample.get("qemu_version"), str) or not sample["qemu_version"]):
        raise ValueError(f"the {arch}-{accel} journal measurement differs from the approved deployment")
    if schema >= 2:
        measured_digest(sample, f"QEMU executable digest for {arch}-{accel} journal measurement", "qemu_sha256")
    if schema == 3:
        filesystem = sample.get("storage_filesystem")
        if not isinstance(filesystem, str) or STORAGE_FILESYSTEM.fullmatch(filesystem) is None:
            raise ValueError(f"the {arch}-{accel} journal measurement has an invalid storage filesystem")
    confirm_journal_metrics(sample)
    if "checkpoint_flush_timeout" in sample:
        require_journal_retirement_support(sample["core_version"], "checkpoint")
        confirm_checkpoint_flush_timeout(sample["checkpoint_flush_timeout"])
    if "publication_flush_timeout" in sample:
        require_journal_retirement_support(sample["core_version"], "publication")
        confirm_publication_flush_timeout(sample["publication_flush_timeout"])


def require_journal_retirement_support(core_version, activity):
    if tuple(map(int, core_version.split("."))) < NATIVE_JOURNAL_RETIREMENT_SINCE:
        raise ValueError(f"{activity} flush timeout recovery requires Core 0.10.331 or later")


def require_journal_filesystem(profile, filesystem, approved):
    if filesystem is None:
        raise ValueError(f"the {profile} journal measurement lacks a storage filesystem")
    if filesystem not in approved:
        raise ValueError(f"the {profile} journal uses {filesystem}, outside the approved filesystems {', '.join(approved)}")
    return filesystem


def require_native_journal_filesystems(samples, approved):
    verified = set()
    for sample in samples:
        profile = f"{sample['architecture']}-{sample['accelerator']}"
        filesystem = sample.get("storage_filesystem") if sample["schema"] == 3 else None
        verified.add(require_journal_filesystem(profile, filesystem, approved))
    return sorted(verified)


def require_native_journal_retirement(samples):
    for sample in samples:
        if "checkpoint_flush_timeout" not in sample:
            profile = f"{sample['architecture']}-{sample['accelerator']}"
            raise ValueError(f"the {profile} journal measurement lacks checkpoint flush timeout recovery")


def require_native_publication_retirement(samples):
    receipts = set()
    for sample in samples:
        if "publication_flush_timeout" not in sample:
            profile = f"{sample['architecture']}-{sample['accelerator']}"
            raise ValueError(f"the {profile} journal measurement lacks publication flush timeout recovery")
        observation = sample["publication_flush_timeout"]
        receipts.add((observation["reviewed_batch_sha256"], observation["recovered_publication"]["checksum"]))
    if len(receipts) != 1:
        raise ValueError("the QEMU profiles disagree on the recovered publication receipt")
    return receipts.pop()


def confirm_signed_native_device_io(report):
    samples = report.get("native_device_io")
    required = NATIVE_DEVICE_PROFILES
    if not isinstance(samples, list) or len(samples) != len(required):
        raise ValueError("the signed report lacks the three native journal measurements")
    try:
        profiles = {(entry["architecture"], entry["accelerator"]): entry for entry in samples}
    except (KeyError, TypeError) as error:
        raise ValueError("the signed report has malformed native journal profiles") from error
    if profiles.keys() != required:
        raise ValueError("the signed report lacks the three native journal profiles")
    acceptance = report.get("acceptance")
    snapshots = acceptance.get("native_snapshots") if isinstance(acceptance, dict) else None
    try:
        for (arch, accel), sample in profiles.items():
            confirm_native_device_profile(report, sample, arch, accel)
            profile = f"{arch}-{accel}"
            if (sample["schema"] >= 2 and isinstance(snapshots, dict) and profile in snapshots
                    and sample["qemu_sha256"] != qualified_qemu_digest(report, profile)):
                raise ValueError(f"the {profile} journal measurement and snapshot used different QEMU executables")
    except (KeyError, TypeError) as error:
        raise ValueError("the signed report has malformed native journal identities") from error
    approved = qualification_bytes(report.get("native_device_equivalence"))
    if approved != qualification_bytes(compare_native_device_io(samples)):
        raise ValueError("the signed native journal summary differs from its profile measurements")
    qualification = report.get("qualification", {})
    if "required_native_journal_filesystems" in qualification:
        filesystems = qualification["required_native_journal_filesystems"]
        if (not isinstance(filesystems, list) or not filesystems
                or any(not isinstance(value, str) or STORAGE_FILESYSTEM.fullmatch(value) is None for value in filesystems)
                or filesystems != sorted(set(filesystems))):
            raise ValueError("the signed qualification has invalid native journal filesystem requirements")
        require_native_journal_filesystems(samples, filesystems)
    if "required_native_journal_retirement" in qualification:
        if qualification["required_native_journal_retirement"] is not True:
            raise ValueError("the signed qualification has an invalid native journal retirement requirement")
        require_native_journal_retirement(samples)
    if "required_native_publication_retirement" in qualification:
        if qualification["required_native_publication_retirement"] is not True:
            raise ValueError("the signed qualification has an invalid native publication retirement requirement")
        require_native_publication_retirement(samples)


def compare_native_device_io(samples):
    def commit_work(sample):
        phases = {
            "compact_commit": sample["publication"]["compact"]["commit"],
            "extended_commit": sample["publication"]["extended"]["commit"],
            "checkpoint_pause": sample["checkpoint"]["pause"],
            "checkpoint_resume": sample["checkpoint"]["resume"],
            "checkpoint_cancel": sample["cancelled_checkpoint"]["cancel"],
        }
        return {name: {key: metrics[key] for key in ("wr_bytes", "wr_operations", "flush_operations")}
                for name, metrics in phases.items()}

    expected = commit_work(samples[0])
    if any(commit_work(sample) != expected for sample in samples[1:]):
        raise ValueError("the QEMU profiles disagreed on journal write and flush counts")
    if any("publication_flush_timeout" in sample for sample in samples):
        require_native_publication_retirement(samples)
    return expected


def require_persisted(metrics, activity):
    if (metrics["wr_operations"] < 1 or metrics["flush_operations"] < 1
            or metrics["wr_bytes"] < SECTOR_BYTES or metrics["wr_bytes"] % SECTOR_BYTES):
        raise ValueError(f"{activity} did not confirm aligned journal writes and a flush")


def require_passive(metrics, activity):
    if metrics["wr_operations"] or metrics["wr_bytes"] or metrics["flush_operations"]:
        raise ValueError(f"{activity} changed the journal or requested a flush")


def require_counters(metrics, activity, *, elapsed=True):
    if (not isinstance(metrics, dict) or any(type(metrics.get(key)) is not int or metrics[key] < 0 for key in COUNTERS)
            or elapsed and (type(metrics.get("host_elapsed_ns")) is not int or metrics["host_elapsed_ns"] <= 0)):
        raise ValueError(f"{activity} has invalid native journal counters")


def confirm_journal_metrics(sample):
    try:
        checkpoint = sample["checkpoint"]
        cancelled = sample["cancelled_checkpoint"]
        for kind in ("compact", "extended"):
            publication = sample["publication"][kind]
            for phase in ("stage_review", "readonly_boot_io", "lookup"):
                activity = f"{kind} publication {phase}"
                require_counters(publication[phase], activity, elapsed=phase != "readonly_boot_io")
                require_passive(publication[phase], activity)
            recovery = publication["readonly_boot_io"]
            if not recovery["rd_operations"] or recovery["rd_bytes"] < SECTOR_BYTES:
                raise ValueError(f"the {kind} recovery did not read the journal")
            require_counters(publication["commit"], f"{kind} publication commit")
            require_persisted(publication["commit"], f"{kind} publication commit")
            require_journal_digest(publication)
        for phase in ("pause", "resume"):
            require_counters(checkpoint[phase], f"checkpoint {phase}")
            require_persisted(checkpoint[phase], f"checkpoint {phase}")
        require_counters(checkpoint["replay"], "checkpoint replay")
        require_passive(checkpoint["replay"], "checkpoint replay")
        require_counters(cancelled["cancel"], "checkpoint cancellation")
        require_persisted(cancelled["cancel"], "checkpoint cancellation")
        require_journal_digest(checkpoint)
        require_journal_digest(cancelled)
    except (KeyError, TypeError) as error:
        raise ValueError("the native journal measurement lacks required observations") from error


def require_journal_digest(observation):
    pin = observation.get("journal_sha256")
    if not isinstance(pin, str) or re.fullmatch(r"[0-9a-f]{64}", pin) is None:
        raise ValueError("the native journal measurement lacks a journal digest")


def confirm_checkpoint_flush_timeout(observation):
    try:
        timeout, late, recovered = (observation[phase] for phase in ("timeout", "late_flush", "read_only_recovery"))
        for phase, metrics in (("checkpoint flush timeout", timeout), ("late checkpoint flush", late),
                               ("read-only checkpoint recovery", recovered)):
            require_counters(metrics, phase)
        if (timeout["wr_bytes"], timeout["wr_operations"], timeout["flush_operations"]) != (SECTOR_BYTES, 1, 0):
            raise ValueError("the checkpoint timeout did not leave one write and an unfinished flush")
        if (late["wr_bytes"], late["wr_operations"], late["flush_operations"]) != (0, 0, 1):
            raise ValueError("the late checkpoint completion did not finish one flush")
        require_passive(recovered, "read-only checkpoint recovery")
        attempt = observation["attempt"]
        terminal = observation["recovered_checkpoint"]
        if (type(observation["live_generation"]) is not int or observation["live_generation"] != 1
                or type(attempt["generation"]) is not int or attempt["generation"] != 2
                or attempt["cause"] != "flush-timeout"
                or type(terminal["generation"]) is not int or terminal["generation"] != 2
                or terminal["state"] != "confirmed" or terminal["phase"] != "cancelled"
                or terminal["checksum"] != attempt["checksum"]
                or re.fullmatch(r"[0-9a-f]{8}", terminal["checksum"]) is None):
            raise ValueError("the late checkpoint recovery differs from the unconfirmed receipt")
        measured_digest(terminal, "original checkpoint digest", "source_sha256")
        require_journal_digest(observation)
    except (AttributeError, KeyError, TypeError) as error:
        raise ValueError("the native journal measurement has malformed checkpoint timeout recovery") from error


def confirm_publication_flush_timeout(observation):
    try:
        timeout, late, recovered = (observation[phase] for phase in ("timeout", "late_flush", "read_only_recovery"))
        for phase, metrics in (("publication flush timeout", timeout), ("late publication flush", late),
                               ("read-only publication recovery", recovered)):
            require_counters(metrics, phase)
        if (timeout["wr_bytes"], timeout["wr_operations"], timeout["flush_operations"]) != (4 * SECTOR_BYTES, 4, 0):
            raise ValueError("the publication timeout did not leave the compact journal writes awaiting one flush")
        if (late["wr_bytes"], late["wr_operations"], late["flush_operations"]) != (0, 0, 1):
            raise ValueError("the late publication completion did not finish one flush")
        require_passive(recovered, "read-only publication recovery")
        attempt = observation["attempt"]
        publication = observation["recovered_publication"]
        if (type(observation["live_generation"]) is not int or observation["live_generation"] != 1
                or type(attempt["generation"]) is not int or attempt["generation"] != 2
                or attempt["cause"] != "flush-timeout"
                or type(publication["generation"]) is not int or publication["generation"] != 2
                or type(publication["files"]) is not int or publication["files"] != 2
                or publication["checksum"] != attempt["checksum"]
                or re.fullmatch(r"[0-9a-f]{8}", publication["checksum"]) is None):
            raise ValueError("the recovered publication differs from the unconfirmed receipt")
        reviewed_batch = measured_digest(observation, "reviewed publication batch digest", "reviewed_batch_sha256")
        if publication["batch_sha256"] != reviewed_batch:
            raise ValueError("the recovered publication differs from the reviewed batch")
        require_journal_digest(observation)
    except (AttributeError, KeyError, TypeError) as error:
        raise ValueError("the native journal measurement has malformed publication timeout recovery") from error


def confirm_stock_wasi_command(bundle, report):
    acceptance = report.get("acceptance")
    proof = acceptance.get("wasi_command") if isinstance(acceptance, dict) else None
    if not isinstance(proof, dict) or "packaged_command" not in proof:
        return
    command = bundle.identity.get("approved_wasi_command", {})
    imports = command.get("imports_sha256")
    inputs = command.get("input", {})
    input_format = inputs.get("format")
    if (proof["packaged_command"] is not True or imports is None
            or proof.get("module_sha256") != command["sha256"]
            or proof.get("input_sha256") != inputs.get("sha256")
            or proof.get("input_format") != input_format
            or input_format is not None and proof.get("input_bytes") != inputs.get("bytes")
            or proof.get("approved_imports_sha256") != imports
            or proof.get("runtime_imports_sha256") != imports):
        raise ValueError(f"the signed WASI command differs from the {bundle.arch} packaged approval")
    direct = proof.get("native", [])
    if not isinstance(direct, list) or any(not isinstance(run, dict) for run in direct):
        raise ValueError("the signed WASI command lacks its direct native runs")
    runs = [run for run in direct if run.get("architecture") == bundle.arch]
    if len(runs) != 1:
        raise ValueError(f"the signed WASI command lacks the {bundle.arch} stock archive run")
    if bundle.arch == "rv64" and "rv64_uboot" in proof:
        uboot = proof["rv64_uboot"]
        firmware = uboot.get("firmware") if isinstance(uboot, dict) else None
        volume = bundle.identity.get("uboot_media")
        if (not isinstance(firmware, dict) or volume is None or firmware.get("medium") != "uboot-extlinux"
                or firmware.get("image_sha256") != volume["sha256"]
                or firmware.get("kernel_image_sha256") != volume["kernel_image_sha256"]):
            raise ValueError("the signed WASI command differs from the stock U-Boot volume")
        runs.append(uboot)
    if bundle.arch == "rv64" and "rv64_unleashed_sd" in proof:
        sd = proof["rv64_unleashed_sd"]
        firmware = unleashed_sd_firmware(bundle.identity)
        expected = {"architecture": "rv64", "accelerator": "tcg", "board": "sifive_u", "egress_policy": "offline",
                    "firmware": firmware, "input_format": "newc", "input_sha256": inputs.get("sha256"),
                    "input_bytes": inputs.get("bytes")}
        if (input_format != "newc" or firmware is None or not isinstance(sd, dict)
                or any(sd.get(field) != value for field, value in expected.items())
                or type(sd.get("guest_cpu_ns")) is not int or sd["guest_cpu_ns"] <= 0):
            raise ValueError("the signed WASI file archive differs from the stock Unleashed SD boot")
        runs.append(sd)
    if bundle.arch == "amd64":
        if "amd64_firecracker" in proof:
            if bundle.identity.get("firecracker_pvh") is not True:
                raise ValueError("the signed WASI command requires a release with Firecracker PVH support")
            runs.append(proof["amd64_firecracker"])
        kvm = proof.get("hosted_kvm")
        uefi = proof.get("amd64_uefi_media")
        if (not isinstance(kvm, dict) or kvm.get("bundle_sha256") != bundle.identity["manifest_sha256"]
                or not isinstance(uefi, dict) or uefi.keys() != {"optical", "usb"}):
            raise ValueError("the signed WASI command lacks the approved Hosted KVM and UEFI runs")
        image = bundle.identity.get("boot_media")
        for medium, run in uefi.items():
            firmware = run.get("firmware") if isinstance(run, dict) else None
            if (not isinstance(firmware, dict) or image is None or firmware.get("medium") != medium
                    or firmware.get("image_sha256") != image["sha256"]):
                raise ValueError(f"the signed WASI command differs from the stock {medium} UEFI image")
        runs.extend([kvm, *uefi.values()])
    if any(not isinstance(run, dict) or run.get("kernel_sha256") != bundle.kernel_sha256
           or run.get("initrd_sha256") != bundle.initrd_sha256 or run.get("runtime_imports_sha256") != imports
           or run.get("result_sha256", run.get("output_sha256")) != proof.get("result_sha256") for run in runs):
        raise ValueError(f"the signed WASI command differs from the {bundle.arch} stock archive or reply")


def verify_native_qualification(bundle, report):
    release = bundle.identity
    expected = {"revision": release["revision"], "core_version": release["version"],
                "core_abi_version": release.get("abi_version"), "abi_source_sha256": release.get("abi_source_sha256"),
                "compatible_abi_versions": release.get("compatible_abi_versions"),
                "cargo_lock_sha256": release.get("cargo_lock_sha256")}
    pins = {"manifest_sha256": release["manifest_sha256"], "kernel_sha256": bundle.kernel_sha256,
            "initrd_sha256": bundle.initrd_sha256}
    if "publisher_key_sha256" in release:
        pins["publisher_key_sha256"] = release["publisher_key_sha256"]
    if release.get("native_abi_probe", {}).get("measures_wasi_command_imports") is True:
        pins["measures_wasi_command_imports"] = True
    pins["measures_wasi_import_digest"] = release.get("native_abi_probe", {}).get("measures_wasi_import_digest")
    pins["native_model_checkpoint_ceiling"] = release.get("native_model_checkpoint_ceiling")
    if requires_confidential_boot_wasi(report):
        pins["confidential_boot_input"] = release.get("confidential_boot_input")
    native = report.get("native")
    candidate = native.get(bundle.arch) if isinstance(native, dict) else None
    if (any(report.get(field) != value for field, value in expected.items())
            or not isinstance(candidate, dict) or any(candidate.get(field) != value for field, value in pins.items())):
        raise ValueError("the signed qualification differs from the approved native release")
    confirm_stock_wasi_command(bundle, report)
    confirm_confidential_wasi_boot(bundle, report)
    return qualification_digest(report)


def report_value(report, *fields):
    value = report
    for field in fields:
        value = value.get(field) if isinstance(value, dict) else None
    return value


def measured_digest(report, description, *fields):
    pin = report_value(report, *fields)
    if not isinstance(pin, str) or re.fullmatch(r"[0-9a-f]{64}", pin) is None:
        raise ValueError(f"the signed qualification lacks a {description}")
    return pin


def confirm_native_wasi_reuse(report):
    field = "native_wasi_reuse"
    evidence = report_value(report, "acceptance", field)
    declared = field in (report_value(report, "qualification", "checks") or ())
    if evidence is None and not declared:
        return
    name = report_value(evidence, "sample")
    profiles = report_value(evidence, "profiles")
    if (not declared or name not in ("network_score", "wasi_command")
            or not isinstance(profiles, dict) or profiles.keys() != NATIVE_ABI_PROFILES.keys()):
        raise ValueError("the signed report lacks the native WASI goal reuse profiles")
    workload = report_value(report, "acceptance", name)
    if (not isinstance(workload, dict) or workload.get("wasi_status") != 0
            or name == "wasi_command" and workload.get("packaged_command") is not True):
        raise ValueError("the native WASI goal reuse workload differs from its approval")
    result = measured_digest(workload, "WASI reuse reply digest", "result_sha256")
    imports = measured_digest(workload, "WASI reuse imports digest", "runtime_imports_sha256")
    direct = workload.get("native")
    if not isinstance(direct, list) or not all(
        isinstance(run, dict) and run.get("architecture") in ("rv64", "amd64") for run in direct
    ):
        raise ValueError("the native WASI goal reuse workload lacks its direct boot measurements")
    runs = {run.get("architecture"): run for run in direct}
    if runs.keys() != {"rv64", "amd64"} or len(direct) != len(runs):
        raise ValueError("the native WASI goal reuse workload lacks both native architectures")
    reads = set()
    for label, (arch, accel) in NATIVE_ABI_PROFILES.items():
        profile = profiles[label]
        native = report_value(report, "native", arch)
        expected = {field: measured_digest(native, f"{arch} {field}", field)
                    for field in ("manifest_sha256", "kernel_sha256", "initrd_sha256")}
        expected.update(architecture=arch, accelerator=accel, rounds=NATIVE_WASI_REUSE_ROUNDS,
                        distinct_children=NATIVE_WASI_REUSE_ROUNDS, result_sha256=result, imports_sha256=imports)
        if not isinstance(profile, dict) or any(profile.get(key) != value for key, value in expected.items()):
            raise ValueError(f"the {label} WASI goal reuse receipt differs from the approved release or result")
        for metric in ("wall_ns", "guest_cpu_ns_min", "guest_cpu_ns_max", "read_bytes_per_goal"):
            if type(profile.get(metric)) is not int or profile[metric] <= 0:
                raise ValueError(f"the {label} WASI goal reuse receipt has invalid measurements")
        if profile["guest_cpu_ns_max"] < profile["guest_cpu_ns_min"]:
            raise ValueError(f"the {label} WASI goal reuse CPU range is invalid")
        qemu = measured_digest(profile, f"{label} QEMU executable digest", "qemu_sha256")
        run = runs[arch]
        if (run.get("qemu_sha256") not in (None, qemu) or run.get("opensbi_sha256") != profile.get("opensbi_sha256")
                or report_value(run, "qemu_cpu", "rv64_vector_bits") != profile.get("rv64_vector_bits")):
            raise ValueError(f"the {label} WASI goal reuse boot differs from its approved runtime")
        reads.add(profile["read_bytes_per_goal"])
    if len(reads) != 1:
        raise ValueError("native WASI goal reuse did not charge the same reads on every profile")


def qualified_unleashed_qemu_digest(report, bundle, *, require_reproducible=False):
    sample = report_value(report, "acceptance", "simd_score")
    observed = report_value(sample, "rv64_unleashed_sd")
    if observed is None:
        raise ValueError("the signed qualification lacks the HiFive Unleashed SD boot")
    release = bundle.identity
    firmware = unleashed_sd_firmware(release)
    model = release.get("simd_score", {})
    expected = {"architecture": "rv64", "accelerator": "tcg", "board": "sifive_u", "firmware": firmware,
                "egress_policy": "offline", "kernel_sha256": bundle.kernel_sha256, "initrd_sha256": bundle.initrd_sha256,
                "result_sha256": RETAINED_WASI_RESULT_SHA256}
    if (firmware is None or not model or not isinstance(observed, dict)
            or (require_reproducible and release["unleashed_sd"]["rebuild_verified"] is not True)
            or any(observed.get(key) != value for key, value in expected.items())
            or sample.get("packaged_sample") != "simd_score" or sample.get("module_sha256") != model.get("sha256")
            or sample.get("input_sha256") != model.get("input", {}).get("sha256")
            or sample.get("result_sha256") != RETAINED_WASI_RESULT_SHA256
            or type(observed.get("guest_cpu_ns")) is not int or observed["guest_cpu_ns"] <= 0):
        raise ValueError("the signed Unleashed SD boot differs from the packaged WASI workload or firmware")
    imports = sample.get("runtime_imports_sha256")
    probe = release.get("native_abi_probe", {})
    if (observed.get("runtime_imports_sha256") != imports
            or imports is not None and probe.get("measures_wasi_import_digest") is True
            and observed.get("inspected_imports_sha256") != imports):
        raise ValueError("the signed Unleashed SD boot differs from the WASI import approval")
    qemu = measured_digest(observed, "QEMU executable digest for the Unleashed SD boot", "qemu_sha256")
    archive = report_value(report, "acceptance", "wasi_command", "rv64_unleashed_sd")
    if archive is not None:
        if (report_value(report, "acceptance", "wasi_command", "packaged_command") is not True
                or report_value(archive, "qemu_sha256") != qemu):
            raise ValueError("the signed WASI file archive uses a different Unleashed SD launch")
        confirm_stock_wasi_command(bundle, report)
    return qemu


def qualified_snapshot_digest(report, profile, artifact, *fields):
    return measured_digest(report, f"{artifact} digest for {profile}",
                           "acceptance", "native_snapshots", profile, "snapshot", *fields)


def verify_snapshot_qboot_receipts(snapshots, expected):
    snapshots = snapshots if isinstance(snapshots, dict) else {}
    profiles = {name for name in snapshots if name.endswith("-microvm")}
    if not profiles and expected is None:
        return
    required = {f"amd64-{accel}-microvm" for accel in ("tcg", "kvm") if f"amd64-{accel}" in snapshots}
    if (not isinstance(expected, str) or re.fullmatch(r"[0-9a-f]{64}", expected) is None
            or not required or profiles != required):
        raise ValueError("the deployment lacks the required microvm profiles and qboot pin")
    for profile in sorted(profiles):
        saved = report_value(snapshots, profile, "snapshot")
        restored = report_value(snapshots, profile, "restored")
        if (not isinstance(saved, dict) or saved.get("version") != 6 or saved.get("arch") != "amd64"
                or saved.get("accel") != profile.split("-")[1] or saved.get("board") != "microvm"
                or saved.get("qboot_sha256") != expected or not isinstance(restored, dict)
                or restored.get("offline_goal_recovered") is not True
                or any(restored.get(field) != saved.get(field) for field in
                       ("arch", "accel", "board", "qboot_sha256", "release", "manifest_sha256", "archive_sha256",
                        "tree_journal"))):
            raise ValueError(f"the {profile} snapshot differs from its approved qboot boot or restore")


def qualified_qemu_digest(report, profile):
    if profile == "hosted-kvm":
        return measured_digest(report, "QEMU executable digest for hosted-kvm",
                               "acceptance", "linear_score", "hosted_kvm", "qemu_sha256")
    return qualified_snapshot_digest(report, profile, "QEMU executable", "runtime", "qemu_sha256")


def qualified_qemu_cpu(report, profile, arch):
    measurement = report_value(report, "acceptance", "native_snapshots", profile, "snapshot", "runtime", "qemu_cpu")
    return approved_qemu_cpu(measurement, arch)


def confirm_rv64_vector_receipts(report):
    if "rv64_vector_bits" not in report:
        return
    width = report["rv64_vector_bits"]
    if type(width) is not int or width not in RV64_VECTOR_WIDTHS:
        raise ValueError("the deployment has an invalid RV64 vector width")
    runs = report_value(report, "acceptance", "simd_score", "native")
    if not isinstance(runs, list):
        raise ValueError("the deployment lacks RV64 SIMD scoring receipts")
    direct = [run for run in runs if isinstance(run, dict) and run.get("architecture") == "rv64"]
    if len(direct) != 1:
        raise ValueError("the deployment lacks a direct RV64 SIMD scoring run")
    profiles = {"rv64-tcg": direct[0]}
    uboot = report_value(report, "acceptance", "simd_score", "rv64_uboot")
    if uboot is not None or report_value(report, "acceptance", "native_snapshots", "rv64-tcg-uboot") is not None:
        profiles["rv64-tcg-uboot"] = uboot
    for profile, run in profiles.items():
        cpu = qualified_qemu_cpu(report, profile, "rv64")
        restored = report_value(report, "acceptance", "native_snapshots", profile, "restored", "qemu_cpu")
        if cpu.get("rv64_vector_bits") != width or report_value(run, "qemu_cpu") != cpu or restored != cpu:
            raise ValueError(f"the {profile} SIMD run and Virtual snapshot used different RV64 vector CPUs")


def archive_approval(archives, label):
    approval = archives.get(label) if isinstance(archives, dict) else None
    if not isinstance(approval, dict):
        raise ValueError(f"the signed {label} archive requires a recorded digest")
    pin, size = approval.get("sha256"), approval.get("bytes")
    if (set(approval) != {"sha256", "bytes"} or not isinstance(pin, str) or re.fullmatch(r"[0-9a-f]{64}", pin) is None
            or type(size) is not int or not 0 < size <= MAX_RELEASE_ARCHIVE_BYTES):
        raise ValueError(f"the signed {label} archive measurement is invalid")
    return approval


def stage_qualified_archive(source, destination, report, labels):
    if source.is_dir():
        raise ValueError("a signed archive measurement requires a compressed release archive")
    archives = report.get("release_archives")
    if not isinstance(archives, dict):
        raise ValueError("the signed report lacks release archive measurements")
    approved = {label: archive_approval(archives, label) for label in labels if label in archives}
    if not approved:
        raise ValueError("the signed report lacks the requested release archive measurement")
    private = snapshot(source, destination, None, maximum=MAX_RELEASE_ARCHIVE_BYTES)
    measured = {"sha256": private.digest, "bytes": private.path.stat().st_size}
    matched = [label for label, approval in approved.items() if measured == approval]
    if len(matched) != 1:
        raise ValueError("the release archive differs from the signed measurement")
    return private.path, matched[0], measured
