"""Build a versioned Hosted Linux bundle from a clean Core checkout."""

import argparse
from contextlib import ExitStack, closing, contextmanager
from fcntl import LOCK_EX, LOCK_NB, flock
from hashlib import file_digest, sha256
import json
import os
from collections.abc import Iterator
from pathlib import Path
import platform
import re
import sqlite3
import stat
from shutil import copyfile, copytree
from subprocess import DEVNULL, TimeoutExpired, check_output, run
import sys
from tempfile import TemporaryDirectory
import tomllib

from native_release import (
    ROOT, compatible_abi_versions, package_version, portable_module, release_signer, source_revision, write_score_input,
)
from bundle_archive import package_archive, unpack_release_archive
from boot_images import digest_argument
from firecracker_native import MAX_FIRECRACKER_BYTES
from release_archive import publish_bundle
from release_qualification import (
    MAX_QUALIFICATION_BYTES, confirm_hosted_workspace_review,
    confirm_wasi_command_import_receipts,
    decode_signed_qualification, measured_digest, qualification_digest,
    qualified_qemu_digest, qualified_snapshot_digest, read_signed_qualification, stage_qualified_archive,
    verify_native_qualification, verify_wasi_command_import_observation,
)
from release_withdrawals import add_withdrawal_options, load_withdrawals
from boot_bundle import (
    APPROVED_WASI_COMMAND, PORTABLE_MAX_FUEL, PORTABLE_MODULE_BYTES, PORTABLE_SCORE_INPUTS,
    PORTABLE_STDIN_BYTES, RELEASE_SIGNATURE, boot_bundle, confirm_hosted_outcome_retry,
    load_publisher_key, portable_fuel_limit, portable_launch_limits, portable_module_limit, portable_stdin_limit,
    read_approved_command, read_limited, native_bundle_directory, resolve_wasi_import_approval,
    validate_compatible_abi_versions, verify_release_files,
    verify_wasi_command_imports, verify_wasm_launch_limits, verify_wasm_module_limits,
)
from machine_artifact import TREE_FILE_MAX_BYTES
from machine_goal import WASI_COMMAND_GOAL, wasi_command_steps
from machine_record import sync_directory
from qemu_artifacts import native_abi_sha256, native_network_cases_sha256, native_policy_cases, policy_cases_sha256
from ssh_signatures import MAX_SIGNATURE_BYTES, sign as sign_ssh, verify as verify_ssh


TARGET = "x86_64-unknown-linux-gnu"
HOSTED_SIGNATURE_NAMESPACE = "hosted-release-v1@clavenar.com"
HOSTED_SIGNER = "clavenar-hosted-release"
HOSTED_MAX_FILE_BYTES = 32 * 1024 * 1024
BROKER_FILES = (
    "hosted/broker_effect.py",
    "platforms/qemu-riscv64-virt/bridge_protocol.py",
    "platforms/qemu-riscv64-virt/host_json.py",
    "platforms/qemu-riscv64-virt/mcp_backend.py",
    "platforms/qemu-riscv64-virt/ollama_backend.py",
)
LAUNCHER_DIRECTORY = "platforms/qemu-riscv64-virt"
LAUNCHER_MANIFEST = f"{LAUNCHER_DIRECTORY}/LAUNCHER-SHA256SUMS"
# Keep the package checks aligned with clavenard's launcher reader.
MAX_LAUNCHER_FILES = 32
MAX_LAUNCHER_FILE_BYTES = 128 * 1024
MAX_LAUNCHER_BYTES = 1024 * 1024
LEGACY_LAUNCHER_BYTES = 640 * 1024
NATIVE_BRIDGE_FILES = tuple(f"platforms/qemu-riscv64-virt/{name}.py" for name in (
    "boot_bundle", "boot_images", "bundle_archive", "firecracker_native", "host_bridge", "machine_account",
    "machine_artifact", "machine_checkpoint", "machine_goal", "machine_lease", "machine_record",
    "machine_resources", "machine_checkpoint_backup", "machine_snapshot", "machine_tree_backup", "native_tap",
    "qemu_artifacts", "qemu_monitor", "qemu_native", "qemu_shell",
    "release_qualification", "release_withdrawals", "replay_backend", "ssh_signatures", "uboot_media", "uefi_media",
    "unleashed_sd",
))
PORTABLE_ASSETS = {
    **{model: f"{model}_module_sha256" for model in PORTABLE_SCORE_INPUTS},
    "stream": "portable_stream_sha256",
    "text_rank": "portable_classifier_sha256",
    "text_bytes": "portable_file_counter_sha256",
    "text_words": "portable_word_counter_sha256",
}
BINARIES = {
    "clavenard": [],
    "clavenar-wasm-worker": ["-C", "target-feature=+crt-static"],
}


def digest(path):
    with path.open("rb") as source:
        return file_digest(source, "sha256").hexdigest()


def package_files(directory):
    if not directory.is_dir():
        raise ValueError("expected an extracted Hosted release directory")
    entries = {}
    for path in directory.rglob("*"):
        relative = path.relative_to(directory).as_posix()
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_size > HOSTED_MAX_FILE_BYTES:
            raise ValueError(f"invalid Hosted package entry {relative}")
        entries[relative] = path
    return entries


@contextmanager
def hosted_bundle_directory(path):
    if path.is_dir():
        yield path
        return
    with TemporaryDirectory(prefix="clv-hosted-archive-") as temporary:
        yield unpack_release_archive(path, Path(temporary), maximum_file_bytes=HOSTED_MAX_FILE_BYTES, flat=False)


def launcher_measurements(checksums):
    return "".join(f"{pin}  {Path(name).name}\n"
                   for name, pin in sorted(checksums.items())
                   if str(Path(name).parent) == LAUNCHER_DIRECTORY and name.endswith(".py")).encode("ascii")


def check_launcher_size(files, limit):
    sizes = [path.stat().st_size for name, path in files.items()
             if str(Path(name).parent) == LAUNCHER_DIRECTORY and name.endswith(".py")]
    if len(sizes) > MAX_LAUNCHER_FILES or any(size > MAX_LAUNCHER_FILE_BYTES for size in sizes):
        raise ValueError("the packaged Goal Machine launcher exceeds its file limits")
    if sum(sizes) > limit:
        raise ValueError("the packaged Goal Machine launcher exceeds its combined size limit")


def verify_interpreter_limits(limits):
    if (not isinstance(limits, dict) or set(limits) != {"instructions", "memory_pages", "live_memory_bytes"}
            or any(type(value) is not int or value <= 0 for value in limits.values())):
        raise ValueError("invalid Hosted Wasm interpreter limits")
    return limits


def measure_wasi_command_imports(worker):
    output = check_output([worker, "--wasi-command-imports"], timeout=5)
    return verify_wasi_command_imports(json.loads(output))


def verify_bundle(directory, expected=None, *, publisher_key=None, qualification=None, withdrawals=None):
    files = package_files(directory)
    manifest_path = files.pop("SHA256SUMS", None)
    signature_path = files.pop(RELEASE_SIGNATURE, None)
    if manifest_path is None:
        raise ValueError("missing Hosted checksum manifest")
    manifest = read_limited(manifest_path, 16384)
    manifest_sha256 = sha256(manifest).hexdigest()
    if expected is not None and manifest_sha256 != expected:
        raise ValueError("Hosted checksum manifest SHA-256 differs")
    if withdrawals is not None:
        withdrawals.check(manifest_sha256)
    if publisher_key is not None:
        if signature_path is None:
            raise ValueError("missing Hosted release signature")
        signature = read_limited(signature_path, MAX_SIGNATURE_BYTES)
        if not verify_ssh(manifest, signature, HOSTED_SIGNER, publisher_key, HOSTED_SIGNATURE_NAMESPACE):
            raise ValueError("the Hosted release signature differs from the approved publisher key")
    admitted = {}
    for line in manifest.decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9_./-]+)", line)
        if not match:
            raise ValueError("invalid Hosted checksum manifest entry")
        checksum, name = match.groups()
        if any(part in ("", ".", "..") for part in name.split("/")) or name in admitted:
            raise ValueError("ambiguous Hosted checksum path")
        admitted[name] = checksum
    if set(admitted) != set(files):
        raise ValueError("Hosted package entries differ from the manifest")
    metadata_path = files.get("build.json")
    if metadata_path is None or any(f"bin/{name}" not in admitted for name in BINARIES):
        raise ValueError("Hosted package lacks release metadata or a required binary")
    raw_metadata = read_limited(metadata_path, 8192)
    for name, path in files.items():
        actual = sha256(raw_metadata).hexdigest() if name == "build.json" else digest(path)
        if actual != admitted[name]:
            raise ValueError(f"Hosted checksum differs for {name}")
    for binary in BINARIES:
        mode = files[f"bin/{binary}"].stat().st_mode
        if mode & 0o7000 or not mode & stat.S_IXUSR:
            raise ValueError(f"invalid execution mode for {binary}")
    metadata = json.loads(raw_metadata)
    if (not isinstance(metadata, dict) or type(metadata.get("schema")) is not int
            or metadata["schema"] != 1 or metadata.get("target") != TARGET
            or not re.fullmatch(r"[a-f0-9]{40}", metadata.get("git_revision", ""))
            or any(not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", metadata.get(key, ""))
                   for key in ("hosted_version", "core_kernel_version", "rust_toolchain"))):
        raise ValueError("invalid Hosted release metadata")
    if "core_abi_version" in metadata:
        abi = metadata["core_abi_version"]
        if not isinstance(abi, str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", abi):
            raise ValueError("invalid Hosted Core ABI version")
    if "compatible_abi_versions" in metadata:
        validate_compatible_abi_versions(metadata["compatible_abi_versions"], metadata.get("core_abi_version"))
    for field in ("core_abi_source_sha256", "native_policy_cases_sha256", "native_network_cases_sha256"):
        if field in metadata:
            pin = metadata[field]
            if not isinstance(pin, str) or re.fullmatch(r"[0-9a-f]{64}", pin) is None:
                raise ValueError(f"invalid Hosted {field} measurement")
    module_limit = portable_module_limit(metadata)
    stdin_limit = portable_stdin_limit(metadata)
    portable_fuel_limit(metadata)
    for asset, field in PORTABLE_ASSETS.items():
        relative = f"assets/{asset}.wasm"
        if field in metadata and (not isinstance(metadata[field], str) or admitted.get(relative) != metadata[field]
                                  or files[relative].stat().st_size > module_limit):
            raise ValueError(f"{relative} differs from its Hosted release metadata")
    if "file_counter_input_bytes" in metadata:
        counter_limit = metadata["file_counter_input_bytes"]
        if (type(counter_limit) is not int or counter_limit != TREE_FILE_MAX_BYTES
                or PORTABLE_ASSETS["text_bytes"] not in metadata):
            raise ValueError("unrecognized Hosted file counter input limit")
    for model, input_name in PORTABLE_SCORE_INPUTS.items():
        relative = f"assets/{input_name}"
        input_field = f"{model}_input"
        module_field = PORTABLE_ASSETS[model]
        if (relative in admitted or f"assets/{model}.wasm" in admitted
                or any(field in metadata for field in (input_field, f"{input_field}_sha256", module_field))):
            if (module_field not in metadata or metadata.get(input_field) != input_name or relative not in admitted
                    or admitted[relative] != metadata.get(f"{input_field}_sha256")
                    or files[relative].stat().st_size > stdin_limit):
                raise ValueError(f"{model} requires a measured module and input")
    if "portable_command_stdin" in metadata and (
        type(metadata["portable_command_stdin"]) is not int or metadata["portable_command_stdin"] != 1
    ):
        raise ValueError("unrecognized Hosted portable command stdin capability")
    if "portable_command_files" in metadata and (
            type(metadata["portable_command_files"]) is not int or metadata["portable_command_files"] != 1):
        raise ValueError("unrecognized Hosted portable command files capability")
    if "portable_command_result" in metadata and (
            type(metadata["portable_command_result"]) is not int or metadata["portable_command_result"] != 1):
        raise ValueError("unrecognized Hosted portable command result capability")
    if "native_tree_input" in metadata and (type(metadata["native_tree_input"]) is not int
                                            or metadata["native_tree_input"] != 1):
        raise ValueError("unrecognized Hosted native tree input capability")
    if "native_tree_nested" in metadata and (metadata["native_tree_nested"] is not True
                                             or metadata.get("native_tree_input") != 1
                                             or type(metadata.get("ledger_schema")) is not int
                                             or metadata["ledger_schema"] < 22):
        raise ValueError("unrecognized Hosted nested native tree input capability")
    if "offline_goal_policy" in metadata and (type(metadata["offline_goal_policy"]) is not int
                                                or metadata["offline_goal_policy"] != 1
                                                or type(metadata.get("ledger_schema")) is not int
                                                or metadata["ledger_schema"] < 15):
        raise ValueError("unrecognized Hosted offline goal policy capability")
    if "confidential_goal_policy" in metadata and (type(metadata["confidential_goal_policy"]) is not int
                                                      or metadata["confidential_goal_policy"] != 1
                                                      or type(metadata.get("ledger_schema")) is not int
                                                      or metadata["ledger_schema"] < 23):
        raise ValueError("unrecognized Hosted Confidential goal policy capability")
    if "native_confidential_wasi" in metadata and (type(metadata["native_confidential_wasi"]) is not int
                                                   or metadata["native_confidential_wasi"] != 1
                                                   or metadata.get("confidential_goal_policy") != 1
                                                   or metadata["ledger_schema"] < 24):
        raise ValueError("unrecognized Confidential Goal Machine capability")
    if "secret_goal_policy" in metadata and (type(metadata["secret_goal_policy"]) is not int
                                              or metadata["secret_goal_policy"] != 1
                                              or metadata.get("confidential_goal_policy") != 1):
        raise ValueError("unrecognized Hosted Secret goal policy capability")
    if "internal_model_policy" in metadata and (type(metadata["internal_model_policy"]) is not int
                                                or metadata["internal_model_policy"] != 1
                                                or type(metadata.get("ledger_schema")) is not int
                                                or metadata["ledger_schema"] < 25):
        raise ValueError("unrecognized Hosted Internal model policy capability")
    if "internal_checkpoint_seal" in metadata and (type(metadata["internal_checkpoint_seal"]) is not int
                                                    or metadata["internal_checkpoint_seal"] != 1
                                                    or metadata.get("internal_model_policy") != 1
                                                    or metadata["ledger_schema"] < 26):
        raise ValueError("unrecognized Hosted Internal checkpoint capability")
    if "native_internal_wasi" in metadata and (type(metadata["native_internal_wasi"]) is not int
                                               or metadata["native_internal_wasi"] != 1
                                               or metadata.get("internal_checkpoint_seal") != 1
                                               or metadata["ledger_schema"] < 27):
        raise ValueError("unrecognized Internal Goal Machine capability")
    if "publication_backup" in metadata and (type(metadata["publication_backup"]) is not int
                                               or metadata["publication_backup"] not in (2, 3)):
        raise ValueError("unrecognized Hosted publication backup format")
    if "publication_input" in metadata and (type(metadata["publication_input"]) is not int
                                               or metadata["publication_input"] != 1
                                               or metadata.get("publication_backup") not in (2, 3)):
        raise ValueError("unrecognized Hosted publication input capability")
    if "launcher_manifest_sha256" in metadata:
        launcher_pin = metadata["launcher_manifest_sha256"]
        if not isinstance(launcher_pin, str) or not re.fullmatch(r"[a-f0-9]{64}", launcher_pin):
            raise ValueError("invalid Hosted launcher manifest SHA-256")
        entry = files.get(LAUNCHER_MANIFEST)
        if entry is not None and not 1 <= entry.stat().st_size <= 16384:
            raise ValueError("invalid Hosted launcher manifest size")
        if (entry is None or admitted[LAUNCHER_MANIFEST] != launcher_pin
                or f"{LAUNCHER_DIRECTORY}/host_bridge.py" not in admitted
                or read_limited(entry, 16384) != launcher_measurements(admitted)):
            raise ValueError("the packaged Goal Machine launcher differs from its manifest")
        limit = metadata.get("launcher_max_bytes", LEGACY_LAUNCHER_BYTES)
        if "launcher_max_bytes" in metadata and (type(limit) is not int or limit != MAX_LAUNCHER_BYTES):
            raise ValueError("unrecognized Hosted launcher size limit")
        check_launcher_size(files, limit)
    elif "launcher_max_bytes" in metadata:
        raise ValueError("a Hosted launcher size limit requires a measured launcher manifest")
    if "native_publisher_key" in metadata and (
            type(metadata["native_publisher_key"]) is not int or metadata["native_publisher_key"] != 1
            or "launcher_manifest_sha256" not in metadata):
        raise ValueError("invalid Hosted native publisher verification capability")
    if "native_qemu_pin" in metadata and (
            type(metadata["native_qemu_pin"]) is not int or metadata["native_qemu_pin"] != 1
            or "launcher_manifest_sha256" not in metadata):
        raise ValueError("invalid Hosted QEMU pin capability")
    if "native_qemu_cpu_pin" in metadata and (
            type(metadata["native_qemu_cpu_pin"]) is not int or metadata["native_qemu_cpu_pin"] != 1
            or metadata.get("native_qemu_pin") != 1):
        raise ValueError("invalid Hosted QEMU CPU pin capability")
    if "native_firecracker" in metadata and (
            type(metadata["native_firecracker"]) is not int or metadata["native_firecracker"] != 1
            or "launcher_manifest_sha256" not in metadata or f"{LAUNCHER_DIRECTORY}/firecracker_native.py" not in admitted):
        raise ValueError("invalid Hosted Firecracker capability")
    if "native_qualification" in metadata and (
            type(metadata["native_qualification"]) is not int or metadata["native_qualification"] != 1
            or "launcher_manifest_sha256" not in metadata):
        raise ValueError("invalid Hosted native qualification capability")
    if "native_release_withdrawals" in metadata and (
            type(metadata["native_release_withdrawals"]) is not int or metadata["native_release_withdrawals"] != 1
            or "launcher_manifest_sha256" not in metadata):
        raise ValueError("invalid Hosted native release withdrawal capability")
    if "native_wasi_command" in metadata and (
            type(metadata["native_wasi_command"]) is not int or metadata["native_wasi_command"] != 1
            or "launcher_manifest_sha256" not in metadata):
        raise ValueError("invalid Hosted native WASI command capability")
    if "native_wasi_stdin" in metadata and (
            type(metadata["native_wasi_stdin"]) is not int or metadata["native_wasi_stdin"] != 1
            or metadata.get("native_wasi_command") != 1):
        raise ValueError("invalid Hosted native WASI stdin capability")
    if "native_wasi_files" in metadata and (
            type(metadata["native_wasi_files"]) is not int or metadata["native_wasi_files"] not in (1, 2)
            or metadata.get("native_wasi_command") != 1):
        raise ValueError("invalid Hosted native WASI file archive capability")
    if "native_wasi_goal" in metadata and (
            type(metadata["native_wasi_goal"]) is not int or metadata["native_wasi_goal"] not in (1, 2)
            or metadata.get("native_wasi_command") != 1):
        raise ValueError("invalid Hosted native WASI goal capability")
    if "native_wasi_sample" in metadata and (
            type(metadata["native_wasi_sample"]) is not int or metadata["native_wasi_sample"] != 1
            or metadata.get("native_wasi_goal") != 2):
        raise ValueError("invalid Hosted packaged WASI sample capability")
    if "native_wasi_module" in metadata and (
            type(metadata["native_wasi_module"]) is not int or metadata["native_wasi_module"] != 1
            or metadata.get("native_wasi_command") != 1):
        raise ValueError("invalid Hosted native WASI module capability")
    if "archive_rebuild_verified" in metadata and (
            metadata["archive_rebuild_verified"] is not True or metadata.get("rebuild_verified") is not True):
        raise ValueError("invalid Hosted archive rebuild evidence")
    if "portable_interpreter_limits" in metadata:
        verify_interpreter_limits(metadata["portable_interpreter_limits"])
    if "portable_module_limits" in metadata:
        verify_wasm_module_limits(metadata["portable_module_limits"])
    if "wasi_command_imports" in metadata:
        verify_wasi_command_imports(metadata["wasi_command_imports"])
    if "wasi_command_import_probe" in metadata and (
            type(metadata["wasi_command_import_probe"]) is not int or metadata["wasi_command_import_probe"] != 1
            or not {"wasi_command_imports", "portable_module_limits"} <= metadata.keys()):
        raise ValueError("invalid Hosted WASI command import probe capability")
    if "wasi_command_import_approval" in metadata and (
            type(metadata["wasi_command_import_approval"]) is not int or metadata["wasi_command_import_approval"] != 1
            or metadata.get("wasi_command_import_probe") != 1):
        raise ValueError("invalid Hosted WASI command import approval capability")
    if "native_wasi_import_approval" in metadata and (
            type(metadata["native_wasi_import_approval"]) is not int or metadata["native_wasi_import_approval"] not in (1, 2)
            or metadata.get("native_wasi_goal") != 2):
        raise ValueError("invalid Hosted native WASI import approval capability")
    if "portable_launch_limits_probe" in metadata and (
            type(metadata["portable_launch_limits_probe"]) is not int or metadata["portable_launch_limits_probe"] != 1):
        raise ValueError("invalid Hosted Wasm launch limits probe capability")
    if "ledger_schema" in metadata and (type(metadata["ledger_schema"]) is not int
                                        or not 1 <= metadata["ledger_schema"] <= 2**31 - 1):
        raise ValueError("invalid Hosted ledger schema capability")
    outcome_retry = metadata.get("outcome_retry")
    broker = "hosted/broker_effect.py"
    if "outcome_retry" in metadata and (type(outcome_retry) is not int or not 1 <= outcome_retry <= 9):
        raise ValueError("invalid Hosted outcome retry capability")
    if "backup_migration" in metadata and (type(metadata["backup_migration"]) is not int
                                            or metadata["backup_migration"] != 1 or "ledger_schema" not in metadata):
        raise ValueError("invalid Hosted backup migration capability")
    if "workspace_review" in metadata and (
            type(metadata["workspace_review"]) is not int or metadata["workspace_review"] != 1
            or metadata.get("publication_input") != 1):
        raise ValueError("invalid Hosted workspace review capability")
    receipt = {"manifest_sha256": manifest_sha256, "files": len(files), "build": metadata}
    if outcome_retry is not None:
        schema = metadata.get("ledger_schema", 0)
        programs = {"daemon_sha256": admitted["bin/clavenard"], "worker_sha256": admitted["bin/clavenar-wasm-worker"]}
        if outcome_retry >= 2:
            if schema < 17 or broker not in admitted:
                raise ValueError("Hosted provider recovery requires a durable ledger and a measured broker")
            programs["broker_sha256"] = admitted[broker]
        if outcome_retry >= 3:
            if schema < 18:
                raise ValueError("Hosted worker recovery needs a ledger that stores measured outcomes")
            programs["worker_backup_schema"] = schema
        if outcome_retry >= 4:
            if schema < 21:
                raise ValueError("Hosted owner ceiling qualification requires the corresponding ledger schema")
            programs["owner_provider_ceilings"] = True
        if outcome_retry >= 5:
            if metadata.get("internal_checkpoint_seal") != 1:
                raise ValueError("Hosted Internal recovery qualification requires sealed checkpoints")
            programs["internal_checkpoint_seal"] = True
        if outcome_retry >= 6:
            if schema < 30:
                raise ValueError("Hosted worker deadline recovery requires a ledger that stores limit events")
            programs["worker_deadline_event"] = True
        if outcome_retry >= 7:
            if schema < 33:
                raise ValueError("Hosted supervised archive recovery requires recorded child input grants")
            programs["supervised_archive_recovery"] = True
        if outcome_retry >= 8:
            if schema < 34:
                raise ValueError("Hosted supervisor memory recovery requires durable memory reservations")
            programs["supervised_memory_recovery"] = True
        if outcome_retry >= 9:
            if schema < 35:
                raise ValueError("Hosted supervisor deadline recovery requires durable deadlines")
            programs["supervisor_deadline_recovery"] = True
        receipt["outcome_programs"] = programs
    if "workspace_review" in metadata:
        receipt["workspace_programs"] = {"daemon_sha256": admitted["bin/clavenard"]}
    if "Cargo.lock" in admitted:
        receipt["cargo_lock_sha256"] = admitted["Cargo.lock"]
    if publisher_key is not None:
        receipt["publisher_key_sha256"] = sha256(publisher_key.encode("ascii")).hexdigest()
    if qualification is not None:
        receipt["qualification_report_sha256"] = verify_hosted_qualification(
            receipt, qualification, worker_sha256=admitted["bin/clavenar-wasm-worker"]
        )
    if withdrawals is not None:
        receipt["release_withdrawals_sha256"] = withdrawals.sha256
    return receipt


def build(target):
    env = os.environ.copy()
    cargo_home = Path(env.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join((
        f"--remap-path-prefix={ROOT}=/clavenar",
        f"--remap-path-prefix={cargo_home}=/cargo",
        f"--remap-path-prefix={target}=/build",
    ))
    env["CFLAGS"] = env.get("CFLAGS", "") + f" -ffile-prefix-map={cargo_home}=/cargo -ffile-prefix-map={target}=/build"
    binaries = {}
    for name, options in BINARIES.items():
        run(["cargo", "rustc", "--locked", "-p", "clavenard", "--bin", name, "--release",
             "--target", TARGET, "--target-dir", target, "--", "-C", "strip=symbols", *options],
            cwd=ROOT, env=env, check=True)
        binaries[name] = target / TARGET / "release" / name
    return binaries


def package_sources(directory, paths):
    for relative in paths:
        destination = directory / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        copyfile(ROOT / relative, destination)
        destination.chmod(0o644)


def check_rebuild(binaries):
    with TemporaryDirectory(prefix="clavenar-hosted-rebuild-") as directory:
        second = build(Path(directory))
        for name, path in binaries.items():
            if digest(path) != digest(second[name]):
                raise ValueError(f"independent Hosted build differs for {name}")


def write_manifest(directory):
    paths = sorted(path for path in directory.rglob("*") if path.is_file())
    data = "".join(f"{digest(path)}  {path.relative_to(directory).as_posix()}\n" for path in paths)
    manifest = directory / "SHA256SUMS"
    payload = data.encode("ascii")
    manifest.write_bytes(payload)
    manifest.chmod(0o644)
    return payload


def assemble(parent, revision, binaries, *, archive=False, rebuild_verified=False, signer=None):
    hosted_version = package_version("hosted/clavenard/Cargo.toml")
    kernel_version = package_version("native/kernel/Cargo.toml")
    name = f"clavenar-hosted-{hosted_version}-core-{kernel_version}-linux-amd64"
    destination = parent / name
    archive_path = parent / (name + ".tar.gz")
    if destination.exists() or archive and archive_path.exists():
        raise ValueError(f"bundle already exists at {destination}")
    with (ROOT / "rust-toolchain.toml").open("rb") as source:
        toolchain = tomllib.load(source)["toolchain"]["channel"]
    version = check_output([binaries["clavenard"], "--version"], text=True).strip()
    if not version.startswith(f"clavenard {hosted_version} (protocol "):
        raise ValueError("the Hosted binary version differs from its manifest")
    schema = int(check_output([binaries["clavenard"], "--ledger-schema"], text=True).strip())
    limits = verify_interpreter_limits(json.loads(check_output([binaries["clavenar-wasm-worker"], "--limits"], timeout=5)))
    module_limits = verify_wasm_module_limits(json.loads(check_output([binaries["clavenar-wasm-worker"], "--module-limits"], timeout=5)))
    launch_limits = verify_wasm_launch_limits(json.loads(check_output([binaries["clavenar-wasm-worker"], "--launch-limits"], timeout=5)))
    wasi_command_imports = measure_wasi_command_imports(binaries["clavenar-wasm-worker"])
    abi = package_version("crates/clv-abi/Cargo.toml")
    metadata = {"schema": 1, "target": TARGET, "hosted_version": hosted_version,
                "core_abi_version": abi,
                "core_abi_source_sha256": native_abi_sha256(),
                "compatible_abi_versions": compatible_abi_versions(abi),
                "native_policy_cases_sha256": policy_cases_sha256(native_policy_cases()),
                "native_network_cases_sha256": native_network_cases_sha256(),
                "core_kernel_version": kernel_version, "git_revision": revision,
                "rust_toolchain": toolchain, "daemon_version": version,
                "ledger_schema": schema,
                "outcome_retry": 9,
                "workspace_review": 1,
                "backup_migration": 1,
                "publication_backup": 3,
                "publication_input": 1,
                "portable_command_stdin": 1,
                "portable_command_files": 1,
                "portable_command_result": 1,
                "file_counter_input_bytes": TREE_FILE_MAX_BYTES,
                "portable_module_max_bytes": PORTABLE_MODULE_BYTES,
                "portable_stdin_max_bytes": PORTABLE_STDIN_BYTES,
                "portable_fuel_max_steps": PORTABLE_MAX_FUEL,
                "portable_interpreter_limits": limits,
                "portable_module_limits": module_limits,
                "portable_launch_limits_probe": 1,
                "wasi_command_imports": wasi_command_imports,
                "wasi_command_import_probe": 1,
                "wasi_command_import_approval": 1,
                "native_tree_input": 1,
                "native_tree_nested": True,
                "offline_goal_policy": 1,
                "confidential_goal_policy": 1,
                "native_confidential_wasi": 1,
                "secret_goal_policy": 1,
                "internal_model_policy": 1,
                "internal_checkpoint_seal": 1,
                "native_internal_wasi": 1,
                "native_publisher_key": 1,
                "native_qemu_pin": 1,
                "native_qemu_cpu_pin": 1,
                "native_firecracker": 1,
                "native_qualification": 1,
                "native_release_withdrawals": 1,
                "native_wasi_command": 1,
                "native_wasi_stdin": 1,
                "native_wasi_files": 2,
                "native_wasi_goal": 2,
                "native_wasi_import_approval": 2,
                "native_wasi_sample": 1,
                "native_wasi_module": 1}
    if launch_limits != portable_launch_limits(metadata):
        raise ValueError("the Hosted Wasm worker launch limits differ from the release configuration")
    if rebuild_verified:
        metadata["rebuild_verified"] = True
    if archive and rebuild_verified:
        metadata["archive_rebuild_verified"] = True
    parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".clavenar-hosted-", dir=parent) as staging:
        directory = Path(staging) / name
        bindir = directory / "bin"
        bindir.mkdir(parents=True)
        for binary, source in binaries.items():
            copyfile(source, bindir / binary)
            (bindir / binary).chmod(0o755)
        package_sources(directory, ("Cargo.lock", *BROKER_FILES, *NATIVE_BRIDGE_FILES,
                                    "hosted/systemd/clavenard.service", "hosted/systemd/service.json"))
        launcher_files = package_files(directory)
        check_launcher_size(launcher_files, MAX_LAUNCHER_BYTES)
        launcher_catalogue = launcher_measurements({name: digest(path) for name, path in launcher_files.items()
                                                  if name.startswith(LAUNCHER_DIRECTORY + "/")})
        (directory / LAUNCHER_MANIFEST).write_bytes(launcher_catalogue)
        metadata["launcher_manifest_sha256"] = sha256(launcher_catalogue).hexdigest()
        metadata["launcher_max_bytes"] = MAX_LAUNCHER_BYTES
        bridge = directory / "platforms/qemu-riscv64-virt/host_bridge.py"
        run([sys.executable, "-EB", bridge, "--help"], cwd=directory, check=True, stdout=DEVNULL)
        run([sys.executable, "-EB", bridge, "snapshot", "--help"], cwd=directory, check=True, stdout=DEVNULL)
        assets = directory / "assets"
        assets.mkdir()
        for name, field in PORTABLE_ASSETS.items():
            module = portable_module(assets, name)
            module.chmod(0o644)
            checksum = digest(module)
            if rebuild_verified:
                with TemporaryDirectory(prefix="clavenar-hosted-module-") as directory_name:
                    repeated = portable_module(Path(directory_name), name)
                    if digest(repeated) != checksum:
                        raise ValueError(f"independent build differs for {module.name}")
            metadata[field] = checksum
        for model in PORTABLE_SCORE_INPUTS:
            sample = write_score_input(assets, model)
            sample.chmod(0o644)
            metadata[f"{model}_input"] = sample.name
            metadata[f"{model}_input_sha256"] = digest(sample)
        build_info = directory / "build.json"
        build_info.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n")
        build_info.chmod(0o644)
        manifest = write_manifest(directory)
        if signer is not None:
            private_key, publisher_key = signer
            signature = directory / RELEASE_SIGNATURE
            signature.write_bytes(sign_ssh(manifest, private_key, HOSTED_SIGNATURE_NAMESPACE))
            signature.chmod(0o644)
            verify_bundle(directory, publisher_key=publisher_key)
        packed = None
        if archive:
            packed = Path(staging) / archive_path.name
            package_archive(directory, packed, package_files(directory))
            if rebuild_verified:
                repeated = Path(staging) / "independent.tar.gz"
                package_archive(directory, repeated, package_files(directory))
                if digest(packed) != digest(repeated):
                    raise ValueError("the independently packed Hosted archives differ")
        publish_bundle(directory, destination, packed)
    return destination


def check_owner_file(info, message):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077 or info.st_nlink != 1):
        raise ValueError(message)


def owner_directory(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError("the Hosted prefix must be controlled by the installing user")


def take_release_lock(owner, busy):
    try:
        flock(owner, LOCK_EX | LOCK_NB)
    except BlockingIOError as error:
        raise ValueError(busy) from error


@contextmanager
def installation(prefix, *, create=False):
    prefix = prefix.absolute()
    if create:
        prefix.mkdir(mode=0o700, parents=True, exist_ok=True)
    owner_directory(prefix)
    lock = os.open(prefix / "install.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(lock, "rb") as owner:
        check_owner_file(os.fstat(owner.fileno()), "expected a private regular Hosted installation lock")
        take_release_lock(owner, "another Hosted release operation holds the installation lock")
        releases = prefix / "releases"
        if create:
            releases.mkdir(mode=0o700, exist_ok=True)
        owner_directory(releases)
        yield prefix, releases


@contextmanager
def check_ledger(state, maximum) -> Iterator[Path | None]:
    if state is None:
        yield None
        return
    if maximum is None:
        raise ValueError("the selected Hosted package does not declare ledger compatibility")
    state = state.absolute()
    parent = state.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
            or parent.st_mode & 0o077):
        raise ValueError("expected a private owner-controlled Hosted state directory")
    lock = os.open(state / "state.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(lock, "rb") as owner:
        check_owner_file(os.fstat(owner.fileno()), "expected a private regular Hosted state lock")
        take_release_lock(owner, "the Hosted goal ledger is locked by another process")
        ledger = state / "goals.sqlite3"
        info = ledger.lstat()
        check_owner_file(info, "expected a private Hosted goal ledger")
        if info.st_size > 16 * 1024 * 1024:
            raise ValueError("the Hosted goal ledger exceeds the supported size")
        if any(os.path.lexists(state / (ledger.name + suffix)) for suffix in ("-wal", "-shm", "-journal")):
            raise ValueError("recover the Hosted state before switching its release")
        with closing(sqlite3.connect(ledger.as_uri() + "?mode=ro", uri=True)) as database:
            application, = database.execute("PRAGMA application_id").fetchone()
            version, = database.execute("PRAGMA user_version").fetchone()
            if application != int.from_bytes(b"CLV1", "big") or not 1 <= version <= maximum:
                raise ValueError(f"the selected Hosted release cannot open ledger schema {version}")
            if database.execute("PRAGMA integrity_check(1)").fetchone() != ("ok",):
                raise ValueError("the stopped Hosted goal ledger failed its integrity check")
        yield ledger


def read_selection(prefix):
    current = prefix / "current"
    try:
        info = current.lstat()
    except FileNotFoundError:
        return None, None
    if not stat.S_ISLNK(info.st_mode) or info.st_uid != os.geteuid():
        raise ValueError("the current release pointer must be an owner-controlled symbolic link")
    target = os.readlink(current)
    direct = re.fullmatch(r"releases/([a-f0-9]{64})", target)
    if direct:
        return direct[1], None
    pair = re.fullmatch(r"selections/([a-f0-9]{64})-([a-f0-9]{64})", target)
    if not pair or pair[1] == pair[2]:
        raise ValueError("unexpected Hosted release pointer destination")
    selected = prefix / target
    owner_directory(selected.parent)
    info = selected.lstat()
    if (not stat.S_ISLNK(info.st_mode) or info.st_uid != os.geteuid()
            or os.readlink(selected) != f"../releases/{pair[1]}"):
        raise ValueError("the Hosted selection link differs from its release identity")
    return pair[1], pair[2]


# The current link selects both release identities. All nested links are prepared first.
def write_selection(prefix, chosen, previous):
    target = Path("releases") / chosen
    if previous is not None:
        selections = prefix / "selections"
        selections.mkdir(mode=0o700, exist_ok=True)
        owner_directory(selections)
        target = Path("selections") / f"{chosen}-{previous}"
        selection = prefix / target
        expected = f"../releases/{chosen}"
        try:
            selection.symlink_to(expected, target_is_directory=True)
        except FileExistsError:
            info = selection.lstat()
            if (not stat.S_ISLNK(info.st_mode) or info.st_uid != os.geteuid()
                    or os.readlink(selection) != expected):
                raise ValueError("the pending Hosted selection differs from the verified release")
        sync_directory(selections)
    with TemporaryDirectory(prefix=".hosted-activate-", dir=prefix) as directory:
        pointer = Path(directory) / "current"
        pointer.symlink_to(target, target_is_directory=True)
        sync_directory(pointer.parent)
        os.replace(pointer, prefix / "current")
        sync_directory(prefix)


def installed_release(releases, pin, *, publisher_key=None, qualification=None, withdrawals=None):
    if not isinstance(pin, str) or not re.fullmatch(r"[a-f0-9]{64}", pin):
        raise ValueError("expected an installed Hosted release manifest SHA-256")
    directory = releases / pin
    owner_directory(directory)
    receipt = verify_bundle(directory, pin, publisher_key=publisher_key, qualification=qualification, withdrawals=withdrawals)
    return receipt | {"installed": str(directory)}


def backup_approval_report(release, backup):
    if backup is None:
        return {}
    report = {"state_backup_manifest_sha256": backup[1]}
    if release["build"].get("backup_migration") == 1:
        report["state_backup_migrated_schema"] = release["build"]["ledger_schema"]
    return report


def selection_report(release, previous, backup=None):
    return {"current": release, "previous_manifest_sha256": previous} | backup_approval_report(release, backup)


def verify_selection(current, expected):
    if expected is not None and current != expected:
        raise ValueError("the current Hosted release differs from the expected manifest")


def installation_status(prefix, expected=None, *, publisher_key=None, qualification=None, withdrawals=None):
    with installation(prefix) as (prefix, releases):
        current, previous = read_selection(prefix)
        verify_selection(current, expected)
        if current is None:
            if qualification is not None:
                raise ValueError("the Hosted prefix has no selected release to qualify")
            return selection_report(None, previous)
        release = installed_release(releases, current, publisher_key=publisher_key, qualification=qualification, withdrawals=withdrawals)
        return selection_report(release, previous)


def verify_state_backup(daemon, ledger, approval, migration_schema):
    if ledger is None:
        raise ValueError("a state backup approval requires the stopped Hosted ledger")
    directory, expected = approval
    migration = ("--check-migration",) if migration_schema is not None else ()
    try:
        verified = run([daemon, "verify-backup", directory, *migration, "--sha256", expected],
                       capture_output=True, timeout=15)
    except TimeoutExpired as error:
        raise ValueError("the selected Hosted daemon timed out verifying the state backup") from error
    if verified.returncode:
        raise ValueError("the selected Hosted daemon could not verify the state backup")
    receipt = json.loads(verified.stdout)
    metadata = receipt.get("backup") if isinstance(receipt, dict) else None
    with ledger.open("rb") as source:
        digest = file_digest(source, "sha256").hexdigest()
    if not isinstance(metadata, dict) or receipt.get("manifest_sha256") != expected or metadata.get("database_sha256") != digest:
        raise ValueError("the approved state backup differs from the stopped Hosted ledger")
    if migration_schema is not None and receipt.get("migrated_schema") != migration_schema:
        raise ValueError("the backup migration did not produce the selected Hosted ledger schema")


def activate_release(prefix, release, current, previous, state, backup=None, *, dry_run=False):
    chosen = release["manifest_sha256"]
    build = release["build"]
    schema = build.get("ledger_schema")
    with check_ledger(state, schema) as ledger:
        if backup is not None:
            migration_schema = schema if build.get("backup_migration") == 1 else None
            verify_state_backup(prefix / "releases" / chosen / "bin/clavenard", ledger, backup, migration_schema)
        if dry_run:
            return {"candidate": release, "current_manifest_sha256": current, "previous_manifest_sha256": previous,
                    "dry_run": True} | backup_approval_report(release, backup)
        if chosen != current:
            write_selection(prefix, chosen, current)
            previous = current
    return selection_report(release, previous, backup)


def select_installed(prefix, expected, *, expected_current=None, state=None, backup=None,
                     publisher_key=None, qualification=None, withdrawals=None, dry_run=False):
    with installation(prefix) as (prefix, releases):
        release = installed_release(releases, expected, publisher_key=publisher_key, qualification=qualification, withdrawals=withdrawals)
        current, previous = read_selection(prefix)
        verify_selection(current, expected_current)
        return activate_release(prefix, release, current, previous, state, backup, dry_run=dry_run)


def rollback_installation(prefix, expected, expected_current, *, state=None, backup=None,
                          publisher_key=None, qualification=None, withdrawals=None, dry_run=False):
    with installation(prefix) as (prefix, releases):
        current, previous = read_selection(prefix)
        verify_selection(current, expected_current)
        if previous is None or previous != expected:
            raise ValueError("the previous Hosted release differs from the requested rollback manifest")
        release = installed_release(releases, expected, publisher_key=publisher_key, qualification=qualification, withdrawals=withdrawals)
        return activate_release(prefix, release, current, previous, state, backup, dry_run=dry_run)


def durable_release(directory):
    # The prefix controls access. Normalize writable modes before exposing any code.
    folders = [directory]
    for path in directory.rglob("*"):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            folders.append(path)
        elif stat.S_ISREG(info.st_mode):
            mode = 0o755 if path.parent == directory / "bin" and path.name in BINARIES else 0o644
            path.chmod(mode)
            with path.open("rb") as source:
                os.fsync(source.fileno())
        else:
            raise ValueError("the installed Hosted release contains an unexpected file type")
    for folder in reversed(folders):
        folder.chmod(0o755)
        sync_directory(folder)


def verify_hosted_qualification(release, report, *, worker_sha256):
    build = release["build"]
    qualification = report.get("qualification")
    if (isinstance(qualification, dict) and qualification.get("required_wasi_import_approval") is True
            and (build.get("wasi_command_import_approval") != 1 or build.get("native_wasi_import_approval") not in (1, 2))):
        raise ValueError("the approved Hosted release lacks required WASI import approval")
    approved = {"hosted_manifest_sha256": release["manifest_sha256"], "revision": build["git_revision"],
                "core_version": build["core_kernel_version"], "hosted_version": build["hosted_version"],
                "launcher_manifest_sha256": build.get("launcher_manifest_sha256"),
                "core_abi_version": build.get("core_abi_version"), "abi_source_sha256": build.get("core_abi_source_sha256"),
                "compatible_abi_versions": build.get("compatible_abi_versions"),
                "cargo_lock_sha256": release.get("cargo_lock_sha256")}
    if "publisher_key_sha256" in release:
        approved["hosted_publisher_key_sha256"] = release["publisher_key_sha256"]
    if "outcome_programs" in release:
        approved["hosted_outcome_retry"] = release["outcome_programs"]
    if "workspace_programs" in release:
        approved["hosted_workspace_review"] = release["workspace_programs"]
    if "portable_interpreter_limits" in build:
        approved["hosted_wasm_interpreter_limits"] = build["portable_interpreter_limits"]
    if "file_counter_input_bytes" in build:
        approved["file_counter_input_bytes"] = build["file_counter_input_bytes"]
    if "portable_module_limits" in build:
        approved["hosted_wasm_module_limits"] = build["portable_module_limits"]
    if "portable_launch_limits_probe" in build:
        approved["hosted_wasm_launch_limits"] = portable_launch_limits(build)
    if "wasi_command_imports" in build:
        imports = build["wasi_command_imports"]
        approved["hosted_wasi_command_imports"] = imports
        verify_wasi_command_import_observation(report, imports)
    if "wasi_command_import_probe" in build:
        approved["hosted_wasi_command_import_probe"] = build["wasi_command_import_probe"]
    if "retained_wasi" in report:
        approved["retained_wasi_worker_sha256"] = worker_sha256
    if any(report.get(field) != value for field, value in approved.items()):
        raise ValueError("the signed qualification differs from the approved Hosted release")
    if "outcome_programs" in release:
        confirm_hosted_outcome_retry(report)
    if "workspace_programs" in release:
        confirm_hosted_workspace_review(report)
    if "wasi_command_import_probe" in build:
        confirm_wasi_command_import_receipts(report, worker_sha256=worker_sha256,
                                             runtime_approval=build.get("wasi_command_import_approval") == 1)
    return qualification_digest(report)


def retain_release(bundle, releases, pin, verify):
    destination = releases / pin
    if destination.is_symlink():
        raise ValueError("the installed release path is a symbolic link")
    if destination.exists():
        owner_directory(destination)
        verify(destination, pin)
    else:
        with TemporaryDirectory(prefix=".hosted-install-", dir=releases) as directory:
            copied = Path(directory) / "bundle"
            copytree(bundle, copied)
            verify(copied, pin)
            durable_release(copied)
            copied.rename(destination)
            sync_directory(releases)
    return destination


def install_bundle(bundle, prefix, expected, *, activate=False, expected_current=None, state=None, backup=None,
                   publisher_key=None, qualification=None, withdrawals=None):
    bundle = bundle.resolve()
    if prefix.resolve().is_relative_to(bundle):
        raise ValueError("the installation prefix must be outside the input bundle")
    release = verify_bundle(bundle, expected, publisher_key=publisher_key, qualification=qualification, withdrawals=withdrawals)
    pin = release["manifest_sha256"]
    with installation(prefix, create=True) as (prefix, releases):
        if activate:
            current, previous = read_selection(prefix)
            verify_selection(current, expected_current)
        destination = retain_release(bundle, releases, pin,
                                     lambda path, digest: verify_bundle(path, digest, publisher_key=publisher_key))
        if activate:
            selection = activate_release(prefix, release, current, previous, state, backup)
            release.update((name, value) for name, value in selection.items() if name != "current")
    return release | {"installed": str(destination), "activated": activate}


def wasm_profile(bundle, expected, launcher, *, file_counter=False, file_words=False,
                 command=None, command_pin=None, command_args=(), command_stdin=False, command_result=False,
                 command_fuel=None, command_imports_pin=None, inspect_imports=False, publisher_key=None,
                 command_files=False):
    bundle = bundle.resolve()
    receipt = verify_bundle(bundle, expected, publisher_key=publisher_key)
    if sum((file_counter, file_words, command is not None)) > 1:
        raise ValueError("select a single portable workload")
    if command_files and (command is None or command_stdin):
        raise ValueError("the WASI files option requires a command with the input bound as a file archive")
    if inspect_imports:
        if (command is None or command_args or command_stdin or command_result or command_files
                or command_fuel is not None or command_imports_pin is not None):
            raise ValueError("WASI import inspection requires a command and no execution options")
        if receipt["build"].get("wasi_command_import_probe") != 1:
            raise ValueError("the packaged worker does not support WASI import inspection")
    if command_imports_pin is not None:
        if command is None or re.fullmatch(r"[a-f0-9]{64}", command_imports_pin) is None:
            raise ValueError("an import approval requires a WASI command and a SHA-256 digest")
        if receipt["build"].get("wasi_command_import_approval") != 1:
            raise ValueError("the packaged worker does not support a WASI import approval")
    if command is not None:
        if command_pin is None or re.fullmatch(r"[a-f0-9]{64}", command_pin) is None:
            raise ValueError("a WASI command requires --module-sha256")
        if command_stdin and receipt["build"].get("portable_command_stdin") != 1:
            raise ValueError("the packaged worker does not support sealed WASI command input")
        if command_files and receipt["build"].get("portable_command_files") != 1:
            raise ValueError("the packaged worker does not support WASI preopened file archives")
        if command_result and receipt["build"].get("portable_command_result") != 1:
            raise ValueError("the packaged worker does not support binary WASI replies")
        if len(command_args) > 4 or sum(len(value.encode("utf-8")) + 1 for value in command_args) > 64:
            raise ValueError("the WASI command accepts up to four arguments in 64 bytes")
        if any("\0" in value for value in command_args):
            raise ValueError("WASI command arguments must be NUL-free")
        module = command.resolve()
        data = read_limited(module, portable_module_limit(receipt["build"]))
        if not data.startswith(b"\0asm\x01\0\0\0") or sha256(data).hexdigest() != command_pin:
            raise ValueError("the WASI command differs from its approved module pin")
        checksum = command_pin
        mode = "command-result" if command_result else "command"
        if inspect_imports:
            mode = "command-imports"
        if command_stdin:
            mode += "-stdin"
        if command_files:
            mode += "-files"
        arguments = ["--module", mode, *command_args]
        if command_imports_pin is not None:
            arguments[:0] = ["--wasi-imports-sha256", command_imports_pin]
        if command_fuel is not None:
            limit = portable_fuel_limit(receipt["build"])
            if type(command_fuel) is not int or not 1 <= command_fuel <= limit:
                raise ValueError(f"WASI command fuel must be an integer between 1 and {limit}")
            arguments[:0] = ["--fuel", str(command_fuel)]
        input_limit = {"input_max_bytes": portable_stdin_limit(receipt["build"])} if command_stdin or command_files else {}
    else:
        if file_words:
            asset = "text_words"
        elif file_counter:
            asset = "text_bytes"
        else:
            asset = "text_rank"
        module = bundle / "assets" / f"{asset}.wasm"
        checksum = receipt["build"].get(PORTABLE_ASSETS[asset])
        if checksum is None or digest(module) != checksum:
            raise ValueError("the bundle lacks the selected measured portable module")
        arguments = (["--module", "run-stdin"] if file_counter or file_words else
                     ["--fuel", "32", "--module", "run", "4", "1"])
        input_limit = {"input_max_bytes": 40} if file_words else {}
        if file_counter and "file_counter_input_bytes" in receipt["build"]:
            input_limit = {"input_max_bytes": receipt["build"]["file_counter_input_bytes"]}
    worker = bundle / "bin/clavenar-wasm-worker"
    if not launcher.is_absolute() or not launcher.is_file():
        raise ValueError("supply the absolute Bubblewrap executable path")
    return {"version": 1, "launcher": str(launcher),
            "worker": {"file": str(worker), "sha256": digest(worker)},
            "module": {"file": str(module), "sha256": checksum},
            "arguments": arguments, **input_limit}


def machine_qualification(path, publisher_key, *, expected_sha256=None):
    path = path.resolve()
    data = read_limited(path, MAX_QUALIFICATION_BYTES)
    report = decode_signed_qualification(data, publisher_key, expected_sha256=expected_sha256)
    return report, {"report": {"file": str(path), "sha256": sha256(data).hexdigest()}, "publisher_key": publisher_key}


def machine_profile(bundle, expected, native, native_pin, *, publisher_key=None, wasi_command=False, wasi_stdin=False,
                    wasi_files=False, wasi_goal=None, wasi_module=None, module_pin=None, qemu_pin=None, qemu_from_qualification=False,
                    qemu_cpu_from_qualification=False, firecracker=None, firecracker_pin=None,
                    firecracker_from_qualification=False, qualification=None, withdrawals=None):
    if firecracker_from_qualification:
        if qualification is None or firecracker_pin is not None:
            raise ValueError("a signed Firecracker pin requires a native qualification and no explicit pin")
        firecracker_pin = measured_digest(qualification[0], "Firecracker executable digest", "qualification", "firecracker_sha256")
    if (firecracker is None) != (firecracker_pin is None):
        raise ValueError("Firecracker profiles require --firecracker-executable and an explicit or signed executable digest")
    if firecracker is not None and any((qemu_pin, qemu_from_qualification, qemu_cpu_from_qualification)):
        raise ValueError("Firecracker and QEMU pins are mutually exclusive")
    bundle = bundle.resolve()
    receipt = verify_bundle(bundle, expected, withdrawals=withdrawals)
    launcher = bundle / LAUNCHER_DIRECTORY / "host_bridge.py"
    manifest = receipt["build"].get("launcher_manifest_sha256")
    if manifest is None:
        raise ValueError("the Hosted package lacks a measured Goal Machine launcher")
    if publisher_key is not None and receipt["build"].get("native_publisher_key") != 1:
        raise ValueError("the packaged Goal Machine does not support publisher verification")
    native = native.resolve()
    release = boot_bundle(native, native_pin, publisher_key=publisher_key)
    if (release.identity.get("wasi_command_import_approval") == 2
            and receipt["build"].get("native_wasi_import_approval") != 2):
        raise ValueError("the packaged Goal Machine cannot enforce the native release's WASI import approval")
    command_release = release.identity
    sample_selected = "packaged_sample" in (wasi_goal or {})
    classification = (wasi_goal or {}).get("classification")
    if classification is not None:
        if (classification not in ("confidential", "internal") or not (wasi_stdin or wasi_files)
                or receipt["build"].get(f"native_{classification}_wasi") != 1
                or release.identity.get(f"{classification}_boot_input") != 1):
            raise ValueError("classified Goal Machines require compatible releases and a sealed WASI input grant")
    if wasi_stdin and wasi_files:
        raise ValueError("select one WASI input grant format")
    if sample_selected:
        if receipt["build"].get("native_wasi_sample") != 1:
            raise ValueError("the packaged Goal Machine does not support named WASI samples")
        if wasi_module is not None or wasi_stdin or wasi_files:
            raise ValueError("a packaged WASI sample uses its release module and input")
        wasi_command = True
    if wasi_module is not None:
        if receipt["build"].get("native_wasi_module") != 1 or "portable_worker" not in release.identity:
            raise ValueError("external WASI commands require a compatible Hosted launcher and native portable worker")
        if module_pin is None or re.fullmatch(r"[a-f0-9]{64}", module_pin) is None:
            raise ValueError("a WASI command requires --module-sha256")
        wasi_module = wasi_module.resolve()
        limit = min(portable_module_limit(receipt["build"]), portable_module_limit(release.metadata))
        code = read_approved_command(wasi_module, module_pin, limit=limit)
        command = {"name": f"{APPROVED_WASI_COMMAND}.wasm", "sha256": module_pin,
                   "bytes": len(code), "worker_sha256": release.identity["portable_worker"]["sha256"]}
        if imports_pin := resolve_wasi_import_approval(release.identity, module_pin):
            command["imports_sha256"] = imports_pin
        command_release = release.identity | {"approved_wasi_command": command}
        wasi_command = True
    if wasi_command:
        if release.arch != "amd64" or (not sample_selected and "approved_wasi_command" not in command_release):
            raise ValueError("expected an AMD64 native bundle and an approved WASI command")
        if receipt["build"].get("native_wasi_command") != 1:
            raise ValueError("the packaged Goal Machine does not support WASI commands")
        packaged_files = command_release.get("approved_wasi_command", {}).get("input", {}).get("format") == "newc"
        files_capability = receipt["build"].get("native_wasi_files")
        if packaged_files and not (wasi_stdin or wasi_files or sample_selected) and files_capability not in (1, 2):
            raise ValueError("the packaged Goal Machine does not verify WASI file archives")
        if wasi_files and (files_capability != 2 or release.identity.get("portable_command_files") != 1
                           or "portable_worker" not in release.identity):
            raise ValueError("per-goal WASI file grants require compatible Hosted and native releases")
        if wasi_stdin and (receipt["build"].get("native_wasi_stdin") != 1 or "portable_worker" not in release.identity):
            raise ValueError("per-goal WASI stdin requires a compatible Hosted launcher and native portable worker")
        if wasi_goal:
            capability = receipt["build"].get("native_wasi_goal")
            if capability not in (1, 2):
                raise ValueError("the packaged Goal Machine does not support custom WASI arguments and limits")
            if "expected_result_sha256" in wasi_goal and capability != 2:
                raise ValueError("the packaged Goal Machine cannot pin a WASI reply")
            if "expected_imports_sha256" in wasi_goal and receipt["build"].get("native_wasi_import_approval") not in (1, 2):
                raise ValueError("the packaged Goal Machine cannot pin WASI imports")
            fuel_limit = min(portable_fuel_limit(receipt["build"]), portable_fuel_limit(command_release))
            wasi_command_steps({"schema": 1, "definition": WASI_COMMAND_GOAL, **wasi_goal},
                               command_release | {"portable_fuel_max_steps": fuel_limit})
    else:
        if wasi_files:
            raise ValueError("WASI file grants require a WASI command profile")
        classifier = receipt["build"].get("portable_classifier_sha256")
        if (classifier is None or release.arch != "amd64"
                or release.identity.get("local_rank", {}).get("sha256") != classifier):
            raise ValueError("expected an AMD64 native bundle with the same measured classifier")
    profile = {"version": 2, "bridge": str(launcher), "bridge_sha256": digest(launcher),
               "launcher_manifest_sha256": manifest, "bundle": str(native), "bundle_sha256": native_pin,
               "limits": {"tasks": 32, "memory_mib": 384, "cpu_percent": 75}}
    if publisher_key is not None:
        profile.update(version=3, bundle_publisher_key=publisher_key)
    if withdrawals is not None:
        if receipt["build"].get("native_release_withdrawals") != 1:
            raise ValueError("the packaged Goal Machine does not support release withdrawal checks")
        withdrawals.check(release.identity["manifest_sha256"])
        profile["withdrawals"] = {
            "record": {"file": str(withdrawals.path), "sha256": withdrawals.sha256},
            "signature": {"file": str(withdrawals.signature_path), "sha256": withdrawals.signature_sha256},
            "publisher_key": withdrawals.publisher_key,
        }
    if qualification is not None:
        if receipt["build"].get("native_qualification") != 1:
            raise ValueError("the packaged Goal Machine does not support native deployment qualifications")
        report, approval = qualification
        profile["qualification"] = approval | {"report_sha256": verify_native_qualification(release, report)}
        if qemu_from_qualification or qemu_cpu_from_qualification:
            qemu_pin = qualified_qemu_digest(report, "hosted-kvm")
        if qemu_cpu_from_qualification:
            if receipt["build"].get("native_qemu_cpu_pin") != 1:
                raise ValueError("the packaged Goal Machine does not support QEMU CPU pins")
            if qualified_qemu_digest(report, "amd64-kvm") != qemu_pin:
                raise ValueError("the signed Hosted and native KVM profiles used different QEMU executables")
            profile["qemu_cpu_sha256"] = qualified_snapshot_digest(
                report, "amd64-kvm", "QEMU CPU", "runtime", "qemu_cpu", "sha256"
            )
    if qemu_pin is not None:
        if receipt["build"].get("native_qemu_pin") != 1:
            raise ValueError("the packaged Goal Machine does not support QEMU pins")
        if re.fullmatch(r"[a-f0-9]{64}", qemu_pin) is None:
            raise ValueError("the QEMU pin must be a lowercase SHA-256 digest")
        profile["qemu_sha256"] = qemu_pin
    if firecracker is not None:
        if receipt["build"].get("native_firecracker") != 1 or release.identity.get("firecracker_pvh") is not True:
            raise ValueError("Firecracker requires compatible Hosted and AMD64 PVH releases")
        firecracker = firecracker.resolve()
        if sha256(read_limited(firecracker, MAX_FIRECRACKER_BYTES)).hexdigest() != firecracker_pin:
            raise ValueError("the Firecracker executable differs from its approved SHA-256")
        profile["firecracker"] = {"file": str(firecracker), "sha256": firecracker_pin}
    if wasi_command:
        profile.update(version=4, wasi_command=True)
    if wasi_stdin:
        profile["wasi_stdin"] = True
    if wasi_files:
        profile["wasi_files"] = True
    if wasi_goal:
        profile["wasi_goal"] = wasi_goal
    if wasi_module is not None:
        profile["wasi_module"] = {"file": str(wasi_module), "sha256": module_pin}
    return profile


def archived_machine_profile(bundle, expected, native, native_pin, store, require_archive, *,
                             qualification=None, publisher_key=None, **options):
    if native.is_dir():
        raise ValueError("--native-store requires a compressed native release archive")
    if store.resolve().is_relative_to(bundle.resolve()):
        raise ValueError("the native store must be outside the Hosted package")
    with ExitStack() as sources:
        if require_archive:
            work = Path(sources.enter_context(TemporaryDirectory(prefix="clv-native-archive-")))
            native, _, _ = stage_qualified_archive(native, work / "release.tar.gz", qualification[0], ("amd64",))
        directory = sources.enter_context(native_bundle_directory(native, expected=native_pin))
        profile = machine_profile(bundle, expected, directory, native_pin, qualification=qualification,
                                  publisher_key=publisher_key, **options)
        with installation(store, create=True) as (_, releases):
            destination = retain_release(directory, releases, native_pin,
                                         lambda path, digest: verify_release_files(path, digest, publisher_key=publisher_key))
        return profile | {"bundle": str(destination)}


@contextmanager
def open_hosted_release(path, qualification, require_archive):
    receipt = {}
    with ExitStack() as sources:
        if require_archive:
            work = Path(sources.enter_context(TemporaryDirectory(prefix="clv-hosted-archive-")))
            path, _, measurement = stage_qualified_archive(path, work / "release.tar.gz", qualification, ("hosted",))
            receipt["qualified_archive"] = measurement
        bundle = sources.enter_context(hosted_bundle_directory(path))
        yield bundle, receipt


def run_release_command(args):
    if args.activate and args.install is None:
        raise ValueError("--activate requires --install")
    if args.dry_run and not (args.rollback or args.select_installed):
        raise ValueError("--dry-run requires --select-installed or --rollback")
    selecting = args.rollback or args.select_installed or args.activate
    if not selecting and (args.state is not None or args.current_sha256 is not None):
        raise ValueError("--state and --current-sha256 require a release selection")
    backup = None
    if args.state_backup is not None or args.state_backup_sha256 is not None:
        if (not selecting or args.state is None or args.state_backup is None
                or not re.fullmatch(r"[a-f0-9]{64}", args.state_backup_sha256 or "")):
            raise ValueError("--state-backup requires a release selection, --state and --state-backup-sha256")
        backup = args.state_backup, args.state_backup_sha256
    if args.bundle_dir is None and (args.archive or args.verify_reproducible):
        raise ValueError("--archive and --verify-reproducible require --bundle-dir")
    if args.signing_key is not None and args.bundle_dir is None:
        raise ValueError("--signing-key requires --bundle-dir")
    if (args.qualification is None) != (args.qualification_publisher_key is None):
        raise ValueError("--qualification and --qualification-publisher-key are used together")
    if args.qualification_sha256 is not None and args.qualification is None:
        raise ValueError("--qualification-sha256 requires --qualification")
    if args.require_archive_digest:
        if args.machine_profile is not None:
            if args.native_store is None or args.native_qualification is None:
                raise ValueError("--require-archive-digest requires --native-store and --native-qualification with --machine-profile")
        elif args.qualification is None or (args.install is None and args.verify is None):
            raise ValueError("--require-archive-digest requires --qualification with --install or --verify")
    if args.machine_profile is None and any(
            value is not None for value in (args.native_bundle, args.native_sha256, args.native_publisher_key,
                                            args.native_store, args.qemu_sha256, args.firecracker_executable,
                                            args.firecracker_sha256, args.native_qualification,
                                            args.native_qualification_publisher_key, args.native_qualification_sha256)):
        raise ValueError("native release options require --machine-profile")
    if (args.native_qualification is None) != (args.native_qualification_publisher_key is None):
        raise ValueError("--native-qualification and --native-qualification-publisher-key are used together")
    if args.native_qualification_sha256 is not None and args.native_qualification is None:
        raise ValueError("--native-qualification-sha256 requires --native-qualification")
    if args.qemu_from_qualification and (args.machine_profile is None or args.native_qualification is None):
        raise ValueError("--qemu-from-qualification requires --machine-profile and --native-qualification")
    if args.qemu_cpu_from_qualification and (args.machine_profile is None or args.native_qualification is None):
        raise ValueError("--qemu-cpu-from-qualification requires --machine-profile and --native-qualification")
    if args.firecracker_from_qualification and (args.machine_profile is None or args.native_qualification is None):
        raise ValueError("--firecracker-from-qualification requires --machine-profile and --native-qualification")
    packaged_command = args.packaged_wasi_command or args.wasi_sample is not None
    if packaged_command and args.machine_profile is None:
        raise ValueError("packaged WASI commands and samples require --machine-profile")
    if packaged_command and args.wasi_command is not None:
        raise ValueError("choose a packaged command or supply --wasi-command")
    if args.wasm_profile is None and (
        args.launcher is not None or args.file_counter or args.file_words or args.wasi_result
    ):
        raise ValueError("launcher and portable workload options require --wasm-profile")
    if args.wasi_command is not None and args.wasm_profile is None and args.machine_profile is None:
        raise ValueError("--wasi-command requires --wasm-profile or --machine-profile")
    if args.wasi_command is None and (args.module_sha256 is not None or args.wasi_result):
        raise ValueError("--module-sha256 and --wasi-result require --wasi-command")
    if args.wasi_arg and args.wasi_command is None and not packaged_command:
        raise ValueError("--wasi-arg requires a WASI command or sample")
    native_command = args.machine_profile is not None and (packaged_command or args.wasi_command is not None)
    if args.wasi_fuel is not None and not (native_command or args.wasm_profile is not None and args.wasi_command is not None):
        raise ValueError("--wasi-fuel requires a WASI command profile")
    if args.wasi_imports_sha256 is not None and not (
            native_command or args.wasm_profile is not None and args.wasi_command is not None):
        raise ValueError("--wasi-imports-sha256 requires a WASI command profile")
    if args.wasi_inspect_imports and (args.wasm_profile is None or args.wasi_command is None):
        raise ValueError("--wasi-inspect-imports requires --wasm-profile and --wasi-command")
    if (args.wasi_reply_bytes is not None or args.wasi_result_sha256 is not None) and not native_command:
        raise ValueError("WASI reply limits and result pins require a WASI machine profile")
    if args.wasi_classification is not None and not native_command:
        raise ValueError("--wasi-classification requires a WASI machine profile")
    if args.wasi_stdin and args.wasi_command is None and not packaged_command:
        raise ValueError("--wasi-stdin requires a WASI command")
    if args.wasi_files and not (native_command or args.wasm_profile is not None and args.wasi_command is not None):
        raise ValueError("--wasi-files requires a WASI command profile")
    installation_action = selecting or args.status or args.install is not None
    release_action = installation_action or args.verify is not None
    qualification = None
    pin = args.manifest_sha256
    withdrawals = load_withdrawals(args.release_withdrawals, args.release_withdrawals_publisher_key,
                                   expected_sha256=args.release_withdrawals_sha256)
    if withdrawals is not None and not (release_action or args.machine_profile is not None):
        raise ValueError("release withdrawal checks require a deployment operation or Goal Machine profile")
    if args.qualification is not None:
        if not release_action:
            raise ValueError("qualification checks require verification, installation or release selection")
        key = load_publisher_key(args.qualification_publisher_key)
        qualification = read_signed_qualification(args.qualification, key, expected_sha256=args.qualification_sha256)
        approved = qualification.get("hosted_manifest_sha256")
        if not isinstance(approved, str) or re.fullmatch(r"[a-f0-9]{64}", approved) is None:
            raise ValueError("the signed qualification lacks a valid Hosted manifest SHA-256")
        if pin not in (None, approved):
            raise ValueError("the signed Hosted checksum manifest differs from its approval")
        pin = approved
    if installation_action and args.prefix is None:
        raise ValueError("--prefix is required for installation, status and release selection")
    if not installation_action and args.prefix is not None:
        raise ValueError("--prefix only applies to installation, status and release selection")
    publisher = None
    if args.publisher_key is not None and args.signing_key is None:
        if args.verify is None and args.wasm_profile is None and not installation_action:
            raise ValueError("--publisher-key requires a package build, verification, installation or Wasm profile")
        publisher = load_publisher_key(args.publisher_key)

    if args.machine_profile is not None:
        if args.native_bundle is None or args.native_sha256 is None or pin is None:
            raise ValueError("--machine-profile requires --native-bundle, --native-sha256 and --manifest-sha256")
        key = load_publisher_key(args.native_publisher_key) if args.native_publisher_key is not None else None
        native_qualification = None
        if args.native_qualification is not None:
            native_qualification = machine_qualification(
                args.native_qualification, load_publisher_key(args.native_qualification_publisher_key),
                expected_sha256=args.native_qualification_sha256,
            )
        wasi_goal = {name: value for name, value in (("arguments", args.wasi_arg or None),
                     ("fuel", args.wasi_fuel), ("reply_bytes", args.wasi_reply_bytes),
                     ("packaged_sample", args.wasi_sample),
                     ("classification", args.wasi_classification),
                     ("expected_imports_sha256", args.wasi_imports_sha256),
                     ("expected_result_sha256", args.wasi_result_sha256)) if value is not None}
        settings = {"publisher_key": key, "wasi_command": packaged_command, "wasi_stdin": args.wasi_stdin,
                    "wasi_files": args.wasi_files,
                    "wasi_goal": wasi_goal, "wasi_module": args.wasi_command, "module_pin": args.module_sha256,
                    "qemu_pin": args.qemu_sha256, "qemu_from_qualification": args.qemu_from_qualification,
                    "qemu_cpu_from_qualification": args.qemu_cpu_from_qualification,
                    "firecracker": args.firecracker_executable, "firecracker_pin": args.firecracker_sha256,
                    "firecracker_from_qualification": args.firecracker_from_qualification,
                    "qualification": native_qualification, "withdrawals": withdrawals}
        if args.native_store is not None:
            return archived_machine_profile(args.machine_profile, pin, args.native_bundle, args.native_sha256,
                                            args.native_store, args.require_archive_digest, **settings)
        return machine_profile(args.machine_profile, pin, args.native_bundle, args.native_sha256, **settings)
    if args.wasm_profile is not None:
        if args.launcher is None or pin is None:
            raise ValueError("--wasm-profile requires --launcher and --manifest-sha256")
        return wasm_profile(args.wasm_profile, pin, args.launcher,
                            file_counter=args.file_counter, file_words=args.file_words,
                            command=args.wasi_command, command_pin=args.module_sha256,
                            command_args=args.wasi_arg, command_stdin=args.wasi_stdin,
                            command_files=args.wasi_files,
                            command_result=args.wasi_result, command_fuel=args.wasi_fuel,
                            command_imports_pin=args.wasi_imports_sha256,
                            inspect_imports=args.wasi_inspect_imports, publisher_key=publisher)
    approval = {"publisher_key": publisher, "qualification": qualification, "withdrawals": withdrawals}
    if args.rollback:
        if pin is None or args.current_sha256 is None:
            raise ValueError("--rollback requires --manifest-sha256 and --current-sha256")
        return rollback_installation(args.prefix, pin, args.current_sha256, state=args.state, backup=backup,
                                     dry_run=args.dry_run, **approval)
    if args.select_installed:
        if pin is None:
            raise ValueError("--select-installed requires --manifest-sha256")
        return select_installed(args.prefix, pin, expected_current=args.current_sha256, state=args.state, backup=backup,
                                dry_run=args.dry_run, **approval)
    if args.status:
        return installation_status(args.prefix, pin, **approval)
    if args.install is not None:
        if pin is None:
            raise ValueError("--install requires --manifest-sha256")
        with open_hosted_release(args.install, qualification, args.require_archive_digest) as (bundle, archive):
            result = install_bundle(bundle, args.prefix, pin, activate=args.activate,
                                    expected_current=args.current_sha256, state=args.state, backup=backup, **approval)
            return result | archive
    if args.verify is not None:
        with open_hosted_release(args.verify, qualification, args.require_archive_digest) as (bundle, archive):
            return verify_bundle(bundle, pin, **approval) | archive

    if pin is not None:
        raise ValueError("--manifest-sha256 applies to verification, installation and profile generation")
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        raise ValueError("build the Hosted prototype on AMD64 Linux")
    bundle_dir = args.bundle_dir.resolve()
    revision = source_revision(bundle_dir)
    signer = release_signer(args.signing_key, args.publisher_key) if args.signing_key is not None else None
    binaries = build(args.target_dir.resolve())
    if args.verify_reproducible:
        check_rebuild(binaries)
    return assemble(bundle_dir, revision, binaries, archive=args.archive,
                    rebuild_verified=args.verify_reproducible, signer=signer)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path, default=ROOT / "target/hosted-release")
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--bundle-dir", type=Path)
    action.add_argument("--verify", type=Path, help="verify a Hosted bundle directory or archive")
    action.add_argument("--rollback", action="store_true", help="switch to the measured previous release")
    action.add_argument("--select-installed", action="store_true", help="activate a previously installed measured release")
    action.add_argument("--status", action="store_true", help="verify the selected Hosted release")
    action.add_argument("--install", type=Path, help="install a Hosted bundle directory or archive under a user prefix")
    action.add_argument("--machine-profile", type=Path, help="print a pinned packaged AMD64 Goal Machine profile")
    action.add_argument("--wasm-profile", type=Path, help="print a pinned portable worker profile")
    parser.add_argument("--native-bundle", type=Path)
    parser.add_argument("--native-store", type=Path, help="retain a verified native guest archive for the machine profile")
    parser.add_argument("--native-sha256")
    parser.add_argument("--native-publisher-key", type=Path, help="trusted publisher key for a native bundle")
    runtime_options = parser.add_mutually_exclusive_group()
    runtime_options.add_argument("--qemu-sha256", help="pin the QEMU executable used by a Hosted Goal Machine")
    runtime_options.add_argument("--qemu-from-qualification", action="store_true", help="use the signed Hosted KVM QEMU digest")
    runtime_options.add_argument("--qemu-cpu-from-qualification", action="store_true",
                                 help="use the signed QEMU executable and AMD64 KVM CPU measurements")
    runtime_options.add_argument("--firecracker-sha256", type=digest_argument,
                                 help="pin the Firecracker executable used by a Hosted Goal Machine")
    runtime_options.add_argument("--firecracker-from-qualification", action="store_true",
                                 help="use the signed Firecracker executable digest")
    parser.add_argument("--firecracker-executable", type=Path, help="select the Firecracker binary for the Hosted Goal Machine")
    parser.add_argument("--native-qualification", type=Path, help="require a signed report for the native guest release")
    parser.add_argument("--native-qualification-publisher-key", type=Path, help="approved Ed25519 key for the native deployment report")
    parser.add_argument("--native-qualification-sha256", type=digest_argument, help="pin the reviewed native qualification report")
    parser.add_argument("--packaged-wasi-command", action="store_true", help="run the WASI command in the native bundle")
    parser.add_argument("--wasi-sample", choices=PORTABLE_SCORE_INPUTS,
                        help="run a named sample from the native bundle in a Goal Machine")
    parser.add_argument("--launcher", type=Path)
    workload = parser.add_mutually_exclusive_group()
    workload.add_argument("--file-counter", action="store_true", help="count bytes from pinned stdin")
    workload.add_argument("--file-words", action="store_true", help="count words in at most 40 approved stdin bytes")
    workload.add_argument("--wasi-command", type=Path, help="use a user-supplied WASI command module")
    parser.add_argument("--module-sha256", help="pin the exact WASI command module")
    parser.add_argument("--wasi-arg", action="append", default=[], help="append one explicit WASI command argument")
    parser.add_argument("--wasi-classification", choices=("confidential", "internal"), help="classify a WASI Goal Machine")
    command_input = parser.add_mutually_exclusive_group()
    command_input.add_argument("--wasi-stdin", action="store_true", help="bind the approved goal input to command stdin")
    command_input.add_argument("--wasi-files", action="store_true",
                               help="expose the approved newc archive as a read-only WASI directory")
    parser.add_argument("--wasi-result", action="store_true", help="return binary WASI status and stdout from the Linux worker")
    parser.add_argument("--wasi-fuel", type=int, help="set the WASI command's instruction and byte-copy allowance")
    parser.add_argument("--wasi-imports-sha256", type=digest_argument, help="approve the command's exact declared WASI imports")
    parser.add_argument("--wasi-inspect-imports", action="store_true", help="generate a profile that inspects a pinned command's imports")
    parser.add_argument("--wasi-reply-bytes", type=int, help="limit the WASI machine's total reply bytes")
    parser.add_argument("--wasi-result-sha256", help="require an exact SHA-256 for the WASI machine reply")
    parser.add_argument("--prefix", type=Path)
    parser.add_argument("--state", type=Path, help="verify the stopped goal ledger before selecting a package")
    parser.add_argument("--state-backup", type=Path, help="require a verified backup of the stopped goal ledger")
    parser.add_argument("--state-backup-sha256", help="approved SHA-256 of the backup manifest")
    parser.add_argument("--current-sha256", help="pin the installed release being replaced")
    parser.add_argument("--manifest-sha256")
    parser.add_argument("--signing-key", type=Path, help="OpenSSH Ed25519 key for a Hosted bundle")
    parser.add_argument("--publisher-key", type=Path, help="trusted OpenSSH Ed25519 public key")
    parser.add_argument("--qualification", type=Path, help="require a signed paired deployment report for the target release")
    parser.add_argument("--qualification-publisher-key", type=Path, help="approved Ed25519 key for the deployment report")
    parser.add_argument("--qualification-sha256", type=digest_argument, help="pin the reviewed qualification report")
    parser.add_argument("--require-archive-digest", action="store_true", help="match the compressed release to its signed measurement")
    add_withdrawal_options(parser)
    parser.add_argument("--archive", action="store_true", help="also emit a deterministic tar.gz")
    parser.add_argument("--verify-reproducible", action="store_true", help="compare two independent binary builds")
    parser.add_argument("--activate", action="store_true", help="select the verified installation as current")
    parser.add_argument("--dry-run", action="store_true", help="check an installed release selection or rollback")
    args = parser.parse_args()
    try:
        result = run_release_command(args)
        print(result if isinstance(result, Path) else json.dumps(result, sort_keys=True))
    except (OSError, ValueError, TypeError, sqlite3.Error) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
