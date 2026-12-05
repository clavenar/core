"""Build a native release ELF and optionally assemble a boot bundle."""

import argparse
from fcntl import LOCK_EX, flock
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
from shlex import join
from shutil import copyfile
from struct import pack
from subprocess import check_output, run
import sys
from tempfile import TemporaryDirectory
import tomllib


from amd64_media import build_uefi_media


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "platforms" / "qemu-riscv64-virt"))
from bundle_archive import package_archive
from boot_images import digest_argument
from machine_checkpoint import EMPTY_CHECKPOINT
from machine_artifact import EMPTY_EXTENDED_TREE, EMPTY_TREE, TREE_FILE_MAX_BYTES
from boot_bundle import (
    APPROVED_WASI_COMMAND, APPROVED_WASI_INPUT, NATIVE_ABI_PROBE_ELF,
    NATIVE_READ_GRANT_ELF, NATIVE_SDK_ARCHIVE, NATIVE_SDK_MAX_BYTES, PORTABLE_SCORE_INPUTS,
    PORTABLE_MAX_FUEL, PORTABLE_MODULE_BYTES, PORTABLE_STDIN_BYTES, PORTABLE_WORKER_ELF, PUBLICATION_PROGRAMS,
    RELEASE_SIGNATURE, RELEASE_SIGNATURE_NAMESPACE, boot_bundle, load_publisher_key, native_bundle_directory,
    read_approved_command, read_approved_stdin, read_limited, validate_compatible_abi_versions,
)
from ssh_signatures import sign as sign_ssh
from native_sdk import build_score_module, build_sdk
from release_archive import publish_bundle
from rv64_image import build_rv64_image, build_uboot_media
from qemu_native import (
    NETWORK_PEERS, TARGETS, UNLEASHED_SD_HARTS, UNLEASHED_SD_MEMORY_MIB, UNLEASHED_SD_TCG_THREAD,
    machine, sd_arguments, virtio,
)
from uboot_media import SD_INPUT_MAX_BYTES
from unleashed_sd import (
    FDT_MAGIC, FIT_MAX_BYTES, SD_IMAGE, SD_SPL, SPL_MAX_BYTES, TREE_BYTES,
    build_image as build_unleashed_sd, tree_journal_receipt,
)
from qemu_artifacts import (
    build_cargo_example, build_wasm_fixture, build_wasm_module, native_abi_sha256,
    native_network_cases_sha256, native_policy_cases, newc_archive, policy_cases_sha256,
)


def build(target_dir, profile, network, arch):
    env = os.environ.copy()
    env.pop("CLV_NET_PROFILE", None)
    env.pop("CLV_RELEASE_NET_INPUTS", None)
    features = []
    if profile is not None:
        env["CLV_NET_PROFILE"] = str(profile)
        env["CLV_RELEASE_NET_INPUTS"] = ":".join(
            (network["profile_sha256"], *network["trust_anchor_sha256"].values())
        )
        features = ["--features", "tls-probe"]
    cargo_home = ROOT / Path(env.get("CARGO_HOME", Path.home() / ".cargo"))
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join((
        f"--remap-path-prefix={ROOT}=/clavenar",
        f"--remap-path-prefix={cargo_home.resolve()}=/cargo",
        f"--remap-path-prefix={target_dir}=/build",
    ))
    linker = ["-C", f"link-arg=-T{ROOT / 'native/linker/riscv64.ld'}", "-C", "link-arg=--no-relax"]
    run([
        "cargo", "rustc", "--locked", "--manifest-path", "native/kernel/Cargo.toml",
        "--target", TARGETS[arch], "--target-dir", str(target_dir), "--release", *features,
        "--", *(linker if arch == "rv64" else []), "-C", "strip=symbols",
    ], cwd=ROOT, env=env, check=True)
    return target_dir / TARGETS[arch] / "release" / "clavenar-kernel"


def source_revision(staging=None):
    status = ["git", "status", "--porcelain", "--untracked-files=normal"]
    if staging is not None and staging.is_relative_to(ROOT):
        # A caller may choose a bundle directory inside the checkout.
        status.extend(["--", ".", f":(top,exclude,literal){staging.relative_to(ROOT)}"])
    if check_output(status, cwd=ROOT):
        raise SystemExit("Build the boot bundle from a clean Git checkout.")
    return check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()


def package_version(manifest):
    with (ROOT / manifest).open("rb") as source:
        return tomllib.load(source)["package"]["version"]


def compatible_abi_versions(current):
    versions = (ROOT / "crates/clv-abi/compatible-versions.txt").read_text(encoding="ascii").splitlines()
    return validate_compatible_abi_versions(versions, current)


def portable_module(directory, name):
    if name in PORTABLE_SCORE_INPUTS:
        return build_score_module(directory, name)
    if name in ("text_rank", "text_bytes", "text_words"):
        return build_wasm_module(directory, name, ROOT / "userspace/portable" / f"{name}.rs")
    return build_wasm_fixture(directory, name)


def write_score_input(directory, name):
    path = directory / PORTABLE_SCORE_INPUTS[name]
    if name == "float_score":
        weights = [0.75, -1.25, 2.0, 0.5] * 16
        features = [0.5, -0.5, 0.25, -0.25] * 16
        data = pack("<128f", *weights, *features)
    elif name == "network_score":
        features = [256, -256, 512, -512] * 16
        hidden_rows = ([1, 0, 1, 0], [0, 1, 0, 1], [0, 0, 2, 0], [-2, 0, 0, -1])
        hidden_weights = [weight for row in hidden_rows for weight in row * 16]
        hidden_biases = (0, 256, 2048, 4096)
        class_weights = (2, -1, 1, 0, 1, 2, -1, 1, 0, 0, 1, 2)
        class_biases = (-5, 3, 7)
        data = pack("<8s64h256b4i12h3i", b"CLVQNN02", *features, *hidden_weights, *hidden_biases,
                    *class_weights, *class_biases)
    else:
        weights = [n % 7 - 3 for n in range(64)]
        features = [n - 32 for n in range(64)]
        data = pack("<128h", *weights, *features)
    path.write_bytes(data)
    return path


def network_inputs(profile):
    profile_bytes = profile.read_bytes()
    settings = tomllib.loads(profile_bytes.decode())
    anchors = {}
    for section in NETWORK_PEERS.values():
        if section in settings:
            path = profile.parent / settings[section]["ca_der"]
            with path.open("rb") as certificate:
                anchors[section] = file_digest(certificate, "sha256").hexdigest()
    return {"profile_sha256": sha256(profile_bytes).hexdigest(), "trust_anchor_sha256": anchors}


def confirm_rebuild(image, profile, network, arch):
    with TemporaryDirectory(prefix="clavenar-rebuild-") as directory:
        second = build(Path(directory), profile, network, arch)
        with image.open("rb") as first_elf, second.open("rb") as second_elf:
            if file_digest(first_elf, "sha256").digest() != file_digest(second_elf, "sha256").digest():
                raise SystemExit("The ELF differs from an independent release build.")
    print("The independent build produced the same ELF.", file=sys.stderr)


def bundled_workers(directory, arch, organizer):
    examples = {b"external.elf": "wasm_const"}
    if organizer:
        examples[b"external2.elf"] = "stage_rename"
    return {entry: build_cargo_example(directory, example, target=TARGETS[arch]).read_bytes()
            for entry, example in examples.items()}


def bundle(image, directory, revision, network, rebuild_verified, arch, *, uefi_media=False, uboot_media=False,
           signer=None, approved_command=None, approved_input=None, approved_imports=None, archive=False,
           approved_input_files=False,
           unleashed_firmware=None, unleashed_input=None, unleashed_gem_loopback=False, unleashed_tree=None,
           unleashed_scratch=False, unleashed_writable_tree=False, unleashed_gem_network=False):
    version = package_version("native/kernel/Cargo.toml")
    suffix = "-tls" if network is not None else ""
    label = "riscv64" if arch == "rv64" else arch
    name = f"clavenar-{label}-{version}{suffix}"
    media_suffix = "-uefi" if uefi_media else "-uboot" if uboot_media else ""
    if unleashed_firmware is not None:
        media_suffix = "-unleashed-sd"
    destination = directory / (name + media_suffix)
    if destination.exists():
        raise SystemExit(f"Bundle already exists at {destination}")
    archive_path = destination.with_name(destination.name + ".tar.gz")
    if archive and archive_path.exists():
        raise SystemExit(f"Archive already exists at {archive_path}")
    directory.mkdir(parents=True, exist_ok=True)
    with (ROOT / "rust-toolchain.toml").open("rb") as source:
        toolchain = tomllib.load(source)["toolchain"]["channel"]
    abi = package_version("crates/clv-abi/Cargo.toml")
    metadata = {
        "abi_version": abi,
        "abi_source_sha256": native_abi_sha256(),
        "compatible_abi_versions": compatible_abi_versions(abi),
        "native_policy_cases_sha256": policy_cases_sha256(native_policy_cases()),
        "native_network_cases_sha256": native_network_cases_sha256(),
        "git_revision": revision,
        "kernel_version": version,
        "rust_toolchain": toolchain,
        "target": TARGETS[arch],
        "wasi_stream_input": "stdin.bin",
        "portable_initrd": "portable.cpio",
        "portable_module_max_bytes": PORTABLE_MODULE_BYTES,
        "portable_stdin_max_bytes": PORTABLE_STDIN_BYTES,
        "portable_fuel_max_steps": PORTABLE_MAX_FUEL,
        "portable_command_files": 1,
        "wasi_hex_arguments": 1,
        "ramfs_journal_template": "ramfs-tree.img",
        "hex_file_grants": True,
        "relative_file_creation": True,
        "native_checkpoint_status": 1,
        "native_resource_checkpoint": True,
        "native_model_checkpoint": True,
        "native_model_checkpoint_usage": True,
        "native_model_checkpoint_ceiling": True,
        "protected_wasm_reply": 1,
        "internal_boot_input": 1,
        "confidential_boot_input": 1,
        "secret_boot_input": 1,
        "offline_goal_policy": 1,
        "goal_create_layouts": 1,
        "goal_create_support": {"layout_bitmap": 0x1fff, "egress_bitmap": 0x3f, "maximum_request_bytes": 296},
        "reflex_recipe": 1,
        "extended_tree_template": "ramfs-extended.img",
        "local_checkpoint_template": "local-checkpoint.img",
    }
    if arch == "amd64":
        metadata["microvm_virtio_block"] = True
        metadata["firecracker_pvh"] = True
    if network is not None:
        metadata["kernel_features"] = ["tls-probe"]
        metadata["network_profile"] = network
    if rebuild_verified:
        metadata["rebuild_verified"] = True
        if archive:
            metadata["archive_rebuild_verified"] = True

    with TemporaryDirectory(prefix=".clavenar-release-", dir=directory) as staging:
        output = Path(staging) / destination.name
        output.mkdir()
        copyfile(ROOT / "Cargo.lock", output / "Cargo.lock")
        elf = output / f"{name}.elf"
        copyfile(image, elf)
        if arch == "rv64":
            flat = build_rv64_image(elf)
            boot_image = elf.with_suffix(".Image")
            boot_image.write_bytes(flat)
            metadata["rv64_image"] = {"file": boot_image.name, "format": "riscv-image-v0.2",
                                     "sha256": sha256(flat).hexdigest()}
        if network is not None:
            for capability, plan_revision, plan in (
                ("native_organizer", "organize-file@5", "organize-file-v5.toml"),
                ("native_model_search", "find-greeting@9", "find-greeting-v9.toml"),
            ):
                definition = (ROOT / "userspace/hello/definitions" / plan).read_bytes()
                (output / plan).write_bytes(definition)
                metadata[capability] = {"definition": plan_revision, "plan_file": plan,
                                        "plan_sha256": sha256(definition).hexdigest()}
        (output / metadata["ramfs_journal_template"]).write_bytes(EMPTY_TREE)
        (output / metadata["extended_tree_template"]).write_bytes(EMPTY_EXTENDED_TREE)
        (output / metadata["local_checkpoint_template"]).write_bytes(EMPTY_CHECKPOINT)
        modules = {}
        for field, fixture in (
            ("wasm_fixture", "lookup"),
            ("wasi_stdout_fixture", "stdout"),
            ("wasi_stream_fixture", "stream"),
            ("wasi_command_fixture", "command"), ("local_rank_model", "text_rank"),
            *((f"{model}_module", model) for model in PORTABLE_SCORE_INPUTS),
            ("text_words_module", "text_words"),
        ):
            module = portable_module(output, fixture)
            modules[fixture] = module
            metadata[field] = module.name
            metadata[f"{field}_sha256"] = sha256(module.read_bytes()).hexdigest()
        file_counter = portable_module(output, "text_bytes")
        metadata["text_bytes_module"] = file_counter.name
        metadata["text_bytes_module_sha256"] = sha256(file_counter.read_bytes()).hexdigest()
        metadata["file_counter_input_bytes"] = TREE_FILE_MAX_BYTES
        stream_input = b"AB\n"
        stream_input_pin = sha256(stream_input).hexdigest()
        (output / metadata["wasi_stream_input"]).write_bytes(stream_input)
        metadata["wasi_stream_input_sha256"] = stream_input_pin
        input_assets = [(f"wasm/{metadata['wasi_stream_input']}".encode("ascii"), stream_input)]
        for model in PORTABLE_SCORE_INPUTS:
            sample = write_score_input(output, model)
            data = sample.read_bytes()
            metadata[f"{model}_input"] = sample.name
            metadata[f"{model}_input_sha256"] = sha256(data).hexdigest()
            input_assets.append((f"wasm/{sample.name}".encode("ascii"), data))
        cargo = Path(staging) / "cargo"
        sdk_examples = {}
        sdk_pins = {}
        examples = {"abi_probe": NATIVE_ABI_PROBE_ELF, "read_grant": NATIVE_READ_GRANT_ELF, **PUBLICATION_PROGRAMS}
        for example, file in examples.items():
            executable = build_cargo_example(cargo, example, target=TARGETS[arch]).read_bytes()
            sdk_examples[example] = executable
            (output / file).write_bytes(executable)
            sdk_pins[file] = sha256(executable).hexdigest()
        metadata["native_abi_probe_sha256"] = sdk_pins[NATIVE_ABI_PROBE_ELF]
        metadata["native_wasm_interpreter_probe"] = 1
        metadata["native_wasm_module_limits_probe"] = 1
        metadata["native_wasm_launch_limits_probe"] = 1
        metadata["native_wasi_command_imports_probe"] = 1
        metadata["native_wasi_import_digest_probe"] = 1
        metadata["native_read_grant_sha256"] = sdk_pins[NATIVE_READ_GRANT_ELF]
        metadata["publication_programs"] = {file: sdk_pins[file] for file in PUBLICATION_PROGRAMS.values()}
        sdk = output / NATIVE_SDK_ARCHIVE
        build_sdk(ROOT, sdk)
        sdk_bytes = sdk.read_bytes()
        if len(sdk_bytes) > NATIVE_SDK_MAX_BYTES:
            raise SystemExit("The native SDK archive exceeds its release limit.")
        metadata["native_sdk_sha256"] = sha256(sdk_bytes).hexdigest()
        workers = bundled_workers(cargo, arch, network is not None)
        portable_worker = workers[b"external.elf"]
        worker_pin = sha256(portable_worker).hexdigest()
        (output / PORTABLE_WORKER_ELF).write_bytes(portable_worker)
        if network is not None:
            metadata["native_organizer"]["worker_sha256"] = sha256(workers[b"external2.elf"]).hexdigest()
        if approved_command is not None:
            name = f"{APPROVED_WASI_COMMAND}.wasm"
            (output / name).write_bytes(approved_command)
            metadata["approved_wasi_command"] = name
            metadata["approved_wasi_command_sha256"] = sha256(approved_command).hexdigest()
            if approved_imports is not None:
                metadata["approved_wasi_command_imports_sha256"] = approved_imports
            input_assets.append((f"wasm/{name}".encode("ascii"), approved_command))
        if approved_input is not None:
            (output / APPROVED_WASI_INPUT).write_bytes(approved_input)
            metadata["approved_wasi_input"] = APPROVED_WASI_INPUT
            metadata["approved_wasi_input_sha256"] = sha256(approved_input).hexdigest()
            if approved_input_files:
                metadata["approved_wasi_input_format"] = "newc"
            input_assets.append((f"wasm/{APPROVED_WASI_INPUT}".encode("ascii"), approved_input))
        assets = [(f"wasm/{path.name}".encode("ascii"), path.read_bytes()) for path in modules.values()]
        archive = newc_archive((*workers.items(), *assets, *input_assets))
        initrd = output / metadata["portable_initrd"]
        initrd.write_bytes(archive)
        metadata["portable_initrd_sha256"] = sha256(archive).hexdigest()
        metadata["portable_worker_sha256"] = worker_pin
        metadata["wasi_command_import_approval"] = 2 if approved_imports is not None else 1
        if rebuild_verified:
            with TemporaryDirectory(prefix="clavenar-wasm-rebuild-") as rebuild_dir:
                rebuilt_assets = []
                for fixture, module in modules.items():
                    second = portable_module(Path(rebuild_dir), fixture)
                    rebuilt = second.read_bytes()
                    if module.read_bytes() != rebuilt:
                        raise SystemExit(f"{module.name} differs from an independent release build.")
                    rebuilt_assets.append((f"wasm/{module.name}".encode("ascii"), rebuilt))
                repeated_counter = portable_module(Path(rebuild_dir), "text_bytes")
                if repeated_counter.read_bytes() != file_counter.read_bytes():
                    raise SystemExit("The portable file counter differs from an independent release build.")
                rebuilt_cargo = Path(rebuild_dir) / "cargo"
                rebuilt_sdk = Path(rebuild_dir) / NATIVE_SDK_ARCHIVE
                rebuilt_examples = build_sdk(ROOT, rebuilt_sdk, example_target=TARGETS[arch], examples=sdk_examples)
                for model in PORTABLE_SCORE_INPUTS:
                    if rebuilt_examples.pop(model) != modules[model].read_bytes():
                        raise SystemExit(f"The native SDK did not reproduce {modules[model].name}.")
                    metadata[f"native_sdk_{model}_rebuild_verified"] = True
                if rebuilt_examples != sdk_examples:
                    raise SystemExit("The native SDK did not reproduce the packaged executables.")
                if rebuilt_sdk.read_bytes() != sdk_bytes:
                    raise SystemExit("The native SDK differs from an independent release build.")
                metadata["native_sdk_rebuild_verified"] = True
                rebuilt_workers = bundled_workers(rebuilt_cargo, arch, network is not None)
                if workers != rebuilt_workers:
                    raise SystemExit("The packaged workers differ from an independent release build.")
                if archive != newc_archive((*rebuilt_workers.items(), *rebuilt_assets, *input_assets)):
                    raise SystemExit("The portable initrd differs from an independent release build.")
            metadata["portable_initrd_rebuild_verified"] = True
        if uboot_media:
            boot_image = elf.with_suffix(".Image")
            source_date = int(check_output(["git", "show", "-s", "--format=%ct", revision], cwd=ROOT))
            gem_boot_data = unleashed_gem_network and network is not None
            media_options = {"source_date": source_date, "revision": revision, "sd_input": unleashed_input,
                             "gem_loopback": unleashed_gem_loopback, "gem_network": unleashed_gem_network,
                             "gem_boot_data": gem_boot_data}
            media = build_uboot_media(output, boot_image, initrd, **media_options)
            with media.open("rb") as source:
                digest = file_digest(source, "sha256").hexdigest()
            metadata["uboot_media"] = {"file": media.name, "format": "extlinux-fat", "sha256": digest}
            if rebuild_verified:
                with TemporaryDirectory(prefix="clavenar-media-rebuild-", dir=staging) as rebuild:
                    second = build_uboot_media(Path(rebuild), boot_image, initrd, **media_options)
                    with second.open("rb") as source:
                        if file_digest(source, "sha256").hexdigest() != digest:
                            raise SystemExit("The RV64 U-Boot volume differs from an independent media build.")
                metadata["uboot_media_rebuild_verified"] = True
            if unleashed_firmware is not None:
                spl, fit = unleashed_firmware
                (output / SD_SPL).write_bytes(spl)
                volume = media.read_bytes()
                sd_options = {"tree": unleashed_tree, "scratch": unleashed_scratch, "writable_tree": unleashed_writable_tree}
                receipt = build_unleashed_sd(output / SD_IMAGE, spl, fit, volume, **sd_options)
                metadata["unleashed_sd"] = receipt | {"tcg_thread": UNLEASHED_SD_TCG_THREAD}
                if unleashed_tree is not None and not unleashed_writable_tree:
                    metadata["unleashed_tree_audit"] = 2
                if unleashed_gem_loopback:
                    metadata["unleashed_gem_loopback"] = True
                if unleashed_gem_network:
                    metadata["unleashed_gem_network"] = True
                if gem_boot_data:
                    metadata["unleashed_gem_boot_data"] = True
                if unleashed_input is not None:
                    metadata["unleashed_input"] = {"bytes": len(unleashed_input),
                                                    "sha256": sha256(unleashed_input).hexdigest()}
                if rebuild_verified:
                    with TemporaryDirectory(prefix="clavenar-sd-rebuild-", dir=staging) as rebuild:
                        if build_unleashed_sd(Path(rebuild) / SD_IMAGE, spl, fit, volume, **sd_options) != receipt:
                            raise SystemExit("The HiFive Unleashed SD image differs from an independent media build.")
                    metadata["unleashed_sd_rebuild_verified"] = True
        if uefi_media:
            source_date = int(check_output(["git", "show", "-s", "--format=%ct", revision], cwd=ROOT))
            media_options = {"source_date": source_date, "revision": revision}
            media = build_uefi_media(output, elf, initrd, **media_options)
            with media.open("rb") as source:
                digest = file_digest(source, "sha256").hexdigest()
            metadata["boot_media"] = {"file": media.name, "firmware": "uefi", "sha256": digest}
            if rebuild_verified:
                with TemporaryDirectory(prefix="clavenar-media-rebuild-", dir=staging) as rebuild:
                    second = build_uefi_media(Path(rebuild), elf, initrd, **media_options)
                    with second.open("rb") as source:
                        if file_digest(source, "sha256").hexdigest() != digest:
                            raise SystemExit("The AMD64 ISO differs from an independent media build.")
                metadata["boot_media_rebuild_verified"] = True
        (output / "build.json").write_text(json.dumps(metadata, indent=2) + "\n")
        launch = join([*machine(arch), "-smp", "1", "-m", "128M", "-nographic", "-nic", "none",
                       "-kernel", elf.name, "-initrd", initrd.name])
        disk_launch = launch + " " + join([
            "-drive", "file=ramfs-work.img,format=raw,if=none,id=journal,cache=writeback",
            "-device", virtio(arch, "blk", "drive=journal"),
        ])
        instructions = (
            "Run these commands from this directory on a host with QEMU.\n\n"
            "sha256sum -c SHA256SUMS\n"
            f"{launch}\n\n"
            f"Expect Clavenar kernel booted (v{version}) and the clsh> prompt.\n"
            "Type help for shell commands. Press Ctrl+a, then x, to exit QEMU.\n"
            "\nAt clsh>, check the mounted boot files and run the pinned stream example.\n"
            "ls /initrd\n"
            f"goal create --agent-sha256 {worker_pin} --read-under /initrd "
            f"--read-bytes {modules['stream'].stat().st_size + len(stream_input)} --reply-bytes 7\n"
            "goal grant-file --directory /initrd\n"
            f"agent run external --wasm-file {modules['stream'].name} "
            f"--module-sha256 {metadata['wasi_stream_fixture_sha256']} --fuel 96 "
            f"--wasi-stdin {metadata['wasi_stream_input']} --stdin-sha256 {stream_input_pin} --wasi-stdout\n"
            "wait external\n"
            "recv external\n"
            "goal close\n"
            '\nExpect Wasm result 0 and Wasm stdout "AB\\n".\n'
            "\nRun the WASI command with an explicit argument and captured stdout.\n"
            f"goal create --agent-sha256 {worker_pin} --read-under /initrd "
            f"--read-bytes {modules['command'].stat().st_size} --reply-bytes 10\n"
            "goal grant-file --directory /initrd\n"
            f"agent run external --wasm-file {modules['command'].name} "
            f"--module-sha256 {metadata['wasi_command_fixture_sha256']} "
            '--fuel 192 --wasi-command --wasi-arg "portable demo" --wasi-stdout\n'
            "wait external\n"
            "recv external\n"
            "goal close\n"
            '\nExpect worker exit 1, WASI exit status 134 and Wasm stdout "exit!\\n".\n'
            "\nRun the pinned local classifier with greeting and farewell token counts.\n"
            f"goal create --agent-sha256 {worker_pin} --read-under /initrd "
            f"--read-bytes {modules['text_rank'].stat().st_size} --reply-bytes 4\n"
            "goal grant-file --directory /initrd\n"
            f"agent run external --wasm-file text_rank.wasm --module-sha256 {metadata['local_rank_model_sha256']} "
            "--fuel 32 4 1\nwait external\nrecv external\ngoal close\n"
            "\nExpect Wasm result 9. Negative values favor farewells, and zero is a tie.\n"
            "\nUse a copy of the blank RamFS journal for reviewed durable publication.\n"
            "cp ramfs-tree.img ramfs-work.img\n"
            f"{disk_launch}\n"
            "\nExpect durable rename journal ready and the portable files under /initrd.\n"
            "Keep ramfs-work.img for the next boot.\n"
            "\nUse the extended template to retain up to eight mutable files.\n"
            "cp ramfs-extended.img ramfs-extended-work.img\n"
            f"{disk_launch.replace('ramfs-work.img', 'ramfs-extended-work.img')}\n"
            "\nFor a protected local search checkpoint, start with a private copy.\n"
            "cp local-checkpoint.img search-work.img\n"
            f"{disk_launch.replace('ramfs-work.img', 'search-work.img')}\n"
            "Expect agent checkpoint journal ready. Keep search-work.img for a later boot.\n"
        )
        if approved_command is not None:
            reads = len(approved_command)
            import_options = f" --wasi-imports-sha256 {approved_imports}" if approved_imports is not None else ""
            input_options = ""
            if approved_input is not None:
                reads += len(approved_input)
                input_kind = "files" if approved_input_files else "stdin"
                input_options = (f" --wasi-{input_kind} {APPROVED_WASI_INPUT} "
                                 f"--stdin-sha256 {metadata['approved_wasi_input_sha256']}")
            instructions += (
                "\nRun the approved WASI command in an offline goal.\n"
                f"goal create --egress offline --agent-sha256 {worker_pin} --read-under /initrd "
                f"--read-bytes {reads} --reply-bytes 64\n"
                "goal grant-file --directory /initrd\n"
                f"agent run external --wasm-file {metadata['approved_wasi_command']} "
                f"--module-sha256 {metadata['approved_wasi_command_sha256']} --wasi-command "
                f"--wasi-stdout{input_options}{import_options}\n"
                "wait external\nrecv external\ngoal close\n"
            )
        if uefi_media:
            instructions += (
                "\nBoot clavenar-amd64-uefi.iso with AMD64 UEFI firmware and a serial console.\n"
                "See Boot the AMD64 UEFI image in the Core README for a QEMU command.\n"
            )
        if uboot_media:
            instructions += (
                "\nAttach clavenar-riscv64-uboot.img to RV64 U-Boot as a read-only boot volume.\n"
                "See Boot the RV64 U-Boot volume in the Core README for a QEMU command.\n"
            )
        if unleashed_firmware is not None:
            sd_launch = join([*machine("rv64", board="sifive_u", sd_spl=SD_SPL, sd_tcg_thread=UNLEASHED_SD_TCG_THREAD),
                              "-smp", str(UNLEASHED_SD_HARTS), "-m", f"{UNLEASHED_SD_MEMORY_MIB}M",
                              "-nographic", "-nic", "none", *sd_arguments(SD_IMAGE)])
            instructions += f"\nBoot the HiFive Unleashed SD image with QEMU 10.2.2.\n{sd_launch}\n"
        if network is not None:
            instructions += (
                "\nFor native HTTPS, attach VirtIO-net and VirtIO RNG and route the configured peers.\n"
                "A managed TLS launch can attach a TAP and retain one settled MCP checkpoint.\n"
                "The native-organize goal uses the measured external2 ELF and organizer plan.\n"
                "Run it with --native-tap and --retain-tree to keep a reviewed publication.\n"
                "See Run and recover a native organizer publication in docs/qemu-walkthroughs.md.\n"
            )
        (output / "BOOT.txt").write_text(instructions)
        checksums = []
        for path in sorted(output.iterdir()):
            with path.open("rb") as artifact:
                checksums.append(f"{file_digest(artifact, 'sha256').hexdigest()}  {path.name}\n")
        manifest = "".join(checksums).encode("ascii")
        (output / "SHA256SUMS").write_bytes(manifest)
        if signer is not None:
            private_key, publisher_key = signer
            signature = sign_ssh(manifest, private_key, RELEASE_SIGNATURE_NAMESPACE)
            (output / RELEASE_SIGNATURE).write_bytes(signature)
            boot_bundle(output, publisher_key=publisher_key)
        packed = None
        if archive:
            files = {path.name: path for path in output.iterdir()}
            for path in files.values():
                path.chmod(0o644)
            packed = Path(staging) / archive_path.name
            package_archive(output, packed, files)
            if rebuild_verified:
                repeated = Path(staging) / "independent.tar.gz"
                package_archive(output, repeated, files)
                with packed.open("rb") as first, repeated.open("rb") as second:
                    if file_digest(first, "sha256").digest() != file_digest(second, "sha256").digest():
                        raise SystemExit("The independently packed native archives differ.")
        if source_revision(Path(staging)) != revision:
            raise SystemExit("The Git revision changed during the release build.")
        publish_bundle(output, destination, packed)
    return destination


def release_signer(private_key, publisher_key):
    public = publisher_key or private_key.with_name(private_key.name + ".pub")
    return private_key.resolve(), load_publisher_key(public)


def verify_bundle(path, publisher_key):
    with native_bundle_directory(path) as directory:
        verified = boot_bundle(directory, publisher_key=publisher_key)
    return {"arch": verified.arch, **verified.identity}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=TARGETS, default="rv64", help="native architecture")
    parser.add_argument("--target-dir", type=Path, help="directory for Cargo build artifacts")
    parser.add_argument("--bundle-dir", type=Path, help="directory for the versioned boot bundle")
    parser.add_argument("--archive", action="store_true", help="also write a versioned .tar.gz archive")
    parser.add_argument("--network-profile", type=Path, help="TOML profile for a native TLS build")
    parser.add_argument("--uefi-media", action="store_true", help="include an AMD64 UEFI boot ISO in the bundle")
    parser.add_argument("--uboot-media", action="store_true", help="include a FAT boot volume for RV64 U-Boot")
    parser.add_argument("--unleashed-spl", type=Path, help="include this HiFive Unleashed SPL in a bootable SD image")
    parser.add_argument("--unleashed-spl-sha256", type=digest_argument, help="pin the HiFive Unleashed SPL")
    parser.add_argument("--unleashed-fit", type=Path, help="include this OpenSBI and U-Boot FIT in the SD image")
    parser.add_argument("--unleashed-fit-sha256", type=digest_argument, help="pin the HiFive Unleashed firmware FIT")
    parser.add_argument("--unleashed-input", type=Path, help="place a file in the HiFive Unleashed boot volume")
    parser.add_argument("--unleashed-input-sha256", type=digest_argument, help="pin the HiFive Unleashed boot input")
    parser.add_argument("--unleashed-tree", type=Path, help="restore this extended RamFS journal on Unleashed SD boot")
    parser.add_argument("--unleashed-tree-sha256", type=digest_argument, help="pin the Unleashed SD journal image")
    parser.add_argument("--unleashed-writable-tree", action="store_true",
                        help="include a writable extended journal on the HiFive Unleashed SD image")
    gem_mode = parser.add_mutually_exclusive_group()
    gem_mode.add_argument("--unleashed-gem-loopback", action="store_true",
                          help="enable the HiFive Unleashed local Ethernet DMA check on SD boot")
    gem_mode.add_argument("--unleashed-gem-network", action="store_true",
                          help="start the HiFive Unleashed native Ethernet service on SD boot")
    parser.add_argument("--unleashed-sd-scratch", action="store_true",
                        help="include a blank HiFive Unleashed SD marker fixture")
    parser.add_argument("--wasi-command", type=Path, help="include a user-supplied WASI command module")
    parser.add_argument("--module-sha256", help="required SHA-256 of the WASI command module")
    parser.add_argument("--wasi-imports-sha256", type=digest_argument,
                        help="require the bundled command to match this import list digest")
    command_input = parser.add_mutually_exclusive_group()
    command_input.add_argument("--wasi-stdin-file", type=Path, help="include sealed stdin for the WASI command")
    command_input.add_argument("--wasi-files", type=Path, help="include a sealed newc archive of read-only WASI files")
    parser.add_argument("--stdin-sha256", help="required SHA-256 of the sealed WASI input")
    parser.add_argument("--verify-reproducible", action="store_true",
                        help="independently rebuild the ELF and bundled workers, Wasm modules and boot media")
    parser.add_argument("--signing-key", type=Path, help="OpenSSH Ed25519 key for a boot bundle")
    parser.add_argument("--publisher-key", type=Path, help="Trusted OpenSSH Ed25519 public key")
    parser.add_argument("--verify-bundle", type=Path, help="verify a bundle directory or archive against its publisher key")
    args = parser.parse_args()
    sd_inputs = (args.unleashed_spl, args.unleashed_spl_sha256, args.unleashed_fit, args.unleashed_fit_sha256)
    sd_input = (args.unleashed_input, args.unleashed_input_sha256)
    sd_tree = (args.unleashed_tree, args.unleashed_tree_sha256)
    if args.verify_bundle is not None:
        if (args.publisher_key is None or args.bundle_dir is not None or args.signing_key is not None
                or args.target_dir is not None or args.network_profile is not None
                or args.uefi_media or args.uboot_media or args.verify_reproducible or args.archive
                or args.unleashed_gem_loopback or args.unleashed_gem_network
                or args.unleashed_sd_scratch or args.unleashed_writable_tree
                or any(sd_inputs + sd_input + sd_tree)
                or any(item is not None for item in (args.wasi_command, args.module_sha256, args.wasi_imports_sha256,
                                                    args.wasi_stdin_file, args.wasi_files, args.stdin_sha256))):
            parser.error("--verify-bundle requires --publisher-key and takes no build options")
        try:
            verified = verify_bundle(args.verify_bundle, load_publisher_key(args.publisher_key))
        except (OSError, ValueError) as error:
            parser.exit(1, f"{error}\n")
        print(json.dumps(verified, sort_keys=True))
        return
    if args.archive and args.bundle_dir is None:
        parser.error("--archive requires --bundle-dir")
    signer = None
    if args.signing_key is not None:
        if args.bundle_dir is None:
            parser.error("--signing-key requires --bundle-dir")
        try:
            signer = release_signer(args.signing_key, args.publisher_key)
        except (OSError, ValueError) as error:
            parser.exit(1, f"{error}\n")
    elif args.publisher_key is not None:
        parser.error("--publisher-key requires --signing-key or --verify-bundle")
    if args.uefi_media and (args.arch != "amd64" or args.bundle_dir is None):
        parser.error("--uefi-media requires --arch amd64 and --bundle-dir")
    unleashed_firmware = None
    if any(sd_inputs):
        if not (all(sd_inputs) and args.arch == "rv64" and args.bundle_dir is not None):
            parser.error("HiFive Unleashed SD media requires a pinned SPL, a pinned FIT and an RV64 bundle directory")
        try:
            spl = read_limited(args.unleashed_spl, SPL_MAX_BYTES)
            fit = read_limited(args.unleashed_fit, FIT_MAX_BYTES)
            if sha256(spl).hexdigest() != args.unleashed_spl_sha256 or sha256(fit).hexdigest() != args.unleashed_fit_sha256:
                raise ValueError("the HiFive Unleashed firmware differs from its approval")
            if not spl or not fit.startswith(FDT_MAGIC):
                raise ValueError("the HiFive Unleashed SD image requires a nonempty SPL and U-Boot FIT")
            unleashed_firmware = spl, fit
            args.uboot_media = True
        except (OSError, ValueError) as error:
            parser.exit(1, f"{error}\n")
    unleashed_input = None
    if args.unleashed_gem_loopback and unleashed_firmware is None:
        parser.error("--unleashed-gem-loopback requires packaged HiFive Unleashed SD firmware")
    if args.unleashed_gem_network and unleashed_firmware is None:
        parser.error("--unleashed-gem-network requires packaged HiFive Unleashed SD firmware")
    if args.unleashed_sd_scratch and unleashed_firmware is None:
        parser.error("--unleashed-sd-scratch requires packaged HiFive Unleashed SD firmware")
    if args.unleashed_writable_tree and unleashed_firmware is None:
        parser.error("--unleashed-writable-tree requires packaged HiFive Unleashed SD firmware")
    unleashed_tree = None
    if any(sd_tree):
        if unleashed_firmware is None or not all(sd_tree):
            parser.error("HiFive Unleashed tree recovery requires a pinned journal and packaged SD firmware")
        try:
            unleashed_tree = read_limited(args.unleashed_tree, TREE_BYTES)
            if tree_journal_receipt(unleashed_tree, writable=args.unleashed_writable_tree)["sha256"] != args.unleashed_tree_sha256:
                raise ValueError("the HiFive Unleashed tree journal differs from its approval")
        except (OSError, ValueError) as error:
            parser.exit(1, f"{error}\n")
    if any(sd_input):
        if unleashed_firmware is None or not all(sd_input):
            parser.error("HiFive Unleashed boot input requires a pinned file and packaged SD firmware")
        try:
            unleashed_input = read_limited(args.unleashed_input, SD_INPUT_MAX_BYTES)
            if sha256(unleashed_input).hexdigest() != args.unleashed_input_sha256:
                raise ValueError("the HiFive Unleashed input differs from its approval")
        except (OSError, ValueError) as error:
            parser.exit(1, f"{error}\n")
    if args.uboot_media and (args.arch != "rv64" or args.bundle_dir is None):
        parser.error("--uboot-media requires --arch rv64 and --bundle-dir")
    approved_command = None
    if args.wasi_command is not None or args.module_sha256 is not None:
        if not (args.bundle_dir is not None and args.wasi_command is not None and args.module_sha256 is not None):
            parser.error("--wasi-command requires --bundle-dir and --module-sha256")
        try:
            approved_command = read_approved_command(args.wasi_command, args.module_sha256)
        except (OSError, ValueError) as error:
            parser.exit(1, f"{error}\n")
    approved_input = None
    if args.wasi_imports_sha256 is not None and approved_command is None:
        parser.error("--wasi-imports-sha256 requires --wasi-command")
    input_path = args.wasi_files or args.wasi_stdin_file
    if input_path is not None or args.stdin_sha256 is not None:
        if approved_command is None or input_path is None or args.stdin_sha256 is None:
            parser.error("packaged WASI input requires a file, --wasi-command and --stdin-sha256")
        try:
            approved_input = read_approved_stdin(input_path, args.stdin_sha256,
                                                preopened_files=args.wasi_files is not None)
        except (OSError, ValueError) as error:
            parser.exit(1, f"{error}\n")
    revision = source_revision() if args.bundle_dir else None
    profile = args.network_profile.absolute() if args.network_profile is not None else None
    network = network_inputs(profile) if profile is not None else None
    target_dir = (args.target_dir or ROOT / "target" / f"{args.arch}-release").resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    # Cargo releases its lock before the packager copies the ELF.
    with (target_dir / ".clavenar-release.lock").open("a") as lock:
        flock(lock, LOCK_EX)
        image = build(target_dir, profile, network, args.arch)
        if args.verify_reproducible:
            confirm_rebuild(image, profile, network, args.arch)
        if profile is not None and network_inputs(profile) != network:
            raise SystemExit("The network profile or a trust anchor changed during the release build.")
        if args.bundle_dir:
            image = bundle(image, args.bundle_dir.resolve(), revision, network,
                           args.verify_reproducible, args.arch, uefi_media=args.uefi_media,
                           uboot_media=args.uboot_media, signer=signer,
                           approved_command=approved_command, approved_input=approved_input,
                           approved_input_files=args.wasi_files is not None,
                           approved_imports=args.wasi_imports_sha256,
                           archive=args.archive, unleashed_firmware=unleashed_firmware, unleashed_input=unleashed_input,
                           unleashed_gem_loopback=args.unleashed_gem_loopback, unleashed_tree=unleashed_tree,
                           unleashed_scratch=args.unleashed_sd_scratch, unleashed_writable_tree=args.unleashed_writable_tree,
                           unleashed_gem_network=args.unleashed_gem_network)
    print(image)
    if args.archive:
        print(image.with_name(image.name + ".tar.gz"))


if __name__ == "__main__":
    main()
