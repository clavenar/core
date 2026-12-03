"""Boot a verified AMD64 release through its UEFI boot medium."""

import argparse
from base64 import b64decode, b64encode
from hashlib import file_digest, sha256
import os
import json
from pathlib import Path
from struct import pack
import sys
import re
from shutil import copyfile, copytree, which
from subprocess import TimeoutExpired, check_output, run
from tempfile import TemporaryDirectory

from test_amd64 import ROOT, boot_until, pci_disk
from verify_native_pair import Release, managed, owner_action, review_tree, verify_egress_policy
from machine_goal import public_rank_result
from boot_bundle import boot_bundle, load_publisher_key, native_bundle_directory
from boot_images import digest_argument, snapshot
from uefi_media import verify_payloads
from qemu_native import machine, uefi_arguments


def boot_media(image, code, initial_variables, directory, banner, *, commands, disk=(), usb=False):
    variables = directory / "vars.fd"
    copyfile(initial_variables, variables)
    variables.chmod(0o600)
    medium = "usb" if usb else "optical"
    args = ("-no-user-config", "-nodefaults", *uefi_arguments(image, code, variables, medium), *disk)
    interactions = []
    for command, marker in commands:
        interactions.append((b"clsh> ", command.encode("ascii") + b"\n"))
        if marker is not None:
            interactions.append((marker, None))
    return boot_until(None, b"clsh> ", kernel=None, qemu_args=args, timeout=40, interactions=interactions,
                      required=[banner, b"Multiboot2 usable RAM=", b"W^X enabled"])


def verify_journal(image, code, initial_variables, directory, banner, template, *, usb_recovery=False):
    journal = directory / "uefi-tree.img"
    copyfile(template, journal)
    output = boot_media(image, code, initial_variables, directory, banner, disk=pci_disk(journal), commands=(
        ("mkdir /work", None),
        ("goal create --durable --publish-under /work", b"goal created"),
        ("goal stage-create firmware.txt durable-via-uefi", b"creation staged"),
        ("goal run hello", b"child=0x"),
        ("wait hello", b"hello exited 0x0000000000000000"),
        ("goal diff --via echo", b"ready to commit"),
        ("goal commit", b"creation committed"),
        ("goal close", b"goal closed"),
        ("goal status --durable", b"writes=available"),
    ))
    receipt = re.search(rb"durable_format=[^\r\n]+", output)
    assert receipt and b"generation=0x0000000000000001" in receipt[0], output
    batch = re.search(rb"batch_sha256=([a-f0-9]{64})", receipt[0])
    assert batch, output
    frozen = journal.read_bytes()
    recovered = boot_media(image, code, initial_variables, directory, banner,
                           disk=pci_disk(journal, readonly=True), usb=usb_recovery, commands=(
        ("goal status --durable", receipt[0].replace(b"writes=available", b"writes=unavailable")),
        ("cat /work/firmware.txt", b"durable-via-uefi"),
    ))
    assert b"durable rename recovered generation=0x0000000000000001" in recovered, recovered
    assert journal.read_bytes() == frozen, "read-only recovery changed the journal"
    return {"generation": 1, "batch_sha256": batch[1].decode("ascii"),
            "image_sha256": sha256(frozen).hexdigest(),
            "read_only_recovery": "usb" if usb_recovery else "optical"}


def uefi_options(medium, firmware, variables):
    return ("--uefi-boot", medium, "--uefi-code", firmware.path, "--uefi-code-sha256", firmware.digest,
            "--uefi-vars", variables.path, "--uefi-vars-sha256", variables.digest)


def replay_packaged_wasi(archive, publisher, revision, code, variables, output):
    qemu = which("qemu-system-x86_64")
    if qemu is None:
        raise ValueError("the UEFI replay requires qemu-system-x86_64")
    with Path(qemu).open("rb") as executable:
        qemu_pin = file_digest(executable, "sha256").hexdigest()
    output.mkdir()
    samples = (("linear_score", pack("<Ii", 0, 159), None), ("float_score", pack("<If", 0, 22.0), 2047))
    failures = []
    with (native_bundle_directory(archive) as directory,
          TemporaryDirectory(prefix="clv-uefi-replay-") as temporary):
        bundle = boot_bundle(directory, publisher_key=load_publisher_key(publisher), verify_files=True)
        if bundle.arch != "amd64" or bundle.identity["revision"] != revision:
            raise ValueError("the archived AMD64 bundle differs from the selected workflow revision")
        work = Path(temporary)
        firmware = snapshot(code, work / "ovmf-code.fd", None, maximum=8 << 20)
        initial = snapshot(variables, work / "ovmf-vars.fd", None, maximum=8 << 20)
        for sample, expected, fuel in samples:
            spec = work / f"{sample}.json"
            goal = {"schema": 1, "definition": "wasi-command", "packaged_sample": sample, "arguments": [],
                    "expected_result_sha256": sha256(expected).hexdigest()}
            if fuel is not None:
                goal["fuel"] = fuel
            payload = json.dumps(goal, sort_keys=True).encode("ascii")
            spec.write_bytes(payload)
            for accel in ("kvm", "tcg"):
                for medium in ("optical", "usb"):
                    name = f"{sample}-{accel}-{medium}"
                    for lease_ms in (12_000, 30_000):
                        machine_dir = output / f"{name}-{lease_ms}"
                        command = [sys.executable, "-B", ROOT / "platforms/qemu-riscv64-virt/host_bridge.py",
                                   "--arch", "amd64", "--accel", accel, "--standalone", "--bundle", directory,
                                   "--bundle-sha256", bundle.identity["manifest_sha256"], "--bundle-publisher-key", publisher,
                                   "--qemu-sha256", qemu_pin, "--wasi-result", "--goal-spec", spec,
                                   "--goal-sha256", sha256(payload).hexdigest(), "--lease-ms", str(lease_ms),
                                   "--machine-dir", machine_dir, *uefi_options(medium, firmware, initial)]
                        try:
                            result = run(command, capture_output=True, timeout=lease_ms / 1000 + 5)
                            status, stdout, stderr = result.returncode, result.stdout, result.stderr
                        except TimeoutExpired as error:
                            status, stdout = 124, error.stdout or b""
                            stderr = (error.stderr or b"") + b"\nThe launcher exceeded its outer timeout"
                        path = machine_dir / "machine.json"
                        observation = json.loads(path.read_bytes()) if path.is_file() else {}
                        passed = status == 0 and stdout == expected
                        receipt = {"case": name, "lease_ms": lease_ms, "status": status, "matched": passed,
                                   "reply_sha256": sha256(stdout).hexdigest(), "state": observation.get("state"),
                                   "readiness": observation.get("readiness"), "lease_elapsed_ns": observation.get("lease_elapsed_ns"),
                                   "stderr": stderr.decode(errors="replace")[-4096:]}
                        summary = json.dumps(receipt, sort_keys=True)
                        path = output / f"{name}-{lease_ms}.json"
                        path.write_text(summary + "\n")
                        print(summary, flush=True)
                        if passed:
                            break
                        if lease_ms == 12_000:
                            failures.append(name)
    if failures:
        raise ValueError(f"packaged UEFI commands failed their 12-second checks in {', '.join(failures)}")


def verify_managed_rank(bundle, scratch, identity, firmware, variables, loader, kernel, initrd, *, usb):
    results = {}
    for medium in ("optical", "usb") if usb else ("optical",):
        record = managed(bundle, scratch / f"rank-{medium}", "local-rank",
                         *uefi_options(medium, firmware, variables))
        expected = {"medium": medium, "image_sha256": identity["boot_media"]["sha256"],
                    "code_sha256": firmware.digest, "variables_sha256": variables.digest,
                    "efi_loader_sha256": loader}
        if (record.get("firmware") != expected or record["kernel_sha256"] != kernel
                or record["initrd_sha256"] != initrd or public_rank_result(record) != b"\x09\0\0\0"):
            raise ValueError(f"managed UEFI {medium} boot differs from the admitted release")
        results[medium] = {"result_sha256": record["goal"]["result_sha256"], "firmware": expected,
                           "cpu_ns": record["goal"]["cpu_ns"],
                           **verify_egress_policy(bundle, record, "offline")}
    return results


def publish_managed_tree(bundle, scratch, firmware, variables):
    producer = scratch / "managed-tree"
    published = managed(bundle, producer, "publish-note", "--retain-tree",
                        *uefi_options("optical", firmware, variables))
    verify_egress_policy(bundle, published, "offline")
    tree = published["tree"]
    if (tree["state"] != "pending" or tree["batch_sha256"] != published["goal"]["batch_sha256"]
            or sha256((producer / "tree.img").read_bytes()).hexdigest() != tree["sha256"]
            or (producer / "candidate.bin").read_bytes() != b"approved"):
        raise ValueError("the managed UEFI publication differs from its reviewed bytes")
    if review_tree(producer, tree["sha256"])["state"] != "approved":
        raise ValueError("the UEFI tree approval did not bind the measured journal")
    return published


def archive_managed_tree(bundle, scratch, published, *boot_options):
    producer = scratch / "managed-tree"
    tree = published["tree"]
    archive = scratch / "managed-tree-backup.json"
    backup = owner_action("--backup-tree", producer, "--tree-sha256", tree["sha256"], "--output", archive)
    pin = backup["backup_sha256"]
    verified = owner_action("--verify-tree-backup", archive, "--backup-sha256", pin)
    if (verified["source_machine_id"] != published["machine_id"] or verified["tree"]["sha256"] != tree["sha256"]
            or verified["tree"]["batch_sha256"] != tree["batch_sha256"]):
        raise ValueError("the firmware publication backup differs from its producer")
    revoked = owner_action("--cancel-machine", producer)
    if revoked["tree"]["state"] != "revoked" or (producer / "tree.img").exists():
        raise ValueError("the original firmware journal is still available")
    restored = scratch / "restored-managed-tree"
    receipt = owner_action("--restore-tree-backup", archive, "--backup-sha256", pin, "--machine-dir", restored)
    if (receipt["tree"]["state"] != "pending" or receipt["tree"]["sha256"] != tree["sha256"]
            or receipt["restored_from"]["source_machine_id"] != published["machine_id"]):
        raise ValueError("the offline restore differs from the native publication")
    managed(bundle, scratch / "revoked-firmware-source", "inspect-tree",
            "--tree-from-machine", producer, "--tree-sha256", tree["sha256"], *boot_options, succeeds=False)
    managed(bundle, scratch / "unapproved-firmware-restore", "inspect-tree",
            "--tree-from-machine", restored, "--tree-sha256", tree["sha256"], *boot_options, succeeds=False)
    review_tree(restored, tree["sha256"])
    return restored, receipt


def measure_restored_file(bundle, scratch, name, tree_options, boot_options):
    metrics = {}
    for metric, field, value in (("bytes", "text_bytes_module", 8), ("words", "text_words_module", 1)):
        if field not in bundle.metadata:
            continue
        measured = managed(bundle, scratch / f"managed-{name}-{metric}", "measure-input",
                           *tree_options, *boot_options, "--tree-file", "/work/note.txt", "--input-metric", metric)
        verify_egress_policy(bundle, measured, "offline")
        result = measured["goal"]
        if (measured["storage"]["state"] != "unchanged" or result[f"measured_{metric}"] != value
                or result["input_sha256"] != sha256(b"approved").hexdigest()
                or result["module_sha256"] != bundle.metadata[f"{field}_sha256"]):
            raise ValueError(f"{name} did not measure the approved native file as {metric}")
        metrics[metric] = {key: result[key] for key in ("input_sha256", "input_bytes", "module_sha256", "result_sha256")}
    return metrics


def verify_protected_firmware_measurement(bundle, scratch, options, boot_options, metrics):
    metric = "words" if "words" in metrics else "bytes"
    protected = managed(bundle, scratch / "managed-uefi-protected", "measure-input",
                        *options, *boot_options, "--tree-file", "/work/note.txt",
                        "--input-metric", metric, "--private-input-result")
    goal = protected["goal"]
    if (protected["storage"]["state"] != "unchanged" or goal["result_visibility"] != "guest-only"
            or goal["input_sha256"] != metrics[metric]["input_sha256"]
            or {"expected_result_sha256", "result_sha256", "measured_words", "measured_bytes"} & goal.keys()):
        raise ValueError("the managed firmware boot did not keep its private result inside the guest")
    return {"metric": metric, "input_sha256": goal["input_sha256"], "result_visibility": goal["result_visibility"]}


def recover_managed_tree(bundle, scratch, source, approval, *boot_options, name):
    tree = approval["tree"]
    frozen = (source / "tree.img").read_bytes()
    options = ("--tree-from-machine", source, "--tree-sha256", tree["sha256"])
    recovered = managed(bundle, scratch / f"managed-{name}-recovery", "inspect-tree",
                        *options, *boot_options)
    if (recovered["storage"]["state"] != "unchanged" or recovered["goal"]["tree_sha256"] != tree["sha256"]
            or recovered["input_tree"]["machine_id"] != approval["machine_id"]
            or (source / "tree.img").read_bytes() != frozen):
        raise ValueError("managed UEFI recovery differs from the approved read-only journal")
    metrics = measure_restored_file(bundle, scratch, name, options, boot_options)
    report = {"tree_sha256": tree["sha256"], "batch_sha256": tree["batch_sha256"], "file_measurements": metrics,
            "producer": approval["restored_from"]["source_machine_id"],
            "approved_source": approval["machine_id"], "consumer": recovered["machine_id"],
            "backup_sha256": approval["restored_from"]["backup_sha256"],
            "architecture": recovered["architecture"], "kernel_sha256": recovered["kernel_sha256"],
            "medium": recovered.get("firmware", {}).get("medium", "direct")}
    if boot_options and metrics:
        report["protected_measurement"] = verify_protected_firmware_measurement(bundle, scratch, options, boot_options, metrics)
    return report


def measure_firmware_input_in_hosted(hosted, scratch, restored, tree):
    from verify_hosted_wasm import verify_file_counter

    expected = sha256(b"approved").hexdigest()
    output = scratch / "approved-firmware.txt"
    exported = owner_action("--export-tree", restored, "--tree-sha256", tree["tree_sha256"],
                            "--tree-file", "/work/note.txt", "--artifact-sha256", expected, "--output", output)
    data = output.read_bytes()
    source = exported["native_tree"]
    if (source["source_machine_id"] != tree["producer"]
            or source["approved_machine_id"] != tree["approved_source"]
            or source["backup_sha256"] != tree["backup_sha256"] or source["file_sha256"] != expected
            or source["tree_sha256"] != tree["tree_sha256"] or sha256(data).hexdigest() != expected):
        raise ValueError("Hosted input differs from the approved firmware archive and file")
    measurements = {
        metric: verify_file_counter(*hosted, data, native_tree=source, metric=metric)
        for metric in tree["file_measurements"]
    }
    if measurements != tree["file_measurements"]:
        raise ValueError("Hosted did not reproduce the archived native firmware measurements")
    return measurements, source


def run_file_experiment(rv64, amd64, scratch, approved, tree, *, resources, rv64_opensbi=None):
    measurements = tree["file_measurements"].get("words")
    if measurements is None:
        raise ValueError("the file experiment needs the paired portable word counter")
    platforms = [(rv64, "tcg"), (amd64, "tcg")]
    if os.getenv("CLV_AMD64_ACCEL") == "kvm":
        platforms.append((amd64, "kvm"))
    measured = resources and all(bundle.identity.get("offline_goal_policy") == 1 for bundle, _ in platforms)
    if rv64_opensbi is not None and not measured:
        raise ValueError("the OpenSBI exercise requires measured file trials")
    opensbi_pin = None
    if rv64_opensbi is not None:
        with rv64_opensbi.open("rb") as binary:
            opensbi_pin = file_digest(binary, "sha256").hexdigest()
    samples = 2 if measured else 1
    qemu_pins = {}
    trials = []
    for sample in range(1, samples + 1):
        for bundle, accel in platforms:
            name = f"{bundle.arch}-{accel}"
            trial = {"name": name, "arch": bundle.arch, "accel": accel,
                     "bundle_sha256": bundle.identity["manifest_sha256"]}
            if measured:
                trial["name"] = f"{name}-{sample}"
                if bundle.arch not in qemu_pins:
                    executable = which(machine(bundle.arch, accel)[0], path=os.defpath)
                    if executable is None:
                        raise ValueError(f"the measured {bundle.arch} file experiment requires QEMU")
                    with open(executable, "rb") as binary:
                        qemu_pins[bundle.arch] = file_digest(binary, "sha256").hexdigest()
                trial["boot"] = {"kernel_sha256": bundle.kernel_sha256, "initrd_sha256": bundle.initrd_sha256,
                                 "qemu_sha256": qemu_pins[bundle.arch]}
                if opensbi_pin is not None and bundle.arch == "rv64":
                    trial["boot"]["opensbi_sha256"] = opensbi_pin
                trial["executor"] = name
            trials.append(trial)
    plan = {"version": 5 if measured else 2, "module_sha256": measurements["module_sha256"],
            "input": {"guest_path": "/work/note.txt", "tree_sha256": tree["tree_sha256"],
                      "sha256": measurements["input_sha256"], "backup_sha256": tree["backup_sha256"]},
            "trials": trials}
    executors = sorted((f"{bundle.arch}-{accel}", bundle) for bundle, accel in platforms)
    signing_keys = {}
    if measured:
        plan["resources"] = True
        key_directory = scratch / "file-executor-keys"
        key_directory.mkdir(mode=0o700)
        plan["executor_keys"] = {}
        for executor, _ in executors:
            key = key_directory / executor
            run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True, timeout=5)
            public = key.with_suffix(".pub").read_text(encoding="ascii").split()
            plan["executor_keys"][executor] = " ".join(public[:2])
            signing_keys[executor] = key
    plan_path = scratch / "file-experiment.json"
    plan_path.write_text(json.dumps(plan, sort_keys=True))
    output = scratch / "file-experiment"
    command = [sys.executable, "-B", ROOT / "xtask/rank_experiment.py", plan_path]
    if measured:
        key = key_directory / "coordinator"
        coordinator_key = key.with_suffix(".pub")
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True, timeout=5)
        run(["ssh-keygen", "-Y", "sign", "-f", key, "-n", "rank-plan-v1@clavenar.com", plan_path],
            check=True, capture_output=True, timeout=5)
        command.extend(("--coordinator-key", coordinator_key))
        with_changed_plan = scratch / "changed-plan.json"
        with_changed_plan.write_bytes(plan_path.read_bytes() + b"\n")
        copyfile(plan_path.with_suffix(".json.sig"), with_changed_plan.with_suffix(".json.sig"))
        wrong_key = signing_keys[executors[0][0]].with_suffix(".pub")
        for damaged, public in ((with_changed_plan, coordinator_key), (plan_path, wrong_key)):
            early = [*command[:3], damaged, "--coordinator-key", public,
                     "--output", output, "--executor", executors[0][0]]
            denied = run(early, capture_output=True, timeout=10)
            if denied.returncode == 0 or output.exists() or b"approved coordinator key" not in denied.stderr:
                raise ValueError("the worker admitted a plan without approval from its coordinator")
    launch = [*command, "--rv64-bundle", rv64.directory, "--amd64-bundle", amd64.directory,
              "--workers", "2", "--tree-from-machine", approved]
    receipts = []
    if measured:
        coordinator = scratch / "file-coordinator"
        coordinator.mkdir(mode=0o700)
        source = coordinator / "approved-tree"
        owner_action("--restore-tree-backup", scratch / "managed-tree-backup.json",
                     "--backup-sha256", tree["backup_sha256"], "--machine-dir", source)
        review_tree(source, tree["tree_sha256"])
        merge = [*command, "--merge-output", output, "--tree-from-machine", source]
        packages = []
        for executor, bundle in executors:
            shard = scratch / f"file-shard-{executor}"
            firmware = ["--opensbi-firmware", rv64_opensbi] if bundle.arch == "rv64" and rv64_opensbi else []
            executed = check_output([*command, f"--{bundle.arch}-bundle", bundle.directory,
                                     "--tree-from-machine", approved, "--workers", "2",
                                     "--output", shard, "--executor", executor, *firmware], timeout=50)
            result = json.loads(executed)
            expected = [trial["name"] for trial in trials if trial["executor"] == executor]
            if [trial["name"] for trial in result["trials"]] != expected:
                raise ValueError("a worker ran trials outside its assigned shard")
            package = coordinator / f"shard-{executor}.json"
            export = [*command, "--executor", executor, "--tree-from-machine", approved,
                      "--verify-report", shard / "report.json", "--report-sha256", result["report_sha256"],
                      "--verify-records", shard, "--export-shard", package]
            if not packages:
                wrong = run([*export, "--signing-key", signing_keys[executors[1][0]]], capture_output=True, timeout=10)
                if wrong.returncode == 0 or package.exists() or b"executor's approved key" not in wrong.stderr:
                    raise ValueError("a worker exported a shard under a different signing key")
            exported = check_output([*export, "--signing-key", signing_keys[executor]], timeout=10)
            pin = json.loads(exported)["shard_sha256"]
            packages.append((package, pin))
            merge.extend(["--merge-shard", package, pin])
            receipts.extend(["--verify-records", shard])
        report = json.loads(check_output(merge, timeout=10))
        if report["signed_shards"] is not True or report["source_shards"] != [pin for _, pin in packages]:
            raise ValueError("the coordinator report differs from the transferred shard packages")
        normalized_key = " ".join(coordinator_key.read_text(encoding="ascii").split()[:2])
        if report["coordinator_key_sha256"] != sha256(normalized_key.encode("ascii")).hexdigest():
            raise ValueError("the merged report lacks the approved coordinator identity")
        if any(trial["qemu_sha256"] != qemu_pins[trial["architecture"]] for trial in report["trials"]):
            raise ValueError("the merged report differs from the approved QEMU executables")
        if any(trial.get("opensbi_sha256") != (opensbi_pin if trial["architecture"] == "rv64" else None)
               for trial in report["trials"]):
            raise ValueError("the merged report differs from the approved OpenSBI firmware")
        damaged_report = dict(report)
        damaged_report["trials"] = [report["trials"][0] | {"qemu_sha256": "0" * 64}, *report["trials"][1:]]
        changed = coordinator / "wrong-qemu-report.json"
        changed.write_text(json.dumps(damaged_report, sort_keys=True))
        denied = run([*command, "--verify-report", changed, "--report-sha256", sha256(changed.read_bytes()).hexdigest()],
                     capture_output=True, timeout=10)
        if denied.returncode == 0 or b"pinned trial boot differs" not in denied.stderr:
            raise ValueError("the reviewer admitted an unapproved QEMU measurement")
        reviewer = scratch / "file-experiment-review"
        copytree(output, reviewer)
        recheck = [*command, "--verify-report", reviewer / "report.json", "--report-sha256", report["report_sha256"],
                   "--verify-packages", "--tree-from-machine", source]
        if json.loads(check_output(recheck, timeout=10)) != report:
            raise ValueError("the copied experiment evidence differs from the coordinator report")
        unchecked = [*command[:-2], *recheck[len(command):]]
        denied = run(unchecked, capture_output=True, timeout=10)
        if denied.returncode == 0 or b"differs from the approved experiment" not in denied.stderr:
            raise ValueError("the reviewer failed to require the coordinator key for signed evidence")
        retained = reviewer / "shard-0.json"
        retained.write_bytes(retained.read_bytes() + b"\n")
        denied = run(recheck, capture_output=True, timeout=10)
        if denied.returncode == 0 or b"rank shard SHA-256 differs" not in denied.stderr:
            raise ValueError("the reviewer admitted a changed retained shard")
        other_shards = []
        for package, pin in packages[1:]:
            other_shards.extend(("--merge-shard", package, pin))
        malformed = json.loads(packages[0][0].read_bytes())
        malformed["machine_records"].pop(next(iter(malformed["machine_records"])))
        missing_record = coordinator / "missing-record.json"
        encoded = json.dumps(malformed, sort_keys=True).encode()
        missing_record.write_bytes(encoded)
        denied = run([*command, "--tree-from-machine", source,
                      "--merge-shard", missing_record, sha256(encoded).hexdigest(),
                      *other_shards],
                     capture_output=True, timeout=10)
        if denied.returncode == 0 or b"executor's approved key" not in denied.stderr:
            raise ValueError("the coordinator admitted a shard with a missing machine record")
        package = json.loads(packages[0][0].read_bytes())
        relabelled = json.loads(b64decode(package["report"], validate=True))
        relabelled["shard"]["executor"] = executors[1][0]
        package["report"] = b64encode(json.dumps(relabelled, sort_keys=True).encode()).decode("ascii")
        wrong_executor = coordinator / "wrong-executor.json"
        encoded = json.dumps(package, sort_keys=True).encode()
        wrong_executor.write_bytes(encoded)
        denied = run([*command, "--tree-from-machine", source,
                      "--merge-shard", wrong_executor, sha256(encoded).hexdigest(),
                      *other_shards],
                     capture_output=True, timeout=10)
        if denied.returncode == 0 or b"executor's approved key" not in denied.stderr:
            raise ValueError("the coordinator admitted a result under a different executor")
    else:
        limits = ("--resources",) if resources else ()
        report = json.loads(check_output([*launch, "--output", output, *limits], timeout=50))
    if (len(report["trials"]) != len(plan["trials"])
            or any(trial["result_sha256"] != measurements["result_sha256"] for trial in report["trials"])):
        raise ValueError("the word-count experiment differs from the restored firmware measurement")
    saved = output / "report.json"
    verified = check_output([*command, "--verify-report", saved, "--report-sha256", report["report_sha256"],
                             "--tree-from-machine", approved, *receipts], timeout=10)
    if json.loads(verified) != report:
        raise ValueError("the saved firmware file experiment differs from its measured report")
    return report


def verify_media(directory, code, initial_variables, revision=None, *,
                 require_reproducible=False, usb=False, manifest_sha256=None, check_contents=False,
                 managed_boot=False, rv64_bundle=None, rv64_pin=None, code_pin=None, variables_pin=None,
                 hosted=None, file_experiment=False, experiment_resources=False, rv64_opensbi=None):
    bundle = boot_bundle(directory, manifest_sha256, verify_files=True)
    identity = bundle.identity
    kernel_pin, initrd_pin = bundle.kernel_sha256, bundle.initrd_sha256
    if bundle.arch != "amd64" or (revision and identity["revision"] != revision):
        raise ValueError("the UEFI bundle differs from its expected target or revision")
    media = identity.get("boot_media")
    if media is None:
        raise ValueError("the AMD64 release does not provide packaged UEFI media")
    if require_reproducible and not media["rebuild_verified"]:
        raise ValueError("the UEFI image requires a verified independent media build")
    rv64 = None
    if rv64_bundle is not None:
        if rv64_pin is None or not managed_boot:
            raise ValueError("RV64 firmware journal recovery requires a pinned bundle and managed verification")
        rv64 = boot_bundle(rv64_bundle, rv64_pin, verify_files=True)
        if rv64.arch != "rv64" or rv64.identity["revision"] != identity["revision"]:
            raise ValueError("RV64 firmware journal recovery requires the paired release revision")
    if experiment_resources and not file_experiment:
        raise ValueError("delegated accounting requires the file experiment")
    if file_experiment and rv64 is None:
        raise ValueError("the file experiment requires the managed firmware and paired RV64 releases")
    if hosted is not None:
        sys.path.insert(0, str(ROOT / "xtask"))
        from hosted_release import verify_bundle

        hosted_bundle, hosted_pin, _ = hosted
        build = verify_bundle(hosted_bundle, hosted_pin)["build"]
        if (not managed_boot or build.get("native_tree_input") != 1
                or build["git_revision"] != identity["revision"]
                or build["core_kernel_version"] != identity["version"]):
            raise ValueError("Hosted firmware input verification requires the paired release revision")
        for identifier, field in (("text_bytes", "portable_file_counter_sha256"),
                                  ("text_words", "portable_word_counter_sha256")):
            module = identity.get(identifier, {}).get("sha256")
            if module != build.get(field):
                raise ValueError(f"the hosted firmware input profile differs for {identifier}")
    banner = f"Clavenar kernel booted (v{identity['version']})".encode()
    model = identity["local_rank"]
    with TemporaryDirectory(prefix="clavenar-uefi-") as scratch:
        scratch = Path(scratch)
        boot_image = snapshot(directory / media["file"], scratch / media["file"],
                              media["sha256"], maximum=64 * 1024 * 1024)
        image = boot_image.path
        firmware = snapshot(code, scratch / "code.fd", code_pin, maximum=8 * 1024 * 1024)
        variables = snapshot(initial_variables, scratch / "initial-vars.fd", variables_pin, maximum=8 * 1024 * 1024)
        code, initial_variables = firmware.path, variables.path
        checked = check_contents or managed_boot
        loader = verify_payloads(image, scratch, kernel_pin, initrd_pin) if checked else None
        launch = (
            f"agent run external --wasm-file {model['name']} --module-sha256 {model['sha256']} "
            "--fuel 32 4 1"
        )
        commands = (
            ("cat /hello.txt", b"Hello from RamFS"),
            ("ls /initrd", b"text_rank.wasm"),
            (f"goal create --agent-sha256 {model['worker_sha256']} --read-under /initrd "
             f"--read-bytes {model['bytes']} --reply-bytes 4", b"goal created"),
            ("goal grant-file --directory /initrd", b"file granted"),
            (launch, b"child=0x"),
            ("wait external", b"external exited 0x0000000000000000"),
            ("recv external", b"Wasm result 9"),
            ("goal close", b"goal closed"),
        )
        boot_media(image, code, initial_variables, scratch, banner, commands=commands)
        journal = verify_journal(image, code, initial_variables, scratch, banner,
                                 directory / bundle.metadata["ramfs_journal_template"], usb_recovery=usb)
        if usb:
            boot_media(image, code, initial_variables, scratch, banner, commands=commands, usb=True)
        managed_result = None
        managed_tree = None
        if managed_boot:
            native = Release.from_bundle(bundle)
            managed_result = verify_managed_rank(native, scratch, identity, firmware, variables, loader,
                                                 kernel_pin, initrd_pin, usb=usb)
            published = publish_managed_tree(native, scratch, firmware, variables)
            medium = "usb" if usb else "optical"
            boot_options = uefi_options(medium, firmware, variables)
            restored, approval = archive_managed_tree(native, scratch, published, *boot_options)
            managed_tree = recover_managed_tree(native, scratch, restored, approval, *boot_options, name="uefi")
            if rv64 is not None:
                managed_tree["rv64"] = recover_managed_tree(
                    Release.from_bundle(rv64), scratch, restored, approval, name="rv64",
                )
            if file_experiment:
                managed_tree["file_experiment"] = run_file_experiment(
                    rv64, bundle, scratch, restored, managed_tree, resources=experiment_resources,
                    rv64_opensbi=rv64_opensbi,
                )
            if hosted is not None:
                measurements, origin = measure_firmware_input_in_hosted(hosted, scratch, restored, managed_tree)
                managed_tree["hosted_file_measurements"] = measurements
                managed_tree["hosted_input_source"] = origin
    return {"version": identity["version"], "revision": identity["revision"],
            "manifest_sha256": identity["manifest_sha256"],
            "image_sha256": boot_image.digest, "kernel_sha256": kernel_pin, "initrd_sha256": initrd_pin,
            "firmware_code_sha256": firmware.digest, "firmware_variables_sha256": variables.digest,
            "efi_loader_sha256": loader,
            "accelerator": os.getenv("CLV_AMD64_ACCEL", "tcg"), "usb": usb, "checked_contents": checked,
            "score": 9, "journal": journal, "managed_rank": managed_result, "managed_tree": managed_tree}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--firmware-code", type=Path, default=Path("/usr/share/OVMF/OVMF_CODE_4M.fd"))
    parser.add_argument("--firmware-vars", type=Path, default=Path("/usr/share/OVMF/OVMF_VARS_4M.fd"))
    parser.add_argument("--firmware-code-sha256", type=digest_argument, help="pin the OVMF code image")
    parser.add_argument("--firmware-vars-sha256", type=digest_argument, help="pin the OVMF variables template")
    parser.add_argument("--manifest-sha256", help="pin the exact AMD64 checksum manifest")
    parser.add_argument("--revision", help="expected full Git revision of the release")
    parser.add_argument("--require-reproducible", action="store_true", help="require a verified independent build")
    parser.add_argument("--check-contents", action="store_true", help="measure the kernel, archive and EFI loaders inside the ISO with xorriso and mtools")
    parser.add_argument("--usb", action="store_true", help="also boot the same image as USB mass storage")
    parser.add_argument("--managed", action="store_true", help="also qualify the leased standalone firmware path")
    parser.add_argument("--rv64-bundle", type=Path, help="qualify read-only RV64 recovery of the managed UEFI journal")
    parser.add_argument("--rv64-sha256", help="pin the matching RV64 release")
    parser.add_argument("--hosted-bundle", type=Path, help="qualify Hosted consumption of the approved firmware file")
    parser.add_argument("--hosted-sha256", type=digest_argument, help="pin the matching Hosted release")
    parser.add_argument("--bubblewrap", type=Path, help="use this executable for Hosted file measurement")
    parser.add_argument("--file-experiment", action="store_true", help="compare measured file trials on both native architectures")
    parser.add_argument("--experiment-resources", action="store_true", help="measure each delegated file trial cgroup")
    parser.add_argument("--rv64-opensbi", type=Path, help="pin the supervisor firmware in the RV64 file trials")
    parser.add_argument("--json", action="store_true", help="print the measured firmware acceptance result")
    args = parser.parse_args()
    if bool(args.rv64_bundle) != bool(args.rv64_sha256):
        parser.error("--rv64-bundle and --rv64-sha256 are used together")
    if args.rv64_bundle and not args.managed:
        parser.error("RV64 recovery requires --managed")
    if args.rv64_opensbi and not (args.rv64_bundle and args.file_experiment and args.experiment_resources):
        parser.error("--rv64-opensbi requires a measured RV64 file experiment")
    hosted = None
    hosted_arguments = (args.hosted_bundle, args.hosted_sha256, args.bubblewrap)
    if any(value is not None for value in hosted_arguments):
        if not (all(hosted_arguments) and args.managed):
            parser.error("Hosted verification requires --managed, a pinned Hosted bundle and --bubblewrap")
        hosted = args.hosted_bundle.resolve(), args.hosted_sha256, args.bubblewrap.resolve()
    receipt = verify_media(args.bundle.resolve(), args.firmware_code, args.firmware_vars, args.revision,
                 require_reproducible=args.require_reproducible, usb=args.usb,
                           manifest_sha256=args.manifest_sha256, check_contents=args.check_contents, managed_boot=args.managed,
                           rv64_bundle=args.rv64_bundle, rv64_pin=args.rv64_sha256,
                           code_pin=args.firmware_code_sha256, variables_pin=args.firmware_vars_sha256,
                           hosted=hosted, file_experiment=args.file_experiment, experiment_resources=args.experiment_resources,
                           rv64_opensbi=args.rv64_opensbi)
    if args.json:
        print(json.dumps(receipt, sort_keys=True))
    else:
        print("Verified AMD64 UEFI boot for kernel", receipt["version"])
