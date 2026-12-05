"""Verify native MCP goals over TAP and their signed deployment evidence."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
from subprocess import run
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
PLATFORM = ROOT / "platforms" / "qemu-riscv64-virt"
sys.path.insert(0, str(PLATFORM))
from boot_bundle import boot_bundle
from machine_checkpoint import MODEL_PLAN, MODEL_PLAN_ACTIONS, MODEL_TOKEN_BUDGET_EXHAUSTED
from machine_goal import NATIVE_FAILURE_REPLIES, NATIVE_ORGANIZER_GOAL
from native_tap import tap_descriptor, tap_name
from qemu_native import NETWORK_PEERS, virtio
from qemu_shell import QemuShell
from release_qualification import (
    MODEL_PUBLICATION_PATH, MODEL_SNAPSHOT_PATH, MODEL_SNAPSHOT_TEXT, NATIVE_RESOURCE_FRAME_LIMIT,
    model_publication_spec, model_snapshot_search_spec, native_mcp_resource_profiles,
    native_model_checkpoint_request, qualification_bytes,
)


def status(*options):
    result = run([sys.executable, "-B", PLATFORM / "host_bridge.py", *options],
                 cwd=ROOT, check=True, capture_output=True, timeout=30)
    return json.loads(result.stdout)


def boot_options(bundle, accel, receipt):
    return ["--bundle", bundle.directory, "--bundle-sha256", bundle.identity["manifest_sha256"],
            "--standalone", "--accel", accel if bundle.arch == "amd64" else "tcg",
            "--lease-ms", "15000", "--machine-dir", receipt]


def verify_tiny_allowance(options, directory, request, tap, peer, reply, definition, persistence, *,
                          checkpoint_operation=None):
    denied = directory / "budget-denied.json"
    workload = {"schema": 1, "definition": definition, "peer": peer, "reply": reply, "tx_bytes": 1}
    if checkpoint_operation is not None:
        workload["operation"] = checkpoint_operation
    denied.write_text(json.dumps(workload))
    arguments = [*options[:-1], request]
    completed = run([sys.executable, "-B", PLATFORM / "host_bridge.py", *arguments,
                     "--native-tap", tap, "--goal-spec", denied, *persistence],
                    cwd=ROOT, capture_output=True, timeout=25)
    assert completed.returncode == 1, completed.stderr
    record = status("--machine-status", request)
    assert record["state"] == "failed" and record["goal"]["tx_limit"] == 1
    assert "reply_sha256" not in record["goal"] and not (request / "checkpoint.img").exists()
    if definition == NATIVE_ORGANIZER_GOAL:
        assert record["storage"]["state"] == "discarded" and record["artifact"]["state"] == "unavailable"
        assert not (request / "tree.img").exists() and not (request / "candidate.bin").exists()
        return {"machine_id": record["machine_id"], "state": record["state"],
                "storage": record["storage"]["state"], "artifact": record["artifact"]["state"], "tx_limit": 1}
    refusal = {"machine_id": record["machine_id"], "state": record["state"],
               "tx_limit": record["goal"]["tx_limit"]}
    if checkpoint_operation is not None:
        assert record["goal"].get("checkpoint_operation") == checkpoint_operation
        refusal["checkpoint_operation"] = checkpoint_operation
    return refusal


def verify_local_miss(options, request, tap, workload):
    denied = request.with_suffix(".json")
    spec = {key: value for key, value in workload.items() if key != "input_sha256"}
    denied.write_text(json.dumps(spec | {"text": "ordinary note"}))
    result = run([sys.executable, "-B", PLATFORM / "host_bridge.py", *options[:-1], request,
                  "--native-tap", tap, "--goal-spec", denied, "--retain-tree"], cwd=ROOT,
                 capture_output=True, timeout=25)
    assert result.returncode == 1, result.stderr
    observed = status("--machine-status", request)
    assert observed["state"] == "failed" and observed["storage"]["state"] == "discarded", observed
    assert observed["artifact"]["state"] == "unavailable" and "reply_sha256" not in observed["goal"], observed
    assert not (request / "candidate.bin").exists() and not (request / "tree.img").exists()
    return {"machine_id": observed["machine_id"], "state": observed["state"],
            "storage": observed["storage"]["state"], "artifact": observed["artifact"]["state"]}


def verify_model_token_refusal(options, machine, tap, workload, persistence):
    denied = machine.with_suffix(".json")
    ceiling = workload["model_tokens"] - 1
    denied.write_text(json.dumps(workload | {"model_tokens": ceiling}))
    result = run([sys.executable, "-B", PLATFORM / "host_bridge.py", *options[:-1], machine,
                  "--native-tap", tap, "--goal-spec", denied, *persistence], cwd=ROOT,
                 capture_output=True, timeout=25)
    assert result.returncode == 1, result.stderr
    observed = status("--machine-status", machine)
    goal = observed["goal"]
    assert observed["state"] == goal["state"] == "failed" and observed["broker_session"] is None
    assert observed["checkpoint"] == {"state": "discarded", "phase": "not-dispatched"}
    assert goal["failure"] == MODEL_TOKEN_BUDGET_EXHAUSTED and goal["model_token_ceiling"] == ceiling
    assert goal["checkpoint_operation"] == MODEL_PLAN and "child_id" not in goal
    assert "model_tokens_spent" not in goal and not (machine / "checkpoint.img").exists()
    return {"machine_id": observed["machine_id"], "state": observed["state"],
            "checkpoint": observed["checkpoint"], **{key: goal[key] for key in (
                "checkpoint_operation", "model_token_ceiling", "failure",
            )}}


def archive_and_restore(root, producer, machine, saved):
    archive = root / (producer.name + "-backup.json")
    captured = status("--backup-native-checkpoint", producer, "--checkpoint-sha256", saved["sha256"],
                      "--output", archive)
    pin = captured["backup_sha256"]
    assert pin == sha256(archive.read_bytes()).hexdigest()
    measured = status("--verify-native-checkpoint-backup", archive, "--backup-sha256", pin)
    assert measured["source"]["machine_id"] == machine["machine_id"]
    assert measured["checkpoint"] == {key: value for key, value in saved.items() if key != "state"}
    assert status("--cancel-machine", producer)["checkpoint"]["state"] == "revoked"
    assert not (producer / "checkpoint.img").exists()
    restored = root / (producer.name + "-restored")
    recovery = status("--restore-native-checkpoint-backup", archive, "--backup-sha256", pin, "--machine-dir", restored)
    assert recovery["checkpoint"] == saved and recovery["machine_id"] != machine["machine_id"]
    assert recovery["restored_from"]["backup_sha256"] == pin
    return restored, recovery


def approve_model_search_snapshot(source_args, consumer, release):
    seed = consumer.with_name(consumer.name + "-tree")
    publication = seed.with_suffix(".json")
    publication.write_bytes(qualification_bytes({"schema": 1, "definition": "publish-note",
                                                 "name": Path(MODEL_SNAPSHOT_PATH).name, "text": MODEL_SNAPSHOT_TEXT}))
    run([sys.executable, "-B", PLATFORM / "host_bridge.py", *source_args[:-1], seed,
         "--goal-spec", publication, "--retain-tree"], cwd=ROOT, timeout=25, check=True)
    produced = status("--machine-status", seed)
    assert produced["state"] == "finished" and produced["transport"] == "standalone"
    assert produced["broker_session"] is None and produced["release"]["manifest_sha256"] == release["manifest_sha256"]
    saved = produced["tree"]
    image = (seed / "tree.img").read_bytes()
    assert saved["state"] == "pending" and sha256(image).hexdigest() == saved["sha256"]
    approved = status("--approve-tree", seed, "--tree-sha256", saved["sha256"])
    assert approved["tree"]["state"] == "approved"
    options = ("--tree-from-machine", seed, "--tree-sha256", saved["sha256"], "--tree-file", MODEL_SNAPSHOT_PATH)
    evidence = {"publisher_machine_id": produced["machine_id"], "publisher_manifest_sha256": release["manifest_sha256"],
                "approval": approved["tree"]["state"], "tree_hex": image.hex()}
    return options, evidence


def model_tree_recipe(recipe, spec):
    encoded = qualification_bytes(spec)
    recipe.write_bytes(encoded)
    return "--goal-spec", recipe, "--goal-sha256", sha256(encoded).hexdigest()


def restore_reviewed_tree(producer, machine, tree, guest_path, expected, publication, *, field="publication"):
    pin = tree["sha256"]
    archive = producer.with_suffix(".backup.json")
    receipt = status("--backup-tree", producer, "--tree-sha256", pin, "--output", archive)
    backup_pin = receipt["backup_sha256"]
    assert sha256(archive.read_bytes()).hexdigest() == backup_pin
    verified = status("--verify-tree-backup", archive, "--backup-sha256", backup_pin)
    assert verified["tree"]["batch_sha256"] == tree["batch_sha256"]
    assert verified[field] == publication
    assert verified["files"] == [{"path_hex": guest_path.encode("ascii").hex(),
                                  "sha256": sha256(expected).hexdigest(), "bytes": len(expected)}]
    assert status("--cancel-machine", producer)["tree"]["state"] == "revoked"
    assert not (producer / "tree.img").exists()
    restored = producer.with_name(producer.name + "-restored")
    recovery = status("--restore-tree-backup", archive, "--backup-sha256", backup_pin, "--machine-dir", restored)
    assert recovery["tree"]["state"] == "pending" and recovery["tree"]["sha256"] == pin
    assert recovery["restored_from"]["source_machine_id"] == machine["machine_id"]
    assert recovery[field] == publication
    assert status("--approve-tree", restored, "--tree-sha256", pin)["tree"]["state"] == "approved"
    return restored, recovery, archive


def replay_model_publication(consumer, publish_args, replay_args, tree_options, checkpoint_options, hosted):
    from verify_hosted_wasm import verify_file_counter

    path = MODEL_PUBLICATION_PATH
    data = MODEL_SNAPSHOT_TEXT.encode("ascii")
    digest = sha256(data).hexdigest()
    publisher = consumer.with_name(consumer.name + "-rename")
    recipe = model_tree_recipe(publisher.with_suffix(".json"), model_publication_spec())
    command = (sys.executable, "-B", PLATFORM / "host_bridge.py")
    run([*command, *publish_args[:-1], publisher, *recipe, *tree_options,
         *checkpoint_options, "--retain-tree"], cwd=ROOT, timeout=25, check=True)
    machine = status("--machine-status", publisher)
    assert machine["state"] == "finished" and machine["transport"] == "standalone", machine
    assert machine["broker_session"] is None and machine["checkpoint"] == {"state": "discarded", "phase": "read-only-inspection"}
    tree = machine["tree"]
    proof = machine["model_publication"]
    pin = tree["sha256"]
    assert tree["state"] == "pending" and machine["storage"]["state"] == "committed"
    assert status("--approve-tree", publisher, "--tree-sha256", pin)["tree"]["state"] == "approved"
    restored, recovery, archive = restore_reviewed_tree(publisher, machine, tree, path, data, proof, field="model_publication")
    restored_image = (restored / "tree.img").read_bytes()

    replay = consumer.with_name(consumer.name + "-replay")
    recipe = model_tree_recipe(replay.with_suffix(".json"), model_snapshot_search_spec(path))
    run([*command, *replay_args[:-1], replay, *recipe, "--tree-from-machine", restored,
         "--tree-sha256", pin, "--tree-file", path], cwd=ROOT, timeout=25, check=True)
    measured = status("--machine-status", replay)
    assert measured["state"] == "finished" and measured["input_tree"]["model_publication"] == proof, measured
    assert (restored / "tree.img").read_bytes() == restored_image

    exported = replay.with_suffix(".txt")
    receipt = replay.with_suffix(".export.json")
    with receipt.open("xb") as output:
        run([*command, "--export-tree", restored, "--tree-sha256", pin, "--tree-file", path,
             "--artifact-sha256", digest, "--output", exported], cwd=ROOT, timeout=15, check=True, stdout=output)
    selected = json.loads(receipt.read_bytes())
    assert selected["model_publication"] == proof and exported.read_bytes() == data
    native_tree = selected["native_tree"]
    worker = verify_file_counter(*hosted, data, native_tree=native_tree, native_export=(exported, receipt))
    return {
        "backup": json.loads(archive.read_bytes()), "backup_sha256": recovery["restored_from"]["backup_sha256"],
        "publisher_manifest_sha256": machine["release"]["manifest_sha256"], "publication_goal": machine["goal"],
        "approved_machine_id": recovery["machine_id"], "hosted_input_source": native_tree, "hosted_file_measurement": worker,
        "replay": {"manifest_sha256": measured["release"]["manifest_sha256"], **{key: measured[key] for key in (
            "machine_id", "transport", "broker_session", "checkpoint", "checkpoint_source", "storage", "goal",
        )}},
    }


def measure_recovered_file(source, consumer, target_args, tree, artifact, module, metric, value, *, private=False):
    mode = f"{metric}-private" if private else metric
    machine = consumer.with_name(f"{consumer.name}-wasm-{mode}")
    protection = ("--private-input-result",) if private else ()
    run([sys.executable, "-B", PLATFORM / "host_bridge.py", *target_args[:-1], machine,
         "--run-goal", "measure-input", "--tree-from-machine", source, "--tree-sha256", tree,
         "--tree-file", artifact["guest_path"], "--input-metric", metric, *protection],
        cwd=ROOT, check=True, timeout=25)
    record = status("--machine-status", machine)
    result = record["goal"]
    assert record["state"] == "finished" and record["transport"] == "standalone", record
    assert record["storage"]["state"] == "unchanged" and record["broker_session"] is None, record
    assert result["input_sha256"] == artifact["sha256"]
    assert result["module_sha256"] == module["sha256"] and result["module_bytes"] == module["bytes"]
    if private:
        assert result["result_visibility"] == "guest-only"
        assert not {"expected_value", "measured_bytes", "measured_words",
                    "expected_result_sha256", "result_sha256"} & result.keys(), result
        return {key: result[key] for key in ("input_sha256", "module_sha256", "result_visibility")}
    assert result[f"measured_{metric}"] == value
    assert result["result_sha256"] == sha256(value.to_bytes(4, "little")).hexdigest()
    return {key: result[key] for key in ("input_sha256", "input_bytes", "module_sha256", "result_sha256")}


def recover_organizer(producer, machine, consumer, target_args, recover_backup, workload,
                      target_release, hosted, hosted_identity):
    artifact, tree, goal = machine["artifact"], machine["tree"], machine["goal"]
    expected = workload["text"].encode("ascii") + b"\r\n"
    guest_path = "/work/" + workload["destination"]
    assert goal["input_sha256"] == workload["input_sha256"] == sha256(expected).hexdigest()
    assert goal["source_path"] == "/work/" + workload["source_name"]
    assert goal["timeout_ms"] == workload["timeout_ms"] and goal["deadline_ns"] > 0
    plan = ROOT / "userspace/hello/definitions/organize-file-v5.toml"
    assert goal["definition_sha256"] == sha256(plan.read_bytes()).hexdigest()
    packaged = machine["release"].get("native_organizer", {})
    if packaged:
        assert goal["definition_sha256"] == packaged["plan_sha256"]
    if "worker_sha256" in packaged:
        assert goal["agent_program"] == "external2"
        assert goal["worker_sha256"] == packaged["worker_sha256"]
    assert artifact["state"] == "pending" and artifact["guest_path"] == guest_path, artifact
    artifact_pin = artifact["sha256"]
    assert artifact_pin == sha256(expected).hexdigest() and (producer / "candidate.bin").read_bytes() == expected
    assert status("--approve-artifact", producer, "--artifact-sha256", artifact_pin)["artifact"]["state"] == "approved"
    exported = producer.with_suffix(".artifact")
    output = status("--export-artifact", producer, "--artifact-sha256", artifact_pin, "--output", exported)
    assert output == {"machine_id": machine["machine_id"], "guest_path": guest_path,
                      "sha256": artifact_pin, "bytes": len(expected)}
    approved_data = exported.read_bytes()
    assert approved_data == expected
    assert len({goal["child_id"], goal["reviewer_id"], goal["monitor_id"]}) == 3, goal
    assert tree["state"] == "pending" and tree["revision"] == goal["publication_revision"], tree
    assert tree["batch_sha256"] == goal["batch_sha256"], tree
    saved = (producer / "tree.img").read_bytes()
    pin = tree["sha256"]
    assert sha256(saved).hexdigest() == pin
    publication = status("--tree-inventory", producer, "--tree-sha256", pin)["publication"]
    assert publication["path"] == guest_path and publication["sha256"] == artifact_pin
    assert publication["network"]["reply_sha256"] == goal["reply_sha256"]
    approved = status("--approve-tree", producer, "--tree-sha256", pin)
    assert approved["tree"]["state"] == "approved"
    source, source_record = producer, machine
    if recover_backup:
        source, source_record, _ = restore_reviewed_tree(producer, machine, tree, guest_path, expected, publication)
    source_id = source_record["machine_id"]
    run([sys.executable, "-B", PLATFORM / "host_bridge.py", *target_args,
         "--run-goal", "inspect-tree", "--tree-from-machine", source, "--tree-sha256", pin],
        cwd=ROOT, check=True, timeout=25)
    observed = status("--machine-status", consumer)
    assert observed["state"] == "finished" and observed["transport"] == "standalone", observed
    assert observed["broker_session"] is None and observed["storage"]["state"] == "unchanged", observed
    assert observed["goal"]["tree_sha256"] == pin and observed["input_tree"]["machine_id"] == source_id
    assert observed["input_tree"]["publication"] == publication
    result = None
    if "text_bytes" in target_release:
        result = measure_recovered_file(source, consumer, target_args, pin, artifact,
                                        target_release["text_bytes"], "bytes", len(expected))
    words = None
    if "text_words" in target_release:
        words = measure_recovered_file(source, consumer, target_args, pin, artifact,
                                       target_release["text_words"], "words", len(expected.split()))
    assert (source / "tree.img").read_bytes() == saved
    report = {"publication": publication, "tree_sha256": pin, "file_measurement": result,
              "approved_source_machine_id": source_id}
    if words is not None:
        report["file_word_measurement"] = words
        report["private_word_measurement"] = measure_recovered_file(
            source, consumer, target_args, pin, artifact, target_release["text_words"], "words", None, private=True,
        )
    if recover_backup:
        report["backup_sha256"] = source_record["restored_from"]["backup_sha256"]
    if hosted is not None:
        from verify_hosted_wasm import verify_file_counter

        recovered = consumer.with_suffix(".approved-file")
        selected = status("--export-tree", source, "--tree-sha256", pin, "--tree-file", guest_path,
                          "--artifact-sha256", artifact_pin, "--output", recovered)
        assert selected["machine_id"] == source_id and selected["publication"] == publication
        recovered_data = recovered.read_bytes()
        assert recovered_data == approved_data
        native_tree = selected["native_tree"] if hosted_identity["native_tree_input"] == 1 else None
        hosted_result = verify_file_counter(*hosted, recovered_data, native_tree=native_tree)
        if native_tree is not None:
            if (native_tree["source_machine_id"] != publication["machine_id"]
                    or native_tree["approved_machine_id"] != source_id
                    or native_tree["tree_sha256"] != pin or native_tree["file_sha256"] != artifact_pin
                    or native_tree.get("backup_sha256") != report.get("backup_sha256")):
                raise ValueError("the Hosted input source differs from the verified native archive")
            report["hosted_input_source"] = native_tree
        if hosted_result != result:
            raise ValueError("the Hosted measurement differs from the offline native result")
        if hosted_identity["word_counter_sha256"] is not None:
            hosted_words = verify_file_counter(*hosted, recovered_data, native_tree=native_tree, metric="words")
            if hosted_words != words:
                raise ValueError("the Hosted word count differs from the offline native result")
            report["hosted_word_measurement"] = hosted_words
        report["hosted_file_measurement"] = hosted_result
    return report


def measured_pair(first, second, revision):
    first = boot_bundle(*first, verify_files=True)
    second = boot_bundle(*second, verify_files=True)
    left, right = first.identity, second.identity
    if {first.arch, second.arch} != {"rv64", "amd64"} or left["revision"] != right["revision"]:
        raise ValueError("expected RV64 and AMD64 TLS bundles from the same commit")
    if revision is not None and left["revision"] != revision:
        raise ValueError("native TLS bundles differ from the requested commit")
    if not left.get("native_network") or left["native_network"] != right.get("native_network"):
        raise ValueError("both native bundles must contain the same measured network profile")
    return first, second


def verify_resource_bundle(bundle, tap, peer, expected, accel):
    profile = bundle.identity["native_network"]
    anchor = profile["trust_anchor_sha256"].get(NETWORK_PEERS[peer])
    if anchor is None:
        raise ValueError("the approved resource peer is absent from the native bundle")
    arch = bundle.arch
    expected_digest = sha256(expected).hexdigest()
    limit = NATIVE_RESOURCE_FRAME_LIMIT
    base = f"goal create --https-peer {peer} --reply-bytes {len(expected)}"
    with tap_descriptor(tap) as descriptor:
        args = (
            "-netdev", f"tap,id=native,fd={descriptor}", "-device", virtio(arch, "net", "netdev=native"),
            "-object", "rng-random,id=entropy,filename=/dev/urandom", "-device", virtio(arch, "rng", "rng=entropy"),
        )
        shell = QemuShell(arch=arch, accel=accel, boot_args=("-kernel", bundle.kernel, "-initrd", bundle.initrd),
                          qemu_args=args, pass_fds=(descriptor,), owned=True)
        try:
            startup = shell.read_prompt("boot the resource check bundle")
            if b"host bridge ready" in startup or f"v{bundle.identity['version']}".encode() not in startup:
                raise ValueError("unexpected boot identity for the standalone resource check")

            def require(command, *expected_lines):
                lines = shell.command(command).splitlines()
                if any(not any(line.startswith(prefix) for line in lines) for prefix in expected_lines):
                    raise ValueError(f"{arch}/{accel} did not confirm {command!r}: {lines!r}")
                return lines

            denials = {}
            for name, options, reply in (
                ("missing-grant", "--allow-mcp-call", b"MCP read grant required"),
                ("offline", "--allow-mcp-read --egress offline", b"MCP read denied by offline egress policy"),
            ):
                require(f"{base} {options}", b"goal created ")
                require("agent run hello --mcp-read", b"agent=")
                require("wait hello", b"hello exited 0x0000000000000001")
                require("recv hello", reply)
                lines = require("goal budget")
                if (b"https_tx_sent=0 https_tx_remaining=unlimited" not in lines
                        or b"https_rx_received=0 https_rx_remaining=unlimited" not in lines):
                    raise ValueError("a denied resource read spent Ethernet bytes")
                denials[name] = {"tx_bytes": 0, "rx_bytes": 0}
                require("goal close", b"goal closed")

            require(f"{base} --allow-mcp-read --https-tx-bytes {limit} --https-rx-bytes {limit}", b"goal created ")
            lines = require("goal status --https", f"https_peer={peer} grants=mcp-read".encode())
            policy, = [line.split(b"=", 1)[1].decode() for line in lines
                       if re.fullmatch(rb"https_peer_policy_sha256=[0-9a-f]{64}", line)]
            launched = require("agent run hello --mcp-read", b"agent=")
            child, = [line.split(b" child=", 1)[1] for line in launched
                      if re.fullmatch(rb"agent=0x[0-9a-f]{16} child=0x[0-9a-f]{16}", line)]
            require("wait hello", b"hello exited 0x0000000000000000")
            if expected not in require("recv hello"):
                raise ValueError("the resource reply differs from the approved text")
            require("goal status --https", f"https_peer={peer} grants=none".encode())
            budget = require("goal budget", f"available=0 reserved=0 spent={len(expected)}".encode())
            tx, = [int(line.split()[0].split(b"=")[1]) for line in budget if line.startswith(b"https_tx_sent=")]
            rx, = [int(line.split()[0].split(b"=")[1]) for line in budget if line.startswith(b"https_rx_received=")]
            if not all(1 <= count <= limit for count in (tx, rx)):
                raise ValueError("the resource frame charges differ from the approved bounds")
            for label, count in (("tx", tx), ("rx", rx)):
                counter = "sent" if label == "tx" else "received"
                if f"https_{label}_{counter}={count} https_{label}_remaining={limit - count}".encode() not in budget:
                    raise ValueError("the resource frame charges differ from the remaining budget")
            audit, = [line for line in require("goal audit --https-results") if line.startswith(b"request=")]
            row = (f" child={child.decode()} operation=mcp-read peer={peer} status=complete tx_bytes={tx} rx_bytes={rx}").encode()
            suffix = f" collected=yes result_bytes={len(expected)} result_sha256={expected_digest}".encode()
            if not re.fullmatch(rb"request=0x[0-9a-f]{16}" + re.escape(row) + rb" elapsed_ms=\d+" + re.escape(suffix), audit):
                raise ValueError("the resource audit differs from the collected result and frame charges")
            require("goal close", b"goal closed")
            if audit not in require("goal audit --https-results --last-closed"):
                raise ValueError("closing the goal changed its resource audit")
        finally:
            shell.close()
    return {
        "architecture": arch, "accelerator": accel, "peer": peer,
        "manifest_sha256": bundle.identity["manifest_sha256"], "kernel_sha256": bundle.kernel_sha256,
        "initrd_sha256": bundle.initrd_sha256, "profile_sha256": profile["profile_sha256"],
        "trust_anchor_sha256": anchor, "peer_policy_sha256": policy, "reply_sha256": expected_digest,
        "reply_bytes": len(expected), "tx_bytes": tx, "rx_bytes": rx, "denials": denials, "audit_retained": True,
    }


def verify_resource_pair(first, second, *, tap, reply, peer, accel, revision):
    bundles = {bundle.arch: bundle for bundle in measured_pair(first, second, revision)}
    return [verify_resource_bundle(bundles[arch], tap, peer, reply, mode)
            for arch, mode in sorted(native_mcp_resource_profiles(accel))]


def verify_pair(first, second, *, tap, reply, peer, accel, revision, failure=None,
                recover_backup=False, organizer=False, hosted=None, progress=True, resource_checkpoint=False,
                model_checkpoint=False):
    if organizer and failure:
        raise ValueError("the organizer check expects a successful publication")
    if hosted is not None and not (organizer or model_checkpoint):
        raise ValueError("Hosted measurement requires a reviewed Native publication")
    if sum((organizer, resource_checkpoint, model_checkpoint)) > 1:
        raise ValueError("select one organizer, resource checkpoint or model checkpoint workload")
    first, second = measured_pair(first, second, revision)
    left, right = first.identity, second.identity
    if resource_checkpoint and any(entry.get("native_resource_checkpoint") is not True for entry in (left, right)):
        raise ValueError("both measured releases must support Native MCP resource checkpoints")
    if model_checkpoint and any(entry.get("native_model_checkpoint") is not True for entry in (left, right)):
        raise ValueError("both measured releases must support Native model checkpoints")
    if model_checkpoint and reply not in MODEL_PLAN_ACTIONS:
        raise ValueError("the Native model checkpoint expects a search or skip decision")
    operation = MODEL_PLAN if model_checkpoint else "mcp-read" if resource_checkpoint else None
    model_ceiling = None
    if model_checkpoint:
        native = {first.arch: left, second.arch: right}
        model_ceiling = native_model_checkpoint_request(native, peer, reply).get("model_token_ceiling")
    apply_saved_search = (model_checkpoint and failure is None and reply == "search" and recover_backup
                          and all(entry.get("offline_goal_policy") == 1 for entry in (left, right)))
    if hosted is not None and model_checkpoint and not apply_saved_search:
        raise ValueError("model publication requires a recovered search and offline goal support")
    if organizer:
        plans = [release.get("native_organizer", {}).get("plan_sha256") for release in (left, right)]
        if plans[0] != plans[1]:
            raise ValueError("native organizer bundles must measure the same plan")
        for name in ("text_bytes", "text_words"):
            if left.get(name) != right.get(name):
                raise ValueError(f"native organizer bundles must measure the same {name} module")
    hosted_identity = None
    if hosted is not None:
        from verify_deployment_release import check_identity

        bundle, pin, _ = hosted
        rv64, amd64 = (first, second) if first.arch == "rv64" else (second, first)
        hosted_identity = check_identity(bundle, pin, rv64.directory, amd64.directory, revision,
                                         rv64_pin=rv64.identity["manifest_sha256"],
                                         amd64_pin=amd64.identity["manifest_sha256"])
        if hosted_identity["file_counter_sha256"] is None or model_checkpoint and hosted_identity["native_tree_input"] != 1:
            raise ValueError("the paired deployment lacks the required Hosted file counter profile")
    reports = []
    with TemporaryDirectory(prefix="clavenar-native-tap-") as temp:
        root = Path(temp)
        for index, (source, target) in enumerate(((first, second), (second, first))):
            producer = root / f"producer-{index}"
            consumer = root / f"inspection-{index}"
            arch, target_arch = source.arch, target.arch
            release, target_release = source.identity, target.identity
            source_args = boot_options(source, accel, producer)
            target_args = boot_options(target, accel, consumer)
            spec = root / f"request-{index}.json"
            expected = {"reply": reply} if failure is None else {"expected_failure": failure}
            definition = NATIVE_ORGANIZER_GOAL if organizer else "native-record-search"
            persistence = ("--retain-tree",) if organizer else ("--scratch-checkpoint", "--retain-checkpoint")
            workload = {"schema": 1, "definition": definition, "peer": peer, **expected}
            if operation is not None:
                workload["operation"] = operation
            if model_ceiling is not None:
                workload["model_tokens"] = model_ceiling
            if organizer:
                text = "Hello from the paired organizer"
                workload.update(source_name="draft.txt", destination="reviewed-note.txt", text=text,
                                timeout_ms=7000,
                                input_sha256=sha256(text.encode("ascii") + b"\r\n").hexdigest())
            spec.write_text(json.dumps(workload))
            run([sys.executable, "-B", PLATFORM / "host_bridge.py", *source_args, "--native-tap", tap,
                 "--goal-spec", spec, "--goal-sha256", sha256(spec.read_bytes()).hexdigest(), *persistence],
                cwd=ROOT, check=True, timeout=25)
            machine = status("--machine-status", producer)
            assert machine["state"] == "finished" and machine["transport"] == "native-network", machine
            assert machine["broker_session"] is None and not (producer / "broker.sqlite3").exists()
            assert machine["network"]["profile_sha256"] == release["native_network"]["profile_sha256"]
            if organizer:
                report = recover_organizer(producer, machine, consumer, target_args,
                                           recover_backup, workload, target_release, hosted, hosted_identity)
                allowance = verify_tiny_allowance(source_args, root, root / f"denied-budget-{index}",
                                                  tap, peer, reply, definition, persistence)
                miss = verify_local_miss(source_args, root / f"local-miss-{index}", tap, workload)
                reports.append({"producer": arch, "consumer": target_arch, **report,
                                "refusals": {"transmit_limit": allowance, "local_miss": miss}})
                if progress:
                    print(f"Verified the native organizer on {arch} and offline tree recovery on {target_arch}", flush=True)
                continue
            checkpoint = machine["checkpoint"]
            assert checkpoint["state"] == "retained-native" and checkpoint["generation"] == 2
            assert checkpoint.get("checkpoint_operation") == workload.get("operation")
            if failure is None:
                assert checkpoint["phase"] == "native-completed"
                if model_checkpoint:
                    assert checkpoint["model_action"] == reply
                    assert checkpoint["reply_sha256"] == machine["goal"]["network_reply_sha256"]
                else:
                    assert checkpoint["reply_sha256"] == sha256(reply.encode("utf-8")).hexdigest()
            else:
                assert checkpoint["phase"] == "native-failed" and checkpoint["terminal_status"] == failure
                assert "reply_sha256" not in checkpoint
            assert checkpoint["network_tx"] > 0 and checkpoint["network_rx"] > 0
            saved = (producer / "checkpoint.img").read_bytes()
            assert sha256(saved).hexdigest() == checkpoint["sha256"]
            source_directory, source_record = producer, machine
            if recover_backup:
                source_directory, source_record = archive_and_restore(root, producer, machine, checkpoint)
            search = None
            publication = None
            goal_options = ("--run-goal", "inspect-native-search")
            checkpoint_options = ("--checkpoint-from-machine", source_directory, "--checkpoint-sha256", checkpoint["sha256"])
            if apply_saved_search:
                tree_options, search = approve_model_search_snapshot(source_args, consumer, release)
                goal_options = model_tree_recipe(consumer.with_suffix(".json"), model_snapshot_search_spec()) + tree_options
            run([sys.executable, "-B", PLATFORM / "host_bridge.py", *target_args,
                 *goal_options, *checkpoint_options], cwd=ROOT, check=True, timeout=25)
            inspected = status("--machine-status", consumer)
            assert inspected["state"] == "finished" and inspected["transport"] == "standalone", inspected
            assert inspected["broker_session"] is None and not (consumer / "checkpoint.img").exists()
            assert inspected["checkpoint"] == {"state": "discarded", "phase": "read-only-inspection"}
            assert inspected["checkpoint_source"]["machine_id"] == source_record["machine_id"]
            if recover_backup:
                assert inspected["checkpoint_source"]["restored_from"] == source_record["restored_from"]
            assert inspected["goal"].get("reply_sha256") == checkpoint.get("reply_sha256")
            assert inspected["goal"].get("terminal_status") == checkpoint.get("terminal_status")
            assert inspected["goal"].get("checkpoint_operation") == workload.get("operation")
            if failure and target_release.get("native_checkpoint_status") == 1:
                assert inspected["goal"]["checkpoint_failure"] == failure
            assert inspected["goal"]["checkpoint_policy"] == checkpoint["peer_policy_sha256"]
            if apply_saved_search and hosted is not None:
                publication = replay_model_publication(consumer, target_args, source_args, tree_options, checkpoint_options, hosted)
            assert (source_directory / "checkpoint.img").read_bytes() == saved
            assert status("--cancel-machine", source_directory)["checkpoint"]["state"] == "revoked"
            assert not (source_directory / "checkpoint.img").exists()
            allowance = verify_tiny_allowance(source_args, root, root / f"denied-budget-{index}",
                                              tap, peer, reply, definition, persistence,
                                              checkpoint_operation=operation)
            row = {
                "producer": arch, "consumer": target_arch,
                "producer_machine_id": machine["machine_id"],
                "producer_manifest_sha256": release["manifest_sha256"],
                "consumer_manifest_sha256": target_release["manifest_sha256"],
                "profile_sha256": machine["network"]["profile_sha256"],
                "journal_hex": saved.hex(), "backup": source_record.get("restored_from"),
                "inspection": {key: inspected[key] for key in (
                    "machine_id", "transport", "broker_session", "checkpoint", "checkpoint_source", "goal",
                )},
                "transmit_refusal": allowance,
            }
            if model_checkpoint:
                row["producer_goal"] = machine["goal"]
            if search is not None:
                assert inspected["storage"]["state"] == "unchanged"
                row["offline_snapshot_search"] = search | {key: inspected[key] for key in (
                    "input_tree", "input_artifact", "storage",
                )}
            if publication is not None:
                row["reviewed_publication"] = publication
            if model_ceiling is not None:
                row["model_token_refusal"] = verify_model_token_refusal(
                    source_args, root / f"denied-model-tokens-{index}", tap, workload, persistence,
                )
            reports.append(row)
            if progress:
                action = "model plan" if model_checkpoint else "MCP read" if resource_checkpoint else "MCP call"
                print(f"Verified one native {action} on {arch} and offline recovery on {target_arch}", flush=True)
    return reports


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rv64", required=True, type=Path)
    parser.add_argument("--rv64-sha256", required=True)
    parser.add_argument("--amd64", required=True, type=Path)
    parser.add_argument("--amd64-sha256", required=True)
    parser.add_argument("--tap", required=True, type=tap_name)
    parser.add_argument("--accel", choices=("tcg", "kvm"), default="tcg")
    parser.add_argument("--peer", choices=tuple(NETWORK_PEERS), default="primary")
    outcome = parser.add_mutually_exclusive_group()
    outcome.add_argument("--reply", default="Hello from MCP")
    outcome.add_argument("--expected-failure", choices=NATIVE_FAILURE_REPLIES)
    parser.add_argument("--organizer", action="store_true", help="recover a reviewed native organizer tree")
    parser.add_argument("--recover-backup", action="store_true", help="restore and inspect an exact backup after revoking its producer")
    parser.add_argument("--revision")
    parser.add_argument("--json", action="store_true", help="print the native paired receipts as JSON")
    parser.add_argument("--hosted-bundle", type=Path, help="also measure the approved file in Hosted")
    parser.add_argument("--hosted-sha256", help="pin the Hosted checksum manifest")
    parser.add_argument("--bubblewrap", type=Path, help="absolute executable path for the Hosted sandbox")
    args = parser.parse_args()
    hosted = args.hosted_bundle, args.hosted_sha256, args.bubblewrap
    if any(value is not None for value in hosted) and (None in hosted or not args.organizer):
        parser.error("Hosted verification needs --organizer, --hosted-bundle, --hosted-sha256 and --bubblewrap")
    report = verify_pair((args.rv64, args.rv64_sha256), (args.amd64, args.amd64_sha256),
                tap=args.tap, reply=args.reply, peer=args.peer, accel=args.accel, revision=args.revision,
                failure=args.expected_failure, recover_backup=args.recover_backup, organizer=args.organizer,
                hosted=hosted if args.hosted_bundle is not None else None, progress=not args.json)
    if args.json:
        print(json.dumps(report, sort_keys=True))
