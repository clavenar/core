"""Run the native release's bounded Wasm module in a real Hosted sandbox."""

import argparse
from contextlib import closing
from hashlib import sha256
import json
import sys
import re
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory

from test_clavenard import BUILD, DAEMON, ROOT, await_outcome, build_daemon, call, create, require, serve
from hosted_package import add_package_arguments, checked_package
from qemu_artifacts import build_wasm_fixture, build_wasm_module
from boot_bundle import (
    PORTABLE_MAX_FUEL, PORTABLE_MODULE_BYTES, PORTABLE_STDIN_BYTES, boot_bundle,
    portable_fuel_limit, portable_module_limit, portable_stdin_limit,
)
from boot_images import snapshot
from test_qemu_guest_only import QemuShell


def build_runner():
    run(["cargo", "rustc", "--locked", "-p", "clavenard", "--bin", "clavenar-wasm-worker",
         "--target-dir", BUILD, "--release", "--", "-C", "target-feature=+crt-static",
         "-C", "strip=symbols"], cwd=ROOT, check=True)
    return BUILD / "release" / "clavenar-wasm-worker"


def execute(runtime, launcher, worker, module, arguments, state, output, exit_code, *,
            pinned=False, stdin=None, daemon=DAEMON, archive=False, handoff=None, egress=None,
            oversized_stdin=False, secret_events=False):
    profile = runtime / "profile.json"
    worker_sha256 = sha256(worker.read_bytes()).hexdigest()
    config = {
        "version": 1, "launcher": str(launcher), "arguments": arguments,
        "worker": {"file": str(worker), "sha256": worker_sha256},
    }
    module_sha256 = sha256(module).hexdigest()
    if pinned:
        path = runtime / "pinned.wasm"
        path.write_bytes(module)
        config["module"] = {"file": str(path), "sha256": module_sha256}
    profile.write_text(json.dumps(config))
    exports = runtime / "published"
    publication = None
    persistence = () if egress == "secret" else ("--state", runtime / "state", "--publish-dir", exports)
    with serve(runtime, "--sandbox", profile, *persistence, daemon=daemon):
        if pinned:
            sandbox = require(runtime, "features", "features")["sandbox"]
            assert sandbox["module_sha256"] == module_sha256, sandbox
            path.write_bytes(b"changed after daemon startup")
        goal = create(runtime, **({"egress": egress} if egress else {}))
        if egress == "secret":
            for operation, fields in (
                ("goal-pause", {}),
                ("model-reserve", {"request_id": "1" * 32, "tokens": 1}),
                ("tool-reserve", {"request_id": "1" * 32, "plan_id": "2" * 32}),
            ):
                denied = require(runtime, operation, "error", id=goal, **fields)
                assert denied["code"] == "forbidden" and "Secret" in denied["message"], denied
        payload = stdin if pinned else module
        if payload is not None:
            grant = call(runtime, "goal-grant-input", id=goal, data_hex=payload.hex())
            if oversized_stdin and grant["kind"] == "error":
                assert grant == {"kind": "error", "code": "invalid-request",
                                 "message": f"expected up to {len(payload) - 1} input bytes as lowercase hexadecimal"}, grant
                absent = require(runtime, "goal-input-status", "error", id=goal)
                assert absent["code"] == "not-found", absent
                return None
            assert grant["kind"] == "goal-input", grant
            assert grant["input"]["sha256"] == sha256(payload).hexdigest()
        require(runtime, "goal-start", "goal", id=goal)
        summary = await_outcome(runtime, goal)
        assert summary["state"] == state and summary.get("exit_code") == exit_code, summary
        if egress is not None:
            assert summary["egress"] == egress, summary
        assert summary["worker_sha256"] == worker_sha256, summary
        assert summary.get("module_sha256") == (module_sha256 if pinned else None), summary
        result_flags = {}
        if egress in ("confidential", "secret"):
            listed = require(runtime, "goal-list", "goal-list")["goals"]
            matching = [item for item in listed if item["id"] == goal]
            assert matching == [summary], matching
            denied = require(runtime, "goal-result", "error", id=goal)
            assert denied["code"] == "forbidden" and "stdout_hex" not in denied, denied
            denied = require(runtime, "publication-stage", "error", id=goal, target="private.bin")
            assert denied["code"] == "forbidden" and not (exports / "private.bin").exists(), denied
            result_flags["show_protected"] = True
        observed = require(runtime, "goal-result", "goal-result", id=goal, **result_flags)
        assert bytes.fromhex(observed["stdout_hex"]) == output, observed
        if pinned and state == "succeeded" and egress not in ("confidential", "secret"):
            publication = confirm_portable_publication(runtime, goal, module_sha256, output)
        if egress == "secret":
            closed = require(runtime, "goal-close", "goal", id=goal)["goal"]
            assert closed["egress"] == "secret" and "exit_code" not in closed, closed
            assert require(runtime, "goal-audit", "error", id=goal)["code"] == "unavailable"
            if secret_events:
                confirm_secret_denials(runtime, daemon, goal)
        elif pinned:
            audit = confirm_portable_audit(runtime, goal, summary)
            if egress is not None:
                assert audit["record"]["goal"]["egress"] == egress, audit
    if egress == "secret":
        with serve(runtime, daemon=daemon):
            assert require(runtime, "goal-status", "error", id=goal)["code"] == "not-found"
            if secret_events:
                assert require(runtime, "goal-events", "error", id=goal, query={})["code"] == "not-found"
    if archive:
        assert publication is not None
        return confirm_portable_archive(runtime, daemon, goal, publication, output, handoff=handoff)


def confirm_secret_denials(runtime, daemon, goal):
    refused = require(runtime, "publication-commit", "error", id=goal, review_sha256="1" * 64)
    assert refused["code"] == "forbidden", refused
    for _ in range(32):
        refused = require(runtime, "model-reserve", "error", id=goal, request_id="2" * 32, tokens=1)
        assert refused["code"] == "forbidden", refused
    log = require(runtime, "goal-events", "goal-events", id=goal, query={})["log"]
    assert (log["last_sequence"], log["overwritten"], log["unclassified"]) == (35, 3, 0), log
    assert log["events"] == [{"sequence": index, "category": "model-reserve", "reason": "forbidden"}
                             for index in range(4, 36)], log
    assert {(item["category"], item["reason"]): item["total"] for item in log["counters"]} == {
        ("model-reserve", "forbidden"): 33, ("tool-reserve", "forbidden"): 1, ("publication-commit", "forbidden"): 1,
    }, log
    read = run([daemon, "goal", runtime, "events", goal, "--after", "4", "--limit", "1",
                "--category", "model-reserve", "--reason", "forbidden"], capture_output=True, check=True, timeout=4)
    page = json.loads(read.stdout)["result"]["log"]
    assert page["events"] == log["events"][1:2] and page["next_after"] == 5 and page["has_more"], page


def verify_file_counter(bundle, pin, launcher, data, *, native_tree=None, native_export=None, metric="bytes"):
    from hosted_release import wasm_profile

    if metric not in ("bytes", "words"):
        raise ValueError("expected a file measurement of bytes or words")
    profile = wasm_profile(bundle, pin, launcher, file_counter=metric == "bytes", file_words=metric == "words")
    maximum = profile.get("input_max_bytes", 64)
    if len(data) > maximum:
        raise ValueError(f"the {metric} measurement accepts at most {maximum} input bytes")
    value = len(data) if metric == "bytes" else len(re.findall(rb"[\x21-\xff]+", data))
    module_pin = profile["module"]["sha256"]
    input_pin = sha256(data).hexdigest()

    def grant_input(runtime, goal):
        if native_export is not None:
            path, receipt = native_export
            applied = run([daemon, "goal", runtime, "grant-input", goal, path, "--native-tree-receipt", receipt],
                          check=True, capture_output=True, timeout=8)
            response = json.loads(applied.stdout)
            assert response["version"] == 1 and response["result"]["kind"] == "goal-input", response
            return response["result"]["input"]
        request = {"id": goal, "data_hex": data.hex()}
        if native_tree is not None:
            request["native_tree"] = native_tree
        return require(runtime, "goal-grant-input", "goal-input", **request)["input"]

    def measure(runtime, goal):
        sandbox = require(runtime, "features", "features")["sandbox"]
        assert sandbox.get("input_max_bytes") == profile.get("input_max_bytes"), sandbox
        require(runtime, "goal-start", "goal", id=goal)
        summary = await_outcome(runtime, goal)
        assert summary["state"] == "succeeded" and summary["exit_code"] == 0, summary
        assert summary["sandbox_sha256"] == sandbox["policy_sha256"], summary
        assert summary["module_sha256"] == module_pin, summary
        assert summary["worker_sha256"] == profile["worker"]["sha256"], summary
        observed = require(runtime, "goal-result", "goal-result", id=goal)
        result = bytes.fromhex(observed["stdout_hex"])
        assert result == value.to_bytes(4, "little"), observed
        audit = confirm_portable_audit(runtime, goal, summary)
        assert audit["record"]["input"].get("native_tree") == native_tree, audit
        return {"module_sha256": module_pin, "input_sha256": input_pin,
                "input_bytes": len(data), "result_sha256": sha256(result).hexdigest()}

    with TemporaryDirectory(prefix="clv-hosted-file-counter-") as directory:
        runtime = Path(directory)
        config = runtime / "file-counter.json"
        config.write_text(json.dumps(profile))
        daemon = bundle / "bin/clavenard"
        state = runtime / "state"
        with serve(runtime, "--sandbox", config, "--state", state, daemon=daemon):
            goal = create(runtime, "Measure the approved input")
            grant = grant_input(runtime, goal)
            assert grant["sha256"] == input_pin and grant.get("native_tree") == native_tree, grant
            if native_tree is None:
                return measure(runtime, goal)
            require(runtime, "goal-pause", "goal", id=goal)
            checkpoint = require(runtime, "checkpoint-inspect", "checkpoint", id=goal)["checkpoint"]
            recovery = {"id": goal, "generation": 1, "checkpoint_sha256": checkpoint["sha256"]}
            claim = require(runtime, "checkpoint-claim", "checkpoint", **recovery)["checkpoint"]["claim"]["id"]
        backup, restored = runtime / "ledger-backup", runtime / "restored-ledger"
        captured = run([daemon, "backup", state, backup], check=True, capture_output=True, timeout=8)
        backup_pin = json.loads(captured.stdout)["manifest_sha256"]
        run([daemon, "restore", backup, restored, "--sha256", backup_pin], check=True,
            capture_output=True, timeout=8)
        with serve(runtime, "--sandbox", config, "--state", restored, daemon=daemon):
            require(runtime, "goal-resume", "goal", **recovery, claim_id=claim)
            reissued = grant_input(runtime, goal)
            assert reissued["grant_id"] != grant["grant_id"] and reissued["native_tree"] == native_tree
            return measure(runtime, goal)


def confirm_portable_publication(runtime, goal, module_sha256, output):
    target = goal + ".bin"
    stage = require(runtime, "publication-stage", "publication", id=goal, target=target)["receipt"]
    assert stage["scope"]["module_sha256"] == module_sha256, stage
    assert stage["scope"]["output_sha256"] == sha256(output).hexdigest(), stage
    approval = stage["review_sha256"]
    require(runtime, "publication-approve", "publication", id=goal, review_sha256=approval)
    require(runtime, "publication-commit", "publication", id=goal, review_sha256=approval)
    assert (runtime / "published" / target).read_bytes() == output
    return approval


def confirm_portable_archive(runtime, daemon, goal, review, output, *, handoff=None):
    backup, restored = runtime / "publication-backup", runtime / "restored-publication"
    def command(*arguments):
        report = run([daemon, *arguments], capture_output=True, check=True, timeout=8)
        return json.loads(report.stdout)

    captured = command("backup", runtime / "state", backup, "--publish-dir", runtime / "published")
    pin = captured["manifest_sha256"]
    assert pin == sha256((backup / "backup.json").read_bytes()).hexdigest()
    assert captured["backup"]["version"] == 2, captured
    assert command("verify-backup", backup, "--sha256", pin) == captured
    (runtime / "published" / (goal + ".bin")).unlink()
    command("restore", backup, restored, "--sha256", pin)
    assert (restored / f"publication-{goal}.bin").read_bytes() == output
    destination = runtime / "recovered-result.bin"
    recovered = command("extract-publication", backup, goal, destination, "--sha256", pin, "--review-sha256", review)
    assert destination.read_bytes() == output
    assert recovered["publication"]["review_sha256"] == review
    proof = {"manifest_sha256": pin, "review_sha256": review, "output_sha256": sha256(output).hexdigest()}
    if handoff:
        proof["handoff"] = handoff(restored, goal, review, pin, output, backup)
    return proof


def confirm_wasm_handoff(runtime, launcher, worker, daemon, restored, producer, review, pin, output, backup, *,
                         preserve_archive=False):
    reader = build_wasm_fixture(runtime, "stdin")
    profile = runtime / "archive-reader.json"
    profile.write_text(json.dumps({
        "version": 1, "launcher": str(launcher), "arguments": ["--module", "run-stdin", "0"],
        "worker": {"file": str(worker), "sha256": sha256(worker.read_bytes()).hexdigest()},
        "module": {"file": str(reader), "sha256": sha256(reader.read_bytes()).hexdigest()},
    }))
    exports = runtime / "successor"
    with serve(runtime, "--state", restored, "--publish-dir", exports, "--sandbox", profile, daemon=daemon):
        goal = create(runtime, "Read recovered output in Wasm")
        operation = {"id": goal, "source_goal": producer, "review_sha256": review,
                     "archive_manifest_sha256": pin}
        issued = require(runtime, "goal-grant-publication-input", "goal-input", **operation)["input"]
        assert issued["sha256"] == sha256(output).hexdigest(), issued
        assert issued["publication"]["archive_manifest_sha256"] == pin, issued
        require(runtime, "goal-pause", "goal", id=goal)
        checkpoint = require(runtime, "checkpoint-inspect", "checkpoint", id=goal)["checkpoint"]
        checkpoint_pin = checkpoint["sha256"]
        claim = require(runtime, "checkpoint-claim", "checkpoint", id=goal, generation=1,
                        checkpoint_sha256=checkpoint_pin)["checkpoint"]["claim"]["id"]
    repacked_pin = None
    if preserve_archive:
        backup, next_state = runtime / "inherited", runtime / "second-restore"
        capture = run([daemon, "backup", restored, backup, "--preserve-archive", pin],
                      capture_output=True, check=True, timeout=8)
        measured = json.loads(capture.stdout)
        assert measured["backup"]["inherited_manifest_sha256"] == pin, measured
        repacked_pin = measured["manifest_sha256"]
        run([daemon, "restore", backup, next_state, "--sha256", repacked_pin],
            capture_output=True, check=True, timeout=8)
        restored = next_state
    with serve(runtime, "--state", restored, "--publish-dir", exports, "--sandbox", profile, daemon=daemon):
        require(runtime, "goal-resume", "goal", id=goal, generation=1, checkpoint_sha256=checkpoint_pin,
                claim_id=claim)
        sealed = require(runtime, "goal-grant-publication-input", "goal-input", **operation)["input"]
        assert issued["sha256"] == sealed["sha256"] and issued["grant_id"] != sealed["grant_id"], sealed
        require(runtime, "goal-start", "goal", id=goal)
        summary = await_outcome(runtime, goal)
        assert summary["state"] == "succeeded", summary
        outcome = require(runtime, "goal-result", "goal-result", id=goal)
        expected = (output[0] + len(output)).to_bytes(4, "little")
        assert bytes.fromhex(outcome["stdout_hex"]) == expected, outcome
        next_review = require(runtime, "publication-stage", "publication", id=goal,
                              target="followup.bin")["receipt"]["review_sha256"]
        require(runtime, "publication-approve", "publication", id=goal, review_sha256=next_review)
        require(runtime, "publication-commit", "publication", id=goal, review_sha256=next_review)
        assert (exports / "followup.bin").read_bytes() == expected
        require(runtime, "goal-close", "goal", id=goal)
        pins = {}
        for role, goal_id in (("source", producer), ("result", goal)):
            packet = run([daemon, "goal", runtime, "audit", goal_id],
                         capture_output=True, check=True, timeout=8).stdout
            audit_path = runtime / (role + "-audit.json")
            audit_path.write_bytes(packet)
            pins[role] = audit_path, json.loads(packet)["result"]["packet"]["sha256"]
    source_path, source_sha = pins["source"]
    result_path, result_sha = pins["result"]
    command = [daemon, "verify-audit", result_path, "--sha256", result_sha,
               "--source-audit", source_path, "--source-sha256", source_sha, "--backup", backup]
    if repacked_pin:
        command.extend(["--backup-sha256", repacked_pin])
    checked = run(command, capture_output=True, check=True, timeout=8)
    proof = json.loads(checked.stdout)
    assert proof["source_review_sha256"] == review and proof["archive_manifest_sha256"] == pin, proof
    receipt = {"input_sha256": issued["sha256"], "output_sha256": sha256(expected).hexdigest(),
            "checkpoint_sha256": checkpoint_pin, "source_review_sha256": review,
            "archive_manifest_sha256": pin, "source_audit_sha256": source_sha, "audit_sha256": result_sha,
            "review_sha256": next_review}
    if repacked_pin:
        receipt["inherited_backup_sha256"] = repacked_pin
    return receipt


def confirm_portable_audit(runtime, goal, summary):
    closed = require(runtime, "goal-close", "goal", id=goal)["goal"]
    packet = require(runtime, "goal-audit", "goal-audit", id=goal)["packet"]
    assert packet["record"]["goal"]["module_sha256"] == summary["module_sha256"], packet
    expected_exit = summary.get("exit_code")
    assert closed.get("exit_code") == packet["record"]["goal"].get("exit_code") == expected_exit, packet
    return packet


def compare_native(runtime, architecture, accelerator, bundle, module, score, *, manifest=None):
    bundle = bundle.resolve()
    manifest = manifest or sha256((bundle / "SHA256SUMS").read_bytes()).hexdigest()
    directory = runtime / architecture
    result = run(["python3", "-B", ROOT / "platforms/qemu-riscv64-virt/host_bridge.py",
         "--arch", architecture, "--accel", accelerator, "--standalone",
         "--bundle", bundle, "--bundle-sha256", manifest, "--run-goal", "local-rank",
         "--lease-ms", "12000", "--machine-dir", directory, "--rank-result"],
                 cwd=ROOT, timeout=16, check=True, capture_output=True)
    assert result.stdout == score.to_bytes(4, "little", signed=True), result.stdout
    record = json.loads((directory / "machine.json").read_bytes())
    release, goal = record["release"], record["goal"]
    assert record["state"] == "finished" and record["exit_status"] == 0, record
    assert record["transport"] == "standalone" and record["broker_session"] is None, record
    assert record["architecture"] == architecture and record["accelerator"] == accelerator, record
    assert release["manifest_sha256"] == manifest, release
    assert release["local_rank"]["sha256"] == sha256(module).hexdigest(), release
    assert goal["counts"] == [4, 1] and goal["module_sha256"] == sha256(module).hexdigest(), goal
    assert goal["state"] == "completed" and goal["score"] == score, goal
    assert goal["result_sha256"] == sha256(score.to_bytes(4, "little", signed=True)).hexdigest(), goal
    assert goal["read_bytes"] == len(module) and goal["reply_bytes"] == 4 and goal["cpu_ns"] > 0, goal
    return {"architecture": architecture, "accelerator": accelerator,
            "release": release["version"], "kernel_sha256": record["kernel_sha256"],
            "manifest_sha256": manifest,
            "result_sha256": goal["result_sha256"], "cpu_ns": goal["cpu_ns"]}


def compare_native_stream(runtime, bundle, architecture, accelerator, manifest, expected):
    release = boot_bundle(bundle, manifest, verify_files=True)
    stream = release.identity["wasi_stream"]
    stdin = stream["input"]
    assert release.arch == architecture and release.identity["offline_goal_policy"] == 1
    assert stream["sha256"] == expected["module_sha256"] and stdin["sha256"] == expected["input_sha256"]
    worker = release.metadata["portable_worker_sha256"]
    kernel = snapshot(release.kernel, runtime / f"stream-{architecture}.elf", release.kernel_sha256,
                      maximum=64 * 1024 * 1024)
    initrd = snapshot(release.initrd, runtime / f"stream-{architecture}.cpio", release.initrd_sha256,
                     maximum=64 * 1024 * 1024)
    read_bytes = stream["bytes"] + stdin["bytes"]
    reply_bytes = 4 + stdin["bytes"]
    launch = (
        f"agent run external --wasm-file {stream['name']} --module-sha256 {stream['sha256']} "
        f"--wasi-stdin {stdin['name']} --stdin-sha256 {stdin['sha256']} --wasi-stdout"
    )
    with closing(QemuShell(kernel=kernel.path, qemu_args=("-initrd", str(initrd.path)),
                           arch=architecture, accel=accelerator)) as guest:
        guest.read_prompt("packaged WASI stream boot")
        def start(fuel):
            assert b"goal created 0x" in guest.command(
                f"goal create --egress offline --agent-sha256 {worker} --read-under /initrd "
                f"--read-bytes {read_bytes} --reply-bytes {reply_bytes}")
            assert b"egress=offline" in guest.command("goal status").splitlines()
            assert b"file granted" in guest.command("goal grant-file --directory /initrd").splitlines()
            assert b"agent=0x" in guest.command(f"{launch} --fuel {fuel}")

        start(96)
        completion = guest.command("wait external")
        assert b"external exited 0x0000000000000000" in completion.splitlines(), completion
        reply = guest.command("recv external").splitlines()
        assert b"Wasm result 0" in reply and b'Wasm stdout "AB\\n"' in reply, reply
        assert b"goal closed" in guest.command("goal close").splitlines()
        audit = guest.command("goal audit --last-closed --wasm")
        assert b"queued=yes collected=yes completion=exited" in audit, audit
        assert f"result_sha256={expected['result_sha256']}".encode() in audit, audit
        assert f"verified_stdin_bytes={stdin['bytes']}".encode() in audit, audit
        assert f"verified_module_bytes={stream['bytes']}".encode() in audit, audit
        reads = guest.command("goal audit --last-closed --reads").splitlines()
        assert f"read_bytes={read_bytes}".encode() in reads, reads
        budget = guest.command("goal budget --last-closed").splitlines()
        assert f"available=0 reserved=0 spent={reply_bytes}".encode() in budget, budget
        cpu = guest.command("goal budget --last-closed --cpu-ns")
        measured = re.search(rb"(?m)^cpu_ns=([1-9][0-9]*) ", cpu)
        assert measured, cpu
        start(1)
        assert b"external exited 0x0000000000000001" in guest.command("wait external").splitlines()
        denied = guest.command("recv external").splitlines()
        assert b"Wasm execution limit reached" in denied, denied
        assert not any(line.startswith(b"Wasm stdout") for line in denied), denied
        assert b"goal closed" in guest.command("goal close").splitlines()
        limit = guest.command("goal audit --last-closed --wasm")
        assert b"reply=fuel-exhausted reply_bytes=0" in limit, limit
        balance = guest.command("goal budget --last-closed").splitlines()
        assert f"available={reply_bytes} reserved=0 spent=0".encode() in balance, balance
    return {"architecture": architecture, "accelerator": accelerator,
            "manifest_sha256": release.identity["manifest_sha256"], "kernel_sha256": kernel.digest,
            "initrd_sha256": initrd.digest, "result_sha256": expected["result_sha256"],
            "read_bytes": read_bytes, "reply_bytes": reply_bytes, "guest_cpu_ns": int(measured[1]),
            "fuel_exhausted_without_reply": True}


def verify(launcher, *, amd64=None, rv64=None, kvm=False, hosted_bundle=None,
           native_pins=None, hosted_pin=None):
    archive = handoff_supported = preserve_archive = hosted_bundle is None
    if hosted_bundle:
        sys.path.insert(0, str(ROOT / "xtask"))
        from hosted_release import verify_bundle

        metadata = verify_bundle(hosted_bundle, hosted_pin)["build"]
        core_version = tuple(map(int, metadata["core_kernel_version"].split(".")))
        stdin_limit = portable_stdin_limit(metadata)
        fuel_limit = portable_fuel_limit(metadata)
        module_limit = portable_module_limit(metadata)
        archive = metadata.get("publication_backup") in (2, 3)
        preserve_archive = metadata.get("publication_backup") == 3
        handoff_supported = metadata.get("publication_input") == 1
        daemon = hosted_bundle / "bin/clavenard"
        worker = hosted_bundle / "bin/clavenar-wasm-worker"
    else:
        build_daemon()
        daemon = DAEMON
        worker = build_runner()
        stdin_limit = PORTABLE_STDIN_BYTES
        fuel_limit = PORTABLE_MAX_FUEL
        module_limit = PORTABLE_MODULE_BYTES
    with TemporaryDirectory(prefix="clv-hosted-wasm-") as directory:
        runtime = Path(directory)
        module_path = (hosted_bundle / "assets/text_rank.wasm" if hosted_bundle else
                       build_wasm_module(runtime, "text_rank", ROOT / "userspace/portable/text_rank.rs"))
        module = module_path.read_bytes()
        if hosted_bundle and sha256(module).hexdigest() != metadata.get("portable_classifier_sha256"):
            raise ValueError("the Hosted classifier changed after bundle admission")
        from functools import partial
        launch = partial(execute, runtime, launcher, worker, daemon=daemon)
        launch(module, ["run", "4", "1"], "succeeded", b"\x09\x00\x00\x00", 0)
        launch(module, ["run", "4"], "failed", b"", 1)
        launch(module, ["--fuel", "1", "run", "4", "1"], "failed", b"", 2)
        launch(module, ["--fuel", str(fuel_limit + 1), "run", "4", "1"], "failed", b"", 1)
        launch(module, ["--fuel", str(fuel_limit), "run", "4", "1"], "succeeded", b"\x09\x00\x00\x00", 0)
        padding = module_limit - len(module) - 3
        large = module + bytes((0, (padding & 127) | 128, padding >> 7)) + bytes(padding)
        launch(large, ["--module", "run", "4", "1"], "succeeded", b"\x09\0\0\0", 0, pinned=True)
        command = build_wasm_fixture(runtime, "command").read_bytes()
        launch(command, ["command", "hey"], "failed", b"exit!\n", 116)
        launch(command, ["--fuel", "1", "command", "hey"], "failed", b"", 2)
        launch(command, ["command", "a" * 64], "failed", b"", 1)
        if hosted_bundle is None or metadata.get("portable_command_stdin") == 1:
            command_input = build_wasm_fixture(runtime, "command_input").read_bytes()
            mode = ["--module", "command-stdin"]
            launch(command_input, mode, "succeeded", b"AB\n", 0, pinned=True, stdin=b"AB\n", egress="offline")
            if hosted_bundle is None or metadata.get("confidential_goal_policy") == 1:
                protected_completion = hosted_bundle is None or core_version >= (0, 11, 230)
                launch(command_input, mode, "succeeded", b"AB\n", None if protected_completion else 0,
                       pinned=True, stdin=b"AB\n", egress="confidential")
                launch(command, ["--module", "command", "hey"], "failed", b"exit!\n",
                       None if protected_completion else 116, pinned=True, egress="confidential")
            if hosted_bundle is None or metadata.get("secret_goal_policy") == 1:
                with serve(runtime, "--state", runtime / "state", daemon=daemon):
                    denied = require(runtime, "goal-create", "error", name="Durable Secret goal", egress="secret")
                    assert denied["code"] == "forbidden" and "volatile state" in denied["message"], denied
                launch(command_input, mode, "succeeded", b"AB\n", None,
                       pinned=True, stdin=b"AB\n", egress="secret",
                       secret_events=hosted_bundle is None or core_version >= (0, 11, 250))
            launch(command_input, mode, "failed", b"", 1, pinned=True)
            launch(command_input, mode, "failed", b"", 1, pinned=True,
                   stdin=b"A" * (stdin_limit + 1), oversized_stdin=True)
            launch(command_input, ["command-stdin"], "failed", b"", 1)
        handoff = partial(confirm_wasm_handoff, runtime, launcher, worker, daemon,
                          preserve_archive=preserve_archive) if handoff_supported else None
        archived = launch(module, ["--module", "run", "4", "1"],
                          "succeeded", b"\x09\x00\x00\x00", 0, pinned=True, archive=archive, handoff=handoff)
        stdin = build_wasm_fixture(runtime, "stdin").read_bytes()
        launch(stdin, ["--module", "run-stdin", "0"],
                "succeeded", (69).to_bytes(4, "little"), 0, pinned=True, stdin=b"ABCD")
        launch(stdin, ["--module", "run-stdin", "0"],
                "succeeded", (69).to_bytes(4, "little"), 0, pinned=True, stdin=b"A" * stdin_limit)
        launch(stdin, ["--module", "run-stdin", "0"],
                "failed", b"", 1, pinned=True)
        launch(stdin, ["--module", "run-stdin", "0"],
                "failed", b"", 1, pinned=True, stdin=b"A" * (stdin_limit + 1), oversized_stdin=True)
        hosted = {"module_sha256": sha256(module).hexdigest(), "result": 9}
        if hosted_bundle is None or "portable_stream_sha256" in metadata:
            stream_source = (hosted_bundle / "assets/stream.wasm" if hosted_bundle else
                             build_wasm_fixture(runtime, "stream"))
            stream = stream_source.read_bytes()
            if hosted_bundle and sha256(stream).hexdigest() != metadata["portable_stream_sha256"]:
                raise ValueError("the Hosted stream fixture changed after bundle admission")
            payload = b"AB\n"
            output = b"\0" * 4 + payload
            mode = ["--module", "run-stdio"]
            launch(stream, ["--fuel", "96", *mode], "succeeded", output, 0,
                   pinned=True, stdin=payload, egress="offline")
            launch(stream, mode, "failed", b"", 1, pinned=True)
            launch(stream, mode, "failed", b"", 1, pinned=True,
                   stdin=b"A" * (stdin_limit + 1), oversized_stdin=True)
            launch(stream, ["--fuel", "1", *mode], "failed", b"", 2, pinned=True, stdin=payload)
            launch(stream, ["--module", "run-stdin"], "failed", b"", 1, pinned=True, stdin=payload)
            hosted["wasi_stream"] = {"egress": "offline", "module_sha256": sha256(stream).hexdigest(),
                                     "input_sha256": sha256(payload).hexdigest(),
                                     "result_sha256": sha256(output).hexdigest()}
        if archived is not None:
            hosted["publication_archive"] = archived
        hosted["native"] = [
            compare_native(runtime, architecture, accelerator, bundle, module, hosted["result"],
                           manifest=(native_pins or {}).get(architecture))
            for architecture, accelerator, bundle in (
                ("rv64", "tcg", rv64), ("amd64", "kvm" if kvm else "tcg", amd64),
            ) if bundle
        ]
        if hosted_bundle and "wasi_stream" in hosted:
            stream = hosted["wasi_stream"]
            stream["native"] = [
                compare_native_stream(runtime, bundle, arch, accel, (native_pins or {}).get(arch), stream)
                for arch, accel, bundle in (("rv64", "tcg", rv64), ("amd64", "kvm" if kvm else "tcg", amd64))
                if bundle
            ]
        return hosted


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bubblewrap", type=Path, default=Path("/usr/bin/bwrap"))
    parser.add_argument("--rv64-bundle", type=Path)
    parser.add_argument("--amd64-bundle", type=Path)
    parser.add_argument("--kvm", action="store_true", help="use KVM for the AMD64 guest")
    add_package_arguments(parser)
    args = parser.parse_args()
    if args.kvm and args.amd64_bundle is None:
        parser.error("--kvm requires --amd64-bundle")
    print(json.dumps(verify(args.bubblewrap, amd64=args.amd64_bundle, rv64=args.rv64_bundle,
                            kvm=args.kvm, hosted_bundle=checked_package(parser, args),
                            hosted_pin=args.manifest_sha256)))
