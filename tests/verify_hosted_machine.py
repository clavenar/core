"""Verify the offline Hosted Goal Machine with a pinned AMD64 native release."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from shutil import copytree
from subprocess import run
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from hosted_package import add_package_arguments, checked_package
from test_clavenard import DAEMON, ROOT, await_outcome, build_daemon, create, require, serve


BRIDGE = ROOT / "platforms/qemu-riscv64-virt/host_bridge.py"


def configuration(bundle, bridge, native_pin=None):
    return {
        "version": 1,
        "bridge": str(bridge),
        "bridge_sha256": sha256(bridge.read_bytes()).hexdigest(),
        "bundle": str(bundle),
        "bundle_sha256": native_pin or sha256((bundle / "SHA256SUMS").read_bytes()).hexdigest(),
        "limits": {"tasks": 32, "memory_mib": 384, "cpu_percent": 75},
    }


def packaged_configuration(bundle, hosted_bundle, bridge, native_pin=None, hosted_pin=None, *,
                           publisher_key=None):
    metadata = json.loads((hosted_bundle / "build.json").read_bytes())
    if "launcher_manifest_sha256" not in metadata:
        return configuration(bundle, bridge, native_pin)
    pin = hosted_pin or sha256((hosted_bundle / "SHA256SUMS").read_bytes()).hexdigest()
    native_pin = native_pin or sha256((bundle / "SHA256SUMS").read_bytes()).hexdigest()
    command = ["python3", "-B", ROOT / "xtask/hosted_release.py", "--machine-profile", hosted_bundle,
               "--native-bundle", bundle, "--native-sha256", native_pin, "--manifest-sha256", pin]
    if publisher_key is not None:
        command.extend(["--native-publisher-key", publisher_key])
    generated = run(command, capture_output=True, check=True, timeout=10)
    return json.loads(generated.stdout)


def cancel_running_machine(runtime, state, profile, config, daemon):
    profile.write_text(json.dumps(config | {"limits": config["limits"] | {"cpu_percent": 20}}))
    with serve(runtime, "--state", state, "--machine", profile, daemon=daemon):
        goal = create(runtime, "Cancel an active machine")
        require(runtime, "goal-start", "goal", id=goal)
        record = state / "machines" / goal / "machine.json"
        deadline = monotonic() + 2.5
        while monotonic() < deadline:
            if record.exists() and json.loads(record.read_bytes())["state"] in ("booting", "running"):
                break
            sleep(0.01)
        else:
            raise AssertionError("native machine did not begin booting")
        cancelled = require(runtime, "goal-cancel", "goal", id=goal)["goal"]
        assert cancelled["state"] == "cancelled" and "machine" not in cancelled, cancelled
        assert json.loads(record.read_bytes())["state"] == "cancelled"
        assert not (record.parent / "runtime").exists()
        membership = Path("/proc/self/cgroup").read_text().strip().removeprefix("0::/")
        domain = (Path("/sys/fs/cgroup") / membership).parent / f"clv-goal-{goal}"
        assert not domain.exists()
        require(runtime, "goal-close", "goal", id=goal)


def recover_machine_publication(runtime, daemon, goal, approval, output, audit):
    from verify_hosted_wasm import confirm_portable_archive
    archived = confirm_portable_archive(runtime, daemon, goal, approval, output)
    restored = runtime / "restored-publication"
    assert not (restored / "machines").exists()
    with serve(runtime, "--state", restored, daemon=daemon):
        recovered = require(runtime, "goal-audit", "goal-audit", id=goal)["packet"]
        assert recovered == audit, recovered
    return archived


def reject_changed_legacy_launcher(runtime, state, profile, config, daemon):
    directory = runtime / "legacy"
    directory.mkdir()
    bridge = directory / "host_bridge.py"
    original = Path(config["bridge"]).read_bytes()
    bridge.write_bytes(original)
    profile.write_text(json.dumps(config | {"bridge": str(bridge)}))
    with serve(runtime, "--state", state, "--machine", profile, daemon=daemon):
        goal = create(runtime, "Reject a changed launcher before worker dispatch")
        bridge.write_bytes(b"changed")
        denied = require(runtime, "goal-start", "error", id=goal)
        assert denied["code"] == "unavailable", denied
        assert not (state / "machines" / goal).exists()


def reject_changed_signature(runtime, profile, config, daemon):
    bundle = runtime / "altered-bundle"
    copytree(config["bundle"], bundle)
    (bundle / "SHA256SUMS.sig").write_bytes(b"changed native release signature")
    profile.write_text(json.dumps(config | {"bundle": str(bundle)}))
    state = runtime / "signature-state"
    with serve(runtime, "--state", state, "--machine", profile, daemon=daemon):
        goal = create(runtime, "Reject an altered native release signature")
        require(runtime, "goal-start", "goal", id=goal)
        outcome = await_outcome(runtime, goal)
        assert outcome["state"] == "failed" and "machine" not in outcome, outcome
        assert not (state / "machines" / goal).exists()


def verify(bundle, hosted_bundle=None, *, native_pin=None, hosted_pin=None, publisher_key=None):
    from boot_bundle import verify_release_files
    native_pin, _ = verify_release_files(bundle, native_pin)
    if hosted_bundle:
        daemon = hosted_bundle / "bin/clavenard"
        bridge = hosted_bundle / BRIDGE.relative_to(ROOT)
    else:
        build_daemon()
        daemon, bridge = DAEMON, BRIDGE
    config = (packaged_configuration(bundle, hosted_bundle, bridge, native_pin, hosted_pin,
                                     publisher_key=publisher_key)
              if hosted_bundle else configuration(bundle, bridge, native_pin))
    key = config.get("bundle_publisher_key")
    publisher_pin = sha256(key.encode("ascii")).hexdigest() if key is not None else None
    with TemporaryDirectory(prefix="clv-hosted-machine-") as directory:
        runtime = Path(directory)
        exports = runtime / "published"
        state, profile = runtime / "state", runtime / "machine.json"
        profile.write_text(json.dumps(config))
        with serve(runtime, "--state", state, "--machine", profile, "--publish-dir", exports, daemon=daemon):
            features = require(runtime, "features", "features")
            backend = features["sandbox"]
            assert features["backend"] == "kvm" and backend["accelerator"] == "kvm", features
            assert backend["bundle_sha256"] == config["bundle_sha256"], backend
            assert backend["profile"] == f"amd64-kvm-rank-v{config['version']}", backend
            assert backend.get("launcher_manifest_sha256") == config.get("launcher_manifest_sha256"), backend
            assert backend.get("publisher_key_sha256") == publisher_pin, backend
            goal = create(runtime, "Rank inside an AMD64 Goal Machine", timeout_ms=3000)
            refused = require(runtime, "goal-grant-input", "error", id=goal, data_hex="4142")
            assert refused["code"] == "forbidden", refused
            require(runtime, "goal-start", "goal", id=goal)
            outcome = await_outcome(runtime, goal)
            assert outcome["state"] == "succeeded", outcome
            assert outcome["module_sha256"] == backend["module_sha256"], outcome
            assert outcome["worker_sha256"] == backend["worker_sha256"], outcome
            assert outcome["sandbox_sha256"] == backend["policy_sha256"], outcome
            result = require(runtime, "goal-result", "goal-result", id=goal)
            assert result["stdout_hex"] == "09000000", result
            usage = require(runtime, "goal-usage", "goal-usage", id=goal)
            assert usage["complete"] and usage["usage"]["cpu_usec"] > 0, usage
            proof = json.loads((state / "machines" / goal / "machine.json").read_bytes())
            assert proof["state"] == "finished" and proof["transport"] == "standalone", proof
            assert proof["goal"]["module_sha256"] == backend["module_sha256"], proof
            assert proof["goal"]["counts"] == backend["counts"], proof
            assert proof["release"]["manifest_sha256"] == config["bundle_sha256"], proof
            assert proof["release"].get("publisher_key_sha256") == publisher_pin, proof
            assert proof["goal"]["result_sha256"] == sha256(bytes.fromhex(result["stdout_hex"])).hexdigest()
            receipt = outcome["machine"]
            assert receipt["machine_id"] == proof["machine_id"], receipt
            assert receipt["kernel_sha256"] == proof["kernel_sha256"], receipt
            assert receipt["initrd_sha256"] == proof["initrd_sha256"], receipt
            assert receipt.get("launcher_manifest_sha256") == backend.get("launcher_manifest_sha256"), receipt
            assert receipt["guest_cpu_ns"] == proof["goal"]["cpu_ns"], receipt
            assert receipt["output_sha256"] == proof["goal"]["result_sha256"], receipt
            output = bytes.fromhex(result["stdout_hex"])
            target = goal + ".bin"
            published = require(runtime, "publication-stage", "publication", id=goal, target=target)["receipt"]
            scope, approval = published["scope"], published["review_sha256"]
            assert scope["output_sha256"] == receipt["output_sha256"], published
            assert scope["worker_sha256"] == outcome["worker_sha256"], published
            assert scope["module_sha256"] == outcome["module_sha256"], published
            assert scope["sandbox_sha256"] == outcome["sandbox_sha256"], published
            require(runtime, "publication-approve", "publication", id=goal, review_sha256=approval)
            require(runtime, "publication-commit", "publication", id=goal, review_sha256=approval)
            assert (exports / target).read_bytes() == output
            limited = create(runtime, "CPU-limited machine", cpu_ms=1)
            require(runtime, "goal-start", "goal", id=limited)
            exhausted = await_outcome(runtime, limited)
            assert exhausted["state"] == "cpu-limit", exhausted
            limited_usage = require(runtime, "goal-usage", "goal-usage", id=limited)
            assert limited_usage["complete"] and limited_usage["usage"]["cpu_usec"] >= 1000, limited_usage
            absent = require(runtime, "goal-result", "error", id=limited)
            assert absent["code"] == "invalid-state", absent
            pending = create(runtime, "Keep the original execution profile")
            require(runtime, "goal-close", "goal", id=goal)
            audit = require(runtime, "goal-audit", "goal-audit", id=goal)["packet"]
        with serve(runtime, "--state", state, daemon=daemon):
            assert require(runtime, "goal-audit", "goal-audit", id=goal)["packet"] == audit
            envelope = run([daemon, "goal", runtime, "audit", goal], capture_output=True,
                           check=True, timeout=3).stdout
        assert audit["record"]["publication"]["review_sha256"] == approval
        exported = runtime / "audit.json"
        exported.write_bytes(envelope)
        verified = run([daemon, "verify-audit", exported, "--sha256", audit["sha256"]],
                       capture_output=True, check=True, timeout=3)
        assert audit["record"]["goal"]["machine"].get("launcher_manifest_sha256") == config.get("launcher_manifest_sha256")
        assert audit["record"]["goal"]["sandbox_sha256"] == backend["policy_sha256"]
        assert json.loads(verified.stdout)["goal"] == goal
        tampered = json.loads(envelope)
        packet = tampered["result"]["packet"]
        packet["record"]["goal"]["machine"]["output_sha256"] = "0" * 64
        body = json.dumps(packet["record"], separators=(",", ":"), ensure_ascii=False).encode()
        packet["sha256"] = sha256(b"clavenar-hosted-audit-v1\0" + body).hexdigest()
        exported.write_text(json.dumps(tampered))
        refused = run([daemon, "verify-audit", exported], capture_output=True, timeout=3)
        assert refused.returncode != 0 and b"failed verification" in refused.stderr
        changed = config | {"limits": config["limits"] | {"cpu_percent": 76}}
        profile.write_text(json.dumps(changed))
        with serve(runtime, "--state", state, "--machine", profile, daemon=daemon):
            denied = require(runtime, "goal-start", "error", id=pending)
            assert denied["code"] == "conflict", denied
            assert not (state / "machines" / pending).exists()
        profile.write_text(json.dumps(config))
        with serve(runtime, "--state", state, "--machine", profile, daemon=daemon):
            require(runtime, "goal-start", "goal", id=pending)
            assert await_outcome(runtime, pending)["state"] == "succeeded"
        profile.write_text(json.dumps(config | {"counts": [0, 3]}))
        with serve(runtime, "--state", state, "--machine", profile, daemon=daemon):
            score = create(runtime, "Rank the alternate approved counts")
            require(runtime, "goal-start", "goal", id=score)
            scored = await_outcome(runtime, score)
            assert scored["state"] == "succeeded", scored
            raw = require(runtime, "goal-result", "goal-result", id=score)["stdout_hex"]
            assert int.from_bytes(bytes.fromhex(raw), "little", signed=True) == -9, raw
        if hosted_bundle is None:
            reject_changed_legacy_launcher(runtime, state, profile, config, daemon)
        cancel_running_machine(runtime, state, profile, config, daemon)
        archive = None
        if hosted_bundle is None or json.loads((hosted_bundle / "build.json").read_bytes()).get("publication_backup") in (2, 3):
            archive = recover_machine_publication(runtime, daemon, goal, approval, output, audit)
        if publisher_key is not None:
            reject_changed_signature(runtime, profile, config, daemon)
        evidence = {"goal": goal, "bundle_sha256": config["bundle_sha256"],
                "result_sha256": proof["goal"]["result_sha256"], "cpu_usec": usage["usage"]["cpu_usec"],
                "audit_sha256": audit["sha256"], "launcher_manifest_sha256": backend.get("launcher_manifest_sha256"),
                "publication_archive": archive}
        if publisher_pin is not None:
            evidence["publisher_key_sha256"] = publisher_pin
        return evidence


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--native-publisher-key", type=Path)
    add_package_arguments(parser)
    args = parser.parse_args()
    hosted = checked_package(parser, args)
    if args.native_publisher_key is not None and hosted is None:
        parser.error("--native-publisher-key requires a packaged Hosted launcher")
    print(json.dumps(verify(args.bundle.resolve(), hosted, publisher_key=args.native_publisher_key)))
