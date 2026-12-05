"""Start an installed Hosted release as a systemd user service and restart it."""

import argparse
from contextlib import closing
from fcntl import LOCK_EX, flock
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from subprocess import check_output, run
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from uuid import uuid4

from test_clavenard import (
    ROOT, OllamaFixture, await_outcome, backup_and_restore, begin_ollama, build_worker, create,
    mcp_search_fixture, ollama_arguments, require, serve,
    verify_child_archive_recovery, verify_mcp_outcome_retry, verify_model_outcome_retry,
    verify_worker_deadline_recovery, verify_worker_outcome_retry,
)

sys.path.insert(0, str(ROOT / "xtask"))
from hosted_release import verify_bundle, wasm_profile
from boot_bundle import (
    HOSTED_CHILD_MEMORY_MIB, HOSTED_RETRY_EXPECTED_REPLY, PORTABLE_SCORE_INPUTS,
    hosted_workspace_sample, load_publisher_key,
)


def verify_outcome_retry(bundle, manifest, launcher, *, publisher_key=None):
    publisher = load_publisher_key(publisher_key) if publisher_key is not None else None
    installed = verify_bundle(bundle, manifest, publisher_key=publisher)
    version = installed["build"].get("outcome_retry", 0)
    restart_before_commit = version >= 2
    restore_pending_backup = version >= 3
    owner_ceilings = version >= 4
    daemon = bundle / "bin/clavenard"
    worker = bundle / "bin/clavenar-wasm-worker"
    broker = bundle / "hosted/broker_effect.py"
    module = bundle / "assets/network_score.wasm"
    source = (bundle / "assets" / PORTABLE_SCORE_INPUTS["network_score"]).read_bytes()
    profile = wasm_profile(bundle, manifest, launcher, command=module,
                           command_pin=sha256(module.read_bytes()).hexdigest(),
                           command_stdin=True, command_result=True, command_fuel=4096,
                           publisher_key=publisher)
    with TemporaryDirectory(prefix="clv-hosted-outcomes-") as temporary:
        root = Path(temporary)
        worker_runtime = root / "worker"
        worker_runtime.mkdir(mode=0o700)
        profile_path = root / "sandbox.json"
        profile_path.write_text(json.dumps(profile), encoding="ascii")
        completed_worker = verify_worker_outcome_retry(worker_runtime, profile_path, HOSTED_RETRY_EXPECTED_REPLY,
                                                       daemon=daemon, stdin=source,
                                                       restore_pending_backup=restore_pending_backup)
        model_runtime = root / "model"
        model_runtime.mkdir(mode=0o700)
        fixture = OllamaFixture()
        with fixture.serve() as port:
            arguments = ollama_arguments(model_runtime, port, broker, tokens=4096 if owner_ceilings else 2080)
            completed_model = verify_model_outcome_retry(model_runtime, arguments, fixture, "1" * 32,
                                                        daemon=daemon, restart_before_commit=restart_before_commit,
                                                        owner_ceilings=owner_ceilings)
        result = {"manifest_sha256": manifest, "daemon_sha256": sha256(daemon.read_bytes()).hexdigest(),
                  "worker_sha256": sha256(worker.read_bytes()).hexdigest(),
                  "worker": completed_worker, "model": completed_model}
        if restart_before_commit:
            tool_runtime = root / "mcp"
            tool_runtime.mkdir(mode=0o700)
            result["mcp"] = verify_mcp_outcome_retry(tool_runtime, daemon=daemon, broker=broker, owner_ceilings=owner_ceilings)
            result["broker_sha256"] = sha256(broker.read_bytes()).hexdigest()
        if restore_pending_backup:
            result["worker_backup_schema"] = installed["build"]["ledger_schema"]
        if owner_ceilings:
            result["owner_provider_ceilings"] = True
        if version >= 5:
            internal_runtime = root / "internal"
            internal_runtime.mkdir(mode=0o700)
            result["internal_checkpoint_seal"] = True
            result["internal_checkpoint"] = verify_internal_checkpoint(internal_runtime, daemon, broker)
        if version >= 6:
            deadline_runtime = root / "deadline"
            deadline_runtime.mkdir(mode=0o700)
            fixture_worker = root / "worker-fixture"
            pin = build_worker(fixture_worker)
            fixture_profile = {"version": 1, "launcher": str(launcher),
                               "worker": {"file": str(fixture_worker), "sha256": pin}}
            deadline_profile = root / "deadline.json"
            deadline_profile.write_text(json.dumps(fixture_profile | {"arguments": ["child"]}), encoding="ascii")
            result["worker_deadline_event"] = True
            result["worker_deadline"] = verify_worker_deadline_recovery(deadline_runtime, deadline_profile, daemon=daemon)
            if version >= 7:
                archive_runtime = root / "supervised"
                archive_runtime.mkdir(mode=0o700)
                archive_profile = root / "supervised.json"
                _, approved_archive, _, _ = hosted_workspace_sample()
                archive_profile.write_text(json.dumps(fixture_profile | {
                    "arguments": ["input-archive"], "input_format": "newc", "input_max_bytes": len(approved_archive),
                    "limits": {"tasks": 16, "memory_mib": HOSTED_CHILD_MEMORY_MIB, "cpu_percent": 100},
                }), encoding="ascii")
                result["supervised_archive_recovery"] = True
                result["supervised_archive"] = verify_child_archive_recovery(
                    archive_runtime, archive_profile, daemon=daemon, verify_memory=version >= 8, verify_deadline=version >= 9,
                )
                if version >= 8:
                    result["supervised_memory_recovery"] = True
                if version >= 9:
                    result["supervisor_deadline_recovery"] = True
        return result


def verify_internal_checkpoint(runtime, daemon, broker):
    fixture = OllamaFixture()
    fixture.release.set()
    state, restored = runtime / "state", runtime / "restored"
    request = "1" * 32
    with fixture.serve() as port, mcp_search_fixture() as (tool_port, tool_calls):
        args = ollama_arguments(runtime, port, broker)
        agents = runtime / "agents.json"
        definitions = json.loads(agents.read_text())
        definitions["agents"][0]["mcp"] = {
            "tool": "text.search@1", "protocol": "2025-11-25", "port": tool_port, "calls": 1,
        }
        agents.write_text(json.dumps(definitions))
        with serve(runtime, *args, daemon=daemon):
            goal = begin_ollama(runtime, request, egress="internal", inference_requests=1)
            fields = {"id": goal, "request_id": request}
            deadline = monotonic() + 4
            while True:
                status = require(runtime, "model-status", "model-operation", **fields)
                operation = status["operation"]
                if operation["state"] != "dispatched":
                    break
                assert monotonic() < deadline, "Internal inference did not settle"
                sleep(0.02)
            assert operation["state"] == "completed" and "result" not in operation, operation
            tool = require(runtime, "tool-reserve", "error", id=goal, request_id="2" * 32, plan_id=request)
            staged = require(runtime, "publication-stage", "error", id=goal, target="private.bin")
            assert (tool["code"], staged["code"]) == ("forbidden", "forbidden")
            require(runtime, "goal-pause", "goal", id=goal)
            checkpoint = require(runtime, "checkpoint-inspect", "checkpoint", id=goal)["checkpoint"]
            snapshot = checkpoint["manifest"]
            assert snapshot["goal"]["egress"] == "internal" and snapshot["model_operations"] == [operation]
            assert "model_nonce" not in json.dumps(checkpoint)
            identity = {"id": goal, "generation": 1, "checkpoint_sha256": checkpoint["sha256"]}
            claim = require(runtime, "checkpoint-claim", "checkpoint", **identity)["checkpoint"]["claim"]["id"]
        backup = backup_and_restore(runtime, state, restored, daemon=daemon)
        restored_args = tuple(restored if option == state else option for option in args)
        with serve(runtime, *restored_args, daemon=daemon):
            recovered = require(runtime, "checkpoint-inspect", "checkpoint", id=goal)["checkpoint"]
            assert recovered["manifest"] == snapshot and recovered["claim"]["id"] == claim
            resumed = require(runtime, "goal-resume", "goal", **identity, claim_id=claim)["goal"]
            assert resumed["egress"] == "internal"
            assert require(runtime, "model-dispatch", "model-operation", **fields) == status
            protected = require(runtime, "model-status", "model-operation", show_protected=True, **fields)
            assert protected["operation"]["result"] == {
                "action": "search", "prompt_tokens": 8, "generation_tokens": 4,
            }
            require(runtime, "goal-close", "goal", id=goal)
            exported = runtime / "audit.json"
            run_result = run([daemon, "goal", runtime, "audit", goal], capture_output=True, check=True, timeout=4)
            exported.write_bytes(run_result.stdout)
            packet = json.loads(run_result.stdout)["result"]["packet"]
            assert packet["record"]["model_operations"] == [operation]
            assert "sha256" not in packet["record"]["checkpoint"]
            audited = run([daemon, "verify-audit", exported, "--sha256", packet["sha256"]],
                          capture_output=True, check=True, timeout=4)
            counts = json.loads(audited.stdout)
    return {"classification": resumed["egress"], "schema": backup["backup"]["schema"],
            "checkpoint_version": snapshot["version"], "audit_version": packet["record"]["version"],
            "checkpoint_sha256": checkpoint["sha256"], "restored_checkpoint_sha256": recovered["sha256"],
            "model_evidence_sha256": snapshot["model_evidence_sha256"], "audit_sha256": counts["audit_sha256"],
            "backup_sha256": backup["manifest_sha256"], "charged_tokens": operation["charged_tokens"],
            "model_calls": len(fixture.chat_calls), "tool_calls": len(tool_calls),
            "model_operations": counts["model_operations"], "tool_operations": counts["tool_operations"]}


def verify_workspace_review(bundle, manifest, launcher, *, publisher_key=None):
    base, candidate, consumer_result, changes = hosted_workspace_sample()
    with TemporaryDirectory(prefix="clv-hosted-workspace-") as temporary:
        root = Path(temporary)
        installed = install(bundle, root / "prefix", manifest, publisher_key=publisher_key)
        daemon = installed / "bin/clavenard"
        worker = root / "archive-worker"
        worker_pin = build_worker(worker)
        profile = {"version": 1, "launcher": str(launcher), "input_format": "newc",
                   "worker": {"file": str(worker), "sha256": worker_pin}, "arguments": ["input-archive"],
                   "limits": {"tasks": 16, "memory_mib": 64, "cpu_percent": 50}}
        producer_profile = root / "producer.json"
        consumer_profile = root / "consumer.json"
        producer_profile.write_text(json.dumps(profile | {"input_max_bytes": len(base)}))
        consumer_profile.write_text(json.dumps(profile | {"input_max_bytes": len(candidate)}))
        config = root / "service.json"
        destination = root / "publish"
        config.write_text(json.dumps({"version": 1, "sandbox": str(producer_profile),
                                      "additional_sandboxes": [str(consumer_profile)],
                                      "publish_dir": str(destination)}))
        runtime = root / "run"
        target = "reviewed.cpio"
        args = ("--config", config, "--state", root / "state")
        with serve(runtime, *args, daemon=daemon):
            features = require(runtime, "features", "features")
            producer_pin = features["sandbox"]["policy_sha256"]
            consumer, = features["additional_sandboxes"]
            consumer_pin = consumer["policy_sha256"]
            assert producer_pin != consumer_pin
            producer_goal = create(runtime, "Propose an approved file archive", egress="offline")
            consumer_goal = create(runtime, "Read the reviewed files", egress="offline", sandbox_sha256=consumer_pin)
            require(runtime, "goal-grant-input", "goal-input", id=producer_goal, data_hex=base.hex())
            require(runtime, "goal-start", "goal", id=producer_goal)
            produced = await_outcome(runtime, producer_goal)
            assert (produced["state"], produced["sandbox_sha256"]) == ("succeeded", producer_pin), produced
            staged = require(runtime, "publication-stage", "publication", id=producer_goal, target=target)["receipt"]
            preview = require(runtime, "publication-diff", "publication-diff", id=producer_goal, base_archive_hex=base.hex())
            assert preview == {"kind": "publication-diff", "created_hex": candidate.hex(),
                               "receipt": staged, "archive_diff": changes}, preview
            assert not (destination / target).exists()

        with serve(runtime, *args, daemon=daemon):
            recovered = require(runtime, "publication-diff", "publication-diff", id=producer_goal, base_archive_hex=base.hex())
            assert recovered == preview, recovered
            review = staged["review_sha256"]
            require(runtime, "publication-approve", "publication", id=producer_goal, review_sha256=review)
            committed = require(runtime, "publication-commit", "publication", id=producer_goal, review_sha256=review)["receipt"]
            assert committed["state"] == "published" and (destination / target).read_bytes() == candidate
            transferred = require(runtime, "goal-grant-publication-input", "goal-input", id=consumer_goal,
                                  source_goal=producer_goal, review_sha256=review)["input"]
            assert transferred["sha256"] == sha256(candidate).hexdigest(), transferred
            assert transferred["publication"]["review_sha256"] == review, transferred
            require(runtime, "goal-start", "goal", id=consumer_goal)
            consumed = await_outcome(runtime, consumer_goal)
            assert (consumed["state"], consumed["sandbox_sha256"]) == ("succeeded", consumer_pin), consumed
            output = require(runtime, "goal-result", "goal-result", id=consumer_goal)["stdout_hex"]
            assert bytes.fromhex(output) == consumer_result, output
            for goal in (producer_goal, consumer_goal):
                require(runtime, "goal-close", "goal", id=goal)
            producer_audit = require(runtime, "goal-audit", "goal-audit", id=producer_goal)["packet"]
            consumer_audit = require(runtime, "goal-audit", "goal-audit", id=consumer_goal)["packet"]
            assert producer_audit["record"]["publication"] == committed, producer_audit
            assert consumer_audit["record"]["input"] == transferred | {"state": "dispatched"}, consumer_audit
        return {"manifest_sha256": manifest, "daemon_sha256": sha256(daemon.read_bytes()).hexdigest(),
                "worker_sha256": worker_pin, "producer_policy_sha256": producer_pin, "consumer_policy_sha256": consumer_pin,
                "base_sha256": staged["scope"]["input_sha256"], "archive_sha256": committed["scope"]["output_sha256"],
                "review_sha256": review, "archive_diff": recovered["archive_diff"], "recovered_review": True,
                "consumer_input_sha256": transferred["sha256"], "consumer_result_sha256": sha256(bytes.fromhex(output)).hexdigest(),
                "consumer_source_review_sha256": transferred["publication"]["review_sha256"],
                "producer_audit_sha256": producer_audit["sha256"], "consumer_audit_sha256": consumer_audit["sha256"]}


def install(bundle, prefix, pin, *, publisher_key=None):
    installed = installation_command("--install", bundle, "--prefix", prefix,
                                     "--manifest-sha256", pin, "--activate",
                                     publisher_key=publisher_key)
    installed.check_returncode()
    receipt = json.loads(installed.stdout)
    assert receipt["activated"] and receipt["manifest_sha256"] == pin, receipt
    return prefix / "current"


def installation_command(*arguments, publisher_key=None):
    command = ["python3", "-B", ROOT / "xtask/hosted_release.py", *arguments]
    if publisher_key is not None:
        command.extend(("--publisher-key", publisher_key))
    return run(command, capture_output=True, timeout=15)


def verify_rollback_from_unusable_release(bundle, pin, previous, previous_pin):
    with TemporaryDirectory(prefix="clv-hosted-rollback-") as directory:
        root = Path(directory)
        prefix = root / "prefix"
        current = install(previous, prefix, previous_pin)
        install(bundle, prefix, pin)
        # A replaced executable must not prevent selection of the intact prior package.
        (current / "bin/clavenard").write_bytes(b"damaged release")
        damaged = installation_command("--status", "--prefix", prefix)
        assert damaged.returncode != 0 and b"checkout" not in damaged.stderr, damaged.stderr
        rolled_back = installation_command("--rollback", "--prefix", prefix,
                                           "--manifest-sha256", previous_pin, "--current-sha256", pin)
        rolled_back.check_returncode()
        assert json.loads(rolled_back.stdout)["current"]["manifest_sha256"] == previous_pin
        with serve(root / "run", "--state", root / "state", daemon=current / "bin/clavenard"):
            require(root / "run", "features", "features")
        refused = installation_command("--rollback", "--prefix", prefix,
                                        "--manifest-sha256", pin, "--current-sha256", previous_pin)
        assert refused.returncode != 0 and b"checksum differs" in refused.stderr, refused.stderr
        return {"active_manifest_sha256": previous_pin, "refused_manifest_sha256": pin}


def verify_direct(bundle, pin):
    with TemporaryDirectory(prefix="clv-hosted-package-") as directory:
        root = Path(directory)
        release = install(bundle, root / "prefix", pin)
        daemon = release / "bin/clavenard"
        config = release / "hosted/systemd/service.json"
        runtime, state = root / "run", root / "state"
        with serve(runtime, "--state", state, "--config", config, daemon=daemon):
            goal = create(runtime, "Packaged Hosted daemon")
            require(runtime, "goal-close", "goal", id=goal)
            packet = require(runtime, "goal-audit", "goal-audit", id=goal)["packet"]
        with serve(runtime, "--state", state, "--config", config, daemon=daemon):
            recovered = require(runtime, "goal-audit", "goal-audit", id=goal)["packet"]
            assert recovered == packet, recovered
        return {"manifest_sha256": pin, "goal": goal, "audit_sha256": packet["sha256"]}


def verify_state_guard(bundle, pin):
    with TemporaryDirectory(prefix="clv-hosted-state-guard-") as directory:
        root = Path(directory)
        prefix, runtime, state = root / "prefix", root / "run", root / "state"
        installed = installation_command("--install", bundle, "--prefix", prefix, "--manifest-sha256", pin)
        installed.check_returncode()
        staged = Path(json.loads(installed.stdout)["installed"])
        daemon = staged / "bin/clavenard"
        selection = ("--select-installed", "--prefix", prefix, "--manifest-sha256", pin, "--state", state)
        with serve(runtime, "--state", state, daemon=daemon):
            goal = create(runtime, "Keep the stopped ledger across activation")
            refused = installation_command(*selection)
            assert refused.returncode != 0 and b"Hosted goal ledger is locked" in refused.stderr
            assert not (prefix / "current").exists()
        ledger = state / "goals.sqlite3"
        original = ledger.read_bytes()
        sidecar = state / "goals.sqlite3-wal"
        sidecar.touch(mode=0o600)
        refused = installation_command(*selection)
        assert refused.returncode != 0 and b"recover the Hosted state" in refused.stderr
        assert ledger.read_bytes() == original and sidecar.is_file() and not (prefix / "current").exists()
        sidecar.unlink()

        with closing(sqlite3.connect(ledger)) as database:
            database.execute("PRAGMA application_id = 1")
        foreign = ledger.read_bytes()
        refused = installation_command(*selection)
        assert refused.returncode != 0 and b"cannot open ledger schema" in refused.stderr
        assert ledger.read_bytes() == foreign and not (prefix / "current").exists()
        ledger.write_bytes(original)

        with closing(sqlite3.connect(ledger)) as database:
            page_size, = database.execute("PRAGMA page_size").fetchone()
            goal_page, = database.execute("SELECT rootpage FROM sqlite_master WHERE name = 'goals'").fetchone()
        damaged = bytearray(original)
        # Damage a table page while preserving the database header and declared schema.
        damaged[(goal_page - 1) * page_size] = 0
        ledger.write_bytes(damaged)
        for preview in ((), ("--dry-run",)):
            refused = installation_command(*selection, *preview)
            assert refused.returncode != 0 and b"failed its integrity check" in refused.stderr, refused.stderr
            assert ledger.read_bytes() == damaged and not (prefix / "current").exists()
        ledger.write_bytes(original)

        with (prefix / "install.lock").open("rb") as installing:
            flock(installing, LOCK_EX)
            refused = installation_command(*selection)
            assert refused.returncode != 0 and b"holds the installation lock" in refused.stderr
            assert ledger.read_bytes() == original and not (prefix / "current").exists()

        selected = installation_command(*selection)
        selected.check_returncode()
        assert json.loads(selected.stdout)["current"]["manifest_sha256"] == pin
        with serve(runtime, "--state", state, daemon=prefix / "current/bin/clavenard"):
            assert require(runtime, "goal-status", "goal", id=goal)["goal"]["state"] == "ready"
        return {"manifest_sha256": pin, "goal": goal}


def start_service(prefix, runtime, state):
    release = prefix / "current"
    content = (release / "hosted/systemd/clavenard.service").read_text()
    checked = ("Type", "NotifyAccess", "Delegate", "DelegateSubgroup", "KillMode", "UMask",
               "TimeoutStartSec", "TimeoutStopSec", "Restart")
    properties = [f"--property={line}" for line in content.splitlines()
                  if "=" in line and line.split("=", 1)[0] in checked]
    assert len(properties) == len(checked)
    name = "clv-hosted-verify-" + uuid4().hex[:12]
    config = release / "hosted/systemd/service.json"
    daemon = release / "bin/clavenard"
    try:
        run(["systemd-run", "--user", "--quiet", "--collect", "--unit", name, *properties,
             daemon, "serve", runtime, "--state", state, "--config", config], check=True, timeout=14)
    except BaseException:
        stop_service(name + ".service")
        raise
    return name + ".service"


def stop_service(unit):
    run(["systemctl", "--user", "stop", unit], capture_output=True, timeout=10)


def measured_service(unit, prefix, expected):
    value = check_output(["systemctl", "--user", "show", unit, "--property=MainPID", "--value"],
                         text=True).strip()
    if not value.isdecimal() or int(value) <= 1:
        raise AssertionError("the Hosted service does not have a live main process")
    executable = (Path("/proc") / value / "exe").readlink()
    assert executable == prefix / "releases" / expected / "bin/clavenard", executable
    return executable.parent.parent.name


def ledger_schema(state):
    database = (state / "goals.sqlite3").as_uri() + "?mode=ro"
    with closing(sqlite3.connect(database, uri=True)) as ledger:
        version, = ledger.execute("PRAGMA user_version").fetchone()
        return version


def arm_input_watch(runtime, goal, *, threshold, timeout_ms=None):
    rule = {"category": "input-grant", "reason": "invalid-request", "threshold": threshold}
    if timeout_ms is not None:
        rule.update(timeout_ms=timeout_ms, mode="revoke-input")
    return require(runtime, "reflex-arm", "reflex-watch", id=goal, rule=rule)["watch"]


def deny_input(runtime, goal):
    denial = require(runtime, "goal-grant-input", "error", id=goal, data_hex="Z")
    assert denial["code"] == "invalid-request", denial


def verify_reflex_expiry(runtime):
    observations, saved = {}, {}
    for label, timeout_ms, grant_state in (("active", 30_000, "revoked"), ("expired", 1, "issued")):
        goal = create(runtime, "Qualify a timed denial watch")
        grant = require(runtime, "goal-grant-input", "goal-input", id=goal, data_hex="aa")["input"]
        armed = arm_input_watch(runtime, goal, threshold=1, timeout_ms=timeout_ms)
        if label == "expired":
            sleep(0.02)
        deny_input(runtime, goal)
        status = require(runtime, "reflex-status", "reflex-watch", id=goal)["watch"]
        receipt = require(runtime, "goal-input-status", "goal-input", id=goal)["input"]
        assert receipt == grant | {"state": grant_state}, receipt
        if label == "active":
            assert status["state"] == "triggered" and status["action"] == "applied", status
            status = require(runtime, "reflex-collect", "reflex-watch", id=goal,
                             generation=armed["generation"])["watch"]
        else:
            assert status["state"] == "expired" and "trigger" not in status, status
        metrics = require(runtime, "reflex-metrics", "reflex-metrics", id=goal)["metrics"]
        observations[label] = {"state": status["state"], "grant": receipt["state"],
                               "matches": status["matches"], "matching_denials": metrics["matching"],
                               "applied_actions": metrics["applied_actions"]}
        saved[goal] = status
    return observations, saved


def verify_switch(bundle, pin, previous, previous_pin, *, publisher_key=None, previous_publisher_key=None):
    if pin == previous_pin:
        raise ValueError("use two distinct Hosted release manifests")
    previous_schema = verify_bundle(previous, previous_pin)["build"].get("ledger_schema")
    candidate = verify_bundle(bundle, pin)["build"]
    next_schema = candidate.get("ledger_schema")
    offline_goal = candidate.get("offline_goal_policy") == 1
    if previous_schema is not None and next_schema is not None and next_schema < previous_schema:
        raise ValueError("the candidate Hosted release predates the previous ledger schema")
    migration = (previous_schema is not None and next_schema is not None
                 and next_schema > previous_schema)
    timed_watches = type(next_schema) is int and next_schema >= 29
    legacy_watch = timed_watches and migration and previous_schema >= 28
    with TemporaryDirectory(prefix="clv-hosted-switch-") as directory:
        root = Path(directory)
        prefix, runtime, state = root / "prefix", root / "run", root / "state"
        upgraded_state = state
        previous_daemon = install(previous, prefix, previous_pin,
                                  publisher_key=previous_publisher_key).resolve() / "bin/clavenard"
        unit = start_service(prefix, runtime, state)
        try:
            measured_service(unit, prefix, previous_pin)
            if next_schema is not None:
                staged = installation_command("--install", bundle, "--prefix", prefix, "--manifest-sha256", pin,
                                              publisher_key=publisher_key)
                staged.check_returncode()
                receipt = json.loads(staged.stdout)
                assert receipt["manifest_sha256"] == pin and receipt["activated"] is False
                measured_service(unit, prefix, previous_pin)
            sealed = create(runtime, "Sealed input before release switch")
            data = b"sealed before upgrade"
            approval = require(runtime, "goal-grant-input", "goal-input", id=sealed, data_hex=data.hex())["input"]
            goal = create(runtime, "Preserve state across a release switch")
            require(runtime, "goal-close", "goal", id=goal)
            audit = require(runtime, "goal-audit", "goal-audit", id=goal)["packet"]
            if legacy_watch:
                watched_goal = create(runtime, "Preserve an armed watch across migration")
                arm_input_watch(runtime, watched_goal, threshold=2)
                deny_input(runtime, watched_goal)
                prior_watch = require(runtime, "reflex-status", "reflex-watch", id=watched_goal)["watch"]
                assert prior_watch["state"] == "armed" and prior_watch["matches"] == 1, prior_watch
        finally:
            stop_service(unit)
        recorded_before = ledger_schema(state)
        if previous_schema is not None and recorded_before != previous_schema:
            raise ValueError("the previous Hosted ledger differs from its declared schema")
        snapshot_pin = None
        backup_options = ()
        if previous_schema is not None and next_schema is not None:
            snapshot = root / "pre-upgrade-backup"
            backup = run([previous_daemon, "backup", state, snapshot], check=True,
                         capture_output=True, timeout=5)
            snapshot_pin = json.loads(backup.stdout)["manifest_sha256"]
            backup_options = ("--state-backup", snapshot, "--state-backup-sha256", snapshot_pin)
        if next_schema is None:
            install(bundle, prefix, pin, publisher_key=publisher_key)
        else:
            stale = installation_command("--select-installed", "--prefix", prefix, "--manifest-sha256", pin,
                                         "--current-sha256", pin, "--state", state, publisher_key=publisher_key)
            assert stale.returncode != 0 and b"current Hosted release differs" in stale.stderr
            current = installation_command("--status", "--prefix", prefix, "--manifest-sha256", previous_pin,
                                           publisher_key=previous_publisher_key)
            current.check_returncode()
            ledger = state / "goals.sqlite3"
            frozen = sha256(ledger.read_bytes()).digest()
            selection = ("--select-installed", "--prefix", prefix, "--manifest-sha256", pin,
                         "--current-sha256", previous_pin, "--state", state, *backup_options)
            before = (prefix / "current").readlink()
            preview = installation_command(*selection, "--dry-run", publisher_key=publisher_key)
            preview.check_returncode()
            planned = json.loads(preview.stdout)
            assert planned["dry_run"] is True and planned["candidate"]["manifest_sha256"] == pin
            assert planned["current_manifest_sha256"] == previous_pin
            assert planned.get("state_backup_manifest_sha256") == snapshot_pin
            assert (prefix / "current").readlink() == before and sha256(ledger.read_bytes()).digest() == frozen
            selected = installation_command(*selection, publisher_key=publisher_key)
            selected.check_returncode()
            assert sha256(ledger.read_bytes()).digest() == frozen
            repeated = installation_command("--select-installed", "--prefix", prefix,
                                            "--manifest-sha256", pin, "--current-sha256", pin, "--state", state,
                                            *backup_options, publisher_key=publisher_key)
            repeated.check_returncode()
            selected = json.loads(repeated.stdout)
            assert selected["current"]["manifest_sha256"] == pin
            assert selected["previous_manifest_sha256"] == previous_pin
            assert selected.get("state_backup_manifest_sha256") == snapshot_pin
            if backup_options and candidate.get("backup_migration") == 1:
                assert selected.get("state_backup_migrated_schema") == next_schema
            assert sha256(ledger.read_bytes()).digest() == frozen
        current = installation_command("--status", "--prefix", prefix, "--manifest-sha256", pin,
                                       publisher_key=publisher_key)
        current.check_returncode()
        upgraded_package = json.loads(current.stdout)["current"]
        unit = start_service(prefix, runtime, state)
        try:
            upgraded = measured_service(unit, prefix, pin)
            if next_schema is not None:
                refused = installation_command("--rollback", "--prefix", prefix, "--manifest-sha256", previous_pin,
                                               "--current-sha256", pin, "--state", state,
                                               publisher_key=previous_publisher_key)
                assert refused.returncode != 0 and b"Hosted goal ledger is locked" in refused.stderr
                measured_service(unit, prefix, pin)
            assert require(runtime, "goal-audit", "goal-audit", id=goal)["packet"] == audit
            retained = require(runtime, "goal-input-status", "goal-input", id=sealed)["input"]
            assert retained == approval | {"state": "discarded"}
            options = {"egress": "offline"} if offline_goal else {}
            later = create(runtime, "Commit a goal after the release upgrade", **options)
            if offline_goal:
                denied = require(runtime, "model-reserve", "error", id=later, request_id="1"*32, tokens=1)
                assert denied["code"] == "forbidden" and "offline goal" in denied["message"]
            require(runtime, "goal-close", "goal", id=later)
            later_audit = require(runtime, "goal-audit", "goal-audit", id=later)["packet"]
            if offline_goal:
                record = later_audit["record"]
                assert record["goal"]["egress"] == "offline"
                assert not record["model_operations"] and not record["tool_operations"]
            if timed_watches:
                expiry, saved_watches = verify_reflex_expiry(runtime)
            if legacy_watch:
                assert require(runtime, "reflex-status", "reflex-watch", id=watched_goal)["watch"] == prior_watch
                deny_input(runtime, watched_goal)
                fired = require(runtime, "reflex-status", "reflex-watch", id=watched_goal)["watch"]
                assert fired["state"] == "triggered" and fired["matches"] == 2, fired
        finally:
            stop_service(unit)
        recorded_after = ledger_schema(state)
        if next_schema is not None and recorded_after != next_schema:
            raise ValueError("the upgraded Hosted ledger differs from its declared schema")
        rollback = ("--rollback", "--prefix", prefix,
                    "--manifest-sha256", previous_pin, "--current-sha256", pin)
        if migration:
            refused = installation_command(*rollback, "--state", state, publisher_key=previous_publisher_key)
            assert refused.returncode != 0 and b"cannot open ledger schema" in refused.stderr, refused.stderr
            status = installation_command("--status", "--prefix", prefix, publisher_key=publisher_key)
            status.check_returncode()
            selection = json.loads(status.stdout)
            assert selection["current"]["manifest_sha256"] == pin
            assert selection["previous_manifest_sha256"] == previous_pin
            state = root / "restored-state"
            run([previous_daemon, "restore", snapshot, state, "--sha256", snapshot_pin],
                check=True, capture_output=True, timeout=5)
        guard = ("--state", state) if previous_schema is not None else ()
        before = (prefix / "current").readlink()
        ledger = state / "goals.sqlite3"
        frozen = sha256(ledger.read_bytes()).digest()
        preview = installation_command(*rollback, *guard, "--dry-run", publisher_key=previous_publisher_key)
        preview.check_returncode()
        planned = json.loads(preview.stdout)
        assert planned["dry_run"] is True and planned["candidate"]["manifest_sha256"] == previous_pin
        assert planned["current_manifest_sha256"] == pin and planned["previous_manifest_sha256"] == previous_pin
        assert (prefix / "current").readlink() == before and sha256(ledger.read_bytes()).digest() == frozen
        rolled_back = installation_command(*rollback, *guard, publisher_key=previous_publisher_key)
        rolled_back.check_returncode()
        restored_package = json.loads(rolled_back.stdout)["current"]
        assert restored_package["manifest_sha256"] == previous_pin
        unit = start_service(prefix, runtime, state)
        try:
            restored = measured_service(unit, prefix, previous_pin)
            assert require(runtime, "goal-audit", "goal-audit", id=goal)["packet"] == audit
            retained = require(runtime, "goal-input-status", "goal-input", id=sealed)["input"]
            assert retained == approval | {"state": "discarded"}
            reissued = require(runtime, "goal-grant-input", "goal-input", id=sealed, data_hex=data.hex())["input"]
            assert reissued["sha256"] == approval["sha256"] and reissued["grant_id"] != approval["grant_id"]
            if migration:
                missing = require(runtime, "goal-status", "error", id=later)
                assert missing["code"] == "not-found"
            else:
                assert require(runtime, "goal-audit", "goal-audit", id=later)["packet"] == later_audit
            if legacy_watch:
                rolled_back_watch = require(runtime, "reflex-status", "reflex-watch", id=watched_goal)["watch"]
                assert rolled_back_watch == prior_watch
                expiry["legacy"] = {"before": prior_watch["matches"], "after": fired["matches"],
                                    "rollback": rolled_back_watch["matches"]}
            if timed_watches and not migration:
                for watched, watch in saved_watches.items():
                    assert require(runtime, "reflex-status", "reflex-watch", id=watched)["watch"] == watch
        finally:
            stop_service(unit)
        result = {"upgraded_manifest_sha256": upgraded, "restored_manifest_sha256": restored,
                  "audit_sha256": audit["sha256"], "rollback_state": "in-place",
                  "previous_ledger_schema": recorded_before, "upgraded_ledger_schema": recorded_after}
        for action, package in (("upgraded", upgraded_package), ("restored", restored_package)):
            if "publisher_key_sha256" in package:
                result[f"{action}_publisher_key_sha256"] = package["publisher_key_sha256"]
        if backup_options:
            result["state_backup_manifest_sha256"] = snapshot_pin
            if candidate.get("backup_migration") == 1:
                result["state_backup_migrated_schema"] = next_schema
        if migration:
            selected = installation_command("--select-installed", "--prefix", prefix,
                                            "--manifest-sha256", pin, "--current-sha256", previous_pin,
                                            "--state", upgraded_state, publisher_key=publisher_key)
            selected.check_returncode()
            unit = start_service(prefix, runtime, upgraded_state)
            try:
                reactivated = measured_service(unit, prefix, pin)
                assert require(runtime, "goal-audit", "goal-audit", id=goal)["packet"] == audit
                assert require(runtime, "goal-audit", "goal-audit", id=later)["packet"] == later_audit
                if timed_watches:
                    for watched, watch in saved_watches.items():
                        assert require(runtime, "reflex-status", "reflex-watch", id=watched)["watch"] == watch
            finally:
                stop_service(unit)
            result.update(rollback_state="pre-upgrade-backup", pre_upgrade_backup_sha256=snapshot_pin,
                          preserved_upgrade_manifest_sha256=reactivated, post_upgrade_audit_sha256=later_audit["sha256"])
        if offline_goal:
            result["offline_goal_audit_sha256"] = later_audit["sha256"]
        if timed_watches:
            result["reflex_expiry"] = expiry | {"restart_preserved": True}
        return result


def verify(bundle, pin):
    with TemporaryDirectory(prefix="clv-hosted-service-") as directory:
        root = Path(directory)
        prefix = root / "prefix"
        release = install(bundle, prefix, pin)
        daemon = release / "bin/clavenard"
        config = release / "hosted/systemd/service.json"
        runtime, state = root / "run", root / "state"
        unit = start_service(prefix, runtime, state)
        try:
            measured_service(unit, prefix, pin)
            features = require(runtime, "features", "features")
            assert features["persistent_goals"] and features["backend"] == "linux", features
            goal = create(runtime, "Installed Hosted service")
            run(["systemctl", "--user", "restart", unit], check=True, timeout=14)
            measured_service(unit, prefix, pin)
            record = require(runtime, "goal-status", "goal", id=goal)
            assert record["goal"]["state"] == "ready", record
            require(runtime, "goal-close", "goal", id=goal)
            packet = require(runtime, "goal-audit", "goal-audit", id=goal)["packet"]
            run(["systemctl", "--user", "stop", unit], check=True, timeout=14)
            snapshot, restored = root / "backup", root / "restored"
            backup = run([daemon, "backup", state, snapshot], capture_output=True, check=True, timeout=5)
            recovery = json.loads(backup.stdout)
            run([daemon, "restore", snapshot, restored, "--sha256", recovery["manifest_sha256"]],
                check=True, capture_output=True, timeout=5)
            schema = ledger_schema(restored)
            assert schema == ledger_schema(state)
            with serve(runtime, "--state", restored, "--config", config, daemon=daemon):
                assert require(runtime, "goal-audit", "goal-audit", id=goal)["packet"] == packet
            return {"manifest_sha256": pin, "goal": goal, "audit_sha256": packet["sha256"],
                    "backup_sha256": recovery["manifest_sha256"], "ledger_schema": schema}
        finally:
            stop_service(unit)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--direct", action="store_true", help="run the packaged daemon without a service manager")
    parser.add_argument("--check-state-selection", action="store_true", help="exercise the stopped ledger activation guard")
    parser.add_argument("--previous-bundle", type=Path, help="qualify an upgrade and rollback")
    parser.add_argument("--previous-sha256", help="pin the previous Hosted checksum manifest")
    args = parser.parse_args()
    if bool(args.previous_bundle) != bool(args.previous_sha256):
        parser.error("--previous-bundle and --previous-sha256 are used together")
    if args.check_state_selection:
        if args.previous_bundle or args.direct:
            parser.error("--check-state-selection is one independent package check")
        print(json.dumps(verify_state_guard(args.bundle, args.manifest_sha256), sort_keys=True))
    elif args.previous_bundle:
        if args.direct:
            parser.error("upgrade and rollback verification requires systemd")
        print(json.dumps(verify_switch(args.bundle, args.manifest_sha256,
                                       args.previous_bundle, args.previous_sha256), sort_keys=True))
    else:
        check = verify_direct if args.direct else verify
        print(json.dumps(check(args.bundle, args.manifest_sha256), sort_keys=True))
