"""Verify the Linux Hosted control plane and, when selected, the real sandbox."""

from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from hashlib import sha256
import json
import os
from pathlib import Path
from select import select
import socket
import sqlite3
import stat
from subprocess import DEVNULL, PIPE, Popen, TimeoutExpired, run
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import CLOCK_BOOTTIME, clock_gettime_ns, monotonic, sleep
import unittest

from test_qemu_guest_only import HOST_SEARCH_TEXT, mcp_search_fixture
from boot_bundle import (
    HOSTED_CHILD_CPU_MS, HOSTED_CHILD_MEMORY_MIB, HOSTED_SUPERVISOR_CPU_MS,
    HOSTED_SUPERVISOR_DEADLINE_MS, hosted_workspace_sample,
)
from host_json import qualification_bytes
from qemu_artifacts import newc_archive

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "target" / "hosted-acceptance"
DAEMON = BUILD / "debug" / "clavenard"
LAUNCHER = os.getenv("CLV_HOSTED_BWRAP")


def build_daemon():
    run(["cargo", "build", "--locked", "-p", "clavenard", "--target-dir", BUILD], cwd=ROOT, check=True)


def build_worker(path, source=ROOT / "tests/fixtures/hosted_worker.rs"):
    run(["rustc", "--edition=2024", "-C", "target-feature=+crt-static", "-C", "strip=symbols", "-O",
         source, "-o", path], cwd=ROOT, check=True)
    return sha256(path.read_bytes()).hexdigest()


@contextmanager
def ledger_connection(path):
    with closing(sqlite3.connect(path)) as database:
        with database:
            yield database


def connect(runtime):
    stream = socket.socket(socket.AF_UNIX)
    stream.settimeout(4)
    try:
        directory = os.open(runtime, os.O_RDONLY | os.O_DIRECTORY)
        try:
            stream.connect(f"/proc/self/fd/{directory}/clavenard.sock")
        finally:
            os.close(directory)
    except OSError:
        stream.close()
        raise
    return stream


@contextmanager
def serve(runtime, *options, daemon=DAEMON):
    with Popen([daemon, "serve", runtime, *options], stdout=DEVNULL, stderr=PIPE) as process:
        try:
            deadline = monotonic() + 4
            while True:
                if process.poll() is not None:
                    raise AssertionError(process.stderr.read().decode(errors="replace"))
                try:
                    with connect(runtime):
                        break
                except (FileNotFoundError, ConnectionRefusedError):
                    if monotonic() >= deadline:
                        raise AssertionError("Hosted daemon did not open its control socket")
                    sleep(0.02)
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=4)
                except TimeoutExpired:
                    process.kill()
                    raise


def send(runtime, request):
    with connect(runtime) as stream:
        stream.sendall(request)
        stream.shutdown(socket.SHUT_WR)
        with stream.makefile("rb") as response:
            return json.loads(response.readline())


def call(runtime, operation, *, version=1, **fields):
    frame = {"version": version, "request": {"op": operation, **fields}}
    response = send(runtime, json.dumps(frame).encode() + b"\n")
    assert response["version"] == 1, response
    return response["result"]


def require(runtime, operation, kind, **fields):
    result = call(runtime, operation, **fields)
    assert result["kind"] == kind, (operation, result)
    return result


def create(runtime, name="Review a document", **fields):
    return require(runtime, "goal-create", "goal", name=name, **fields)["goal"]["id"]


def await_outcome(runtime, goal_id, *, waiting=("running",)):
    deadline = monotonic() + 4
    while True:
        goal = require(runtime, "goal-status", "goal", id=goal_id)["goal"]
        if goal["state"] not in waiting:
            return goal
        if monotonic() >= deadline:
            raise AssertionError(goal)
        sleep(0.02)


def backup_and_restore(runtime, state, restored, *, daemon=None):
    if daemon is None:
        daemon = DAEMON
    snapshot = runtime / "backup"
    saved = run([daemon, "backup", state, snapshot], capture_output=True, check=True, timeout=3)
    receipt = json.loads(saved.stdout)
    recovered = run([daemon, "restore", snapshot, restored, "--sha256", receipt["manifest_sha256"]],
                    capture_output=True, check=True, timeout=3)
    assert json.loads(recovered.stdout) == receipt, recovered.stdout
    return receipt


class ControlPlaneTest(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory(prefix="clv-control-"))
        self.runtime = Path(directory)

    def test_owner_lifecycle(self):
        with serve(self.runtime):
            features = require(self.runtime, "features", "features")
            self.assertEqual((features["worker_slots"], features["active_workers"]), (1, 0))
            self.assertEqual(features["backend"], "linux")
            self.assertEqual(stat.S_IMODE((self.runtime / "clavenard.sock").stat().st_mode), 0o600)
            goal_id = create(self.runtime)
            goal = require(self.runtime, "goal-status", "goal", id=goal_id)["goal"]
            self.assertEqual(goal["state"], "ready")
            self.assertEqual(require(self.runtime, "goal-close", "goal", id=goal_id)["goal"]["state"], "closed")
            require(self.runtime, "goal-forget", "goal-forgotten", id=goal_id)
            self.assertEqual(require(self.runtime, "goal-list", "goal-list")["goals"], [])

    def test_cli_creates_offline_goal(self):
        with serve(self.runtime):
            create_args = [DAEMON, "goal", self.runtime, "create", "Local analysis"]
            made = run([*create_args, "--egress", "offline"], capture_output=True, check=True, timeout=3)
            goal = json.loads(made.stdout)["result"]["goal"]
            self.assertEqual(goal["egress"], "offline")
            for options in (("--egress", "invalid"), ("--egress", "offline", "--egress", "offline")):
                self.assertNotEqual(run([*create_args, *options], capture_output=True, timeout=3).returncode, 0)
            self.assertEqual(require(self.runtime, "goal-list", "goal-list")["goals"], [goal])

    def test_goal_records_survive_a_daemon_restart(self):
        state = self.runtime / "state"
        with serve(self.runtime, "--state", state) as process:
            self.assertTrue(require(self.runtime, "features", "features")["persistent_goals"])
            goal_id = create(self.runtime)
            closed = require(self.runtime, "goal-close", "goal", id=goal_id)
            process.kill()
            process.wait(timeout=3)
        with serve(self.runtime, "--state", state):
            self.assertEqual(require(self.runtime, "goal-status", "goal", id=goal_id), closed)
            require(self.runtime, "goal-forget", "goal-forgotten", id=goal_id)
        with serve(self.runtime, "--state", state):
            self.assertEqual(require(self.runtime, "goal-list", "goal-list")["goals"], [])

    def test_a_state_directory_has_one_writer(self):
        state = self.runtime / "state"
        other_runtime = self.runtime / "second"
        with serve(self.runtime, "--state", state):
            other = run([DAEMON, "serve", other_runtime, "--state", state], capture_output=True, timeout=3)
            self.assertNotEqual(other.returncode, 0)
            self.assertIn(b"already in use", other.stderr)
            self.assertEqual(stat.S_IMODE((state / "goals.sqlite3").stat().st_mode), 0o600)

    def test_mcp_exposes_one_approved_closed_audit_summary(self):
        state = self.runtime / "state"
        with serve(self.runtime, "--state", state):
            goal = create(self.runtime, "Private goal name")
            other = create(self.runtime, "A second goal")
            require(self.runtime, "goal-close", "goal", id=goal)
            require(self.runtime, "goal-close", "goal", id=other)
            packet = require(self.runtime, "goal-audit", "goal-audit", id=goal)["packet"]
            pin = packet["sha256"]
            command = [DAEMON, "mcp", self.runtime, goal, "--audit-sha256"]
            denied = run([*command, "0" * 64], capture_output=True, timeout=4)
            self.assertNotEqual(denied.returncode, 0)
            self.assertEqual(denied.stdout, b"")
            with Popen([*command, pin], stdin=PIPE, stdout=PIPE, stderr=PIPE) as gateway:
                def exchange(method, number=None, **params):
                    message = {"jsonrpc": "2.0", "method": method}
                    if number is not None:
                        message["id"] = number
                    message["params"] = params
                    gateway.stdin.write(json.dumps(message).encode() + b"\n")
                    gateway.stdin.flush()
                    if number is not None:
                        self.assertTrue(select([gateway.stdout], [], [], 4)[0])
                        reply = json.loads(gateway.stdout.readline())
                        self.assertEqual(reply["id"], number)
                        return reply

                try:
                    ready = exchange("initialize", 1, protocolVersion="2025-11-25", capabilities={},
                                     clientInfo={"name": "acceptance", "version": "1"})["result"]
                    self.assertEqual(ready["protocolVersion"], "2025-11-25")
                    self.assertEqual(set(ready["capabilities"]), {"resources"})
                    exchange("notifications/initialized")
                    listed, = exchange("resources/list", 2)["result"]["resources"]
                    uri = f"clavenar://goals/{goal}/audit/{pin}"
                    self.assertEqual(listed["uri"], uri)
                    read, = exchange("resources/read", 3, uri=uri)["result"]["contents"]
                    self.assertEqual((read["uri"], read["mimeType"]), (uri, "application/json"))
                    self.assertEqual(json.loads(read["text"]), {
                        "goal": goal, "audit_sha256": pin, "model_operations": 0, "tool_operations": 0,
                    })
                    self.assertIn("error", exchange("resources/read", 4, uri=f"clavenar://goals/{other}/audit/{pin}"))
                    self.assertIn("error", exchange("resources/read", 5, uri="file:///audit.json"))
                    self.assertEqual(exchange("tools/list", 6)["error"]["code"], -32601)
                    self.assertIn("error", exchange("resources/list", 7, cursor="unexpected"))
                    self.assertIn("error", exchange("resources/read", 8, uri="x" * 4096))
                    self.assertIn("result", exchange("resources/read", 9, uri=uri))
                    require(self.runtime, "goal-forget", "goal-forgotten", id=goal, audit_sha256=pin)
                    self.assertIn("error", exchange("resources/read", 10, uri=uri))
                    self.assertIn("error", exchange("resources/list", 11))
                finally:
                    gateway.stdin.close()
                    if gateway.poll() is None:
                        try:
                            gateway.wait(timeout=4)
                        except TimeoutExpired:
                            gateway.kill()
                            raise
                self.assertEqual(gateway.returncode, 0, gateway.stderr.read())

    def test_migrate_version_one_state(self):
        state = self.runtime / "state"
        state.mkdir(mode=0o700)
        path = state / "goals.sqlite3"
        goal_id = "1" * 32
        summary = {"id": goal_id, "name": "Earlier goal", "state": "ready", "timeout_ms": 3000}
        with ledger_connection(path) as database:
            database.execute("PRAGMA application_id = 1129076273")
            database.execute("PRAGMA user_version = 1")
            database.execute("CREATE TABLE goals (id TEXT PRIMARY KEY NOT NULL, owner INTEGER NOT NULL, summary TEXT NOT NULL) STRICT")
            database.execute("INSERT INTO goals VALUES (?, ?, ?)", (goal_id, os.geteuid(), json.dumps(summary)))
        path.chmod(0o600)
        path.chmod(0o600)
        upgraded = self.runtime / "legacy-copy"
        receipt = backup_and_restore(self.runtime, state, upgraded)
        self.assertEqual(receipt["backup"]["schema"], 1)
        with ledger_connection(path) as database:
            self.assertEqual(database.execute("PRAGMA user_version").fetchone()[0], 1)
        state = upgraded
        path = state / "goals.sqlite3"
        with serve(self.runtime, "--state", state):
            self.assertEqual(require(self.runtime, "goal-status", "goal", id=goal_id)["goal"], summary)
        version = run([DAEMON, "--ledger-schema"], capture_output=True, check=True, timeout=3)
        with ledger_connection(path) as database:
            self.assertEqual(database.execute("PRAGMA user_version").fetchone()[0], int(version.stdout))

    def test_grant_input_checks_native_export_identity_and_byte_count(self):
        data = b"reviewed native input"
        path = self.runtime / "input.txt"
        path.write_bytes(data)
        receipt_path = self.runtime / "export.json"
        source = {"source_machine_id": "a" * 32, "approved_machine_id": "b" * 32,
                  "tree_sha256": "c" * 64, "guest_path": "/work/note.txt",
                  "file_sha256": sha256(data).hexdigest()}
        receipt = {"machine_id": source["approved_machine_id"], "guest_path": source["guest_path"],
                   "tree_sha256": source["tree_sha256"], "sha256": source["file_sha256"],
                   "bytes": len(data), "native_tree": source}
        with serve(self.runtime):
            goal = create(self.runtime)
            command = [DAEMON, "goal", self.runtime, "grant-input", goal, path,
                       "--native-tree-receipt", receipt_path]
            for field, replacement in (("machine_id", "d" * 32), ("tree_sha256", "e" * 64), ("bytes", 0)):
                with self.subTest(field=field):
                    receipt_path.write_text(json.dumps(receipt | {field: replacement}))
                    refused = run(command, capture_output=True, timeout=4)
                    self.assertNotEqual(refused.returncode, 0)
                    self.assertIn(b"export receipt differs", refused.stderr)
                    missing = require(self.runtime, "goal-input-status", "error", id=goal)
                    self.assertEqual(missing["code"], "not-found")
            receipt_path.write_text(json.dumps(receipt))
            admitted = run(command, capture_output=True, check=True, timeout=4)
            self.assertEqual(json.loads(admitted.stdout)["result"]["input"]["native_tree"], source)

    def test_only_the_input_receipt_survives_restart(self):
        state = self.runtime / "state"
        payload = b"read-only owner snapshot"
        with serve(self.runtime, "--state", state):
            goal_id = create(self.runtime)
            issued = require(self.runtime, "goal-grant-input", "goal-input", id=goal_id, data_hex=payload.hex())
        with serve(self.runtime, "--state", state):
            receipt = require(self.runtime, "goal-input-status", "goal-input", id=goal_id)["input"]
            self.assertEqual(receipt, issued["input"] | {"state": "discarded"})
            denied = require(self.runtime, "goal-start", "error", id=goal_id)
            self.assertIn("issue the input grant again", denied["message"])
            refreshed = require(self.runtime, "goal-grant-input", "goal-input", id=goal_id, data_hex=payload.hex())
            self.assertEqual(refreshed["input"]["sha256"], issued["input"]["sha256"])
            self.assertNotEqual(refreshed["input"]["grant_id"], issued["input"]["grant_id"])
            self.assertEqual(require(self.runtime, "goal-grant-input", "goal-input", id=goal_id,
                                     data_hex=payload.hex()), refreshed)
            require(self.runtime, "goal-revoke-input", "goal-input", id=goal_id)
        with serve(self.runtime, "--state", state):
            receipt = require(self.runtime, "goal-input-status", "goal-input", id=goal_id)["input"]
            self.assertEqual(receipt, refreshed["input"] | {"state": "revoked"})

    def test_goal_requires_the_exact_versioned_definition(self):
        agents = self.runtime / "agents.json"
        state = self.runtime / "state"
        definition = {"name": "greeting", "workflow": "find-greeting@2", "model_tokens": 64}
        agents.write_text(json.dumps({"version": 1, "agents": [definition]}))
        with serve(self.runtime, "--state", state, "--agents", agents):
            available, = require(self.runtime, "definitions", "definitions")["agents"]
            pin = available["pin"]
            self.assertEqual(len(pin["sha256"]), 64)
            self.assertEqual(available["model_tokens"], 64)
            denied = require(self.runtime, "goal-create", "error", name="Wrong digest",
                             definition=pin | {"sha256": "0"*64})
            self.assertEqual(denied["code"], "unavailable")
            goal_id = create(self.runtime, definition=pin)
            status = require(self.runtime, "goal-status", "goal", id=goal_id)
            self.assertEqual(status["goal"]["definition"], pin)
        agents.write_text(json.dumps({"version": 1, "agents": [definition | {"model_tokens": 65}]}))
        with serve(self.runtime, "--state", state, "--agents", agents):
            changed, = require(self.runtime, "definitions", "definitions")["agents"]
            self.assertNotEqual(changed["pin"], pin)
            refused = require(self.runtime, "goal-start", "error", id=goal_id)
            self.assertIn("definition digest", refused["message"])

    def test_model_reservations_recover_without_charging_twice(self):
        agents = self.runtime / "agents.json"
        state = self.runtime / "state"
        agents.write_text(json.dumps({"version": 1, "agents": [{
            "name": "greeting", "workflow": "find-greeting@2", "model_tokens": 64,
        }]}))
        request = "1" * 32
        with serve(self.runtime, "--state", state, "--agents", agents) as process:
            definition, = require(self.runtime, "definitions", "definitions")["agents"]
            goal = create(self.runtime, definition=definition["pin"])
            reserved = require(self.runtime, "model-reserve", "model-operation", id=goal,
                               request_id=request, tokens=55)
            self.assertEqual(reserved["operation"]["state"], "reserved")
            process.kill()
            process.wait(timeout=3)
        with serve(self.runtime, "--state", state, "--agents", agents):
            self.assertEqual(require(self.runtime, "model-status", "model-operation", id=goal,
                                     request_id=request), reserved)
            self.assertEqual(require(self.runtime, "model-reserve", "model-operation", id=goal,
                                     request_id=request, tokens=55), reserved)
            self.assertEqual(require(self.runtime, "model-reserve", "error", id=goal,
                                     request_id=request, tokens=54)["code"], "conflict")
            self.assertEqual(require(self.runtime, "model-reserve", "error", id=goal,
                                     request_id="2"*32, tokens=10)["code"], "limit")
            require(self.runtime, "model-reserve", "model-operation", id=goal,
                    request_id="2"*32, tokens=9)
            require(self.runtime, "goal-close", "goal", id=goal)
            self.assertEqual(require(self.runtime, "goal-forget", "error", id=goal)["code"], "conflict")
            packet = require(self.runtime, "goal-audit", "goal-audit", id=goal)["packet"]
            self.assertEqual(require(self.runtime, "goal-forget", "error", id=goal,
                                     audit_sha256="0"*64)["code"], "conflict")
            require(self.runtime, "goal-forget", "goal-forgotten", id=goal, audit_sha256=packet["sha256"])
        with serve(self.runtime, "--state", state, "--agents", agents):
            self.assertEqual(require(self.runtime, "goal-status", "error", id=goal)["code"], "not-found")

    def test_cancellation_releases_only_reserved_tokens(self):
        agents = self.runtime / "agents.json"
        state = self.runtime / "state"
        agents.write_text(json.dumps({"version": 1, "agents": [{
            "name": "greeting", "workflow": "find-greeting@2", "model_tokens": 64,
        }]}))
        with serve(self.runtime, "--state", state, "--agents", agents):
            definition, = require(self.runtime, "definitions", "definitions")["agents"]
            goal = create(self.runtime, definition=definition["pin"])
            requests = "1" * 32, "2" * 32
            require(self.runtime, "model-reserve", "model-operation", id=goal,
                    request_id=requests[0], tokens=64)
            before = require(self.runtime, "model-budget", "model-budget", id=goal)["budget"]
            self.assertEqual((before["limit_tokens"], before["charged_tokens"], before["held_tokens"],
                              before["available_tokens"]), (64, 0, 64, 0))
            released = require(self.runtime, "model-cancel", "model-operation", id=goal,
                               request_id=requests[0])["operation"]
            self.assertEqual((released["state"], released["charged_tokens"]), ("cancelled", 0))
            after = require(self.runtime, "model-budget", "model-budget", id=goal)["budget"]
            self.assertEqual((after["charged_tokens"], after["held_tokens"], after["available_tokens"]), (0, 0, 64))
            require(self.runtime, "model-reserve", "model-operation", id=goal,
                    request_id=requests[1], tokens=64)
            require(self.runtime, "goal-close", "goal", id=goal)
        with serve(self.runtime, "--state", state, "--agents", agents):
            for request_id in requests:
                record = require(self.runtime, "model-status", "model-operation", id=goal,
                                 request_id=request_id)["operation"]
                self.assertEqual((record["state"], record["charged_tokens"]), ("cancelled", 0))

    def test_mock_model_settles_exact_token_use_once(self):
        agents = self.runtime / "agents.json"
        state = self.runtime / "state"
        agents.write_text(json.dumps({"version": 1, "agents": [{
            "name": "greeting", "workflow": "find-greeting@2", "model_tokens": 64,
            "provider": {"kind": "mock", "action": "search", "prompt_tokens": 8, "generation_tokens": 4},
        }]}))
        with serve(self.runtime, "--state", state, "--agents", agents):
            definition, = require(self.runtime, "definitions", "definitions")["agents"]
            goal = create(self.runtime, definition=definition["pin"])
            small, allowed = "1" * 32, "2" * 32
            require(self.runtime, "model-reserve", "model-operation", id=goal, request_id=small, tokens=11)
            self.assertEqual(require(self.runtime, "model-dispatch", "error", id=goal,
                                     request_id=small)["code"], "limit")
            require(self.runtime, "model-cancel", "model-operation", id=goal, request_id=small)
            require(self.runtime, "model-reserve", "model-operation", id=goal,
                    request_id=allowed, tokens=50)
            receipt = require(self.runtime, "model-dispatch", "model-operation", id=goal, request_id=allowed)
            operation = receipt["operation"]
            self.assertEqual(operation["result"], {"action": "search", "prompt_tokens": 8, "generation_tokens": 4})
            self.assertEqual((operation["state"], operation["charged_tokens"]), ("completed", 12))
            self.assertEqual(require(self.runtime, "model-dispatch", "model-operation", id=goal,
                                     request_id=allowed), receipt)
            budget = require(self.runtime, "model-budget", "model-budget", id=goal)["budget"]
            self.assertEqual((budget["charged_tokens"], budget["held_tokens"], budget["available_tokens"]), (12, 0, 52))
        with serve(self.runtime, "--state", state, "--agents", agents):
            self.assertEqual(require(self.runtime, "model-status", "model-operation", id=goal,
                                     request_id=allowed), receipt)

    def test_owner_model_cost_ceiling_survives_recovery_and_settles_once(self):
        state = self.runtime / "state"
        agents = self.runtime / "agents.json"
        model = {"kind": "mock", "action": "search", "prompt_tokens": 8, "generation_tokens": 4}
        definition = {"workflow": "find-greeting@2", "model_tokens": 64}
        agents.write_text(json.dumps({"version": 1, "agents": [
            definition | {"name": "unpriced", "provider": model},
            definition | {"name": "priced", "provider": model | {"request_cost_usd_micros": 7}},
        ]}))
        args = "--state", state, "--agents", agents
        cancelled, accepted, extra = (str(index) * 32 for index in range(1, 4))

        def assert_cost(charged, held, available):
            budget = require(self.runtime, "model-budget", "model-budget", id=goal_id)["budget"]
            self.assertEqual(budget["cost"], {
                "request_usd_micros": 7, "limit_usd_micros": 13,
                "charged_usd_micros": charged, "held_usd_micros": held, "available_usd_micros": available,
            })

        with serve(self.runtime, *args):
            pins = {row["pin"]["name"]: row["pin"] for row in
                    require(self.runtime, "definitions", "definitions")["agents"]}
            denied = require(self.runtime, "goal-create", "error", name="Unpriced request",
                             definition=pins["unpriced"], model_cost_usd_micros=13)
            self.assertEqual(denied["code"], "unavailable")
            pin = pins["priced"]
            created = run([DAEMON, "goal", self.runtime, "create", "One priced request", "--definition", pin["name"],
                           "--definition-sha256", pin["sha256"], "--model-cost-usd-micros", "13"],
                          capture_output=True, check=True, timeout=3)
            goal = json.loads(created.stdout)["result"]["goal"]
            goal_id = goal["id"]
            self.assertEqual(goal["model_cost"], {"request_usd_micros": 7, "limit_usd_micros": 13})
            assert_cost(0, 0, 13)
            reserve = {"id": goal_id, "request_id": cancelled, "tokens": 12}
            first = require(self.runtime, "model-reserve", "model-operation", **reserve)
            self.assertEqual(require(self.runtime, "model-reserve", "model-operation", **reserve), first)
            assert_cost(0, 7, 6)
            refused = require(self.runtime, "model-reserve", "error", id=goal_id, request_id=extra, tokens=12)
            self.assertEqual(refused["code"], "limit")
            require(self.runtime, "model-cancel", "model-operation", id=goal_id, request_id=cancelled)
            assert_cost(0, 0, 13)
            saved = require(self.runtime, "model-reserve", "model-operation", id=goal_id,
                            request_id=accepted, tokens=12)
            require(self.runtime, "goal-pause", "goal", id=goal_id)
            checkpoint = require(self.runtime, "checkpoint-inspect", "checkpoint", id=goal_id)["checkpoint"]
            self.assertEqual(checkpoint["manifest"]["goal"]["model_cost"], goal["model_cost"])
            recovery = {"id": goal_id, "generation": 1, "checkpoint_sha256": checkpoint["sha256"]}
            claim = require(self.runtime, "checkpoint-claim", "checkpoint", **recovery)["checkpoint"]["claim"]["id"]

        restored = self.runtime / "restored"
        backup_and_restore(self.runtime, state, restored)
        with serve(self.runtime, "--state", restored, "--agents", agents):
            require(self.runtime, "goal-resume", "goal", **recovery, claim_id=claim)
            self.assertEqual(require(self.runtime, "model-status", "model-operation", id=goal_id,
                                     request_id=accepted), saved)
            assert_cost(0, 7, 6)
            receipt = require(self.runtime, "model-dispatch", "model-operation", id=goal_id, request_id=accepted)
            self.assertEqual(receipt["operation"]["state"], "completed")
            self.assertEqual(require(self.runtime, "model-dispatch", "model-operation", id=goal_id,
                                     request_id=accepted), receipt)
            assert_cost(7, 0, 6)
            refused = require(self.runtime, "model-reserve", "error", id=goal_id, request_id=extra, tokens=12)
            self.assertEqual(refused["code"], "limit")
            require(self.runtime, "goal-close", "goal", id=goal_id)
            audit = require(self.runtime, "goal-audit", "goal-audit", id=goal_id)["packet"]["record"]
            self.assertEqual(audit["goal"]["model_cost"], goal["model_cost"])

    def test_dispatched_reservation_recovers_as_unknown(self):
        agents = self.runtime / "agents.json"
        state = self.runtime / "state"
        agents.write_text(json.dumps({"version": 1, "agents": [{
            "name": "greeting", "workflow": "find-greeting@2", "model_tokens": 64,
            "provider": {"kind": "mock", "action": "skip", "prompt_tokens": 8, "generation_tokens": 4,
                         "request_cost_usd_micros": 7},
        }]}))
        with serve(self.runtime, "--state", state, "--agents", agents):
            definition, = require(self.runtime, "definitions", "definitions")["agents"]
            goal = create(self.runtime, definition=definition["pin"], model_cost_usd_micros=7)
            request = "1" * 32
            require(self.runtime, "model-reserve", "model-operation", id=goal, request_id=request, tokens=50)
        # Reproduce the durable record at the point where a provider has been dispatched.
        with ledger_connection(state / "goals.sqlite3") as database:
            database.execute("UPDATE model_operations SET state='dispatched' WHERE goal_id=? AND request_id=?",
                             (goal, request))
        with serve(self.runtime, "--state", state, "--agents", agents):
            receipt = require(self.runtime, "model-status", "model-operation", id=goal, request_id=request)
            self.assertEqual(receipt["operation"]["state"], "unknown")
            self.assertNotIn("charged_tokens", receipt["operation"])
            self.assertEqual(require(self.runtime, "model-dispatch", "model-operation", id=goal,
                                     request_id=request), receipt)
            budget = require(self.runtime, "model-budget", "model-budget", id=goal)["budget"]
            self.assertEqual((budget["charged_tokens"], budget["held_tokens"], budget["available_tokens"]), (0, 50, 14))
            cost = budget["cost"]
            self.assertEqual((cost["charged_usd_micros"], cost["held_usd_micros"], cost["available_usd_micros"]), (0, 7, 0))
            refused = require(self.runtime, "model-reserve", "error", id=goal, request_id="2"*32, tokens=1)
            self.assertEqual(refused["code"], "limit")
            require(self.runtime, "goal-close", "goal", id=goal)
            self.assertEqual(require(self.runtime, "model-status", "model-operation", id=goal,
                                     request_id=request), receipt)
            audit = require(self.runtime, "goal-audit", "goal-audit", id=goal)["packet"]
            blocked = require(self.runtime, "goal-forget", "error", id=goal, audit_sha256=audit["sha256"])
            self.assertEqual(blocked["code"], "conflict")
            self.assertIn("unresolved", blocked["message"])
            self.assertEqual(require(self.runtime, "model-status", "model-operation", id=goal,
                                     request_id=request), receipt)


    def test_agent_definitions_pin_the_local_search_tool(self):
        agents = self.runtime / "agents.json"
        mcp = {"tool": "text.search@1", "protocol": "2025-11-25", "port": 8765, "calls": 2}
        agent = {
            "name": "greeting", "workflow": "find-greeting@2", "model_tokens": 64,
            "provider": {"kind": "mock", "action": "search", "prompt_tokens": 8, "generation_tokens": 4},
            "mcp": mcp,
        }
        def configure(mcp):
            agents.write_text(json.dumps({"version": 1, "agents": [agent | {"mcp": mcp}]}))

        configure(mcp)
        with serve(self.runtime, "--agents", agents):
            definition, = require(self.runtime, "definitions", "definitions")["agents"]
            self.assertEqual(definition["mcp"], mcp)
        configure(mcp | {"port": 12345})
        with serve(self.runtime, "--agents", agents):
            changed, = require(self.runtime, "definitions", "definitions")["agents"]
            self.assertNotEqual(changed["pin"], definition["pin"])

        for change in ({"tool": "text.search@2"}, {"protocol": "2024-11-05"}, {"calls": 0}):
            configure(mcp | change)
            failed = run([DAEMON, "serve", self.runtime, "--agents", agents], capture_output=True, timeout=3)
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn(b"invalid versioned agent definitions", failed.stderr)

    def test_tool_authority_is_bound_to_a_confirmed_plan_and_goal(self):
        agents = self.runtime / "agents.json"
        state = self.runtime / "state"
        base = {"workflow": "find-greeting@2", "model_tokens": 64,
                "mcp": {"tool": "text.search@1", "protocol": "2025-11-25", "port": 8765, "calls": 1}}
        agents.write_text(json.dumps({"version": 1, "agents": [
            base | {"name": action, "provider": {"kind": "mock", "action": action,
                                                "prompt_tokens": 8, "generation_tokens": 4}}
            for action in ("search", "skip")
        ]}))
        plan, tool = "1" * 32, "2" * 32
        with serve(self.runtime, "--state", state, "--agents", agents):
            registry = {row["pin"]["name"]: row["pin"] for row in
                        require(self.runtime, "definitions", "definitions")["agents"]}
            for action in ("skip", "search"):
                goal = create(self.runtime, definition=registry[action])
                self.assertEqual(require(self.runtime, "tool-reserve", "error", id=goal,
                                         request_id=tool, plan_id=plan)["code"], "forbidden")
                require(self.runtime, "model-reserve", "model-operation", id=goal, request_id=plan, tokens=12)
                require(self.runtime, "model-dispatch", "model-operation", id=goal, request_id=plan)
                if action == "skip":
                    self.assertEqual(require(self.runtime, "tool-reserve", "error", id=goal,
                                             request_id=tool, plan_id=plan)["code"], "forbidden")
                else:
                    allowed = require(self.runtime, "tool-reserve", "tool-operation", id=goal,
                                      request_id=tool, plan_id=plan)
                    self.assertEqual(allowed["operation"]["state"], "reserved")
                    self.assertEqual(require(self.runtime, "tool-reserve", "tool-operation", id=goal,
                                             request_id=tool, plan_id=plan), allowed)
                    self.assertEqual(require(self.runtime, "tool-reserve", "error", id=goal,
                                             request_id="3"*32, plan_id=plan)["code"], "conflict")
            other = create(self.runtime, definition=registry["search"])
            self.assertEqual(require(self.runtime, "tool-reserve", "error", id=other,
                                     request_id=tool, plan_id=plan)["code"], "forbidden")
        with serve(self.runtime, "--state", state, "--agents", agents):
            self.assertEqual(require(self.runtime, "tool-status", "tool-operation", id=goal,
                                     request_id=tool), allowed)

    def test_owned_denial_events_are_bounded_and_survive_restart(self):
        state = self.runtime / "state"
        with serve(self.runtime, "--state", state):
            goal = create(self.runtime)
            other = create(self.runtime)
            for _ in range(40):
                reply = require(self.runtime, "goal-grant-input", "error", id=goal,
                                data_hex="outside-hex")
                self.assertEqual(reply["code"], "invalid-request")
            require(self.runtime, "goal-grant-input", "error", id="0"*32, data_hex="bad")
            require(self.runtime, "goal-grant-input", "goal-input", id=goal, data_hex="aa")
            self.assertEqual(require(self.runtime, "goal-events", "goal-events", id=other)["log"]["events"], [])
            audit = require(self.runtime, "goal-events", "goal-events", id=goal)["log"]
            self.assertEqual((audit["last_sequence"], audit["overwritten"]), (40, 8))
            self.assertEqual(audit["unclassified"], 0)
            self.assertEqual(audit["counters"], [{"category": "input-grant", "reason": "invalid-request", "total": 40}])
            self.assertEqual([row["sequence"] for row in audit["events"]], list(range(9, 41)))
            self.assertTrue(all(row["category"] == "input-grant" and row["reason"] == "invalid-request"
                                for row in audit["events"]))
            self.assertNotIn("outside-hex", json.dumps(audit))
        with serve(self.runtime, "--state", state):
            self.assertEqual(require(self.runtime, "goal-events", "goal-events", id=goal)["log"], audit)

    def test_denial_events_can_be_paged_and_filtered(self):
        with serve(self.runtime, "--state", self.runtime / "state"):
            goal = create(self.runtime)
            for _ in range(3):
                require(self.runtime, "goal-grant-input", "error", id=goal, data_hex="Z")
                require(self.runtime, "model-reserve", "error", id=goal, request_id="invalid", tokens=30)
            query = {"category": "input-grant", "reason": "invalid-request", "limit": 2}
            initial = require(self.runtime, "goal-events", "goal-events", id=goal, query=query)["log"]
            self.assertEqual([row["sequence"] for row in initial["events"]], [1, 3])
            self.assertTrue(initial["has_more"])
            self.assertEqual(initial["next_after"], 3)
            final = require(self.runtime, "goal-events", "goal-events", id=goal,
                            query=query | {"after": initial["next_after"]})["log"]
            self.assertEqual([row["sequence"] for row in final["events"]], [5])
            self.assertFalse(final["has_more"])
            self.assertEqual(final["next_after"], 6)
            reply = run([DAEMON, "goal", self.runtime, "events", goal, "--after", "3",
                         "--limit", "2", "--category", "input-grant", "--reason", "invalid-request"],
                        capture_output=True, check=True, timeout=3)
            self.assertEqual(json.loads(reply.stdout)["result"]["log"], final)
            self.assertEqual(require(self.runtime, "goal-events", "error", id=goal,
                                     query={"limit": 33})["code"], "invalid-request")

    def test_older_event_rollover_preserves_only_known_class_totals(self):
        state = self.runtime / "state"
        with serve(self.runtime, "--state", state):
            goal = create(self.runtime)
            for _ in range(36):
                require(self.runtime, "goal-grant-input", "error", id=goal, data_hex="Z")
        with ledger_connection(state / "goals.sqlite3") as database:
            database.execute("DROP TABLE goal_event_counts")
            database.execute("DROP TABLE goal_checkpoints")
            database.execute("DROP TABLE goal_reflexes")
            database.execute("DROP TABLE worker_domains")
            database.execute("DROP TABLE pending_worker_outcomes")
            database.execute("ALTER TABLE model_operations DROP COLUMN pending_result")
            database.execute("ALTER TABLE tool_operations DROP COLUMN pending_result")
            database.execute("ALTER TABLE publications DROP COLUMN approval_deadline")
            database.execute("PRAGMA user_version=9")
        with serve(self.runtime, "--state", state):
            before = require(self.runtime, "goal-events", "goal-events", id=goal)["log"]
            self.assertEqual((before["last_sequence"], before["unclassified"], before["counters"][0]["total"]),
                             (36, 4, 32))
            for _ in range(36):
                require(self.runtime, "goal-grant-input", "error", id=goal, data_hex="Z")
            after = require(self.runtime, "goal-events", "goal-events", id=goal)["log"]
            self.assertEqual((after["last_sequence"], after["unclassified"], after["counters"][0]["total"]),
                             (72, 4, 68))

    def test_threshold_watch_uses_only_new_matching_events(self):
        state = self.runtime / "state"
        with serve(self.runtime, "--state", state):
            goal = create(self.runtime)
            rule = {"category": "input-grant", "reason": "invalid-request", "threshold": 2}
            require(self.runtime, "goal-grant-input", "error", id=goal, data_hex="Z")
            armed = require(self.runtime, "reflex-arm", "reflex-watch", id=goal, rule=rule)
            self.assertEqual((armed["watch"]["after_sequence"], armed["watch"]["matches"]), (1, 0))
            require(self.runtime, "model-reserve", "error", id=goal, request_id="wrong", tokens=30)
            require(self.runtime, "goal-grant-input", "error", id=goal, data_hex="Z")
            first = require(self.runtime, "reflex-status", "reflex-watch", id=goal)["watch"]
            self.assertEqual((first["state"], first["matches"]), ("armed", 1))
            require(self.runtime, "goal-grant-input", "error", id=goal, data_hex="Z")
            fired = require(self.runtime, "reflex-status", "reflex-watch", id=goal)["watch"]
            self.assertEqual((fired["state"], fired["matches"], fired["trigger"]["sequence"]), ("triggered", 2, 4))
            for _ in range(35):
                require(self.runtime, "goal-grant-input", "error", id=goal, data_hex="Z")
        with serve(self.runtime, "--state", state):
            self.assertEqual(require(self.runtime, "reflex-status", "reflex-watch", id=goal)["watch"], fired)

    def test_reflex_collection_and_disarm_are_generation_bound(self):
        state = self.runtime / "state"
        with serve(self.runtime, "--state", state):
            goal = create(self.runtime)
            rule = {"category": "input-grant", "reason": "invalid-request", "threshold": 1}
            armed = require(self.runtime, "reflex-arm", "reflex-watch", id=goal, rule=rule)["watch"]
            first = armed["generation"]
            self.assertEqual(require(self.runtime, "reflex-collect", "error", id=goal,
                                     generation=first)["code"], "invalid-state")
            require(self.runtime, "goal-grant-input", "error", id=goal, data_hex="Z")
            captured = require(self.runtime, "reflex-collect", "reflex-watch", id=goal, generation=first)
            self.assertEqual(captured["watch"]["state"], "collected")
            self.assertEqual(require(self.runtime, "reflex-collect", "reflex-watch", id=goal,
                                     generation=first), captured)
            second = require(self.runtime, "reflex-arm", "reflex-watch", id=goal, rule=rule)["watch"]
            self.assertEqual(second["generation"], first+1)
            self.assertEqual(require(self.runtime, "reflex-collect", "error", id=goal,
                                     generation=first)["code"], "conflict")
            stopped = require(self.runtime, "reflex-disarm", "reflex-watch", id=goal, generation=first+1)
            require(self.runtime, "goal-grant-input", "error", id=goal, data_hex="Z")
            self.assertEqual(require(self.runtime, "reflex-status", "reflex-watch", id=goal), stopped)
            third = require(self.runtime, "reflex-arm", "reflex-watch", id=goal, rule=rule)["watch"]
            self.assertEqual(third["generation"], first+2)
            require(self.runtime, "goal-close", "goal", id=goal)
        with serve(self.runtime, "--state", state):
            self.assertEqual(require(self.runtime, "reflex-status", "reflex-watch", id=goal)["watch"]["state"], "disarmed")

    def test_a_stale_revocation_cannot_remove_an_identical_reissued_input(self):
        with serve(self.runtime):
            goal = create(self.runtime)
            first = require(self.runtime, "goal-grant-input", "goal-input", id=goal, data_hex="f0")
            first_id = first["input"]["grant_id"]
            require(self.runtime, "goal-revoke-input", "goal-input", id=goal, grant_id=first_id)
            second = require(self.runtime, "goal-grant-input", "goal-input", id=goal, data_hex="f0")
            self.assertNotEqual(second["input"]["grant_id"], first_id)
            self.assertEqual(second["input"]["sha256"], first["input"]["sha256"])
            self.assertEqual(require(self.runtime, "goal-revoke-input", "error", id=goal,
                                     grant_id=first_id)["code"], "conflict")
            self.assertEqual(require(self.runtime, "goal-input-status", "goal-input", id=goal), second)

    def test_preview_predicts_only_the_input_grant_that_was_armed(self):
        with serve(self.runtime, "--state", self.runtime / "state"):
            goal = create(self.runtime)
            rule = {"category": "input-grant", "reason": "invalid-state", "threshold": 2, "mode": "preview"}
            self.assertEqual(require(self.runtime, "reflex-arm", "error", id=goal, rule=rule)["code"],
                             "invalid-state")
            original = require(self.runtime, "goal-grant-input", "goal-input", id=goal, data_hex="aa")
            armed = require(self.runtime, "reflex-arm", "reflex-watch", id=goal, rule=rule)["watch"]
            for _ in range(2):
                require(self.runtime, "goal-grant-input", "error", id=goal, data_hex="bb")
            snapshot = require(self.runtime, "reflex-collect", "reflex-watch", id=goal,
                               generation=armed["generation"])["watch"]
            predicted = snapshot["prediction"]
            self.assertEqual(predicted, {"grant_id": original["input"]["grant_id"],
                                         "would_revoke": True, "would_drain_worker": False})
            self.assertEqual(require(self.runtime, "goal-input-status", "goal-input", id=goal), original)

            require(self.runtime, "reflex-arm", "reflex-watch", id=goal, rule=rule)
            require(self.runtime, "goal-revoke-input", "goal-input", id=goal)
            replacement = require(self.runtime, "goal-grant-input", "goal-input", id=goal, data_hex="aa")
            for _ in range(2):
                require(self.runtime, "goal-grant-input", "error", id=goal, data_hex="bb")
            stale = require(self.runtime, "reflex-status", "reflex-watch", id=goal)["watch"]
            self.assertEqual(stale["prediction"], predicted | {"would_revoke": False})
            self.assertEqual(require(self.runtime, "goal-input-status", "goal-input", id=goal), replacement)

    def test_denial_threshold_revokes_only_the_armed_grant(self):
        with serve(self.runtime, "--state", self.runtime / "state"):
            goal = create(self.runtime)
            rule = {"category": "input-grant", "reason": "invalid-state", "threshold": 2, "mode": "revoke-input"}
            original = require(self.runtime, "goal-grant-input", "goal-input", id=goal, data_hex="aa")
            require(self.runtime, "reflex-arm", "reflex-watch", id=goal, rule=rule)
            require(self.runtime, "goal-grant-input", "error", id=goal, data_hex="bb")
            self.assertEqual(require(self.runtime, "goal-input-status", "goal-input", id=goal), original)
            require(self.runtime, "goal-grant-input", "error", id=goal, data_hex="bb")
            fired = require(self.runtime, "reflex-status", "reflex-watch", id=goal)["watch"]
            self.assertEqual(fired["action"], "applied")
            receipt = require(self.runtime, "goal-input-status", "goal-input", id=goal)["input"]
            self.assertEqual(receipt, original["input"] | {"state": "revoked"})

    def test_a_pending_reflex_recovers_only_a_proven_grant_revocation(self):
        state = self.runtime / "state"
        with serve(self.runtime, "--state", state):
            goals = create(self.runtime), create(self.runtime)
            rule = {"category": "input-grant", "reason": "invalid-request", "threshold": 1, "mode": "revoke-input"}
            for goal in goals:
                require(self.runtime, "goal-grant-input", "goal-input", id=goal, data_hex="aa")
                require(self.runtime, "reflex-arm", "reflex-watch", id=goal, rule=rule)
                require(self.runtime, "goal-grant-input", "error", id=goal, data_hex="Z")
                self.assertEqual(require(self.runtime, "reflex-status", "reflex-watch", id=goal)["watch"]["action"],
                                 "applied")
        # Leave one intent before the revocation and one at the point where it is already recorded.
        with ledger_connection(state / "goals.sqlite3") as database:
            database.execute("UPDATE goal_reflexes SET watch=json_set(watch,'$.action','pending')")
            database.execute("UPDATE goals SET input=json_set(input,'$.state','issued') WHERE id=?", (goals[1],))
        with serve(self.runtime, "--state", state):
            for goal, action, input_state in zip(goals, ("applied", "expired"), ("revoked", "discarded"), strict=True):
                recovered = require(self.runtime, "reflex-status", "reflex-watch", id=goal)["watch"]
                self.assertEqual(recovered["action"], action)
                granted = require(self.runtime, "goal-input-status", "goal-input", id=goal)["input"]
                self.assertEqual(granted["state"], input_state)

    def test_reflex_coalesces_thirty_two_denials_into_one_snapshot(self):
        state = self.runtime / "state"
        with serve(self.runtime, "--state", state):
            goal = create(self.runtime)
            require(self.runtime, "goal-grant-input", "goal-input", id=goal, data_hex="aa")
            rule = {"category": "input-grant", "reason": "invalid-request", "threshold": 16, "mode": "revoke-input"}
            require(self.runtime, "reflex-arm", "reflex-watch", id=goal, rule=rule)
            for _ in range(15):
                require(self.runtime, "goal-grant-input", "error", id=goal, data_hex="Z")
            early = require(self.runtime, "reflex-metrics", "reflex-metrics", id=goal)["metrics"]
            self.assertEqual(early, {"generation": 1, "matching": 15, "coalesced": 15, "snapshots": 0, "applied_actions": 0})
            for _ in range(17):
                require(self.runtime, "goal-grant-input", "error", id=goal, data_hex="Z")
            final = require(self.runtime, "reflex-metrics", "reflex-metrics", id=goal)["metrics"]
            self.assertEqual(final, {"generation": 1, "matching": 32, "coalesced": 31, "snapshots": 1, "applied_actions": 1})
            require(self.runtime, "reflex-collect", "reflex-watch", id=goal, generation=1)
            require(self.runtime, "goal-grant-input", "error", id=goal, data_hex="Z")
        with serve(self.runtime, "--state", state):
            self.assertEqual(require(self.runtime, "reflex-metrics", "reflex-metrics", id=goal)["metrics"], final)

    def test_timed_reflex_expires_and_keeps_a_triggered_alert(self):
        state = self.runtime / "state"
        with serve(self.runtime, "--state", state):
            goal = create(self.runtime)
            grant = require(self.runtime, "goal-grant-input", "goal-input", id=goal, data_hex="aa")
            rule = {"category": "input-grant", "reason": "invalid-request", "threshold": 2,
                    "mode": "revoke-input", "timeout_ms": 30_000}
            result = run([DAEMON, "reflex", self.runtime, "arm", goal, "input-grant",
                          "invalid-request", "2", "--timeout-ms", "30000", "--mode", "revoke-input"],
                         capture_output=True, check=True)
            armed = json.loads(result.stdout)["result"]["watch"]
            self.assertEqual(armed["rule"], rule)
            self.assertNotIn("deadline", armed)
            require(self.runtime, "goal-grant-input", "error", id=goal, data_hex="Z")
            with ledger_connection(state / "goals.sqlite3") as database:
                deadline, = database.execute("SELECT deadline FROM goal_reflexes").fetchone()
                retried = require(self.runtime, "reflex-arm", "reflex-watch", id=goal, rule=rule)["watch"]
                self.assertEqual(retried["generation"], armed["generation"])
                self.assertEqual(database.execute("SELECT deadline FROM goal_reflexes").fetchone(), (deadline,))
                database.execute("UPDATE goal_reflexes SET deadline=json_set(deadline,'$.expires_ms',0)")
            require(self.runtime, "goal-grant-input", "error", id=goal, data_hex="Z")
            expired = require(self.runtime, "reflex-status", "reflex-watch", id=goal)["watch"]
            self.assertEqual((expired["state"], expired["matches"]), ("expired", 1))
            self.assertNotIn("trigger", expired)
            self.assertEqual(require(self.runtime, "goal-input-status", "goal-input", id=goal), grant)
            metrics = require(self.runtime, "reflex-metrics", "reflex-metrics", id=goal)["metrics"]
            self.assertEqual((metrics["matching"], metrics["applied_actions"]), (1, 0))

            armed = require(self.runtime, "reflex-arm", "reflex-watch", id=goal, rule=rule)["watch"]
            self.assertEqual(armed["generation"], expired["generation"] + 1)
            for _ in range(2):
                require(self.runtime, "goal-grant-input", "error", id=goal, data_hex="Z")
            fired = require(self.runtime, "reflex-status", "reflex-watch", id=goal)["watch"]
            self.assertEqual(fired["action"], "applied")
            with ledger_connection(state / "goals.sqlite3") as database:
                database.execute("UPDATE goal_reflexes SET deadline=json_set(deadline,'$.expires_ms',0)")
            require(self.runtime, "goal-grant-input", "error", id=goal, data_hex="Z")
            metrics = require(self.runtime, "reflex-metrics", "reflex-metrics", id=goal)["metrics"]
            self.assertEqual((metrics["matching"], metrics["applied_actions"]), (2, 1))
            collected = require(self.runtime, "reflex-collect", "reflex-watch", id=goal,
                                generation=armed["generation"])["watch"]
            self.assertEqual(collected["trigger"], fired["trigger"])

    def test_timed_reflex_uses_a_boot_relative_deadline(self):
        state = self.runtime / "state"
        rule = {"category": "input-grant", "reason": "invalid-request", "threshold": 1,
                "timeout_ms": 60_000}
        with serve(self.runtime, "--state", state):
            live, old_boot, short = create(self.runtime), create(self.runtime), create(self.runtime)
            for goal in (live, old_boot):
                require(self.runtime, "reflex-arm", "reflex-watch", id=goal, rule=rule)
            self.assertEqual(require(self.runtime, "reflex-arm", "error", id=short,
                                     rule=rule | {"timeout_ms": 0})["code"], "invalid-request")
            require(self.runtime, "reflex-arm", "reflex-watch", id=short, rule=rule | {"timeout_ms": 1})
            sleep(0.02)
            elapsed = require(self.runtime, "reflex-status", "reflex-watch", id=short)["watch"]
            self.assertEqual(elapsed["state"], "expired")
        with ledger_connection(state / "goals.sqlite3") as database:
            database.execute("UPDATE goal_reflexes SET deadline=json_set(deadline,'$.boot','earlier-boot') "
                             "WHERE goal_id=?", (old_boot,))
        with serve(self.runtime, "--state", state):
            require(self.runtime, "goal-grant-input", "error", id=old_boot, data_hex="Z")
            require(self.runtime, "goal-grant-input", "error", id=live, data_hex="Z")
            for goal, status in ((live, "triggered"), (old_boot, "expired"), (short, "expired")):
                self.assertEqual(require(self.runtime, "reflex-status", "reflex-watch",
                                         id=goal)["watch"]["state"], status)

    def test_paused_goal_keeps_its_generation_and_reserved_model_budget(self):
        state = self.runtime / "state"
        agents = self.runtime / "agents.json"
        agents.write_text(json.dumps({"version": 1, "agents": [{
            "name": "greeting", "workflow": "find-greeting@2", "model_tokens": 64,
            "provider": {"kind": "mock", "action": "search", "prompt_tokens": 8, "generation_tokens": 4},
        }]}))
        args = "--state", state, "--agents", agents
        reservation = "4" * 32
        with serve(self.runtime, *args):
            definition, = require(self.runtime, "definitions", "definitions")["agents"]
            goal = create(self.runtime, definition=definition["pin"])
            require(self.runtime, "model-reserve", "model-operation", id=goal,
                    request_id=reservation, tokens=50)
            rule = {"category": "input-grant", "reason": "invalid-request", "threshold": 2}
            require(self.runtime, "reflex-arm", "reflex-watch", id=goal, rule=rule)
            paused = require(self.runtime, "goal-pause", "goal", id=goal)
            self.assertEqual((paused["goal"]["state"], paused["goal"]["checkpoint_generation"]), ("paused", 1))
            self.assertEqual(require(self.runtime, "goal-pause", "goal", id=goal), paused)
            self.assertEqual(require(self.runtime, "goal-start", "error", id=goal)["code"], "invalid-state")
        with serve(self.runtime, *args):
            self.assertEqual(require(self.runtime, "goal-status", "goal", id=goal), paused)
            watch = require(self.runtime, "reflex-status", "reflex-watch", id=goal)["watch"]
            self.assertEqual(watch["state"], "disarmed")
            effect = require(self.runtime, "model-status", "model-operation", id=goal, request_id=reservation)
            self.assertEqual(effect["operation"]["state"], "reserved")
            self.assertEqual(require(self.runtime, "model-dispatch", "error", id=goal,
                                     request_id=reservation)["code"], "invalid-state")
            self.assertEqual(require(self.runtime, "goal-resume", "error", id=goal, generation=2)["code"], "conflict")
            self.assertEqual(require(self.runtime, "model-cancel", "error", id=goal,
                                     request_id=reservation)["code"], "invalid-state")
            self.assertEqual(require(self.runtime, "model-status", "model-operation", id=goal,
                                     request_id=reservation), effect)
            ready = require(self.runtime, "goal-resume", "goal", id=goal, generation=1)
            self.assertEqual(ready["goal"]["state"], "ready")
            self.assertEqual(require(self.runtime, "goal-resume", "goal", id=goal, generation=1), ready)
            settled = require(self.runtime, "model-dispatch", "model-operation", id=goal, request_id=reservation)
            self.assertEqual(settled["operation"]["charged_tokens"], 12)
            next_pause = require(self.runtime, "goal-pause", "goal", id=goal)
            self.assertEqual(next_pause["goal"]["checkpoint_generation"], 2)
            self.assertEqual(require(self.runtime, "goal-resume", "error", id=goal, generation=1)["code"], "conflict")

    def test_resume_rejects_a_changed_definition(self):
        state = self.runtime / "state"
        agents = self.runtime / "agents.json"
        base = {"name": "greeting", "workflow": "find-greeting@2", "model_tokens": 64}
        agents.write_text(json.dumps({"version": 1, "agents": [base]}))
        with serve(self.runtime, "--state", state, "--agents", agents):
            definition, = require(self.runtime, "definitions", "definitions")["agents"]
            goal = create(self.runtime, definition=definition["pin"])
            require(self.runtime, "goal-pause", "goal", id=goal)
        agents.write_text(json.dumps({"version": 1, "agents": [base | {"model_tokens": 65}]}))
        with serve(self.runtime, "--state", state, "--agents", agents):
            denied = require(self.runtime, "goal-resume", "error", id=goal, generation=1)
            self.assertEqual(denied["code"], "unavailable")
            self.assertEqual(require(self.runtime, "goal-status", "goal", id=goal)["goal"]["state"], "paused")

    def test_checkpoint_retains_the_exact_reserved_work_and_goal_identity(self):
        state = self.runtime / "state"
        agents = self.runtime / "agents.json"
        agents.write_text(json.dumps({"version": 1, "agents": [{
            "name": "greeting", "workflow": "find-greeting@2", "model_tokens": 64,
            "provider": {"kind": "mock", "action": "search", "prompt_tokens": 8, "generation_tokens": 4},
        }]}))
        args = "--state", state, "--agents", agents
        reservation = "4" * 32
        with serve(self.runtime, *args):
            definition, = require(self.runtime, "definitions", "definitions")["agents"]
            goal = create(self.runtime, definition=definition["pin"])
            expected = require(self.runtime, "model-reserve", "model-operation", id=goal,
                               request_id=reservation, tokens=50)["operation"]
            grant = require(self.runtime, "goal-grant-input", "goal-input", id=goal, data_hex="aacc")["input"]
            paused = require(self.runtime, "goal-pause", "goal", id=goal)["goal"]
            snapshot = require(self.runtime, "checkpoint-inspect", "checkpoint", id=goal)["checkpoint"]
            self.assertEqual(len(snapshot["sha256"]), 64)
            manifest = snapshot["manifest"]
            self.assertEqual(manifest["version"], 1)
            self.assertEqual(manifest["goal"], paused)
            self.assertEqual(manifest["model_operations"], [expected])
            self.assertEqual(manifest["input"], grant)
            self.assertNotIn("data_hex", manifest["input"])
        with serve(self.runtime, *args):
            self.assertEqual(require(self.runtime, "checkpoint-inspect", "checkpoint", id=goal)["checkpoint"],
                             snapshot)
            self.assertEqual(require(self.runtime, "goal-input-status", "goal-input", id=goal)["input"]["state"],
                             "discarded")
            self.assertEqual(require(self.runtime, "goal-resume", "error", id=goal,
                                     generation=1, checkpoint_sha256="0"*64)["code"], "conflict")
        with ledger_connection(state / "goals.sqlite3") as database:
            database.execute("UPDATE model_operations SET reserved_tokens=49 WHERE goal_id=?", (goal,))
        with serve(self.runtime, *args):
            denied = require(self.runtime, "goal-resume", "error", id=goal,
                             generation=1, checkpoint_sha256=snapshot["sha256"])
            self.assertEqual(denied["code"], "conflict")
            self.assertEqual(require(self.runtime, "goal-status", "goal", id=goal)["goal"]["state"], "paused")
        with ledger_connection(state / "goals.sqlite3") as database:
            database.execute("UPDATE model_operations SET reserved_tokens=50 WHERE goal_id=?", (goal,))
        with serve(self.runtime, *args):
            resumed = require(self.runtime, "goal-resume", "goal", id=goal,
                              generation=1, checkpoint_sha256=snapshot["sha256"])
            self.assertEqual(resumed["goal"]["state"], "ready")

    def test_offline_egress_survives_hosted_checkpoint_claim(self):
        state = self.runtime / "state"
        args = ("--state", state)
        with serve(self.runtime, *args):
            goal = create(self.runtime, egress="offline")
            require(self.runtime, "goal-pause", "goal", id=goal)
            checkpoint = require(self.runtime, "checkpoint-inspect", "checkpoint", id=goal)["checkpoint"]
            self.assertEqual(checkpoint["manifest"]["goal"]["egress"], "offline")
            pin = checkpoint["sha256"]
            claimed = require(self.runtime, "checkpoint-claim", "checkpoint", id=goal,
                              generation=1, checkpoint_sha256=pin)["checkpoint"]["claim"]["id"]
        with serve(self.runtime, *args):
            resumed = require(self.runtime, "goal-resume", "goal", id=goal, generation=1,
                              checkpoint_sha256=pin, claim_id=claimed)["goal"]
            self.assertEqual((resumed["state"], resumed["egress"]), ("ready", "offline"))
            blocked = require(self.runtime, "model-reserve", "error", id=goal, request_id="1"*32, tokens=1)
            self.assertEqual(blocked["code"], "forbidden")

    def test_owner_model_ceiling_survives_backup_and_checkpoint_claim(self):
        state = self.runtime / "state"
        restored = self.runtime / "restored"
        agents = self.runtime / "agents.json"
        agents.write_text(json.dumps({"version": 1, "agents": [{
            "name": "greeting", "workflow": "find-greeting@2", "model_tokens": 64,
            "provider": {"kind": "mock", "action": "search", "prompt_tokens": 8, "generation_tokens": 4},
        }]}))
        reserved, extra = "1" * 32, "2" * 32
        with serve(self.runtime, "--state", state, "--agents", agents):
            definition, = require(self.runtime, "definitions", "definitions")["agents"]
            pin = definition["pin"]
            created = run([DAEMON, "goal", self.runtime, "create", "Capped model",
                           "--definition", pin["name"], "--definition-sha256", pin["sha256"], "--model-tokens", "20"],
                          capture_output=True, check=True, timeout=3)
            goal = json.loads(created.stdout)["result"]["goal"]
            self.assertEqual(goal["model_token_ceiling"], 20)
            for value, expected in ((None, 64), (0, 0), (72, 64)):
                fields = {} if value is None else {"model_tokens": value}
                other = create(self.runtime, definition=pin, **fields)
                budget = require(self.runtime, "model-budget", "model-budget", id=other)["budget"]
                self.assertEqual(budget["limit_tokens"], expected)
                if value == 0:
                    refused = require(self.runtime, "model-reserve", "error", id=other, request_id=reserved, tokens=1)
                    self.assertEqual(refused["code"], "limit")
            goal_id = goal["id"]
            require(self.runtime, "model-reserve", "model-operation", id=goal_id, request_id=reserved, tokens=15)
            require(self.runtime, "goal-pause", "goal", id=goal_id)
            checkpoint = require(self.runtime, "checkpoint-inspect", "checkpoint", id=goal_id)["checkpoint"]
            self.assertEqual(checkpoint["manifest"]["goal"]["model_token_ceiling"], 20)
            recovery = {"id": goal_id, "generation": 1, "checkpoint_sha256": checkpoint["sha256"]}
            claim = require(self.runtime, "checkpoint-claim", "checkpoint", **recovery)["checkpoint"]["claim"]["id"]
        backup_and_restore(self.runtime, state, restored)
        with serve(self.runtime, "--state", restored, "--agents", agents):
            resumed = require(self.runtime, "goal-resume", "goal", **recovery, claim_id=claim)["goal"]
            self.assertEqual((resumed["state"], resumed["model_token_ceiling"]), ("ready", 20))
            denied = require(self.runtime, "model-reserve", "error", id=goal_id, request_id=extra, tokens=6)
            self.assertEqual(denied["code"], "limit")
            completed = require(self.runtime, "model-dispatch", "model-operation", id=goal_id, request_id=reserved)["operation"]
            self.assertEqual((completed["state"], completed["charged_tokens"]), ("completed", 12))
            require(self.runtime, "model-reserve", "model-operation", id=goal_id, request_id=extra, tokens=8)
            budget = require(self.runtime, "model-budget", "model-budget", id=goal_id)["budget"]
            self.assertEqual((budget["charged_tokens"], budget["held_tokens"], budget["available_tokens"]), (12, 8, 0))
            require(self.runtime, "goal-close", "goal", id=goal_id)
            audit = require(self.runtime, "goal-audit", "goal-audit", id=goal_id)["packet"]["record"]
            self.assertEqual(audit["goal"]["model_token_ceiling"], 20)

    def test_owner_inference_request_ceiling_settles_separately_from_tokens(self):
        state = self.runtime / "state"
        agents = self.runtime / "agents.json"
        agents.write_text(json.dumps({"version": 1, "agents": [{
            "name": "greeting", "workflow": "find-greeting@2", "model_tokens": 64,
            "provider": {"kind": "mock", "action": "search", "prompt_tokens": 8, "generation_tokens": 4},
        }]}))
        args = "--state", state, "--agents", agents
        cancelled, accepted, extra = (str(index) * 32 for index in range(1, 4))
        with serve(self.runtime, *args):
            definition, = require(self.runtime, "definitions", "definitions")["agents"]
            pin = definition["pin"]
            zero = create(self.runtime, definition=pin, inference_requests=0)
            refused = require(self.runtime, "model-reserve", "error", id=zero, request_id=cancelled, tokens=12)
            self.assertEqual(refused["code"], "limit")
            created = run([DAEMON, "goal", self.runtime, "create", "One inference request", "--definition", pin["name"],
                           "--definition-sha256", pin["sha256"], "--inference-requests", "1"],
                          capture_output=True, check=True, timeout=3)
            goal = json.loads(created.stdout)["result"]["goal"]
            self.assertEqual(goal["inference_request_ceiling"], 1)
            goal_id = goal["id"]
            require(self.runtime, "model-reserve", "model-operation", id=goal_id, request_id=cancelled, tokens=12)
            require(self.runtime, "model-cancel", "model-operation", id=goal_id, request_id=cancelled)
            released = require(self.runtime, "model-budget", "model-budget", id=goal_id)["budget"]
            self.assertEqual(released["requests"], {"limit": 1, "charged": 0, "held": 0, "available": 1})
            require(self.runtime, "model-reserve", "model-operation", id=goal_id, request_id=accepted, tokens=12)
            require(self.runtime, "goal-pause", "goal", id=goal_id)
            checkpoint = require(self.runtime, "checkpoint-inspect", "checkpoint", id=goal_id)["checkpoint"]
            self.assertEqual(checkpoint["manifest"]["goal"]["inference_request_ceiling"], 1)
            recovery = {"id": goal_id, "generation": 1, "checkpoint_sha256": checkpoint["sha256"]}
            claim = require(self.runtime, "checkpoint-claim", "checkpoint", **recovery)["checkpoint"]["claim"]["id"]
        restored = self.runtime / "restored"
        backup_and_restore(self.runtime, state, restored)
        with serve(self.runtime, "--state", restored, "--agents", agents):
            resumed = require(self.runtime, "goal-resume", "goal", **recovery, claim_id=claim)["goal"]
            self.assertEqual(resumed["inference_request_ceiling"], 1)
            held = require(self.runtime, "model-budget", "model-budget", id=goal_id)["budget"]
            self.assertEqual(held["requests"], {"limit": 1, "charged": 0, "held": 1, "available": 0})
            reserve = {"id": goal_id, "request_id": extra, "tokens": 12}
            self.assertEqual(require(self.runtime, "model-reserve", "error", **reserve)["code"], "limit")
            completed = require(self.runtime, "model-dispatch", "model-operation", id=goal_id, request_id=accepted)
            self.assertEqual(completed["operation"]["charged_tokens"], 12)
            self.assertEqual(require(self.runtime, "model-dispatch", "model-operation", id=goal_id, request_id=accepted), completed)
            settled = require(self.runtime, "model-budget", "model-budget", id=goal_id)["budget"]
            self.assertEqual(settled["available_tokens"], 52)
            self.assertEqual(settled["requests"], {"limit": 1, "charged": 1, "held": 0, "available": 0})
            self.assertEqual(require(self.runtime, "model-reserve", "error", **reserve)["code"], "limit")

    def test_resume_consumes_the_exact_checkpoint_claim_across_restart(self):
        state = self.runtime / "state"
        with serve(self.runtime, "--state", state):
            goal = create(self.runtime)
            require(self.runtime, "goal-pause", "goal", id=goal)
            snapshot = require(self.runtime, "checkpoint-inspect", "checkpoint", id=goal)["checkpoint"]
            digest = snapshot["sha256"]
            self.assertEqual(require(self.runtime, "checkpoint-claim", "error", id=goal,
                                     generation=2, checkpoint_sha256=digest)["code"], "conflict")
            claimed = require(self.runtime, "checkpoint-claim", "checkpoint", id=goal,
                              generation=1, checkpoint_sha256=digest)
            self.assertEqual(claimed["checkpoint"]["claim"]["state"], "claimed")
            self.assertEqual(require(self.runtime, "checkpoint-claim", "checkpoint", id=goal,
                                     generation=1, checkpoint_sha256=digest), claimed)
            claim = claimed["checkpoint"]["claim"]["id"]
        with serve(self.runtime, "--state", state):
            for proof in ({}, {"checkpoint_sha256": digest, "claim_id": "0"*32}):
                self.assertEqual(require(self.runtime, "goal-resume", "error", id=goal,
                                         generation=1, **proof)["code"], "forbidden")
            resumed = require(self.runtime, "goal-resume", "goal", id=goal, generation=1,
                              checkpoint_sha256=digest, claim_id=claim)
            self.assertEqual(resumed["goal"]["state"], "ready")
        with serve(self.runtime, "--state", state):
            finished = require(self.runtime, "checkpoint-inspect", "checkpoint", id=goal)["checkpoint"]
            self.assertEqual(finished, snapshot | {"claim": {"id": claim, "state": "consumed"}})
            self.assertEqual(require(self.runtime, "goal-resume", "goal", id=goal, generation=1,
                                     checkpoint_sha256=digest, claim_id=claim), resumed)

    def test_released_or_closed_claim_cannot_resume_a_paused_goal(self):
        state = self.runtime / "state"
        with serve(self.runtime, "--state", state):
            goal = create(self.runtime)
            require(self.runtime, "goal-pause", "goal", id=goal)
            digest = require(self.runtime, "checkpoint-inspect", "checkpoint", id=goal)["checkpoint"]["sha256"]
            first = require(self.runtime, "checkpoint-claim", "checkpoint", id=goal,
                            generation=1, checkpoint_sha256=digest)["checkpoint"]["claim"]["id"]
            receipt = require(self.runtime, "checkpoint-release", "checkpoint", id=goal, generation=1, claim_id=first)
            self.assertEqual(receipt["checkpoint"]["claim"], {"id": first, "state": "released"})
            self.assertEqual(require(self.runtime, "checkpoint-release", "checkpoint", id=goal,
                                     generation=1, claim_id=first), receipt)
            second = require(self.runtime, "checkpoint-claim", "checkpoint", id=goal,
                             generation=1, checkpoint_sha256=digest)["checkpoint"]["claim"]["id"]
            self.assertNotEqual(first, second)
            self.assertEqual(require(self.runtime, "goal-resume", "error", id=goal, generation=1,
                                     checkpoint_sha256=digest, claim_id=first)["code"], "forbidden")
            require(self.runtime, "goal-close", "goal", id=goal)
        with serve(self.runtime, "--state", state):
            current = require(self.runtime, "checkpoint-inspect", "checkpoint", id=goal)["checkpoint"]
            self.assertEqual(current["claim"], {"id": second, "state": "cancelled"})
            denied = require(self.runtime, "goal-resume", "error", id=goal, generation=1,
                             checkpoint_sha256=digest, claim_id=second)
            self.assertIn(denied["code"], ("forbidden", "invalid-state"))

    def test_closed_goal_audit_binds_receipts_without_an_active_daemon_scope(self):
        state = self.runtime / "state"
        with serve(self.runtime, "--state", state):
            goal = create(self.runtime)
            self.assertEqual(require(self.runtime, "goal-audit", "error", id=goal)["code"], "invalid-state")
            require(self.runtime, "goal-grant-input", "goal-input", id=goal, data_hex=b"private memo".hex())
            require(self.runtime, "goal-grant-input", "error", id=goal, data_hex="Z")
            require(self.runtime, "goal-pause", "goal", id=goal)
            checkpoint = require(self.runtime, "checkpoint-inspect", "checkpoint", id=goal)["checkpoint"]
            claimed = require(self.runtime, "checkpoint-claim", "checkpoint", id=goal,
                              generation=1, checkpoint_sha256=checkpoint["sha256"])["checkpoint"]
            final = require(self.runtime, "goal-close", "goal", id=goal)["goal"]
            audit = require(self.runtime, "goal-audit", "goal-audit", id=goal)["packet"]
            body = audit["record"]
            self.assertEqual(body["goal"], final)
            self.assertEqual(body["events"]["last_sequence"], 1)
            self.assertEqual(body["checkpoint"], {"sha256": checkpoint["sha256"], "generation": 1, "claim": "cancelled"})
            serialized = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode()
            self.assertEqual(audit["sha256"], sha256(b"clavenar-hosted-audit-v1\0" + serialized).hexdigest())
            self.assertNotIn(b"private memo", serialized)
            self.assertNotIn(claimed["claim"]["id"].encode(), serialized)
        with serve(self.runtime, "--state", state):
            self.assertEqual(require(self.runtime, "goal-audit", "goal-audit", id=goal)["packet"], audit)
            response = run([DAEMON, "goal", self.runtime, "audit", goal], capture_output=True, check=True, timeout=3)
        path = self.runtime / "audit.json"
        path.write_bytes(response.stdout)
        verified = run([DAEMON, "verify-audit", path, "--sha256", audit["sha256"]],
                       capture_output=True, check=True, timeout=3)
        self.assertEqual(json.loads(verified.stdout)["goal"], goal)
        tampered = json.loads(path.read_bytes())
        tampered["result"]["packet"]["record"]["goal"]["name"] = "Changed goal"
        path.write_text(json.dumps(tampered))
        refused = run([DAEMON, "verify-audit", path], capture_output=True, timeout=3)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"failed verification", refused.stderr)

    def test_versioned_service_configuration_controls_publication_scope(self):
        state = self.runtime / "state"
        config = self.runtime / "service.json"
        config.write_text(json.dumps({"version": 1, "publish_dir": str(self.runtime / "published")}))
        with serve(self.runtime, "--state", state, "--config", config):
            features = require(self.runtime, "features", "features")
            self.assertTrue(features["publication"] and features["persistent_goals"])
        config.write_text('{"version":1,"sandbox":"relative/profile.json"}')
        refused = run([DAEMON, "serve", self.runtime, "--config", config], capture_output=True, timeout=3)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"absolute paths", refused.stderr)

    def test_offline_backup_requires_the_store_lock_and_keeps_private_bytes(self):
        state = self.runtime / "state"
        snapshot = self.runtime / "backup"
        with serve(self.runtime, "--state", state):
            goal = create(self.runtime)
            require(self.runtime, "goal-close", "goal", id=goal)
            denied = run([DAEMON, "backup", state, snapshot], capture_output=True, timeout=3)
            self.assertNotEqual(denied.returncode, 0)
            self.assertIn(b"already in use", denied.stderr)
        saved = run([DAEMON, "backup", state, snapshot], capture_output=True, timeout=3, check=True)
        data = (snapshot / "goals.sqlite3").read_bytes()
        record = json.loads(saved.stdout)
        self.assertEqual(data, (state / "goals.sqlite3").read_bytes())
        self.assertEqual(sha256(data).hexdigest(), record["backup"]["database_sha256"])
        self.assertEqual(snapshot.stat().st_mode & 0o077, 0)
        self.assertEqual((snapshot / "goals.sqlite3").stat().st_mode & 0o077, 0)

    def test_verify_backup_requires_the_exact_manifest_and_database(self):
        state = self.runtime / "state"
        snapshot = self.runtime / "backup"
        with serve(self.runtime, "--state", state):
            create(self.runtime)
        command = run([DAEMON, "backup", state, snapshot], capture_output=True, timeout=3, check=True)
        receipt = json.loads(command.stdout)
        saved = snapshot / "goals.sqlite3"
        verify = [DAEMON, "verify-backup", snapshot, "--sha256", receipt["manifest_sha256"]]
        self.assertEqual(json.loads(run(verify, capture_output=True, check=True, timeout=3).stdout), receipt)
        with saved.open("ab") as output:
            output.write(b"alteration")
        rejected = run(verify, capture_output=True, timeout=3)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn(b"differs from its manifest", rejected.stderr)
        rejected = run(verify[:-1] + ["0" * 64], capture_output=True, timeout=3)
        self.assertIn(b"manifest SHA-256 differs", rejected.stderr)

    def test_restore_copies_the_pinned_ledger_into_a_new_state_directory(self):
        state = self.runtime / "state"
        restored = self.runtime / "restored"
        snapshot = self.runtime / "backup"
        with serve(self.runtime, "--state", state):
            goal = create(self.runtime)
            require(self.runtime, "goal-close", "goal", id=goal)
            original = require(self.runtime, "goal-audit", "goal-audit", id=goal)
        saved = run([DAEMON, "backup", state, snapshot], capture_output=True, check=True, timeout=3)
        receipt = json.loads(saved.stdout)
        args = [DAEMON, "restore", snapshot, restored, "--sha256", receipt["manifest_sha256"]]
        result = run(args, capture_output=True, check=True, timeout=3)
        self.assertEqual(json.loads(result.stdout), receipt)
        with serve(self.runtime, "--state", restored):
            self.assertEqual(require(self.runtime, "goal-audit", "goal-audit", id=goal), original)
        refused = run(args, capture_output=True, timeout=3)
        self.assertNotEqual(refused.returncode, 0)

    def test_competing_backups_publish_one_complete_snapshot(self):
        state = self.runtime / "state"
        snapshot = self.runtime / "backup"
        with serve(self.runtime, "--state", state):
            create(self.runtime)
        command = [DAEMON, "backup", state, snapshot]
        with Popen(command, stdout=PIPE, stderr=PIPE) as first, Popen(command, stdout=PIPE, stderr=PIPE) as second:
            results = [(process, process.communicate(timeout=4)) for process in (first, second)]
        self.assertEqual(sorted(process.returncode for process, _ in results), [0, 1])
        receipt, = [json.loads(streams[0]) for process, streams in results if process.returncode == 0]
        verified = run([DAEMON, "verify-backup", snapshot, "--sha256", receipt["manifest_sha256"]],
                       capture_output=True, check=True, timeout=3)
        self.assertEqual(json.loads(verified.stdout), receipt)
        self.assertEqual(list(self.runtime.glob(".clavenar-snapshot-*")), [])

    def test_backup_rejects_an_orphaned_ledger_row(self):
        state = self.runtime / "state"
        snapshot = self.runtime / "backup"
        with serve(self.runtime, "--state", state):
            goal = create(self.runtime)
            require(self.runtime, "goal-pause", "goal", id=goal)
        with ledger_connection(state / "goals.sqlite3") as database:
            database.execute("PRAGMA foreign_keys=OFF")
            database.execute("DELETE FROM goals WHERE id=?", (goal,))
        rejected = run([DAEMON, "backup", state, snapshot], capture_output=True, timeout=3)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn(b"orphaned records", rejected.stderr)
        self.assertFalse(snapshot.exists())

    def test_worker_slots_require_delegated_limits_and_are_bounded(self):
        config = self.runtime / "service.json"
        for value, expected in ((2, b"require delegated worker limits"), (5, b"between 1 and 4")):
            config.write_text(json.dumps({"version": 1, "worker_slots": value}))
            rejected = run([DAEMON, "serve", self.runtime, "--config", config], capture_output=True, timeout=3)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn(expected, rejected.stderr)

    def test_request_schema_and_frame_limit(self):
        with serve(self.runtime):
            response = require(self.runtime, "goal-create", "error", name="Forged owner", owner=0)
            self.assertEqual(response["code"], "invalid-request")
            self.assertEqual(call(self.runtime, "features", version=2)["code"], "unsupported-version")
            self.assertEqual(call(self.runtime, "future-operation", version=2)["code"], "unsupported-version")
            self.assertEqual(call(self.runtime, "future-operation")["code"], "invalid-request")
            oversized = send(self.runtime, b" " * (16 * 1024) + b"\n")
            self.assertEqual(oversized["result"]["code"], "invalid-request")
            self.assertEqual(require(self.runtime, "goal-list", "goal-list")["goals"], [])

    def test_partial_control_peer_does_not_hold_other_clients(self):
        with serve(self.runtime), connect(self.runtime) as held:
            held.sendall(b'{"version"')
            before = monotonic()
            require(self.runtime, "features", "features")
            self.assertLess(monotonic() - before, 1.5)

    def test_second_listener_cannot_replace_the_socket(self):
        state = self.runtime / "unused-state"
        with serve(self.runtime):
            other = run([DAEMON, "serve", self.runtime, "--state", state], capture_output=True, timeout=3)
            self.assertNotEqual(other.returncode, 0)
            self.assertIn(b"already in use", other.stderr)
            self.assertFalse(state.exists())
            require(self.runtime, "features", "features")
        self.assertFalse((self.runtime / "clavenard.sock").exists())

    def test_socket_is_recovered_after_daemon_loss(self):
        runtime = self.runtime / ("workspace-" * 14)
        with serve(runtime) as process:
            process.kill()
            process.wait(timeout=3)
        path = runtime / "clavenard.sock"
        self.assertTrue(path.is_socket())
        with serve(runtime):
            run([DAEMON, "features", runtime], check=True, capture_output=True, timeout=3)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertFalse(path.exists())


class OllamaFixture:
    def __init__(self):
        self.called = Event()
        self.release = Event()
        self.chat_calls = []
        self.cloud_disabled = True

    @contextmanager
    def serve(self):
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, _format, *args):
                pass

            def reply(self, body):
                encoded = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                try:
                    self.wfile.write(encoded)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def do_GET(self):
                if self.path != "/api/status":
                    self.send_error(404)
                    return
                self.reply({"cloud": {"disabled": fixture.cloud_disabled}})

            def do_POST(self):
                if self.path != "/api/chat":
                    self.send_error(404)
                    return
                size = int(self.headers["Content-Length"])
                if size > 4096:
                    self.send_error(413)
                    return
                fixture.chat_calls.append(json.loads(self.rfile.read(size)))
                fixture.called.set()
                fixture.release.wait(timeout=6)
                self.reply({"done": True, "done_reason": "stop", "prompt_eval_count": 8, "eval_count": 4,
                            "message": {"content": '{"action":"search"}'}})

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            runner = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
            runner.start()
            try:
                yield server.server_port
            finally:
                self.release.set()
                server.shutdown()
                runner.join(timeout=3)


def ollama_arguments(runtime, port, broker=ROOT / "hosted/broker_effect.py", *, tokens=2080):
    agents = runtime / "agents.json"
    agents.write_text(json.dumps({"version": 1, "agents": [{
        "name": "greeting", "workflow": "find-greeting@2", "model_tokens": tokens,
        "provider": {"kind": "ollama-local", "model": "approved-local", "port": port},
    }]}))
    return "--state", runtime / "state", "--agents", agents, "--broker", broker


def begin_ollama(runtime, request_id, **goal_fields):
    definition, = require(runtime, "definitions", "definitions")["agents"]
    goal = create(runtime, definition=definition["pin"], **goal_fields)
    dispatch_ollama(runtime, goal, request_id)
    return goal


def dispatch_ollama(runtime, goal, request_id):
    require(runtime, "model-reserve", "model-operation", id=goal, request_id=request_id, tokens=2080)
    started = require(runtime, "model-dispatch", "model-operation", id=goal, request_id=request_id)
    assert started["operation"]["state"] == "dispatched", started


def verify_model_outcome_retry(runtime, arguments, fixture, request_id, *, daemon, restart_before_commit=False,
                               owner_ceilings=False):
    restart_before_commit = restart_before_commit or owner_ceilings
    state = runtime / "state" / "goals.sqlite3"

    def finish(goal):
        with ledger_connection(state) as database:
            database.execute("DROP TRIGGER hold_model_outcome")
        deadline = monotonic() + 4
        while True:
            with ledger_connection(state) as database:
                status, charged = database.execute(
                    "SELECT state,charged_tokens FROM model_operations WHERE goal_id=?", (goal,)
                ).fetchone()
            if status == "completed":
                break
            assert monotonic() < deadline, "the daemon did not retry the provider commit while idle"
            sleep(0.02)
        assert charged == 12, charged
        return charged

    with serve(runtime, *arguments, daemon=daemon) as process:
        if owner_ceilings:
            definition, = require(runtime, "definitions", "definitions")["agents"]
            assert definition["model_tokens"] > 2080
            goal = create(runtime, definition=definition["pin"], model_tokens=2080, inference_requests=1)
            alternate = {"id": goal, "request_id": "3" * 32}
            refused = require(runtime, "model-reserve", "error", tokens=2081, **alternate)
            assert refused["code"] == "limit" and not fixture.chat_calls, refused
            dispatch_ollama(runtime, goal, request_id)
        else:
            goal = begin_ollama(runtime, request_id)
        assert fixture.called.wait(timeout=4), "the provider did not receive the call"
        with ledger_connection(state) as database:
            database.execute("""
                CREATE TRIGGER hold_model_outcome BEFORE UPDATE ON model_operations
                WHEN NEW.state = 'completed'
                BEGIN SELECT RAISE(ABORT, 'fixture holds model outcome'); END
            """)
        fixture.release.set()
        readable, _, _ = select([process.stderr], [], [], 4)
        assert readable, "the provider did not reach its outcome commit"
        assert b"fixture holds model outcome" in process.stderr.readline()
        held = require(runtime, "model-status", "model-operation", id=goal, request_id=request_id)["operation"]
        assert held["state"] == "dispatched" and "result" not in held, held
        if restart_before_commit:
            with ledger_connection(state) as database:
                pending, = database.execute(
                    "SELECT pending_result FROM model_operations WHERE goal_id=?", (goal,)
                ).fetchone()
            assert json.loads(pending) == {"action": "search", "prompt_tokens": 8, "generation_tokens": 4}
        else:
            charged = finish(goal)
        process.kill()
        process.wait(timeout=3)
    with serve(runtime, *arguments, daemon=daemon):
        if restart_before_commit:
            recovered = require(runtime, "model-status", "model-operation", id=goal, request_id=request_id)
            assert recovered["operation"] == held, recovered
            if owner_ceilings:
                held_budget = require(runtime, "model-budget", "model-budget", id=goal)["budget"]
                assert held_budget["limit_tokens"] == held_budget["held_tokens"] == 2080, held_budget
                assert held_budget["requests"] == {"limit": 1, "charged": 0, "held": 1, "available": 0}, held_budget
            charged = finish(goal)
        result = require(runtime, "model-dispatch", "model-operation", id=goal, request_id=request_id)["operation"]
        assert (result["state"], result["charged_tokens"]) == ("completed", charged), result
        assert result["result"] == {"action": "search", "prompt_tokens": 8, "generation_tokens": 4}, result
        if owner_ceilings:
            budget = require(runtime, "model-budget", "model-budget", id=goal)["budget"]
            assert budget["limit_tokens"] == 2080 and budget["available_tokens"] == 2068, budget
            assert budget["requests"] == {"limit": 1, "charged": 1, "held": 0, "available": 0}, budget
            refused = require(runtime, "model-reserve", "error", tokens=1, **alternate)
            assert refused["code"] == "limit", refused
    assert len(fixture.chat_calls) == 1, "a model call was replayed after its receipt was committed"
    receipt = {"state_before_commit": held["state"], "state_after_restart": result["state"],
               "charged_tokens": charged, "http_calls": len(fixture.chat_calls), "action": result["result"]["action"]}
    if restart_before_commit:
        receipt["state_at_restart"] = recovered["operation"]["state"]
    if owner_ceilings:
        receipt["owner_ceilings"] = {"model_tokens": budget["limit_tokens"], "inference_requests": 1,
                                     "held_at_restart": held_budget["requests"]["held"],
                                     "charged_requests": budget["requests"]["charged"],
                                     "refused_token_reservation": 2081, "refused_second_request": True}
    return receipt


class BrokerTest(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory(prefix="clv-broker-"))
        self.runtime = Path(directory)
        self.fixture = OllamaFixture()
        port = self.enterContext(self.fixture.serve())
        self.arguments = ollama_arguments(self.runtime, port)
        self.request_id = "1" * 32

    def begin(self):
        return begin_ollama(self.runtime, self.request_id)

    def test_internal_goal_preserves_only_approved_inference_across_recovery(self):
        state, restored = self.runtime / "state", self.runtime / "restored"
        agents = self.runtime / "agents.json"
        with mcp_search_fixture() as (port, tool_calls):
            definitions = json.loads(agents.read_text())
            definitions["agents"][0]["mcp"] = {
                "tool": "text.search@1", "protocol": "2025-11-25", "port": port, "calls": 1,
            }
            agents.write_text(json.dumps(definitions))
            with serve(self.runtime, *self.arguments):
                refused = require(self.runtime, "goal-create", "error", name="Unpinned", egress="internal")
                self.assertEqual(refused["code"], "unavailable")
                definition, = require(self.runtime, "definitions", "definitions")["agents"]
                pin = definition["pin"]
                response = run([DAEMON, "goal", self.runtime, "create", "Internal analysis",
                                "--classification", "internal", "--definition", pin["name"],
                                "--definition-sha256", pin["sha256"], "--inference-requests", "1"],
                               capture_output=True, check=True, timeout=3)
                goal = json.loads(response.stdout)["result"]["goal"]
                self.assertEqual((goal["egress"], goal["definition"]), ("internal", pin))
                goal_id = goal["id"]
                self.fixture.release.set()
                dispatch_ollama(self.runtime, goal_id, self.request_id)
                request = {"id": goal_id, "request_id": self.request_id}
                deadline = monotonic() + 4
                while True:
                    reply = require(self.runtime, "model-status", "model-operation", **request)
                    operation = reply["operation"]
                    if operation["state"] != "dispatched":
                        break
                    self.assertLess(monotonic(), deadline)
                    sleep(0.02)
                self.assertEqual((operation["state"], operation["charged_tokens"]), ("completed", 12))
                self.assertNotIn("result", operation)
                self.assertEqual(require(self.runtime, "model-reserve", "model-operation",
                                         tokens=2080, **request), reply)
                self.assertEqual(require(self.runtime, "model-cancel", "model-operation", **request), reply)
                decision = {"action": "search", "prompt_tokens": 8, "generation_tokens": 4}
                decoded = run([DAEMON, "model", self.runtime, "status", goal_id, self.request_id,
                               "--show-protected"], capture_output=True, check=True, timeout=3)
                self.assertEqual(json.loads(decoded.stdout)["result"]["operation"]["result"], decision)
                tool = {"id": goal_id, "request_id": "2" * 32}
                refusals = (
                    ("tool-reserve", {**tool, "plan_id": self.request_id}),
                    ("tool-dispatch", tool),
                    ("publication-stage", {"id": goal_id, "target": "report.txt"}),
                )
                for operation_name, fields in refusals:
                    with self.subTest(operation=operation_name):
                        denied = require(self.runtime, operation_name, "error", **fields)
                        self.assertEqual(denied["code"], "forbidden")
                require(self.runtime, "goal-pause", "goal", id=goal_id)
                checkpoint = require(self.runtime, "checkpoint-inspect", "checkpoint", id=goal_id)["checkpoint"]
                self.assertEqual(checkpoint["manifest"]["goal"]["egress"], "internal")
                self.assertEqual(checkpoint["manifest"]["version"], 2)
                self.assertEqual(checkpoint["manifest"]["model_operations"], [reply["operation"]])
                self.assertRegex(checkpoint["manifest"]["model_evidence_sha256"], r"^[0-9a-f]{64}$")
                self.assertNotIn("model_nonce", json.dumps(checkpoint))
                recovery = {"id": goal_id, "generation": 1, "checkpoint_sha256": checkpoint["sha256"]}
                claim = require(self.runtime, "checkpoint-claim", "checkpoint", **recovery)["checkpoint"]["claim"]["id"]

            backup_and_restore(self.runtime, state, restored)
            restored_args = tuple(restored if value == state else value for value in self.arguments)
            ledger = restored / "goals.sqlite3"
            with ledger_connection(ledger) as database:
                original, = database.execute("SELECT result FROM model_operations WHERE goal_id=?", (goal_id,)).fetchone()
                amended = json.loads(original)
                amended["action"] = "skip"
                database.execute("UPDATE model_operations SET result=? WHERE goal_id=?",
                                 (json.dumps(amended), goal_id))
            with serve(self.runtime, *restored_args):
                refused = require(self.runtime, "goal-resume", "error", **recovery, claim_id=claim)
                self.assertEqual((refused["code"], refused["message"]),
                                 ("conflict", "the logical checkpoint resources differ"))
            with ledger_connection(ledger) as database:
                database.execute("UPDATE model_operations SET result=? WHERE goal_id=?", (original, goal_id))
            with serve(self.runtime, *restored_args):
                resumed = require(self.runtime, "goal-resume", "goal", **recovery, claim_id=claim)["goal"]
                self.assertEqual((resumed["egress"], resumed["definition"]), ("internal", pin))
                self.assertEqual(require(self.runtime, "model-dispatch", "model-operation", **request), reply)
                exact = require(self.runtime, "model-status", "model-operation",
                                show_protected=True, **request)["operation"]
                self.assertEqual(exact["result"], decision)
                refused = require(self.runtime, "model-reserve", "error", id=goal_id,
                                  request_id="3" * 32, tokens=2080)
                self.assertEqual(refused["code"], "limit")
                require(self.runtime, "goal-close", "goal", id=goal_id)
                report = self.runtime / "audit.json"
                audit = run([DAEMON, "goal", self.runtime, "audit", goal_id],
                            capture_output=True, check=True, timeout=3)
                report.write_bytes(audit.stdout)
                verified = run([DAEMON, "verify-audit", report], capture_output=True, check=True, timeout=3)
                counts = json.loads(verified.stdout)
                self.assertEqual((counts["model_operations"], counts["tool_operations"]), (1, 0))
                packet = json.loads(audit.stdout)["result"]["packet"]
                self.assertEqual(packet["record"]["version"], 2)
                self.assertEqual(packet["record"]["model_operations"], [reply["operation"]])
                self.assertNotIn("sha256", packet["record"]["checkpoint"])
                packet["record"]["model_operations"][0]["result"] = decision
                measured = json.dumps(packet["record"], separators=(",", ":"), ensure_ascii=False).encode()
                packet["sha256"] = sha256(b"clavenar-hosted-audit-v2\0" + measured).hexdigest()
                report.write_text(json.dumps({"version": 1, "result": {"kind": "goal-audit", "packet": packet}}))
                refused = run([DAEMON, "verify-audit", report], capture_output=True, timeout=3)
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn(b"audit failed verification", refused.stderr)
            self.assertEqual(tool_calls, [])
        self.assertEqual([call["model"] for call in self.fixture.chat_calls], ["approved-local"])

    def test_cancel_after_http_dispatch_preserves_the_reservation(self):
        with serve(self.runtime, *self.arguments) as daemon:
            goal = self.begin()
            self.assertTrue(self.fixture.called.wait(timeout=4))
            denied = require(self.runtime, "goal-pause", "error", id=goal)
            self.assertEqual(denied["code"], "invalid-state")
            request, = self.fixture.chat_calls
            self.assertEqual(request["model"], "approved-local")
            self.assertEqual(request["options"]["num_ctx"], 2048)
            self.assertEqual(request["options"]["num_predict"], 32)
            worker, = (Path(f"/proc/{daemon.pid}/task/{daemon.pid}/children").read_text()).split()

            cancelled = require(self.runtime, "model-cancel", "model-operation", id=goal,
                                request_id=self.request_id)
            self.assertEqual(cancelled["operation"]["state"], "unknown")
            self.assertFalse(Path(f"/proc/{worker}").exists())
            budget = require(self.runtime, "model-budget", "model-budget", id=goal)["budget"]
            self.assertEqual((budget["charged_tokens"], budget["held_tokens"], budget["available_tokens"]),
                             (0, 2080, 0))
            self.assertEqual(require(self.runtime, "model-dispatch", "model-operation", id=goal,
                                     request_id=self.request_id), cancelled)
            require(self.runtime, "goal-close", "goal", id=goal)
        with serve(self.runtime, *self.arguments):
            self.assertEqual(require(self.runtime, "model-status", "model-operation", id=goal,
                                     request_id=self.request_id), cancelled)
        self.assertEqual(len(self.fixture.chat_calls), 1)

    def test_graceful_shutdown_persists_the_unsettled_model_before_restart(self):
        with serve(self.runtime, *self.arguments) as daemon:
            goal = self.begin()
            self.assertTrue(self.fixture.called.wait(timeout=4))
            worker, = Path(f"/proc/{daemon.pid}/task/{daemon.pid}/children").read_text().split()
        self.assertEqual(daemon.returncode, 0)
        self.assertFalse(Path(f"/proc/{worker}").exists())
        with ledger_connection(self.runtime / "state" / "goals.sqlite3") as database:
            value = database.execute("SELECT state,charged_tokens FROM model_operations WHERE goal_id=?", (goal,)).fetchone()
            self.assertEqual(value, ("unknown", None))
        self.assertEqual(len(self.fixture.chat_calls), 1)

    def test_measured_model_outcome_retries_without_replaying_http(self):
        verify_model_outcome_retry(self.runtime, self.arguments, self.fixture, self.request_id, daemon=DAEMON)

    def test_measured_model_outcome_survives_restart_before_ledger_settlement(self):
        verify_model_outcome_retry(self.runtime, self.arguments, self.fixture, self.request_id,
                                   daemon=DAEMON, restart_before_commit=True)

    def test_provider_is_reaped_on_daemon_loss_without_replaying_http(self):
        with serve(self.runtime, *self.arguments) as daemon:
            goal = begin_ollama(self.runtime, self.request_id, inference_requests=1)
            self.assertTrue(self.fixture.called.wait(timeout=4))
            worker, = (Path(f"/proc/{daemon.pid}/task/{daemon.pid}/children").read_text()).split()
            daemon.kill()
            daemon.wait(timeout=3)

        def worker_alive():
            try:
                return Path(f"/proc/{worker}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
            except (FileNotFoundError, ProcessLookupError):
                return False

        deadline = monotonic() + 2
        while worker_alive() and monotonic() < deadline:
            sleep(0.02)
        self.assertFalse(worker_alive())
        with serve(self.runtime, *self.arguments):
            recovered = require(self.runtime, "model-status", "model-operation", id=goal,
                                request_id=self.request_id)
            self.assertEqual(recovered["operation"]["state"], "unknown")
            self.assertEqual(require(self.runtime, "model-dispatch", "model-operation", id=goal,
                                     request_id=self.request_id), recovered)
        state = self.runtime / "state"
        restored = self.runtime / "restored"
        backup_and_restore(self.runtime, state, restored)
        arguments = tuple(restored if value == state else value for value in self.arguments)
        with serve(self.runtime, *arguments):
            self.assertEqual(require(self.runtime, "model-dispatch", "model-operation", id=goal,
                                     request_id=self.request_id), recovered)
            budget = require(self.runtime, "model-budget", "model-budget", id=goal)["budget"]
            self.assertEqual((budget["charged_tokens"], budget["held_tokens"]), (0, 2080))
            self.assertEqual(budget["requests"], {"limit": 1, "charged": 0, "held": 1, "available": 0})
        self.assertEqual(len(self.fixture.chat_calls), 1)

    def test_decline_generation_when_the_local_provider_has_cloud_enabled(self):
        self.fixture.cloud_disabled = False
        with serve(self.runtime, *self.arguments):
            goal = self.begin()
            deadline = monotonic() + 4
            while True:
                result = require(self.runtime, "model-status", "model-operation", id=goal,
                                 request_id=self.request_id)["operation"]
                if result["state"] != "dispatched":
                    break
                self.assertLess(monotonic(), deadline)
                sleep(0.02)
            self.assertEqual((result["state"], result["charged_tokens"]), ("failed", 0))
            budget = require(self.runtime, "model-budget", "model-budget", id=goal)["budget"]
            self.assertEqual((budget["held_tokens"], budget["available_tokens"]), (0, 2080))
        self.assertEqual(self.fixture.chat_calls, [])


def mcp_arguments(runtime, port, broker=ROOT / "hosted/broker_effect.py", *, calls=1):
    agents = runtime / "agents.json"
    agents.write_text(json.dumps({"version": 1, "agents": [{
        "name": "greeting", "workflow": "find-greeting@2", "model_tokens": 64,
        "provider": {"kind": "mock", "action": "search", "prompt_tokens": 8, "generation_tokens": 4},
        "mcp": {"tool": "text.search@1", "protocol": "2025-11-25", "port": port, "calls": calls},
    }]}))
    return "--state", runtime / "state", "--agents", agents, "--broker", broker


def settle_search_plan(runtime, goal, plan):
    require(runtime, "model-reserve", "model-operation", id=goal, request_id=plan, tokens=12)
    require(runtime, "model-dispatch", "model-operation", id=goal, request_id=plan)


def begin_mcp(runtime, plan, request_id):
    definition, = require(runtime, "definitions", "definitions")["agents"]
    goal = create(runtime, definition=definition["pin"])
    settle_search_plan(runtime, goal, plan)
    require(runtime, "tool-reserve", "tool-operation", id=goal, request_id=request_id, plan_id=plan)
    dispatched = require(runtime, "tool-dispatch", "tool-operation", id=goal, request_id=request_id)
    assert dispatched["operation"]["state"] == "dispatched", dispatched
    return goal


def wait_for_tool_outcome(runtime, goal, request_id):
    deadline = monotonic() + 4
    while True:
        result = require(runtime, "tool-status", "tool-operation", id=goal, request_id=request_id)
        if result["operation"]["state"] != "dispatched":
            return result
        assert monotonic() < deadline, "the MCP outcome did not settle"
        sleep(0.02)


def verify_mcp_outcome_retry(runtime, *, daemon, broker=ROOT / "hosted/broker_effect.py", owner_ceilings=False):
    called, release = Event(), Event()

    def hold_tool_reply():
        called.set()
        release.wait(timeout=4)

    state = runtime / "state" / "goals.sqlite3"
    request_id = "2" * 32
    with mcp_search_fixture(before_tool_reply=hold_tool_reply) as (port, calls):
        arguments = mcp_arguments(runtime, port, broker, calls=2 if owner_ceilings else 1)
        with serve(runtime, *arguments, daemon=daemon) as process:
            if owner_ceilings:
                definition, = require(runtime, "definitions", "definitions")["agents"]
                goal = create(runtime, definition=definition["pin"], tool_calls=1)
                first, second = "1" * 32, "3" * 32
                settle_search_plan(runtime, goal, first)
                settle_search_plan(runtime, goal, second)
                require(runtime, "tool-reserve", "tool-operation", id=goal, request_id=request_id, plan_id=first)
                alternate = {"id": goal, "request_id": "4" * 32, "plan_id": second}
                refused = require(runtime, "tool-reserve", "error", **alternate)
                assert refused["code"] == "limit" and calls == [], refused
                require(runtime, "tool-dispatch", "tool-operation", id=goal, request_id=request_id)
            else:
                goal = begin_mcp(runtime, "1" * 32, request_id)
            assert called.wait(timeout=4), "the MCP fixture did not receive the call"
            with ledger_connection(state) as database:
                database.execute("""
                    CREATE TRIGGER hold_tool_outcome BEFORE UPDATE ON tool_operations
                    WHEN NEW.state = 'completed'
                    BEGIN SELECT RAISE(ABORT, 'fixture holds tool outcome'); END
                """)
            release.set()
            assert select([process.stderr], [], [], 4)[0], "the MCP call did not reach its outcome commit"
            assert b"fixture holds tool outcome" in process.stderr.readline()
            held = require(runtime, "tool-status", "tool-operation", id=goal, request_id=request_id)["operation"]
            assert held["state"] == "dispatched" and "result" not in held, held
            process.kill()
            process.wait(timeout=3)
        with serve(runtime, *arguments, daemon=daemon):
            recovered = require(runtime, "tool-status", "tool-operation", id=goal, request_id=request_id)["operation"]
            assert recovered == held, recovered
            if owner_ceilings:
                held_budget = require(runtime, "tool-budget", "tool-budget", id=goal)["budget"]
                assert held_budget["limit_calls"] == held_budget["held_calls"] == 1, held_budget
            with ledger_connection(state) as database:
                database.execute("DROP TRIGGER hold_tool_outcome")
            settled = wait_for_tool_outcome(runtime, goal, request_id)
            assert require(runtime, "tool-dispatch", "tool-operation", id=goal, request_id=request_id) == settled
            receipt = settled["operation"]
            assert (receipt["state"], receipt["charged_calls"]) == ("completed", 1), receipt
            text = receipt["result"]["text"].encode("ascii")
            assert receipt["result"]["used_calls"] == 1 and text == HOST_SEARCH_TEXT, receipt
            if owner_ceilings:
                refused = require(runtime, "tool-reserve", "error", **alternate)
                assert refused["code"] == "limit", refused
                budget = require(runtime, "tool-budget", "tool-budget", id=goal)["budget"]
                assert budget["limit_calls"] == budget["charged_calls"] == 1 and budget["available_calls"] == 0, budget
        assert calls == [(f"{goal}/{request_id}", {"name": "text.search", "arguments": {"pattern": "Hello"}})], calls
    observed = {"state_before_commit": held["state"], "state_at_restart": recovered["state"],
                "state_after_restart": receipt["state"], "charged_calls": receipt["charged_calls"],
                "tool_calls": len(calls), "result_sha256": sha256(text).hexdigest()}
    if owner_ceilings:
        observed["owner_ceilings"] = {"tool_calls": budget["limit_calls"],
                                      "held_at_restart": held_budget["held_calls"], "refused_second_call": True}
    return observed


class McpTest(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory(prefix="clv-mcp-"))
        self.runtime = Path(directory)
        self.plan = "1" * 32
        self.request_id = "2" * 32

    def arguments(self, port):
        return mcp_arguments(self.runtime, port)

    def begin(self):
        return begin_mcp(self.runtime, self.plan, self.request_id)

    def settle(self, goal):
        return wait_for_tool_outcome(self.runtime, goal, self.request_id)

    def test_owner_tool_ceiling_survives_backup_and_checkpoint_claim(self):
        state, restored = self.runtime / "state", self.runtime / "restored"
        extra_plan, extra_request = "3" * 32, "4" * 32
        with mcp_search_fixture() as (port, calls):
            args = mcp_arguments(self.runtime, port, calls=2)
            with serve(self.runtime, *args):
                definition, = require(self.runtime, "definitions", "definitions")["agents"]
                pin = definition["pin"]
                zero = create(self.runtime, definition=pin, tool_calls=0)
                require(self.runtime, "model-reserve", "model-operation", id=zero, request_id=self.plan, tokens=12)
                require(self.runtime, "model-dispatch", "model-operation", id=zero, request_id=self.plan)
                denied = require(self.runtime, "tool-reserve", "error", id=zero, request_id=self.request_id, plan_id=self.plan)
                self.assertEqual(denied["code"], "limit")
                wider = create(self.runtime, definition=pin, tool_calls=3)
                budget = require(self.runtime, "tool-budget", "tool-budget", id=wider)["budget"]
                self.assertEqual(budget["limit_calls"], 2)

                created = run([DAEMON, "goal", self.runtime, "create", "Capped tool", "--definition", pin["name"],
                               "--definition-sha256", pin["sha256"], "--tool-calls", "1", "--model-tokens", "24"],
                              capture_output=True, check=True, timeout=3)
                goal = json.loads(created.stdout)["result"]["goal"]
                self.assertEqual((goal["tool_call_ceiling"], goal["model_token_ceiling"]), (1, 24))
                goal_id = goal["id"]
                for plan in (self.plan, extra_plan):
                    require(self.runtime, "model-reserve", "model-operation", id=goal_id, request_id=plan, tokens=12)
                    require(self.runtime, "model-dispatch", "model-operation", id=goal_id, request_id=plan)
                require(self.runtime, "tool-reserve", "tool-operation", id=goal_id, request_id=self.request_id, plan_id=self.plan)
                require(self.runtime, "goal-pause", "goal", id=goal_id)
                checkpoint = require(self.runtime, "checkpoint-inspect", "checkpoint", id=goal_id)["checkpoint"]
                self.assertEqual(checkpoint["manifest"]["goal"]["tool_call_ceiling"], 1)
                recovery = {"id": goal_id, "generation": 1, "checkpoint_sha256": checkpoint["sha256"]}
                claim = require(self.runtime, "checkpoint-claim", "checkpoint", **recovery)["checkpoint"]["claim"]["id"]
            self.assertEqual(calls, [])
            backup_and_restore(self.runtime, state, restored)
            restored_args = tuple(restored if value == state else value for value in args)
            with serve(self.runtime, *restored_args):
                resumed = require(self.runtime, "goal-resume", "goal", **recovery, claim_id=claim)["goal"]
                self.assertEqual((resumed["tool_call_ceiling"], resumed["model_token_ceiling"]), (1, 24))
                second = {"id": goal_id, "request_id": extra_request, "plan_id": extra_plan}
                self.assertEqual(require(self.runtime, "tool-reserve", "error", **second)["code"], "limit")
                require(self.runtime, "tool-dispatch", "tool-operation", id=goal_id, request_id=self.request_id)
                completed = self.settle(goal_id)["operation"]
                self.assertEqual((completed["state"], completed["charged_calls"]), ("completed", 1))
                self.assertEqual(require(self.runtime, "tool-reserve", "error", **second)["code"], "limit")
                budget = require(self.runtime, "tool-budget", "tool-budget", id=goal_id)["budget"]
                self.assertEqual((budget["charged_calls"], budget["held_calls"], budget["available_calls"]), (1, 0, 0))
                require(self.runtime, "goal-close", "goal", id=goal_id)
                audit = require(self.runtime, "goal-audit", "goal-audit", id=goal_id)["packet"]["record"]
                self.assertEqual(audit["goal"]["tool_call_ceiling"], 1)
            self.assertEqual(calls, [(f"{goal_id}/{self.request_id}", {"name": "text.search", "arguments": {"pattern": "Hello"}})])

    def test_hosted_reopen_refuses_offline_goals_with_stored_provider_effects(self):
        with mcp_search_fixture() as (port, calls):
            args = self.arguments(port)
            with serve(self.runtime, *args):
                definition, = require(self.runtime, "definitions", "definitions")["agents"]
                goal = create(self.runtime, definition=definition["pin"])
                require(self.runtime, "model-reserve", "model-operation", id=goal, request_id=self.plan, tokens=12)
            with ledger_connection(self.runtime / "state/goals.sqlite3") as ledger:
                stored, = ledger.execute("SELECT summary FROM goals WHERE id=?", (goal,)).fetchone()
                summary = json.loads(stored)
                summary["egress"] = "offline"
                ledger.execute("UPDATE goals SET summary=? WHERE id=?", (json.dumps(summary), goal))
            refused = run([DAEMON, "serve", self.runtime, *args], capture_output=True, timeout=3)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn(b"offline goal contains stored provider effects", refused.stderr)
            self.assertEqual(calls, [])

    def test_offline_audit_rejects_an_inconsistent_provider_receipt(self):
        with mcp_search_fixture() as (port, _), serve(self.runtime, *self.arguments(port)):
            definition, = require(self.runtime, "definitions", "definitions")["agents"]
            enabled = create(self.runtime, definition=definition["pin"])
            require(self.runtime, "model-reserve", "model-operation", id=enabled, request_id=self.plan, tokens=12)
            require(self.runtime, "goal-close", "goal", id=enabled)
            ordinary = require(self.runtime, "goal-audit", "goal-audit", id=enabled)["packet"]["record"]
            offline = create(self.runtime, definition=definition["pin"], egress="offline")
            require(self.runtime, "goal-close", "goal", id=offline)
            response = run([DAEMON, "goal", self.runtime, "audit", offline],
                           capture_output=True, check=True, timeout=3)
            report = self.runtime / "audit.json"
            report.write_bytes(response.stdout)
            self.assertEqual(run([DAEMON, "verify-audit", report], capture_output=True, timeout=3).returncode, 0)
            envelope = json.loads(response.stdout)
            packet = envelope["result"]["packet"]
            packet["record"]["model_operations"] = ordinary["model_operations"]
            measured = json.dumps(packet["record"], separators=(",", ":"), ensure_ascii=False).encode()
            packet["sha256"] = sha256(b"clavenar-hosted-audit-v1\0" + measured).hexdigest()
            report.write_text(json.dumps(envelope))
            rejected = run([DAEMON, "verify-audit", report], capture_output=True, timeout=3)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn(b"audit failed verification", rejected.stderr)

    def test_offline_goal_has_no_provider_reservations(self):
        with mcp_search_fixture() as (port, calls):
            args = self.arguments(port)
            with serve(self.runtime, *args):
                definition, = require(self.runtime, "definitions", "definitions")["agents"]
                goal = create(self.runtime, definition=definition["pin"], egress="offline")
                self.assertEqual(require(self.runtime, "goal-status", "goal", id=goal)["goal"]["egress"], "offline")
                requests = (
                    ("model-reserve", {"request_id": self.plan, "tokens": 12}),
                    ("model-dispatch", {"request_id": self.plan}),
                    ("tool-reserve", {"request_id": self.request_id, "plan_id": self.plan}),
                    ("tool-dispatch", {"request_id": self.request_id}),
                )
                for operation, fields in requests:
                    with self.subTest(operation=operation):
                        refusal = require(self.runtime, operation, "error", id=goal, **fields)
                        self.assertEqual(refusal["code"], "forbidden")
                        self.assertIn("offline goal", refusal["message"])
                require(self.runtime, "goal-close", "goal", id=goal)
                audit = require(self.runtime, "goal-audit", "goal-audit", id=goal)["packet"]["record"]
                self.assertEqual(audit["model_operations"], [])
                self.assertEqual(audit["tool_operations"], [])
            self.assertEqual(calls, [])

    def test_pinned_mcp_call_is_settled_once(self):
        with mcp_search_fixture() as (port, calls):
            args = self.arguments(port)
            with serve(self.runtime, *args):
                goal = self.begin()
                settled = self.settle(goal)
                operation = settled["operation"]
                self.assertEqual(operation["result"], {"used_calls": 1, "text": HOST_SEARCH_TEXT.decode("ascii")})
                budget = require(self.runtime, "tool-budget", "tool-budget", id=goal)["budget"]
                self.assertEqual((budget["charged_calls"], budget["held_calls"], budget["available_calls"]),
                                 (1, 0, 0))
                self.assertEqual((operation["state"], operation["charged_calls"]), ("completed", 1))
                self.assertEqual(require(self.runtime, "tool-dispatch", "tool-operation", id=goal,
                                         request_id=self.request_id), settled)
            with serve(self.runtime, *args):
                self.assertEqual(require(self.runtime, "tool-status", "tool-operation", id=goal,
                                         request_id=self.request_id), settled)
            self.assertEqual(calls, [(f"{goal}/{self.request_id}", {"name": "text.search", "arguments": {"pattern": "Hello"}})])

    def test_measured_mcp_outcome_survives_restart_before_ledger_settlement(self):
        verify_mcp_outcome_retry(self.runtime, daemon=DAEMON)

    def test_goal_close_preserves_the_unfinished_mcp_call(self):
        called, release = Event(), Event()

        def hold_tool_reply():
            called.set()
            release.wait(timeout=3)

        with mcp_search_fixture(drop_reply=True, before_tool_reply=hold_tool_reply) as (port, calls):
            try:
                args = self.arguments(port)
                with serve(self.runtime, *args):
                    goal = self.begin()
                    self.assertTrue(called.wait(timeout=3))
                    require(self.runtime, "goal-close", "goal", id=goal)
                    receipt = self.settle(goal)
                    self.assertEqual(receipt["operation"]["state"], "unknown")
                    budget = require(self.runtime, "tool-budget", "tool-budget", id=goal)["budget"]
                    self.assertEqual((budget["charged_calls"], budget["held_calls"], budget["available_calls"]),
                                     (0, 1, 0))
                    self.assertNotIn("charged_calls", receipt["operation"])
                release.set()
                with serve(self.runtime, *args):
                    self.assertEqual(require(self.runtime, "tool-dispatch", "tool-operation", id=goal,
                                             request_id=self.request_id), receipt)
                self.assertEqual(len(calls), 1)
            finally:
                release.set()

    def test_wrong_mcp_catalog_is_rejected_before_charging_a_call(self):
        with mcp_search_fixture(tool_name="other.search") as (port, calls):
            with serve(self.runtime, *self.arguments(port)):
                goal = self.begin()
                settlement = self.settle(goal)["operation"]
                self.assertEqual((settlement["state"], settlement["charged_calls"]), ("failed", 0))
                budget = require(self.runtime, "tool-budget", "tool-budget", id=goal)["budget"]
                self.assertEqual((budget["held_calls"], budget["available_calls"]), (0, 1))
            self.assertEqual(calls, [])

    def test_mcp_dispatch_is_recovered_without_repeating_the_call(self):
        called, release = Event(), Event()

        def hold_tool_reply():
            called.set()
            release.wait(timeout=3)

        with mcp_search_fixture(drop_reply=True, before_tool_reply=hold_tool_reply) as (port, calls):
            try:
                args = self.arguments(port)
                with serve(self.runtime, *args) as daemon:
                    goal = self.begin()
                    self.assertTrue(called.wait(timeout=3))
                    daemon.kill()
                    daemon.wait(timeout=3)
                with serve(self.runtime, *args):
                    receipt = self.settle(goal)
                    self.assertEqual(receipt["operation"]["state"], "unknown")
                    self.assertEqual(require(self.runtime, "tool-dispatch", "tool-operation", id=goal,
                                             request_id=self.request_id), receipt)
                self.assertEqual(len(calls), 1)
            finally:
                release.set()


def verify_worker_outcome_retry(runtime, profile, expected, *, daemon, stdin=None, restore_pending_backup=False):
    state = runtime / "state"
    with serve(runtime, "--sandbox", profile, "--state", state, daemon=daemon) as process:
        goal = create(runtime, egress="offline")
        if stdin is not None:
            grant = require(runtime, "goal-grant-input", "goal-input", id=goal, data_hex=stdin.hex())
            assert grant["input"]["sha256"] == sha256(stdin).hexdigest(), grant
        with ledger_connection(state / "goals.sqlite3") as database:
            database.execute("""
                CREATE TRIGGER hold_worker_outcome BEFORE UPDATE ON goals
                WHEN json_extract(NEW.summary, '$.state') = 'succeeded'
                BEGIN SELECT RAISE(ABORT, 'fixture holds worker outcome'); END
            """)
        require(runtime, "goal-start", "goal", id=goal)
        readable, _, _ = select([process.stderr], [], [], 4)
        assert readable, "the worker did not reach its outcome commit"
        assert b"fixture holds worker outcome" in process.stderr.readline()
        before = require(runtime, "goal-status", "goal", id=goal)["goal"]["state"]
        assert before == "running", before
        require(runtime, "goal-result", "error", id=goal)
        close = require(runtime, "goal-close", "error", id=goal)
        assert close["code"] == "unavailable", close
        if restore_pending_backup:
            with ledger_connection(state / "goals.sqlite3") as database:
                staged = database.execute(
                    "SELECT summary, output, usage FROM pending_worker_outcomes WHERE goal_id=?", (goal,)
                ).fetchone()
            assert staged is not None and json.loads(staged[0])["state"] == "succeeded" and staged[1] == expected, staged
            if json.loads(profile.read_text()).get("limits") is not None:
                assert staged[2] is not None, staged
        else:
            with ledger_connection(state / "goals.sqlite3") as database:
                database.execute("DROP TRIGGER hold_worker_outcome")
            deadline = monotonic() + 4
            while True:
                with ledger_connection(state / "goals.sqlite3") as database:
                    summary, output = database.execute(
                        "SELECT summary,output FROM goals WHERE id=?", (goal,)
                    ).fetchone()
                if json.loads(summary)["state"] == "succeeded":
                    break
                assert monotonic() < deadline, "the daemon did not retry the outcome commit while idle"
                sleep(0.02)
            assert output == expected, output
        process.kill()
        process.wait(timeout=3)
    if restore_pending_backup:
        restored = runtime / "restored-worker"
        original_digest = sha256((state / "goals.sqlite3").read_bytes()).digest()
        backup = backup_and_restore(runtime, state, restored, daemon=daemon)
        assert sha256((state / "goals.sqlite3").read_bytes()).digest() == original_digest
        state = restored
    with serve(runtime, "--state", state, daemon=daemon):
        restarted = require(runtime, "goal-status", "goal", id=goal)["goal"]["state"]
        if restore_pending_backup:
            assert restarted == "running", restarted
            require(runtime, "goal-result", "error", id=goal)
            pending = require(runtime, "goal-cancel", "error", id=goal)
            assert pending["code"] == "unavailable", pending
            with ledger_connection(state / "goals.sqlite3") as database:
                database.execute("DROP TRIGGER hold_worker_outcome")
        after = await_outcome(runtime, goal)["state"]
        assert after == "succeeded", after
        result = require(runtime, "goal-result", "goal-result", id=goal)
        recovered = bytes.fromhex(result["stdout_hex"])
        assert recovered == expected, recovered
        if restore_pending_backup:
            with ledger_connection(state / "goals.sqlite3") as database:
                assert database.execute("SELECT count(*) FROM pending_worker_outcomes").fetchone()[0] == 0
                assert database.execute("SELECT count(*) FROM worker_domains").fetchone()[0] == 0
            if staged[2] is not None:
                usage = require(runtime, "goal-usage", "goal-usage", id=goal)
                assert usage["complete"] and usage["usage"] == json.loads(staged[2]), usage
            if stdin is not None:
                retained = require(runtime, "goal-input-status", "goal-input", id=goal)["input"]
                assert retained == grant["input"] | {"state": "dispatched"}, retained
    outcome = {"state_before_commit": before, "state_after_restart": after, "result_visible_before_commit": False,
               "bytes": len(recovered), "result_sha256": sha256(recovered).hexdigest()}
    if restore_pending_backup:
        outcome.update(state_at_restart=restarted, backup_manifest_sha256=backup["manifest_sha256"],
                       backup_schema=backup["backup"]["schema"])
    return outcome


def verify_worker_deadline_recovery(runtime, profile, *, daemon):
    state, restored = runtime / "state", runtime / "restored"
    rule = {"category": "worker-deadline", "reason": "limit", "threshold": 1}
    with serve(runtime, "--state", state, "--sandbox", profile, daemon=daemon) as running:
        goal = create(runtime, timeout_ms=200)
        armed = require(runtime, "reflex-arm", "reflex-watch", id=goal, rule=rule)["watch"]
        assert armed["state"] == "armed", armed
        with ledger_connection(state / "goals.sqlite3") as database:
            database.execute("""
                CREATE TRIGGER hold_worker_event BEFORE INSERT ON goal_events
                BEGIN SELECT RAISE(ABORT, 'fixture holds worker event'); END
            """)
        require(runtime, "goal-start", "goal", id=goal)
        readable, _, _ = select([running.stderr], [], [], 4)
        assert readable, "the timed-out worker did not stage its event"
        assert b"fixture holds worker event" in running.stderr.readline()
        before = require(runtime, "goal-status", "goal", id=goal)["goal"]["state"]
        events_before = require(runtime, "goal-events", "goal-events", id=goal)["log"]["events"]
        assert before == "running" and events_before == []
        assert require(runtime, "reflex-status", "reflex-watch", id=goal)["watch"] == armed
        running.kill()
        running.wait(timeout=3)

    backup = backup_and_restore(runtime, state, restored, daemon=daemon)
    with serve(runtime, "--state", restored, daemon=daemon):
        restarted = require(runtime, "goal-status", "goal", id=goal)["goal"]["state"]
        assert restarted == "running", restarted
        assert require(runtime, "goal-events", "goal-events", id=goal)["log"]["events"] == events_before
        assert require(runtime, "reflex-status", "reflex-watch", id=goal)["watch"] == armed
        with ledger_connection(restored / "goals.sqlite3") as database:
            staged, = database.execute("SELECT summary FROM pending_worker_outcomes WHERE goal_id=?", (goal,)).fetchone()
            assert json.loads(staged)["state"] == "timed-out"
            database.execute("DROP TRIGGER hold_worker_event")
        after = await_outcome(runtime, goal)["state"]
        assert after == "timed-out", after
        log = require(runtime, "goal-events", "goal-events", id=goal)["log"]
        event, = log["events"]
        assert event == {"sequence": 1, "category": rule["category"], "reason": rule["reason"]}, event
        assert log["counters"] == [{"category": rule["category"], "reason": rule["reason"], "total": 1}], log
        fired = require(runtime, "reflex-status", "reflex-watch", id=goal)["watch"]
        assert (fired["state"], fired["trigger"]) == ("triggered", event), fired
        require(runtime, "goal-close", "goal", id=goal)
    with serve(runtime, "--state", restored, daemon=daemon):
        assert require(runtime, "goal-events", "goal-events", id=goal)["log"] == log
        assert require(runtime, "reflex-status", "reflex-watch", id=goal)["watch"] == fired
    return {
        "backup_sha256": backup["manifest_sha256"], "backup_schema": backup["backup"]["schema"],
        "fixture_sha256": json.loads(profile.read_text())["worker"]["sha256"],
        "state_before_commit": before, "state_at_restart": restarted, "state_after_commit": after,
        "events_before_commit": len(events_before), "event": event, "events_after_commit": len(log["events"]),
        "watch_after_commit": fired["state"], "restart_preserved": True,
    }


def verify_child_archive_recovery(runtime, profile, *, daemon, verify_memory=False, verify_deadline=False):
    state, restored = runtime / "state", runtime / "restored"
    _, data, expected, _ = hosted_workspace_sample()
    refusals = {}
    memory = None
    allowances = {"child_cpu_ms": HOSTED_SUPERVISOR_CPU_MS}
    if verify_memory:
        allowances["child_memory_mib"] = HOSTED_CHILD_MEMORY_MIB
    if verify_deadline:
        allowances["child_deadline_ms"] = HOSTED_SUPERVISOR_DEADLINE_MS
    with serve(runtime, "--sandbox", profile, "--state", state, daemon=daemon):
        supervisor = require(runtime, "goal-create", "goal", name="Supervisor", egress="offline",
                             **allowances)["goal"]
        parent = supervisor["id"]
        deadline = supervisor["hierarchy"].get("deadline")
        options = {"name": "Archive worker", "egress": "offline", "parent": parent, "cpu_ms": HOSTED_CHILD_CPU_MS}
        refusals["missing_source"] = require(runtime, "goal-create", "error", **options)["code"]
        assert refusals["missing_source"] == "invalid-request"
        invalid = newc_archive([(b"left.txt", b"First"), (b"left.txt", b"Duplicate")])
        refusals["duplicate_entry"] = require(runtime, "goal-grant-input", "error", id=parent, data_hex=invalid.hex())["code"]
        assert refusals["duplicate_entry"] == "invalid-request"
        large = newc_archive([(b"left.txt", b"x" * len(data))])
        refusals["oversize_archive"] = require(runtime, "goal-grant-input", "error", id=parent, data_hex=large.hex())["code"]
        assert refusals["oversize_archive"] == "forbidden"
        assert require(runtime, "goal-status", "goal", id=parent)["goal"] == supervisor
        grant = require(runtime, "goal-grant-input", "goal-input", id=parent, data_hex=data.hex())["input"]
        options["parent_input"] = grant["grant_id"]
        child = require(runtime, "goal-create", "goal", **options)["goal"]
        child_id = child["id"]
        overcommit = supervisor["cpu_ms"] - child["cpu_ms"] + 1
        refusals["overcommit"] = require(runtime, "goal-create", "error", **(options | {"cpu_ms": overcommit}))["code"]
        assert refusals["overcommit"] == "limit"
        if verify_memory:
            held_parent = require(runtime, "goal-status", "goal", id=parent)["goal"]
            held = held_parent["hierarchy"]["memory"]
            memory = {"limit_mib": held["limit_mib"], "worker_mib": child["hierarchy"]["memory_mib"],
                      "reserved_before_backup_mib": held["reserved_mib"]}
            assert all(value == HOSTED_CHILD_MEMORY_MIB for value in memory.values()), memory
            # The second child fits in the CPU allowance and exceeds the memory allowance.
            refusals["memory_overcommit"] = require(runtime, "goal-create", "error", **options)["code"]
            assert refusals["memory_overcommit"] == "limit"
            assert require(runtime, "goal-status", "goal", id=parent)["goal"] == held_parent
        original = require(runtime, "goal-input-status", "goal-input", id=child_id)["input"]
        assert original["sha256"] == grant["sha256"] == sha256(data).hexdigest()
        assert original["grant_id"] != grant["grant_id"]
        assert child["hierarchy"]["source_grant_id"] == grant["grant_id"]
    backup = backup_and_restore(runtime, state, restored, daemon=daemon)
    with serve(runtime, "--sandbox", profile, "--state", restored, daemon=daemon):
        restored_parent = require(runtime, "goal-status", "goal", id=parent)["goal"]
        reserved = restored_parent["hierarchy"]["reserved_cpu_ms"]
        assert reserved == child["cpu_ms"]
        if verify_deadline:
            assert deadline and restored_parent["state"] == "ready"
            assert restored_parent["hierarchy"]["deadline"] == deadline
        if memory is not None:
            restored_memory = restored_parent["hierarchy"]["memory"]
            assert restored_memory == held
            assert require(runtime, "goal-status", "goal", id=child_id)["goal"]["hierarchy"] == child["hierarchy"]
            memory["reserved_after_restore_mib"] = restored_memory["reserved_mib"]
        refusals["launch_before_reissue"] = require(runtime, "goal-start", "error", id=child_id)["code"]
        assert refusals["launch_before_reissue"] == "invalid-state"
        reissued = require(runtime, "goal-grant-input", "goal-input", id=parent, data_hex=data.hex(),
                           reissue_grant=grant["grant_id"])["input"]
        assert reissued == grant
        assert require(runtime, "goal-input-status", "goal-input", id=child_id)["input"] == original
        require(runtime, "goal-start", "goal", id=child_id)
        completed = await_outcome(runtime, child_id)
        assert completed["state"] == "succeeded", completed
        assert completed["sandbox_sha256"] == supervisor["sandbox_sha256"]
        result = bytes.fromhex(require(runtime, "goal-result", "goal-result", id=child_id)["stdout_hex"])
        assert result == expected, result
        elapsed = require(runtime, "goal-usage", "goal-usage", id=child_id)["usage"]["cpu_usec"]
        charge = completed["hierarchy"]["charged_cpu_ms"]
        assert charge == min((elapsed + 999) // 1000, child["cpu_ms"])
        settled_parent = require(runtime, "goal-status", "goal", id=parent)["goal"]
        settled = settled_parent["hierarchy"]["reserved_cpu_ms"]
        assert settled == charge and charge < reserved
        if memory is not None:
            released = settled_parent["hierarchy"]["memory"]
            assert released == {"limit_mib": HOSTED_CHILD_MEMORY_MIB, "reserved_mib": 0}
            memory["reserved_after_outcome_mib"] = released["reserved_mib"]
    proof = {
        "backup_sha256": backup["manifest_sha256"], "backup_schema": backup["backup"]["schema"],
        "fixture_sha256": json.loads(profile.read_text())["worker"]["sha256"],
        "archive_sha256": original["sha256"], "result_sha256": sha256(result).hexdigest(),
        "supervisor_cpu_ms": supervisor["cpu_ms"], "reserved_cpu_ms": reserved,
        "measured_cpu_usec": elapsed, "settled_cpu_ms": settled,
        "grant_ids_preserved": True, "refusals": refusals,
    }
    if memory is not None:
        with serve(runtime, "--sandbox", profile, "--state", restored, daemon=daemon):
            restarted = require(runtime, "goal-status", "goal", id=parent)["goal"]
            assert restarted == settled_parent
            memory["reserved_after_restart_mib"] = restarted["hierarchy"]["memory"]["reserved_mib"]
        proof["memory"] = memory
    if verify_deadline:
        while (remaining := deadline["expires_ms"] - clock_gettime_ns(CLOCK_BOOTTIME) // 1_000_000) > 0:
            sleep(remaining / 1000)
        expired_state = runtime / "expired"
        recovered = run([daemon, "restore", runtime / "backup", expired_state, "--sha256", backup["manifest_sha256"]],
                        capture_output=True, check=True, timeout=3)
        assert json.loads(recovered.stdout) == backup
        with serve(runtime, "--sandbox", profile, "--state", expired_state, daemon=daemon):
            expired = await_outcome(runtime, parent, waiting=("ready",))
            dropped = require(runtime, "goal-status", "goal", id=child_id)["goal"]
            assert expired["hierarchy"]["deadline"] == deadline
            assert (expired["state"], dropped["state"]) == ("timed-out", "timed-out")
            assert expired["hierarchy"]["reserved_cpu_ms"] == dropped["hierarchy"]["charged_cpu_ms"] == 0
            assert expired["hierarchy"]["memory"]["reserved_mib"] == 0
            retained = require(runtime, "goal-input-status", "goal-input", id=child_id)["input"]
            assert retained == original | {"state": "discarded"}
            refused_start = require(runtime, "goal-start", "error", id=child_id)["code"]
            refused_input = require(runtime, "goal-grant-input", "error", id=parent, data_hex=data.hex(),
                                    reissue_grant=grant["grant_id"])["code"]
            assert refused_start == refused_input == "invalid-state"
        proof["deadline"] = {
            "lifetime_ms": allowances["child_deadline_ms"],
            "sha256": sha256(qualification_bytes(deadline)).hexdigest(),
            "restored_before_deadline": True,
            "expired_restore": {
                "supervisor_state": expired["state"], "child_state": dropped["state"],
                "charged_cpu_ms": dropped["hierarchy"]["charged_cpu_ms"],
                "reserved_memory_mib": expired["hierarchy"]["memory"]["reserved_mib"],
                "input_state": retained["state"], "start_refusal": refused_start, "reissue_refusal": refused_input,
            },
        }
    return proof


@unittest.skipUnless(LAUNCHER, "set CLV_HOSTED_BWRAP to an absolute Bubblewrap executable path")
class SandboxTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.worker = BUILD / "worker"
        cls.worker_pin = build_worker(cls.worker)

    def setUp(self):
        directory = self.enterContext(TemporaryDirectory(prefix="clv-worker-"))
        self.runtime = Path(directory)

    def start_profile(self, argument, *options, input_max_bytes=None):
        profile = self.runtime / "profile.json"
        profile.write_text(json.dumps({
            "version": 1,
            "launcher": LAUNCHER,
            "worker": {"file": str(self.worker), "sha256": self.worker_pin},
            "arguments": [argument],
            **({"input_max_bytes": input_max_bytes} if input_max_bytes is not None else {}),
        }))
        self.enterContext(serve(self.runtime, "--sandbox", profile, *options))

    def test_worker_deadline_event_recovers_with_the_outcome(self):
        profile = self.runtime / "deadline.json"
        profile.write_text(json.dumps({
            "version": 1, "launcher": LAUNCHER, "arguments": ["child"],
            "worker": {"file": str(self.worker), "sha256": self.worker_pin},
        }))
        verify_worker_deadline_recovery(self.runtime, profile, daemon=DAEMON)

    def test_worker_output_limit_records_one_event(self):
        self.start_profile("flood", "--state", self.runtime / "state")
        goal = create(self.runtime)
        require(self.runtime, "goal-start", "goal", id=goal)
        self.assertEqual(await_outcome(self.runtime, goal)["state"], "output-limit")
        log = require(self.runtime, "goal-events", "goal-events", id=goal)["log"]
        self.assertEqual(log["events"], [{"sequence": 1, "category": "worker-output-limit", "reason": "limit"}])

    def test_pinned_glibc_program_reads_only_its_sealed_input(self):
        loader = Path("/lib64/ld-linux-x86-64.so.2")
        system_libc = Path("/usr/lib/x86_64-linux-gnu/libc.so.6")
        if not loader.is_file() or not system_libc.is_file():
            self.skipTest("requires an AMD64 glibc host")
        worker = self.runtime / "dynamic-worker"
        run(["cc", "-O2", "-x", "c", "-", "-o", worker], input=b"""
            #include <fcntl.h>
            #include <unistd.h>

            int main(int argc, char **argv) {
                char input[64];
                if (argc != 2 || open(argv[1], O_RDONLY) >= 0
                    || open("/lib/libc.so.6", O_WRONLY) >= 0)
                    return 1;
                int workspace = open("workspace", O_WRONLY | O_CREAT | O_EXCL, 0600);
                int source = open("/input", O_RDONLY);
                if (workspace < 0 || source < 0)
                    return 2;
                ssize_t count = read(source, input, sizeof(input));
                return count < 0 || write(1, input, count) != count;
            }
        """, check=True, timeout=15)
        hidden = self.runtime / "host-only"
        hidden.write_bytes(b"outside the sandbox")
        libc = self.runtime / "libc.so.6"
        libc.write_bytes(system_libc.read_bytes())

        def image(path):
            path = path.resolve(strict=True)
            return {"file": str(path), "sha256": sha256(path.read_bytes()).hexdigest()}

        profile = self.runtime / "dynamic.json"
        profile.write_text(json.dumps({
            "version": 1, "launcher": LAUNCHER, "worker": image(worker), "arguments": [str(hidden)],
            "glibc_runtime": {"loader": image(loader), "libraries": [{"name": "libc.so.6", "image": image(libc)}]},
        }))
        state = self.runtime / "state"
        options = ("--sandbox", profile, "--state", state)
        with serve(self.runtime, *options):
            sandbox = require(self.runtime, "features", "features")["sandbox"]
            self.assertEqual(sandbox["profile"], "linux-glibc-v1")
            # Each worker uses the verified copy even after its source changes.
            libc.write_bytes(b"different source bytes")
            goal = create(self.runtime, egress="offline")
            payload = b"sealed input through glibc"
            require(self.runtime, "goal-grant-input", "goal-input", id=goal, data_hex=payload.hex())
            require(self.runtime, "goal-start", "goal", id=goal)
            self.assertEqual(await_outcome(self.runtime, goal)["state"], "succeeded")
            reply = require(self.runtime, "goal-result", "goal-result", id=goal)
            self.assertEqual(bytes.fromhex(reply["stdout_hex"]), payload)
            require(self.runtime, "goal-close", "goal", id=goal)
            audit = require(self.runtime, "goal-audit", "goal-audit", id=goal)["packet"]["record"]
            self.assertEqual(audit["goal"]["sandbox_sha256"], sandbox["policy_sha256"])
        refused = run([DAEMON, "serve", self.runtime, *options], capture_output=True, timeout=4)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"image SHA-256 differs from the profile", refused.stderr)

    def test_linux_input_archive_is_validated_reissued_and_mounted_read_only(self):
        profile = self.runtime / "archive.json"
        profile.write_text(json.dumps({
            "version": 1, "launcher": LAUNCHER, "arguments": ["input-archive"], "input_format": "newc",
            "worker": {"file": str(self.worker), "sha256": self.worker_pin},
        }))
        state = self.runtime / "state"
        options = ("--sandbox", profile, "--state", state)
        payload = newc_archive([(b"left.txt", b"Hi "), (b"nested/right.txt", b"OS!")])
        with serve(self.runtime, *options):
            reported = require(self.runtime, "features", "features")["sandbox"]
            self.assertEqual(reported["input_format"], "newc")
            goal = create(self.runtime, egress="offline")
            denied = require(self.runtime, "goal-start", "error", id=goal)
            self.assertEqual(denied["code"], "invalid-state")
            malformed = (b"not an archive", newc_archive([(b"../outside", b"data")]),
                         newc_archive([(b"nested", b"file"), (b"nested/child", b"shadowed")]))
            for invalid in malformed:
                refused = require(self.runtime, "goal-grant-input", "error", id=goal, data_hex=invalid.hex())
                self.assertEqual(refused["code"], "invalid-request")
            approval = require(self.runtime, "goal-grant-input", "goal-input", id=goal,
                               data_hex=payload.hex())["input"]
            self.assertEqual(approval["sha256"], sha256(payload).hexdigest())
        with serve(self.runtime, *options):
            saved = require(self.runtime, "goal-input-status", "goal-input", id=goal)["input"]
            self.assertEqual(saved, approval | {"state": "discarded"})
            restored = require(self.runtime, "goal-grant-input", "goal-input", id=goal,
                               data_hex=payload.hex())["input"]
            self.assertEqual(restored["sha256"], approval["sha256"])
            self.assertNotEqual(restored["grant_id"], approval["grant_id"])
            require(self.runtime, "goal-start", "goal", id=goal)
            terminal = await_outcome(self.runtime, goal)
            self.assertEqual(terminal["state"], "succeeded")
            self.assertEqual(terminal["sandbox_sha256"], reported["policy_sha256"])
            reply = require(self.runtime, "goal-result", "goal-result", id=goal)
            self.assertEqual(bytes.fromhex(reply["stdout_hex"]), b"Hi OS!")
            require(self.runtime, "goal-close", "goal", id=goal)
            audit = require(self.runtime, "goal-audit", "goal-audit", id=goal)["packet"]["record"]
            self.assertEqual(audit["input"], restored | {"state": "dispatched"})

    @unittest.skipUnless(os.environ.get("CLV_HOSTED_DELEGATED"), "requires a delegated service")
    def test_delegated_admission_binds_the_actual_worker_domain(self):
        state = self.runtime / "state"
        profile = self.runtime / "profile.json"
        profile.write_text(json.dumps({
            "version": 1,
            "launcher": LAUNCHER,
            "worker": {"file": str(self.worker), "sha256": self.worker_pin},
            "arguments": ["burn"],
            "limits": {"tasks": 16, "memory_mib": 64, "cpu_percent": 50},
        }))
        with serve(self.runtime, "--state", state, "--sandbox", profile):
            goal = create(self.runtime, timeout_ms=3000)
            require(self.runtime, "goal-start", "goal", id=goal)
            membership = Path("/proc/self/cgroup").read_text().strip().removeprefix("0::/")
            parent = (Path("/sys/fs/cgroup") / membership).parent
            domain = parent / f"clv-goal-{goal}"
            with ledger_connection(state / "goals.sqlite3") as database:
                identity, = database.execute("SELECT identity FROM worker_domains").fetchone()
                self.assertEqual(json.loads(identity), {
                    "device": domain.stat().st_dev, "inode": domain.stat().st_ino,
                    "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                })
                require(self.runtime, "goal-cancel", "goal", id=goal)
                self.assertEqual(database.execute("SELECT count(*) FROM worker_domains").fetchone()[0], 0)
            self.assertFalse(domain.exists())

    @unittest.skipUnless(os.environ.get("CLV_HOSTED_DELEGATED"), "requires a delegated service")
    def test_restart_removes_the_interrupted_workers_recorded_domain(self):
        state = self.runtime / "state"
        profile = self.runtime / "profile.json"
        profile.write_text(json.dumps({
            "version": 1,
            "launcher": LAUNCHER,
            "worker": {"file": str(self.worker), "sha256": self.worker_pin},
            "arguments": ["burn"],
            "limits": {"tasks": 16, "memory_mib": 64, "cpu_percent": 50},
        }))
        membership = Path("/proc/self/cgroup").read_text().strip().removeprefix("0::/")
        parent = (Path("/sys/fs/cgroup") / membership).parent
        args = ("--state", state, "--sandbox", profile)
        with serve(self.runtime, *args) as daemon:
            goal = create(self.runtime, timeout_ms=3000)
            require(self.runtime, "goal-start", "goal", id=goal)
            domain = parent / f"clv-goal-{goal}"
            live = require(self.runtime, "goal-usage", "goal-usage", id=goal)
            self.assertFalse(live["complete"])
            self.assertIn("populated 1", (domain / "cgroup.events").read_text())
            daemon.kill()
            daemon.wait(timeout=3)
        self.assertTrue(domain.exists())
        with serve(self.runtime, *args):
            recovered = require(self.runtime, "goal-status", "goal", id=goal)["goal"]
            self.assertEqual(recovered["state"], "interrupted")
            final = require(self.runtime, "goal-usage", "goal-usage", id=goal)
            self.assertTrue(final["complete"])
            self.assertGreater(final["usage"]["cpu_usec"], 0)
            self.assertGreaterEqual(final["usage"]["cpu_usec"], live["usage"]["cpu_usec"])
            self.assertFalse(domain.exists())
        with serve(self.runtime, "--state", state):
            self.assertEqual(require(self.runtime, "goal-usage", "goal-usage", id=goal), final)
        with ledger_connection(state / "goals.sqlite3") as database:
            self.assertEqual(database.execute("SELECT count(*) FROM worker_domains").fetchone()[0], 0)

    def delegated_profile(self, argument, slots=2):
        profile = self.runtime / "worker.json"
        config = self.runtime / "service.json"
        profile.write_text(json.dumps({
            "version": 1, "launcher": LAUNCHER, "arguments": [argument],
            "worker": {"file": str(self.worker), "sha256": self.worker_pin},
            "limits": {"tasks": 16, "memory_mib": 64, "cpu_percent": 100},
        }))
        config.write_text(json.dumps({"version": 1, "sandbox": str(profile), "worker_slots": slots}))
        membership = Path("/proc/self/cgroup").read_text().strip().removeprefix("0::/")
        parent = (Path("/sys/fs/cgroup") / membership).parent
        return config, parent

    @unittest.skipUnless(os.environ.get("CLV_HOSTED_DELEGATED"), "requires a delegated service")
    def test_child_reservations_survive_backup_and_cancel(self):
        config, cgroups = self.delegated_profile("burn")
        state, restored = self.runtime / "state", self.runtime / "restored"

        def memory(goal, reserved):
            self.assertEqual(goal["hierarchy"]["memory"], {"limit_mib": 128, "reserved_mib": reserved})

        def parent_status():
            return require(self.runtime, "goal-status", "goal", id=parent)["goal"]

        with serve(self.runtime, "--config", config, "--state", state):
            for options in ({"child_memory_mib": 128}, {"child_cpu_ms": 800, "child_memory_mib": 63}):
                refused = require(self.runtime, "goal-create", "error", name="Refused supervisor", egress="offline", **options)
                self.assertEqual(refused["code"], "invalid-request")
            created = run([DAEMON, "goal", self.runtime, "create", "Supervisor", "--egress", "offline",
                           "--child-cpu-ms", "800", "--child-memory-mib", "128", "--timeout-ms", "2000"],
                          capture_output=True, check=True, timeout=4)
            supervisor = json.loads(created.stdout)["result"]["goal"]
            parent = supervisor["id"]
            self.assertEqual(supervisor["hierarchy"]["reserved_cpu_ms"], 0)
            memory(supervisor, 0)
            self.assertEqual(require(self.runtime, "goal-start", "error", id=parent)["code"], "forbidden")
            child = {"name": "Child work", "egress": "offline", "parent": parent, "cpu_ms": 100}
            for overrides, refusal in (
                ({"egress": "grant-controlled"}, "forbidden"),
                ({"cpu_ms": 801}, "limit"),
                ({"timeout_ms": 2001}, "limit"),
                ({"sandbox_sha256": "0" * 64}, "forbidden"),
            ):
                self.assertEqual(require(self.runtime, "goal-create", "error", **(child | overrides))["code"], refusal)
            with ledger_connection(state / "goals.sqlite3") as database:
                database.execute("""
                    CREATE TRIGGER hold_child BEFORE INSERT ON goals
                    WHEN json_extract(NEW.summary, '$.hierarchy.role') = 'child'
                    BEGIN SELECT RAISE(ABORT, 'fixture holds child admission'); END
                """)
            self.assertEqual(require(self.runtime, "goal-create", "error", **child)["code"], "unavailable")
            self.assertEqual(require(self.runtime, "goal-status", "goal", id=parent)["goal"], supervisor)
            with ledger_connection(state / "goals.sqlite3") as database:
                recorded, = database.execute("SELECT summary FROM goals WHERE id=?", (parent,)).fetchone()
                self.assertEqual(json.loads(recorded), supervisor)
                database.execute("DROP TRIGGER hold_child")
            first = require(self.runtime, "goal-create", "goal", **child)["goal"]
            second = require(self.runtime, "goal-create", "goal", **(child | {"cpu_ms": 600}))["goal"]
            for admitted in (first, second):
                self.assertEqual(admitted["hierarchy"], {"role": "child", "parent": parent, "memory_mib": 64})
                self.assertEqual(admitted["sandbox_sha256"], supervisor["sandbox_sha256"])
                self.assertEqual(admitted["timeout_ms"], 2000)
            self.assertEqual(require(self.runtime, "goal-create", "error", **(child | {"parent": first["id"]}))["code"],
                             "forbidden")

        backup = backup_and_restore(self.runtime, state, restored)
        self.assertGreaterEqual(backup["backup"]["schema"], 34)
        first, second = first["id"], second["id"]
        args = ("--config", config, "--state", restored)
        with ledger_connection(restored / "goals.sqlite3") as database:
            saved_summary, = database.execute("SELECT summary FROM goals WHERE id=?", (parent,)).fetchone()
            invalid = json.loads(saved_summary)
            invalid["hierarchy"]["memory"]["reserved_mib"] = 64
            database.execute("UPDATE goals SET summary=? WHERE id=?", (json.dumps(invalid), parent))
        with self.assertRaisesRegex(AssertionError, "invalid Hosted goal hierarchy"), serve(self.runtime, *args):
            self.fail("the daemon started with an incomplete memory reservation")
        with ledger_connection(restored / "goals.sqlite3") as database:
            database.execute("UPDATE goals SET summary=? WHERE id=?", (saved_summary, parent))

        with serve(self.runtime, *args) as daemon:
            saved = require(self.runtime, "goal-status", "goal", id=parent)["goal"]
            self.assertEqual(saved["hierarchy"]["reserved_cpu_ms"], 700)
            memory(saved, 128)
            self.assertEqual(require(self.runtime, "goal-create", "error", **(child | {"cpu_ms": 1}))["code"], "limit")
            self.assertEqual(require(self.runtime, "goal-status", "goal", id=parent)["goal"], saved)
            self.assertEqual(require(self.runtime, "goal-grant-input", "error", id=first, data_hex="ff")["code"], "forbidden")
            self.assertEqual(require(self.runtime, "publication-stage", "error", id=first, target="result")["code"], "forbidden")
            self.assertEqual(require(self.runtime, "goal-pause", "error", id=first)["code"], "forbidden")
            require(self.runtime, "goal-start", "goal", id=first)
            self.assertEqual(await_outcome(self.runtime, first)["state"], "cpu-limit")
            memory(parent_status(), 64)
            queued = require(self.runtime, "goal-create", "goal", **child)["goal"]["id"]
            memory(parent_status(), 128)
            require(self.runtime, "goal-cancel", "goal", id=queued)
            memory(parent_status(), 64)
            require(self.runtime, "goal-close", "goal", id=queued)
            require(self.runtime, "goal-forget", "goal-forgotten", id=queued)
            self.assertEqual(require(self.runtime, "goal-close", "error", id=parent)["code"], "invalid-state")
            require(self.runtime, "goal-start", "goal", id=second)
            self.assertEqual((cgroups / f"clv-goal-{second}" / "memory.max").read_text().strip(), str(64 * 1024 * 1024))
            with ledger_connection(restored / "goals.sqlite3") as database:
                database.execute("""
                    CREATE TRIGGER hold_child_cancel BEFORE UPDATE ON goals
                    WHEN json_extract(NEW.summary, '$.hierarchy.role') = 'child'
                     AND json_extract(NEW.summary, '$.state') = 'cancelled'
                    BEGIN SELECT RAISE(ABORT, 'fixture holds child cancellation'); END
                """)
            self.assertEqual(require(self.runtime, "goal-cancel", "error", id=parent)["code"], "unavailable")
            self.assertFalse((cgroups / f"clv-goal-{second}").exists())
            held = require(self.runtime, "goal-status", "goal", id=parent)["goal"]
            self.assertEqual((held["state"], held["hierarchy"]["reserved_cpu_ms"]), ("ready", 700))
            memory(held, 64)
            daemon.kill()
            daemon.wait(timeout=3)

        with serve(self.runtime, *args):
            self.assertEqual(require(self.runtime, "goal-status", "goal", id=second)["goal"]["state"], "running")
            memory(parent_status(), 64)
            self.assertEqual(require(self.runtime, "goal-close", "error", id=parent)["code"], "invalid-state")
            with ledger_connection(restored / "goals.sqlite3") as database:
                database.execute("DROP TRIGGER hold_child_cancel")
            recovered = await_outcome(self.runtime, second)
            self.assertEqual(recovered["state"], "cancelled")
            usec = require(self.runtime, "goal-usage", "goal-usage", id=second)["usage"]["cpu_usec"]
            charge = min((usec + 999) // 1000, 600)
            self.assertEqual(recovered["hierarchy"]["charged_cpu_ms"], charge)
            cancelled = require(self.runtime, "goal-cancel", "goal", id=parent)["goal"]
            self.assertEqual((cancelled["state"], cancelled["hierarchy"]["reserved_cpu_ms"]), ("cancelled", 100 + charge))
            memory(cancelled, 0)
            for goal in (parent, first, second):
                require(self.runtime, "goal-close", "goal", id=goal)
            self.assertEqual(require(self.runtime, "goal-forget", "error", id=parent)["code"], "invalid-state")
            for goal in (first, second, parent):
                audit = require(self.runtime, "goal-audit", "goal-audit", id=goal)["packet"]["record"]
                self.assertIn("hierarchy", audit["goal"])
                require(self.runtime, "goal-forget", "goal-forgotten", id=goal)

    @unittest.skipUnless(os.environ.get("CLV_HOSTED_DELEGATED"), "requires a delegated service")
    def test_failed_child_launch_settles_memory_after_rollback_refusal(self):
        config, cgroups = self.delegated_profile("burn")
        launcher = self.runtime / "fixture-bwrap"
        launcher.write_bytes(Path(LAUNCHER).read_bytes())
        launcher.chmod(0o700)
        profile = self.runtime / "worker.json"
        settings = json.loads(profile.read_bytes())
        settings["launcher"] = str(launcher)
        profile.write_text(json.dumps(settings))
        ledger = self.runtime / "state"
        with serve(self.runtime, "--config", config, "--state", ledger):
            parent = create(self.runtime, "Supervisor", egress="offline", child_cpu_ms=200, child_memory_mib=64)
            child = create(self.runtime, "Child", egress="offline", parent=parent, cpu_ms=50)
            with ledger_connection(ledger / "goals.sqlite3") as database:
                database.execute("""
                    CREATE TRIGGER hold_launch_rollback BEFORE UPDATE ON goals
                    WHEN json_extract(OLD.summary, '$.state') = 'running'
                     AND json_extract(NEW.summary, '$.state') = 'ready'
                    BEGIN SELECT RAISE(ABORT, 'fixture holds launch rollback'); END
                """)
            launcher.rename(launcher.with_suffix(".removed"))
            self.assertEqual(require(self.runtime, "goal-start", "error", id=child)["code"], "unavailable")
            failed = await_outcome(self.runtime, child)
            self.assertEqual(failed["state"], "failed")
            self.assertEqual(failed["hierarchy"]["charged_cpu_ms"], 50)
            saved = require(self.runtime, "goal-status", "goal", id=parent)["goal"]
            self.assertEqual(saved["hierarchy"]["memory"], {"limit_mib": 64, "reserved_mib": 0})
            self.assertFalse((cgroups / f"clv-goal-{child}").exists())
            with ledger_connection(ledger / "goals.sqlite3") as database:
                self.assertEqual(database.execute("SELECT COUNT(*) FROM worker_domains").fetchone()[0], 0)
                self.assertEqual(database.execute("SELECT COUNT(*) FROM pending_worker_outcomes").fetchone()[0], 0)

    @unittest.skipUnless(os.environ.get("CLV_HOSTED_DELEGATED"), "requires a delegated service")
    def test_supervisor_deadline_drains_children_when_outcome_writes_fail(self):
        config, cgroups = self.delegated_profile("burn")
        state = self.runtime / "state"
        with serve(self.runtime, "--config", config, "--state", state):
            create_options = {"egress": "offline", "name": "Supervisor"}
            for options in ({"child_deadline_ms": 1000}, {"child_cpu_ms": 3000, "child_deadline_ms": 0}):
                refused = require(self.runtime, "goal-create", "error", **(create_options | options))
                self.assertEqual(refused["code"], "invalid-request")
            created = run([DAEMON, "goal", self.runtime, "create", "Supervisor", "--egress", "offline",
                           "--child-cpu-ms", "3000", "--child-memory-mib", "128", "--child-deadline-ms", "1000"],
                          capture_output=True, check=True, timeout=4)
            supervisor = json.loads(created.stdout)["result"]["goal"]
            parent = supervisor["id"]
            child = {"egress": "offline", "parent": parent, "cpu_ms": 1400}
            queued = create(self.runtime, "Queued child", **child)
            active = create(self.runtime, "Running child", **child)
            with ledger_connection(state / "goals.sqlite3") as database:
                database.execute("""
                    CREATE TRIGGER hold_deadline_result BEFORE UPDATE ON goals
                    WHEN json_extract(NEW.summary, '$.hierarchy.role') = 'child'
                     AND json_extract(NEW.summary, '$.state') = 'timed-out'
                    BEGIN SELECT RAISE(ABORT, 'fixture holds deadline settlement'); END
                """)
            require(self.runtime, "goal-start", "goal", id=active)
            domain = cgroups / f"clv-goal-{active}"
            self.assertTrue(domain.exists())
            limit = monotonic() + 4
            while domain.exists():
                self.assertLess(monotonic(), limit, "the running child survived its supervisor deadline")
                sleep(0.02)

            held = require(self.runtime, "goal-status", "goal", id=parent)["goal"]
            self.assertEqual(held["state"], "ready")
            self.assertEqual(held["hierarchy"]["memory"]["reserved_mib"], 128)
            self.assertEqual(held["hierarchy"]["reserved_cpu_ms"], 2800)
            admission = require(self.runtime, "goal-create", "error", name="Late child", **child)
            self.assertEqual(admission["code"], "limit")
            self.assertEqual(require(self.runtime, "goal-start", "error", id=queued)["code"], "limit")
            self.assertEqual(require(self.runtime, "goal-grant-input", "error", id=parent, data_hex="ff")["code"], "limit")

            with ledger_connection(state / "goals.sqlite3") as database:
                database.execute("DROP TRIGGER hold_deadline_result")
            expired = await_outcome(self.runtime, parent, waiting=("ready",))
            self.assertEqual(expired["state"], "timed-out")
            self.assertEqual(expired["hierarchy"]["deadline"], supervisor["hierarchy"]["deadline"])
            self.assertEqual(expired["hierarchy"]["memory"]["reserved_mib"], 0)
            completed = await_outcome(self.runtime, active)
            unused = await_outcome(self.runtime, queued)
            self.assertEqual((completed["state"], unused["state"]), ("timed-out", "timed-out"))
            self.assertEqual(unused["hierarchy"]["charged_cpu_ms"], 0)
            charged = completed["hierarchy"]["charged_cpu_ms"]
            self.assertGreater(charged, 0)
            self.assertLess(charged, 1400)
            self.assertEqual(expired["hierarchy"]["reserved_cpu_ms"], charged)
            events = require(self.runtime, "goal-events", "goal-events", id=active)["log"]["events"]
            self.assertEqual([event["category"] for event in events], ["worker-deadline"])

    @unittest.skipUnless(os.environ.get("CLV_HOSTED_DELEGATED"), "requires a delegated service")
    def test_supervisor_deadline_survives_backup_and_expires_on_a_different_boot(self):
        config, _ = self.delegated_profile("burn")
        for different_boot in (False, True):
            with self.subTest(different_boot=different_boot):
                runtime = self.runtime / str(different_boot)
                runtime.mkdir(mode=0o700)
                state, restored = runtime / "state", runtime / "restored"
                with serve(runtime, "--config", config, "--state", state):
                    supervisor = require(
                        runtime, "goal-create", "goal", name="Supervisor", egress="offline",
                        child_cpu_ms=200, child_memory_mib=64, child_deadline_ms=60000 if different_boot else 1800,
                    )["goal"]
                    parent = supervisor["id"]
                    queued = create(runtime, "Queued child", egress="offline", parent=parent, cpu_ms=100)
                backup = backup_and_restore(runtime, state, restored)
                self.assertGreaterEqual(backup["backup"]["schema"], 35)
                deadline = supervisor["hierarchy"]["deadline"]
                if different_boot:
                    deadline["boot"] = "00000000-0000-0000-0000-000000000000"
                    with ledger_connection(restored / "goals.sqlite3") as database:
                        persisted, = database.execute("SELECT summary FROM goals WHERE id=?", (parent,)).fetchone()
                        changed = json.loads(persisted)
                        changed["hierarchy"]["deadline"] = deadline
                        database.execute("UPDATE goals SET summary=? WHERE id=?", (json.dumps(changed), parent))
                with serve(runtime, "--config", config, "--state", restored):
                    if not different_boot:
                        restored_parent = require(runtime, "goal-status", "goal", id=parent)["goal"]
                        self.assertEqual(restored_parent["hierarchy"]["deadline"], deadline)
                        self.assertEqual(restored_parent["hierarchy"]["memory"]["reserved_mib"], 64)
                    expired = await_outcome(runtime, parent, waiting=("ready",))
                    self.assertEqual(expired["state"], "timed-out")
                    self.assertEqual(expired["hierarchy"]["deadline"], deadline)
                    self.assertEqual(expired["hierarchy"]["reserved_cpu_ms"], 0)
                    self.assertEqual(expired["hierarchy"]["memory"]["reserved_mib"], 0)
                    self.assertEqual(await_outcome(runtime, queued)["state"], "timed-out")

    @unittest.skipUnless(os.environ.get("CLV_HOSTED_DELEGATED"), "requires a delegated service")
    def test_supervisor_child_limit_tracks_durable_live_children(self):
        config, cgroups = self.delegated_profile("burn")
        runtime = self.runtime
        state, restored = runtime / "state", runtime / "restored"
        with serve(runtime, "--config", config, "--state", state):
            refused = require(runtime, "goal-create", "error", name="Ordinary goal", egress="offline", child_limit=1)
            self.assertEqual(refused["code"], "invalid-request")
            empty = create(runtime, "No children", egress="offline", child_cpu_ms=250, child_limit=0)
            refused = require(runtime, "goal-create", "error", name="Child", egress="offline", parent=empty, cpu_ms=100)
            self.assertEqual(refused["code"], "limit")
            created = run([DAEMON, "goal", runtime, "create", "Supervisor", "--egress", "offline",
                           "--child-cpu-ms", "250", "--child-limit", "1"], capture_output=True, check=True, timeout=4)
            supervisor = json.loads(created.stdout)["result"]["goal"]
            parent = supervisor["id"]
            self.assertEqual(supervisor["hierarchy"]["child_limit"], 1)
            child = {"egress": "offline", "parent": parent, "cpu_ms": 100}
            active = create(runtime, "First child", **child)
            refused = require(runtime, "goal-create", "error", name="Excess child", **child)
            self.assertEqual(refused["code"], "limit")
        backup = backup_and_restore(runtime, state, restored)
        self.assertGreaterEqual(backup["backup"]["schema"], 36)

        with ledger_connection(restored / "goals.sqlite3") as database:
            original, = database.execute("SELECT summary FROM goals WHERE id=?", (parent,)).fetchone()
            invalid = json.loads(original)
            invalid["hierarchy"]["child_limit"] = 0
            database.execute("UPDATE goals SET summary=? WHERE id=?", (json.dumps(invalid), parent))
        args = ("--config", config, "--state", restored)
        with self.assertRaisesRegex(AssertionError, "invalid Hosted goal hierarchy"), serve(runtime, *args):
            self.fail("the daemon started with an oversubscribed supervisor")
        with ledger_connection(restored / "goals.sqlite3") as database:
            database.execute("UPDATE goals SET summary=? WHERE id=?", (original, parent))
            database.execute("""
                CREATE TRIGGER hold_child_completion BEFORE UPDATE ON goals
                WHEN json_extract(NEW.summary, '$.hierarchy.role') = 'child'
                 AND json_extract(NEW.summary, '$.state') = 'cpu-limit'
                BEGIN SELECT RAISE(ABORT, 'fixture holds child completion'); END
            """)

        with serve(runtime, *args):
            saved = require(runtime, "goal-status", "goal", id=parent)["goal"]
            self.assertEqual(saved["hierarchy"], {"role": "supervisor", "reserved_cpu_ms": 100, "child_limit": 1})
            refused = require(runtime, "goal-create", "error", name="Excess restored child", **child)
            self.assertEqual(refused["code"], "limit")
            require(runtime, "goal-start", "goal", id=active)
            domain = cgroups / f"clv-goal-{active}"
            limit = monotonic() + 4
            while domain.exists():
                self.assertLess(monotonic(), limit, "the running child did not reach its CPU limit")
                sleep(0.02)
            self.assertEqual(require(runtime, "goal-status", "goal", id=active)["goal"]["state"], "running")
            refused = require(runtime, "goal-create", "error", name="Child while outcome is pending", **child)
            self.assertEqual(refused["code"], "limit")
            with ledger_connection(restored / "goals.sqlite3") as database:
                database.execute("DROP TRIGGER hold_child_completion")
            finished = await_outcome(runtime, active)
            self.assertEqual(finished["state"], "cpu-limit")
            self.assertEqual(finished["hierarchy"]["charged_cpu_ms"], 100)
            self.assertEqual(require(runtime, "goal-status", "goal", id=parent)["goal"], saved)
            queued = create(runtime, "Second child", **child)
            require(runtime, "goal-close", "goal", id=queued)
            self.assertEqual(require(runtime, "goal-status", "goal", id=parent)["goal"], saved)
            create(runtime, "Third child", **(child | {"cpu_ms": 150}))

    @unittest.skipUnless(os.environ.get("CLV_HOSTED_DELEGATED"), "requires a delegated service")
    def test_child_releases_only_unused_cpu_when_the_outcome_commits(self):
        config, _ = self.delegated_profile("binary")
        state = self.runtime / "state"
        args = ("--config", config, "--state", state)
        with serve(self.runtime, *args) as daemon:
            parent = create(self.runtime, "Supervisor", egress="offline", child_cpu_ms=600)
            child = create(self.runtime, "Child", egress="offline", parent=parent, cpu_ms=600)
            with ledger_connection(state / "goals.sqlite3") as database:
                database.execute("""
                    CREATE TRIGGER hold_child_completion BEFORE UPDATE ON goals
                    WHEN json_extract(NEW.summary, '$.hierarchy.role') = 'child'
                     AND json_extract(NEW.summary, '$.state') = 'succeeded'
                    BEGIN SELECT RAISE(ABORT, 'fixture holds child completion'); END
                """)
            require(self.runtime, "goal-start", "goal", id=child)
            readable, _, _ = select([daemon.stderr], [], [], 4)
            self.assertTrue(readable)
            self.assertIn(b"fixture holds child completion", daemon.stderr.readline())
            refused = require(self.runtime, "goal-create", "error", name="Too early", egress="offline", parent=parent, cpu_ms=1)
            self.assertEqual(refused["code"], "limit")
            with ledger_connection(state / "goals.sqlite3") as database:
                supervisor, = database.execute("SELECT summary FROM goals WHERE id=?", (parent,)).fetchone()
                self.assertEqual(json.loads(supervisor)["hierarchy"]["reserved_cpu_ms"], 600)
                database.execute("DROP TRIGGER hold_child_completion")
            completed = await_outcome(self.runtime, child)
            elapsed = require(self.runtime, "goal-usage", "goal-usage", id=child)["usage"]["cpu_usec"]
            charge = (elapsed + 999) // 1000
            self.assertLess(charge, 600)
            self.assertEqual(completed["state"], "succeeded")
            self.assertEqual(completed["hierarchy"]["charged_cpu_ms"], charge)
        with serve(self.runtime, *args):
            available = 600 - charge
            for operation in ("goal-cancel", "goal-close"):
                next_child = create(self.runtime, "Unused allowance", egress="offline", parent=parent, cpu_ms=available)
                for _ in range(2):
                    returned = require(self.runtime, operation, "goal", id=next_child)["goal"]
                    self.assertEqual(returned["hierarchy"]["charged_cpu_ms"], 0)
                    supervisor = require(self.runtime, "goal-status", "goal", id=parent)["goal"]
                    self.assertEqual(supervisor["hierarchy"]["reserved_cpu_ms"], charge)
            require(self.runtime, "goal-close", "goal", id=child)
            require(self.runtime, "goal-forget", "goal-forgotten", id=child)
            refused = require(self.runtime, "goal-create", "error", name="Already spent", egress="offline",
                              parent=parent, cpu_ms=available + 1)
            self.assertEqual(refused["code"], "limit")

    @unittest.skipUnless(os.environ.get("CLV_HOSTED_DELEGATED"), "requires a delegated service")
    def test_child_inherits_one_sealed_supervisor_input(self):
        config, _ = self.delegated_profile("input")
        state = self.runtime / "state"
        data = b"Exact supervisor bytes\0\xff\n"
        with serve(self.runtime, "--config", config, "--state", state):
            parent = create(self.runtime, "Supervisor", egress="offline", child_cpu_ms=300)
            input = require(self.runtime, "goal-grant-input", "goal-input", id=parent, data_hex=data.hex())["input"]
            options = {"name": "Child work", "egress": "offline", "parent": parent, "cpu_ms": 100}
            wrong = "0" * 32 if input["grant_id"] != "0" * 32 else "1" * 32
            refused = require(self.runtime, "goal-create", "error", **options, parent_input=wrong)
            self.assertEqual(refused["code"], "conflict")
            self.assertEqual(require(self.runtime, "goal-status", "goal", id=parent)["goal"]["hierarchy"]["reserved_cpu_ms"], 0)
            launched = run([DAEMON, "goal", self.runtime, "create", "Child work", "--egress", "offline",
                            "--parent", parent, "--cpu-ms", "100", "--parent-input", input["grant_id"]],
                           capture_output=True, check=True, timeout=4)
            child = json.loads(launched.stdout)["result"]["goal"]
            self.assertEqual(child["hierarchy"]["source_grant_id"], input["grant_id"])
            child = child["id"]
            inherited = require(self.runtime, "goal-input-status", "goal-input", id=child)["input"]
            self.assertNotEqual(inherited["grant_id"], input["grant_id"])
            self.assertEqual(inherited, input | {"grant_id": inherited["grant_id"]})
            require(self.runtime, "goal-start", "goal", id=child)
            self.assertEqual(await_outcome(self.runtime, child)["state"], "succeeded")
            self.assertEqual(require(self.runtime, "goal-result", "goal-result", id=child)["stdout_hex"], data.hex())
            self.assertEqual(require(self.runtime, "goal-input-status", "goal-input", id=parent)["input"], input)
            require(self.runtime, "goal-close", "goal", id=child)
            audited = require(self.runtime, "goal-audit", "goal-audit", id=child)["packet"]["record"]
            self.assertEqual(audited["goal"]["hierarchy"]["source_grant_id"], input["grant_id"])
            self.assertEqual(audited["input"], inherited | {"state": "dispatched"})

    @unittest.skipUnless(os.environ.get("CLV_HOSTED_DELEGATED"), "requires a delegated service")
    def test_supervisor_revocation_drains_only_children_using_that_input(self):
        config, cgroups = self.delegated_profile("hold-input")
        state, restored = self.runtime / "state", self.runtime / "restored"
        data = b"private".hex()
        with serve(self.runtime, "--config", config, "--state", state):
            parent = create(self.runtime, egress="offline", child_cpu_ms=1600)
            input = require(self.runtime, "goal-grant-input", "goal-input", id=parent, data_hex=data)["input"]
            expected = input["grant_id"]
            options = {"egress": "offline", "parent": parent}
            user = create(self.runtime, **options, cpu_ms=1000, parent_input=expected)
            queued = create(self.runtime, **options, cpu_ms=200, parent_input=expected)
            independent = create(self.runtime, **options, cpu_ms=200)
            require(self.runtime, "goal-start", "goal", id=user)
            running_domain = cgroups / f"clv-goal-{user}"
            self.assertIn("populated 1", (running_domain / "cgroup.events").read_text())
            wrong = "0" * 32 if expected != "0" * 32 else "1" * 32
            stale = require(self.runtime, "goal-revoke-input", "error", id=parent, grant_id=wrong)
            self.assertEqual(stale["code"], "conflict")
            self.assertTrue(running_domain.exists())
            own = require(self.runtime, "goal-revoke-input", "error", id=user)
            self.assertEqual(own["code"], "forbidden")
            with ledger_connection(state / "goals.sqlite3") as database:
                database.execute("""
                    CREATE TRIGGER hold_inherited_revocation BEFORE UPDATE ON goals
                    WHEN json_extract(OLD.summary, '$.state') = 'running'
                     AND json_extract(NEW.summary, '$.state') = 'cancelled'
                     AND json_extract(NEW.summary, '$.hierarchy.source_grant_id') IS NOT NULL
                    BEGIN SELECT RAISE(ABORT, 'fixture holds inherited revocation'); END
                """)
            failed = require(self.runtime, "goal-revoke-input", "error", id=parent, grant_id=expected)
            self.assertEqual(failed["code"], "unavailable")
            self.assertFalse(running_domain.exists())
            self.assertEqual(require(self.runtime, "goal-input-status", "goal-input", id=parent)["input"], input)
            with ledger_connection(state / "goals.sqlite3") as database:
                database.execute("DROP TRIGGER hold_inherited_revocation")
            self.assertEqual(await_outcome(self.runtime, user)["state"], "cancelled")
            revoked = require(self.runtime, "goal-revoke-input", "goal-input", id=parent, grant_id=expected)["input"]
            self.assertEqual(revoked, input | {"state": "revoked"})
            self.assertFalse(running_domain.exists())
            for child in (user, queued):
                self.assertEqual(require(self.runtime, "goal-status", "goal", id=child)["goal"]["state"], "cancelled")
            self.assertEqual(require(self.runtime, "goal-status", "goal", id=independent)["goal"]["state"], "ready")
            replacement = require(self.runtime, "goal-grant-input", "goal-input", id=parent, data_hex=data)["input"]
            self.assertNotEqual(replacement["grant_id"], expected)
            recovered = create(self.runtime, **options, cpu_ms=200, parent_input=replacement["grant_id"])
        backup_and_restore(self.runtime, state, restored)
        with serve(self.runtime, "--config", config, "--state", restored):
            self.assertEqual(require(self.runtime, "goal-input-status", "goal-input", id=parent)["input"]["state"], "discarded")
            self.assertEqual(require(self.runtime, "goal-input-status", "goal-input", id=recovered)["input"]["state"], "discarded")
            self.assertEqual(require(self.runtime, "goal-start", "error", id=recovered)["code"], "invalid-state")
            self.assertEqual(require(self.runtime, "goal-grant-input", "error", id=parent, data_hex=data)["code"], "conflict")
            require(self.runtime, "goal-revoke-input", "goal-input", id=parent, grant_id=replacement["grant_id"])
            self.assertEqual(require(self.runtime, "goal-status", "goal", id=recovered)["goal"]["state"], "cancelled")
            self.assertEqual(require(self.runtime, "goal-status", "goal", id=independent)["goal"]["state"], "ready")

    @unittest.skipUnless(os.environ.get("CLV_HOSTED_DELEGATED"), "requires a delegated service")
    def test_exact_input_reissue_restores_supervisor_and_queued_children_atomically(self):
        config, _ = self.delegated_profile("input")
        state, restored = self.runtime / "state", self.runtime / "restored"
        payload = b"A retained supervisor input\x00\xfe"
        source = self.runtime / "input.bin"
        source.write_bytes(payload)
        with serve(self.runtime, "--config", config, "--state", state):
            parent = create(self.runtime, egress="offline", child_cpu_ms=500)
            input = require(self.runtime, "goal-grant-input", "goal-input", id=parent, data_hex=payload.hex())["input"]
            grant = input["grant_id"]
            options = {"egress": "offline", "parent": parent, "cpu_ms": 100, "parent_input": grant}
            finished, first, second = [create(self.runtime, **options) for _ in range(3)]
            require(self.runtime, "goal-start", "goal", id=finished)
            self.assertEqual(await_outcome(self.runtime, finished)["state"], "succeeded")
            original = {goal: require(self.runtime, "goal-input-status", "goal-input", id=goal)["input"]
                        for goal in (parent, first, second, finished)}
            independent = create(self.runtime, egress="offline", parent=parent, cpu_ms=100)
        backup_and_restore(self.runtime, state, restored)
        with serve(self.runtime, "--config", config, "--state", restored):
            for goal in (parent, first, second):
                self.assertEqual(require(self.runtime, "goal-input-status", "goal-input", id=goal)["input"],
                                 original[goal] | {"state": "discarded"})
            fields = {"id": parent, "data_hex": payload.hex(), "reissue_grant": grant}
            wrong = "0" * 32 if grant != "0" * 32 else "1" * 32
            for overrides, refusal in (({"reissue_grant": wrong}, "conflict"), ({"data_hex": "ff"}, "forbidden")):
                self.assertEqual(require(self.runtime, "goal-grant-input", "error", **(fields | overrides))["code"], refusal)
            with ledger_connection(restored / "goals.sqlite3") as database:
                database.execute("""
                    CREATE TRIGGER hold_child_reissue BEFORE UPDATE OF input ON goals
                    WHEN json_extract(NEW.summary, '$.hierarchy.role') = 'child'
                     AND json_extract(NEW.input, '$.state') = 'issued'
                    BEGIN SELECT RAISE(ABORT, 'fixture holds delegated reissue'); END
                """)
            refused = require(self.runtime, "goal-grant-input", "error", **fields)
            self.assertEqual(refused["code"], "unavailable")
            for goal in (parent, first, second):
                self.assertEqual(require(self.runtime, "goal-input-status", "goal-input", id=goal)["input"]["state"], "discarded")
            with ledger_connection(restored / "goals.sqlite3") as database:
                saved, = database.execute("SELECT input FROM goals WHERE id=?", (parent,)).fetchone()
                self.assertEqual(json.loads(saved)["state"], "discarded")
                database.execute("DROP TRIGGER hold_child_reissue")
            command = run([DAEMON, "goal", self.runtime, "grant-input", parent, source, "--reissue-grant", grant],
                          capture_output=True, check=True, timeout=4)
            self.assertEqual(json.loads(command.stdout)["result"]["input"], input)
            self.assertEqual(require(self.runtime, "goal-grant-input", "goal-input", **fields)["input"], input)
            for goal in (first, second, finished):
                self.assertEqual(require(self.runtime, "goal-input-status", "goal-input", id=goal)["input"], original[goal])
            self.assertEqual(require(self.runtime, "goal-input-status", "error", id=independent)["code"], "not-found")
            for goal in (first, second):
                require(self.runtime, "goal-start", "goal", id=goal)
                self.assertEqual(await_outcome(self.runtime, goal)["state"], "succeeded")
                self.assertEqual(require(self.runtime, "goal-result", "goal-result", id=goal)["stdout_hex"], payload.hex())
            require(self.runtime, "goal-revoke-input", "goal-input", id=parent, grant_id=grant)
            self.assertEqual(require(self.runtime, "goal-grant-input", "error", **fields)["code"], "invalid-state")

    @unittest.skipUnless(os.environ.get("CLV_HOSTED_DELEGATED"), "requires a delegated service")
    def test_child_inherits_a_validated_read_only_archive(self):
        config, _ = self.delegated_profile("input-archive")
        profile = Path(json.loads(config.read_text())["sandbox"])
        profile.write_text(json.dumps(json.loads(profile.read_text()) | {"input_format": "newc", "input_max_bytes": 512}))
        verify_child_archive_recovery(self.runtime, profile, daemon=DAEMON)

    @unittest.skipUnless(os.environ.get("CLV_HOSTED_DELEGATED"), "requires a delegated service")
    def test_select_approved_linux_profiles_and_preserve_their_checkpoint_binding(self):
        config, parent = self.delegated_profile("hold-input")
        settings = json.loads(config.read_text())
        default = Path(settings["sandbox"])
        default_plan = json.loads(default.read_text()) | {"input_max_bytes": 7}
        default.write_text(json.dumps(default_plan))
        archive = self.runtime / "archive.json"
        archive_plan = default_plan | {
            "arguments": ["input-archive"], "input_format": "newc", "input_max_bytes": 1024,
            "limits": default_plan["limits"] | {"memory_mib": 48, "cpu_ms": 120},
        }
        archive.write_text(json.dumps(archive_plan))
        args = ("--config", config, "--state", self.runtime / "state")
        payload = newc_archive([(b"left.txt", b"Hi "), (b"nested/right.txt", b"OS!")])
        archive_only = settings | {"sandbox": str(archive)}
        config.write_text(json.dumps(archive_only))
        with serve(self.runtime, *args):
            features = require(self.runtime, "features", "features")
            self.assertNotIn("additional_sandboxes", features)
            archive_pin = features["sandbox"]["policy_sha256"]
            legacy = create(self.runtime, "Ready before multiple profiles")
            require(self.runtime, "goal-grant-input", "goal-input", id=legacy, data_hex=payload.hex())
            require(self.runtime, "goal-pause", "goal", id=legacy)
            checkpoint = require(self.runtime, "checkpoint-inspect", "checkpoint", id=legacy)["checkpoint"]
            self.assertNotIn("sandbox_sha256", checkpoint["manifest"]["goal"])
            self.assertEqual(checkpoint["manifest"]["sandbox_sha256"], archive_pin)

        config.write_text(json.dumps(settings | {"additional_sandboxes": [str(default)]}))
        refused = run([DAEMON, "serve", self.runtime, *args], capture_output=True, timeout=4)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"duplicate sandbox policy digest", refused.stderr)

        config.write_text(json.dumps(settings | {"additional_sandboxes": [str(archive)]}))
        with serve(self.runtime, *args) as daemon:
            features = require(self.runtime, "features", "features")
            default_pin = features["sandbox"]["policy_sha256"]
            self.assertEqual([p["policy_sha256"] for p in features["additional_sandboxes"]], [archive_pin])
            for pin, code in (("A" * 64, "invalid-request"), ("0" * 64, "unavailable")):
                refused = require(self.runtime, "goal-create", "error", name="Unknown", sandbox_sha256=pin)
                self.assertEqual(refused["code"], code)
            refused = require(self.runtime, "goal-create", "error", name="CPU exceeds archive policy",
                              sandbox_sha256=archive_pin, cpu_ms=121)
            self.assertEqual(refused["code"], "invalid-request")
            created = run([DAEMON, "goal", self.runtime, "create", "Inspect the archive", "--egress", "offline",
                           "--sandbox-sha256", archive_pin], capture_output=True, check=True, timeout=3)
            selected = json.loads(created.stdout)["result"]["goal"]
            self.assertEqual((selected["sandbox_sha256"], selected["cpu_ms"], selected["egress"]),
                             (archive_pin, 120, "offline"))
            refused = require(self.runtime, "goal-grant-input", "error", id=selected["id"], data_hex="610a")
            self.assertEqual(refused["code"], "invalid-request")
            resumed = require(self.runtime, "goal-resume", "goal", id=legacy, generation=1,
                              checkpoint_sha256=checkpoint["sha256"])["goal"]
            self.assertEqual(resumed["sandbox_sha256"], archive_pin)
            require(self.runtime, "goal-grant-input", "goal-input", id=legacy, data_hex=payload.hex())

            holding = create(self.runtime, "Use the default sandbox")
            retired = create(self.runtime, "The same profile must still exist after restart")
            paused = create(self.runtime, "The checkpoint requires the removed profile")
            require(self.runtime, "goal-pause", "goal", id=paused)
            refused = require(self.runtime, "goal-grant-input", "error", id=holding, data_hex=payload.hex())
            self.assertEqual(refused["code"], "forbidden")
            require(self.runtime, "goal-grant-input", "goal-input", id=holding, data_hex=b"private".hex())
            started = require(self.runtime, "goal-start", "goal", id=holding)["goal"]
            self.assertEqual(started["sandbox_sha256"], default_pin)
            domain = parent / f"clv-goal-{holding}"
            require(self.runtime, "goal-start", "goal", id=legacy)
            self.assertEqual(await_outcome(self.runtime, legacy)["state"], "succeeded")
            self.assertEqual(require(self.runtime, "goal-result", "goal-result", id=legacy)["stdout_hex"],
                             b"Hi OS!".hex())
            require(self.runtime, "goal-close", "goal", id=legacy)
            audit = require(self.runtime, "goal-audit", "goal-audit", id=legacy)["packet"]["record"]
            self.assertEqual(audit["goal"]["sandbox_sha256"], archive_pin)
            self.assertEqual(audit["input"]["sha256"], sha256(payload).hexdigest())
            self.assertIn("populated 1", (domain / "cgroup.events").read_text())
            daemon.kill()
            daemon.wait(timeout=3)

        config.write_text(json.dumps(archive_only))
        with serve(self.runtime, *args):
            self.assertFalse(domain.exists())
            interrupted = require(self.runtime, "goal-status", "goal", id=holding)["goal"]
            self.assertEqual((interrupted["state"], interrupted["sandbox_sha256"]), ("interrupted", default_pin))
            self.assertTrue(require(self.runtime, "goal-usage", "goal-usage", id=holding)["complete"])
            for action, code in (("goal-start", "conflict"), ("goal-pause", "unavailable")):
                self.assertEqual(require(self.runtime, action, "error", id=retired)["code"], code)
            self.assertEqual(require(self.runtime, "goal-grant-input", "error", id=retired,
                                     data_hex="78")["code"], "unavailable")
            self.assertEqual(require(self.runtime, "goal-resume", "error", id=paused,
                                     generation=1)["code"], "unavailable")
            goal = selected["id"]
            require(self.runtime, "goal-grant-input", "goal-input", id=goal, data_hex=payload.hex())
            require(self.runtime, "goal-start", "goal", id=goal)
            result = await_outcome(self.runtime, goal)
            self.assertEqual((result["state"], result["sandbox_sha256"]), ("succeeded", archive_pin))
            self.assertEqual(require(self.runtime, "goal-result", "goal-result", id=goal)["stdout_hex"],
                             b"Hi OS!".hex())

    @unittest.skipUnless(os.environ.get("CLV_HOSTED_DELEGATED"), "requires a delegated service")
    def test_concurrent_workers_have_independent_cpu_and_admission_limits(self):
        config, parent = self.delegated_profile("burn")
        with serve(self.runtime, "--config", config, "--state", self.runtime / "state"):
            longer = create(self.runtime, "Keep running", cpu_ms=1000)
            shorter = create(self.runtime, "Exhaust a smaller budget", cpu_ms=100)
            queued = create(self.runtime, "Needs a free worker slot")
            for goal in (longer, shorter):
                require(self.runtime, "goal-start", "goal", id=goal)
            features = require(self.runtime, "features", "features")
            self.assertEqual((features["worker_slots"], features["active_workers"]), (2, 2))
            self.assertEqual(require(self.runtime, "goal-start", "error", id=queued)["code"], "limit")
            domains = {goal: parent / f"clv-goal-{goal}" for goal in (longer, shorter)}
            for group in domains.values():
                self.assertIn("populated 1", (group / "cgroup.events").read_text())
                self.assertEqual((group / "memory.max").read_text().strip(), str(64 * 1024**2))
            self.assertEqual(await_outcome(self.runtime, shorter)["state"], "cpu-limit")
            log = require(self.runtime, "goal-events", "goal-events", id=shorter)["log"]
            self.assertEqual(log["events"], [{"sequence": 1, "category": "worker-cpu-limit", "reason": "limit"}])
            self.assertFalse(domains[shorter].exists())
            self.assertTrue(domains[longer].exists())
            usage = require(self.runtime, "goal-usage", "goal-usage", id=shorter)
            self.assertTrue(usage["complete"])
            self.assertGreaterEqual(usage["usage"]["cpu_usec"], 100000)
            require(self.runtime, "goal-start", "goal", id=queued)
            require(self.runtime, "goal-cancel", "goal", id=longer)
            require(self.runtime, "goal-cancel", "goal", id=queued)
            self.assertEqual(require(self.runtime, "features", "features")["active_workers"], 0)

    @unittest.skipUnless(os.environ.get("CLV_HOSTED_DELEGATED"), "requires a delegated service")
    def test_worker_memory_limit_records_one_event(self):
        config, _ = self.delegated_profile("allocate")
        with serve(self.runtime, "--config", config, "--state", self.runtime / "state"):
            goal = create(self.runtime)
            require(self.runtime, "goal-start", "goal", id=goal)
            self.assertEqual(await_outcome(self.runtime, goal)["state"], "memory-limit")
            log = require(self.runtime, "goal-events", "goal-events", id=goal)["log"]
            self.assertEqual(log["events"], [{"sequence": 1, "category": "worker-memory-limit", "reason": "limit"}])

    @unittest.skipUnless(os.environ.get("CLV_HOSTED_DELEGATED"), "requires a delegated service")
    def test_revocation_drains_only_the_matching_concurrent_worker(self):
        config, parent = self.delegated_profile("hold-input")
        with serve(self.runtime, "--config", config, "--state", self.runtime / "state"):
            goals = [create(self.runtime, name) for name in ("Revoke this grant", "Keep this grant")]
            receipts = []
            for goal in goals:
                receipt = require(self.runtime, "goal-grant-input", "goal-input", id=goal,
                                  data_hex=b"private".hex())["input"]
                receipts.append(receipt)
                require(self.runtime, "goal-start", "goal", id=goal)
            first, second = goals
            refused = require(self.runtime, "goal-revoke-input", "error", id=first,
                              grant_id=receipts[1]["grant_id"])
            self.assertEqual(refused["code"], "conflict")
            revoked = require(self.runtime, "goal-revoke-input", "goal-input", id=first,
                              grant_id=receipts[0]["grant_id"])
            self.assertEqual(revoked["input"]["state"], "revoked")
            self.assertFalse((parent / f"clv-goal-{first}").exists())
            self.assertEqual(require(self.runtime, "goal-status", "goal", id=second)["goal"]["state"], "running")
            self.assertTrue((parent / f"clv-goal-{second}").exists())
            require(self.runtime, "goal-cancel", "goal", id=second)

    @unittest.skipUnless(os.environ.get("CLV_HOSTED_DELEGATED"), "requires a delegated service")
    def test_recover_two_interrupted_domains_in_the_same_delegated_service(self):
        config, parent = self.delegated_profile("burn")
        state = self.runtime / "state"
        args = ("--config", config, "--state", state)
        with serve(self.runtime, *args) as daemon:
            goals = [create(self.runtime, name) for name in ("First active worker", "Second active worker")]
            groups = []
            for goal in goals:
                require(self.runtime, "goal-start", "goal", id=goal)
                groups.append(parent / f"clv-goal-{goal}")
            self.assertEqual(require(self.runtime, "features", "features")["active_workers"], 2)
            daemon.kill()
            daemon.wait(timeout=3)
        self.assertTrue(all(group.exists() for group in groups))
        with serve(self.runtime, *args):
            for goal, group in zip(goals, groups, strict=True):
                interrupted = require(self.runtime, "goal-status", "goal", id=goal)["goal"]
                self.assertEqual(interrupted["state"], "interrupted")
                usage = require(self.runtime, "goal-usage", "goal-usage", id=goal)
                self.assertTrue(usage["complete"])
                self.assertGreater(usage["usage"]["cpu_usec"], 0)
                self.assertFalse(group.exists())
            self.assertEqual(require(self.runtime, "features", "features")["active_workers"], 0)

    @unittest.skipUnless(os.environ.get("CLV_HOSTED_DELEGATED"), "requires a delegated service")
    def test_graceful_stop_persists_all_active_worker_usage_before_restart(self):
        config, parent = self.delegated_profile("burn")
        state = self.runtime / "state"
        with serve(self.runtime, "--config", config, "--state", state) as daemon:
            goals = [create(self.runtime, f"Live worker {index}") for index in range(2)]
            for goal in goals:
                require(self.runtime, "goal-start", "goal", id=goal)
            self.assertEqual(require(self.runtime, "features", "features")["active_workers"], 2)
        self.assertEqual(daemon.returncode, 0)
        with ledger_connection(state / "goals.sqlite3") as database:
            for goal in goals:
                self.assertFalse((parent / f"clv-goal-{goal}").exists())
                summary, usage = database.execute("SELECT summary,usage FROM goals WHERE id=?", (goal,)).fetchone()
                self.assertEqual(json.loads(summary)["state"], "interrupted")
                self.assertGreater(json.loads(usage)["cpu_usec"], 0)

    def test_staged_publication_binds_output_and_keeps_the_destination_empty(self):
        exports = self.runtime / "exports"
        self.start_profile("binary", "--state", self.runtime / "state", "--publish-dir", exports)
        self.assertTrue(require(self.runtime, "features", "features")["publication"])
        goal_id = create(self.runtime)
        self.assertEqual(require(self.runtime, "publication-stage", "error", id=goal_id,
                                 target="note.bin")["code"], "invalid-state")
        require(self.runtime, "goal-start", "goal", id=goal_id)
        self.assertEqual(await_outcome(self.runtime, goal_id)["state"], "succeeded")
        self.assertEqual(require(self.runtime, "publication-stage", "error", id=goal_id,
                                 target="../outside")["code"], "invalid-request")
        occupied = exports / "occupied.bin"
        occupied.symlink_to(self.runtime / "never-created")
        self.assertEqual(require(self.runtime, "publication-stage", "error", id=goal_id,
                                 target=occupied.name)["code"], "conflict")
        staged = require(self.runtime, "publication-stage", "publication", id=goal_id, target="note.bin")
        receipt = staged["receipt"]
        self.assertEqual(receipt["scope"]["output_sha256"], sha256(b"\0\xff\n").hexdigest())
        self.assertEqual(receipt["scope"]["bytes"], 3)
        self.assertEqual(receipt["state"], "staged")
        self.assertEqual(require(self.runtime, "publication-stage", "publication", id=goal_id,
                                 target="note.bin"), staged)
        self.assertEqual(require(self.runtime, "publication-status", "publication", id=goal_id), staged)
        diff = require(self.runtime, "publication-diff", "publication-diff", id=goal_id)
        self.assertEqual(bytes.fromhex(diff["created_hex"]), b"\0\xff\n")
        self.assertEqual(diff["receipt"], receipt)
        self.assertFalse((exports / "note.bin").exists())

    def test_review_approval_requires_the_exact_digest(self):
        exports = self.runtime / "exports"
        self.start_profile("binary", "--state", self.runtime / "state", "--publish-dir", exports)
        goal_id = create(self.runtime)
        require(self.runtime, "goal-start", "goal", id=goal_id)
        self.assertEqual(await_outcome(self.runtime, goal_id)["state"], "succeeded")
        staged = require(self.runtime, "publication-stage", "publication", id=goal_id, target="approved.bin")
        digest = staged["receipt"]["review_sha256"]
        self.assertEqual(require(self.runtime, "publication-approve", "error", id=goal_id,
                                 review_sha256="0"*64)["code"], "forbidden")
        approved = require(self.runtime, "publication-approve", "publication", id=goal_id, review_sha256=digest)
        self.assertEqual(approved["receipt"], staged["receipt"] | {"state": "approved"})
        self.assertEqual(require(self.runtime, "publication-approve", "publication", id=goal_id,
                                 review_sha256=digest), approved)
        self.assertEqual(require(self.runtime, "publication-stage", "publication", id=goal_id,
                                 target="approved.bin"), approved)
        self.assertFalse((exports / "approved.bin").exists())

    def test_closing_or_discarding_a_review_leaves_no_publication(self):
        exports = self.runtime / "exports"
        self.start_profile("binary", "--state", self.runtime / "state", "--publish-dir", exports)
        for action in ("close", "discard"):
            goal_id = create(self.runtime)
            require(self.runtime, "goal-start", "goal", id=goal_id)
            self.assertEqual(await_outcome(self.runtime, goal_id)["state"], "succeeded")
            name = action + ".bin"
            staged = require(self.runtime, "publication-stage", "publication", id=goal_id, target=name)
            digest = staged["receipt"]["review_sha256"]
            require(self.runtime, "publication-approve", "publication", id=goal_id, review_sha256=digest)
            if action == "close":
                require(self.runtime, "goal-close", "goal", id=goal_id)
            else:
                require(self.runtime, "publication-discard", "publication", id=goal_id)
            discarded = require(self.runtime, "publication-status", "publication", id=goal_id)
            self.assertEqual(discarded["receipt"]["state"], "discarded")
            self.assertEqual(require(self.runtime, "publication-discard", "publication", id=goal_id), discarded)
            self.assertEqual(require(self.runtime, "publication-approve", "error", id=goal_id,
                                     review_sha256=digest)["code"], "invalid-state")
            self.assertFalse((exports / name).exists())

    def test_publication_creates_only_the_reviewed_file(self):
        exports = self.runtime / "exports"
        self.start_profile("binary", "--state", self.runtime / "state", "--publish-dir", exports)
        for collision in (False, True):
            goal_id = create(self.runtime)
            target = "collision.bin" if collision else "approved.bin"
            path = exports / target
            require(self.runtime, "goal-start", "goal", id=goal_id)
            self.assertEqual(await_outcome(self.runtime, goal_id)["state"], "succeeded")
            staged = require(self.runtime, "publication-stage", "publication", id=goal_id, target=target)
            digest = staged["receipt"]["review_sha256"]
            self.assertEqual(require(self.runtime, "publication-commit", "error", id=goal_id,
                                     review_sha256=digest)["code"], "invalid-state")
            require(self.runtime, "publication-approve", "publication", id=goal_id, review_sha256=digest)
            self.assertFalse(path.exists())
            if collision:
                path.write_bytes(b"existing file")
                result = require(self.runtime, "publication-commit", "error", id=goal_id, review_sha256=digest)
                self.assertEqual(result["code"], "conflict")
                self.assertEqual(path.read_bytes(), b"existing file")
            else:
                result = require(self.runtime, "publication-commit", "publication", id=goal_id, review_sha256=digest)
                self.assertEqual(result["receipt"]["state"], "published")
                self.assertEqual(path.read_bytes(), b"\0\xff\n")
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertEqual(require(self.runtime, "publication-commit", "publication", id=goal_id,
                                         review_sha256=digest), result)
            require(self.runtime, "goal-close", "goal", id=goal_id)
            status = require(self.runtime, "publication-status", "publication", id=goal_id)
            self.assertEqual(status["receipt"]["state"], "conflict" if collision else "published")

    def test_expired_publication_approval_needs_an_explicit_renewal(self):
        exports = self.runtime / "exports"
        state = self.runtime / "state"
        ledger = state / "goals.sqlite3"
        self.start_profile("binary", "--state", state, "--publish-dir", exports)
        goal = create(self.runtime)
        require(self.runtime, "goal-start", "goal", id=goal)
        self.assertEqual(await_outcome(self.runtime, goal)["state"], "succeeded")
        staged = require(self.runtime, "publication-stage", "publication", id=goal, target="verified.bin")
        fields = {"id": goal, "review_sha256": staged["receipt"]["review_sha256"]}
        approved = require(self.runtime, "publication-approve", "publication", **fields)
        with ledger_connection(ledger) as database:
            deadline, = database.execute("SELECT approval_deadline FROM publications WHERE goal_id=?", (goal,)).fetchone()
        require(self.runtime, "publication-approve", "publication", **fields)
        with ledger_connection(ledger) as database:
            self.assertEqual(database.execute("SELECT approval_deadline FROM publications WHERE goal_id=?", (goal,)).fetchone(),
                             (deadline,))
        issued = json.loads(deadline)
        for stale in (issued | {"expires_ms": 0}, issued | {"boot": "previous-boot"}, None):
            with ledger_connection(ledger) as database:
                database.execute("UPDATE publications SET approval_deadline=? WHERE goal_id=?",
                                 (json.dumps(stale) if stale is not None else None, goal))
            refused = require(self.runtime, "publication-commit", "error", **fields)
            self.assertEqual(refused["code"], "invalid-state")
            self.assertIn("approval expired or needs renewal", refused["message"])
            self.assertFalse((exports / "verified.bin").exists())
            self.assertEqual(require(self.runtime, "publication-approve", "publication", **fields), approved)
        committed = require(self.runtime, "publication-commit", "publication", **fields)
        self.assertEqual(committed["receipt"]["state"], "published")
        self.assertEqual((exports / "verified.bin").read_bytes(), b"\0\xff\n")
        self.assertEqual(require(self.runtime, "publication-commit", "publication", **fields), committed)

    def test_publication_diff_compares_a_staged_archive_with_its_sealed_input(self):
        base = newc_archive([(b"removed.txt", b"obsolete"), (b"nested/item.txt", b"old"), (b"same.txt", b"same")])
        candidate = newc_archive([(b"\xff.dat", b"new file"), (b"same.txt", b"same"), (b"nested/item.txt", b"changed")])
        base_path = self.runtime / "approved.cpio"
        base_path.write_bytes(base)
        fixture = self.runtime / "candidate.cpio"
        fixture.write_bytes(candidate)
        source = self.runtime / "archive_worker.rs"
        source.write_text('''
            use std::io::Write;

            fn main() {
                assert_eq!(std::fs::read("/input/nested/item.txt").unwrap(), b"old");
                std::io::stdout().write_all(include_bytes!("candidate.cpio")).unwrap();
            }
        ''')
        worker = self.runtime / "archive-worker"
        worker_pin = build_worker(worker, source)
        fixture.unlink()
        profile = self.runtime / "archive.json"
        profile.write_text(json.dumps({
            "version": 1, "launcher": LAUNCHER, "input_format": "newc",
            "worker": {"file": str(worker), "sha256": worker_pin},
        }))
        exports = self.runtime / "exports"
        args = ("--sandbox", profile, "--state", self.runtime / "state", "--publish-dir", exports)
        target = "reviewed.cpio"
        with serve(self.runtime, *args):
            goal = create(self.runtime, "Review an updated archive", egress="offline")
            require(self.runtime, "goal-grant-input", "goal-input", id=goal, data_hex=base.hex())
            require(self.runtime, "goal-start", "goal", id=goal)
            self.assertEqual(await_outcome(self.runtime, goal)["state"], "succeeded")
            staged = require(self.runtime, "publication-stage", "publication", id=goal, target=target)["receipt"]
            self.assertEqual(staged["scope"]["input_sha256"], sha256(base).hexdigest())
            self.assertEqual(staged["scope"]["output_sha256"], sha256(candidate).hexdigest())
            raw = require(self.runtime, "publication-diff", "publication-diff", id=goal)
            self.assertNotIn("archive_diff", raw)
            self.assertEqual(raw["created_hex"], candidate.hex())
            for value, code in (("GG", "invalid-request"), ((base + b"\x00").hex(), "forbidden")):
                refused = require(self.runtime, "publication-diff", "error", id=goal, base_archive_hex=value)
                self.assertEqual(refused["code"], code)
            reviewed = run([DAEMON, "publication", self.runtime, "diff", goal, "--base-archive", base_path],
                           capture_output=True, check=True, timeout=3)
            preview = json.loads(reviewed.stdout)["result"]
            self.assertEqual(preview["receipt"], staged)

            def measure(data):
                return {"bytes": len(data), "sha256": sha256(data).hexdigest()}

            self.assertEqual(preview["archive_diff"], [
                {"path": "nested/item.txt", "path_hex": b"nested/item.txt".hex(), "kind": "replaced",
                 "before": measure(b"old"), "after": measure(b"changed")},
                {"path": "removed.txt", "path_hex": b"removed.txt".hex(), "kind": "deleted",
                 "before": measure(b"obsolete")},
                {"path_hex": "ff2e646174", "kind": "created", "after": measure(b"new file")},
            ])
            self.assertFalse((exports / target).exists())
        with serve(self.runtime, *args):
            self.assertEqual(require(self.runtime, "publication-diff", "publication-diff", id=goal,
                                     base_archive_hex=base.hex()), preview)
            review = staged["review_sha256"]
            require(self.runtime, "publication-approve", "publication", id=goal, review_sha256=review)
            require(self.runtime, "publication-commit", "publication", id=goal, review_sha256=review)
            self.assertEqual((exports / target).read_bytes(), candidate)

    def test_recover_publication_between_sqlite_and_filesystem_steps(self):
        exports = self.runtime / "exports"
        other = self.runtime / "other"
        state = self.runtime / "state"
        profile = self.runtime / "profile.json"
        profile.write_text(json.dumps({
            "version": 1, "launcher": LAUNCHER, "arguments": ["binary"],
            "worker": {"file": str(self.worker), "sha256": self.worker_pin},
        }))
        arguments = ("--sandbox", profile, "--state", state)
        for expected in ("published", "approved", "conflict"):
            target = expected + ".bin"
            path = exports / target
            with serve(self.runtime, *arguments, "--publish-dir", exports):
                goal_id = create(self.runtime)
                require(self.runtime, "goal-start", "goal", id=goal_id)
                self.assertEqual(await_outcome(self.runtime, goal_id)["state"], "succeeded")
                staged = require(self.runtime, "publication-stage", "publication", id=goal_id, target=target)
                digest = staged["receipt"]["review_sha256"]
                approval = require(self.runtime, "publication-approve", "publication", id=goal_id,
                                   review_sha256=digest)["receipt"]
            # Recreate an on-disk intent with the destination present, absent, or occupied by another inode.
            if expected == "published":
                path.write_bytes(b"\0\xff\n")
                identity = path.stat()
            else:
                descriptor = os.open(exports, os.O_TMPFILE | os.O_RDWR, mode=0o600)
                try:
                    identity = os.fstat(descriptor)
                    if expected == "conflict":
                        path.write_bytes(b"original")
                finally:
                    os.close(descriptor)
            record = approval | {"state": "publishing", "file": {"device": identity.st_dev, "inode": identity.st_ino}}
            with ledger_connection(state / "goals.sqlite3") as database:
                database.execute("UPDATE publications SET receipt=? WHERE goal_id=?", (json.dumps(record, separators=(",", ":")), goal_id))

            snapshot = self.runtime / "unconfirmed-backup"
            archived = run([DAEMON, "backup", state, snapshot, "--publish-dir", exports],
                           capture_output=True, timeout=4)
            self.assertNotEqual(archived.returncode, 0)
            self.assertIn(b"recover the Hosted publication", archived.stderr)
            self.assertFalse(snapshot.exists())

            with serve(self.runtime, *arguments, "--publish-dir", other):
                pending = require(self.runtime, "publication-status", "publication", id=goal_id)["receipt"]
                self.assertEqual(pending["state"], "publishing")
                denied = require(self.runtime, "publication-commit", "error", id=goal_id, review_sha256=digest)
                self.assertEqual(denied["code"], "unavailable")
                self.assertFalse((other / target).exists())
            with serve(self.runtime, *arguments, "--publish-dir", exports):
                recovered = require(self.runtime, "publication-status", "publication", id=goal_id)["receipt"]
                self.assertEqual(recovered["state"], expected)
                if expected == "approved":
                    self.assertFalse(path.exists())
                    require(self.runtime, "publication-commit", "publication", id=goal_id, review_sha256=digest)
                self.assertEqual(path.read_bytes(), b"original" if expected == "conflict" else b"\0\xff\n")

    def test_each_worker_gets_a_fresh_bounded_workspace(self):
        self.start_profile("workspace")
        sandbox = require(self.runtime, "features", "features")["sandbox"]
        self.assertEqual(sandbox["workspace_bytes"], 64 * 1024)
        outputs = []
        for _ in range(2):
            goal_id = create(self.runtime)
            require(self.runtime, "goal-start", "goal", id=goal_id)
            self.assertEqual(await_outcome(self.runtime, goal_id)["state"], "succeeded")
            result = require(self.runtime, "goal-result", "goal-result", id=goal_id)
            outputs.append(bytes.fromhex(result["stdout_hex"]))
        self.assertEqual(outputs, [b"Hello from the private workspace\n"] * 2)

    def test_owner_workspace_quota_survives_backup_and_limits_writes(self):
        state = self.runtime / "state"
        restored = self.runtime / "restored"
        profile = self.runtime / "profile.json"
        profile.write_text(json.dumps({
            "version": 1, "launcher": LAUNCHER, "arguments": ["workspace-quota"],
            "worker": {"file": str(self.worker), "sha256": self.worker_pin},
        }))
        with serve(self.runtime, "--sandbox", profile, "--state", state):
            sandbox = require(self.runtime, "features", "features")["sandbox"]
            for invalid in (0, 4097, 69632):
                refused = require(self.runtime, "goal-create", "error", name="Invalid quota", workspace_bytes=invalid)
                self.assertEqual(refused["code"], "invalid-request")
            created = run([DAEMON, "goal", self.runtime, "create", "One workspace page", "--workspace-bytes", "4096"],
                          capture_output=True, check=True, timeout=3)
            narrow = json.loads(created.stdout)["result"]["goal"]
            self.assertEqual(narrow["sandbox_sha256"], sandbox["policy_sha256"])
            wide = require(self.runtime, "goal-create", "goal", name="Two workspace pages", workspace_bytes=8192)["goal"]

        backup_and_restore(self.runtime, state, restored)
        with serve(self.runtime, "--sandbox", profile, "--state", restored):
            for goal, allowance, expected in ((narrow, 4096, b"4096 28\n"), (wide, 8192, b"8192 0\n")):
                goal_id = goal["id"]
                self.assertEqual(require(self.runtime, "goal-status", "goal", id=goal_id)["goal"], goal)
                require(self.runtime, "goal-start", "goal", id=goal_id)
                finished = await_outcome(self.runtime, goal_id)
                self.assertEqual((finished["state"], finished["workspace_bytes"]), ("succeeded", allowance))
                result = require(self.runtime, "goal-result", "goal-result", id=goal_id)
                self.assertEqual(bytes.fromhex(result["stdout_hex"]), expected)
                require(self.runtime, "goal-close", "goal", id=goal_id)
                audit = require(self.runtime, "goal-audit", "goal-audit", id=goal_id)["packet"]["record"]
                self.assertEqual(audit["goal"]["workspace_bytes"], allowance)

    def test_publication_stops_when_the_configured_directory_is_replaced(self):
        exports = self.runtime / "exports"
        moved = self.runtime / "previous"
        self.start_profile("binary", "--state", self.runtime / "state", "--publish-dir", exports)
        goal_id = create(self.runtime)
        require(self.runtime, "goal-start", "goal", id=goal_id)
        self.assertEqual(await_outcome(self.runtime, goal_id)["state"], "succeeded")
        staged = require(self.runtime, "publication-stage", "publication", id=goal_id, target="note.bin")
        digest = staged["receipt"]["review_sha256"]
        require(self.runtime, "publication-approve", "publication", id=goal_id, review_sha256=digest)
        exports.rename(moved)
        exports.mkdir(mode=0o700)
        denied = require(self.runtime, "publication-commit", "error", id=goal_id, review_sha256=digest)
        self.assertEqual(denied["code"], "unavailable")
        self.assertFalse((exports / "note.bin").exists())
        self.assertFalse((moved / "note.bin").exists())

    def test_restore_cannot_rebind_an_approved_publication_to_another_directory(self):
        exports = self.runtime / "exports"
        moved = self.runtime / "original-exports"
        state = self.runtime / "state"
        restored = self.runtime / "restored"
        profile = self.runtime / "profile.json"
        profile.write_text(json.dumps({
            "version": 1, "launcher": LAUNCHER, "arguments": ["binary"],
            "worker": {"file": str(self.worker), "sha256": self.worker_pin},
        }))
        with serve(self.runtime, "--state", state, "--publish-dir", exports, "--sandbox", profile):
            goal = create(self.runtime)
            require(self.runtime, "goal-start", "goal", id=goal)
            self.assertEqual(await_outcome(self.runtime, goal)["state"], "succeeded")
            stage = require(self.runtime, "publication-stage", "publication", id=goal, target="note.bin")["receipt"]
            digest = stage["review_sha256"]
            approved = require(self.runtime, "publication-approve", "publication", id=goal, review_sha256=digest)
        backup_and_restore(self.runtime, state, restored)
        exports.rename(moved)
        exports.mkdir(mode=0o700)
        with serve(self.runtime, "--state", restored, "--publish-dir", exports):
            self.assertEqual(require(self.runtime, "publication-status", "publication", id=goal), approved)
            denied = require(self.runtime, "publication-commit", "error", id=goal, review_sha256=digest)
            self.assertIn(denied["code"], ("unavailable", "conflict"))
        self.assertFalse((exports / "note.bin").exists())
        self.assertFalse((moved / "note.bin").exists())
        exports.rename(self.runtime / "unused-exports")
        moved.rename(exports)
        with serve(self.runtime, "--state", restored, "--publish-dir", exports):
            published = require(self.runtime, "publication-commit", "publication", id=goal, review_sha256=digest)
            self.assertEqual(published["receipt"]["state"], "published")
        self.assertEqual(sha256((exports / "note.bin").read_bytes()).hexdigest(), stage["scope"]["output_sha256"])

    def test_backup_copies_only_published_bytes_at_their_reviewed_identity(self):
        exports = self.runtime / "exports"
        state = self.runtime / "state"
        backup = self.runtime / "backup"
        restored = self.runtime / "restored"
        profile = self.runtime / "profile.json"
        profile.write_text(json.dumps({
            "version": 1, "launcher": LAUNCHER, "arguments": ["binary"],
            "worker": {"file": str(self.worker), "sha256": self.worker_pin},
        }))
        with serve(self.runtime, "--state", state, "--publish-dir", exports, "--sandbox", profile):
            goal = create(self.runtime)
            require(self.runtime, "goal-start", "goal", id=goal)
            self.assertEqual(await_outcome(self.runtime, goal)["state"], "succeeded")
            receipt = require(self.runtime, "publication-stage", "publication", id=goal, target="note.bin")["receipt"]
            digest = receipt["review_sha256"]
            require(self.runtime, "publication-approve", "publication", id=goal, review_sha256=digest)
            require(self.runtime, "publication-commit", "publication", id=goal, review_sha256=digest)
            (exports / "untracked.bin").write_bytes(b"untracked")
            denied = run([DAEMON, "backup", state, backup, "--publish-dir", exports],
                         capture_output=True, timeout=3)
            self.assertNotEqual(denied.returncode, 0)
            self.assertFalse(backup.exists())
        captured = run([DAEMON, "backup", state, backup, "--publish-dir", exports],
                       capture_output=True, timeout=4, check=True)
        measured = json.loads(captured.stdout)
        self.assertEqual(measured["backup"]["version"], 2)
        self.assertEqual(measured["backup"]["publication_directory"], receipt["scope"]["directory"])
        self.assertEqual(measured["backup"]["publications"], [{
            "goal_id": goal, "target": "note.bin", "review_sha256": digest,
            "output_sha256": receipt["scope"]["output_sha256"], "bytes": 3,
        }])
        name = f"publication-{goal}.bin"
        self.assertEqual({p.name for p in backup.iterdir()}, {"backup.json", "goals.sqlite3", name})
        self.assertEqual((backup / name).read_bytes(), b"\0\xff\n")
        self.assertEqual(stat.S_IMODE((backup / name).stat().st_mode), 0o600)
        pin = measured["manifest_sha256"]
        result = run([DAEMON, "verify-backup", backup, "--sha256", pin], capture_output=True, timeout=4, check=True)
        self.assertEqual(json.loads(result.stdout), measured)
        run([DAEMON, "restore", backup, restored, "--sha256", pin], capture_output=True, timeout=4, check=True)
        authority = restored / "publication-recovery.json"
        self.assertEqual(authority.read_bytes(), (backup / "backup.json").read_bytes())
        self.assertEqual(sha256(authority.read_bytes()).hexdigest(), pin)
        self.assertEqual(stat.S_IMODE(authority.stat().st_mode), 0o600)
        self.assertEqual((restored / name).read_bytes(), (exports / "note.bin").read_bytes())
        carried = self.runtime / "carried"
        rejected = run([DAEMON, "backup", restored, carried, "--preserve-archive", "0" * 64],
                       capture_output=True, timeout=4)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertFalse(carried.exists())
        captured_again = run([DAEMON, "backup", restored, carried, "--preserve-archive", pin],
                             capture_output=True, timeout=4, check=True)
        inherited = json.loads(captured_again.stdout)["backup"]
        carried_pin = json.loads(captured_again.stdout)["manifest_sha256"]
        self.assertEqual(inherited["version"], 3)
        self.assertEqual(inherited["inherited_manifest_sha256"], pin)
        repeated = run([DAEMON, "verify-backup", carried, "--sha256", carried_pin],
                       capture_output=True, timeout=4, check=True)
        self.assertEqual(json.loads(repeated.stdout)["backup"], inherited)
        recovered_again = self.runtime / "carried-restored"
        run([DAEMON, "restore", carried, recovered_again, "--sha256", carried_pin],
            capture_output=True, timeout=4, check=True)
        self.assertEqual((recovered_again / "publication-recovery.json").read_bytes(), authority.read_bytes())
        self.assertEqual((recovered_again / name).read_bytes(), (restored / name).read_bytes())
        copied = self.runtime / "recovered.bin"
        extract = [DAEMON, "extract-publication", backup, goal, copied, "--sha256", pin, "--review-sha256"]
        rejected = run([*extract, "0" * 64], capture_output=True, timeout=4)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertFalse(copied.exists())
        saved = run([*extract, digest], capture_output=True, timeout=4, check=True)
        self.assertEqual(json.loads(saved.stdout)["publication"], measured["backup"]["publications"][0])
        self.assertEqual(copied.read_bytes(), b"\0\xff\n")
        identity = copied.stat().st_ino
        repeated = run([*extract, digest], capture_output=True, timeout=4, check=True)
        self.assertEqual(json.loads(repeated.stdout), json.loads(saved.stdout))
        self.assertEqual(copied.stat().st_ino, identity)
        copied.write_bytes(b"existing")
        refused = run([*extract, digest], capture_output=True, timeout=4)
        self.assertNotEqual(refused.returncode, 0)
        original = exports / "note.bin"
        moved = exports / "original.bin"
        original.rename(moved)
        original.write_bytes(moved.read_bytes())
        self.assertNotEqual(original.stat().st_ino, moved.stat().st_ino)
        replacement = self.runtime / "wrong-identity"
        archived = run([DAEMON, "backup", state, replacement, "--publish-dir", exports],
                       capture_output=True, timeout=4)
        self.assertNotEqual(archived.returncode, 0)
        self.assertIn(b"published file differs from its approval", archived.stderr)
        self.assertFalse(replacement.exists())

        (backup / name).write_bytes(b"bad")
        rejected = run([DAEMON, "verify-backup", backup, "--sha256", pin], capture_output=True, timeout=4)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn(b"differ from the approved output", rejected.stderr)
        missing = self.runtime / "corrupt-restoration"
        rejected = run([DAEMON, "restore", backup, missing, "--sha256", pin], capture_output=True, timeout=4)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertFalse(missing.exists())
        self.assertEqual(copied.read_bytes(), b"existing")

    def test_feed_a_published_artifact_to_a_new_goal(self):
        state = self.runtime / "state"
        exports = self.runtime / "exports"
        profile = self.runtime / "profile.json"

        def mode(argument):
            profile.write_text(json.dumps({
                "version": 1, "launcher": LAUNCHER, "arguments": [argument],
                "worker": {"file": str(self.worker), "sha256": self.worker_pin},
            }))

        args = ("--sandbox", profile, "--state", state, "--publish-dir", exports)
        mode("binary")
        with serve(self.runtime, *args):
            producer = create(self.runtime)
            require(self.runtime, "goal-start", "goal", id=producer)
            self.assertEqual(await_outcome(self.runtime, producer)["state"], "succeeded")
            stage = require(self.runtime, "publication-stage", "publication", id=producer, target="source.bin")["receipt"]
            digest = stage["review_sha256"]
            require(self.runtime, "publication-approve", "publication", id=producer, review_sha256=digest)
            require(self.runtime, "publication-commit", "publication", id=producer, review_sha256=digest)
            require(self.runtime, "goal-close", "goal", id=producer)

        mode("input")
        with serve(self.runtime, *args):
            target = create(self.runtime)
            options = {"id": target, "source_goal": producer}
            denied = require(self.runtime, "goal-grant-publication-input", "error", **options, review_sha256="0" * 64)
            self.assertEqual(denied["code"], "conflict")
            granted = run([DAEMON, "goal", self.runtime, "grant-publication-input", target, producer,
                           "--review-sha256", digest], capture_output=True, timeout=4, check=True)
            result = json.loads(granted.stdout)["result"]
            self.assertEqual(result["kind"], "goal-input")
            evidence = {"goal_id": producer, "review_sha256": digest, "target": "source.bin"}
            self.assertEqual(result["input"]["publication"], evidence)
            self.assertEqual(result["input"]["sha256"], stage["scope"]["output_sha256"])
            self.assertEqual(require(self.runtime, "goal-grant-publication-input", "goal-input",
                                     **options, review_sha256=digest), result)
            wrong_origin = require(self.runtime, "goal-grant-input", "error", id=target, data_hex="00ff0a")
            self.assertEqual(wrong_origin["code"], "invalid-state")
            claimed_goal = create(self.runtime)
            require(self.runtime, "goal-grant-publication-input", "goal-input",
                    id=claimed_goal, source_goal=producer, review_sha256=digest)
            require(self.runtime, "goal-pause", "goal", id=claimed_goal)
            checkpoint = require(self.runtime, "checkpoint-inspect", "checkpoint", id=claimed_goal)["checkpoint"]
            self.assertEqual(checkpoint["manifest"]["input"]["publication"], evidence)
            pin = checkpoint["sha256"]
            claimed = require(self.runtime, "checkpoint-claim", "checkpoint",
                              id=claimed_goal, generation=1, checkpoint_sha256=pin)["checkpoint"]["claim"]

        with serve(self.runtime, *args):
            require(self.runtime, "goal-resume", "goal", id=claimed_goal, generation=1,
                    checkpoint_sha256=pin, claim_id=claimed["id"])
            direct = require(self.runtime, "goal-grant-input", "error", id=claimed_goal, data_hex="00ff0a")
            self.assertEqual(direct["code"], "forbidden")
            require(self.runtime, "goal-grant-publication-input", "goal-input",
                    id=claimed_goal, source_goal=producer, review_sha256=digest)
            require(self.runtime, "goal-start", "goal", id=claimed_goal)
            self.assertEqual(await_outcome(self.runtime, claimed_goal)["state"], "succeeded")
            refused = require(self.runtime, "goal-grant-input", "error", id=target, data_hex="00ff0a")
            self.assertEqual(refused["code"], "forbidden")
            reissued = require(self.runtime, "goal-grant-publication-input", "goal-input",
                               **options, review_sha256=digest)
            self.assertEqual(reissued["input"]["publication"], evidence)
            self.assertNotEqual(reissued["input"]["grant_id"], result["input"]["grant_id"])
            (exports / "source.bin").write_bytes(b"changed after admission")
            require(self.runtime, "goal-start", "goal", id=target)
            self.assertEqual(await_outcome(self.runtime, target)["state"], "succeeded")
            output = require(self.runtime, "goal-result", "goal-result", id=target)
            staged = require(self.runtime, "publication-stage", "publication", id=target, target="result.bin")["receipt"]
            self.assertEqual(staged["scope"]["input_publication"], evidence)
            self.assertEqual(staged["scope"]["input_sha256"], result["input"]["sha256"])
            self.assertEqual(bytes.fromhex(output["stdout_hex"]), b"\0\xff\n")

            require(self.runtime, "goal-close", "goal", id=target)
            packet = require(self.runtime, "goal-audit", "goal-audit", id=target)["packet"]
            path = self.runtime / "downstream-audit.json"
            path.write_text(json.dumps({"version": 1, "result": {"kind": "goal-audit", "packet": packet}}))
            verified = run([DAEMON, "verify-audit", path, "--sha256", packet["sha256"]],
                           capture_output=True, timeout=4, check=True)
            self.assertEqual(json.loads(verified.stdout)["goal"], target)
            upstream = run([DAEMON, "goal", self.runtime, "audit", producer],
                           capture_output=True, timeout=4, check=True)
            source_audit = self.runtime / "source-audit.json"
            source_audit.write_bytes(upstream.stdout)
            upstream_pin = json.loads(upstream.stdout)["result"]["packet"]["sha256"]
            command = [DAEMON, "verify-audit", path, "--sha256", packet["sha256"],
                       "--source-audit", source_audit, "--source-sha256"]
            verified = run([*command, upstream_pin], capture_output=True, timeout=4, check=True)
            source = json.loads(verified.stdout)
            self.assertEqual(source["source_goal"], producer)
            self.assertEqual(source["source_review_sha256"], digest)
            self.assertEqual(source["input_sha256"], result["input"]["sha256"])
            wrong = run([*command, "0" * 64], capture_output=True, timeout=4)
            self.assertNotEqual(wrong.returncode, 0)
            packet["record"]["input"]["publication"]["review_sha256"] = "0" * 64
            record = json.dumps(packet["record"], separators=(",", ":"), ensure_ascii=False).encode()
            packet["sha256"] = sha256(b"clavenar-hosted-audit-v1\0" + record).hexdigest()
            path.write_text(json.dumps({"version": 1, "result": {"kind": "goal-audit", "packet": packet}}))
            refused = run([DAEMON, "verify-audit", path, "--sha256", packet["sha256"]],
                          capture_output=True, timeout=4)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn(b"audit failed verification", refused.stderr)

        with serve(self.runtime, *args):
            current = require(self.runtime, "goal-audit", "goal-audit", id=target)["packet"]
            self.assertEqual(current["record"]["input"]["publication"], evidence)

        with ledger_connection(state / "goals.sqlite3") as database:
            row, = database.execute("SELECT input FROM goals WHERE id=?", (target,)).fetchone()
            malformed = json.loads(row)
            malformed["publication"]["review_sha256"] = "f" * 64
            database.execute("UPDATE goals SET input=? WHERE id=?", (json.dumps(malformed), target))
        reopened = run([DAEMON, "serve", self.runtime, *args], capture_output=True, timeout=4)
        self.assertNotEqual(reopened.returncode, 0)
        self.assertIn(b"stored input differs from its original publication", reopened.stderr)

    def test_feed_an_archived_publication_to_a_new_goal(self):
        state = self.runtime / "state"
        backup = self.runtime / "backup"
        restored = self.runtime / "restored"
        exports = self.runtime / "initial-exports"
        next_exports = self.runtime / "successor-exports"
        profile = self.runtime / "profile.json"
        settings = {"version": 1, "launcher": LAUNCHER, "arguments": ["binary"],
                    "worker": {"file": str(self.worker), "sha256": self.worker_pin}}
        profile.write_text(json.dumps(settings))
        with serve(self.runtime, "--state", state, "--publish-dir", exports, "--sandbox", profile):
            producer = create(self.runtime)
            require(self.runtime, "goal-start", "goal", id=producer)
            self.assertEqual(await_outcome(self.runtime, producer)["state"], "succeeded")
            stage = require(self.runtime, "publication-stage", "publication", id=producer, target="source.bin")["receipt"]
            digest = stage["review_sha256"]
            require(self.runtime, "publication-approve", "publication", id=producer, review_sha256=digest)
            require(self.runtime, "publication-commit", "publication", id=producer, review_sha256=digest)
            require(self.runtime, "goal-close", "goal", id=producer)
        profile.write_text(json.dumps(settings | {"arguments": ["input"]}))
        with serve(self.runtime, "--state", state, "--publish-dir", exports, "--sandbox", profile):
            pending = create(self.runtime, "Pause on an approved live source")
            require(self.runtime, "goal-grant-publication-input", "goal-input", id=pending,
                    source_goal=producer, review_sha256=digest)
            require(self.runtime, "goal-pause", "goal", id=pending)
            paused = require(self.runtime, "checkpoint-inspect", "checkpoint", id=pending)["checkpoint"]
            live_pin = paused["sha256"]
            live_claim = require(self.runtime, "checkpoint-claim", "checkpoint", id=pending, generation=1,
                                 checkpoint_sha256=live_pin)["checkpoint"]["claim"]["id"]

        captured = run([DAEMON, "backup", state, backup, "--publish-dir", exports],
                       capture_output=True, timeout=4, check=True)
        pin = json.loads(captured.stdout)["manifest_sha256"]
        run([DAEMON, "restore", backup, restored, "--sha256", pin], capture_output=True, timeout=4, check=True)
        (exports / "source.bin").unlink()
        profile.write_text(json.dumps(settings | {"arguments": ["input"]}))
        args = "--state", restored, "--publish-dir", next_exports, "--sandbox", profile
        with serve(self.runtime, *args):
            target = create(self.runtime)
            operation = {"id": target, "source_goal": producer, "review_sha256": digest}
            missing = require(self.runtime, "goal-grant-publication-input", "error", **operation)
            self.assertEqual(missing["code"], "unavailable")
            refused = require(self.runtime, "goal-grant-publication-input", "error",
                              **operation, archive_manifest_sha256="bad")
            self.assertEqual(refused["code"], "invalid-request")
            wrong = require(self.runtime, "goal-grant-publication-input", "error",
                            **operation, archive_manifest_sha256="0" * 64)
            self.assertEqual(wrong["code"], "conflict")
            payload = restored / f"publication-{producer}.bin"
            original = payload.with_suffix(".original")
            payload.rename(original)
            payload.symlink_to(original)
            symlinked = require(self.runtime, "goal-grant-publication-input", "error",
                                **operation, archive_manifest_sha256=pin)
            self.assertEqual(symlinked["code"], "conflict")
            payload.unlink()
            payload.write_bytes(b"bad")
            payload.chmod(0o600)
            damaged = require(self.runtime, "goal-grant-publication-input", "error",
                              **operation, archive_manifest_sha256=pin)
            self.assertEqual(damaged["code"], "conflict")
            original.replace(payload)
            command = [DAEMON, "goal", self.runtime, "grant-publication-input", target, producer,
                       "--review-sha256", digest, "--archive-sha256"]
            rejected = run([*command, "no-digest"], capture_output=True, timeout=4)
            self.assertNotEqual(rejected.returncode, 0)
            accepted = run([*command, pin], capture_output=True, timeout=4, check=True)
            issued = json.loads(accepted.stdout)["result"]
            self.assertEqual(issued["kind"], "goal-input")
            evidence = {"goal_id": producer, "review_sha256": digest, "target": "source.bin",
                        "archive_manifest_sha256": pin}
            self.assertEqual(issued["input"]["publication"], evidence)
            require(self.runtime, "goal-pause", "goal", id=target)
            frozen = require(self.runtime, "checkpoint-inspect", "checkpoint", id=target)["checkpoint"]
            self.assertEqual(frozen["manifest"]["input"]["publication"], evidence)
            checkpoint_sha = frozen["sha256"]
            claim = require(self.runtime, "checkpoint-claim", "checkpoint", id=target, generation=1,
                            checkpoint_sha256=checkpoint_sha)["checkpoint"]["claim"]["id"]
        carried, second = self.runtime / "carried-archive", self.runtime / "second-restore"
        captured_again = run([DAEMON, "backup", restored, carried, "--preserve-archive", pin],
                             capture_output=True, timeout=4, check=True)
        repacked = json.loads(captured_again.stdout)
        second_pin = repacked["manifest_sha256"]
        self.assertNotEqual(second_pin, pin)
        run([DAEMON, "restore", carried, second, "--sha256", second_pin],
            capture_output=True, timeout=4, check=True)
        self.assertEqual((second / "publication-recovery.json").read_bytes(),
                         (backup / "backup.json").read_bytes())
        args = tuple(second if value == restored else value for value in args)
        with serve(self.runtime, *args):
            require(self.runtime, "goal-resume", "goal", id=target, generation=1,
                    checkpoint_sha256=checkpoint_sha, claim_id=claim)
            direct = require(self.runtime, "goal-grant-input", "error", id=target, data_hex="00ff0a")
            self.assertEqual(direct["code"], "forbidden")
            wrong_scope = require(self.runtime, "goal-grant-publication-input", "error",
                                  **operation, archive_manifest_sha256=second_pin)
            self.assertEqual(wrong_scope["code"], "conflict")
            reacquired = require(self.runtime, "goal-grant-publication-input", "goal-input",
                                 **operation, archive_manifest_sha256=pin)
            self.assertEqual(reacquired["input"]["publication"], evidence)
            self.assertNotEqual(issued["input"]["grant_id"], reacquired["input"]["grant_id"])
            require(self.runtime, "goal-start", "goal", id=target)
            self.assertEqual(await_outcome(self.runtime, target)["state"], "succeeded")
            output = require(self.runtime, "goal-result", "goal-result", id=target)
            self.assertEqual(bytes.fromhex(output["stdout_hex"]), b"\0\xff\n")
            require(self.runtime, "goal-resume", "goal", id=pending, generation=1,
                    checkpoint_sha256=live_pin, claim_id=live_claim)
            switched = require(self.runtime, "goal-grant-publication-input", "goal-input", id=pending,
                               source_goal=producer, review_sha256=digest, archive_manifest_sha256=pin)
            self.assertEqual(switched["input"]["publication"], evidence)
            require(self.runtime, "goal-start", "goal", id=pending)
            self.assertEqual(await_outcome(self.runtime, pending)["state"], "succeeded")
            counterpart = require(self.runtime, "goal-result", "goal-result", id=pending)
            self.assertEqual(counterpart["stdout_hex"], output["stdout_hex"])
            stage = require(self.runtime, "publication-stage", "publication", id=target, target="successor.bin")["receipt"]
            self.assertEqual(stage["scope"]["input_publication"], evidence)

            require(self.runtime, "goal-close", "goal", id=target)
            audits = []
            for goal in (target, producer):
                packet = run([DAEMON, "goal", self.runtime, "audit", goal],
                             capture_output=True, timeout=4, check=True).stdout
                path = self.runtime / f"{goal}.audit.json"
                path.write_bytes(packet)
                audits.append((path, json.loads(packet)["result"]["packet"]["sha256"]))
            (target_audit, target_sha), (source_audit, source_sha) = audits
            verified = [DAEMON, "verify-audit", target_audit, "--sha256", target_sha,
                        "--source-audit", source_audit, "--source-sha256", source_sha, "--backup"]
            receipt = run([*verified, backup], capture_output=True, timeout=4, check=True)
            self.assertEqual(json.loads(receipt.stdout)["archive_manifest_sha256"], pin)
            carried_receipt = run([*verified, carried, "--backup-sha256", second_pin],
                                  capture_output=True, timeout=4, check=True)
            self.assertEqual(json.loads(carried_receipt.stdout), json.loads(receipt.stdout))
            wrong_archive = run([*verified, carried, "--backup-sha256", pin], capture_output=True, timeout=4)
            self.assertNotEqual(wrong_archive.returncode, 0)
            (backup / f"publication-{producer}.bin").write_bytes(b"bad")
            refused = run([*verified, backup], capture_output=True, timeout=4)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn(b"differ from the approved output", refused.stderr)

    def test_publication_review_can_require_confirmed_mcp_evidence(self):
        exports = self.runtime / "exports"
        agents = self.runtime / "agents.json"
        with mcp_search_fixture() as (port, calls):
            agents.write_text(json.dumps({"version": 1, "agents": [{
                "name": "greeting", "workflow": "find-greeting@2", "model_tokens": 64,
                "provider": {"kind": "mock", "action": "search", "prompt_tokens": 8, "generation_tokens": 4},
                "mcp": {"tool": "text.search@1", "protocol": "2025-11-25", "port": port, "calls": 1},
            }]}))
            self.start_profile("input", "--state", self.runtime / "state", "--publish-dir", exports,
                               "--agents", agents, "--broker", ROOT / "hosted/broker_effect.py")
            definition, = require(self.runtime, "definitions", "definitions")["agents"]
            goal_id = create(self.runtime, definition=definition["pin"])
            plan, tool = "1" * 32, "2" * 32
            require(self.runtime, "model-reserve", "model-operation", id=goal_id, request_id=plan, tokens=12)
            require(self.runtime, "model-dispatch", "model-operation", id=goal_id, request_id=plan)
            require(self.runtime, "tool-reserve", "tool-operation", id=goal_id, request_id=tool, plan_id=plan)
            require(self.runtime, "tool-dispatch", "tool-operation", id=goal_id, request_id=tool)
            deadline = monotonic() + 4
            while require(self.runtime, "tool-status", "tool-operation", id=goal_id,
                          request_id=tool)["operation"]["state"] == "dispatched":
                self.assertLess(monotonic(), deadline)
                sleep(0.02)

            grant = require(self.runtime, "goal-grant-tool-input", "goal-input", id=goal_id, request_id=tool)
            self.assertEqual(grant["input"]["sha256"], sha256(HOST_SEARCH_TEXT).hexdigest())
            self.assertEqual(grant["input"]["tool"]["request_id"], tool)
            self.assertEqual(require(self.runtime, "goal-grant-input", "error", id=goal_id,
                                     data_hex=HOST_SEARCH_TEXT.hex())["code"], "invalid-state")
            require(self.runtime, "goal-start", "goal", id=goal_id)
            self.assertEqual(await_outcome(self.runtime, goal_id)["state"], "succeeded")
            denied = require(self.runtime, "publication-stage", "error", id=goal_id, target="greeting.txt",
                             tool_request_id="3"*32)
            self.assertEqual(denied["code"], "forbidden")
            staged = require(self.runtime, "publication-stage", "publication", id=goal_id, target="greeting.txt",
                             tool_request_id=tool)["receipt"]
            evidence = staged["scope"]["tool"]
            self.assertEqual(evidence, {"request_id": tool, "plan_id": plan, "result_sha256": sha256(HOST_SEARCH_TEXT).hexdigest()})
            require(self.runtime, "publication-approve", "publication", id=goal_id,
                    review_sha256=staged["review_sha256"])
            published = require(self.runtime, "publication-commit", "publication", id=goal_id,
                                review_sha256=staged["review_sha256"])["receipt"]
            self.assertEqual(published["scope"]["tool"], evidence)
            self.assertEqual((exports / "greeting.txt").read_bytes(), HOST_SEARCH_TEXT)
            self.assertEqual(len(calls), 1)

    def test_denial_threshold_previews_then_drains_a_running_worker(self):
        self.start_profile("hold-input", "--state", self.runtime / "state")
        for mode, revoked in (("preview", False), ("revoke-input", True)):
            goal_id = create(self.runtime)
            original = require(self.runtime, "goal-grant-input", "goal-input", id=goal_id, data_hex=b"private".hex())
            require(self.runtime, "goal-start", "goal", id=goal_id)
            rule = {"category": "input-grant", "reason": "invalid-request", "threshold": 16, "mode": mode}
            require(self.runtime, "reflex-arm", "reflex-watch", id=goal_id, rule=rule)
            for _ in range(15):
                denied = require(self.runtime, "goal-grant-input", "error", id=goal_id, data_hex="Z")
                self.assertEqual(denied["code"], "invalid-request")
            self.assertEqual(require(self.runtime, "goal-status", "goal", id=goal_id)["goal"]["state"], "running")
            for _ in range(17):
                require(self.runtime, "goal-grant-input", "error", id=goal_id, data_hex="Z")
            receipt = require(self.runtime, "reflex-status", "reflex-watch", id=goal_id)["watch"]
            self.assertTrue(receipt["prediction"]["would_drain_worker"])
            self.assertEqual(receipt["prediction"]["grant_id"], original["input"]["grant_id"])
            metrics = require(self.runtime, "reflex-metrics", "reflex-metrics", id=goal_id)["metrics"]
            self.assertEqual((metrics["matching"], metrics["coalesced"], metrics["snapshots"], metrics["applied_actions"]),
                             (32, 31, 1, int(revoked)))
            status = require(self.runtime, "goal-input-status", "goal-input", id=goal_id)["input"]
            self.assertEqual(status["state"], "revoked" if revoked else "dispatched")
            if revoked:
                self.assertEqual(receipt["action"], "applied")
                self.assertEqual(await_outcome(self.runtime, goal_id)["outcome"], "revoked")
            else:
                self.assertNotIn("action", receipt)
                self.assertEqual(require(self.runtime, "goal-status", "goal",
                                         id=goal_id)["goal"]["state"], "running")
                require(self.runtime, "goal-cancel", "goal", id=goal_id)
            require(self.runtime, "goal-close", "goal", id=goal_id)
            final = require(self.runtime, "reflex-collect", "reflex-watch", id=goal_id,
                            generation=receipt["generation"])["watch"]
            self.assertEqual(final, receipt | {"state": "collected", "counter_end": 32})

    def test_publication_provenance_includes_the_approved_sandbox_policy(self):
        state = self.runtime / "state"
        exports = self.runtime / "exports"
        settings = self.runtime / "profile.json"
        profile = {"version": 1, "launcher": LAUNCHER, "arguments": ["binary"],
                   "worker": {"file": str(self.worker), "sha256": self.worker_pin}}
        args = "--sandbox", settings, "--state", state, "--publish-dir", exports
        settings.write_text(json.dumps(profile))
        with serve(self.runtime, *args):
            goal_id = create(self.runtime)
            policy = require(self.runtime, "features", "features")["sandbox"]["policy_sha256"]
            require(self.runtime, "goal-start", "goal", id=goal_id)
            self.assertEqual(await_outcome(self.runtime, goal_id)["sandbox_sha256"], policy)
        settings.write_text(json.dumps(profile | {"arguments": ["workspace"]}))
        with serve(self.runtime, *args):
            current = require(self.runtime, "features", "features")["sandbox"]
            self.assertEqual(current["worker_sha256"], self.worker_pin)
            self.assertNotEqual(current["policy_sha256"], policy)
            staged = require(self.runtime, "publication-stage", "publication", id=goal_id, target="wrapped.bin")
            self.assertEqual(staged["receipt"]["scope"]["sandbox_sha256"], policy)

    def test_checkpoint_resume_requires_the_same_sandbox_policy(self):
        state = self.runtime / "state"
        settings = self.runtime / "profile.json"
        profile = {"version": 1, "launcher": LAUNCHER, "arguments": ["binary"],
                   "worker": {"file": str(self.worker), "sha256": self.worker_pin}}
        args = "--sandbox", settings, "--state", state
        settings.write_text(json.dumps(profile))
        with serve(self.runtime, *args):
            goal_id = create(self.runtime)
            require(self.runtime, "goal-pause", "goal", id=goal_id)
            sha = require(self.runtime, "checkpoint-inspect", "checkpoint", id=goal_id)["checkpoint"]["sha256"]
        for change in ({"arguments": ["workspace"]}, {"input_max_bytes": 4}):
            settings.write_text(json.dumps(profile | change))
            with serve(self.runtime, *args):
                rejected = require(self.runtime, "goal-resume", "error", id=goal_id,
                                   generation=1, checkpoint_sha256=sha)
                self.assertEqual(rejected["code"], "unavailable")
                self.assertIn("sandbox policy", rejected["message"])
        settings.write_text(json.dumps(profile))
        with serve(self.runtime, *args):
            self.assertEqual(require(self.runtime, "goal-resume", "goal", id=goal_id,
                                     generation=1, checkpoint_sha256=sha)["goal"]["state"], "ready")

    def test_reissue_checkpoint_input_only_with_the_original_contents(self):
        state = self.runtime / "state"
        settings = self.runtime / "profile.json"
        profile = {"version": 1, "launcher": LAUNCHER, "arguments": ["input"],
                   "worker": {"file": str(self.worker), "sha256": self.worker_pin}}
        args = "--sandbox", settings, "--state", state
        settings.write_text(json.dumps(profile))
        wire = b"original snapshot"
        with serve(self.runtime, *args):
            goal_id = create(self.runtime)
            original = require(self.runtime, "goal-grant-input", "goal-input", id=goal_id, data_hex=wire.hex())
            require(self.runtime, "goal-pause", "goal", id=goal_id)
        with serve(self.runtime, *args):
            require(self.runtime, "goal-resume", "goal", id=goal_id, generation=1)
            blocked = require(self.runtime, "goal-grant-input", "error", id=goal_id, data_hex=b"other snapshot".hex())
            self.assertEqual(blocked["code"], "forbidden")
            restored = require(self.runtime, "goal-grant-input", "goal-input", id=goal_id, data_hex=wire.hex())
            self.assertEqual(restored["input"]["sha256"], original["input"]["sha256"])
            self.assertNotEqual(restored["input"]["grant_id"], original["input"]["grant_id"])
            require(self.runtime, "goal-start", "goal", id=goal_id)
            self.assertEqual(await_outcome(self.runtime, goal_id)["state"], "succeeded")
            result = require(self.runtime, "goal-result", "goal-result", id=goal_id)
            self.assertEqual(bytes.fromhex(result["stdout_hex"]), wire)

    def test_launch_rechecks_checkpoint_policy_and_required_input(self):
        state = self.runtime / "state"
        settings = self.runtime / "profile.json"
        profile = {"version": 1, "launcher": LAUNCHER, "arguments": ["input"],
                   "worker": {"file": str(self.worker), "sha256": self.worker_pin}}
        args = "--sandbox", settings, "--state", state
        settings.write_text(json.dumps(profile))
        with serve(self.runtime, *args):
            goal_id = create(self.runtime)
            require(self.runtime, "goal-grant-input", "goal-input", id=goal_id, data_hex="aacc")
            require(self.runtime, "goal-pause", "goal", id=goal_id)
            require(self.runtime, "goal-resume", "goal", id=goal_id, generation=1)
        settings.write_text(json.dumps(profile | {"arguments": ["workspace"]}))
        with serve(self.runtime, *args):
            require(self.runtime, "goal-grant-input", "goal-input", id=goal_id, data_hex="aacc")
            wrong = require(self.runtime, "goal-start", "error", id=goal_id)
            self.assertIn("sandbox policy", wrong["message"])
        settings.write_text(json.dumps(profile))
        with serve(self.runtime, *args):
            require(self.runtime, "goal-grant-input", "goal-input", id=goal_id, data_hex="aacc")
            require(self.runtime, "goal-revoke-input", "goal-input", id=goal_id)
            missing = require(self.runtime, "goal-start", "error", id=goal_id)
            self.assertIn("checkpoint input", missing["message"])
            require(self.runtime, "goal-grant-input", "goal-input", id=goal_id, data_hex="aacc")
            require(self.runtime, "goal-start", "goal", id=goal_id)
            self.assertEqual(await_outcome(self.runtime, goal_id)["state"], "succeeded")

    def test_worker_reads_only_the_sealed_input(self):
        self.check_sealed_input()

    def test_offline_worker_uses_the_same_sealed_input_contract(self):
        self.check_sealed_input(egress="offline")

    def check_sealed_input(self, **options):
        self.start_profile("input")
        goal_id = create(self.runtime, **options)
        original = b"Hello from Hosted\0\xff"
        received = require(self.runtime, "goal-grant-input", "goal-input", id=goal_id, data_hex=original.hex())
        self.assertEqual(received["input"]["sha256"], sha256(original).hexdigest())
        require(self.runtime, "goal-start", "goal", id=goal_id)
        self.assertEqual(await_outcome(self.runtime, goal_id)["state"], "succeeded")
        result = require(self.runtime, "goal-result", "goal-result", id=goal_id)
        self.assertEqual(bytes.fromhex(result["stdout_hex"]), original)
        received = require(self.runtime, "goal-input-status", "goal-input", id=goal_id)
        self.assertEqual(received["input"]["state"], "dispatched")

    def test_profile_bounds_sealed_input_before_issuing_a_grant(self):
        self.start_profile("input", input_max_bytes=4)
        goal_id = create(self.runtime)
        sandbox = require(self.runtime, "features", "features")["sandbox"]
        self.assertEqual(sandbox["input_max_bytes"], 4)
        denied = require(self.runtime, "goal-grant-input", "error", id=goal_id, data_hex=b"fives".hex())
        self.assertEqual(denied["code"], "forbidden")
        missing = require(self.runtime, "goal-input-status", "error", id=goal_id)
        self.assertEqual(missing["code"], "not-found")
        require(self.runtime, "goal-grant-input", "goal-input", id=goal_id, data_hex=b"four".hex())
        require(self.runtime, "goal-start", "goal", id=goal_id)
        self.assertEqual(await_outcome(self.runtime, goal_id)["state"], "succeeded")
        result = require(self.runtime, "goal-result", "goal-result", id=goal_id)
        self.assertEqual(bytes.fromhex(result["stdout_hex"]), b"four")

    def test_worker_result_survives_restart(self):
        state = self.runtime / "state"
        profile = self.runtime / "profile.json"
        profile.write_text(json.dumps({
            "version": 1, "launcher": LAUNCHER, "arguments": ["binary"],
            "worker": {"file": str(self.worker), "sha256": self.worker_pin},
        }))
        with serve(self.runtime, "--sandbox", profile, "--state", state) as process:
            goal_id = create(self.runtime)
            require(self.runtime, "goal-start", "goal", id=goal_id)
            self.assertEqual(await_outcome(self.runtime, goal_id)["state"], "succeeded")
            result = require(self.runtime, "goal-result", "goal-result", id=goal_id)
            self.assertEqual(bytes.fromhex(result["stdout_hex"]), b"\0\xff\n")
            process.kill()
            process.wait(timeout=3)
        with serve(self.runtime, "--state", state):
            self.assertEqual(require(self.runtime, "goal-result", "goal-result", id=goal_id), result)
            require(self.runtime, "goal-close", "goal", id=goal_id)
            self.assertEqual(require(self.runtime, "goal-result", "goal-result", id=goal_id), result)

    def test_worker_outcome_retries_before_exposing_the_result(self):
        profile = self.runtime / "profile.json"
        profile.write_text(json.dumps({
            "version": 1, "launcher": LAUNCHER, "arguments": ["binary"],
            "worker": {"file": str(self.worker), "sha256": self.worker_pin},
        }))
        verify_worker_outcome_retry(self.runtime, profile, b"\0\xff\n", daemon=DAEMON)

    def test_completed_worker_outcome_survives_restart_before_its_commit(self):
        profile = self.runtime / "profile.json"
        settings = {
            "version": 1, "launcher": LAUNCHER, "arguments": ["input"],
            "worker": {"file": str(self.worker), "sha256": self.worker_pin},
        }
        if os.environ.get("CLV_HOSTED_DELEGATED"):
            settings["limits"] = {"tasks": 16, "memory_mib": 64, "cpu_percent": 50}
        profile.write_text(json.dumps(settings))
        payload = b"sealed worker result"
        verify_worker_outcome_retry(self.runtime, profile, payload, daemon=DAEMON, stdin=payload,
                                    restore_pending_backup=True)

    def test_interrupted_worker_is_never_relaunched(self):
        state = self.runtime / "state"
        profile = self.runtime / "profile.json"
        profile.write_text(json.dumps({
            "version": 1, "launcher": LAUNCHER, "arguments": ["child"],
            "worker": {"file": str(self.worker), "sha256": self.worker_pin},
        }))
        with serve(self.runtime, "--sandbox", profile, "--state", state) as process:
            goal_id = create(self.runtime)
            require(self.runtime, "goal-start", "goal", id=goal_id)
            process.kill()
            process.wait(timeout=3)
        with serve(self.runtime, "--sandbox", profile, "--state", state):
            goal = require(self.runtime, "goal-status", "goal", id=goal_id)["goal"]
            self.assertEqual(goal["outcome"], "interrupted")
            self.assertEqual(require(self.runtime, "goal-start", "error", id=goal_id)["code"], "invalid-state")

    def test_static_worker_uses_the_default_syscall_filter(self):
        self.start_profile("seccomp")
        goal_id = create(self.runtime)
        require(self.runtime, "goal-start", "goal", id=goal_id)
        self.assertEqual(await_outcome(self.runtime, goal_id)["state"], "succeeded")
        output = require(self.runtime, "goal-result", "goal-result", id=goal_id)["stdout_hex"]
        self.assertEqual(bytes.fromhex(output), b"Socket creation refused\n")

    def test_revoke_a_running_workers_input(self):
        self.start_profile("hold-input")
        goal_id = create(self.runtime)
        require(self.runtime, "goal-grant-input", "goal-input", id=goal_id, data_hex=b"private".hex())
        require(self.runtime, "goal-start", "goal", id=goal_id)
        receipt = require(self.runtime, "goal-revoke-input", "goal-input", id=goal_id)
        self.assertEqual(receipt["input"]["state"], "revoked")
        self.assertEqual(await_outcome(self.runtime, goal_id)["state"], "revoked")
        result = require(self.runtime, "goal-result", "error", id=goal_id)
        self.assertEqual(result["code"], "invalid-state")


if __name__ == "__main__":
    build_daemon()
    unittest.main()
