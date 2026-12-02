"""Verify direct Linux execution with a real local Ollama model and MCP server."""

import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
from time import monotonic, sleep

from hosted_package import add_package_arguments, checked_package
from test_clavenard import DAEMON, ROOT, await_outcome, build_daemon, build_worker, create, require, serve


def settled(runtime, kind, goal, request):
    deadline = monotonic() + 30
    while True:
        reply = require(runtime, f"{kind}-status", f"{kind}-operation", id=goal, request_id=request)
        if reply["operation"]["state"] != "dispatched":
            return reply
        if monotonic() >= deadline:
            raise AssertionError(reply)
        sleep(0.05)


def verify(launcher, model, ollama_port, mcp_port, expected, *, resources, checkpoint=False, audit=False, hosted_bundle=None):
    if hosted_bundle:
        executable = hosted_bundle / "bin/clavenard"
        broker = hosted_bundle / "hosted/broker_effect.py"
    else:
        build_daemon()
        executable = DAEMON
        broker = ROOT / "hosted/broker_effect.py"
    with TemporaryDirectory(prefix="clv-hosted-organizer-") as directory:
        runtime = Path(directory)
        worker = runtime / "worker"
        profile = runtime / "profile.json"
        state = runtime / "state"
        exports = runtime / "published"
        agents = runtime / "agents.json"
        token_budget = 2080
        sandbox = {"version": 1, "launcher": str(launcher), "arguments": ["input"],
                   "worker": {"file": str(worker), "sha256": build_worker(worker)}}
        if resources:
            sandbox["limits"] = {"tasks": 16, "memory_mib": 64, "cpu_percent": 50, "cpu_ms": 150}
        profile.write_text(json.dumps(sandbox))
        agents.write_text(json.dumps({"version": 1, "agents": [{
            "name": "organizer", "workflow": "find-greeting@2", "model_tokens": token_budget,
            "provider": {"kind": "ollama-local", "model": model, "port": ollama_port},
            "mcp": {"tool": "text.search@1", "protocol": "2025-11-25", "port": mcp_port, "calls": 1},
        }]}))
        plan, tool = "1" * 32, "2" * 32
        args = ("--state", state, "--agents", agents, "--sandbox", profile,
                "--broker", broker, "--publish-dir", exports)
        checkpoint_digest = None
        with ExitStack() as daemon:
            daemon.enter_context(serve(runtime, *args, daemon=executable))
            definition, = require(runtime, "definitions", "definitions")["agents"]
            goal = create(runtime, "Review the local greeting", definition=definition["pin"])
            require(runtime, "model-reserve", "model-operation", id=goal, request_id=plan, tokens=token_budget)
            require(runtime, "model-dispatch", "model-operation", id=goal, request_id=plan)
            model_receipt = settled(runtime, "model", goal, plan)
            decision = model_receipt["operation"]
            assert decision["state"] == "completed" and decision["result"]["action"] == "search", decision
            measured = decision["result"]["prompt_tokens"] + decision["result"]["generation_tokens"]
            assert 0 < measured == decision["charged_tokens"] <= token_budget, decision

            require(runtime, "tool-reserve", "tool-operation", id=goal, request_id=tool, plan_id=plan)
            require(runtime, "tool-dispatch", "tool-operation", id=goal, request_id=tool)
            tool_receipt = settled(runtime, "tool", goal, tool)
            search = tool_receipt["operation"]
            assert search["state"] == "completed" and search["charged_calls"] == 1, search
            assert search["result"]["text"] == expected, search

            grant = require(runtime, "goal-grant-tool-input", "goal-input", id=goal, request_id=tool)
            digest = sha256(expected.encode()).hexdigest()
            assert grant["input"]["sha256"] == digest, grant
            if checkpoint:
                paused = require(runtime, "goal-pause", "goal", id=goal)["goal"]
                generation = paused["checkpoint_generation"]
                manifest = require(runtime, "checkpoint-inspect", "checkpoint", id=goal)["checkpoint"]
                checkpoint_digest = manifest["sha256"]
                proof = {"generation": generation, "checkpoint_sha256": checkpoint_digest}
                claim = require(runtime, "checkpoint-claim", "checkpoint", id=goal, **proof)
                daemon.close()
                daemon.enter_context(serve(runtime, *args, daemon=executable))
                assert require(runtime, "checkpoint-inspect", "checkpoint", id=goal) == claim
                assert require(runtime, "goal-status", "goal", id=goal)["goal"] == paused
                resumed = require(runtime, "goal-resume", "goal", id=goal,
                                  claim_id=claim["checkpoint"]["claim"]["id"], **proof)
                assert resumed["goal"]["state"] == "ready"
                discarded = require(runtime, "goal-input-status", "goal-input", id=goal)["input"]
                assert discarded == grant["input"] | {"state": "discarded"}
                restored = require(runtime, "goal-grant-tool-input", "goal-input", id=goal, request_id=tool)
                assert restored["input"] == grant["input"] | {"grant_id": restored["input"]["grant_id"]}
                assert restored["input"]["grant_id"] != grant["input"]["grant_id"]
                assert require(runtime, "model-dispatch", "model-operation",
                               id=goal, request_id=plan) == model_receipt
                assert require(runtime, "tool-dispatch", "tool-operation",
                               id=goal, request_id=tool) == tool_receipt

            require(runtime, "goal-start", "goal", id=goal)
            completed = await_outcome(runtime, goal)
            assert completed["state"] == "succeeded"
            assert completed["worker_sha256"] == sandbox["worker"]["sha256"], completed
            if resources:
                usage = require(runtime, "goal-usage", "goal-usage", id=goal)
                assert usage["complete"] and usage["usage"]["cpu_usec"] > 0, usage

            path = exports / "greeting.txt"
            stage = require(runtime, "publication-stage", "publication", id=goal,
                            target=path.name, tool_request_id=tool)["receipt"]
            assert stage["scope"]["worker_sha256"] == completed["worker_sha256"], stage
            assert stage["scope"]["input_sha256"] == digest, stage
            diff = require(runtime, "publication-diff", "publication-diff", id=goal)
            assert bytes.fromhex(diff["created_hex"]) == expected.encode(), diff
            assert diff["receipt"] == stage and not path.exists(), diff
            approval = stage["review_sha256"]
            require(runtime, "publication-approve", "publication", id=goal, review_sha256=approval)
            assert not path.exists()
            published = require(runtime, "publication-commit", "publication", id=goal, review_sha256=approval)
            assert published["receipt"]["state"] == "published" and path.read_bytes() == expected.encode()
            final = require(runtime, "goal-close", "goal", id=goal)

        audit_digest = None
        audit_path = runtime / "audit.json"
        with serve(runtime, "--state", state, "--publish-dir", exports, daemon=executable):
            assert require(runtime, "goal-status", "goal", id=goal) == final
            assert require(runtime, "model-status", "model-operation", id=goal, request_id=plan) == model_receipt
            assert require(runtime, "tool-status", "tool-operation", id=goal, request_id=tool) == tool_receipt
            assert require(runtime, "publication-status", "publication", id=goal) == published
            assert path.read_bytes() == expected.encode()

            if audit:
                packet = require(runtime, "goal-audit", "goal-audit", id=goal)["packet"]
                audit_digest = packet["sha256"]
                receipt = packet["record"]
                assert receipt["goal"] == final["goal"]
                assert receipt["output"]["sha256"] == digest
                assert receipt["publication"] == published["receipt"]
                if checkpoint:
                    assert receipt["checkpoint"] == {
                        "sha256": checkpoint_digest, "generation": generation, "claim": "consumed",
                    }
                export = run([executable, "goal", runtime, "audit", goal], capture_output=True,
                             check=True, timeout=3)
                audit_path.write_bytes(export.stdout)

        if audit:
            verification = run([executable, "verify-audit", audit_path, "--sha256", audit_digest],
                               capture_output=True, check=True, timeout=3)
            assert json.loads(verification.stdout)["goal"] == goal

        return {"goal": goal, "measured_tokens": measured, "confirmed_tool_calls": 1,
                "worker_sha256": sandbox["worker"]["sha256"], "output_sha256": digest,
                "review_sha256": approval, "resource_accounting": resources,
                "checkpoint_sha256": checkpoint_digest, "audit_sha256": audit_digest}


if __name__ == "__main__":
    arguments = argparse.ArgumentParser(description=__doc__)
    arguments.add_argument("--bubblewrap", type=Path, default=Path("/usr/bin/bwrap"))
    arguments.add_argument("--ollama-model", required=True)
    arguments.add_argument("--ollama-port", type=int, default=11434)
    arguments.add_argument("--mcp-port", type=int, required=True)
    arguments.add_argument("--expected-text", default="Hello from MCP")
    arguments.add_argument("--resources", action="store_true", help="use a delegated cgroup v2 service")
    arguments.add_argument("--checkpoint", action="store_true", help="resume after a daemon restart")
    arguments.add_argument("--audit", action="store_true", help="verify the closed audit offline")
    add_package_arguments(arguments)
    args = arguments.parse_args()
    print(json.dumps(verify(args.bubblewrap, args.ollama_model, args.ollama_port, args.mcp_port,
                            args.expected_text, resources=args.resources, checkpoint=args.checkpoint, audit=args.audit,
                            hosted_bundle=checked_package(arguments, args))))
