"""Run the native release's bounded Wasm module in a real Hosted sandbox."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory

from test_clavenard import BUILD, ROOT, await_outcome, build_daemon, create, require, serve
from qemu_artifacts import build_wasm_fixture, build_wasm_module


def build_runner():
    run(["cargo", "rustc", "--locked", "-p", "clavenard", "--bin", "clavenar-wasm-worker",
         "--target-dir", BUILD, "--release", "--", "-C", "target-feature=+crt-static",
         "-C", "strip=symbols"], cwd=ROOT, check=True)
    return BUILD / "release" / "clavenar-wasm-worker"


def execute(runtime, launcher, worker, module, arguments, state, output, exit_code, *, pinned=False, stdin=None):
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
    with serve(runtime, "--sandbox", profile):
        if pinned:
            sandbox = require(runtime, "features", "features")["sandbox"]
            assert sandbox["module_sha256"] == module_sha256, sandbox
            path.write_bytes(b"changed after daemon startup")
        goal = create(runtime)
        payload = stdin if pinned else module
        if payload is not None:
            grant = require(runtime, "goal-grant-input", "goal-input", id=goal,
                            data_hex=payload.hex())["input"]
            assert grant["sha256"] == sha256(payload).hexdigest()
        require(runtime, "goal-start", "goal", id=goal)
        summary = await_outcome(runtime, goal)
        assert summary["state"] == state and summary["exit_code"] == exit_code, summary
        assert summary["worker_sha256"] == worker_sha256, summary
        observed = require(runtime, "goal-result", "goal-result", id=goal)
        assert bytes.fromhex(observed["stdout_hex"]) == output, observed


def verify(launcher):
    build_daemon()
    worker = build_runner()
    with TemporaryDirectory(prefix="clv-hosted-wasm-") as directory:
        runtime = Path(directory)
        module = build_wasm_module(runtime, "text_rank", ROOT / "userspace/portable/text_rank.rs").read_bytes()
        execute(runtime, launcher, worker, module, ["run", "4", "1"], "succeeded", b"\x09\x00\x00\x00", 0)
        execute(runtime, launcher, worker, module, ["run", "4"], "failed", b"", 1)
        execute(runtime, launcher, worker, module, ["--fuel", "1", "run", "4", "1"], "failed", b"", 2)
        execute(runtime, launcher, worker, module, ["--fuel", "1025", "run", "4", "1"], "failed", b"", 1)
        command = build_wasm_fixture(runtime, "command").read_bytes()
        execute(runtime, launcher, worker, command, ["command", "hey"], "failed", b"exit!\n", 116)
        execute(runtime, launcher, worker, command, ["--fuel", "1", "command", "hey"], "failed", b"", 2)
        execute(runtime, launcher, worker, command, ["command", "a" * 64], "failed", b"", 1)
        execute(runtime, launcher, worker, module, ["--module", "run", "4", "1"],
                "succeeded", b"\x09\x00\x00\x00", 0, pinned=True)
        stdin = build_wasm_fixture(runtime, "stdin").read_bytes()
        execute(runtime, launcher, worker, stdin, ["--module", "run-stdin", "0"],
                "succeeded", (69).to_bytes(4, "little"), 0, pinned=True, stdin=b"ABCD")
        execute(runtime, launcher, worker, stdin, ["--module", "run-stdin", "0"],
                "failed", b"", 1, pinned=True)
        execute(runtime, launcher, worker, stdin, ["--module", "run-stdin", "0"],
                "failed", b"", 1, pinned=True, stdin=b"A" * 65)
        return {"module_sha256": sha256(module).hexdigest(), "result": 9}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bubblewrap", type=Path, default=Path("/usr/bin/bwrap"))
    args = parser.parse_args()
    print(json.dumps(verify(args.bubblewrap)))
