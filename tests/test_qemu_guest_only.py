"""Exercise native guest-only boundaries, goal monitors and durable recovery in QEMU."""

from contextlib import closing, contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
from select import select
from signal import SIGKILL
import socket
import sqlite3
from struct import pack, pack_into, unpack, unpack_from
from subprocess import run
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic, sleep
import unittest
from unittest.mock import patch
from zlib import crc32


ROOT = Path(__file__).resolve().parents[1]
TARGET_DIR = ROOT / "target"
HOST_BRIDGE = ROOT / "platforms" / "qemu-riscv64-virt" / "host_bridge.py"
sys.path.insert(0, str(HOST_BRIDGE.parent))
from qemu_native import TARGETS, dump_virt_dtb, virtio
from boot_bundle import PORTABLE_MAX_FUEL, PORTABLE_MODULE_BYTES, PORTABLE_STDIN_BYTES

ARCH = os.getenv("CLV_TEST_ARCH", "rv64")
ACCEL = os.getenv("CLV_AMD64_ACCEL", "tcg") if ARCH == "amd64" else "tcg"
TARGET = TARGETS[ARCH]
KERNEL = TARGET_DIR / TARGET / "release" / "clavenar-kernel"

import bridge_protocol as bridge
import host_bridge
from native_policy import CASES as NATIVE_POLICY_CASES, source_identity, write_report
from network_fixture import check_ethernet_echo
from qemu_monitor import block_stats, qmp_session
from qemu_shell import PROMPT, SHELL_TIMEOUT, QemuShell
from ollama_backend import read_decision
from qemu_artifacts import build_cargo_example as compile_example, build_wasm_fixture, build_wasm_module, newc_archive

BROKER_REQUESTS_SQL = "SELECT state, max_units, used_units FROM requests"
CHECKPOINT_REQUESTS_SQL = "SELECT session_id, request_id, state, max_units, used_units, reply FROM requests"

PROTECTED_PATH = "/notes.txt"
PROTECTED_TEXT = b"Hello from the guest-only check"
BOOT_PROTECTED_PATH = "/guest-only.txt"
BOOT_PROTECTED_TEXT = b"Hello from guest-only RamFS"
HELLO_TEXT = b"Hello from RamFS"
HELLO_GREETING = b"Hello from user mode"
HOST_SEARCH_TEXT = b"Hello from MCP"
WASM_CONSTANT_MODULE = "0061736d010000000105016000017f030201000707010372756e00000a06010400412a0b"
WASM_SUBTRACT_MODULE = "0061736d0100000001070160027f7f017f030201000707010372756e00000a09010700200020016b0b"
LOCAL_CHECKPOINT_COMMAND = "agent run --checkpoint hello --mock find-greeting@2"
HOST_CHECKPOINT_COMMAND = "agent run --checkpoint hello --plan find-greeting@7"
LOCAL_CHECKPOINT_LEGACY_BYTES = 93
LOCAL_CHECKPOINT_CPU_BYTES = 32


def with_firmware_reservation(blob, start, size):
    total, structure, strings, reservations = unpack_from(">IIII", blob, 4)
    result = bytearray(blob)
    entry = pack(">QQ", start, size)
    result[reservations:reservations] = entry
    for position, offset in ((4, total), (8, structure), (12, strings)):
        pack_into(">I", result, position, offset + len(entry))
    return result


def build_cargo_example(target_dir, example):
    return compile_example(target_dir, example, target=TARGET)


def shell_program_archive(image):
    archive = image.with_suffix(".cpio")
    archive.write_bytes(newc_archive(((b"external.elf", image.read_bytes()),)))
    return archive


def shell_instruction_clock(shift):
    if ACCEL == "kvm":
        return ()  # KVM uses a hardware timer and does not support -icount.
    # Pace idle time while the guest waits for host input. With sleep=off, QEMU
    # can jump to the far-future machine timer when the prompt parks.
    return "-icount", f"shift={shift},align=off,sleep=on"


def build_kernel(target_dir, *, feature=None, profile="release", arch=ARCH):
    env = os.environ.copy()
    env.pop("CLV_NET_PROFILE", None)
    target = TARGETS[arch]
    args = [
        "cargo", "rustc", "--locked", "--manifest-path", "native/kernel/Cargo.toml",
        "--target", target, "--target-dir", target_dir, "--profile", profile,
    ]
    if feature is not None:
        args.extend(["--features", feature])
    if arch == "rv64":
        args.extend(["--", "-C", f"link-arg=-T{ROOT / 'native/linker/riscv64.ld'}", "-C", "link-arg=--no-relax"])
    run(args, cwd=ROOT, env=env, check=True)
    output = "debug" if profile == "dev" else profile
    return target_dir / target / output / "clavenar-kernel"


def build_external_probe(path, *, writable=False, read_file=False, source="tests/fixtures/external_probe.rs"):
    linker = "external.ld" if writable or read_file else "user.ld"
    args = [
        "rustc", "--edition", "2024", "--target", TARGET, "-C", "panic=abort", "-C", "opt-level=s",
        "-C", "relocation-model=static", "-C", f"link-arg=-T{ROOT / 'userspace' / linker}",
        "-C", "link-arg=--defsym=USER_IMAGE_MAX_BYTES=65536",
        "-C", "link-arg=--no-relax", "-C", "link-arg=--strip-all",
    ]
    if writable or read_file:
        args.extend(("--cfg", "external_data"))
    if read_file:
        args.extend(("--cfg", "external_file"))
    run([*args, source, "-o", str(path)], cwd=ROOT, check=True)


@contextmanager
def mcp_search_fixture(*, drop_reply=False, before_tool_reply=None, tool_name="text.search"):
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path != "/mcp":
                self.send_error(404)
                return
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            method = request["method"]
            if method == "tools/call":
                calls.append((request["id"], request["params"]))
                if before_tool_reply is not None:
                    before_tool_reply()
                if drop_reply:
                    self.close_connection = True
                    return
                result = {"content": [{"type": "text", "text": HOST_SEARCH_TEXT.decode("ascii")}]}
            elif method == "notifications/initialized":
                self.send_response(202)
                self.end_headers()
                return
            elif method == "initialize":
                result = {
                    "protocolVersion": request["params"]["protocolVersion"],
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "clavenar-test", "version": "1"},
                }
            elif method == "tools/list":
                tool = {
                    "name": tool_name,
                    "inputSchema": {
                        "type": "object",
                        "properties": {"pattern": {"type": "string"}},
                        "required": ["pattern"],
                    },
                }
                result = {"tools": [tool]}
            else:
                self.send_error(400)
                return
            reply = json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        def log_message(self, _format, *_args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        thread.start()
        try:
            yield server.server_port, calls
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def ollama_plan_fixture(actions):
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/api/status":
                self.send_error(404)
                return
            self.reply({"cloud": {"disabled": True}})

        def do_POST(self):
            if self.path != "/api/chat" or len(calls) >= len(actions):
                self.send_error(400)
                return
            choice = actions[len(calls)]
            calls.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.reply({
                "done": True,
                "done_reason": "stop",
                "message": {"content": json.dumps({"action": choice})},
                "prompt_eval_count": 7,
                "eval_count": 2,
            })

        def reply(self, body):
            payload = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *_):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        thread.start()
        try:
            yield server.server_port, calls
        finally:
            server.shutdown()
            thread.join()


class OllamaPlannerTest(unittest.TestCase):
    def test_rejects_tool_calls_attached_to_a_valid_decision(self):
        message = {"content": '{"action":"search"}'}
        reply = {"done_reason": "stop", "message": message}
        self.assertEqual(read_decision(reply), "search")
        message["tool_calls"] = []
        self.assertEqual(read_decision(reply), "search")

        message["tool_calls"] = [
            {"function": {"name": "text.search", "arguments": {"pattern": "Hello"}}}
        ]
        self.assertIsNone(read_decision(reply))
        for malformed in ("", {}, False):
            with self.subTest(tool_calls=malformed):
                message["tool_calls"] = malformed
                self.assertIsNone(read_decision(reply))


class HostJournalTest(unittest.TestCase):
    def test_host_request_receipt_requires_same_service(self):
        with TemporaryDirectory(prefix="clavenar-host-selector-") as directory:
            path = Path(directory) / "broker.sqlite3"
            session = "1" * 32
            request = bridge.HostRequest(5, bridge.MOCK_GREETING)
            reply = bridge.Reply(bridge.SEARCH_GREETING)
            dispatched = []

            def dispatch(operation):
                dispatched.append(operation)
                return host_bridge.RequestResult(reply, 1)

            service = host_bridge.Service(dispatch, 2)
            with closing(sqlite3.connect(path, isolation_level=None)) as db:
                journal = host_bridge.Journal(db)
                journal.create_session(session, 2, None, None)
                self.assertEqual(journal.handle_request(session, request, service), reply)

            with closing(sqlite3.connect(path, isolation_level=None)) as db:
                journal = host_bridge.Journal(db)
                self.assertEqual(journal.handle_request(session, request, service), reply)
                changed = request._replace(selector=bridge.MODEL_GREETING)
                with self.assertRaisesRegex(ValueError, "changed its owner or service"):
                    journal.handle_request(session, changed, service)
                self.assertEqual(db.execute("SELECT selector, used_units FROM requests").fetchall(),
                                 [(bridge.MOCK_GREETING, 1)])
            self.assertEqual(dispatched, [f"{session}/0000000000000005"])

    def test_host_replay_checks_service_and_reads_legacy_recording(self):
        with TemporaryDirectory(prefix="clavenar-replay-selector-") as directory:
            path = Path(directory) / "broker.sqlite3"
            session = "2" * 32
            plan = bridge.HostRequest(3, bridge.COMBINED_PLAN, 1, 2)
            tool = bridge.HostRequest(4, bridge.COMBINED_TOOL, 1, 2)
            plan_reply = bridge.Reply(bridge.SEARCH_GREETING)
            tool_reply = bridge.Reply(bridge.TOOL_OK, HOST_SEARCH_TEXT)

            def dispatch(_operation):
                return host_bridge.RequestResult(plan_reply, host_bridge.TokenUsage(3, 1))

            service = host_bridge.Service(dispatch, host_bridge.MAX_TOKENS)
            search = host_bridge.Service(lambda _: host_bridge.RequestResult(tool_reply, 1), 1)

            def expect_replay():
                replay = host_bridge.load_goal_replay(path, session, "1")
                self.assertEqual(replay.plan.reply, plan_reply)
                self.assertEqual(replay.tool.reply, tool_reply)

            with closing(sqlite3.connect(path, isolation_level=None)) as db:
                journal = host_bridge.Journal(db)
                journal.create_session(session, host_bridge.MAX_TOKENS, "fixture", 1)
                self.assertEqual(journal.handle_request(session, plan, service), plan_reply)
                self.assertEqual(journal.handle_request(session, tool, search), tool_reply)
                expect_replay()

                update_selector = "UPDATE requests SET selector = ? WHERE request_id = ?"
                for request in (plan, tool):
                    request_id = f"{request.request_id:016x}"
                    db.execute(update_selector, (bridge.MODEL_GREETING, request_id))
                    with self.assertRaisesRegex(ValueError, "wrong service selector"):
                        host_bridge.load_goal_replay(path, session, "1")
                    db.execute(update_selector, (request.selector, request_id))

                db.execute("ALTER TABLE requests DROP COLUMN selector")
                expect_replay()
                host_bridge.Journal(db)
                self.assertEqual(db.execute("SELECT selector FROM requests").fetchall(), [(None,), (None,)])
                expect_replay()


class GuestOnlyShellTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        build_kernel(TARGET_DIR)

    @contextmanager
    def boot_shell(self, journal=None, *, read_only=False, broker_args=(), kernel=KERNEL,
                   qemu_args=(), pass_fds=()):
        with closing(QemuShell(
            journal, read_only=read_only, broker_args=broker_args, kernel=kernel, qemu_args=qemu_args,
            pass_fds=pass_fds,
        )) as self.shell:
            boot = self.shell.read_prompt("boot")
            self.assertIn(b"Clavenar kernel booted", boot)
            self.assertIn(b"Sv39 paging enabled" if ARCH == "rv64" else b"W^X enabled", boot)
            yield boot

    def expect_line(self, command, line):
        output = self.shell.command(command)
        self.assertIn(line, output.splitlines(), f"{command!r} returned {output!r}")
        return output

    def test_unoptimized_kernel_boots(self):
        kernel = build_kernel(TARGET_DIR, profile="dev")
        with self.boot_shell(kernel=kernel):
            self.expect_line("cat /hello.txt", HELLO_TEXT)
        with TemporaryDirectory(prefix="clv-unoptimized-initrd-") as work:
            root = Path(work)
            journal, archive = root / "tree.img", root / "portable.cpio"
            journal.write_bytes(b"CLVRNM08".ljust(17 * 512, b"\0"))
            files = [(f"wasm/sample-{index}.bin".encode("ascii"), b"debug boot\r\n") for index in range(13)]
            archive.write_bytes(newc_archive(files))
            with self.boot_shell(journal, kernel=kernel, qemu_args=("-initrd", archive)) as boot:
                self.assertIn(b"durable rename journal ready", boot.splitlines())
                self.expect_line("cat /initrd/sample-12.bin", b"debug boot")

    @unittest.skipUnless(ARCH == "rv64", "requires the RV64 floating-point context")
    def test_rv64_floating_point_state_survives_preemption_and_relaunch(self):
        with TemporaryDirectory(prefix="clv-rv64-fp-") as temporary:
            directory = Path(temporary)
            probe = build_cargo_example(directory, "simd_probe").read_bytes()
            archive = directory / "float.cpio"
            archive.write_bytes(newc_archive(((b"external.elf", probe), (b"external2.elf", probe))))
            with self.boot_shell(qemu_args=("-initrd", archive)) as boot:
                self.assertIn(b"RV64 floating-point context enabled", boot.splitlines())
                started = self.shell.command("run external") + self.shell.command("run external2")
                finished = self.expect_line("wait external", b"external exited 0x0000000000000000")
                finished += self.expect_line("wait external2", b"external2 exited 0x0000000000000000")
                trace = (started + finished).splitlines()
                tasks = [line[-1:] for line in trace if line.startswith(b"floating-point task ")]
                self.assertEqual(len(tasks), 2, trace)
                self.assertEqual(len(set(tasks)), 2, trace)
                first, second = tasks
                self.assertTrue(any(b"timer switch task " + source + b" -> task " + target in trace
                                    for source, target in ((first, second), (second, first))), trace)
                self.shell.command("run external")
                self.expect_line("wait external", b"external exited 0x0000000000000000")
            with self.boot_shell(qemu_args=("-cpu", "rv64,d=false", "-initrd", archive)) as boot:
                self.assertNotIn(b"RV64 floating-point context enabled", boot)
                self.shell.command("run external")
                self.expect_line("wait external", b"external exited 0x0000000000000005")
                self.expect_line("cat /hello.txt", HELLO_TEXT)

    @unittest.skipUnless(ARCH == "rv64", "requires the RV64 vector context")
    def test_rv64_vector_state_survives_preemption_and_relaunch(self):
        with TemporaryDirectory(prefix="clv-rv64-vector-") as work:
            directory = Path(work)
            probe = build_cargo_example(directory, "simd_probe").read_bytes()
            archive = directory / "vector.cpio"
            archive.write_bytes(newc_archive(((b"external.elf", probe), (b"external2.elf", probe))))
            for width in (128, 256):
                with self.subTest(width=width), self.boot_shell(
                    qemu_args=("-cpu", f"rv64,v=true,vlen={width},elen=64", "-initrd", archive)
                ) as boot:
                    self.assertIn(b"RV64 vector context enabled", boot.splitlines())
                    started = self.shell.command("run external") + self.shell.command("run external2")
                    finished = self.expect_line("wait external", b"external exited 0x0000000000000000")
                    finished += self.expect_line("wait external2", b"external2 exited 0x0000000000000000")
                    trace = (started + finished).splitlines()
                    tasks = [line[-1:] for line in trace if line.startswith(b"vector task ")]
                    self.assertEqual(len(tasks), 2, trace)
                    self.assertEqual(len(set(tasks)), 2, trace)
                    first, second = tasks
                    self.assertTrue(any(b"timer switch task " + source + b" -> task " + target in trace
                                        for source, target in ((first, second), (second, first))), trace)
                    self.shell.command("run external")
                    self.expect_line("wait external", b"external exited 0x0000000000000000")
            with self.boot_shell(qemu_args=("-cpu", "rv64,v=true,vlen=512,elen=64", "-initrd", archive)) as boot:
                self.assertNotIn(b"RV64 vector context enabled", boot)
                self.shell.command("run external")
                self.expect_line("wait external", b"external exited 0x0000000000000000")

    @unittest.skipUnless(ARCH == "rv64", "compares the RV64 vector and scalar backends")
    def test_rv64_wasm_simd_scores_match_with_and_without_v(self):
        weights = [-32768, -32768] + [12000 - 509 * index for index in range(62)]
        vectors = [[-32768, -32768] + [700 * row - 219 * index for index in range(62)] for row in range(5)]
        input_bytes = pack("<384h", *weights, *(value for row in vectors for value in row))
        scores = []
        for row in vectors:
            total = sum(weight * feature for weight, feature in zip(weights, row))
            scores.append((total + 2**31) % 2**32 - 2**31)
        expected = sha256(pack("<I5i", 0, *scores)).hexdigest().encode()
        with TemporaryDirectory(prefix="clv-rv64-wasm-vector-") as work:
            directory = Path(work)
            source = ROOT / "userspace/portable/linear_score.rs"
            module = build_wasm_module(directory, "simd_score", source, cfg=("simd_model",)).read_bytes()
            archive = directory / "simd-score.cpio"
            archive.write_bytes(newc_archive(((b"wasm/simd.wasm", module), (b"wasm/input.bin", input_bytes))))
            for width in (None, 128, 256):
                cpu = "rv64,v=false" if width is None else f"rv64,v=true,vlen={width},elen=64"
                with self.subTest(width=width), self.boot_shell(qemu_args=("-cpu", cpu, "-initrd", archive)) as boot:
                    self.assertEqual(b"RV64 vector context enabled" in boot.splitlines(), width is not None)
                    read_bytes = len(module) + len(input_bytes)
                    self.create_goal(f"--egress offline --read-under /initrd --read-bytes {read_bytes} --reply-bytes 24")
                    self.expect_line("goal grant-file --directory /initrd", b"file granted")
                    self.launch_agent(f"--wasm-file simd.wasm --module-sha256 {sha256(module).hexdigest()} "
                                      f"--wasi-command --wasi-stdin input.bin --stdin-sha256 {sha256(input_bytes).hexdigest()} "
                                      "--wasi-stdout --fuel 4096")
                    self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                    self.assertIn(b"WASI exit status 0", self.shell.command("recv hello").splitlines())
                    self.assertIn(b"result_sha256=" + expected, self.shell.command("goal audit --wasm"))
                    self.expect_line("goal close", b"goal closed")

    def test_boot_and_launch_external_elf(self):
        with TemporaryDirectory(prefix="clavenar-external-") as directory:
            path = Path(directory) / "external.elf"
            build_external_probe(path)
            with self.boot_shell(qemu_args=("-initrd", str(path))) as boot:
                self.assertIn(b" program=external", boot)
                # A raw PC module is an explicit direct-boot workload.
                if ARCH == "amd64":
                    completion = b"AMD64 user exited status=42 task="
                    if completion not in boot:
                        boot += self.shell.read_until(completion, "direct ELF completion")
                    self.assertIn(b"external ELF", boot.splitlines())
                else:
                    self.assertNotIn(b"external ELF", boot)
                self.assertIn(
                    b"User ELF measured program=external sha256=" + sha256(path.read_bytes()).hexdigest().encode(),
                    boot.splitlines(),
                )
                run_output = self.shell.command("run external")
                wait_output = self.expect_line("wait external", b"external exited 0x000000000000002a")
                self.assertIn(b"external ELF", run_output + wait_output)
                self.expect_line("cat /hello.txt", HELLO_TEXT)
            path.write_bytes(b"not an ELF")
            with self.boot_shell(qemu_args=("-initrd", str(path))) as boot:
                self.assertIn(b"User ELF load failed for external", boot.splitlines())
                self.expect_line("run external", b"external could not start")
                self.expect_line("cat /hello.txt", HELLO_TEXT)

    def test_external_read_pair_at_spawn(self):
        with TemporaryDirectory(prefix="clavenar-read-pair-") as directory:
            path = Path(directory) / "external.elf"
            build_external_probe(path, source="tests/fixtures/read_pair_probe.rs")
            with self.boot_shell(qemu_args=("-initrd", shell_program_archive(path))):
                self.shell.command("mkdir /inputs")
                self.shell.command("write /pair.txt left")
                self.shell.command("write /inputs/leaf.txt right")
                self.shell.command("write --secret /protected.txt hidden")
                self.expect_line("run external --read-pair /pair.txt /protected.txt", b"cannot run scoped external")
                for _ in range(10):
                    self.expect_line("run external --read-pair /pair.txt /missing.txt", b"cannot open path")
                for second in ("'/inputs'", '"/pair.txt"'):
                    self.shell.command(f"run external --read-pair /pair.txt {second}")
                    self.expect_line("wait external", b"external exited 0x0000000000000000")
                self.expect_line("cat /pair.txt", b"left")

    def test_external_read_handles_at_spawn(self):
        with TemporaryDirectory(prefix="clavenar-read-handles-") as directory:
            path = Path(directory) / "external.elf"
            build_external_probe(path, source="tests/fixtures/read_pair_probe.rs")
            with self.boot_shell(qemu_args=("-initrd", shell_program_archive(path))):
                self.shell.command("mkdir /inputs")
                self.shell.command("write /pair.txt left")
                self.shell.command("write /inputs/leaf.txt right")
                self.shell.command("write --secret /protected.txt hidden")
                self.expect_line(
                    "run external --read-handles /pair.txt /inputs /pair.txt /protected.txt",
                    b"cannot run scoped external",
                )
                self.expect_line(
                    "run external --read-handles /pair.txt /inputs /pair.txt /missing",
                    b"cannot open path",
                )
                usage = self.shell.command(
                    "run external --read-handles /pair.txt /inputs /pair.txt /inputs /pair.txt"
                )
                self.assertIn(b"run external --read-handles <path>", usage)
                for paths in ("/pair.txt", "/pair.txt '/inputs' /pair.txt /inputs/leaf.txt"):
                    self.shell.command(f"run external --read-handles {paths}")
                    self.expect_line("wait external", b"external exited 0x0000000000000000")
                self.expect_line("cat /pair.txt", b"left")

    def test_external_read_handles_with_stdio(self):
        with TemporaryDirectory(prefix="clavenar-read-handle-stream-") as directory:
            path = Path(directory) / "external.elf"
            build_external_probe(path, source="tests/fixtures/read_handle_stream.rs")
            with self.boot_shell(qemu_args=("-initrd", shell_program_archive(path))):
                first = "0123456789abcdefghijklmnopqrstuvwxyz"
                self.shell.command(f"write /first.txt {first}")
                self.shell.command("write /second.txt right")
                self.shell.command("write --secret /hidden.txt hidden")
                self.shell.command("run external --read-handles /first.txt /second.txt")
                self.expect_line("wait external", b"external exited 0x0000000000000001")
                self.expect_line(
                    "ask --stdio external --read-handles /first.txt /hidden.txt",
                    b"cannot run scoped external",
                )
                output = self.expect_line(
                    "ask --stdio external --read-handles /first.txt /second.txt", first.encode()
                )
                self.assertIn(b"right", output.splitlines())
                self.expect_line("wait external", b"external exited 0x0000000000000000")
                command = "ask --stdio external --read-handles /first.txt /second.txt"
                too_long = "x" * 33
                self.expect_line(f"{command} -- '{too_long}'", b"stdin literal exceeds pipe capacity")
                literal = "0123456789abcdef 0123456789abcde"
                self.assertEqual(len(literal), 32)
                output = self.expect_line(f"{command} -- '{literal}'", literal.encode())
                self.assertIn(first.encode(), output.splitlines())
                self.assertIn(b"right", output.splitlines())
                self.expect_line("wait external", b"external exited 0x0000000000000000")

    def test_goal_read_pair_shares_budget_and_revocation(self):
        with TemporaryDirectory(prefix="clavenar-goal-read-pair-") as directory:
            path = Path(directory) / "external.elf"
            build_external_probe(path, source="tests/fixtures/goal_read_pair.rs")
            with self.boot_shell(qemu_args=("-initrd", shell_program_archive(path))):
                self.shell.command("mkdir /inputs")
                self.shell.command("write /inputs/left.txt left")
                self.shell.command("write /inputs/right.txt right")
                self.shell.command("write /outside.txt right")
                self.shell.command("write --secret /inputs/protected.txt private")
                grant = "goal grant-file --read-pair /inputs/left.txt"

                self.create_goal("--read-under /inputs --read-bytes 13")
                self.expect_line(f"{grant} /outside.txt", b"cannot grant file")
                self.expect_line(f"{grant} /inputs/protected.txt", b"cannot grant file")
                self.expect_line(f"{grant} '/inputs/right.txt'", b"file granted")
                audit = self.expect_line("goal audit --file-grants", b"mode=read-pair granted caller=shell")
                self.assertIn(b"mode=read-pair denied=outside-policy caller=shell", audit.splitlines())
                self.assertIn(b"mode=read-pair denied=protected-source caller=shell", audit.splitlines())
                self.shell.command("goal run external")
                self.expect_line("wait external", b"external exited 0x0000000000000000")
                self.expect_line("goal budget", b"read_bytes=13 read_limit_bytes=13 read_remaining_bytes=0")
                self.expect_line("goal close", b"goal closed")

                self.create_goal("--read-under /inputs --read-bytes 12")
                self.expect_line(f"{grant} /inputs/right.txt", b"file granted")
                self.shell.command("goal run external")
                self.expect_line("wait external", b"external exited 0x0000000000000002")
                self.expect_line("goal budget", b"read_bytes=6 read_limit_bytes=12 read_remaining_bytes=6")
                self.expect_line("goal close", b"goal closed")

                self.create_goal("--read-under /inputs --read-bytes 13")
                self.expect_line(f"{grant} /inputs/right.txt", b"file granted")
                self.agent_child_handle(self.shell.command("agent run --suspended external"))
                self.expect_line("goal revoke-file", b"file revoked")
                self.expect_line("agent resume", b"agent resumed")
                self.expect_line("wait external", b"external exited 0x0000000000000003")
                self.expect_line("goal budget", b"read_bytes=0 read_limit_bytes=13 read_remaining_bytes=13")
                self.expect_line("goal close", b"goal closed")

    def test_goal_read_pair_confines_directories(self):
        with TemporaryDirectory(prefix="clavenar-goal-pair-directories-") as directory:
            path = Path(directory) / "external.elf"
            build_external_probe(path, source="tests/fixtures/goal_read_pair.rs")
            with self.boot_shell(qemu_args=("-initrd", shell_program_archive(path))):
                for folder in ("/inputs", "/inputs/left", "/inputs/right", "/outside"):
                    self.shell.command(f"mkdir {folder}")
                self.shell.command("write /inputs/left/left.txt left")
                self.shell.command("write /inputs/left.txt left")
                self.shell.command("write /inputs/right/right.txt right")
                self.shell.command("write --secret /inputs/right/secret.txt hidden")
                for first in ("/inputs/left", "/inputs/left.txt"):
                    self.create_goal("--read-under /inputs --read-bytes 13")
                    grant = f"goal grant-file --read-pair {first}"
                    self.expect_line(f"{grant} /outside", b"cannot grant file")
                    self.expect_line(f"{grant} /inputs/right", b"file granted")
                    self.expect_line("goal audit --file-grants", b"mode=read-pair denied=outside-policy caller=shell")
                    self.expect_line("agent run hello --wasm-file left.txt", b"cannot start agent")
                    self.shell.command("goal run external")
                    self.expect_line("wait external", b"external exited 0x0000000000000000")
                    self.expect_line("goal budget", b"read_bytes=13 read_limit_bytes=13 read_remaining_bytes=0")
                    self.expect_line("goal close", b"goal closed")

    def test_external_elf_evaluates_a_wasm_constant(self):
        with TemporaryDirectory(prefix="clavenar-wasm-") as directory:
            worker = build_cargo_example(Path(directory), "wasm_const")
            digest = sha256(worker.read_bytes()).hexdigest()
            with self.boot_shell(qemu_args=("-initrd", shell_program_archive(worker))):
                self.shell.command("run external")
                self.expect_line("wait external", b"external exited 0x000000000000002a")
                self.expect_line("cat /hello.txt", HELLO_TEXT)

                self.shell.command("mkdir /code")
                self.shell.command(f"write --hex /code/module.wasm {WASM_SUBTRACT_MODULE}")
                length = len(WASM_SUBTRACT_MODULE) // 2
                self.create_goal(f"--agent-sha256 {digest} --read-under /code --read-bytes {length} --reply-bytes 4")
                self.expect_line("goal grant-file --directory /code", b"file granted")
                self.agent_child_handle(self.shell.command("agent run external --wasm-file module.wasm --fuel 3 23 -19"))
                self.expect_line("wait external", b"external exited 0x0000000000000000")
                self.expect_line("recv external", b"Wasm result 42")
                self.expect_line("goal audit --reads", f"read_bytes={length}".encode())
                self.expect_line("goal budget", b"available=0 reserved=0 spent=4")
                self.expect_line("goal close", b"goal closed")

    def test_agent_wasm_result_is_charged_to_its_reply_budget(self):
        module = WASM_CONSTANT_MODULE
        arithmetic = module[:-16] + "0a09010700412841026a0b"
        compare = module[:-16] + "0a09010700417f41004b0b"
        bitmask = module[:-16] + "0a09010700412a410f710b"
        select_value = module[:-16] + "0a0b010900412a410741001b0b"
        signed_div = module[:-16] + "0a09010700417941036d0b"
        div_zero = module[:-16] + "0a09010700412a41006d0b"
        local = module[:-16] + "0a0c010a01017f412a210020000b"
        branch = module[:-16] + "0a11010f004100047f410141006d05412a0b0b"
        void_if = module[:-16] + "0a11010f01017f41010440412a21000b20000b"
        block = module[:-16] + "0a0c010a004105027f41250b6a0b"
        branch_out = module[:-16] + "0a190117004105027f0240410b412541010d011a1a0b41070b6a0b"
        loop = module[:-16] + "0a17011501017f0340200041016a2200412a490d000b20000b"
        infinite = module[:-16] + "0a0d010b00034041010d000b412a0b"
        unreachable = module[:-16] + "0a05010300000b"
        early_return = module[:-16] + "0a0f010d0041070240412a0f0b1a41000b"
        branch_table = module[:-16] + "0a0f010d00027f412a41000e0100010b0b"
        two_functions = (
            "0061736d010000000105016000017f0303020000"
            "0707010372756e00010a0b02040041070b0400412a0b"
        )
        call = (
            "0061736d01000000010b0260027f7f017f6000017f0303020001"
            "0707010372756e00010a12020700200020016a0b08004113411710000b"
        )
        recursive = module[:-16] + "0a0601040010000b"
        global_counter = module[:38] + "0606017f0141290b" + module[38:-16] + "0a0d010b00230041016a240023000b"
        memory_grow = module[:38] + "050401010001" + module[38:-16] + "0a0e010c00410140001a3f0041296a0b"
        memory_word = module[:38] + "0503010001" + module[38:-16] + "0a10010e00411f412a360000411e2800010b"
        memory_byte = module[:38] + "0503010001" + module[38:-16] + "0a10010e004100417f3a000041002c00000b"
        active_data = module[:38] + "0503010001" + module[38:-16] + "0a09010700411f2d00000b0b070100411f0b012a"
        exports = module[:38] + "05030100010710020372756e0000066d656d6f72790200" + module[-16:]
        fill = module[:38] + "0503010001" + module[38:-16] + "0a120110004100412a4104fc0b0041002d00030b"
        with self.boot_shell():
            cases = (
                (module, 4, 0, b"Wasm result 42", 4),
                (arithmetic, 4, 0, b"Wasm result 42", 4),
                (compare, 4, 0, b"Wasm result 1", 4),
                (bitmask, 4, 0, b"Wasm result 10", 4),
                (select_value, 4, 0, b"Wasm result 7", 4),
                (signed_div, 4, 0, b"Wasm result -2", 4),
                (div_zero, 4, 1, b"Wasm execution trapped", 0),
                (local, 4, 0, b"Wasm result 42", 4),
                (branch, 4, 0, b"Wasm result 42", 4),
                (void_if, 4, 0, b"Wasm result 42", 4),
                (block, 4, 0, b"Wasm result 42", 4),
                (branch_out, 4, 0, b"Wasm result 42", 4),
                (loop, 4, 0, b"Wasm result 42", 4),
                (infinite, 4, 1, b"Wasm execution limit reached", 0),
                (unreachable, 4, 1, b"Wasm execution trapped", 0),
                (early_return, 4, 0, b"Wasm result 42", 4),
                (branch_table, 4, 0, b"Wasm result 42", 4),
                (two_functions, 4, 0, b"Wasm result 42", 4),
                (call, 4, 0, b"Wasm result 42", 4),
                (recursive, 4, 1, b"Wasm execution trapped", 0),
                (global_counter, 4, 0, b"Wasm result 42", 4),
                (memory_grow, 4, 0, b"Wasm result 42", 4),
                (memory_word, 4, 0, b"Wasm result 42", 4),
                (memory_byte, 4, 0, b"Wasm result -1", 4),
                (active_data, 4, 0, b"Wasm result 42", 4),
                (exports, 4, 0, b"Wasm result 42", 4),
                (fill, 4, 0, b"Wasm result 42", 4),
                (module[:-4] + "7f0b", 4, 0, b"Wasm result -1", 4),
                ("0061736d01000000", 4, 1, b"Wasm module rejected", 0),
                (module, 3, 1, b"no message", 0),
            )
            for encoded, limit, exit_code, reply, spent in cases:
                with self.subTest(limit=limit, reply=reply):
                    self.create_goal(f"--reply-bytes {limit}")
                    self.launch_agent(f"--wasm {encoded}")
                    self.expect_line("wait hello", f"hello exited 0x{exit_code:016x}".encode())
                    self.expect_line("recv hello", reply)
                    self.expect_line("goal budget", f"available={limit - spent} reserved=0 spent={spent}".encode())
                    if limit == 3:
                        audit = self.shell.command("goal audit --wasm")
                        self.assertIn(b"reply=value reply_bytes=4 queued=no", audit)
                        self.assertNotIn(b"result_sha256=", audit)
                    self.expect_line("goal close", b"goal closed")

    def test_agent_wasm_file_uses_its_directory_grant_and_read_budget(self):
        module = WASM_CONSTANT_MODULE + "0024016e" + "00" * 34
        length = len(module) // 2
        with self.boot_shell():
            self.shell.command("mkdir /work")
            for path in ("/work/const.wasm", "/outside.wasm"):
                self.shell.command(f"write --hex {path} {module}")
            self.shell.command(f"write --guest-only --hex /work/private.wasm {module}")
            for name, limit, protected, succeeds in (
                ("const.wasm", length, False, True),
                ("const.wasm", length - 1, False, False),
                ("private.wasm", length, False, False),
                ("private.wasm", length, True, True),
                ("../outside.wasm", length, False, False),
            ):
                with self.subTest(name=name, limit=limit, protected=protected):
                    egress = " --egress guest-only" if protected else ""
                    self.create_goal(f"--read-under /work --read-bytes {limit} --reply-bytes 4{egress}")
                    if name == "const.wasm":
                        self.expect_line("agent run hello --wasm-file const.wasm", b"cannot start agent")
                    self.expect_line("goal grant-file --directory /work", b"file granted")
                    self.launch_agent(f"--wasm-file {name}")
                    display = " --show-protected" if protected else ""
                    self.expect_line(f"wait{display} hello", f"hello exited 0x{int(not succeeds):016x}".encode())
                    if protected:
                        self.expect_line("recv hello", b"protected reply pending. Use recv --show-protected.")
                    self.expect_line(f"recv{display} hello",
                                     b"Wasm result 42" if succeeds else b"cannot read requested file")
                    self.expect_line("goal audit --reads", f"read_bytes={length if succeeds else 0}".encode())
                    self.expect_line("goal close", b"goal closed")

    def test_agent_wasm_file_pin_verifies_the_bytes_before_evaluation(self):
        module = WASM_CONSTANT_MODULE
        replacement = module[:-4] + "070b"
        size = len(module) // 2
        digest = sha256(bytes.fromhex(module)).hexdigest()
        cases = (
            (module, size, b"Wasm result 42", size, 4, "value"),
            (replacement, size, b"Wasm module digest mismatch", 0, 0, "digest-mismatch"),
            (replacement, size - 1, b"cannot read requested file", 0, 0, "read-failed"),
        )
        with self.boot_shell():
            self.shell.command("mkdir /code")
            for encoded, limit, result, read, spent, outcome in cases:
                self.shell.command(f"write --hex /code/module.wasm {encoded}")
                self.create_goal(f"--read-under /code --read-bytes {limit} --reply-bytes 4")
                self.expect_line("goal grant-file --directory /code", b"file granted")
                self.launch_agent(f"--wasm-file module.wasm --module-sha256 {digest}")
                self.expect_line("wait hello", f"hello exited 0x{int(spent == 0):016x}".encode())
                self.expect_line("recv hello", result)
                self.expect_line("goal audit --reads", f"read_bytes={read}".encode())
                self.expect_line("goal budget", f"available={4 - spent} reserved=0 spent={spent}".encode())
                metadata = f"source=file args=0 fuel=1024 stdout=disabled expected_sha256={digest}".encode()
                report = metadata + f" reply={outcome} reply_bytes={spent} queued=yes".encode()
                audit = self.shell.command("goal audit --wasm")
                self.assertIn(report, audit)
                if read:
                    self.assertIn(f"verified_module_bytes={read}".encode(), audit)
                    result_digest = sha256(pack("<i", 42)).hexdigest().encode()
                    self.assertIn(b"result_sha256=" + result_digest, audit)
                else:
                    self.assertNotIn(b"verified_module_bytes", audit)
                    self.assertNotIn(b"result_sha256=", audit)
                self.expect_line("goal close", b"goal closed")
                self.assertIn(report, self.shell.command("goal audit --last-closed --wasm"))

    def test_agent_runs_a_rust_compiled_wasm_module(self):
        with TemporaryDirectory(prefix="clavenar-wasm-lookup-") as directory:
            module = build_wasm_fixture(Path(directory), "lookup").read_bytes()
        with self.boot_shell():
            self.shell.command("mkdir /code")
            self.shell.command(f"write --hex /code/lookup.wasm {module.hex()}")
            for index, result in ((0, 42), (1, 8)):
                self.create_goal(f"--read-under /code --read-bytes {len(module)} --reply-bytes 4")
                self.expect_line("goal grant-file --directory /code", b"file granted")
                self.launch_agent(f"--wasm-file lookup.wasm --fuel 16 {index}")
                self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                self.expect_line("recv hello", f"Wasm result {result}".encode())
                self.expect_line("goal audit --reads", f"read_bytes={len(module)}".encode())
                self.expect_line("goal budget", b"available=0 reserved=0 spent=4")
                self.expect_line("goal close", b"goal closed")

    def test_wasi_stdout_uses_the_goal_reply_allowance_and_protection(self):
        with TemporaryDirectory(prefix="clavenar-wasm-stdout-") as directory:
            module = build_wasm_fixture(Path(directory), "stdout").read_bytes()
        digest = sha256(module).hexdigest()
        cases = (
            ("1", 8, 1, b"Wasm module rejected", 0, False),
            ("--wasi-stdout --fuel 64 1", 8, 0, b"Wasm result 4", 8, True),
            ("--fuel 64 --wasi-stdout 1", 7, 1, b"no message", 0, False),
            ("--wasi-stdout 2", 8, 0, b"Wasm result -8", 4, False),
        )
        with self.boot_shell():
            self.shell.command("mkdir /code")
            self.shell.command(f"write --guest-only --hex /code/stdout.wasm {module.hex()}")
            for arguments, limit, code, result, spent, visible in cases:
                self.create_goal(
                    f"--egress guest-only --read-under /code --read-bytes {len(module)} --reply-bytes {limit}")
                self.expect_line("goal grant-file --directory /code", b"file granted")
                self.launch_agent(f"--wasm-file stdout.wasm --module-sha256 {digest} {arguments}")
                self.expect_line("wait --show-protected hello", f"hello exited 0x{code:016x}".encode())
                if result != b"no message":
                    self.expect_line("recv hello", b"protected reply pending. Use recv --show-protected.")
                output = self.shell.command("recv --show-protected hello")
                self.assertIn(result, output.splitlines(), output)
                self.assertEqual(b'Wasm stdout "Hi\\x1b\\n"' in output.splitlines(), visible, output)
                self.assertNotIn(b"Hi\x1b", output)
                audit = self.shell.command("goal audit --wasm")
                self.assertIn(b"source=file args=1", audit)
                self.assertIn(f"verified_module_bytes={len(module)}".encode(), audit)
                queue = (b"queued=no collected=no" if result == b"no message"
                         else b"queued=yes collected=yes")
                self.assertIn(b"reply=protected " + queue, audit)
                self.assertNotIn(b"reply_bytes=", audit)
                self.assertNotIn(digest.encode(), audit)
                self.assertNotIn(b"expected_sha256", audit)
                self.assertNotIn(b"result_sha256=", audit)
                self.expect_line("goal budget", f"available={limit - spent} reserved=0 spent={spent}".encode())
                self.expect_line("goal close", b"goal closed")

    def test_wasi_stdin_is_read_under_the_module_directory_grant(self):
        with TemporaryDirectory(prefix="clavenar-wasm-stdin-") as directory:
            module = build_wasm_fixture(Path(directory), "stdin").read_bytes()
            archive = Path(directory) / "wasm.cpio"
            oversized_stdin = PORTABLE_STDIN_BYTES + 1
            # Boot assets can exceed the 256-byte cap on writable RamFS files.
            archive.write_bytes(newc_archive((
                (b"wasm/stdin.wasm", module), (b"wasm/input.bin", b"ABCD"),
                (b"wasm/full.bin", b"A" * PORTABLE_STDIN_BYTES), (b"wasm/large.bin", b"A" * oversized_stdin),
            )))
            size = len(module)
            cases = (
                ("0", size, 1, b"Wasm module rejected", size),
                ("--wasi-stdin input.bin 0", size + 4, 0, b"Wasm result 69", size + 4),
                ("--wasi-stdin input.bin 0", size + 3, 1, b"cannot read Wasm stdin", size),
                ("--wasi-stdin ../outside.bin 0", size + 4, 1, b"cannot read Wasm stdin", size),
                ("--wasi-stdin full.bin 0", size + PORTABLE_STDIN_BYTES, 0, b"Wasm result 69", size + PORTABLE_STDIN_BYTES),
                ("--wasi-stdin large.bin 0", size + oversized_stdin, 1, b"cannot read Wasm stdin", size + oversized_stdin),
            )
            with self.boot_shell(qemu_args=("-initrd", str(archive))):
                self.shell.command("write --hex /outside.bin 41424344")
                for arguments, limit, code, result, read in cases:
                    self.create_goal(f"--read-under /initrd --read-bytes {limit} --reply-bytes 4")
                    self.expect_line("goal grant-file --directory /initrd", b"file granted")
                    self.launch_agent(f"--wasm-file stdin.wasm --fuel 64 {arguments}")
                    self.expect_line("wait hello", f"hello exited 0x{code:016x}".encode())
                    self.expect_line("recv hello", result)
                    self.expect_line("goal audit --reads", f"read_bytes={read}".encode())
                    self.expect_line("goal close", b"goal closed")

    def test_wasi_stdin_pin_preserves_guest_only_policy_and_read_accounting(self):
        with TemporaryDirectory(prefix="clavenar-wasm-stdin-pin-") as directory:
            module = build_wasm_fixture(Path(directory), "stdin").read_bytes()
        module_pin = sha256(module).hexdigest()
        stdin_pin = sha256(b"ABCD").hexdigest()
        cases = (
            (False, stdin_pin, 1, b"cannot read Wasm stdin", len(module)),
            (True, "00" * 32, 1, b"cannot read Wasm stdin", len(module)),
            (True, stdin_pin, 0, b"Wasm result 69", len(module) + 4),
        )
        with self.boot_shell():
            self.shell.command("mkdir /code")
            self.shell.command(f"write --hex /code/stdin.wasm {module.hex()}")
            self.shell.command("write --guest-only --hex /code/input.bin 41424344")
            for protected, pin, code, result, read in cases:
                egress = " --egress guest-only" if protected else ""
                self.create_goal(f"--read-under /code --read-bytes {len(module) + 4} --reply-bytes 4{egress}")
                self.expect_line("goal grant-file --directory /code", b"file granted")
                self.launch_agent(f"--wasm-file stdin.wasm --module-sha256 {module_pin} "
                                  f"--wasi-stdin input.bin --stdin-sha256 {pin} 0")
                display = " --show-protected" if protected else ""
                self.expect_line(f"wait{display} hello", f"hello exited 0x{code:016x}".encode())
                if protected:
                    self.expect_line("recv hello", b"protected reply pending. Use recv --show-protected.")
                self.expect_line(f"recv{display} hello", result)
                self.expect_line("goal audit --reads", f"read_bytes={read}".encode())
                wasm_audit = self.shell.command("goal audit --wasm")
                self.assertIn(b"stdin=bound", wasm_audit)
                if protected:
                    self.assertNotIn(b"expected_stdin_sha256=", wasm_audit)
                else:
                    self.assertIn(f"expected_stdin_sha256={pin}".encode(), wasm_audit)
                if code == 0:
                    self.assertIn(b"verified_stdin_bytes=4", wasm_audit)
                else:
                    self.assertNotIn(b"verified_stdin_bytes=", wasm_audit)
                self.expect_line("goal close", b"goal closed")

    def test_wasi_stdio_bindings_are_independent_and_compose(self):
        input_bytes = b"AB\n"
        input_pin = sha256(input_bytes).hexdigest()
        stdin = f"--wasi-stdin input.bin --stdin-sha256 {input_pin}"
        with TemporaryDirectory(prefix="clavenar-wasm-stdio-") as directory:
            path = Path(directory)
            module = build_wasm_fixture(path, "stream").read_bytes()
            self.assertLessEqual(len(module), 512)
            module_pin = sha256(module).hexdigest()
            archive = path / "stream.cpio"
            archive.write_bytes(newc_archive(((b"wasm/stream.wasm", module), (b"wasm/input.bin", input_bytes))))
            with self.boot_shell(qemu_args=("-initrd", str(archive))):
                for bindings, success, read in (
                    (stdin, False, len(module) + len(input_bytes)),
                    ("--wasi-stdout", False, len(module)),
                    (stdin + " --wasi-stdout", True, len(module) + len(input_bytes)),
                ):
                    self.create_goal(f"--egress offline --read-under /initrd --read-bytes {read} --reply-bytes 7")
                    self.expect_line("goal status", b"egress=offline")
                    self.expect_line("goal grant-file --directory /initrd", b"file granted")
                    self.launch_agent(f"--wasm-file stream.wasm --module-sha256 {module_pin} --fuel 96 {bindings}")
                    self.expect_line("wait hello", f"hello exited 0x{int(not success):016x}".encode())
                    reply = self.shell.command("recv hello").splitlines()
                    if success:
                        self.assertIn(b"Wasm result 0", reply)
                        self.assertIn(b'Wasm stdout "AB\\n"', reply)
                        digest = sha256(pack("<i", 0) + input_bytes).hexdigest()
                        audit = self.shell.command("goal audit --wasm")
                        self.assertIn(f"result_sha256={digest}".encode(), audit)
                        self.assertIn(f"stdin=bound expected_stdin_sha256={input_pin}".encode(), audit)
                        self.assertIn(b"verified_stdin_bytes=3", audit)
                    else:
                        self.assertIn(b"Wasm module rejected", reply)
                    self.expect_line("goal audit --reads", f"read_bytes={read}".encode())
                    self.expect_line("goal close", b"goal closed")

    def test_wasi_command_receives_only_its_explicit_arguments(self):
        with TemporaryDirectory(prefix="clavenar-wasm-args-") as directory:
            path = Path(directory)
            module = build_wasm_fixture(path, "args").read_bytes()
            archive = path / "args.cpio"
            archive.write_bytes(newc_archive(((b"wasm/args.wasm", module),)))
            with self.boot_shell(qemu_args=("-initrd", str(archive))):
                for args, count, size, first in (
                    ("", 0, 0, 0),
                    ('--wasi-arg "demo tool" --wasi-arg "" --wasi-arg payload', 3, 19, ord("d")),
                    ('--wasi-arg-hex c5bc202227 --wasi-arg-hex "" --wasi-arg payload', 3, 15, 0xc5),
                ):
                    self.create_goal(f"--read-under /initrd --read-bytes {len(module)} --reply-bytes 4")
                    self.expect_line("goal grant-file --directory /initrd", b"file granted")
                    if not args:
                        for invalid in (
                            "--wasi-arg stray",
                            "--wasi-command" + " --wasi-arg x" * 5,
                            "--wasi-command --wasi-arg " + "x" * 64,
                            "--wasi-command --wasi-arg-hex f",
                            "--wasi-command --wasi-arg-hex zz",
                            "--wasi-command --wasi-arg-hex 00",
                            "--wasi-command 1",
                        ):
                            command = f"agent run hello --wasm-file args.wasm {invalid}"
                            self.assertNotIn(b"agent=0x", self.shell.command(command))
                    self.launch_agent(f"--wasm-file args.wasm --wasi-command --fuel 96 {args}")
                    self.expect_line("wait hello", f"hello exited 0x{int(count != 0):016x}".encode())
                    status = (count << 16) | (size << 8) | first
                    self.expect_line("recv hello", f"WASI exit status {status}".encode())
                    audit = self.shell.command("goal audit --wasm")
                    self.assertIn(f"args={count}".encode(), audit)
                    self.assertNotIn(b"demo tool", audit)
                    self.assertNotIn(b"payload", audit)
                    self.expect_line("goal close", b"goal closed")

    def test_wasi_command_environment_is_empty_with_explicit_arguments(self):
        with TemporaryDirectory(prefix="clavenar-wasm-environ-") as directory:
            path = Path(directory)
            module = build_wasm_fixture(path, "environ").read_bytes()
            archive = path / "environ.cpio"
            archive.write_bytes(newc_archive(((b"wasm/environ.wasm", module),)))
            with patch.dict(os.environ, {"CLV_WASI_TEST_CONTEXT": "host value"}):
                with self.boot_shell(qemu_args=("-initrd", str(archive))):
                    for binding in ("", " --wasi-stdout"):
                        with self.subTest(binding=binding):
                            self.create_goal(f"--read-under /initrd --read-bytes {len(module)} --reply-bytes 4")
                            self.expect_line("goal grant-file --directory /initrd", b"file granted")
                            self.launch_agent('--wasm-file environ.wasm --wasi-command --wasi-arg "guest value" '
                                              f'--fuel 64{binding}')
                            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                            self.expect_line("recv hello", b"WASI exit status 0")
                            self.expect_line("goal close", b"goal closed")

    def test_wasi_fdstat_reports_only_bound_stdio_rights(self):
        with TemporaryDirectory(prefix="clavenar-wasm-fdstat-") as directory:
            path = Path(directory)
            module = build_wasm_fixture(path, "fdstat").read_bytes()
            archive = path / "fdstat.cpio"
            archive.write_bytes(newc_archive(((b"wasm/fdstat.wasm", module), (b"wasm/empty.bin", b""))))
            empty_pin = sha256(b"").hexdigest()
            # Read, seek, set flags, tell, advise, inspect file status and poll.
            stdin_rights = sum(1 << bit for bit in (1, 2, 3, 5, 7, 21, 27))
            # Sync data, set flags, sync, write, inspect file status and poll.
            stdout_rights = sum(1 << bit for bit in (0, 3, 4, 6, 21, 27))
            with self.boot_shell(qemu_args=("-initrd", str(archive))):
                for bindings, fd, rights in (
                    ("--wasi-stdout", 1, stdout_rights),
                    ("--wasi-stdout", 0, -8),
                    (f"--wasi-stdin empty.bin --stdin-sha256 {empty_pin}", 0, stdin_rights),
                    ("--wasi-stdin empty.bin", 1, -8),
                    ("--wasi-stdin empty.bin --wasi-stdout", 0, stdin_rights),
                    ("--wasi-stdin empty.bin --wasi-stdout", 1, stdout_rights),
                    ("--wasi-stdin empty.bin --wasi-stdout", 3, -8),
                ):
                    self.create_goal(f"--read-under /initrd --read-bytes {len(module)} --reply-bytes 4")
                    self.expect_line("goal grant-file --directory /initrd", b"file granted")
                    self.launch_agent(f"--wasm-file fdstat.wasm {bindings} --fuel 64 {fd}")
                    self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                    self.expect_line("recv hello", f"Wasm result {rights}".encode())
                    if "--stdin-sha256" in bindings:
                        self.assertIn(b"verified_stdin_bytes=0", self.shell.command("goal audit --wasm"))
                    self.expect_line("goal close", b"goal closed")

    def test_wasi_command_replies_preserve_exit_status_and_stdout(self):
        empty_command = "0061736d0100000001040160000003020100070a01065f737461727400000a040102000b"
        with TemporaryDirectory(prefix="clavenar-wasm-command-") as directory:
            path = Path(directory)
            module = build_wasm_fixture(path, "command").read_bytes()
            copy_input = build_wasm_fixture(path, "command_input").read_bytes()
            self.assertLessEqual(len(module), 512)
            archive = path / "command.cpio"
            archive.write_bytes(newc_archive(((b"wasm/status.wasm", module),
                                              (b"wasm/copy.wasm", copy_input),
                                              (b"wasm/input.bin", b"AB\n"))))
            with self.boot_shell(qemu_args=("-initrd", str(archive))):
                self.create_goal("--reply-bytes 4")
                self.launch_agent(f"--wasm {empty_command} --wasi-command --fuel 0")
                self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                self.expect_line("recv hello", b"WASI exit status 0")
                self.expect_line("goal budget", b"available=0 reserved=0 spent=4")
                self.expect_line("goal close", b"goal closed")

                self.create_goal(f"--read-under /initrd --read-bytes {len(module)} --reply-bytes 10")
                self.expect_line("goal grant-file --directory /initrd", b"file granted")
                self.launch_agent(
                    f"--wasm-file status.wasm --module-sha256 {sha256(module).hexdigest()} "
                    "--wasi-command --wasi-stdout --fuel 192")
                self.expect_line("wait hello", b"hello exited 0x0000000000000001")
                reply = self.shell.command("recv hello").splitlines()
                self.assertIn(b"WASI exit status 7", reply)
                self.assertIn(b'Wasm stdout "exit!\\n"', reply)
                self.expect_line("goal audit --reads", f"read_bytes={len(module)}".encode())
                audit = self.shell.command("goal audit --wasm")
                self.assertIn(b"reply=wasi-exit reply_bytes=10 queued=yes collected=yes", audit)
                self.assertIn(b"entry=command", audit)
                digest = sha256(pack("<I", 7) + b"exit!\n").hexdigest()
                self.assertIn(f"result_sha256={digest}".encode(), audit)
                self.expect_line("goal budget", b"available=0 reserved=0 spent=10")
                self.expect_line("goal close", b"goal closed")

                read_bytes = len(copy_input) + 3
                self.create_goal(f"--egress offline --read-under /initrd --read-bytes {read_bytes} --reply-bytes 7")
                self.expect_line("goal grant-file --directory /initrd", b"file granted")
                self.launch_agent("--wasm-file copy.wasm --wasi-command --wasi-stdin input.bin --wasi-stdout --fuel 96")
                self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                reply = self.shell.command("recv hello").splitlines()
                self.assertIn(b"WASI exit status 0", reply)
                self.assertIn(b'Wasm stdout "AB\\n"', reply)
                self.expect_line("goal audit --reads", f"read_bytes={read_bytes}".encode())
                self.expect_line("goal close", b"goal closed")

    def test_closed_wasm_audit_tracks_only_authorized_reply_collection(self):
        queued = b"reply=protected queued=yes collected=no"
        with self.boot_shell():
            self.create_goal("--egress guest-only --reply-bytes 4")
            self.launch_agent(f"--wasm {WASM_CONSTANT_MODULE}")
            self.expect_line("wait --show-protected hello", b"hello exited 0x0000000000000000")
            self.assertIn(queued, self.shell.command("goal audit --wasm"))
            self.expect_line("goal close", b"goal closed")
            self.expect_line("recv hello", b"protected reply pending. Use recv --show-protected.")
            self.assertIn(queued, self.shell.command("goal audit --last-closed --wasm"))
            self.expect_line("recv --show-protected hello", b"Wasm result 42")
            audit = self.shell.command("goal audit --last-closed --wasm")
            self.assertIn(b"reply=protected queued=yes collected=yes", audit)
            self.assertNotIn(b"reply_bytes=", audit)
            self.expect_line("recv --show-protected hello", b"no message")

    def test_protected_wasm_failure_keeps_the_reason_inside_the_guest(self):
        with self.boot_shell():
            self.create_goal("--egress guest-only --reply-bytes 4")
            self.launch_agent(f"--wasm {WASM_CONSTANT_MODULE} --fuel 0")
            self.expect_line("wait hello", b"hello exited (detail protected). Use wait --show-protected.")
            pending = self.shell.command("goal audit --wasm")
            self.assertIn(b"reply=protected queued=yes collected=no", pending)
            self.assertNotIn(b"reply_bytes=", pending)
            self.assertNotIn(b"fuel-exhausted", pending)
            self.expect_line("goal close", b"goal closed")
            self.expect_line("recv hello", b"protected reply pending. Use recv --show-protected.")
            self.expect_line("recv --show-protected hello", b"Wasm execution limit reached")
            saved = self.shell.command("goal audit --last-closed --wasm")
            self.assertIn(b"reply=protected queued=yes collected=yes", saved)
            self.assertNotIn(b"fuel-exhausted", saved)

    def test_wasm_audit_records_cancellation_before_any_reply(self):
        with self.boot_shell():
            self.create_goal("--reply-bytes 4")
            child = self.agent_child_handle(
                self.shell.command(f"agent run --suspended hello --wasm {WASM_CONSTANT_MODULE}"))
            pending = self.shell.command("goal audit --wasm")
            self.assertIn(b"child=" + child, pending)
            self.assertIn(b"reply=none completion=pending", pending)
            self.expect_line("goal cancel", b"goal cancelled")
            self.expect_line("wait hello", b"hello cancelled reason=requested")
            self.expect_line("recv hello", b"no message")
            self.expect_line("goal close", b"goal closed")
            self.assertIn(b"reply=none completion=cancelled", self.shell.command("goal audit --last-closed --wasm"))

    def test_agent_passes_signed_wasm_arguments(self):
        module = WASM_SUBTRACT_MODULE
        with self.boot_shell():
            self.create_goal("--reply-bytes 4")
            invalid = self.shell.command(f"agent run hello --wasm {module} 2147483648")
            self.assertIn(b"usage: agent run", invalid)
            self.launch_agent(f"--wasm {module} 23 -19")
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.expect_line("recv hello", b"Wasm result 42")
            self.expect_line("goal budget", b"available=0 reserved=0 spent=4")
            digest = sha256(bytes.fromhex(module)).hexdigest().encode()
            self.assertIn(b"source=inline args=2 fuel=1024 stdout=disabled module_sha256=" + digest,
                          self.shell.command("goal audit --wasm"))
            self.expect_line("goal close", b"goal closed")

            self.create_goal("--reply-bytes 4")
            self.launch_agent(f"--wasm {module} 23")
            self.expect_line("wait hello", b"hello exited 0x0000000000000001")
            self.expect_line("recv hello", b"Wasm module rejected")
            self.expect_line("goal budget", b"available=4 reserved=0 spent=0")
            self.expect_line("goal close", b"goal closed")

            for fuel, result, spent in (
                (2, b"Wasm execution limit reached", 0), (3, b"Wasm result 42", 4), (2047, b"Wasm result 42", 4),
                (PORTABLE_MAX_FUEL, b"Wasm result 42", 4),
            ):
                self.create_goal("--reply-bytes 4")
                invalid = self.shell.command(f"agent run hello --wasm {module} --fuel {PORTABLE_MAX_FUEL + 1} 23 -19")
                self.assertIn(b"usage: agent run", invalid)
                self.launch_agent(f"--wasm {module} --fuel {fuel} 23 -19")
                self.expect_line("wait hello", f"hello exited 0x{int(spent == 0):016x}".encode())
                self.expect_line("recv hello", result)
                self.expect_line("goal budget", f"available={4 - spent} reserved=0 spent={spent}".encode())
                self.expect_line("goal close", b"goal closed")

    def test_external_elf_discovers_native_goal_layouts(self):
        with TemporaryDirectory(prefix="clavenar-layout-probe-") as temporary:
            image = build_cargo_example(Path(temporary), "abi_probe")
            digest = sha256(image.read_bytes()).hexdigest()
            with self.boot_shell(qemu_args=("-initrd", shell_program_archive(image))) as boot:
                self.assertIn(f"User ELF measured program=external sha256={digest}".encode(), boot.splitlines())
                output = self.shell.command("run external")
                output += self.expect_line("wait external", b"external exited 0x0000000000000000")
                self.assertNotIn(b"user probe", output)

    def test_external_elf_loads_from_a_valid_newc_archive(self):
        with TemporaryDirectory(prefix="clavenar-initramfs-") as directory:
            path = Path(directory) / "external.elf"
            build_external_probe(path, writable=True)
            elf = path.read_bytes()
            archive = path.with_suffix(".cpio")
            valid = newc_archive(((b"notes.txt", b"ignored"), (b"./external.elf", elf)))
            archive.write_bytes(valid)
            args = ("-initrd", str(archive))
            with self.boot_shell(qemu_args=args) as boot:
                self.assertIn(b" program=external", boot)
                self.shell.command("run external")
                self.expect_line("wait external", b"external exited 0x000000000000002a")

            symlink = bytearray(newc_archive(((b"external.elf", b"other.elf"),)))
            symlink[14:22] = b"0000a1ff"
            cases = {
                "duplicate": newc_archive(((b"external.elf", elf), (b"./external.elf", elf))),
                "conflicting-labels": newc_archive((
                    (b"external.elf", elf), (b"wasm/sealed.txt", b"public"),
                    (b"wasm/confidential/sealed.txt", b"protected"),
                )),
                "short-body": valid[:len(elf) // 2],
                "symlink": symlink,
                "trailing-record": valid + b"unexpected",
            }
            rejected = b"AMD64 boot module rejected" if ARCH == "amd64" else b"User initramfs archive invalid"
            for name, payload in cases.items():
                with self.subTest(case=name):
                    archive.write_bytes(payload)
                    with self.boot_shell(qemu_args=args) as boot:
                        self.assertIn(rejected, boot.splitlines())
                        self.expect_line("run external", b"external could not start")
                        self.expect_line("cat /hello.txt", HELLO_TEXT)

    def test_two_external_images_use_independent_launch_slots(self):
        with TemporaryDirectory(prefix="clavenar-two-external-") as directory:
            path = Path(directory)
            first = path / "external.elf"
            second = path / "external2.elf"
            build_external_probe(first)
            build_external_probe(second, writable=True)
            archive = path / "programs.cpio"
            args = ("-initrd", str(archive))
            first_elf, second_elf = first.read_bytes(), second.read_bytes()
            second_entry = (b"external2.elf", second_elf)
            archive.write_bytes(newc_archive(((b"external.elf", first_elf), second_entry)))
            with self.boot_shell(qemu_args=args) as boot:
                self.assertTrue(any(line.endswith(b" program=external") for line in boot.splitlines()), boot)
                self.assertTrue(any(line.endswith(b" program=external2") for line in boot.splitlines()), boot)
                for program, elf in ((b"external", first_elf), (b"external2", second_elf)):
                    self.assertIn(
                        b"User ELF measured program=%s sha256=%s" % (program, sha256(elf).hexdigest().encode()),
                        boot.splitlines(),
                    )
                for _ in range(2):
                    output = self.shell.command("run external")
                    output += self.shell.command("run external2")
                    output += self.expect_line("wait external", b"external exited 0x000000000000002a")
                    output += self.expect_line("wait external2", b"external2 exited 0x000000000000002a")
                    # The child can write while the UART is echoing the next command.
                    self.assertIn(b"external data", output)

            archive.write_bytes(newc_archive(((b"external.elf", b"invalid ELF"), second_entry)))
            with self.boot_shell(qemu_args=args) as boot:
                self.assertIn(b"User ELF load failed for external", boot.splitlines())
                self.assertNotIn(b"User ELF measured program=external sha256=", boot)
                self.expect_line("run external", b"external could not start")
                self.shell.command("run external2")
                self.expect_line("wait external2", b"external2 exited 0x000000000000002a")

    def test_external_reviewer_timeout_releases_the_waiting_shell(self):
        with TemporaryDirectory(prefix="clavenar-review-timeout-") as directory:
            path = Path(directory) / "external.elf"
            build_external_probe(path, source="tests/fixtures/external_review_timeout.rs")
            archive = shell_program_archive(path)
            for goal_timeout in (False, True):
                with self.subTest(goal_timeout=goal_timeout), self.boot_shell(qemu_args=("-initrd", archive)):
                    self.shell.command("mkdir /work")
                    timeout = " --timeout-ms 600" if goal_timeout else ""
                    goal = self.create_goal(
                        "--publish-under /work --require-rename-review external" + timeout
                    )
                    self.expect_line("goal stage-create report.txt pending", b"creation staged")
                    self.assertIn(b"goal child=0x", self.shell.command("goal run echo"))
                    self.expect_line("wait echo", b"echo exited 0x0000000000000000")
                    review = self.expect_line("goal diff --via external", b"external review timed out")
                    self.assertIn(b'create /work/report.txt with "pending"', review)
                    self.expect_line("cat /work/report.txt", b"cannot open path")
                    self.expect_line("cat /hello.txt", HELLO_TEXT)
                    if goal_timeout:
                        self.expect_line("goal status", b"deadline=expired")
                        self.expect_line("goal diff", b"no staged changes")
                        row, = self.expect_transaction_audit(goal, "publication-digest", 1)
                        self.assertIn(b"outcome=discarded-by-expiry", row)
                    else:
                        self.assertIn(b"Completed child=0x", self.shell.command("goal status"))
                        self.expect_line(
                            "goal commit",
                            b"supervisor review required (use goal diff --via external)",
                        )
                        self.expect_line("goal diff --via external", b"external review timed out")
                        self.expect_line("goal discard", b"file changes discarded")
                    self.expect_line("goal close", b"goal closed")

    def test_external_data_resets_between_launches(self):
        with TemporaryDirectory(prefix="clavenar-external-data-") as directory:
            path = Path(directory) / "external.elf"
            build_external_probe(path, writable=True)
            with self.boot_shell(qemu_args=("-initrd", shell_program_archive(path))) as boot:
                self.assertIn(b" program=external", boot)
                for _ in range(2):
                    run_output = self.shell.command("run external")
                    wait_output = self.expect_line("wait external", b"external exited 0x000000000000002a")
                    self.assertIn(b"external ELF", run_output + wait_output)

    def test_initrd_wasm_assets_mount_read_only_and_follow_directory_grants(self):
        module = bytes.fromhex(WASM_CONSTANT_MODULE)
        # A custom section fills the asset without changing its result.
        padding = PORTABLE_MODULE_BYTES - len(module) - 3
        module += bytes((0, (padding & 127) | 128, padding >> 7)) + bytes(padding)
        digest = sha256(module).hexdigest()
        with TemporaryDirectory(prefix="clavenar-initrd-assets-") as directory:
            path = Path(directory) / "assets.cpio"
            files = (
                (b"wasm/const-v2.wasm", module), (b"wasm/stdin.bin", b"boot input\r\n"),
                (b"wasm/input_2.bin", b""), (b"wasm/data.dat", b"constant"), (b"wasm/status.wasm", module),
                (b"wasm/rank.wasm", module), (b"wasm/words.wasm", module),
                (b"wasm/command.wasm", module), (b"wasm/command-input.bin", b"input"),
            )
            tree = bytearray(newc_archive(((b"wasm/", b""), *files)))
            tree[14:22] = b"000041ed"  # Directory with mode 0755.
            path.write_bytes(tree)
            args = ("-initrd", str(path))
            with self.boot_shell(qemu_args=args):
                self.expect_line("ls /", b"initrd")
                self.expect_line("ls /initrd", b"const-v2.wasm")
                self.expect_line("ls /initrd", b"data.dat")
                self.expect_line("ls /initrd", b"status.wasm")
                self.expect_line("ls /initrd", b"rank.wasm")
                self.expect_line("ls /initrd", b"words.wasm")
                self.expect_line("cat /initrd/stdin.bin", b"boot input")
                self.expect_line("write --hex /initrd/const-v2.wasm 41", b"cannot open path")
                self.expect_line("write --hex /initrd/new.bin 41", b"cannot open path")
                self.expect_line("mkdir /initrd/new", b"cannot create directory")
                self.expect_line("rm /initrd/stdin.bin", b"cannot remove path")
                self.expect_line("rmdir /initrd", b"cannot remove directory")
                self.expect_line("goal create --publish-under /initrd", b"cannot create goal")
                self.shell.command("cd /initrd")
                self.expect_line("pwd", b"/initrd")
                self.shell.command("cd ..")
                self.expect_line("pwd", b"/")

                self.create_goal(f"--read-under /initrd --read-bytes {len(module)} --reply-bytes 4")
                self.expect_line("goal grant-file --directory /initrd", b"file granted")
                self.launch_agent(f"--wasm-file const-v2.wasm --module-sha256 {digest}")
                self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                self.expect_line("recv hello", b"Wasm result 42")
                self.expect_line("goal audit --reads", f"read_bytes={len(module)}".encode())
                self.expect_line("goal close", b"goal closed")

            rejected = b"User initramfs archive invalid" if ARCH == "rv64" else b"AMD64 boot module rejected"
            for invalid in (
                files[:1] + ((b"./wasm/const-v2.wasm", module),),
                (files[0], (b"wasm/stdin.bin", bytes(PORTABLE_MODULE_BYTES + 1))),
                files + tuple((f"wasm/overflow-{index}.bin".encode("ascii"), b"extra") for index in range(10)),
                (files[0], (b"wasm/nested/module.wasm", module)),
                (files[0], (b"wasm/control\x1b.bin", b"bad name")),
            ):
                path.write_bytes(newc_archive(invalid))
                with self.boot_shell(qemu_args=args) as boot:
                    self.assertIn(rejected, boot.splitlines())
                    self.expect_line("ls /initrd", b"cannot open path")

            hardlink = bytearray(newc_archive(files))
            hardlink[38:46] = b"00000002"
            path.write_bytes(hardlink)
            with self.boot_shell(qemu_args=args) as boot:
                self.assertIn(rejected, boot.splitlines())
                self.expect_line("ls /initrd", b"cannot open path")

    def test_initrd_assets_preserve_a_recovered_path_with_the_same_name(self):
        with TemporaryDirectory(prefix="clavenar-initrd-conflict-") as directory:
            journal = Path(directory) / "tree.img"
            journal.write_bytes(b"CLVRNM07".ljust(9 * 512, b"\0"))
            path = Path(directory) / "assets.cpio"
            path.write_bytes(newc_archive(((b"wasm/stdin.bin", b"boot input"),)))
            with self.boot_shell(journal):
                self.create_goal("--durable")
                self.expect_line('goal stage-create initrd "retained path"', b"creation staged")
                self.assertIn(b"goal child=0x", self.shell.command("goal run hello"))
                self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                self.assertIn(b"ready to commit", self.shell.command("goal diff --via echo"))
                self.expect_durable_commit(b"creation committed")
                self.expect_line("goal close", b"goal closed")
            before = journal.read_bytes()
            with self.boot_shell(journal, read_only=True, qemu_args=("-initrd", str(path))) as boot:
                self.assertIn(b"User initramfs assets conflict with the recovered /initrd path", boot.splitlines())
                self.expect_line("cat /initrd", b"retained path")
                self.expect_line("cat /initrd/stdin.bin", b"cannot open path")
            self.assertEqual(journal.read_bytes(), before)

    def test_external_reads_granted_file_into_writable_data(self):
        with TemporaryDirectory(prefix="clavenar-external-file-") as directory:
            path = Path(directory) / "external.elf"
            build_external_probe(path, read_file=True)
            with self.boot_shell(qemu_args=("-initrd", shell_program_archive(path))):
                self.create_goal("--read-bytes 18")
                self.expect_line("goal grant-file /hello.txt", b"file granted")
                output = self.shell.command("goal run external")
                # The worker may write after the prompt. Drain its output before
                # the shell echoes the next command on the same UART.
                if b"external ELF" not in output.splitlines():
                    output += self.shell.read_until(b"external ELF\r\n", "external file probe output")
                self.assertIn(HELLO_TEXT, output.splitlines())
                self.expect_line("wait external", b"external exited 0x000000000000002a")
                self.expect_line("goal budget", b"read_bytes=18 read_limit_bytes=18 read_remaining_bytes=0")

    def test_timer_uses_firmware_timebase(self):
        with TemporaryDirectory(prefix="clavenar-timebase-") as directory:
            dtb = Path(directory) / "virt.dtb"
            blob = bytearray(dump_virt_dtb(dtb))
            total, structure, strings = unpack_from(">III", blob, 4)
            structure_size, = unpack_from(">I", blob, 36)
            name = blob.index(b"timebase-frequency\0", strings) - strings
            property_bytes = pack(">IIII", 3, 4, name, 10_000_000)
            offset = blob.index(property_bytes, structure, strings) + 12
            hz = 12_345_678
            blob[offset:offset + 4] = pack(">I", hz)
            dtb.write_bytes(blob)

            with self.boot_shell(qemu_args=("-dtb", str(dtb))) as boot:
                self.assertIn(f"timer timebase=0x{hz:016x} Hz".encode("ascii"), boot.splitlines())
                self.create_goal("--timeout-ms 150")
                self.agent_child_handle(self.shell.command("agent run --suspended hello"))
                self.expect_line("wait hello", b"hello cancelled reason=deadline")

            # Keep the modified rate first and append a second property in the same node.
            end = offset + 4
            blob[end:end] = property_bytes
            for position, length in ((4, total), (12, strings), (36, structure_size)):
                pack_into(">I", blob, position, length + len(property_bytes))
            dtb.write_bytes(blob)
            with self.boot_shell(qemu_args=("-dtb", str(dtb))) as boot:
                self.assertIn(b"timer timebase=0x0000000000989680 Hz", boot.splitlines())
                self.expect_line("cat /hello.txt", HELLO_TEXT)

    @unittest.skipUnless(ARCH == "rv64", "requires the RV64 firmware devicetree")
    def test_initramfs_stays_within_reported_unreserved_ram(self):
        with TemporaryDirectory(prefix="clavenar-initrd-memory-") as directory:
            dtb = Path(directory) / "virt.dtb"
            original = dump_virt_dtb(dtb)
            total, structure, strings = unpack_from(">III", original, 4)
            archive = Path(directory) / "input.cpio"
            archive.write_bytes(newc_archive(((b"wasm/input.bin", b"firmware input"),)))
            args = ("-dtb", str(dtb), "-initrd", str(archive))
            with self.boot_shell(qemu_args=args):
                self.expect_line("cat /initrd/input.bin", b"firmware input")

            # With 128 MiB of RAM, QEMU places the archive 64 MiB above the entry.
            address, length = 0x84200000, archive.stat().st_size
            exact = with_firmware_reservation(original, address, length)
            for firmware, admitted in (
                (exact, True),
                (with_firmware_reservation(exact, address, length), False),
                (with_firmware_reservation(exact, address + 1, length), False),
            ):
                dtb.write_bytes(firmware)
                with self.boot_shell(qemu_args=args):
                    self.expect_line("cat /initrd/input.bin", b"firmware input" if admitted else b"cannot open path")

            capped = bytearray(original)
            bank = original.index(pack(">QQ", 0x80000000, 128 << 20), structure, strings)
            pack_into(">Q", capped, bank + 8, 32 << 20)
            dtb.write_bytes(capped)
            with self.boot_shell(qemu_args=args):
                self.expect_line("cat /initrd/input.bin", b"cannot open path")
                self.expect_line("cat /hello.txt", HELLO_TEXT)

            dtb.write_bytes(with_firmware_reservation(original, 0x82000000, 80 << 20))
            entry = pack(">QQ", 0x82000000, 80 << 20)
            with self.boot_shell(qemu_args=args):
                self.expect_line("cat /initrd/input.bin", b"cannot open path")
                self.expect_line("cat /hello.txt", HELLO_TEXT)

            def begin(name):
                encoded = name + b"\0"
                return pack(">I", 1) + encoded.ljust((len(encoded) + 3) & ~3, b"\0")

            def property_bytes(name, value):
                offset = original.index(name + b"\0", strings) - strings
                return pack(">III", 3, len(value), offset) + value

            subtree = (begin(b"reserved-memory")
                       + property_bytes(b"#address-cells", pack(">I", 2))
                       + property_bytes(b"#size-cells", pack(">I", 2))
                       + property_bytes(b"ranges", b"")
                       + begin(b"firmware@82000000") + property_bytes(b"reg", entry)
                       + pack(">II", 2, 2))
            length, = unpack_from(">I", original, 36)
            root_end = structure + length - 8
            self.assertEqual(unpack_from(">II", original, root_end), (2, 9))
            static = bytearray(original)
            static[root_end:root_end] = subtree
            for position, offset in ((4, total), (12, strings), (36, length)):
                pack_into(">I", static, position, offset + len(subtree))
            dtb.write_bytes(static)
            with self.boot_shell(qemu_args=args):
                self.expect_line("cat /initrd/input.bin", b"cannot open path")
                self.expect_line("cat /hello.txt", HELLO_TEXT)

    @unittest.skipUnless(ARCH == "rv64", "requires the RV64 firmware devicetree")
    def test_boot_stops_when_firmware_reserves_the_frame_pool(self):
        with TemporaryDirectory(prefix="clavenar-frame-pool-") as directory:
            dtb = Path(directory) / "virt.dtb"
            dtb.write_bytes(with_firmware_reservation(dump_virt_dtb(dtb), 0x80200000, 16 << 20))
            with closing(QemuShell(qemu_args=("-dtb", str(dtb)))) as shell:
                output = shell.read_until(b"Boot frame pool is outside usable firmware RAM\r\n",
                                          "reserved frame pool rejection")
                self.assertNotIn(b"Sv39 paging enabled", output)

    @unittest.skipUnless(ARCH == "rv64", "requires the RV64 firmware devicetree")
    def test_fixed_boot_console_is_limited_to_qemu_virt(self):
        with TemporaryDirectory(prefix="clavenar-boot-platform-") as directory:
            dtb = Path(directory) / "virt.dtb"
            original = dump_virt_dtb(dtb)
            compatible = b"riscv-virtio\0"
            self.assertEqual(original.count(compatible), 1)
            alternate = original.replace(compatible, b"board,riscv0\0")
            dtb.write_bytes(alternate)
            args = ("-dtb", str(dtb))
            with self.boot_shell(qemu_args=args) as boot:
                self.assertIn(b"Console UART selected from firmware", boot.splitlines())
                self.expect_line("cat /hello.txt", HELLO_TEXT)

            dtb.write_bytes(alternate.replace(b"stdout-path\0", b"output-path\0"))
            with closing(QemuShell(qemu_args=args)) as shell:
                output = shell.read_until(b"No supported RV64 firmware console\r\n",
                                          "missing firmware console rejection")
                self.assertNotIn(b"Clavenar kernel booted", output)

    @unittest.skipUnless(ARCH == "rv64", "requires the RV64 firmware devicetree")
    def test_console_resolves_a_firmware_alias(self):
        with TemporaryDirectory(prefix="clavenar-console-") as directory:
            dtb = Path(directory) / "virt.dtb"
            original = dump_virt_dtb(dtb)
            total, structure, strings = unpack_from(">III", original, 4)
            length, = unpack_from(">I", original, 36)
            key = original.index(b"stdout-path\0", strings) - strings
            previous = b"/soc/serial@10000000\0"
            start = original.index(pack(">III", 3, len(previous), key) + previous, structure, strings)
            end = start + 12 + ((len(previous) + 3) & ~3)
            for name, admitted in ((b"serial0:115200n8\0", True), (b"missing:115200n8\0", False)):
                blob = bytearray(original)
                replacement = pack(">III", 3, len(name), key) + name.ljust((len(name) + 3) & ~3, b"\0")
                blob[start:end] = replacement
                delta = len(replacement) - (end - start)
                for position, offset in ((4, total), (12, strings), (36, length)):
                    pack_into(">I", blob, position, offset + delta)
                dtb.write_bytes(blob)
                with self.boot_shell(qemu_args=("-dtb", str(dtb))) as boot:
                    self.assertEqual(b"Console UART selected from firmware" in boot.splitlines(), admitted)
                    self.expect_line("cat /hello.txt", HELLO_TEXT)

    @unittest.skipUnless(ARCH == "rv64", "requires the RV64 SiFive machine")
    def test_sifive_u_console_wakes_on_the_supervisor_hart(self):
        feature = "qemu-goal-cancel-reason-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        with TemporaryDirectory(prefix="clavenar-sifive-u-") as directory:
            trace = Path(directory) / "interrupts.log"
            args = ("-machine", "sifive_u", "-smp", "2", "-d", "int", "-D", str(trace))
            with self.boot_shell(kernel=kernel, qemu_args=args) as boot:
                self.assertRegex(boot, rb"(?m)^Boot HART ID\s+: 1\r?$")
                self.assertIn(b"Console UART selected from firmware", boot.splitlines())
                self.expect_line("cat /hello.txt", HELLO_TEXT)
                self.create_goal("")
                self.expect_line("goal grant-file /hello.txt", b"file granted")
                started = self.shell.command("goal run grep")
                spinning = b"CPU fixture spinning\r\n"
                if spinning not in started:
                    self.shell.read_until(spinning, "busy goal child")
                sleep(0.025)
                with trace.open("rb") as interrupts:
                    interrupts.seek(0, os.SEEK_END)
                    self.expect_line("pwd", b"/")
                    observed = interrupts.read()
                self.assertRegex(observed, rb"(?m)hart:1, async:1, .*desc=s_external")
                self.expect_line("goal cancel", b"goal cancelled")

    @unittest.skipUnless(ARCH == "rv64", "requires the RV64 firmware devicetree")
    def test_virtio_translates_the_firmware_bus_address(self):
        with TemporaryDirectory(prefix="clavenar-soc-ranges-") as directory:
            dtb = Path(directory) / "virt.dtb"
            original = dump_virt_dtb(dtb)
            total, structure, strings = unpack_from(">III", original, 4)
            length, = unpack_from(">I", original, 36)
            registers = original.index(b"reg\0", strings) - strings
            ranges = original.index(b"ranges\0", strings) - strings
            mapping = original.index(pack(">III", 3, 0, ranges), structure, strings)
            physical, child, page = 0x10001000, 0x110001000, 4096
            rebased = bytearray(original)
            for slot in range(8):
                address = physical + page * slot
                entry = original.index(pack(">IIIQQ", 3, 16, registers, address, page),
                                       structure, strings)
                pack_into(">Q", rebased, entry + 12, child + page * slot)
            journal = Path(directory) / "tree.img"
            journal.write_bytes(b"CLVRNM07".ljust(9 * 512, b"\0"))
            for size, accepted in ((8 * page, True), (8 * page - 1, False)):
                blob = bytearray(rebased)
                table = pack(">6Q", 0, 0, 1 << 32, child, physical, size)
                blob[mapping:mapping + 12] = pack(">III", 3, len(table), ranges) + table
                for position, offset in ((4, total), (12, strings), (36, length)):
                    pack_into(">I", blob, position, offset + len(table))
                dtb.write_bytes(blob)
                with self.boot_shell(journal, qemu_args=("-dtb", str(dtb))) as boot:
                    self.assertEqual(b"virtio block sectors=" in boot, accepted)
                    self.expect_line("cat /hello.txt", HELLO_TEXT)

            def property_bytes(name, value):
                key = original.index(name + b"\0", strings) - strings
                return pack(">III", 3, len(value), key) + value.ljust((len(value) + 3) & ~3, b"\0")

            first = original.index(pack(">I", 1) + b"virtio_mmio@10008000\0", structure, strings)
            end = original.index(pack(">I", 1) + b"plic@c000000\0", first, strings)
            devices = original[first:end]
            nested = 0x30001000
            for slot in range(8):
                physical_slot, nested_slot = physical + page * slot, nested + page * slot
                devices = devices.replace(f"virtio_mmio@{physical_slot:x}\0".encode(),
                                          f"virtio_mmio@{nested_slot:x}\0".encode())
                devices = devices.replace(pack(">IIIQQ", 3, 16, registers, physical_slot, page),
                                          pack(">IIIII", 3, 8, registers, nested_slot, page))
            outer_ranges = property_bytes(b"ranges", pack(">6Q", 0, 0, 1 << 32, child, physical, 8 * page))
            bridge = (pack(">I", 1) + b"bridge@110001000\0\0\0\0"
                      + property_bytes(b"compatible", b"simple-bus\0")
                      + property_bytes(b"#address-cells", pack(">I", 1))
                      + property_bytes(b"#size-cells", pack(">I", 1)))
            for size, status, accepted in ((8 * page, b"okay\0", True),
                                           (8 * page - 1, b"okay\0", False),
                                           (8 * page, b"disabled\0", False)):
                subtree = (bridge + property_bytes(b"ranges", pack(">IQI", nested, child, size))
                           + property_bytes(b"status", status) + devices + pack(">I", 2))
                blob = bytearray(original)
                blob[first:end] = subtree
                blob[mapping:mapping + 12] = outer_ranges
                delta = len(subtree) - (end - first) + len(outer_ranges) - 12
                for position, offset in ((4, total), (12, strings), (36, length)):
                    pack_into(">I", blob, position, offset + delta)
                dtb.write_bytes(blob)
                with self.boot_shell(journal, qemu_args=("-dtb", str(dtb))) as boot:
                    self.assertEqual(b"virtio block sectors=" in boot, accepted)
                    if accepted:
                        self.expect_line("goal status --durable", b"journal_state=writable")
                    self.expect_line("cat /hello.txt", HELLO_TEXT)

    @unittest.skipUnless(ARCH == "rv64", "requires the RV64 PLIC")
    def test_plic_uses_the_enable_bank_for_a_high_uart_interrupt(self):
        with TemporaryDirectory(prefix="clavenar-plic-banks-") as directory:
            dtb = Path(directory) / "virt.dtb"
            blob = bytearray(dump_virt_dtb(dtb))
            structure, strings = unpack_from(">II", blob, 8)
            key = blob.index(b"interrupts\0", strings) - strings
            offset = blob.index(pack(">IIII", 3, 4, key, 10), structure, strings)
            pack_into(">I", blob, offset + 12, 44)
            dtb.write_bytes(blob)
            monitor = Path(directory) / "qmp.sock"
            args = ("-dtb", str(dtb), "-qmp", f"unix:{monitor},server=on,wait=off")
            with self.boot_shell(qemu_args=args) as boot:
                self.assertIn(b"Console UART selected from firmware", boot.splitlines())
                with qmp_session(monitor) as qmp:
                    result = qmp("human-monitor-command", **{"command-line": "xp /1wx 0x0c002084"})
                self.assertEqual(int(result.split()[-1], 16), 1 << (44 - 32))

    @unittest.skipUnless(ARCH == "rv64", "requires the RV64 PLIC")
    def test_plic_uses_the_boot_harts_described_supervisor_context(self):
        with TemporaryDirectory(prefix="clavenar-plic-context-") as directory:
            dtb = Path(directory) / "virt.dtb"
            blob = bytearray(dump_virt_dtb(dtb))
            structure, strings = unpack_from(">II", blob, 8)
            key = blob.index(b"interrupts-extended\0", strings) - strings
            node = blob.index(b"plic@c000000\0", structure, strings)
            offset = blob.index(pack(">III", 3, 16, key), node, strings) + 12
            first_cpu, machine, second_cpu, supervisor = unpack_from(">IIII", blob, offset)
            self.assertEqual((machine, supervisor), (11, 9))
            self.assertEqual(first_cpu, second_cpu)
            pack_into(">IIII", blob, offset, first_cpu, supervisor, second_cpu, machine)
            dtb.write_bytes(blob)
            monitor = Path(directory) / "qmp.sock"
            args = ("-dtb", str(dtb), "-qmp", f"unix:{monitor},server=on,wait=off")
            with self.boot_shell(qemu_args=args) as boot:
                self.assertIn(b"firmware PLIC supervisor context=0x0000000000000000", boot.splitlines())
                with qmp_session(monitor) as qmp:
                    result = qmp("human-monitor-command", **{"command-line": "xp /1wx 0x0c002000"})
                self.assertEqual(int(result.split()[-1], 16), 1 << 10)

    @unittest.skipUnless(ARCH == "rv64", "requires the RV64 firmware devicetree")
    def test_virtio_block_requires_an_advertised_transport(self):
        with TemporaryDirectory(prefix="clavenar-virtio-firmware-") as directory:
            dtb = Path(directory) / "virt.dtb"
            original = dump_virt_dtb(dtb)
            journal = Path(directory) / "tree.img"
            journal.write_bytes(b"CLVRNM07".ljust(9 * 512, b"\0"))
            args = ("-dtb", str(dtb))
            with self.boot_shell(journal, qemu_args=args):
                durable = self.shell.command("goal status --durable")
                self.assertIn(b"writes=available", durable)

            unsupported = original.replace(b"virtio,mmio\0", b"virtio,omit\0")
            structure, strings = unpack_from(">II", original, 8)
            key = original.index(b"interrupt-parent\0", strings) - strings
            property_header = pack(">III", 3, 4, key)
            plic_property = original.index(property_header, structure, strings)
            value = original[plic_property:plic_property + 16]
            wrong_controller = original.replace(value, property_header + pack(">I", 0x7ffffffe))
            for modified in (unsupported, wrong_controller):
                self.assertNotEqual(modified, original)
                dtb.write_bytes(modified)
                with self.boot_shell(journal, qemu_args=args) as boot:
                    self.assertNotIn(b"virtio block sectors=", boot)
                    self.expect_line("goal status --durable", b"durable journal unavailable")
                    self.expect_line("cat /hello.txt", HELLO_TEXT)

    def expect_egress_audit(self, expected_rows, *, overwritten, last_closed=False):
        command = "goal audit --last-closed --egress" if last_closed else "goal audit --egress"
        output = self.shell.command(command)
        counts = f"entries={len(expected_rows)} overwritten={overwritten}".encode("ascii")
        self.assertRegex(output, rb"(?m)^goal=0x[0-9a-f]{16} " + counts + rb"\r?$")
        rows = [line for line in output.splitlines() if line.startswith(b"operation=")]
        self.assertEqual(rows, expected_rows, output)
        return output

    def expect_console_write_denial(self, child):
        output = self.expect_egress_audit(
            [b"operation=console-write denied=guest-only caller=member caller_child=" + child],
            overwritten=0,
        )
        self.assertNotIn(HELLO_GREETING, output, "The audit printed the denied console payload")

    def agent_child_handle(self, output):
        child = re.search(rb"(?m)^agent=0x[0-9a-f]{16} child=(0x[0-9a-f]{16})\r?$", output)
        self.assertIsNotNone(child, output)
        return child[1]

    def launch_agent(self, arguments):
        return self.agent_child_handle(self.shell.command(f"agent run hello {arguments}"))

    def write_protected_file(self):
        prefix = f"write --guest-only {PROTECTED_PATH} "
        output = self.shell.command(prefix + PROTECTED_TEXT.decode("ascii"))
        # The boot hello task can print diagnostics between characters of the echo.
        echo = re.sub(
            rb"(?:timer|exit) switch task [0-9]+ -> task [0-9]+\r\n"
            rb"|task 1 user exit status=0x0000000000000000\r\n"
            rb"|AMD64 user exited status=0 task=1\r\n",
            b"", output,
        )
        self.assertIn(prefix.encode("ascii"), echo.splitlines(), output)
        self.assertNotIn(PROTECTED_TEXT, echo, "The write echoed protected text")

    def expect_protected_cat_notice(self):
        output = self.expect_line(f"cat {PROTECTED_PATH}", b"protected file. Use cat --show-protected.")
        self.assertNotIn(PROTECTED_TEXT, output, "Plain cat printed protected text")

    def expect_protected_wait(self):
        output = self.expect_line("wait hello", b"hello exited (detail protected). Use wait --show-protected.")
        self.assertNotIn(b"hello exited 0x", output, "Plain wait printed protected exit details")
        return output

    def expect_protected_failure_report(self, command, child, *, field=b"exit"):
        output = self.expect_line(command, b"Failed child=" + child + b" " + field + b"=<protected>")
        self.assertNotIn(field + b"=0x", output, f"{command!r} printed protected failure details")

    def expect_wait_once(self, status):
        self.expect_line("wait --show-protected hello", f"hello exited 0x{status:016x}".encode("ascii"))
        self.expect_line("wait --show-protected hello", b"no pending launch")

    def test_guest_only_file_display(self):
        with self.boot_shell():
            self.write_protected_file()
            self.expect_protected_cat_notice()
            self.expect_line(f"cat --show-protected {PROTECTED_PATH}", PROTECTED_TEXT)
            self.expect_protected_cat_notice()

    def test_hex_writes_preserve_bytes_and_guest_only_policy(self):
        with self.boot_shell():
            self.shell.command("write --hex /ordinary.bin 00410d0a")
            output = self.shell.command("cat /ordinary.bin")
            self.assertTrue(output.endswith(b"\0A\r\n"), output)
            for invalid in ("0041F", "0041x0"):
                self.expect_line(f"write --hex /ordinary.bin {invalid}", b"invalid hexadecimal file contents")
                self.assertEqual(self.shell.command("cat /ordinary.bin"), output)

            secret = "0042Aa0a"
            written = self.expect_line(
                f"write --hex --guest-only /private.bin {secret}", b"write --hex --guest-only /private.bin ",
            )
            self.assertNotIn(secret.encode(), written)
            self.expect_line("cat /private.bin", b"protected file. Use cat --show-protected.")
            shown = self.shell.command("cat --show-protected /private.bin")
            self.assertTrue(shown.endswith(b"\0B\xaa\n"), shown)

    def test_guest_only_directory_reads(self):
        protected_files = (
            (BOOT_PROTECTED_PATH, BOOT_PROTECTED_TEXT),
            (PROTECTED_PATH, PROTECTED_TEXT),
        )
        with self.boot_shell():
            self.write_protected_file()
            for path, contents in protected_files:
                self.expect_line(f"cat --show-protected {path}", contents)

            goal = self.create_goal("--read-bytes 64")
            for path, contents in protected_files:
                output = self.expect_line(f"goal grant-file {path}", b"cannot grant file")
                self.assertNotIn(contents, output)
            self.expect_line("goal audit --reads", b"read_bytes=0")
            self.expect_line("goal grant-file /hello.txt", b"file granted")
            self.expect_line("goal grant-file /about.txt", b"cannot grant file")
            audit_rows = [
                b"mode=read denied=protected-source caller=shell",
                b"mode=read denied=protected-source caller=shell",
                b"mode=read granted caller=shell",
                b"mode=read denied=no-grant-slot caller=shell",
            ]
            header = b"goal=" + goal + b" entries=4 overwritten=0"
            audit = self.expect_line("goal audit --file-grants", header)
            self.assertEqual([line for line in audit.splitlines() if line.startswith(b"mode=")], audit_rows)
            for path, contents in protected_files:
                self.assertNotIn(path.encode(), audit)
                self.assertNotIn(contents, audit)
            self.expect_line("goal close", b"goal closed")
            saved = self.expect_line("goal audit --file-grants --last-closed", header)
            self.assertEqual([line for line in saved.splitlines() if line.startswith(b"mode=")], audit_rows)

            for path, contents in protected_files:
                with self.subTest(path=path):
                    name = Path(path).name
                    output = self.expect_line(f"askat hello / {name}", b"cannot read requested file")
                    output += self.expect_line("wait hello", b"hello exited 0x0000000000000001")
                    output += self.expect_line(f"askfile --stream hello {path}", b"cannot run scoped hello")
                    output += self.expect_line("wait hello", b"no pending launch")
                    self.assertNotIn(contents, output, f"A denied read printed {path}")

            self.expect_line("askat hello / hello.txt", HELLO_TEXT)
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")

    def test_confidential_file_requires_classified_goal(self):
        with TemporaryDirectory(prefix="clv-confidential-file-") as directory:
            program = Path(directory) / "external.elf"
            build_external_probe(program, source="tests/fixtures/confidential_file_probe.rs")
            contents = b"classified file payload"
            archive = program.with_suffix(".cpio")
            archive.write_bytes(newc_archive((
                (b"external.elf", program.read_bytes()),
                (b"wasm/confidential/sealed.txt", contents + b"\r\n"),
            )))
            with self.boot_shell(qemu_args=("-initrd", archive)):
                path = "/work/sealed.txt"
                self.shell.command("mkdir /work")
                write = f"write --confidential {path} "
                echoed = self.expect_line(write + contents.decode("ascii"), write.encode("ascii"))
                self.assertNotIn(contents, echoed)
                for flags in ("", "--guest-only "):
                    self.expect_line(f"write {flags}{path} replacement", b"cannot open path")

                for root in ("/work", "/initrd"):
                    path = f"{root}/sealed.txt"
                    self.expect_line(f"cat {path}", b"protected file. Use cat --show-protected.")
                    self.assertNotIn(b"sealed.txt", self.shell.command(f"ls {root}").splitlines())
                    self.expect_line(f"ls --show-protected {root}", b"sealed.txt")
                    self.expect_line(f"cat --show-protected {path}", contents)
                    for options in ("", "--egress guest-only", "--classification confidential"):
                        confidential = options.endswith("confidential")
                        self.create_goal(options)
                        if confidential:
                            self.expect_line(f"goal grant-file {path}", b"file granted")
                        else:
                            self.expect_line(f"goal grant-file {path}", b"cannot grant file")
                            self.expect_line("goal audit --file-grants", b"mode=read denied=protected-source caller=shell")
                        self.expect_line("goal close", b"goal closed")

                        self.create_goal(options)
                        self.expect_line(f"goal grant-file --directory {root}", b"file granted")
                        self.agent_child_handle(self.shell.command("agent run external"))
                        wait = "wait --show-protected external" if options else "wait external"
                        self.expect_line(wait, f"external exited {int(confidential):#018x}".encode("ascii"))
                        read_bytes = len(contents) + 2 + len("sealed.txt") if confidential else 0
                        self.expect_line("goal audit --reads", f"read_bytes={read_bytes}".encode("ascii"))
                        self.expect_line("goal close", b"goal closed")

    def test_guest_only_names_are_hidden_in_granted_directory(self):
        with TemporaryDirectory(prefix="clavenar-protected-directory-") as directory:
            program = Path(directory) / "external.elf"
            build_external_probe(program, source="tests/fixtures/protected_directory_probe.rs")
            archive = Path(directory) / "programs.cpio"
            archive.write_bytes(newc_archive(((b"external.elf", program.read_bytes()),)))
            with self.boot_shell(qemu_args=("-initrd", archive)):
                self.write_protected_file()
                self.shell.command("write /visible.txt ordinary")
                self.shell.command("mkdir /work")
                listing = self.shell.command("ls /").splitlines()
                for name in (b"visible.txt", b"work"):
                    self.assertIn(name, listing)
                shown = self.shell.command("ls --show-protected /").splitlines()
                for name in (b"guest-only.txt", b"notes.txt"):
                    self.assertNotIn(name, listing)
                    self.assertIn(name, shown)
                self.shell.command("askat external / unused")
                self.expect_line("wait external", b"external exited 0x0000000000000000")
                goal = self.create_goal("")
                self.expect_line("goal grant-file --directory /", b"file granted")
                self.expect_line("goal audit --file-grants", b"mode=directory granted caller=shell")
                child = self.agent_child_handle(self.shell.command("agent run external"))
                self.expect_line("wait external", b"external exited 0x0000000000000000")
                self.expect_read_audit(goal, [
                    b"child=%s requested=64 bytes=%d remaining_before=unlimited read" % (child, size)
                    for size in (9, 9, 11, 4)
                ], read_bytes=33)
                self.expect_line("goal close", b"goal closed")

                goal = self.create_goal("--read-bytes 9")
                self.expect_line("goal grant-file --directory /", b"file granted")
                child = self.agent_child_handle(self.shell.command("agent run external"))
                self.expect_line("wait external", b"external exited 0x0000000000000001")
                self.expect_read_audit(goal, [
                    b"child=%s requested=64 bytes=9 remaining_before=9 read" % child,
                    b"child=%s requested=64 bytes=9 remaining_before=0 denied=insufficient-read-bytes limit=goal" % child,
                ], read_bytes=9)
                self.expect_line("goal budget", b"read_bytes=9 read_limit_bytes=9 read_remaining_bytes=0")
                self.expect_line("goal close", b"goal closed")

                self.shell.command("write /work/revocation.txt retained")
                self.create_goal("")
                self.expect_line("goal grant-file --directory /", b"file granted")
                launched = self.shell.command("goal run external")
                self.assertIn(b"goal child=0x", launched)
                ready = b"directory descendants ready\r\n"
                if ready not in launched:
                    self.shell.read_until(ready, "directory descendants open")
                self.expect_line("goal revoke-file", b"file revoked")
                self.expect_line("wait external", b"external exited 0x0000000000000000")
                self.expect_line("goal audit --reads", b"read_bytes=33")
                self.expect_line("goal close", b"goal closed")
                self.shell.command("rm /work/revocation.txt")

                self.create_goal("--read-under /work")
                self.expect_line("goal grant-file --directory /", b"cannot grant file")
                self.expect_line("goal audit --file-grants", b"mode=directory denied=outside-policy caller=shell")
                self.expect_line("goal grant-file --directory /work", b"file granted")
                self.expect_line("goal close", b"goal closed")

                self.create_goal("")
                self.expect_line("goal grant-file --directory /work", b"file granted")
                self.expect_line("rmdir /work", b"cannot remove directory")
                self.expect_line("goal revoke-file", b"file revoked")
                self.shell.command("rmdir /work")
                self.expect_line("ls /work", b"cannot open path")
                self.expect_line("goal close", b"goal closed")
                self.shell.command("mkdir /work")
                self.shell.command("write --guest-only /work/private.txt protected")
                self.assertNotIn(b"private.txt", self.shell.command("ls /work").splitlines())
                self.expect_line("ls --show-protected /work", b"private.txt")
                self.expect_line("rmdir /work", b"cannot remove directory")

    def test_agent_reads_under_a_directory_grant(self):
        private, public = b"private input", b"public input"
        with self.boot_shell():
            self.shell.command("mkdir /work")
            self.shell.command("write /work/public.txt " + public.decode())
            self.shell.command("write --guest-only /work/notes.txt " + private.decode())
            for path, egress, result in (
                ("public.txt", "", public),
                ("notes.txt", "", None),
                ("../hello.txt", "", None),
                ("notes.txt", " --egress guest-only", private),
            ):
                with self.subTest(path=path, egress=egress):
                    self.create_goal(f"--read-under /work --read-bytes 15 --reply-bytes 15{egress}")
                    if path == "public.txt":
                        self.expect_line("agent run hello --read public.txt", b"cannot start agent")
                    self.expect_line("goal grant-file --directory /work", b"file granted")
                    self.launch_agent(f"--read {path}")
                    status = int(result is None)
                    wait = "wait --show-protected hello" if egress else "wait hello"
                    self.expect_line(wait, f"hello exited 0x{status:016x}".encode())
                    if egress:
                        hidden = self.expect_line("recv hello", b"protected reply pending. Use recv --show-protected.")
                        self.assertNotIn(private, hidden)
                    recv = "recv --show-protected hello" if egress else "recv hello"
                    reply = self.expect_line(recv, result or b"cannot read requested file")
                    if not egress:
                        self.assertNotIn(private, reply)
                    spent = len(result) + 2 if result is not None else 0
                    self.expect_line("goal audit --reads", f"read_bytes={spent}".encode())
                    self.expect_line("goal close", b"goal closed")

    def test_guest_only_file_grant_revocation(self):
        file_bytes = BOOT_PROTECTED_TEXT + b"\r\n"
        byte_count = len(file_bytes)
        denied_reply = b"cannot read requested file"

        def launch_suspended_reader():
            created = self.shell.command(
                f"goal create --egress guest-only --read-bytes {byte_count} --reply-bytes {byte_count}"
            )
            self.assertIn(b"goal created 0x", created)
            self.expect_line(f"goal grant-file {BOOT_PROTECTED_PATH}", b"file granted")
            child = self.agent_child_handle(self.shell.command("agent run --suspended hello"))
            self.expect_line("agent status", b"Suspended child=" + child)

        with self.boot_shell():
            launch_suspended_reader()
            self.expect_line("goal revoke-file", b"file revoked")
            self.expect_line("agent resume", b"agent resumed")
            self.expect_protected_wait()
            hidden = self.expect_line("recv hello", b"protected reply pending. Use recv --show-protected.")
            self.assertNotIn(denied_reply, hidden)
            self.assertNotIn(BOOT_PROTECTED_TEXT, hidden)
            reply = self.expect_line("recv --show-protected hello", denied_reply)
            self.assertNotIn(BOOT_PROTECTED_TEXT, reply)
            reads = self.expect_line("goal audit --reads", b"read_bytes=0")
            self.assertRegex(reads, rb"(?m)^goal=0x[0-9a-f]{16} entries=0 overwritten=0\r?$")
            self.expect_wait_once(1)
            self.expect_line("goal close", b"goal closed")

            launch_suspended_reader()
            self.expect_line("agent resume", b"agent resumed")
            self.expect_wait_once(0)
            reply = self.expect_line("recv --show-protected hello", BOOT_PROTECTED_TEXT)
            self.assertIn(file_bytes, reply)
            self.expect_line("goal audit --reads", f"read_bytes={byte_count}".encode("ascii"))
            self.expect_line("goal close", b"goal closed")

    def expect_shell_fixture_pass(self, feature, success_line, *, inputs=(), qemu_args=()):
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        with closing(QemuShell(kernel=kernel, qemu_args=qemu_args)) as shell:
            output = b""
            for ready, data in inputs:
                output += shell.read_until(ready, feature)
                shell.send(data)
            output += shell.read_until(b"all tasks exited\r\n", feature)
            self.assertIn(b"Clavenar kernel booted", output)
            self.assertIn(b"Sv39 paging enabled", output)
            lines = output.splitlines()
            self.assertIn(success_line, lines, output)
            self.assertIn(b"task 2 user exit status=0x0000000000000000", lines, output)
            return lines

    def test_retained_protected_handle_after_path_reuse(self):
        self.expect_shell_fixture_pass("qemu-retained-handle-test", b"retained handle test passed")

    def test_guest_only_shell_stream_denial(self):
        self.expect_shell_fixture_pass(
            "qemu-guest-only-stream-test",
            b"guest-only stream test passed",
            inputs=((b"task 1 user exit status=0x0000000000000000\r\n", b"\n"),),
        )

    def test_supervisor_stack_guard_fault(self):
        feature = "qemu-stack-guard-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        with closing(QemuShell(kernel=kernel)) as shell:
            output = shell.read_until(b"fatal trap scause=", "supervisor stack guard access")
            self.assertIn(b"Sv39 paging enabled", output)
            guard = re.search(rb"(?m)^supervisor stack guard=(0x[0-9a-f]{16})\r?$", output)
            self.assertIsNotNone(guard, output)
            fault = shell.read_until(b"\r\n", "supervisor stack guard fault registers")
            self.assertRegex(fault, rb"^0x000000000000000d sepc=0x[0-9a-f]{16} stval=" + guard[1] + rb"$")

    def test_user_stack_guard_fault(self):
        feature = "qemu-user-stack-guard-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        with self.boot_shell(kernel=kernel):
            launched = self.shell.command("run echo")
            waited = self.expect_line("wait echo", b"echo fault scause=0x000000000000000d")
            self.assertRegex(
                launched + waited,
                rb"(?m)^task 3 fault scause=0x000000000000000d sepc=0x[0-9a-f]{16}"
                rb" stval=0x0000000000402000\r?$",
            )
            self.expect_line("cat /hello.txt", HELLO_TEXT)

    def test_user_access_to_supervisor_memory_faults(self):
        feature = "qemu-supervisor-memory-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        with self.boot_shell(kernel=kernel) as boot:
            marker = re.search(
                rb"(?m)^supervisor test marker=(0x[0-9a-f]{16}) value=0x51a45a5a19c0ffee\r?$",
                boot,
            )
            self.assertIsNotNone(marker, boot)

            for program, task, cause in (("echo", 3, 13), ("grep", 4, 15)):
                with self.subTest(program=program):
                    launched = self.shell.command(f"run {program}")
                    waited = self.expect_line(
                        f"wait {program}", f"{program} fault scause=0x{cause:016x}".encode("ascii"),
                    )
                    self.assertRegex(
                        launched + waited,
                        rb"(?m)^task %d fault scause=0x%016x sepc=0x[0-9a-f]{16} stval=" % (task, cause)
                        + marker[1] + rb"\r?$",
                    )
                    self.assertIn(marker[0].rstrip(b"\r"), (launched + waited).splitlines())

            launched = self.shell.command("run hello")
            waited = self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.assertIn(HELLO_GREETING, (launched + waited).splitlines())
            self.expect_line("recv hello", b"hello ready")
            self.expect_line("cat /hello.txt", HELLO_TEXT)

    def test_shell_only_uart_input(self):
        self.expect_shell_fixture_pass(
            "qemu-uart-input-test",
            b"UART input test passed",
            inputs=(
                (b"UART test ready for standalone input\r\n", b"S1\n"),
                (b"UART test ready for guest-only input\r\n", b"G2\n"),
            ),
        )
        with self.boot_shell():
            payload = "0123456789abcdefghijklmnopqrstuvwxyz"
            output = self.expect_line(f"ask --stdio echo {payload}", payload.encode("ascii"))
            self.assertNotIn(b"stdio exchange failed", output)
            self.expect_line("wait echo", b"echo exited 0x0000000000000000")

    def test_shell_parks_while_waiting_for_uart_input(self):
        with TemporaryDirectory(prefix="clavenar-idle-shell-") as directory:
            trace = Path(directory) / "interrupts.log"
            with self.boot_shell(qemu_args=("-d", "int", "-D", str(trace))):
                # Let the shell finish printing the prompt and enter the read call.
                sleep(0.025)
                with trace.open("rb") as interrupts:
                    start = interrupts.seek(0, os.SEEK_END)
                    sleep(0.1)
                    sample = interrupts.read(trace.stat().st_size - start)
                self.assertEqual(sample.count(b"desc=supervisor_ecall"), 0, "The idle timer kept rearming")
                self.assertEqual(sample.count(b"desc=user_ecall"), 0, "The idle shell kept making syscalls")

                self.expect_line("pwd", b"/")
                prefix = f"write --guest-only {PROTECTED_PATH} ".encode("ascii")
                display = f"cat --show-protected {PROTECTED_PATH}".encode("ascii")
                commands = (b"cat /hello.txt", prefix + PROTECTED_TEXT, display)
                self.shell.send(b"\r\n".join(commands) + b"\r\n")
                self.assertIn(HELLO_TEXT, self.shell.read_prompt("pasted cat").splitlines())
                written = self.shell.read_prompt("pasted protected write")
                self.assertIn(prefix, written.splitlines())
                self.assertNotIn(PROTECTED_TEXT, written)
                self.assertIn(PROTECTED_TEXT, self.shell.read_prompt("pasted protected cat").splitlines())

    def test_shell_wakes_for_uart_interrupt_while_goal_child_runs(self):
        feature = "qemu-goal-cancel-reason-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        with TemporaryDirectory(prefix="clavenar-busy-uart-") as directory:
            trace = Path(directory) / "interrupts.log"
            with self.boot_shell(kernel=kernel, qemu_args=("-d", "int", "-D", str(trace))):
                self.create_goal("")
                self.expect_line("goal grant-file /hello.txt", b"file granted")
                launched = self.shell.command("goal run grep")
                self.assertIn(b"goal child=0x", launched)
                spinning = b"CPU fixture spinning\r\n"
                if spinning not in launched:
                    self.shell.read_until(spinning, "busy goal child")
                sleep(0.025)

                with trace.open("rb") as interrupts:
                    interrupts.seek(0, os.SEEK_END)
                    self.expect_line("pwd", b"/")
                    self.assertIn(b"desc=s_external", interrupts.read())

                self.expect_line("goal cancel", b"goal cancelled")
                self.expect_line("wait grep", b"grep cancelled reason=requested")
                self.expect_line("goal close", b"goal closed")

    def test_reply_and_wait_after_goal_close(self):
        with self.boot_shell():
            self.write_protected_file()
            # The write adds CRLF. find-greeting@4 reserves 1,024 bytes for local MCP.
            read_bytes = len(PROTECTED_TEXT) + 2
            created = self.shell.command(
                "goal create --egress guest-only --children 2 --allow-tool text.search@1 "
                f"--read-bytes {read_bytes} --reply-bytes {1024 + read_bytes}"
            )
            self.assertIn(b"goal created 0x", created)
            self.expect_line(f"goal grant-file --delegate-to grep --argument Hello {PROTECTED_PATH}", b"file granted")
            launched = self.shell.command("agent run hello --mock find-greeting@4")
            self.assertIn(b"agent=0x", launched)
            self.expect_protected_wait()
            self.expect_line("goal audit --reads", f"read_bytes={read_bytes}".encode("ascii"))
            self.expect_line("goal close", b"goal closed")

            output = self.expect_line("recv hello", b"protected reply pending. Use recv --show-protected.")
            self.assertNotIn(PROTECTED_TEXT, output, "Plain recv printed protected text after goal close")
            self.expect_protected_wait()

            output = self.expect_line("recv --show-protected hello", PROTECTED_TEXT)
            self.assertEqual(output.splitlines().count(PROTECTED_TEXT), 1, output)
            self.expect_line("recv --show-protected hello", b"no message")
            self.expect_wait_once(0)

    def test_nonzero_wait_after_goal_close(self):
        with self.boot_shell():
            created = self.shell.command("goal create --reply-bytes 11")
            self.assertIn(b"goal created 0x", created)
            launched = self.shell.command("agent run hello")
            self.agent_child_handle(launched)
            waited = self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.assertIn(HELLO_GREETING, (launched + waited).splitlines())
            ordinary = b"task 1 user probe" if ARCH == "rv64" else b"AMD64 user exited status=0 task=1"
            self.assertIn(ordinary, (launched + waited).splitlines())
            self.expect_line("recv hello", b"hello ready")
            self.expect_egress_audit([], overwritten=0)
            self.expect_line("goal close", b"goal closed")

            created = self.shell.command("goal create --egress guest-only --reply-bytes 11")
            self.assertIn(b"goal created 0x", created)
            monitor = self.shell.command("goal observe --on-finish echo")
            self.assertIn(b"goal monitor=0x", monitor)
            launched = self.shell.command("agent run hello")
            child = self.agent_child_handle(launched)
            output = launched + self.expect_protected_wait()
            self.assertNotIn(HELLO_GREETING, output, "Guest-only hello printed its UART greeting")
            # The shell-owned finish monitor can also exit during this read.
            self.assertNotRegex(
                output, rb"(?m)^AMD64 user exited status=[0-9]+ task=1\r?$",
                "PC diagnostics printed the protected hello task's completion",
            )
            self.assertNotIn(b"task 1 user exit status=", output, "UART log printed the protected exit status")
            self.assertNotIn(b"task 1 user probe", output, "UART log printed the guest-only probe")
            self.assertNotRegex(
                output, rb"(?m)^(?:timer|exit|wait) switch (?:task 1\b|task \d+ -> task 1\b)",
            )
            self.expect_console_write_denial(child)

            for command in ("goal status", "agent status", "goal observe echo"):
                self.expect_protected_failure_report(command, child)
            self.expect_line("recv --show-protected hello", b"hello ready")
            self.expect_line("goal close", b"goal closed")
            self.expect_protected_failure_report("goal observe --collect", child)
            self.expect_protected_wait()
            # hello exits with status 1 when the guest-only policy denies its serial write.
            self.expect_wait_once(1)

    def test_guest_only_goal_child_console_write_denial(self):
        with self.boot_shell():
            goal = self.create_goal("--egress guest-only --reply-bytes 11")
            arm = "goal observe --on-egress-denial echo"
            self.assertIn(b"goal monitor=0x", self.shell.command(arm))
            launched = self.shell.command("goal run hello")
            child = re.search(rb"(?m)^goal child=(0x[0-9a-f]{16})\r?$", launched)
            self.assertIsNotNone(child, launched)
            output = launched + self.expect_protected_wait()
            self.assertNotIn(HELLO_GREETING, output, "Guest-only hello printed its UART greeting")
            self.expect_console_write_denial(child[1])
            self.expect_wait_once(1)
            replay = self.expect_line(
                "goal observe --replay-egress",
                b"egress-denial replay goal=%s trigger=egress matches=1 threshold=1 overwritten=0 result=would-trigger"
                % goal,
            )
            first = b"first retained match operation=console-write denied=guest-only caller=member caller_child="
            self.assertIn(first + child[1], replay.splitlines(), replay)
            alert = (
                b"egress-denial alert goal=%s operation=console-write denied=guest-only"
                b" caller=member caller_child=%s suppressed=0"
            )
            self.expect_line("goal observe --collect", alert % (goal, child[1]))
            self.expect_line("goal close", b"goal closed")

    def test_guest_only_fault_after_goal_close(self):
        kernel = build_kernel(TARGET_DIR / "qemu-fault-test", feature="qemu-fault-test")
        fault = b"hello fault scause=0x0000000000000003"
        notice = b"hello faulted (detail protected). Use wait --show-protected."
        with self.boot_shell(kernel=kernel):
            self.assertIn(b"goal created 0x", self.shell.command("goal create --reply-bytes 0"))
            launched = self.shell.command("agent run hello")
            self.agent_child_handle(launched)
            waited = self.expect_line("wait hello", fault)
            self.assertRegex(
                launched + waited,
                rb"(?m)^task 1 fault scause=0x0000000000000003 sepc=0x[0-9a-f]{16} stval=0x[0-9a-f]{16}\r?$",
            )
            self.expect_line("goal close", b"goal closed")

            created = self.shell.command("goal create --egress guest-only --reply-bytes 0")
            self.assertIn(b"goal created 0x", created)
            monitor = self.shell.command("goal observe --on-finish echo")
            self.assertIn(b"goal monitor=0x", monitor)
            launched = self.shell.command("agent run hello")
            child = self.agent_child_handle(launched)
            output = launched + self.expect_line("wait hello", notice)
            self.assertIn(b"task 1 fault", output.splitlines(), output)
            self.assertNotIn(b"fault switch", output, "UART log printed the guest-only fault switch")
            for register in (b"scause=", b"sepc=", b"stval="):
                self.assertNotIn(register, output, f"Guest-only UART log printed {register!r}")

            for command in ("goal status", "agent status", "goal observe echo"):
                self.expect_protected_failure_report(command, child, field=b"scause")
            self.expect_line("goal close", b"goal closed")
            self.expect_protected_failure_report("goal observe --collect", child, field=b"scause")
            output = self.expect_line("wait hello", notice)
            self.assertNotIn(b"scause=0x", output, "Plain wait printed the protected fault cause")
            self.expect_line("wait --show-protected hello", fault)
            self.expect_line("wait --show-protected hello", b"no pending launch")

    def test_ordinary_reads_and_wait(self):
        with self.boot_shell():
            self.expect_line("cat /hello.txt", HELLO_TEXT)
            self.expect_line("ask echo sample", b"sample")
            self.expect_line("wait echo", b"echo exited 0x0000000000000000")

    def create_goal(self, options):
        output = self.shell.command(f"goal create {options}")
        goal = re.search(rb"(?m)^goal created (0x[0-9a-f]{16})\r?$", output)
        self.assertIsNotNone(goal, output)
        return goal[1]

    def read_goal_cpu_time(self, *, nanoseconds=False):
        command = "goal budget --cpu-ns" if nanoseconds else "goal budget"
        pattern = rb"(?m)^cpu_ns=([0-9]+) " if nanoseconds else rb"(?m)^cpu_ms=([0-9]+)\r?$"
        output = self.shell.command(command)
        match = re.search(pattern, output)
        self.assertIsNotNone(match, output)
        return int(match[1])

    def block_cpu_probe_on_stdin(self):
        ready = b"CPU fixture waiting for stdin\r\n"
        launched = self.shell.command("goal run grep")
        self.assertIn(b"goal child=0x", launched)
        if ready not in launched:
            self.shell.read_until(ready, "goal child waiting on stdin")
        sleep(0.02)

    def test_goal_cpu_nanoseconds_preserve_the_closed_balance(self):
        with self.boot_shell(qemu_args=shell_instruction_clock(0)):
            self.expect_line("goal budget --cpu-ns --last-closed", b"no closed goal to inspect")
            self.create_goal("--cpu-ms 5 --reply-bytes 4")
            self.expect_line("goal budget --cpu-ns",
                             b"cpu_ns=0 cpu_limit_ns=5000000 helper_cpu_ns=0 helper_cpu_limit_ns=unlimited")
            self.launch_agent(f"--wasm {WASM_CONSTANT_MODULE}")
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.expect_line("recv hello", b"Wasm result 42")
            row = self.shell.command("goal budget --cpu-ns")
            elapsed = re.search(rb"(?m)^(cpu_ns=([0-9]+) .+)\r?$", row)
            self.assertIsNotNone(elapsed, row)
            nanos = int(elapsed[2])
            self.assertGreater(nanos, 0)
            self.assertLess(nanos, 5_000_000)
            self.assertEqual(self.read_goal_cpu_time(), nanos // 1_000_000)
            self.expect_line("goal close", b"goal closed")
            self.create_goal("")
            self.expect_line("goal budget --last-closed --cpu-ns", elapsed[1].rstrip(b"\r"))
            self.expect_line("goal budget --cpu-ns",
                             b"cpu_ns=0 cpu_limit_ns=unlimited helper_cpu_ns=0 helper_cpu_limit_ns=unlimited")
            self.expect_line("goal close", b"goal closed")

    def test_goal_cpu_time_counts_members_while_running(self):
        feature = "qemu-goal-cpu-time-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        with self.boot_shell(kernel=kernel):
            self.create_goal("--children 3 --allow-helper echo")
            self.agent_child_handle(self.shell.command("agent run --suspended hello"))
            self.assertEqual(self.read_goal_cpu_time(nanoseconds=True), 0)

            self.assertIn(b"goal child=0x", self.shell.command("goal run echo"))
            self.expect_line("wait echo", b"echo exited 0x0000000000000000")
            child_time = self.read_goal_cpu_time(nanoseconds=True)
            self.assertGreater(child_time, 0)

            self.assertIn(b"delegated child=0x", self.shell.command("agent delegate --reply-bytes 0 echo"))
            self.expect_line("wait echo", b"echo exited 0x0000000000000000")
            member_time = self.read_goal_cpu_time(nanoseconds=True)
            self.assertGreater(member_time, child_time)

            self.shell.command("run echo")
            self.expect_line("wait echo", b"echo exited 0x0000000000000000")
            sleep(0.1)
            self.assertEqual(self.read_goal_cpu_time(nanoseconds=True), member_time)
            self.expect_line("goal cancel", b"goal cancelled")
            self.expect_line("goal close", b"goal closed")
            self.create_goal("")
            self.assertEqual(self.read_goal_cpu_time(nanoseconds=True), 0)

            self.block_cpu_probe_on_stdin()
            blocked_time = self.read_goal_cpu_time(nanoseconds=True)
            self.assertGreater(blocked_time, 0)
            sleep(0.1)
            self.assertEqual(self.read_goal_cpu_time(nanoseconds=True), blocked_time)
            self.expect_line("goal cancel", b"goal cancelled")
            self.expect_line("wait grep", b"grep cancelled reason=requested")
            self.expect_line("goal close", b"goal closed")

    def read_goal_writable_pages(self, command="goal budget"):
        output = self.shell.command(command)
        report = re.search(rb"(?m)^writable_pages=([0-9]+) helper_writable_pages=([0-9]+)\r?$", output)
        self.assertIsNotNone(report, output)
        return tuple(map(int, report.groups()))

    def test_goal_writable_pages_track_live_agents_and_helpers(self):
        pages = self.read_goal_writable_pages
        with TemporaryDirectory(prefix="clv-goal-writable-pages-") as temporary:
            worker = Path(temporary) / "external.elf"
            build_external_probe(worker, source="tests/fixtures/external_review_timeout.rs")
            with self.boot_shell(qemu_args=("-initrd", shell_program_archive(worker))):
                self.create_goal("--children 2 --allow-helper external --reply-bytes 8")
                self.assertEqual(pages(), (0, 0))
                self.agent_child_handle(self.shell.command("agent run --suspended hello"))
                agent_pages, helpers = pages()
                self.assertGreater(agent_pages, 0)
                self.assertEqual(helpers, 0)
                delegated = self.shell.command("agent delegate --reply-bytes 0 external")
                self.assertRegex(delegated, rb"(?m)^delegated child=0x[0-9a-f]{16}\r?$")
                total, helpers = pages()
                self.assertGreater(helpers, 0)
                self.assertEqual(total, agent_pages + helpers)
                self.assertEqual(pages(), (total, helpers))
                self.expect_line("goal cancel", b"goal cancelled")
                self.assertEqual(pages(), (0, 0))
                self.expect_line("wait external", b"external cancelled reason=requested")
                self.expect_line("wait hello", b"hello cancelled reason=requested")
                self.expect_line("goal close", b"goal closed")
                self.assertEqual(pages("goal budget --last-closed"), (0, 0))

    def test_goal_writable_page_limit_refuses_launch_and_reuses_released_pages(self):
        options = "--children 3 --allow-helper external --reply-bytes 64"
        pages = self.read_goal_writable_pages
        delegate = "agent delegate --reply-bytes 0 external"

        def start_agent():
            self.agent_child_handle(self.shell.command("agent run --suspended --reply-bytes 32 hello"))

        def close_goal(*programs):
            self.expect_line("goal cancel", b"goal cancelled")
            for program in programs:
                self.expect_line(f"wait {program}", f"{program} cancelled reason=requested".encode())
            self.expect_line("goal close", b"goal closed")

        with TemporaryDirectory(prefix="clv-goal-page-limit-") as temporary:
            worker = Path(temporary) / "external.elf"
            build_external_probe(worker, source="tests/fixtures/external_review_timeout.rs")
            with self.boot_shell(qemu_args=("-initrd", shell_program_archive(worker))):
                self.expect_line("goal create --writable-pages 0", b"cannot create goal")
                self.create_goal(options)
                start_agent()
                agent_pages, _ = pages()
                self.assertIn(b"delegated child=0x", self.shell.command(delegate))
                needed, helper_pages = pages()
                self.assertGreater(helper_pages, 0)
                self.assertEqual(needed, agent_pages + helper_pages)
                close_goal("hello", "external")

                self.create_goal(f"{options} --writable-pages {agent_pages}")
                start_agent()
                self.expect_line(delegate, b"cannot delegate child")
                self.expect_line("goal run echo", b"cannot start goal child")
                self.assertIn(b"denied=writable-page-budget", self.shell.command("goal audit"))
                self.assertEqual(pages(), (agent_pages, 0))
                close_goal("hello")

                self.create_goal(f"{options} --writable-pages {needed}")
                start_agent()
                self.assertIn(b"goal child=0x", self.shell.command("goal run external"))
                self.assertEqual(pages(), (needed, 0))
                self.expect_line("goal run echo", b"cannot start goal child")
                self.expect_line("agent resume", b"agent resumed")
                self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                self.assertEqual(pages(), (helper_pages, 0))
                self.assertIn(b"goal child=0x", self.shell.command("goal run echo"))
                self.expect_line("wait echo", b"echo exited 0x0000000000000000")
                close_goal("external")
                self.assertEqual(pages("goal budget --last-closed"), (0, 0))
                self.expect_line("goal budget --last-closed", f"writable_page_limit={needed}".encode())

    def test_helper_writable_page_limit_applies_to_the_live_helper_group(self):
        options = "--children 3 --reply-bytes 64"
        delegate = "agent delegate --reply-bytes 0 external"
        pages = self.read_goal_writable_pages

        def start_agent(goal_options):
            self.create_goal(goal_options)
            self.agent_child_handle(self.shell.command("agent run --suspended --reply-bytes 32 hello"))
            return pages()[0]

        def cancel_and_close():
            self.expect_line("goal cancel", b"goal cancelled")
            self.expect_line("wait external", b"external cancelled reason=requested")
            self.expect_line("wait hello", b"hello cancelled reason=requested")
            self.expect_line("goal close", b"goal closed")
            self.assertEqual(pages("goal budget --last-closed"), (0, 0))

        with TemporaryDirectory(prefix="clv-helper-page-limit-") as temporary:
            worker = Path(temporary) / "external.elf"
            build_external_probe(worker, source="tests/fixtures/external_review_timeout.rs")
            with self.boot_shell(qemu_args=("-initrd", shell_program_archive(worker))):
                self.expect_line("goal create --helper-writable-pages 0", b"cannot create goal")
                agent_pages = start_agent(options)
                self.assertIn(b"delegated child=0x", self.shell.command(delegate))
                total, helper_pages = pages()
                self.assertGreater(helper_pages, 1)
                self.assertEqual(total, agent_pages + helper_pages)
                cancel_and_close()

                tight = helper_pages - 1
                start_agent(f"{options} --helper-writable-pages {tight}")
                self.expect_line(delegate, b"cannot delegate child")
                self.assertIn(b"denied=writable-page-budget", self.shell.command("goal audit"))
                self.assertEqual(pages(), (agent_pages, 0))
                self.assertIn(b"goal child=0x", self.shell.command("goal run external"))
                self.assertEqual(pages(), (total, 0))
                cancel_and_close()
                self.expect_line("goal budget --last-closed", f"helper_writable_page_limit={tight}".encode())

                start_agent(f"{options} --writable-pages 256 --helper-writable-pages {helper_pages}")
                self.assertIn(b"delegated child=0x", self.shell.command(delegate))
                self.assertEqual(pages(), (total, helper_pages))
                self.expect_line("agent delegate --reply-bytes 0 echo", b"cannot delegate child")
                self.assertIn(b"denied=writable-page-budget", self.shell.command("goal audit"))
                self.assertIn(b"goal child=0x", self.shell.command("goal run echo"))
                self.expect_line("wait echo", b"echo exited 0x0000000000000000")
                budget = self.expect_line("goal budget", f"helper_writable_page_limit={helper_pages}".encode())
                self.assertIn(b"writable_page_limit=256", budget.splitlines())
                self.assertEqual(pages(), (total, helper_pages))
                cancel_and_close()
                self.expect_line("goal budget --last-closed", f"helper_writable_page_limit={helper_pages}".encode())

    def test_goal_cpu_budget_stops_all_members(self):
        feature = "qemu-goal-cpu-time-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        # Measure a shortened timer slice independently of host scheduling delays.
        qemu_args = shell_instruction_clock(3)
        with self.boot_shell(kernel=kernel, qemu_args=qemu_args):
            self.expect_line("goal create --cpu-ms 18446744073710", b"cannot create goal")
            self.create_goal("--children 3 --allow-helper echo --reply-bytes 12 --cpu-ms 3")
            self.expect_line("goal grant-file --delegate-to echo /hello.txt", b"file granted")
            self.shell.command("write /draft.txt keep")
            self.expect_line("goal stage-rename /draft.txt final.txt", b"rename staged")
            self.agent_child_handle(self.shell.command("agent run --suspended hello"))
            sleep(0.06)
            self.assertEqual(self.read_goal_cpu_time(), 0)
            self.expect_line("goal budget", b"cpu_limit_ms=3 cpu_remaining_ms=3")

            self.block_cpu_probe_on_stdin()
            self.assertEqual(self.read_goal_cpu_time(), 2)
            sleep(0.06)
            self.assertEqual(self.read_goal_cpu_time(), 2)
            self.expect_line("goal budget", b"cpu_limit_ms=3 cpu_remaining_ms=1")

            launched = self.shell.command("agent delegate --with-file --reply-bytes 4 echo")
            self.assertIn(b"delegated child=0x", launched)
            self.expect_line("wait echo", b"echo cancelled reason=cpu-budget")
            self.expect_line("wait grep", b"grep cancelled reason=cpu-budget")
            self.expect_line("wait hello", b"hello cancelled reason=cpu-budget")
            self.expect_line("goal status", b"reason=cpu-budget")
            budget = self.expect_line("goal budget", b"cpu_limit_ms=3 cpu_remaining_ms=0")
            self.assertIn(b"available=12 reserved=0 spent=0", budget.splitlines())
            self.assertEqual(self.read_goal_cpu_time(), 3)
            self.expect_line("goal diff", b"no staged changes")
            self.assertRegex(self.shell.command("goal audit --publication"), rb"(?m) outcome=discarded-by-cancel staged_by=shell\r?$")
            self.expect_line("cat /draft.txt", b"keep")
            self.expect_line("cat /final.txt", b"cannot open path")
            self.expect_line("goal close", b"goal closed")

            self.create_goal("")
            self.assertEqual(self.read_goal_cpu_time(), 0)
            self.expect_line("goal budget", b"cpu_limit_ms=unlimited cpu_remaining_ms=unlimited")
            self.expect_line("cat /hello.txt", HELLO_TEXT)

    def test_goal_helper_cpu_budget_is_shared(self):
        feature = "qemu-goal-cpu-time-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        qemu_args = shell_instruction_clock(3)
        with self.boot_shell(kernel=kernel, qemu_args=qemu_args):
            self.expect_line("goal create --helper-cpu-ms 18446744073710", b"cannot create goal")
            self.create_goal("--children 3 --allow-helper echo --reply-bytes 32 --cpu-ms 100 --helper-cpu-ms 3")
            self.expect_line("goal grant-file --delegate-to echo /hello.txt", b"file granted")
            agent = self.agent_child_handle(self.shell.command("agent run --suspended hello"))
            self.expect_line("goal budget", b"helper_cpu_ms=0 helper_cpu_limit_ms=3 helper_cpu_remaining_ms=3")

            launched = self.shell.command("agent delegate --reply-bytes 4 echo")
            self.assertIn(b"delegated child=0x", launched)
            self.expect_line("wait echo", b"echo exited 0x0000000000000000")
            self.expect_line("event", b"echo exited")
            self.expect_line("goal budget", b"helper_cpu_ms=2 helper_cpu_limit_ms=3 helper_cpu_remaining_ms=1")
            self.assertEqual(self.read_goal_cpu_time(), 2)

            launched = self.shell.command("agent delegate --with-file --reply-bytes 4 echo")
            self.assertIn(b"delegated child=0x", launched)
            self.expect_line("event", b"echo cancelled")
            exhausted = b"helper_cpu_ms=3 helper_cpu_limit_ms=3 helper_cpu_remaining_ms=0"
            self.expect_line("goal budget", exhausted)
            self.assertEqual(self.read_goal_cpu_time(), 3)
            self.expect_line("goal status", b"Running child=" + agent)
            self.expect_line("agent status", b"Suspended child=" + agent)
            self.expect_line("agent resume", b"agent resumed")
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.expect_line("recv hello", HELLO_TEXT)
            self.expect_line("goal budget", exhausted)
            self.expect_line("goal close", b"goal closed")
            self.expect_line("wait echo", b"echo cancelled reason=helper-cpu-budget")
            self.expect_line("wait echo", b"no pending launch")

    def test_goal_budget_after_close(self):
        feature = "qemu-goal-cpu-time-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        qemu_args = shell_instruction_clock(3)
        saved_command = "goal budget --last-closed"
        prefixes = (
            b"available=", b"https_tx_sent=", b"https_rx_received=", b"cpu_ms=", b"cpu_limit_ms=",
            b"helper_cpu_ms=", b"read_bytes=", b"helper_read_bytes=",
        )

        def balances(output):
            return [line for line in output.splitlines() if line.startswith(prefixes)]

        def expect_saved(handle, live):
            saved = self.expect_line(saved_command, b"goal=" + handle)
            self.assertEqual(balances(saved), balances(live), saved)

        with self.boot_shell(kernel=kernel, qemu_args=qemu_args):
            self.expect_line(saved_command, b"no closed goal to inspect")
            self.expect_line("goal status --durable", b"durable journal unavailable")
            first = self.create_goal(
                "--children 2 --allow-helper echo --reply-bytes 32 "
                "--https-tx-bytes 128 --https-rx-bytes 0 --cpu-ms 100 --helper-cpu-ms 20 "
                "--allow-https-probe --allow-mcp-init --allow-mcp-list --allow-mcp-call"
            )
            self.expect_line("goal status --https",
                             b"https_peer=primary grants=https-probe,mcp-init,mcp-list,mcp-call")
            self.agent_child_handle(self.shell.command("agent run --suspended hello"))
            launched = self.shell.command("agent delegate --reply-bytes 4 echo")
            self.assertIn(b"delegated child=0x", launched)
            self.expect_line("wait echo", b"echo exited 0x0000000000000000")
            self.expect_line("agent resume", b"agent resumed")
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.expect_line("recv hello", b"hello ready")
            final = self.shell.command("goal budget")
            self.assertEqual(len(balances(final)), len(prefixes), final)
            self.assertIn(b"available=21 reserved=0 spent=11", balances(final))
            self.assertIn(b"https_tx_sent=0 https_tx_remaining=128", balances(final))
            self.assertIn(b"https_rx_received=0 https_rx_remaining=0", balances(final))
            self.assertRegex(final, rb"(?m)^cpu_ms=[1-9][0-9]*\r?$")
            self.assertIn(b"helper_cpu_ms=2 helper_cpu_limit_ms=20 helper_cpu_remaining_ms=18", balances(final))
            self.expect_line("goal close", b"goal closed")
            self.expect_line("goal budget", b"no current goal")
            expect_saved(first, final)

            second = self.create_goal("--reply-bytes 7 --https-tx-bytes 256 --cpu-ms 50 --helper-cpu-ms 10")
            self.expect_line("goal budget", b"available=7 reserved=0 spent=0")
            self.expect_line("goal status --https", b"https_peer=primary grants=none")
            expect_saved(first, final)
            self.agent_child_handle(self.shell.command("agent run --suspended hello"))
            self.expect_line("goal close", b"goal busy")
            expect_saved(first, final)

            self.expect_line("goal cancel", b"goal cancelled")
            final = self.expect_line("goal budget", b"available=7 reserved=0 spent=0")
            self.expect_line("goal close", b"goal closed")
            expect_saved(second, final)
            self.expect_line("wait hello", b"hello cancelled reason=requested")
            self.expect_line("wait hello", b"no pending launch")

    def test_goal_read_budgets_after_close(self):
        prefixes = (b"read_bytes=", b"helper_read_bytes=")

        def balances(command):
            output = self.shell.command(command)
            return [line for line in output.splitlines() if line.startswith(prefixes)]

        live = "goal budget"
        saved = "goal budget --last-closed"
        helper_full = b"helper_read_bytes=18 helper_read_limit_bytes=18 helper_read_remaining_bytes=0"
        with self.boot_shell():
            goal = self.create_goal("--children 3 --allow-helper grep --read-bytes 54 --helper-read-bytes 18")
            self.expect_line("goal grant-file --delegate-to grep /hello.txt", b"file granted")
            self.agent_child_handle(self.shell.command("agent run --suspended hello"))

            self.delegate_search(0, HELLO_TEXT)
            after_helper = [b"read_bytes=18 read_limit_bytes=54 read_remaining_bytes=36", helper_full]
            self.assertEqual(balances(live), after_helper)
            self.delegate_search(2, b"cannot read requested file")
            self.assertEqual(balances(live), after_helper)

            self.expect_line("agent resume", b"agent resumed")
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.expect_line("recv hello", HELLO_TEXT)
            final = [b"read_bytes=36 read_limit_bytes=54 read_remaining_bytes=18", helper_full]
            self.assertEqual(balances(live), final)
            self.expect_line("goal audit --reads", b"read_bytes=36")
            self.expect_line("goal close", b"goal closed")
            self.expect_line(saved, b"goal=" + goal)
            self.assertEqual(balances(saved), final)
            self.expect_line("goal audit --last-closed --reads", b"read_bytes=36")

            self.create_goal("--helper-read-bytes 0")
            self.assertEqual(balances(live), [
                b"read_bytes=0 read_limit_bytes=unlimited read_remaining_bytes=unlimited",
                b"helper_read_bytes=0 helper_read_limit_bytes=0 helper_read_remaining_bytes=0",
            ])
            self.assertEqual(balances(saved), final)

    def test_goal_helper_cpu_budget_denial_and_goal_precedence(self):
        feature = "qemu-goal-cpu-time-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        for shift in (0, 3):
            qemu_args = shell_instruction_clock(shift)
            for goal_limit in ("", "--cpu-ms 1"):
                with self.subTest(shift=shift, goal_limit=goal_limit), self.boot_shell(
                    kernel=kernel, qemu_args=qemu_args,
                ):
                    goal = self.create_goal(
                        f"--children 3 --allow-helper echo --reply-bytes 32 --helper-cpu-ms 1 {goal_limit}"
                    )
                    self.expect_line("goal grant-file --delegate-to echo /hello.txt", b"file granted")
                    self.agent_child_handle(self.shell.command("agent run --suspended hello"))
                    delegate = "agent delegate --with-file --reply-bytes 4 echo"
                    self.assertIn(b"delegated child=0x", self.shell.command(delegate))
                    reason = b"cpu-budget" if goal_limit else b"helper-cpu-budget"
                    expected = b"echo cancelled reason=" + reason
                    self.expect_line("wait echo", expected)
                    exhausted = b"helper_cpu_ms=1 helper_cpu_limit_ms=1 helper_cpu_remaining_ms=0"
                    self.expect_line("goal budget", exhausted)
                    self.assertEqual(self.read_goal_cpu_time(), 1)
                    if goal_limit:
                        self.expect_line("wait hello", b"hello cancelled reason=cpu-budget")
                        self.expect_line("goal status", b"reason=cpu-budget")
                    else:
                        self.expect_line(delegate, b"cannot delegate child")
                        audit = self.expect_line("goal audit", b"goal=%s entries=2 overwritten=0" % goal)
                        self.assertRegex(audit, rb"(?m) denied=helper-cpu-budget caller=shell\r?$")
                        self.expect_line("goal budget", b"available=0 reserved=32 spent=0")
                        # An ordinary child can still use the unclaimed third launch slot.
                        self.block_cpu_probe_on_stdin()
                        self.expect_line("goal budget", exhausted)
                        self.assertGreater(self.read_goal_cpu_time(), 1)
                        self.expect_line("goal cancel", b"goal cancelled")
                        self.expect_line("wait grep", b"grep cancelled reason=requested")
                        self.expect_line("wait hello", b"hello cancelled reason=requested")
                    self.expect_line("goal close", b"goal closed")

    def test_goal_helper_cpu_budget_reason_for_agent_parent(self):
        feature = "qemu-helper-cpu-wait-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        qemu_args = shell_instruction_clock(3)
        with self.boot_shell(kernel=kernel, qemu_args=qemu_args):
            goal = self.create_goal("--children 2 --allow-helper grep --reply-bytes 24 --helper-cpu-ms 1")
            self.expect_line("goal grant-file --delegate-to grep /hello.txt", b"file granted")
            agent = self.agent_child_handle(self.shell.command("agent run hello"))
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.expect_line("recv hello", b"helper-cpu-budget")
            audit = self.expect_line("goal audit", b"goal=%s entries=1 overwritten=0" % goal)
            self.assertIn(b"caller=agent caller_child=" + agent, audit)
            elapsed = self.shell.command("goal budget --cpu-ns")
            charged = re.search(rb"helper_cpu_ns=([0-9]+) helper_cpu_limit_ns=1000000\r?\n", elapsed)
            self.assertIsNotNone(charged, elapsed)
            self.assertGreaterEqual(int(charged[1]), 1_000_000)
            balance = self.shell.command("goal budget")
            self.assertRegex(balance, rb"(?m)^helper_cpu_ms=[0-9]+ helper_cpu_limit_ms=1 helper_cpu_remaining_ms=0\r?$")
            self.expect_line("goal close", b"goal closed")

    def wait_for_goal_expiry(self):
        deadline = monotonic() + SHELL_TIMEOUT
        while True:
            output = self.shell.command("goal status")
            if b"deadline=expired" in output.splitlines():
                return output
            self.assertLess(monotonic(), deadline, "The goal did not expire")
            sleep(0.05)

    def test_goal_cancel_reason_cpu_budget(self):
        feature = "qemu-goal-cancel-reason-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        with self.boot_shell(kernel=kernel):
            collect = "goal observe --collect"
            reason = b"reason=cpu-budget"
            self.create_goal("--cpu-ms 3 --timeout-ms 1500")
            self.expect_line("goal grant-file /hello.txt", b"file granted")
            self.assertIn(b"goal monitor=0x", self.shell.command("goal observe --on-finish echo"))
            self.expect_line(collect, b"pending")

            self.assertIn(b"goal child=0x", self.shell.command("goal run grep"))
            self.expect_line("event", b"grep cancelled")
            self.expect_line("goal status", reason)
            self.expect_line("goal observe echo", reason)
            self.expect_line("goal cancel", b"goal cancelled")
            self.assertIn(reason, self.wait_for_goal_expiry().splitlines())
            self.expect_line("goal close", b"goal closed")
            self.expect_line("wait grep", b"grep cancelled reason=cpu-budget")
            self.expect_line("wait grep", b"no pending launch")

            report = self.expect_line(collect, reason)
            self.assertNotIn(b"deadline=expired", report.splitlines())
            self.expect_line(collect, b"no goal monitor to collect")

    def test_goal_deadline_preempts_busy_child(self):
        lines = self.expect_shell_fixture_pass(
            "qemu-goal-deadline-test",
            b"goal deadline test passed",
            qemu_args=("-icount", "shift=0,align=off,sleep=off"),
        )
        self.assertIn(b"CPU fixture spinning", lines, lines)

    def test_wait_suspended_child_until_goal_deadline(self):
        qemu_args = shell_instruction_clock(0)
        for companion in ("", "run echo"):
            with self.subTest(companion=companion), self.boot_shell(qemu_args=qemu_args):
                commands = [
                    "goal create --timeout-ms 20 --cpu-ms 1",
                    "agent run --suspended hello",
                    "agent status",
                ]
                if companion:
                    commands.append(companion)
                commands.extend(("wait hello", "goal status", "goal budget"))
                # Send the commands together so the child is suspended when wait starts.
                self.shell.send(("\n".join(commands) + "\n").encode("ascii"))
                output = {command: self.shell.read_prompt(command) for command in commands}
                self.assertIn(b"goal created 0x", output[commands[0]])
                self.agent_child_handle(output[commands[1]])
                self.assertIn(b"Suspended child=", output["agent status"])
                waited = output["wait hello"]
                self.assertIn(b"hello cancelled reason=deadline", waited.splitlines(), waited)
                if companion:
                    self.assertIn(b"wait switch task ", waited)
                    self.expect_line("wait echo", b"echo exited 0x0000000000000000")
                self.assertIn(b"deadline=expired", output["goal status"].splitlines())
                self.assertIn(b"cpu_ms=0", output["goal budget"].splitlines())
                self.expect_line("goal close", b"goal closed")
                self.expect_line("wait hello", b"no pending launch")

                self.create_goal("")
                self.agent_child_handle(self.shell.command("agent run --suspended hello"))
                self.expect_line("wait hello", b"no pending launch")
                self.expect_line("agent resume", b"agent resumed")
                self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                self.expect_line("goal close", b"goal closed")

    def test_event_waits_for_suspended_child_until_goal_deadline(self):
        qemu_args = shell_instruction_clock(0)
        for queued_echo in (False, True):
            with self.subTest(queued_echo=queued_echo), self.boot_shell(qemu_args=qemu_args):
                if queued_echo:
                    self.shell.command("run echo")
                    self.expect_line("wait echo", b"echo exited 0x0000000000000000")

                create = "goal create --timeout-ms 20 --cpu-ms 1"
                launch = "agent run --suspended hello"
                commands = [create, launch, "agent status"]
                if queued_echo:
                    commands.extend(("event", "agent status"))
                commands.extend(("event", "event", "wait hello", "goal budget"))
                # Queue the event waits while the timed child is still suspended.
                self.shell.send(("\n".join(commands) + "\n").encode("ascii"))
                self.assertIn(b"goal created 0x", self.shell.read_prompt(create))
                self.agent_child_handle(self.shell.read_prompt(launch))
                self.assertIn(b"Suspended child=", self.shell.read_prompt("agent status"))
                if queued_echo:
                    self.assertIn(b"echo exited", self.shell.read_prompt("event").splitlines())
                    self.assertIn(b"Suspended child=", self.shell.read_prompt("agent status"))
                cancelled = self.shell.read_prompt("event")
                self.assertIn(b"hello cancelled", cancelled.splitlines(), cancelled)
                self.assertIn(b"no child event", self.shell.read_prompt("event").splitlines())
                self.assertIn(
                    b"hello cancelled reason=deadline", self.shell.read_prompt("wait hello").splitlines()
                )
                self.assertIn(b"cpu_ms=0", self.shell.read_prompt("goal budget").splitlines())
                self.expect_line("goal status", b"deadline=expired")
                self.expect_line("goal close", b"goal closed")
                self.expect_line("wait hello", b"no pending launch")

                self.create_goal("")
                self.agent_child_handle(self.shell.command(launch))
                self.expect_line("event", b"no child event")
                self.expect_line("agent resume", b"agent resumed")
                self.expect_line("event", b"hello exited")
                self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                self.expect_line("goal close", b"goal closed")

    def test_idle_timer_wakes_for_denial_watch_before_goal_deadline(self):
        with self.boot_shell(qemu_args=shell_instruction_clock(0)):
            create = "goal create --timeout-ms 50 --cpu-ms 1"
            launch = "agent run --suspended hello"
            watch = "goal observe --on-read-budget-denial echo --timeout-ms 10"
            commands = (create, launch, watch, "event", "goal observe --collect", "agent status", "event")
            self.shell.send(("\n".join(commands) + "\n").encode("ascii"))
            self.assertIn(b"goal created 0x", self.shell.read_prompt(create))
            self.agent_child_handle(self.shell.read_prompt(launch))
            self.assertIn(b"goal monitor=0x", self.shell.read_prompt(watch))

            first_event = self.shell.read_prompt("event")
            self.assertIn(b"goal monitor cancelled", first_event.splitlines(), first_event)
            report = self.shell.read_prompt("goal observe --collect")
            self.assertIn(b"read-denial watch expired", report.splitlines(), report)
            self.assertIn(b"Suspended child=", self.shell.read_prompt("agent status"))

            second_event = self.shell.read_prompt("event")
            self.assertIn(b"hello cancelled", second_event.splitlines(), second_event)
            self.expect_line("wait hello", b"hello cancelled reason=deadline")
            self.expect_line("goal budget", b"cpu_ms=0")
            self.expect_line("goal close", b"goal closed")

    def test_goal_cancel_reason_requested_and_deadline(self):
        with self.boot_shell():
            collect = "goal observe --collect"
            for options, reason in (
                ("", b"reason=requested"),
                ("--timeout-ms 1000", b"reason=deadline"),
            ):
                with self.subTest(reason=reason):
                    self.create_goal(options)
                    self.assertIn(b"goal monitor=0x", self.shell.command("goal observe --on-finish echo"))
                    self.expect_line(collect, b"pending")
                    if options:
                        self.agent_child_handle(self.shell.command("agent run --suspended hello"))
                        self.assertIn(reason, self.wait_for_goal_expiry().splitlines())
                    else:
                        self.expect_line("goal cancel", b"goal cancelled")
                        status = self.expect_line("goal status", reason)
                        self.assertIn(b"Cancelled", status.splitlines())
                    self.expect_line("goal close", b"goal closed")
                    if options:
                        self.expect_line("wait hello", b"hello cancelled reason=deadline")
                        self.expect_line("wait hello", b"no pending launch")
                    self.expect_line(collect, reason)
                    self.expect_line(collect, b"no goal monitor to collect")

    def test_delegation_audit_after_goal_close(self):
        with self.boot_shell():
            saved_audit = "goal audit --last-closed"
            self.expect_line(saved_audit, b"no closed goal to audit")
            goal = self.create_goal("--children 2 --allow-helper echo --reply-bytes 24")
            self.expect_line("goal grant-file --delegate-to grep /hello.txt", b"file granted")
            launched = self.shell.command(
                "agent run --suspended --reply-bytes 16 hello --delegate --with-file --reply-bytes 5 grep -F RamFS"
            )
            agent = re.search(rb"(?m)^agent=(0x[0-9a-f]{16}) child=(0x[0-9a-f]{16})\r?$", launched)
            self.assertIsNotNone(agent, launched)
            agent_handle, agent_child = agent.groups()
            for request in ("--reply-bytes 18 echo", "--with-file --reply-bytes 5 echo", "--reply-bytes 17 echo"):
                self.expect_line(f"agent delegate {request}", b"cannot delegate child")
            delegated = self.shell.command("agent delegate --reply-bytes 10 echo")
            helper = re.search(rb"(?m)^delegated child=(0x[0-9a-f]{16})\r?$", delegated)
            self.assertIsNotNone(helper, delegated)
            self.expect_line("wait echo", b"echo exited 0x0000000000000000")
            self.expect_line("recv echo", b"echo ready")
            self.expect_line("agent resume", b"agent resumed")
            self.expect_line("wait hello", b"hello exited 0x0000000000000001")

            expected = [
                b"goal=%s entries=4 overwritten=1" % goal,
                b"agent=%s program=echo bytes=5 file=yes denied=file-recipient-not-allowed caller=shell" % agent_handle,
                b"agent=%s program=echo bytes=17 file=no denied=insufficient-reply-bytes caller=shell" % agent_handle,
                b"agent=%s program=echo bytes=10 file=no accepted child=%s caller=shell" % (agent_handle, helper[1]),
                b"agent=%s program=grep bytes=5 file=yes denied=helper-not-allowed caller=agent caller_child=%s"
                % (agent_handle, agent_child),
            ]
            self.assertEqual(self.shell.command("goal audit").splitlines()[1:], expected)
            self.expect_line("goal close", b"goal closed")
            self.assertEqual(self.shell.command(saved_audit).splitlines()[1:], expected)

            fresh = self.create_goal("")
            empty = [b"goal=%s entries=0 overwritten=0" % fresh]
            self.assertEqual(self.shell.command("goal audit").splitlines()[1:], empty)
            self.assertEqual(self.shell.command(saved_audit).splitlines()[1:], expected)
            self.expect_line("goal close", b"goal closed")
            self.assertEqual(self.shell.command(saved_audit).splitlines()[1:], empty)

    def expect_read_audit(self, goal, expected_rows, *, overwritten=0, read_bytes=0, last_closed=False):
        command = "goal audit --last-closed --reads" if last_closed else "goal audit --reads"
        output = self.expect_line(command, b"read_bytes=%d" % read_bytes)
        counts = b"entries=%d overwritten=%d" % (len(expected_rows), overwritten)
        self.assertIn(b"goal=" + goal + b" " + counts, output.splitlines(), output)
        rows = [line for line in output.splitlines() if line.startswith(b"child=")]
        self.assertEqual(rows, expected_rows, output)

    def expect_read_scope_denials(self, goal, child, sizes, *, overwritten):
        rows = [
            b"child=%s requested=%d bytes=0 denied=outside-read-scope" % (child, size)
            for size in sizes
        ]
        self.expect_read_audit(goal, rows, overwritten=overwritten)

    def run_one_denied_read(self, threshold):
        self.shell.command("mkdir /work")
        self.shell.command("write /outside.txt private")
        goal = self.create_goal("--children 1 --read-under /work")
        self.expect_line("goal grant-file /outside.txt", b"file granted")
        arm = f"goal observe --on-read-denial echo --after-denials {threshold}"
        self.assertIn(b"goal monitor=0x", self.shell.command(arm))
        self.expect_line("goal observe --collect", b"pending")
        child = self.agent_child_handle(self.shell.command("agent run hello"))
        self.expect_line("wait hello", b"hello exited 0x0000000000000001")
        return goal, child

    def test_read_denial_watch_cancels_when_goal_finishes_below_threshold(self):
        with self.boot_shell():
            goal, child = self.run_one_denied_read(threshold=2)
            collect = "goal observe --collect"
            output = self.expect_line(collect, b"goal monitor cancelled")
            self.assertNotIn(b"read-denial alert ", output)
            self.expect_line(collect, b"no goal monitor to collect")
            self.expect_read_scope_denials(goal, child, [64], overwritten=0)

            self.assertIn(b"goal monitor=0x", self.shell.command("goal observe --on-finish echo"))
            self.expect_line(collect, b"Failed child=" + child + b" exit=0x0000000000000001")
            self.expect_line("goal close", b"goal closed")

    def test_read_denial_watch_delivers_final_read_alert_after_close(self):
        with self.boot_shell():
            goal, child = self.run_one_denied_read(threshold=1)
            self.expect_read_scope_denials(goal, child, [64], overwritten=0)

            # Completion events let the shell close after echo exits while leaving
            # the alert and wait status in the monitor slot for collection.
            output = self.shell.command("event") + self.shell.command("event")
            events = (b"hello exited", b"goal monitor exited")
            self.assertCountEqual([line for line in output.splitlines() if line in events], events, output)
            self.expect_line("goal close", b"goal closed")

            collect = "goal observe --collect"
            status = b"read-denial watch goal=%s state=alert-queued trigger=read-scope denials=1/1 action=notify" % goal
            self.expect_line("goal observe --status", status)
            alert = b"read-denial alert goal=" + goal + b" child=" + child
            alert += b" requested=64 denied=outside-read-scope suppressed=0"
            output = self.expect_line(collect, alert)
            self.assertEqual(output.splitlines().count(alert), 1, output)
            self.assertNotIn(b"read-denial alert ", self.expect_line(collect, b"no goal monitor to collect"))

    def test_read_denial_watch_burst_and_disarm(self):
        feature = "qemu-read-denial-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        arm = "goal observe --on-read-denial echo --after-denials 16"
        collect = "goal observe --collect"
        no_monitor = b"no goal monitor to collect"

        with self.boot_shell(kernel=kernel):
            self.shell.command("mkdir /work")
            self.shell.command("mkdir /private")
            self.shell.command("write /private/input.txt private")

            goal = self.create_goal("--children 2 --allow-helper grep --read-under /work")
            self.expect_line("goal grant-file --delegate-to grep /private/input.txt", b"file granted")
            self.assertIn(b"goal monitor=0x", self.shell.command(arm))
            self.expect_line(collect, b"pending")
            child = self.agent_child_handle(self.shell.command("agent run --suspended hello"))
            delegated = self.shell.command("agent delegate --with-file --reply-bytes 18 grep -F private")
            helper = re.search(rb"(?m)^delegated child=(0x[0-9a-f]{16})\r?$", delegated)
            self.assertIsNotNone(helper, delegated)
            self.expect_line("wait grep", b"grep exited 0x0000000000000002")
            self.expect_line("recv grep", b"cannot read requested file")
            self.expect_read_scope_denials(goal, helper[1], [128], overwritten=0)
            self.expect_line(collect, b"pending")
            self.expect_line("goal observe --disarm", b"read-denial watch disarmed")

            self.expect_line("agent resume", b"agent resumed")
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.expect_read_scope_denials(goal, child, range(29, 33), overwritten=29)
            self.assertNotIn(b"read-denial alert ", self.expect_line(collect, no_monitor))
            self.expect_line("goal close", b"goal closed")

            goal = self.create_goal("--children 1 --read-under /work")
            self.expect_line("goal grant-file /private/input.txt", b"file granted")
            self.assertIn(b"goal monitor=0x", self.shell.command(arm))
            self.expect_line(collect, b"pending")
            child = self.agent_child_handle(self.shell.command("agent run hello"))
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.expect_read_scope_denials(goal, child, range(29, 33), overwritten=28)

            alert = b"read-denial alert goal=" + goal + b" child=" + child
            alert += b" requested=1 denied=outside-read-scope suppressed=31"
            output = self.expect_line(collect, alert)
            alerts = [line for line in output.splitlines() if line.startswith(b"read-denial alert ")]
            self.assertEqual(alerts, [alert], output)
            self.assertNotIn(b"read-denial alert ", self.expect_line(collect, no_monitor))
            self.expect_line("goal close", b"goal closed")

    def start_read_budget_watch(
        self, options, *, threshold=None, revoke_file=False, dry_run=False, restart_once=False,
        limit=None, timeout_ms=None,
    ):
        goal = self.create_goal(f"--allow-helper grep {options}")
        self.expect_line("goal grant-file --delegate-to grep /hello.txt", b"file granted")
        arm = "goal observe --on-read-budget-denial echo"
        if dry_run:
            arm += " --dry-run"
        if revoke_file:
            arm += " --revoke-file"
        if threshold is not None:
            arm += f" --after-denials {threshold}"
        if restart_once:
            arm += " --restart-once"
        if limit is not None:
            arm += f" --limit {limit}"
        if timeout_ms is not None:
            arm += f" --timeout-ms {timeout_ms}"
        output = self.shell.command(arm)
        monitor = re.search(rb"(?m)^goal monitor=(0x[0-9a-f]{16})\r?$", output)
        self.assertIsNotNone(monitor, output)
        self.expect_line("goal observe --collect", b"pending")
        child = self.agent_child_handle(self.shell.command("agent run --suspended hello"))
        return goal, child, monitor[1]

    def delegate_search(self, status, reply, *, reply_bytes=18):
        output = self.shell.command(f"agent delegate --with-file --reply-bytes {reply_bytes} grep -F RamFS")
        child = re.search(rb"(?m)^delegated child=(0x[0-9a-f]{16})\r?$", output)
        self.assertIsNotNone(child, output)
        self.expect_line("wait grep", b"grep exited 0x%016x" % status)
        self.expect_line("recv grep", reply)
        return child[1]

    def test_reply_budget_denial_watch_collects_once_after_close(self):
        with self.boot_shell():
            replay = "goal observe --replay-reply-budget"
            self.expect_line(replay, b"no current goal")
            goal = self.create_goal("--children 3 --reply-bytes 32")
            arm = "goal observe --on-reply-budget-denial echo --after-denials 2"
            self.assertIn(b"goal monitor=0x", self.shell.command(arm))
            child = self.agent_child_handle(self.shell.command("agent run --suspended --reply-bytes 10 hello"))
            status = b"reply-budget watch goal=%s state=%s trigger=reply-budget denials=%d/2 action=notify"
            self.expect_line("goal run --reply-bytes 33 echo", b"cannot start goal child")

            children = []
            for reservation, exit_status, reply in ((10, 0, b"echo ready"), (9, 1, b"no message")):
                output = self.shell.command(f"goal run --reply-bytes {reservation} echo")
                echo = re.search(rb"(?m)^goal child=(0x[0-9a-f]{16})\r?$", output)
                self.assertIsNotNone(echo, output)
                children.append(echo[1])
                self.expect_line("wait echo", b"echo exited 0x%016x" % exit_status)
                self.expect_line("recv echo", reply)
                self.expect_line("event", b"echo exited")
                self.expect_line("goal observe --status", status % (goal, b"armed", exit_status))

            self.expect_line("goal observe --collect", b"pending")
            self.expect_line("agent resume", b"agent resumed")
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.expect_line("recv hello", b"no message")
            output = self.shell.command("event") + self.shell.command("event")
            events = (b"hello exited", b"goal monitor exited")
            self.assertCountEqual([line for line in output.splitlines() if line in events], events, output)

            sent, denied = children
            audit = self.expect_line("goal audit --replies", b"goal=%s entries=3 overwritten=0" % goal)
            rows = [line for line in audit.splitlines() if line.startswith(b"child=")]
            self.assertEqual(rows, [
                b"child=%s bytes=10 remaining_before=10 sent" % sent,
                b"child=%s bytes=10 remaining_before=9 denied=insufficient-reply-bytes" % denied,
                b"child=%s bytes=11 remaining_before=10 denied=insufficient-reply-bytes" % child,
            ], audit)
            summary = b"reply-budget replay goal=%s trigger=reply-budget matches=2 threshold=%d overwritten=0 result=%s"
            first = b"first retained match child=%s requested=10 denied=insufficient-reply-bytes" % denied
            for threshold, result in ((2, b"would-trigger"), (3, b"below-threshold")):
                command = f"{replay} --after-denials {threshold}"
                output = self.expect_line(command, summary % (goal, threshold, result))
                matches = [line for line in output.splitlines() if line.startswith(b"first retained match ")]
                self.assertEqual(matches, [first], output)
            self.assertEqual(self.shell.command("goal audit --replies"), audit)
            self.expect_line("goal budget", b"available=22 reserved=0 spent=10")
            self.expect_reflex_audit(goal, 0)
            self.expect_line("goal close", b"goal closed")
            self.expect_line("goal observe --status", status % (goal, b"alert-queued", 2))

            alert = b"reply-budget alert goal=%s child=%s requested=10 denied=insufficient-reply-bytes suppressed=1"
            output = self.expect_line("goal observe --collect", alert % (goal, denied))
            self.assertEqual(output.count(b"reply-budget alert "), 1, output)
            self.expect_line("goal observe --collect", b"no goal monitor to collect")
            self.expect_line("goal observe --status", b"no reply-budget watch")

    def test_reply_budget_denial_watch_reports_stdout(self):
        with self.boot_shell():
            payload = b"Hello from a longer line"
            self.shell.command(f"write /long.txt {payload.decode()}")
            limits = "--children 2 --allow-tool text.search@1 --read-bytes 64 --reply-bytes 36"
            goal = self.create_goal(limits)
            self.expect_line("goal grant-file --delegate-to grep --argument Hello /long.txt", b"file granted")
            arm = "goal observe --on-reply-budget-denial echo"
            self.assertIn(b"goal monitor=0x", self.shell.command(arm))
            self.agent_child_handle(self.shell.command("agent run hello --mock find-greeting@3"))
            self.expect_line("wait hello", b"hello exited 0x0000000000000002")
            self.expect_line("recv hello", b"cannot read requested file")
            output = self.expect_line("goal audit --replies", b"goal=%s entries=2 overwritten=0" % goal)
            length = len(payload) + 2
            row = rb"(?m)^child=(0x[0-9a-f]{16}) bytes=%d remaining_before=18 denied=insufficient-reply-bytes\r?$"
            helper = re.search(row % length, output)
            self.assertIsNotNone(helper, output)
            summary = b"reply-budget replay goal=%s trigger=reply-budget matches=1 threshold=1 overwritten=0 result=would-trigger"
            output = self.expect_line("goal observe --replay-reply-budget", summary % goal)
            first = b"first retained match child=%s requested=%d denied=insufficient-reply-bytes"
            self.assertIn(first % (helper[1], length), output.splitlines(), output)
            alert = b"reply-budget alert goal=%s child=%s requested=%d denied=insufficient-reply-bytes suppressed=0"
            self.expect_line("goal observe --collect", alert % (goal, helper[1], length))
            self.expect_line("goal budget", b"available=36 reserved=0 spent=0")
            self.expect_line("goal close", b"goal closed")

    def test_reply_budget_replay_accounts_for_overwritten_decisions(self):
        feature = "qemu-reply-denial-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        with self.boot_shell(kernel=kernel):
            goal = self.create_goal("--children 1 --reply-bytes 0")
            output = self.shell.command("goal run --reply-bytes 0 echo")
            child = re.search(rb"(?m)^goal child=(0x[0-9a-f]{16})\r?$", output)
            self.assertIsNotNone(child, output)
            self.expect_line("wait echo", b"echo exited 0x0000000000000000")
            self.expect_line("recv echo", b"no message")
            audit = self.expect_line("goal audit --replies", b"goal=%s entries=4 overwritten=1" % goal)

            summary = b"reply-budget replay goal=%s trigger=reply-budget matches=5 threshold=%d overwritten=1 result=%s"
            first = b"first retained match child=%s requested=2 denied=insufficient-reply-bytes" % child[1]
            cases = ((5, b"would-trigger"), (6, b"below-threshold"))
            for threshold, result in cases:
                command = f"goal observe --replay-reply-budget --after-denials {threshold}"
                output = self.expect_line(command, summary % (goal, threshold, result))
                self.assertIn(first, output.splitlines(), output)

            self.assertEqual(self.shell.command("goal audit --replies"), audit)
            self.expect_line("goal budget", b"available=0 reserved=0 spent=0")
            self.expect_reflex_audit(goal, 0)
            self.expect_line("goal observe --collect", b"no goal monitor to collect")
            self.expect_line("goal close", b"goal closed")

            closed = self.expect_line("goal audit --replies --last-closed", b"goal=%s entries=4 overwritten=1" % goal)
            self.assertEqual(
                [line for line in closed.splitlines() if line.startswith(b"child=")],
                [line for line in audit.splitlines() if line.startswith(b"child=")],
            )
            output = self.expect_line(
                "goal observe --replay-reply-budget --last-closed --after-denials 5",
                summary % (goal, 5, b"would-trigger"),
            )
            self.assertIn(first, output.splitlines(), output)

            goal = self.create_goal("--children 2 --reply-bytes 11")
            output = self.expect_line(
                "goal observe --replay-reply-budget",
                b"reply-budget replay goal=%s trigger=reply-budget"
                b" matches=0 threshold=1 overwritten=0 result=below-threshold" % goal,
            )
            self.assertNotIn(b"first retained match ", output)

            self.agent_child_handle(self.shell.command("agent run --suspended --reply-bytes 0 echo"))
            self.assertIn(b"goal child=", self.shell.command("goal run --reply-bytes 11 hello"))
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.expect_line("recv hello", b"hello ready")
            self.expect_line("agent resume", b"agent resumed")
            self.expect_line("wait echo", b"echo exited 0x0000000000000000")
            self.expect_line("recv echo", b"no message")
            self.expect_line("goal audit --replies", b"goal=%s entries=4 overwritten=2" % goal)
            self.expect_line(
                "goal observe --replay-reply-budget --after-denials 6",
                b"reply-budget replay goal=%s trigger=reply-budget"
                b" matches=5 threshold=6 overwritten=2 result=below-threshold" % goal,
            )
            self.expect_line("goal budget", b"available=0 reserved=0 spent=11")
            self.expect_line("goal close", b"goal closed")

    def test_reply_budget_denial_watch_restarts_after_fault(self):
        feature = "qemu-reflex-fault-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        with self.boot_shell(kernel=kernel):
            goal = self.create_goal("--children 3 --allow-helper grep --reply-bytes 32")
            self.expect_line("goal grant-file --delegate-to grep /hello.txt", b"file granted")
            output = self.shell.command("goal observe --on-reply-budget-denial echo --restart-once")
            monitor = re.search(rb"(?m)^goal monitor=(0x[0-9a-f]{16})\r?$", output)
            self.assertIsNotNone(monitor, output)
            self.agent_child_handle(self.shell.command("agent run --suspended hello"))

            first = self.delegate_search(2, b"no message", reply_bytes=9)
            self.expect_denial_watch_fault_events()
            pending = b"reply-budget watch goal=%s state=retry-pending trigger=reply-budget denials=1/1 action=notify"
            self.expect_line("goal observe --status", pending % goal)
            self.delegate_search(2, b"no message", reply_bytes=9)

            output = self.shell.command("goal observe --collect")
            fault = b"goal monitor=%s faulted scause=0x0000000000000003 restarted as " % monitor[1]
            self.assertIn(fault, output)
            self.assertEqual(output.count(b" restarted as "), 1, output)
            alert = b"reply-budget alert goal=%s child=%s requested=18 denied=insufficient-reply-bytes suppressed=1"
            self.assertIn(alert % (goal, first), output.splitlines(), output)
            self.expect_line("goal observe --collect", b"no goal monitor to collect")
            self.expect_line("goal budget", b"available=0 reserved=32 spent=0")
            self.expect_reflex_audit(goal, 0)
            self.expect_line("agent resume", b"agent resumed")
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.expect_line("recv hello", HELLO_TEXT)
            self.expect_line("goal close", b"goal closed")

    def test_read_budget_denial_watch_counts_goal_limit_denials(self):
        with self.boot_shell():
            goal, child, _ = self.start_read_budget_watch("--children 2 --read-bytes 1", threshold=2)
            helper = self.delegate_search(2, b"cannot read requested file")
            collect = "goal observe --collect"
            self.expect_line(collect, b"pending")

            self.expect_line("agent resume", b"agent resumed")
            self.expect_line("wait hello", b"hello exited 0x0000000000000001")
            self.expect_line("recv hello", b"cannot read requested file")
            reason = b" denied=insufficient-read-bytes limit=goal"
            self.expect_read_audit(goal, [
                b"child=" + helper + b" requested=128 bytes=18 remaining_before=1" + reason,
                b"child=" + child + b" requested=64 bytes=18 remaining_before=1" + reason,
            ])
            alert = b"read-denial alert goal=%s child=%s requested=128" % (goal, helper)
            self.expect_line(collect, alert + reason + b" suppressed=1")
            self.expect_line(collect, b"no goal monitor to collect")
            self.expect_line("goal close", b"goal closed")

    def test_read_budget_denial_watch_attributes_helper_limit(self):
        with self.boot_shell():
            goal, child, _ = self.start_read_budget_watch("--children 3 --read-bytes 36 --helper-read-bytes 18")
            first = self.delegate_search(0, HELLO_TEXT)
            collect = "goal observe --collect"
            self.expect_line(collect, b"pending")

            helper = self.delegate_search(2, b"cannot read requested file")
            reason = b" denied=insufficient-read-bytes limit=helper"
            alert = b"read-denial alert goal=%s child=%s requested=128" % (goal, helper)
            self.expect_line(collect, alert + reason + b" suppressed=0")
            self.expect_line(collect, b"no goal monitor to collect")

            self.expect_line("agent resume", b"agent resumed")
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.expect_line("recv hello", HELLO_TEXT)
            self.expect_read_audit(goal, [
                b"child=" + first + b" requested=128 bytes=18 remaining_before=18 read",
                b"child=" + first + b" requested=128 bytes=0 remaining_before=0 read",
                b"child=" + helper + b" requested=128 bytes=18 remaining_before=0" + reason,
                b"child=" + child + b" requested=64 bytes=18 remaining_before=18 read",
            ], read_bytes=36)
            self.expect_line("goal close", b"goal closed")

    def test_read_budget_denial_watch_filters_limit(self):
        limits = "--children 2 --read-bytes 2 --helper-read-bytes 1"
        denied = b"cannot read requested file"
        collect = "goal observe --collect"
        for limit in ("goal", "helper", None):
            with self.subTest(limit=limit), self.boot_shell():
                threshold = 2 if limit is None else 1
                goal, child, _ = self.start_read_budget_watch(limits, threshold=threshold, limit=limit)
                helper = self.delegate_search(2, denied)
                if limit == "helper":
                    output = self.shell.command("event") + self.shell.command("event")
                    events = (b"grep exited", b"goal monitor exited")
                    self.assertCountEqual([line for line in output.splitlines() if line in events], events, output)
                else:
                    self.expect_line(collect, b"pending")

                self.expect_line("agent resume", b"agent resumed")
                self.expect_line("wait hello", b"hello exited 0x0000000000000001")
                self.expect_line("recv hello", denied)
                self.expect_read_audit(goal, [
                    b"child=" + helper + b" requested=128 bytes=18 remaining_before=1 denied=insufficient-read-bytes limit=helper",
                    b"child=" + child + b" requested=64 bytes=18 remaining_before=2 denied=insufficient-read-bytes limit=goal",
                ])
                first = child if limit == "goal" else helper
                requested = 64 if limit == "goal" else 128
                reason = b"goal" if limit == "goal" else b"helper"
                alert = b"read-denial alert goal=%s child=%s requested=%d" % (goal, first, requested)
                alert += b" denied=insufficient-read-bytes limit=%s suppressed=%d" % (reason, int(limit is None))
                self.expect_line(collect, alert)
                self.expect_line(collect, b"no goal monitor to collect")
                self.expect_line("goal close", b"goal closed")

    def test_read_budget_replay_filters_retained_denials(self):
        with self.boot_shell():
            replay = "goal observe --replay-read-budget"
            self.expect_line(replay, b"no current goal")
            goal = self.create_goal("--children 3 --allow-helper grep --read-bytes 20 --helper-read-bytes 18")
            self.expect_line("goal grant-file --delegate-to grep /hello.txt", b"file granted")
            child = self.agent_child_handle(self.shell.command("agent run --suspended hello"))
            self.delegate_search(0, HELLO_TEXT)
            denied = b"cannot read requested file"
            helper = self.delegate_search(2, denied)
            self.expect_line("agent resume", b"agent resumed")
            self.expect_line("wait hello", b"hello exited 0x0000000000000001")
            self.expect_line("recv hello", denied)
            audit = self.expect_line("goal audit --reads", b"read_bytes=18")
            self.assertIn(b"goal=%s entries=4 overwritten=0" % goal, audit.splitlines(), audit)
            self.expect_reflex_audit(goal, 0)

            goal_match = b"first retained match child=%s requested=64 denied=insufficient-read-bytes limit=goal" % child
            helper_match = b"first retained match child=%s requested=128 denied=insufficient-read-bytes limit=helper" % helper
            cases = (
                ("--limit goal", b"limit=goal matches=1 threshold=1 overwritten=0 result=would-trigger", goal_match),
                ("--limit helper", b"limit=helper matches=1 threshold=1 overwritten=0 result=would-trigger", helper_match),
                ("--after-denials 2", b"limit=any matches=2 threshold=2 overwritten=0 result=would-trigger", helper_match),
                ("--limit helper --after-denials 2", b"limit=helper matches=1 threshold=2 overwritten=0 result=below-threshold", helper_match),
            )
            for options, summary, first in cases:
                output = self.expect_line(f"{replay} {options}", b"read-budget replay goal=%s %s" % (goal, summary))
                matches = [line for line in output.splitlines() if line.startswith(b"first retained match ")]
                self.assertEqual(matches, [first], output)

            self.assertEqual(self.shell.command("goal audit --reads"), audit)
            self.expect_reflex_audit(goal, 0)
            self.expect_line("goal observe --status", b"no read-denial watch")
            self.expect_line("goal close", b"goal closed")

    def test_read_budget_replay_accounts_for_overwritten_decisions(self):
        feature = "qemu-read-denial-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        with self.boot_shell(kernel=kernel):
            goal = self.create_goal("--children 1 --read-bytes 0")
            self.expect_line("goal grant-file /hello.txt", b"file granted")
            child = self.agent_child_handle(self.shell.command("agent run hello"))
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.expect_reflex_audit(goal, 0)

            replay = "goal observe --replay-read-budget --after-denials 5"
            last_closed = replay + " --last-closed --limit goal"
            self.expect_line(last_closed, b"no closed goal to replay")
            summary = b"read-budget replay goal=%s limit=%s matches=%d threshold=5 overwritten=28 result=%s"
            first = b"first retained match child=%s requested=29 denied=insufficient-read-bytes limit=goal" % child
            cases = (
                ("", b"any", 32, b"would-trigger", [first]),
                (" --limit goal", b"goal", 32, b"would-trigger", [first]),
                (" --limit helper", b"helper", 0, b"below-threshold", []),
            )
            for options, limit, count, result, expected_matches in cases:
                output = self.expect_line(replay + options, summary % (goal, limit, count, result))
                matches = [line for line in output.splitlines() if line.startswith(b"first retained match ")]
                self.assertEqual(matches, expected_matches, output)

            self.expect_reflex_audit(goal, 0)
            self.expect_line("goal close", b"goal closed")

            self.expect_line(replay, b"no current goal")
            previous = summary % (goal, b"goal", 32, b"would-trigger")
            output = self.expect_line(last_closed, previous)
            self.assertIn(first, output.splitlines(), output)

            fresh = self.create_goal("--children 1 --read-bytes 0")
            empty = (
                b"read-budget replay goal=%s limit=goal matches=0 threshold=5"
                b" overwritten=0 result=below-threshold" % fresh
            )
            self.expect_line(replay + " --limit goal", empty)
            self.expect_line(last_closed, previous)
            self.agent_child_handle(self.shell.command("agent run --suspended hello"))
            self.expect_line("goal close", b"goal busy")
            self.expect_line(last_closed, previous)
            self.expect_line("goal cancel", b"goal cancelled")
            self.expect_line("goal close", b"goal closed")
            self.expect_line(last_closed, empty)

    def test_read_scope_replay_filters_mixed_denials(self):
        with self.boot_shell():
            replay = "goal observe --replay-read-scope"
            self.expect_line(replay, b"no current goal")
            self.shell.command("mkdir /work")
            self.shell.command("write /work/input.txt RamFS")
            goal = self.create_goal("--children 2 --allow-helper grep --read-under /work --read-bytes 0")
            self.expect_line("goal grant-file --delegate-to grep /work/input.txt", b"file granted")
            child = self.agent_child_handle(self.shell.command("agent run --suspended hello"))
            denied = b"cannot read requested file"
            helper = self.delegate_search(2, denied)

            # The agent's retained descriptor now identifies a file outside the permitted tree.
            self.shell.command("rm /work/input.txt")
            self.expect_line("agent resume", b"agent resumed")
            self.expect_line("wait hello", b"hello exited 0x0000000000000001")
            self.expect_line("recv hello", denied)
            self.expect_read_audit(goal, [
                b"child=" + helper + b" requested=128 bytes=7 remaining_before=0 denied=insufficient-read-bytes limit=goal",
                b"child=" + child + b" requested=64 bytes=0 denied=outside-read-scope",
            ])
            self.expect_reflex_audit(goal, 0)

            summary = b"read-scope replay goal=%s trigger=read-scope matches=1 threshold=%d overwritten=0 result=%s"
            first = b"first retained match child=%s requested=64 denied=outside-read-scope" % child
            for options, threshold, result in (("", 1, b"would-trigger"), (" --after-denials 2", 2, b"below-threshold")):
                output = self.expect_line(replay + options, summary % (goal, threshold, result))
                matches = [line for line in output.splitlines() if line.startswith(b"first retained match ")]
                self.assertEqual(matches, [first], output)

            self.expect_reflex_audit(goal, 0)
            self.expect_line("goal observe --status", b"no read-denial watch")
            self.expect_line("goal close", b"goal closed")

    def test_read_scope_replay_accounts_for_overwritten_decisions(self):
        feature = "qemu-read-denial-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        with self.boot_shell(kernel=kernel):
            replay = "goal observe --replay-read-scope --after-denials 5"
            self.shell.command("mkdir /work")
            goal = self.create_goal("--children 1 --read-under /work")
            self.expect_line("goal grant-file /hello.txt", b"file granted")
            child = self.agent_child_handle(self.shell.command("agent run hello"))
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.expect_read_scope_denials(goal, child, range(29, 33), overwritten=28)
            summary = b"read-scope replay goal=%s trigger=read-scope matches=32 threshold=5 overwritten=28 result=would-trigger" % goal
            output = self.expect_line(replay, summary)
            first = b"first retained match child=%s requested=29 denied=outside-read-scope" % child
            self.assertIn(first, output.splitlines(), output)
            output = self.expect_line(
                "goal observe --replay-read-budget --after-denials 5",
                b"read-budget replay goal=%s limit=any matches=0 threshold=5 overwritten=0 result=below-threshold" % goal,
            )
            self.assertNotIn(b"first retained match ", output)
            self.expect_reflex_audit(goal, 0)
            self.expect_line("goal close", b"goal closed")
            output = self.expect_line(replay + " --last-closed", summary)
            self.assertIn(first, output.splitlines(), output)

            goal = self.create_goal("--children 1 --read-bytes 0")
            self.expect_line("goal grant-file /hello.txt", b"file granted")
            self.agent_child_handle(self.shell.command("agent run hello"))
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.expect_line("goal audit --reads", b"goal=%s entries=4 overwritten=28" % goal)
            summary = b"read-scope replay goal=%s trigger=read-scope matches=0 threshold=5 overwritten=0 result=below-threshold"
            output = self.expect_line(replay, summary % goal)
            self.assertNotIn(b"first retained match ", output)
            self.expect_reflex_audit(goal, 0)
            self.expect_line("goal close", b"goal closed")

    def expect_reflex_audit(self, goal, entries, *, last_closed=False):
        header = b"goal=%s entries=%d overwritten=0" % (goal, entries)
        command = "goal audit --last-closed --reflexes" if last_closed else "goal audit --reflexes"
        output = self.expect_line(command, header)
        rows = [line for line in output.splitlines() if line.startswith(b"monitor=")]
        self.assertEqual(len(rows), entries, output)
        return rows

    def test_read_budget_denial_watch_file_revocation_outcomes(self):
        limits = "--children 2 --read-bytes 18 --helper-read-bytes 17"
        denied = b"cannot read requested file"
        reason = b" denied=insufficient-read-bytes limit=helper"
        for action in ("revoke", "preview", "notify"):
            with self.subTest(action=action), self.boot_shell():
                self.expect_line("goal audit --last-closed --reflexes", b"no closed goal to audit")
                revokes = action == "revoke"
                goal, child, monitor = self.start_read_budget_watch(
                    limits, revoke_file=action != "notify", dry_run=action == "preview", limit="helper",
                )
                helper = self.delegate_search(2, denied)
                # Wait for the monitor to exit with its alert still in the mailbox.
                output = self.shell.command("event") + self.shell.command("event")
                events = (b"grep exited", b"goal monitor exited")
                self.assertCountEqual([line for line in output.splitlines() if line in events], events, output)

                reflexes = self.expect_reflex_audit(goal, int(revokes))
                if revokes:
                    row = b"monitor=%s child=%s requested=128" % (monitor, helper)
                    row += reason + b" action=revoke-file revoked_descriptors="
                    # Grep may still hold its descriptor when the monitor revokes access.
                    self.assertRegex(reflexes[0], rb"^" + re.escape(row) + rb"[12] rename_discarded=no$")

                self.expect_line("agent resume", b"agent resumed")
                self.expect_line("wait hello", b"hello exited 0x%016x" % int(revokes))
                self.expect_line("recv hello", denied if revokes else HELLO_TEXT)
                rows = [b"child=" + helper + b" requested=128 bytes=18 remaining_before=17" + reason]
                if not revokes:
                    rows.append(b"child=" + child + b" requested=64 bytes=18 remaining_before=18 read")
                self.expect_read_audit(goal, rows, read_bytes=0 if revokes else 18)
                self.expect_line("cat /hello.txt", HELLO_TEXT)

                alert = b"read-denial alert goal=%s child=%s requested=128" % (goal, helper)
                alert += reason + b" suppressed=0"
                if action != "notify":
                    alert += b" action=revoke-file"
                if action == "preview":
                    output = self.shell.command("goal observe --collect")
                    self.assert_revocation_preview(output, alert)
                else:
                    self.expect_line("goal observe --collect", alert)
                self.expect_line("goal observe --collect", b"no goal monitor to collect")
                self.assertEqual(self.expect_reflex_audit(goal, len(reflexes)), reflexes)
                self.expect_line("goal close", b"goal closed")
                self.assertEqual(self.expect_reflex_audit(goal, len(reflexes), last_closed=True), reflexes)
                self.expect_read_audit(goal, rows, read_bytes=0 if revokes else 18, last_closed=True)
                fresh = self.create_goal("--children 1")
                self.expect_reflex_audit(fresh, 0)
                self.assertEqual(self.expect_reflex_audit(goal, len(reflexes), last_closed=True), reflexes)
                self.expect_line("goal close", b"goal closed")
                self.expect_reflex_audit(fresh, 0, last_closed=True)

    def assert_revocation_preview(self, output, alert):
        alerts = [line for line in output.splitlines() if line.startswith(b"read-denial alert ")]
        self.assertEqual(len(alerts), 1, output)
        prediction = rb" mode=dry-run would_revoke_descriptors=[12] would_discard_rename=no"
        self.assertRegex(alerts[0], rb"^" + re.escape(alert) + prediction + rb"$")

    def test_read_budget_denial_watch_status_is_read_only(self):
        with self.boot_shell():
            status = "goal observe --status"
            collect = "goal observe --collect"
            self.expect_line(status, b"no read-denial watch")
            limits = "--children 3 --read-bytes 18 --helper-read-bytes 17"
            goal, _, _ = self.start_read_budget_watch(
                limits, threshold=2, revoke_file=True, dry_run=True, limit="helper",
            )
            line = (
                b"read-denial watch goal=%s state=%s limit=helper denials=%d/2 "
                b"action=revoke-file mode=dry-run"
            )
            self.expect_line(status, line % (goal, b"armed", 0))

            denied = b"cannot read requested file"
            first = self.delegate_search(2, denied)
            self.expect_line("event", b"grep exited")
            self.expect_line(status, line % (goal, b"armed", 1))
            self.expect_line(collect, b"pending")

            self.delegate_search(2, denied)
            output = self.shell.command("event") + self.shell.command("event")
            events = (b"grep exited", b"goal monitor exited")
            self.assertCountEqual([line for line in output.splitlines() if line in events], events, output)
            for _ in range(2):
                self.expect_line(status, line % (goal, b"alert-queued", 2))

            alert = b"read-denial alert goal=%s child=%s requested=128" % (goal, first)
            alert += b" denied=insufficient-read-bytes limit=helper suppressed=1 action=revoke-file"
            self.assert_revocation_preview(self.shell.command(collect), alert)
            self.expect_line(collect, b"no goal monitor to collect")
            self.expect_line(status, b"no read-denial watch")
            self.expect_reflex_audit(goal, 0)
            self.expect_line("agent resume", b"agent resumed")
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.expect_line("recv hello", HELLO_TEXT)
            self.expect_line("goal close", b"goal closed")

    def test_read_budget_denial_watch_disarm_releases_revocation(self):
        with self.boot_shell():
            limits = "--children 3 --read-bytes 18 --helper-read-bytes 17"
            goal, child, _ = self.start_read_budget_watch(limits, threshold=2, revoke_file=True)
            denied = b"cannot read requested file"
            first = self.delegate_search(2, denied)
            self.expect_line("goal observe --collect", b"pending")
            self.expect_line("goal observe --disarm", b"read-denial watch disarmed")
            self.expect_line("goal observe --status", b"no read-denial watch")
            second = self.delegate_search(2, denied)

            self.expect_line("agent resume", b"agent resumed")
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.expect_line("recv hello", HELLO_TEXT)
            reason = b" denied=insufficient-read-bytes limit=helper"
            self.expect_read_audit(goal, [
                b"child=" + first + b" requested=128 bytes=18 remaining_before=17" + reason,
                b"child=" + second + b" requested=128 bytes=18 remaining_before=17" + reason,
                b"child=" + child + b" requested=64 bytes=18 remaining_before=18 read",
            ], read_bytes=18)
            self.expect_line("goal observe --collect", b"no goal monitor to collect")
            self.expect_reflex_audit(goal, 0)
            self.expect_line("goal close", b"goal closed")

    def wait_for_read_watch_expiry(self, goal, denials):
        expected = b"read-denial watch goal=%s state=expired limit=helper denials=%d/1 action=revoke-file" % (goal, denials)
        deadline = monotonic() + 4
        while True:
            output = self.shell.command("goal observe --status")
            if expected in output.splitlines():
                return expected
            self.assertLess(monotonic(), deadline, output)
            sleep(0.05)

    def test_read_budget_denial_watch_times_out_before_alert(self):
        with self.boot_shell():
            limits = "--children 2 --read-bytes 18 --helper-read-bytes 17"
            goal, child, _ = self.start_read_budget_watch(
                limits, revoke_file=True, limit="helper", timeout_ms=1000,
            )
            expired = self.wait_for_read_watch_expiry(goal, 0)
            self.expect_line("event", b"goal monitor cancelled")

            helper = self.delegate_search(2, b"cannot read requested file")
            self.expect_line("goal observe --status", expired)
            self.expect_line("goal observe --collect", b"read-denial watch expired")
            self.expect_line("goal observe --status", b"no read-denial watch")
            self.expect_line("goal observe --collect", b"no goal monitor to collect")
            self.expect_reflex_audit(goal, 0)

            self.expect_line("agent resume", b"agent resumed")
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.expect_line("recv hello", HELLO_TEXT)
            self.expect_read_audit(goal, [
                b"child=" + helper + b" requested=128 bytes=18 remaining_before=17 denied=insufficient-read-bytes limit=helper",
                b"child=" + child + b" requested=64 bytes=18 remaining_before=18 read",
            ], read_bytes=18)
            self.expect_line("goal close", b"goal closed")

    def test_read_budget_denial_watch_keeps_alert_after_timeout(self):
        with self.boot_shell():
            limits = "--children 2 --read-bytes 18 --helper-read-bytes 17"
            timeout_ms = 1000
            goal, _, _ = self.start_read_budget_watch(
                limits, revoke_file=True, limit="helper", timeout_ms=timeout_ms,
            )
            denied = b"cannot read requested file"
            helper = self.delegate_search(2, denied)
            output = self.shell.command("event") + self.shell.command("event")
            events = (b"grep exited", b"goal monitor exited")
            self.assertCountEqual([line for line in output.splitlines() if line in events], events, output)
            reflexes = self.expect_reflex_audit(goal, 1)

            # Keep the accepted alert in its mailbox past the watch's original timeout.
            sleep(timeout_ms / 1000)
            queued = b"read-denial watch goal=%s state=alert-queued limit=helper denials=1/1 action=revoke-file" % goal
            self.expect_line("goal observe --status", queued)
            alert = b"read-denial alert goal=%s child=%s requested=128" % (goal, helper)
            alert += b" denied=insufficient-read-bytes limit=helper suppressed=0 action=revoke-file"
            self.expect_line("goal observe --collect", alert)
            self.expect_line("goal observe --collect", b"no goal monitor to collect")
            self.assertEqual(self.expect_reflex_audit(goal, 1), reflexes)

            self.expect_line("agent resume", b"agent resumed")
            self.expect_line("wait hello", b"hello exited 0x0000000000000001")
            self.expect_line("recv hello", denied)
            self.expect_line("goal audit --reads", b"read_bytes=0")
            self.expect_line("goal close", b"goal closed")

    def expect_denial_watch_fault_events(self):
        output = self.shell.command("event") + self.shell.command("event")
        events = (b"grep exited", b"goal monitor faulted")
        self.assertCountEqual([line for line in output.splitlines() if line in events], events, output)

    def test_read_budget_denial_watch_fault_at_alert_send(self):
        feature = "qemu-reflex-fault-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        collect = "goal observe --collect"
        denied = b"cannot read requested file"
        reason = b" denied=insufficient-read-bytes limit=helper"
        for sent, threshold in ((False, 1), (True, 2)):
            with self.subTest(sent=sent), self.boot_shell(kernel=kernel):
                limits = f"--children {threshold + 1} --read-bytes 18 --helper-read-bytes 17"
                goal, child, monitor = self.start_read_budget_watch(
                    limits, threshold=threshold, revoke_file=True, restart_once=sent,
                )
                first = self.delegate_search(2, denied)
                helpers = [first]
                if threshold == 2:
                    self.expect_line(collect, b"pending")
                    self.expect_line("event", b"grep exited")
                    helpers.append(self.delegate_search(2, denied))

                self.expect_denial_watch_fault_events()

                reflexes = self.expect_reflex_audit(goal, int(sent))
                if sent:
                    row = b"monitor=%s child=%s requested=128" % (monitor, first)
                    row += reason + b" action=revoke-file revoked_descriptors="
                    self.assertRegex(reflexes[0], rb"^" + re.escape(row) + rb"[12] rename_discarded=no$")

                self.expect_line("agent resume", b"agent resumed")
                self.expect_line("wait hello", b"hello exited 0x%016x" % int(sent))
                self.expect_line("recv hello", denied if sent else HELLO_TEXT)
                rows = [
                    b"child=" + helper + b" requested=128 bytes=18 remaining_before=17" + reason
                    for helper in helpers
                ]
                if not sent:
                    rows.append(b"child=" + child + b" requested=64 bytes=18 remaining_before=18 read")
                self.expect_read_audit(goal, rows, read_bytes=0 if sent else 18)

                fault = b"goal monitor=%s faulted scause=0x0000000000000003" % monitor
                output = self.expect_line(collect, fault)
                self.assertNotIn(b" restarted as ", output)
                alerts = [line for line in output.splitlines() if line.startswith(b"read-denial alert ")]
                alert = b"read-denial alert goal=%s child=%s requested=128" % (goal, first)
                alert += reason + b" suppressed=1 action=revoke-file"
                self.assertEqual(alerts, [alert] if sent else [], output)
                self.expect_line(collect, b"no goal monitor to collect")
                self.assertEqual(self.expect_reflex_audit(goal, len(reflexes)), reflexes)
                self.expect_line("goal close", b"goal closed")

                self.create_goal("--children 1")
                output = self.shell.command("goal observe --on-read-budget-denial echo")
                self.assertIn(b"goal monitor=0x", output)
                self.expect_line(collect, b"pending")
                self.expect_line("goal observe --disarm", b"read-denial watch disarmed")
                self.expect_line("goal close", b"goal closed")

    def test_read_budget_denial_watch_restarts_once_after_fault(self):
        feature = "qemu-reflex-fault-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        collect = "goal observe --collect"
        denied = b"cannot read requested file"
        reason = b" denied=insufficient-read-bytes limit=helper"
        for recovers, dry_run in ((True, False), (False, False), (True, True)):
            with self.subTest(recovers=recovers, dry_run=dry_run), self.boot_shell(kernel=kernel):
                limits = "--children 3 --read-bytes 18 --helper-read-bytes 17"
                goal, _, monitor = self.start_read_budget_watch(
                    limits, revoke_file=True, dry_run=dry_run, restart_once=True, limit="helper",
                )
                first = self.delegate_search(2, denied)
                self.expect_denial_watch_fault_events()
                self.expect_reflex_audit(goal, 0)
                status = b"read-denial watch goal=%s state=retry-pending limit=helper denials=" % goal
                action = b"/1 action=revoke-file" + (b" mode=dry-run" if dry_run else b"")
                self.expect_line("goal observe --status", status + b"1" + action)
                if recovers:
                    self.delegate_search(2, denied)
                self.expect_line("goal observe --status", status + (b"2" if recovers else b"1") + action)

                output = self.shell.command(collect)
                fault = b"goal monitor=%s faulted scause=0x0000000000000003" % monitor
                restart = re.search(rb"(?m)^" + re.escape(fault) + rb" restarted as (0x[0-9a-f]{16})\r?$", output)
                self.assertIsNotNone(restart, output)
                replacement = restart[1]
                self.assertNotEqual(replacement, monitor)
                self.assertEqual(output.count(b" restarted as "), 1, output)

                alert = b"read-denial alert goal=%s child=%s requested=128" % (goal, first)
                alert += reason + b" suppressed=1 action=revoke-file"
                if dry_run:
                    self.assert_revocation_preview(output, alert)
                else:
                    alerts = [line for line in output.splitlines() if line.startswith(b"read-denial alert ")]
                    self.assertEqual(alerts, [alert] if recovers else [], output)
                revokes = recovers and not dry_run
                reflexes = self.expect_reflex_audit(goal, int(revokes))
                if revokes:
                    row = b"monitor=%s child=%s requested=128" % (replacement, first)
                    row += reason + b" action=revoke-file revoked_descriptors="
                    self.assertRegex(reflexes[0], rb"^" + re.escape(row) + rb"[12] rename_discarded=no$")
                elif not recovers:
                    second_fault = b"goal monitor=%s faulted scause=0x0000000000000003" % replacement
                    self.assertIn(second_fault, output.splitlines(), output)

                self.expect_line(collect, b"no goal monitor to collect")
                self.expect_line("agent resume", b"agent resumed")
                self.expect_line("wait hello", b"hello exited 0x%016x" % int(revokes))
                self.expect_line("recv hello", denied if revokes else HELLO_TEXT)
                self.expect_line("goal audit --reads", b"read_bytes=%d" % (0 if revokes else 18))
                self.assertEqual(self.expect_reflex_audit(goal, len(reflexes)), reflexes)
                self.expect_line("goal close", b"goal closed")

    def test_read_budget_denial_watch_revokes_pending_restart(self):
        feature = "qemu-reflex-fault-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        collect = "goal observe --collect"
        no_monitor = b"no goal monitor to collect"
        for revoke in ("disarm", "cancel", "expiry", "close"):
            with self.subTest(revoke=revoke), self.boot_shell(kernel=kernel):
                limits = "--children 2 --read-bytes 18 --helper-read-bytes 17"
                if revoke == "expiry":
                    limits += " --timeout-ms 1500"
                goal, _, monitor = self.start_read_budget_watch(limits, revoke_file=True, restart_once=True)
                self.delegate_search(2, b"cannot read requested file")
                self.expect_denial_watch_fault_events()
                self.expect_reflex_audit(goal, 0)

                if revoke == "disarm":
                    self.expect_line("goal observe --disarm", b"read-denial watch disarmed")
                if revoke in ("disarm", "close"):
                    self.expect_line("agent resume", b"agent resumed")
                    self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                    self.expect_line("recv hello", HELLO_TEXT)
                if revoke == "cancel":
                    self.expect_line("goal cancel", b"goal cancelled")
                if revoke == "expiry":
                    deadline = monotonic() + 3
                    while b"deadline=expired" not in self.shell.command("goal status").splitlines():
                        self.assertLess(monotonic(), deadline)
                        sleep(0.05)
                if revoke == "close":
                    self.expect_line("goal close", b"goal closed")

                fault = b"goal monitor=%s faulted scause=0x0000000000000003" % monitor
                output = self.expect_line(collect, no_monitor if revoke == "disarm" else fault)
                self.assertNotIn(b" restarted as ", output)
                self.assertNotIn(b"read-denial alert ", output)
                self.expect_line(collect, no_monitor)
                if revoke != "close":
                    self.expect_reflex_audit(goal, 0)
                    self.expect_line("goal close", b"goal closed")

    def test_read_budget_denial_watch_times_out_pending_retry(self):
        feature = "qemu-reflex-fault-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        with self.boot_shell(kernel=kernel):
            limits = "--children 3 --read-bytes 18 --helper-read-bytes 17"
            goal, _, monitor = self.start_read_budget_watch(
                limits, revoke_file=True, restart_once=True, limit="helper", timeout_ms=1000,
            )
            denied = b"cannot read requested file"
            self.delegate_search(2, denied)
            self.expect_denial_watch_fault_events()
            pending = b"read-denial watch goal=%s state=retry-pending limit=helper denials=1/1 action=revoke-file" % goal
            self.expect_line("goal observe --status", pending)

            expired = self.wait_for_read_watch_expiry(goal, 1)
            self.delegate_search(2, denied)
            self.expect_line("goal observe --status", expired)
            output = self.expect_line("goal observe --collect", b"read-denial watch expired")
            fault = b"goal monitor=%s faulted scause=0x0000000000000003" % monitor
            self.assertIn(fault, output.splitlines(), output)
            self.assertNotIn(b" restarted as ", output)
            self.assertNotIn(b"read-denial alert ", output)
            self.expect_line("goal observe --collect", b"no goal monitor to collect")
            self.expect_reflex_audit(goal, 0)

            self.expect_line("agent resume", b"agent resumed")
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.expect_line("recv hello", HELLO_TEXT)
            self.expect_line("goal close", b"goal closed")

    def test_read_denial_watch_filters_by_trigger(self):
        cases = (
            ("--on-read-denial", "--read-bytes 1",
             b"bytes=18 remaining_before=1 denied=insufficient-read-bytes limit=goal"),
            ("--on-read-budget-denial", "--read-under /work --read-bytes 1",
             b"bytes=0 denied=outside-read-scope"),
        )
        with self.boot_shell():
            self.shell.command("mkdir /work")
            for trigger, limits, decision in cases:
                with self.subTest(trigger=trigger):
                    goal = self.create_goal(f"--children 1 {limits}")
                    self.expect_line("goal grant-file /hello.txt", b"file granted")
                    self.assertIn(b"goal monitor=0x", self.shell.command(f"goal observe {trigger} echo"))
                    child = self.agent_child_handle(self.shell.command("agent run hello"))
                    self.expect_line("wait hello", b"hello exited 0x0000000000000001")
                    self.expect_read_audit(goal, [b"child=" + child + b" requested=64 " + decision])
                    collect = "goal observe --collect"
                    output = self.expect_line(collect, b"goal monitor cancelled")
                    self.assertNotIn(b"read-denial alert ", output)
                    self.expect_line(collect, b"no goal monitor to collect")
                    self.expect_line("goal close", b"goal closed")

    def expect_transaction_audit(self, goal, view, entries, *, last_closed=False):
        selection = "--last-closed " if last_closed else ""
        output = self.expect_line(
            f"goal audit {selection}--{view}",
            b"goal=%s entries=%d overwritten=0" % (goal, entries),
        )
        rows = [line for line in output.splitlines() if line.startswith((b"name=", b"source=", b"target="))]
        self.assertEqual(len(rows), entries, output)
        return rows

    def assert_guest_only_rename_denied(self):
        self.shell.command("write /draft.txt keep")
        self.expect_line("goal create --egress guest-only --durable", b"cannot create durable goal")
        self.expect_line("goal status", b"no current goal")
        goal = self.create_goal("--egress guest-only")
        self.expect_line("goal grant-file --stage-rename /draft.txt", b"cannot grant file")
        self.expect_line("goal stage-rename /draft.txt shell.txt", b"cannot stage rename")
        self.expect_line("goal grant-file /draft.txt", b"file granted")
        child = self.launch_agent("--stage-rename agent.txt")
        self.expect_protected_wait()

        rows = self.expect_transaction_audit(goal, "renames", 2)
        self.assertEqual(rows, [
            b"name=<unavailable> denied=guest-only caller=shell",
            b"name=<unavailable> denied=guest-only caller=agent caller_child=" + child,
        ])
        self.expect_line("goal diff", b"no staged changes")
        self.expect_line("goal commit", b"goal commit requires a passing goal diff after completion")
        self.expect_line("goal close", b"goal closed")
        self.assertEqual(self.expect_transaction_audit(goal, "renames", 2, last_closed=True), rows)
        self.expect_transaction_audit(goal, "publication", 0, last_closed=True)
        entries = self.expect_line("ls /", b"draft.txt").splitlines()
        self.assertNotIn(b"shell.txt", entries)
        self.assertNotIn(b"agent.txt", entries)
        self.expect_line("cat /draft.txt", b"keep")

    def assert_protected_rename_denied(self):
        self.write_protected_file()
        self.expect_line(f"write {PROTECTED_PATH} ordinary replacement", b"cannot open path")
        self.expect_protected_cat_notice()
        self.expect_line(f"cat --show-protected {PROTECTED_PATH}", PROTECTED_TEXT)

        self.expect_line(f"goal create --durable --preserve-file {PROTECTED_PATH}", b"cannot create durable goal")
        self.expect_line("goal status", b"no current goal")
        created = self.shell.command("goal create --durable")
        self.assertIn(b"goal created 0x", created)
        self.expect_line(f"goal grant-file --stage-rename {PROTECTED_PATH}", b"cannot grant file")
        self.expect_line(f"goal stage-rename {PROTECTED_PATH} published.txt", b"cannot stage rename")
        self.expect_line("goal audit --renames", b'name="published.txt" denied=invalid-source caller=shell')
        self.expect_line("goal diff", b"no staged changes")
        self.expect_line("goal commit", b"supervisor review required (use goal diff --via echo)")
        self.expect_line("goal close", b"goal closed")
        self.expect_line("cat /published.txt", b"cannot open path")
        self.expect_protected_cat_notice()
        self.expect_line(f"cat --show-protected {PROTECTED_PATH}", PROTECTED_TEXT)

    def commit_durable_rename(self):
        self.shell.command("write /draft.txt keep")
        goal = self.create_goal("--durable --preserve-file /draft.txt --reply-bytes 0")
        self.expect_line("goal grant-file --stage-rename /draft.txt", b"file granted")
        child = self.launch_agent("--stage-rename final.txt")
        self.expect_line("wait hello", b"hello exited 0x0000000000000000")
        reviewed = self.expect_line("goal diff --via echo", b"rename /draft.txt -> final.txt")
        reviewer = re.search(rb"(?m)^reviewed by supervisor=(0x[0-9a-f]{16})", reviewed)
        self.assertIsNotNone(reviewer, reviewed)
        receipt = self.expect_durable_commit()
        self.expect_line("cat /final.txt", b"keep")
        renames = self.expect_transaction_audit(goal, "renames", 1)
        self.assertEqual(renames, [b'name="final.txt" staged caller=agent caller_child=' + child])
        publication = self.expect_transaction_audit(goal, "publication", 1)
        self.assertRegex(
            publication[0],
            rb'^source="/draft.txt" new_name="final.txt" base=\d+ revision=\d+'
            rb' outcome=published goal=' + goal + b' reviewer=' + reviewer[1] + b' staged_by=' + child + b'$',
        )
        self.expect_line("goal close", b"goal closed")
        self.assertEqual(self.expect_transaction_audit(goal, "renames", 1, last_closed=True), renames)
        self.assertEqual(self.expect_transaction_audit(goal, "publication", 1, last_closed=True), publication)

        fresh = self.create_goal("")
        self.expect_transaction_audit(fresh, "renames", 0)
        self.expect_transaction_audit(fresh, "publication", 0)
        self.assertEqual(self.expect_transaction_audit(goal, "renames", 1, last_closed=True), renames)
        self.assertEqual(self.expect_transaction_audit(goal, "publication", 1, last_closed=True), publication)
        self.expect_line("goal close", b"goal closed")
        self.expect_transaction_audit(fresh, "renames", 0, last_closed=True)
        self.expect_transaction_audit(fresh, "publication", 0, last_closed=True)
        return receipt

    def expect_durable_commit(self, message=b"rename committed", *, digest=None):
        command = "goal commit" if digest is None else f"goal commit --digest {digest.decode()}"
        committed = self.expect_line(command, b"\x1b[32m" + message + b"\x1b[0m")
        receipt = re.search(
            rb"(?m)^durable commit (generation=0x[0-9a-f]{16} checksum=0x[0-9a-f]{16})\r?$",
            committed,
        )
        self.assertIsNotNone(receipt, committed)
        return receipt[1]

    def expect_durable_receipt(self, journal_format, receipt, *, writable, digest=None):
        writes = b"available" if writable else b"unavailable"
        line = b"durable_format=%s journal_writes=%s %s" % (journal_format, writes, receipt)
        if digest is not None:
            line += b" batch_sha256=" + digest
        self.expect_line("goal status --durable", line)

    def review_durable_rename(self, scope, source, destination):
        self.create_goal(f"--durable --rename-under {scope} --preserve-file {source}")
        self.expect_line(f"goal grant-file --stage-rename {source}", b"file granted")
        self.launch_agent(f"--stage-rename {destination}")
        self.expect_line("wait hello", b"hello exited 0x0000000000000000")
        self.expect_line("goal diff --via echo", f"rename {source} -> {destination}".encode())

    @contextmanager
    def boot_journal_with_network(self, journal, trace, *, broker=False, blkdebug=False):
        path = journal.with_suffix(".sock")
        peer, link = socket.socketpair(type=socket.SOCK_DGRAM)
        with peer, link:
            peer.settimeout(1)
            fd = link.fileno()
            args = (
                "-qmp", f"unix:{path},server=on,wait=off",
                "-netdev", f"dgram,id=net0,local.type=fd,local.str={fd}",
                "-device", virtio(ARCH, "net", "netdev=net0,mac=52:54:00:12:34:56"),
                "-trace", "enable=virtio_blk_handle_write",
            )
            if broker:
                session = self.boot_controlled_bridge(
                    journal.parent, checkpoint=journal, trace=trace, qemu_args=args, pass_fds=(fd,),
                )
            else:
                args += ("-d", "int", "-D", str(trace))
                if ARCH == "rv64":
                    args += ("-cpu", "rv64,sstc=false")
                drive = f"blkdebug::{journal}" if blkdebug else journal
                session = self.boot_shell(drive, qemu_args=args, pass_fds=(fd,))
            with session as guest:
                link.close()
                with qmp_session(path) as qmp:
                    yield peer, qmp, guest

    def expect_journal_wait_idle(self, trace):
        sleep(0.025)  # Let the shell park and the scheduler arm the storage timer.
        with trace.open("rb") as interrupts:
            start = interrupts.seek(0, os.SEEK_END)
            sleep(0.1)
            sample = interrupts.read(trace.stat().st_size - start)
        self.assertNotIn(b"desc=user_ecall", sample)
        # A 100 ms sample can include one scheduled VirtIO completion recheck.
        self.assertLessEqual(sample.count(b"desc=m_timer"), 1, sample)
        self.assertLessEqual(sample.count(b"desc=supervisor_ecall"), 1, sample)

    def stage_durable_pair(self, *, timeout_ms=None):
        self.shell.command("write /draft-a.txt alpha")
        self.shell.command("write /draft-b.txt beta")
        return self.review_durable_pair(
            ("/draft-a.txt", "/draft-b.txt"), ("final-a.txt", "final-b.txt"), timeout_ms=timeout_ms,
        )

    def review_durable_pair(self, sources, targets, *, timeout_ms=None):
        preserved = " ".join(f"--preserve-file {source}" for source in sources)
        options = f"--durable --rename-limit 2 {preserved}"
        if timeout_ms is not None:
            options += f" --timeout-ms {timeout_ms}"
        self.create_goal(options)
        created_at = monotonic()
        for source in sources:
            self.expect_line(f"goal grant-file --stage-rename {source}", b"file granted")
        self.launch_agent(" ".join(f"--stage-rename {target}" for target in targets))
        self.expect_line("wait hello", b"hello exited 0x0000000000000000")
        review = self.shell.command("goal diff --via echo")
        self.assertIn(b"ready to commit", review)
        return created_at

    def set_journal_write_rate(self, qmp, rate, *, bytes_per_second=0):
        qmp("block_set_io_throttle", device="journal", bps=0, bps_rd=0, bps_wr=bytes_per_second,
            iops=0, iops_rd=0, iops_wr=rate)

    def journal_stats(self, qmp):
        return block_stats(qmp, "journal")

    def start_slow_durable_commit(self, qmp, *, bytes_per_second=0):
        # Observe the first sector completion while the next write is throttled.
        self.set_journal_write_rate(qmp, 1, bytes_per_second=bytes_per_second)
        self.shell.send(b"goal commit\n")
        deadline = monotonic() + 2
        while self.journal_stats(qmp)["wr_operations"] == 0:
            self.assertLess(monotonic(), deadline, "The commit never wrote a sector")
            sleep(0.001)
        self.assertEqual(self.journal_stats(qmp)["wr_operations"], 1)

    def test_durable_journal_skips_unformatted_disk(self):
        with TemporaryDirectory(prefix="clavenar-durable-discovery-") as directory:
            path = Path(directory)
            unformatted = path / "unformatted.img"
            journal = path / "journal.img"
            original = b"UNFORMAT".ljust(5 * 512, b"\0")
            unformatted.write_bytes(original)
            journal.write_bytes(b"CLVRNM02".ljust(5 * 512, b"\0"))
            earlier_disk = (
                "-drive", f"file={unformatted},format=raw,if=none,id=unformatted",
                "-device", "virtio-blk-device,drive=unformatted,bus=virtio-mmio-bus.0",
            )
            with self.boot_shell(journal, qemu_args=earlier_disk) as boot:
                self.assertIn(b"durable rename journal ready", boot.splitlines())
                self.stage_durable_pair()
                self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")

            with self.boot_shell(journal, read_only=True, qemu_args=earlier_disk) as boot:
                self.assertRegex(boot, rb"durable rename recovered generation=0x0+1 checksum=0x[0-9a-f]+")
                self.expect_line("cat /final-a.txt", b"alpha")
                self.expect_line("cat /final-b.txt", b"beta")
            self.assertEqual(unformatted.read_bytes(), original)

    def test_durable_journal_discovery_leaves_scratch_disks_untouched(self):
        with TemporaryDirectory(prefix="clavenar-scratch-discovery-") as directory:
            path = Path(directory)
            for magic, flushed, recovered in (
                (b"CLVDEMO1", b"virtio block demo flushed", b"virtio block demo recovered"),
                (b"CLVJNL01", b"virtio block journal flushed", b"virtio block journal recovered"),
            ):
                with self.subTest(magic=magic):
                    scratch = path / (magic.decode() + ".img")
                    durable = path / "rename.img"
                    original = magic.ljust(5 * 512, b"\0")
                    scratch.write_bytes(original)
                    durable.write_bytes(b"CLVRNM02".ljust(5 * 512, b"\0"))
                    earlier_disk = (
                        "-drive", f"file={scratch},format=raw,if=none,id=scratch,cache=writeback",
                        "-device", "virtio-blk-device,drive=scratch,bus=virtio-mmio-bus.0",
                    )
                    with self.boot_shell(durable, qemu_args=earlier_disk) as boot:
                        self.assertIn(b"durable rename journal ready", boot.splitlines())
                        self.assertNotIn(flushed, boot)
                        self.stage_durable_pair()
                        self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
                    self.assertEqual(scratch.read_bytes(), original)

                    with self.boot_shell(scratch) as boot:
                        self.assertIn(flushed, boot)
                    self.assertNotEqual(scratch.read_bytes(), original)
                    with self.boot_shell(scratch, read_only=True) as boot:
                        self.assertIn(recovered, boot)

    def test_durable_and_checkpoint_journals_share_a_boot(self):
        feature = "qemu-journal-poll-test"
        polling_kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        for kernel, journal_format, magic, sectors in (
            (KERNEL, b"pair", b"CLVRNM02", 5),
            (polling_kernel, b"extended-tree", b"CLVRNM08", 17),
        ):
            with self.subTest(journal_format=journal_format):
                self.exercise_shared_journals(kernel, journal_format, magic.ljust(sectors * 512, b"\0"))

    def exercise_shared_journals(self, kernel, journal_format, empty_journal):
        with self.local_checkpoint_journal() as checkpoint:
            durable = checkpoint.with_name("rename.img")
            durable.write_bytes(empty_journal)
            checkpoint_disk = (
                "-drive", f"file={checkpoint},format=raw,if=none,id=checkpoint,cache=writeback",
                "-device", virtio(ARCH, "blk", "drive=checkpoint,bus=virtio-mmio-bus.0" if ARCH == "rv64" else "drive=checkpoint"),
            )
            with self.boot_shell(durable, qemu_args=checkpoint_disk, kernel=kernel) as boot:
                self.assertIn(b"durable rename journal ready", boot.splitlines())
                self.assertIn(b"agent checkpoint journal ready", boot.splitlines())
                self.expect_line("goal status --durable",
                                 b"durable_format=" + journal_format + b" journal_writes=available generation=none")
                self.stage_durable_pair()
                receipt = self.expect_durable_commit()
                status = self.shell.command("goal status --durable")
                prefix = b"durable_format=" + journal_format + b" journal_writes=available " + receipt
                matching = [line for line in status.splitlines() if line == prefix or line.startswith(prefix + b" ")]
                self.assertEqual(len(matching), 1, status)
                readonly_status = matching[0].replace(b"journal_writes=available", b"journal_writes=unavailable", 1)
                self.expect_line("goal close", b"goal closed")
                self.save_local_checkpoint()
            renamed = durable.read_bytes()
            paused = checkpoint.read_bytes()

            with self.boot_shell(durable, read_only=True, qemu_args=checkpoint_disk, kernel=kernel) as boot:
                self.assertIn(b"durable rename recovered " + receipt, boot.splitlines())
                self.expect_line("goal status --durable", b"journal_state=read-only")
                self.expect_line("goal status --durable", readonly_status)
                self.assertIn(b"durable rename journal writes unavailable", boot.splitlines())
                self.assertIn(b"agent checkpoint recovered (paused)", boot.splitlines())
                self.expect_line("cat /final-a.txt", b"alpha")
                self.expect_line("cat /final-b.txt", b"beta")
                self.expect_checkpoint_status(b"checkpoint=paused egress=guest-only journal_writes=available")
                self.resume_guest_only_checkpoint()
            self.assertEqual(durable.read_bytes(), renamed)
            self.assertNotEqual(checkpoint.read_bytes(), paused)

    def test_checkpoint_disk_failure_preserves_durable_rename(self):
        with self.local_checkpoint_journal() as checkpoint:
            self.prepare_paused_checkpoint(checkpoint)
            paused = checkpoint.read_bytes()
            durable = checkpoint.with_name("rename.img")
            durable.write_bytes(b"CLVRNM02".ljust(5 * 512, b"\0"))
            config = checkpoint.with_suffix(".blkdebug")
            config.write_text('[inject-error]\nevent = "write_aio"\nerrno = "5"\n')
            checkpoint_device = ("-device", "virtio-blk-device,drive=checkpoint,bus=virtio-mmio-bus.0")
            checkpoint_disk = ("-drive", f"file=blkdebug:{config}:{checkpoint},format=raw,if=none,"
                               "id=checkpoint,cache=writeback,werror=report", *checkpoint_device)
            with self.boot_shell(durable, qemu_args=checkpoint_disk) as boot:
                self.assertIn(b"agent checkpoint recovered (paused)", boot.splitlines())
                failed = self.expect_line("goal cancel --checkpoint", b"checkpoint cancellation unconfirmed")
                self.assertIn(b"agent checkpoint storage outcome unknown", failed)
                self.expect_checkpoint_status(b"checkpoint=paused egress=guest-only journal_writes=unavailable")
                self.stage_durable_pair()
                self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
                self.expect_line("goal close", b"goal closed")
            self.assertEqual(checkpoint.read_bytes(), paused)

            checkpoint_disk = ("-drive", f"file={checkpoint},format=raw,if=none,id=checkpoint,cache=writeback",
                               *checkpoint_device)
            with self.boot_shell(durable, qemu_args=checkpoint_disk) as boot:
                self.assertRegex(boot, rb"durable rename recovered generation=0x0+1 checksum=0x[0-9a-f]+")
                self.assertIn(b"agent checkpoint recovered (paused)", boot.splitlines())
                self.expect_line("cat /final-a.txt", b"alpha")
                self.expect_line("cat /final-b.txt", b"beta")
                self.resume_guest_only_checkpoint()

    def test_duplicate_journal_type_leaves_other_disk_available(self):
        def attach(image, drive, index):
            return (
                "-drive", f"file={image},format=raw,if=none,id={drive},cache=writeback",
                "-device", f"virtio-blk-device,drive={drive},bus=virtio-mmio-bus.{index}",
            )

        with self.local_checkpoint_journal() as checkpoint:
            self.prepare_paused_checkpoint(checkpoint)
            paused = checkpoint.read_bytes()
            rename = checkpoint.with_name("rename.img")
            other_rename = checkpoint.with_name("other-rename.img")
            empty_rename = b"CLVRNM02".ljust(5 * 512, b"\0")
            for image in (rename, other_rename):
                image.write_bytes(empty_rename)
            disks = (
                "-global", "virtio-mmio.force-legacy=off",
                *attach(rename, "rename", 0), *attach(checkpoint, "checkpoint", 1),
            )
            with self.boot_shell(qemu_args=disks + attach(other_rename, "duplicate", 2)) as boot:
                self.assertIn(b"multiple durable rename journals", boot.splitlines())
                self.assertNotIn(b"durable rename journal ready", boot.splitlines())
                self.assertIn(b"agent checkpoint recovered (paused)", boot.splitlines())
                self.resume_guest_only_checkpoint()
            self.assertEqual(rename.read_bytes(), empty_rename)
            self.assertEqual(other_rename.read_bytes(), empty_rename)

            completed = checkpoint.read_bytes()
            other_checkpoint = checkpoint.with_name("other-checkpoint.img")
            other_checkpoint.write_bytes(paused)
            with self.boot_shell(qemu_args=disks + attach(other_checkpoint, "duplicate", 2)) as boot:
                self.assertIn(b"multiple agent checkpoint journals", boot.splitlines())
                self.assertNotIn(b"agent checkpoint completed", boot.splitlines())
                self.assertNotIn(b"agent checkpoint recovered (paused)", boot.splitlines())
                self.assertIn(b"durable rename journal ready", boot.splitlines())
                self.stage_durable_pair()
                self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
            self.assertEqual(checkpoint.read_bytes(), completed)
            self.assertEqual(other_checkpoint.read_bytes(), paused)

    def test_durable_tree_recovers_nested_files(self):
        with TemporaryDirectory(prefix="clavenar-durable-tree-") as directory:
            journal = Path(directory) / "tree.img"
            journal.write_bytes(b"CLVRNM04".ljust(9 * 512, b"\0"))
            with self.boot_shell(journal) as boot:
                self.assertIn(b"durable rename journal ready", boot.splitlines())
                self.expect_line("goal status --durable", b"durable_format=tree journal_writes=available generation=none")
                # Reuse the low slot so the child appears before its parent on disk.
                for command in ("mkdir /spare", "mkdir /work", "rmdir /spare", "mkdir /work/inbox",
                                "mkdir /other", "mkdir /extra"):
                    self.shell.command(command)
                self.shell.command("write /work/inbox/draft.txt alpha")
                self.shell.command("write /other/draft.txt beta")
                self.shell.command("write /work/inbox/volatile.txt in memory")

                self.create_goal("--durable --rename-under /work")
                self.expect_line("goal grant-file --stage-rename /other/draft.txt", b"file granted")
                self.launch_agent("--stage-rename final.txt")
                self.expect_line("wait hello", b"hello exited 0x0000000000000001")
                self.assertIn(b"denied=outside-rename-scope", self.shell.command("goal audit --renames"))
                self.expect_line("goal close", b"goal closed")

                for scope, parent in (("/work", "/work/inbox"), ("/other", "/other")):
                    source = f"{parent}/draft.txt"
                    self.review_durable_rename(scope, source, "final.txt")
                    receipt = self.expect_durable_commit()
                    self.expect_durable_receipt(b"tree", receipt, writable=True)
                    self.expect_line("goal close", b"goal closed")
                    if scope == "/work":
                        self.shell.command("rm /work/inbox/final.txt")
                        self.shell.command("rm /work/inbox/volatile.txt")
                        self.expect_line("rmdir /work/inbox", b"cannot remove directory")

            contents = journal.read_bytes()
            with self.boot_shell(journal, read_only=True) as boot:
                self.assertIn(b"generation=0x0000000000000002", receipt)
                self.assertIn(b"durable rename recovered " + receipt, boot.splitlines())
                self.expect_durable_receipt(b"tree", receipt, writable=False)
                self.expect_line("cat /work/inbox/final.txt", b"alpha")
                self.expect_line("cat /other/final.txt", b"beta")
                for path in ("/work/inbox/draft.txt", "/work/inbox/volatile.txt", "/other/draft.txt", "/extra"):
                    self.expect_line(f"ls {path}", b"cannot open path")
            self.assertEqual(journal.read_bytes(), contents)

    def test_durable_mixed_batch_recovers_previous_generation_after_write_failure(self):
        for journal_format, header in ((b"tree", b"CLVRNM04"), (b"tree-digest", b"CLVRNM05")):
            with self.subTest(journal_format=journal_format):
                self.assert_durable_mixed_batch_recovers(journal_format, header)

    def assert_durable_mixed_batch_recovers(self, journal_format, header):
        directory = "/work/inbox"
        edit = f"{directory}/edit.txt"
        draft = f"{directory}/draft.txt"
        final = f"{directory}/final.txt"

        def batch_digest():
            if journal_format != b"tree-digest":
                return None
            output = self.shell.command("goal diff --digest")
            match = re.search(rb"(?m)^file batch base=\d+ entries=2 sha256=([0-9a-f]{64})\r?$", output)
            self.assertIsNotNone(match, output)
            return match[1]

        def verify_previous():
            self.expect_line(f"cat {edit}", b"original bytes")
            self.expect_line(f"cat {draft}", b"retained draft")
            self.expect_line(f"cat {final}", b"cannot open path")

        def prepare_mixed_batch():
            goal = self.create_goal(f"--durable --publish-limit 2 --publish-under /work --preserve-file {draft}")
            self.expect_line(f'goal stage-write {edit} "replacement bytes"', b"replacement staged")
            self.expect_line(f"goal grant-file --stage-rename --destination final.txt {draft}", b"file granted")
            self.launch_agent("--stage-rename")
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            diff = self.shell.command("goal diff --via echo").splitlines()
            self.assertIn(f'replace {edit} with "replacement bytes"'.encode(), diff)
            self.assertIn(f"rename {draft} -> final.txt".encode(), diff)
            self.assertTrue(any(line.startswith(b"ready to commit") for line in diff), diff)
            verify_previous()
            return goal

        with TemporaryDirectory(prefix="clavenar-durable-mixed-") as temp:
            journal = Path(temp) / "tree.img"
            journal.write_bytes(header.ljust(9 * 512, b"\0"))
            with self.boot_shell(journal):
                self.expect_durable_receipt(journal_format, b"generation=none", writable=True)
                self.shell.command("mkdir /work")
                self.shell.command(f"mkdir {directory}")
                self.shell.command(f"write {directory}/edit.start original bytes")
                self.shell.command(f"write {directory}/draft.start retained draft")
                self.create_goal("--durable --publish-limit 2 --publish-under /work")
                for name in ("edit", "draft"):
                    self.expect_line(
                        f"goal grant-file --stage-rename --destination {name}.txt {directory}/{name}.start",
                        b"file granted",
                    )
                self.launch_agent("--stage-rename edit.txt --stage-rename draft.txt")
                self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                self.expect_line("goal diff --via echo", f"rename {directory}/draft.start -> draft.txt".encode())
                previous_digest = batch_digest()
                previous = self.expect_durable_commit()
                self.expect_durable_receipt(journal_format, previous, writable=True, digest=previous_digest)
            original = journal.read_bytes()

            config = journal.with_suffix(".blkdebug")
            config.write_text('[inject-error]\nevent = "write_aio"\nsector = "8"\nerrno = "5"\n')
            with self.boot_shell(f"blkdebug:{config}:{journal}"):
                prepare_mixed_batch()
                attempted_digest = batch_digest()
                if attempted_digest is not None:
                    self.assertNotEqual(attempted_digest, previous_digest)
                failed = self.shell.command("goal commit")
                self.assertIn(b"virtio block write failed", failed.splitlines())
                self.assertIn(b"durable commit outcome unknown", failed)
                pending = re.search(
                    rb"(?m)^durable commit (generation=0x0+2 checksum=0x[0-9a-f]{16})\r?$", failed,
                )
                self.assertIsNotNone(pending, failed)
                self.expect_durable_receipt(journal_format, previous, writable=False, digest=previous_digest)
                verify_previous()
            self.assertEqual(journal.read_bytes()[:5 * 512], original[:5 * 512])

            with self.boot_shell(journal) as boot:
                self.assertIn(b"durable rename recovered " + previous, boot.splitlines())
                self.expect_durable_receipt(journal_format, previous, writable=True, digest=previous_digest)
                goal = prepare_mixed_batch()
                self.assertEqual(batch_digest(), attempted_digest)
                if attempted_digest is not None:
                    self.expect_line("goal commit --digest bogus", b"expected a 64-digit SHA-256 digest")
                    self.expect_line(f"goal commit --digest {previous_digest.decode()}", b"\x1b[31mbatch digest mismatch\x1b[0m")
                    verify_previous()
                    self.expect_durable_receipt(journal_format, previous, writable=True, digest=previous_digest)
                    for row in self.expect_transaction_audit(goal, "publication-digest", 2):
                        self.assertIn(b" outcome=digest-mismatch ", row)
                        self.assertTrue(row.endswith(b" batch_sha256=" + attempted_digest), row)
                confirmed = self.expect_durable_commit(
                    b"file changes committed",
                    digest=attempted_digest.upper() if attempted_digest is not None else None,
                )
                self.assertEqual(confirmed, pending[1])
                self.expect_durable_receipt(journal_format, confirmed, writable=True, digest=attempted_digest)
                self.expect_line(f"cat {edit}", b"replacement bytes")
                self.expect_line(f"cat {final}", b"retained draft")
                self.expect_line(f"cat {draft}", b"cannot open path")

            with self.boot_shell(journal, read_only=True) as boot:
                self.assertIn(b"durable rename recovered " + confirmed, boot.splitlines())
                self.expect_durable_receipt(journal_format, confirmed, writable=False, digest=attempted_digest)
                self.expect_line(f"cat {edit}", b"replacement bytes")
                self.expect_line(f"cat {final}", b"retained draft")
                self.expect_line(f"cat {draft}", b"cannot open path")

    def test_durable_tree_recovers_after_final_sector_write_fails(self):
        with TemporaryDirectory(prefix="clavenar-durable-tree-write-error-") as directory:
            journal = Path(directory) / "tree.img"
            journal.write_bytes(b"CLVRNM04".ljust(9 * 512, b"\0"))
            with self.boot_shell(journal):
                self.shell.command("mkdir /work")
                self.shell.command("mkdir /work/inbox")
                self.shell.command("write /work/inbox/draft.txt keep")
                self.review_durable_rename("/work", "/work/inbox/draft.txt", "final.txt")
                previous = self.expect_durable_commit()
            original = journal.read_bytes()

            config = journal.with_suffix(".blkdebug")
            config.write_text('[inject-error]\nevent = "write_aio"\nsector = "8"\nerrno = "5"\n')
            with self.boot_shell(f"blkdebug:{config}:{journal}"):
                self.review_durable_rename("/work", "/work/inbox/final.txt", "next.txt")
                failed = self.shell.command("goal commit")
                self.assertIn(b"virtio block write failed", failed.splitlines())
                self.assertIn(b"durable commit outcome unknown", failed)
                pending = re.search(
                    rb"(?m)^durable commit (generation=0x0+2 checksum=0x[0-9a-f]{16})\r?$", failed,
                )
                self.assertIsNotNone(pending, failed)
                self.expect_durable_receipt(b"tree", previous, writable=False)
                self.expect_line("cat /work/inbox/final.txt", b"keep")
                self.expect_line("cat /work/inbox/next.txt", b"cannot open path")
            partial = journal.read_bytes()
            self.assertEqual(partial[:5 * 512], original[:5 * 512])
            self.assertEqual(unpack_from("<IIQ", partial, 5 * 512)[2], 2)
            self.assertEqual(partial[8 * 512:], original[8 * 512:])

            warning = b"durable rename journal ignored invalid slot sector=0x0000000000000005"
            with self.boot_shell(journal) as boot:
                self.assertIn(warning, boot.splitlines())
                self.assertIn(b"durable rename recovered " + previous, boot.splitlines())
                self.expect_line("cat /work/inbox/final.txt", b"keep")
                self.expect_line("cat /work/inbox/next.txt", b"cannot open path")
                self.review_durable_rename("/work", "/work/inbox/final.txt", "next.txt")
                confirmed = self.expect_durable_commit()
                self.assertEqual(confirmed, pending[1])

            with self.boot_shell(journal, read_only=True) as boot:
                self.assertNotIn(warning, boot.splitlines())
                self.assertIn(b"durable rename recovered " + confirmed, boot.splitlines())
                self.expect_durable_receipt(b"tree", confirmed, writable=False)
                self.expect_line("cat /work/inbox/final.txt", b"cannot open path")
                self.expect_line("cat /work/inbox/next.txt", b"keep")

    def test_durable_tree_recovers_previous_generation_after_invalid_directory(self):
        sector_bytes = 512
        slot_bytes = 4 * sector_bytes

        def slot(generation, directory_parent, file_parent, contents):
            payload = pack("<HBBB", 1, 1, directory_parent, 4) + b"work"
            payload += pack("<BHH", file_parent, 9, len(contents)) + b"final.txt" + contents
            body = (pack("<IIQ", 4, len(payload), generation) + payload).ljust(slot_bytes - 12, b"\0")
            body += pack("<Q", generation)
            return body + pack("<I", crc32(body))

        with TemporaryDirectory(prefix="clavenar-durable-tree-invalid-") as directory:
            journal = Path(directory) / "tree.img"
            previous = b"CLVRNM04".ljust(sector_bytes, b"\0") + slot(1, 0, 1, b"keep")
            for case, directory_parent, file_parent in (
                ("unused directory", 0, 0),
                ("missing parent", 0, 2),
                ("parent cycle", 1, 1),
            ):
                with self.subTest(case=case):
                    image = previous + slot(2, directory_parent, file_parent, b"replacement")
                    journal.write_bytes(image)
                    with self.boot_shell(journal, read_only=True) as boot:
                        self.assertRegex(boot, rb"durable rename recovered generation=0x0+1 checksum=0x[0-9a-f]+")
                        self.assertIn(
                            b"durable rename journal ignored invalid slot sector=0x0000000000000005",
                            boot.splitlines(),
                        )
                        self.expect_line("cat /work/final.txt", b"keep")
                        self.expect_line("cat /final.txt", b"cannot open path")
                    self.assertEqual(journal.read_bytes(), image)

    def test_durable_snapshot_preserves_committed_versions_across_goals(self):
        with TemporaryDirectory(prefix="clavenar-durable-snapshot-") as directory:
            journal = Path(directory) / "snapshot.img"
            journal.write_bytes(b"CLVRNM03".ljust(7 * 512, b"\0"))
            with self.boot_shell(journal) as boot:
                self.assertIn(b"durable rename journal ready", boot.splitlines())
                self.stage_durable_pair()
                self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
                self.expect_line("goal close", b"goal closed")
                self.shell.command("write /final-a.txt volatile")
                self.expect_line("cat /final-a.txt", b"volatile")
                self.shell.command("rm /final-b.txt")
                self.expect_line("cat /final-b.txt", b"cannot open path")

                for suffix, contents in (("c", "gamma"), ("d", "delta")):
                    source = f"/draft-{suffix}.txt"
                    destination = f"final-{suffix}.txt"
                    self.shell.command(f"write {source} {contents}")
                    self.create_goal(f"--durable --preserve-file {source}")
                    self.expect_line(f"goal grant-file --stage-rename {source}", b"file granted")
                    self.launch_agent(f"--stage-rename {destination}")
                    self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                    self.expect_line("goal diff --via echo", f"rename {source} -> {destination}".encode())
                    self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
                    self.expect_line("goal close", b"goal closed")

            contents = journal.read_bytes()
            with self.boot_shell(journal, read_only=True) as boot:
                self.assertRegex(boot, rb"durable rename recovered generation=0x0+3 checksum=0x[0-9a-f]+")
                for suffix, text in (("a", b"alpha"), ("b", b"beta"), ("c", b"gamma"), ("d", b"delta")):
                    self.expect_line(f"cat /final-{suffix}.txt", text)
            self.assertEqual(journal.read_bytes(), contents)

    def test_durable_snapshot_reserves_an_unlinked_saved_name(self):
        with TemporaryDirectory(prefix="clavenar-saved-name-") as directory:
            journal = Path(directory) / "snapshot.img"
            journal.write_bytes(b"CLVRNM03".ljust(7 * 512, b"\0"))
            with self.boot_shell(journal):
                self.stage_durable_pair()
                self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
            original = journal.read_bytes()

            with self.boot_shell(journal):
                self.shell.command("rm /final-a.txt")
                self.expect_line("cat /final-a.txt", b"cannot open path")
                self.shell.command("write /replacement.txt live")
                self.create_goal("--durable --preserve-file /replacement.txt")
                self.expect_line("goal stage-rename /replacement.txt final-a.txt", b"cannot stage rename")
                self.expect_line("goal audit --renames",
                                 b'name="final-a.txt" denied=destination-exists caller=shell')
                self.expect_line("goal diff", b"no staged changes")
                self.expect_line("goal stage-rename /replacement.txt new.txt", b"rename staged")
                self.expect_line("goal discard", b"rename discarded")
                self.expect_line("goal close", b"goal closed")
            self.assertEqual(journal.read_bytes(), original)
            with self.boot_shell(journal, read_only=True):
                self.expect_line("cat /final-a.txt", b"alpha")
                self.expect_line("cat /final-b.txt", b"beta")

    def test_durable_snapshot_recovers_after_third_sector_write_fails(self):
        sources = ("/draft-c.txt", "/draft-d.txt")
        targets = ("final-c.txt", "final-d.txt")
        texts = ("c" * 230, "d" * 230)

        def review_new_pair():
            for source, text in zip(sources, texts):
                self.shell.command(f"write {source} {text}")
            self.review_durable_pair(sources, targets)

        with TemporaryDirectory(prefix="clavenar-snapshot-write-error-") as directory:
            journal = Path(directory) / "snapshot.img"
            journal.write_bytes(b"CLVRNM03".ljust(7 * 512, b"\0"))
            with self.boot_shell(journal):
                self.stage_durable_pair()
                self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
            original = journal.read_bytes()

            config = journal.with_suffix(".blkdebug")
            config.write_text('[inject-error]\nevent = "write_aio"\nsector = "6"\nerrno = "5"\n')
            with self.boot_shell(f"blkdebug:{config}:{journal}"):
                review_new_pair()
                failed = self.shell.command("goal commit")
                self.assertIn(b"durable commit outcome unknown", failed)
                self.assertIn(b"virtio block write failed", failed.splitlines())
                self.assertRegex(failed, rb"durable commit generation=0x0+2 checksum=0x[0-9a-f]+")
                for source, target, text in zip(sources, targets, texts):
                    self.expect_line(f"cat {source}", text.encode())
                    self.expect_line(f"cat /{target}", b"cannot open path")
            partial = journal.read_bytes()
            self.assertEqual(partial[:4 * 512], original[:4 * 512])
            for sector in (4, 5):
                span = slice(sector * 512, (sector + 1) * 512)
                self.assertNotEqual(partial[span], original[span])
            self.assertEqual(partial[6 * 512:], original[6 * 512:])

            invalid_slot = b"durable rename journal ignored invalid slot sector="
            with self.boot_shell(journal) as boot:
                self.assertRegex(boot, rb"durable rename recovered generation=0x0+1 checksum=0x[0-9a-f]+")
                self.assertIn(invalid_slot + b"0x0000000000000004", boot.splitlines())
                self.expect_line("cat /final-a.txt", b"alpha")
                self.expect_line("cat /final-b.txt", b"beta")
                for target in targets:
                    self.expect_line(f"cat /{target}", b"cannot open path")
                review_new_pair()
                self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")

            with self.boot_shell(journal, read_only=True) as boot:
                self.assertRegex(boot, rb"durable rename recovered generation=0x0+2 checksum=0x[0-9a-f]+")
                self.assertNotIn(invalid_slot, boot)
                self.expect_line("cat /final-a.txt", b"alpha")
                self.expect_line("cat /final-b.txt", b"beta")
                for target, text in zip(targets, texts):
                    self.expect_line(f"cat /{target}", text.encode())

    def test_durable_snapshot_recovers_read_only_after_slot_read_error(self):
        with TemporaryDirectory(prefix="clavenar-snapshot-read-error-") as directory:
            journal = Path(directory) / "snapshot.img"
            journal.write_bytes(b"CLVRNM03".ljust(7 * 512, b"\0"))
            with self.boot_shell(journal):
                self.stage_durable_pair()
                self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
                self.expect_line("goal close", b"goal closed")
                self.review_durable_pair(("/final-a.txt", "/final-b.txt"), ("next-a.txt", "next-b.txt"))
                self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
            original = journal.read_bytes()

            config = journal.with_suffix(".blkdebug")
            for unreadable, generation, visible, missing in ((4, 1, "final", "next"), (1, 2, "next", "final")):
                with self.subTest(unreadable_sector=unreadable):
                    config.write_text(f'[inject-error]\nevent = "read_aio"\nsector = "{unreadable}"\nerrno = "5"\n')
                    with self.boot_shell(f"blkdebug:{config}:{journal}") as boot:
                        record = re.search(
                            rb"(?m)^durable rename recovered (generation=0x0+%d checksum=0x[0-9a-f]{16})\r?$"
                            % generation, boot,
                        )
                        self.assertIsNotNone(record, boot)
                        self.assertIn(b"durable rename journal degraded after read error", boot.splitlines())
                        self.assertNotIn(b"durable rename journal ignored invalid slot", boot)
                        self.assertIn(b"durable rename journal writes unavailable", boot.splitlines())
                        self.expect_line("goal status --durable", b"journal_state=read-error")
                        self.expect_durable_receipt(b"snapshot", record[1], writable=False)
                        self.expect_line(f"cat /{visible}-a.txt", b"alpha")
                        self.expect_line(f"cat /{visible}-b.txt", b"beta")
                        self.expect_line(f"cat /{missing}-a.txt", b"cannot open path")
                        self.expect_line("goal create --durable --rename-limit 2", b"cannot create durable goal")
                    self.assertEqual(journal.read_bytes(), original)

            with self.boot_shell(journal) as boot:
                self.assertIn(b"durable rename journal ready", boot.splitlines())
                self.expect_line("cat /next-a.txt", b"alpha")
                self.expect_line("cat /next-b.txt", b"beta")

    def test_durable_commit_waits_for_disk_and_recovers(self):
        with TemporaryDirectory(prefix="clavenar-durable-commit-") as directory:
            journal = Path(directory) / "journal.img"
            journal.write_bytes(b"CLVRNM02".ljust(5 * 512, b"\0"))
            trace = journal.with_suffix(".log")
            with self.boot_journal_with_network(journal, trace) as (peer, qmp, boot):
                self.assertIn(b"durable rename journal ready", boot.splitlines())
                check_ethernet_echo(peer)
                created_at = self.stage_durable_pair(timeout_ms=350)
                self.start_slow_durable_commit(qmp)
                self.expect_journal_wait_idle(trace)
                check_ethernet_echo(peer)
                self.assertEqual(self.journal_stats(qmp)["wr_operations"], 1)
                self.assertEqual(self.journal_stats(qmp)["flush_operations"], 0)
                # Let the goal deadline pass while the approved commit owns the batch.
                sleep(max(0, created_at + 0.37 - monotonic()))
                self.assertEqual(self.journal_stats(qmp)["wr_operations"], 1)
                self.set_journal_write_rate(qmp, 0)
                result = self.shell.read_prompt("durable commit")
                self.assertIn(b"rename committed", result)
                receipt = re.search(rb"durable commit (generation=0x[0-9a-f]+ checksum=0x[0-9a-f]+)", result)
                self.assertIsNotNone(receipt, result)
                self.assertEqual(self.journal_stats(qmp)["wr_operations"], 2)
                self.assertEqual(self.journal_stats(qmp)["flush_operations"], 1)
                self.expect_line("cat /final-a.txt", b"alpha")
                self.expect_line("cat /final-b.txt", b"beta")
                self.expect_line("cat /draft-a.txt", b"cannot open path")
                self.expect_line("cat /draft-b.txt", b"cannot open path")
                self.assertIn(b"deadline=expired", self.shell.command("goal status"))

            with self.boot_shell(journal, read_only=True) as boot:
                self.assertIn(b"durable rename recovered " + receipt[1], boot.splitlines())
                self.expect_line("cat /final-a.txt", b"alpha")
                self.expect_line("cat /final-b.txt", b"beta")

    def test_durable_commit_timeout_keeps_original_names(self):
        with TemporaryDirectory(prefix="clavenar-durable-timeout-") as directory:
            journal = Path(directory) / "journal.img"
            journal.write_bytes(b"CLVRNM02".ljust(5 * 512, b"\0"))
            with self.boot_journal_with_network(journal, journal.with_suffix(".log")) as (peer, qmp, boot):
                self.assertIn(b"durable rename journal ready", boot.splitlines())
                self.stage_durable_pair()
                start = monotonic()
                self.start_slow_durable_commit(qmp, bytes_per_second=128)
                check_ethernet_echo(peer)
                output = self.shell.read_prompt("durable commit storage timeout")
                self.assertGreaterEqual(monotonic() - start, 1.8)
                self.assertIn(b"durable commit outcome unknown", output)
                self.assertRegex(output, rb"durable commit generation=0x0+1 checksum=0x[0-9a-f]+")
                self.expect_line("goal status --durable",
                                 b"durable_format=pair journal_writes=unavailable generation=none")
                attempt = re.search(rb"durable commit generation=(0x[0-9a-f]{16}) checksum=(0x[0-9a-f]{16})", output)
                self.assertIsNotNone(attempt, output)
                self.expect_line("goal status --durable",
                                 b"journal_state=outcome-unknown attempted_generation=%s attempted_checksum=%s"
                                 % (attempt[1], attempt[2]))
                self.expect_line("goal status --durable", b"attempt_failure=append-timeout")
                self.expect_line("cat /draft-a.txt", b"alpha")
                self.expect_line("cat /draft-b.txt", b"beta")
                self.expect_line("cat /final-a.txt", b"cannot open path")
                self.expect_line("cat /final-b.txt", b"cannot open path")
                audit = self.shell.command("goal audit --publication")
                self.assertEqual(audit.count(b"storage-outcome-unknown"), 2, audit)
                self.expect_line("goal close", b"goal closed")
                self.expect_line("goal create --durable --rename-limit 2", b"cannot create durable goal")

    def test_durable_commit_crash_between_sectors(self):
        with TemporaryDirectory(prefix="clavenar-durable-crash-") as directory:
            journal = Path(directory) / "journal.img"
            journal.write_bytes(b"CLVRNM02".ljust(5 * 512, b"\0"))
            with self.boot_shell(journal):
                self.stage_durable_pair()
                committed = self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
                receipt = re.search(rb"durable commit (generation=0x0+1 checksum=0x[0-9a-f]+)", committed)
                self.assertIsNotNone(receipt, committed)
            original = journal.read_bytes()

            sources = ("/final-a.txt", "/final-b.txt")
            targets = ("next-a.txt", "next-b.txt")
            trace = journal.with_suffix(".log")
            with self.boot_journal_with_network(journal, trace) as (_, qmp, boot):
                self.assertIn(b"durable rename recovered " + receipt[1], boot.splitlines())
                self.review_durable_pair(sources, targets)
                self.start_slow_durable_commit(qmp)
                deadline = monotonic() + 1
                while trace.read_bytes().count(b"virtio_blk_handle_write") < 2:
                    self.assertLess(monotonic(), deadline, "Missing second write submission")
                    sleep(0.001)
                stats = self.journal_stats(qmp)
                self.assertEqual((stats["wr_operations"], stats["flush_operations"]), (1, 0), stats)
                self.assertEqual(self.shell.stop_abruptly(), -SIGKILL)

            partial = journal.read_bytes()
            self.assertEqual(partial[:3 * 512], original[:3 * 512])
            self.assertNotEqual(partial[3 * 512:4 * 512], original[3 * 512:4 * 512])
            self.assertEqual(partial[4 * 512:], original[4 * 512:])
            with self.boot_shell(journal) as boot:
                self.assertIn(b"durable rename recovered " + receipt[1], boot.splitlines())
                self.expect_line("cat /final-a.txt", b"alpha")
                self.expect_line("cat /final-b.txt", b"beta")
                self.expect_line("cat /next-a.txt", b"cannot open path")
                self.expect_line("cat /next-b.txt", b"cannot open path")
                self.expect_line("goal status --durable",
                                 b"journal_state=writable invalid_slot_sector=0x0000000000000003")
                self.review_durable_pair(sources, targets)
                committed = self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
                retry = re.search(rb"durable commit (generation=0x0+2 checksum=0x[0-9a-f]+)", committed)
                self.assertIsNotNone(retry, committed)
                report = self.expect_line("goal status --durable", b"journal_state=writable")
                self.assertNotIn(b"invalid_slot_sector=", report)

            with self.boot_shell(journal, read_only=True) as boot:
                self.assertIn(b"durable rename recovered " + retry[1], boot.splitlines())
                self.expect_line("cat /next-a.txt", b"alpha")
                self.expect_line("cat /next-b.txt", b"beta")

    def test_durable_commit_crash_before_flush(self):
        with TemporaryDirectory(prefix="clavenar-durable-crash-flush-") as directory:
            journal = Path(directory) / "journal.img"
            journal.write_bytes(b"CLVRNM02".ljust(5 * 512, b"\0"))
            with self.boot_shell(journal):
                self.stage_durable_pair()
                self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
            original = journal.read_bytes()

            with self.boot_journal_with_network(journal, journal.with_suffix(".log"), blkdebug=True) as (_, qmp, boot):
                self.assertRegex(boot, rb"durable rename recovered generation=0x0+1 checksum=0x[0-9a-f]+")
                self.review_durable_pair(("/final-a.txt", "/final-b.txt"), ("next-a.txt", "next-b.txt"))

                command = 'qemu-io journal "break flush_to_disk commit-flush"'
                result = qmp("human-monitor-command", **{"command-line": command})
                self.assertEqual(result.strip(), "")
                self.shell.send(b"goal commit\n")
                output = self.shell.read_until(
                    b"blkdebug: Suspended request 'commit-flush'\n", "durable commit flush breakpoint",
                )
                self.assertNotIn(b"rename committed", output)
                stats = self.journal_stats(qmp)
                self.assertEqual((stats["wr_operations"], stats["flush_operations"]), (2, 0), stats)
                self.assertEqual(self.shell.stop_abruptly(), -SIGKILL)

            image = journal.read_bytes()
            self.assertEqual(image[:3 * 512], original[:3 * 512])
            record, checksum = image[3 * 512:-4], image[-4:]
            generation, = unpack_from("<Q", record, 8)
            self.assertEqual(generation, 2)
            expected_crc, = unpack("<I", checksum)
            self.assertEqual(crc32(record), expected_crc)

            with self.boot_shell(journal, read_only=True) as boot:
                recovery = f"durable rename recovered generation={generation:#018x} checksum={expected_crc:#018x}"
                self.assertIn(recovery.encode("ascii"), boot.splitlines())
                self.expect_line("cat /next-a.txt", b"alpha")
                self.expect_line("cat /next-b.txt", b"beta")
                self.expect_line("cat /final-a.txt", b"cannot open path")
                self.expect_line("cat /final-b.txt", b"cannot open path")
            self.assertEqual(journal.read_bytes(), image)

    def test_durable_commit_rejects_inconsistent_slot_history(self):
        with TemporaryDirectory(prefix="clavenar-durable-history-") as directory:
            journal = Path(directory) / "journal.img"
            journal.write_bytes(b"CLVRNM02".ljust(5 * 512, b"\0"))
            with self.boot_shell(journal):
                self.stage_durable_pair()
                self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
                first = journal.read_bytes()
                sources = ("/final-a.txt", "/final-b.txt")
                for label in ("second", "third", "fourth"):
                    self.expect_line("goal close", b"goal closed")
                    targets = (f"{label}-a.txt", f"{label}-b.txt")
                    self.review_durable_pair(sources, targets)
                    self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
                    sources = tuple(f"/{name}" for name in targets)

            completed = journal.read_bytes()
            header = completed[:512]
            odd, even = completed[512:3 * 512], completed[3 * 512:]
            for label, image in (
                ("swapped", header + even + odd),
                ("gap", first[:3 * 512] + even),
            ):
                with self.subTest(label=label):
                    inconsistent = journal.with_name(f"{label}.img")
                    inconsistent.write_bytes(image)
                    with self.boot_shell(inconsistent) as boot:
                        self.assertIn(b"durable rename journal invalid slots", boot.splitlines())
                        self.expect_line("cat /fourth-a.txt", b"cannot open path")
                        self.expect_line("cat /fourth-b.txt", b"cannot open path")
                        self.expect_line("goal create --durable --rename-limit 2", b"cannot create durable goal")
                    self.assertEqual(inconsistent.read_bytes(), image)

    def test_guest_only_rename_publication(self):
        with TemporaryDirectory(prefix="clavenar-rename-") as directory:
            journal = Path(directory) / "rename.img"
            initial = b"CLVRNM01".ljust(1024 * 1024, b"\0")
            journal.write_bytes(initial)

            with self.boot_shell(journal) as boot:
                self.assertIn(b"durable rename journal ready", boot.splitlines())
                self.assert_guest_only_rename_denied()
                self.assert_protected_rename_denied()
            self.assertEqual(journal.read_bytes(), initial, "A denied rename modified the journal")

            with self.boot_shell(journal) as boot:
                self.assertIn(b"durable rename journal ready", boot.splitlines())
                self.expect_line(f"cat --show-protected {PROTECTED_PATH}", b"cannot open path")
                self.expect_line("cat /published.txt", b"cannot open path")
                receipt = self.commit_durable_rename()
            with self.boot_shell(journal, read_only=True) as boot:
                self.assertIn(b"durable rename recovered " + receipt, boot.splitlines())
                self.expect_line("cat /final.txt", b"keep")
                self.expect_line("cat /draft.txt", b"cannot open path")

    def test_rename_grant_is_bound_to_destination(self):
        with self.boot_shell():
            self.shell.command("mkdir /work")
            self.shell.command("write /work/source.txt keep")
            options = "--children 1 --rename-under /work --require-rename-review echo"
            grant = 'goal grant-file --stage-rename --destination "final report.txt" /work/source.txt'
            goal = self.create_goal(options)
            self.expect_line(
                "goal grant-file --stage-rename --destination ../elsewhere /work/source.txt",
                b"cannot grant file",
            )
            self.expect_line(grant, b"file granted")
            child = self.launch_agent("--stage-rename other.txt")
            self.expect_line("wait hello", b"hello exited 0x0000000000000001")
            self.expect_line("goal diff", b"no staged changes")
            self.expect_line("cat /work/source.txt", b"keep")
            self.expect_line("cat /work/other.txt", b"cannot open path")
            audit = self.expect_transaction_audit(goal, "renames", 1)
            self.assertEqual(audit, [
                b'name="other.txt" denied=destination-not-granted caller=agent caller_child=' + child,
            ])
            self.expect_line("goal close", b"goal closed")

            self.create_goal(options)
            self.expect_line(grant, b"file granted")
            self.launch_agent('--stage-rename "final report.txt"')
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.expect_line("goal diff --via echo", b"rename /work/source.txt -> final report.txt")
            self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
            self.expect_line("cat /work/final report.txt", b"keep")

    def test_agent_can_stage_the_granted_rename_destination(self):
        with self.boot_shell():
            self.shell.command("write /source.txt keep")
            for options, denial in (("", b"no-rename-grant"), ("--stage-rename ", b"destination-required")):
                goal = self.create_goal("")
                self.expect_line(f"goal grant-file {options}/source.txt", b"file granted")
                child = self.launch_agent("--stage-rename")
                self.expect_line("wait hello", b"hello exited 0x0000000000000001")
                self.expect_line("goal diff", b"no staged changes")
                audit = self.expect_transaction_audit(goal, "renames", 1)
                self.assertEqual(audit, [
                    b"name=<unavailable> denied=" + denial + b" caller=agent caller_child=" + child,
                ])
                self.expect_line("goal close", b"goal closed")

            goal = self.create_goal("--require-rename-review echo --preserve-file /source.txt")
            self.expect_line("goal grant-file --stage-rename --destination final.txt /source.txt", b"file granted")
            child = self.launch_agent("--stage-rename")
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            audit = self.expect_transaction_audit(goal, "renames", 1)
            self.assertEqual(audit, [b'name="final.txt" staged caller=agent caller_child=' + child])
            self.expect_line("cat /source.txt", b"keep")
            self.expect_line("cat /final.txt", b"cannot open path")
            self.expect_line("goal diff --via echo", b"rename /source.txt -> final.txt")
            self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
            self.expect_line("cat /final.txt", b"keep")

    def test_file_grant_can_bind_a_rename_and_an_exact_helper(self):
        source = "/work/source.txt"
        grant = (
            "goal grant-file --stage-rename --destination final.txt "
            f"--delegate-to grep --argument Hello {source}"
        )
        with self.boot_shell():
            self.shell.command("mkdir /work")
            self.shell.command(f"write {source} Hello local")

            self.create_goal("--children 2 --read-bytes 13 --reply-bytes 36")
            self.expect_line(grant, b"file granted")
            self.launch_agent("--delegate --with-file --reply-bytes 18 grep -F Goodbye")
            self.expect_line("wait hello", b"hello exited 0x0000000000000001")
            self.expect_line("recv hello", b"cannot delegate child")
            self.assertIn(b"denied=argument-not-allowed", self.shell.command("goal audit"))
            self.expect_line("goal budget", b"read_bytes=0 read_limit_bytes=13 read_remaining_bytes=13")
            self.expect_line("goal close", b"goal closed")

            self.create_goal("--children 2 --allow-tool text.search@1 --read-bytes 13 --reply-bytes 1042")
            self.expect_line(grant, b"file granted")
            self.launch_agent("--mock find-greeting@4")
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.expect_line("recv hello", b"Hello local")
            self.expect_line("goal budget", b"read_bytes=13 read_limit_bytes=13 read_remaining_bytes=0")
            self.expect_line("goal close", b"goal closed")

            self.create_goal("--rename-under /work --require-rename-review echo --preserve-file /work/source.txt")
            self.expect_line(grant, b"file granted")
            self.launch_agent("--stage-rename")
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.expect_line("goal diff --via echo", b"rename /work/source.txt -> final.txt")
            self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
            self.expect_line("cat /work/final.txt", b"Hello local")

    def test_pinned_organizer_stages_only_a_matching_granted_file(self):
        definition = ROOT / "userspace/hello/definitions/organize-file-v1.toml"
        pin = b"definition=organize-file@1 sha256=" + sha256(definition.read_bytes()).hexdigest().encode()
        with self.boot_shell():
            self.shell.command("mkdir /work")
            for case, contents in (("skip", "ordinary note"), ("budget", "Hello from work"),
                                   ("stage", "Hello from work")):
                with self.subTest(case=case):
                    self.shell.command(f"write /work/source.txt {contents}")
                    size = len(contents) + 2
                    limit = size - 1 if case == "budget" else size
                    spent = 0 if case == "budget" else size
                    self.create_goal(
                        f"--read-bytes {limit} --read-under /work --rename-under /work "
                        "--preserve-file /work/source.txt --require-rename-review echo"
                    )
                    self.expect_line("goal grant-file --stage-rename --destination final.txt /work/source.txt",
                                     b"file granted")
                    self.expect_line("agent run hello --mock organize-file@255", b"cannot start agent")
                    child = self.launch_agent("--mock organize-file@1")
                    self.expect_line("agent status", pin)
                    status = 1 if case == "budget" else 0
                    self.expect_line("wait hello", f"hello exited 0x{status:016x}".encode())
                    self.expect_line("goal budget",
                                     f"read_bytes={spent} read_limit_bytes={limit} read_remaining_bytes={limit - spent}".encode())
                    self.expect_line("cat /work/source.txt", contents.encode())
                    self.expect_line("cat /work/final.txt", b"cannot open path")
                    if case == "stage":
                        self.expect_line("goal audit --renames", b'name="final.txt" staged caller=agent caller_child=' + child)
                        self.expect_line("goal commit", b"supervisor review required (use goal diff --via echo)")
                        self.expect_line("goal diff --via echo", b"rename /work/source.txt -> final.txt")
                        self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
                        self.expect_line("cat /work/final.txt", contents.encode())
                    else:
                        self.expect_line("goal diff", b"no staged changes")
                    self.expect_line("goal close", b"goal closed")

    def test_pinned_organizer_stages_after_a_local_mcp_match(self):
        definition = ROOT / "userspace/hello/definitions/organize-file-v3.toml"
        pin = b"definition=organize-file@3 sha256=" + sha256(definition.read_bytes()).hexdigest().encode()
        with self.boot_shell():
            self.shell.command("mkdir /work")
            for case, contents, argument, status in (
                ("argument", "Hello from work", "Bye", 1),
                ("budget", "Hello from work", "Hello", 2),
                ("no-match", "ordinary note", "Hello", 0),
                ("match", "Hello from work", "Hello", 0),
            ):
                with self.subTest(case=case):
                    source = "/work/source.txt"
                    self.shell.command(f"write {source} {contents}")
                    size = len(contents) + 2
                    limit = size - 1 if case == "budget" else size
                    spent = 0 if case in ("argument", "budget") else size
                    self.create_goal(
                        "--children 2 --allow-tool text.search@1 --reply-bytes 1042 "
                        f"--read-under /work --read-bytes {limit} --rename-under /work "
                        f"--preserve-file {source} --require-rename-review echo"
                    )
                    self.expect_line(
                        "goal grant-file --stage-rename --destination final.txt "
                        f"--delegate-to grep --argument {argument} {source}",
                        b"file granted",
                    )
                    child = self.launch_agent("--mock organize-file@3")
                    self.expect_line("agent status", pin)
                    self.expect_line("wait hello", f"hello exited 0x{status:016x}".encode())
                    audit = self.shell.command("goal audit")
                    self.assertIn(b"tool=text.search@1", audit)
                    self.assertIn(b"caller_child=" + child, audit)
                    if case == "argument":
                        self.assertIn(b"denied=argument-not-allowed", audit)
                        self.expect_line("recv hello", b"cannot delegate child")
                    elif case == "budget":
                        self.expect_line("recv hello", b"cannot read requested file")
                    elif case == "no-match":
                        self.expect_line("goal status", b"Completed child=" + child + b" exit=0x0000000000000000")
                    self.expect_line(
                        "goal budget",
                        f"read_bytes={spent} read_limit_bytes={limit} read_remaining_bytes={limit - spent}".encode(),
                    )
                    self.expect_line(f"cat {source}", contents.encode())
                    self.expect_line("cat /work/final.txt", b"cannot open path")
                    if case == "match":
                        self.expect_line("goal audit --renames", b'name="final.txt" staged caller=agent caller_child=' + child)
                        self.expect_line("goal diff --via echo", b"rename /work/source.txt -> final.txt")
                        self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
                        self.expect_line("cat /work/final.txt", contents.encode())
                    else:
                        self.expect_line("goal diff", b"no staged changes")
                    self.expect_line("goal close", b"goal closed")

    def test_rename_review_requires_literal_in_every_staged_file(self):
        literal = "approved change"
        prefix = "/work"
        first = f"{prefix}/draft-a.txt"
        second = f"{prefix}/draft-b.txt"
        with self.boot_shell():
            self.shell.command(f"mkdir {prefix}")
            for invalid in ('""', "x" * 65):
                output = self.shell.command(f"goal create --require-text {invalid}")
                self.assertIn(b"usage: goal create [options]", output)
            self.shell.command(f"write {first} an {literal}")
            for matched in (False, True):
                with self.subTest(matched=matched):
                    ending = f"another {literal}" if matched else "ordinary note"
                    self.shell.command(f"write {second} {ending}")
                    goal = self.create_goal(
                        f"--rename-limit 2 --rename-under {prefix} --require-text '{literal}' "
                        "--require-rename-review echo"
                    )
                    for source in (first, second):
                        self.expect_line(f"goal grant-file --stage-rename {source}", b"file granted")
                    self.launch_agent("--stage-rename final-a.txt --stage-rename final-b.txt")
                    self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                    self.expect_transaction_audit(goal, "renames", 2)
                    self.expect_line(f"cat {first}", f"an {literal}".encode())
                    self.expect_line(f"cat {second}", ending.encode())
                    if matched:
                        self.expect_line("goal diff --via echo", b"rename /work/draft-b.txt -> final-b.txt")
                        self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
                        self.expect_line(f"cat {prefix}/final-a.txt", f"an {literal}".encode())
                        self.expect_line(f"cat {prefix}/final-b.txt", ending.encode())
                    else:
                        self.expect_line("goal diff --via echo", b"postcondition failed")
                        self.expect_line("goal commit", b"supervisor review required (use goal diff --via echo)")
                        self.expect_line(f"cat {prefix}/final-a.txt", b"cannot open path")
                        self.expect_line(f"cat {prefix}/final-b.txt", b"cannot open path")
                        self.expect_line("goal discard", b"rename discarded")
                    self.expect_line("goal close", b"goal closed")

    def test_reviewed_file_replacement_stays_private_until_commit(self):
        path = "/work/source.txt"
        with self.boot_shell():
            self.shell.command("mkdir /work")
            self.shell.command("write /outside.txt untouched")
            self.shell.command(f"write {path} original")
            self.create_goal("--egress guest-only")
            self.expect_line(f'goal stage-write {path} "approved edit"', b"cannot stage replacement")
            self.expect_line("goal diff", b"no staged changes")
            self.expect_line("goal close", b"goal closed")
            for case, contents in (
                ("discard", "approved edit"), ("required-text", "ordinary edit"),
                ("preserve", "approved edit"), ("conflict", "approved edit"),
                ("publish", "approved edit"), ("empty", ""),
            ):
                with self.subTest(case=case):
                    self.shell.command(f"write {path} original")
                    contract = " --require-text approved" if case != "empty" else ""
                    if case == "preserve":
                        contract += f" --preserve-file {path}"
                    goal = self.create_goal(f"--publish-under /work --require-rename-review echo{contract}")
                    self.expect_line('goal stage-write /outside.txt "approved edit"', b"cannot stage replacement")
                    self.expect_line(f'goal stage-write {path} "{contents}"', b"replacement staged")
                    self.expect_line(f"cat {path}", b"original")
                    self.expect_line("cat /outside.txt", b"untouched")
                    self.expect_line('goal stage-write /work/source.txt "different edit"', b"cannot stage replacement")
                    self.assertIn(b"goal monitor=0x", self.shell.command("goal observe --on-publication echo"))
                    self.assertIn(b"goal child=0x", self.shell.command("goal run echo"))
                    self.expect_line("wait echo", b"echo exited 0x0000000000000000")
                    self.expect_line("goal commit", b"supervisor review required (use goal diff --via echo)")
                    diff = self.shell.command("goal diff --via echo")
                    self.assertIn(f'replace {path} with "{contents}"'.encode(), diff.splitlines())
                    self.expect_line(f"cat {path}", b"original")
                    if case in ("required-text", "preserve"):
                        self.assertIn(b"postcondition failed", diff.splitlines())
                        self.expect_line("goal commit", b"supervisor review required (use goal diff --via echo)")
                    else:
                        self.assertIn(b"ready to commit", diff)
                    if case == "conflict":
                        self.shell.command(f"write {path} changed after review")
                        self.expect_line("goal commit", b"\x1b[31mcommit conflict\x1b[0m")
                        self.expect_line(f"cat {path}", b"changed after review")
                    if case in ("publish", "empty"):
                        self.expect_line("goal commit", b"\x1b[32mreplacement committed\x1b[0m")
                        output = self.shell.command(f"cat {path}").splitlines()
                        self.assertNotIn(b"original", output)
                        if contents:
                            self.assertIn(contents.encode(), output)
                        outcome = b"published"
                    else:
                        self.expect_line("goal discard", b"replacement discarded")
                        expected = b"changed after review" if case == "conflict" else b"original"
                        self.expect_line(f"cat {path}", expected)
                        outcome = b"discarded"
                    monitor = self.shell.command("goal observe --collect")
                    self.assertIn(b"outcome=" + outcome + b" renames=0 replacements=1", monitor)
                    audit = self.expect_transaction_audit(goal, "publication", 2 if case == "conflict" else 1)
                    row = f'source="{path}" replacement_bytes={len(contents)}'.encode()
                    self.assertIn(row, audit[-1])
                    self.assertIn(b"outcome=" + outcome, audit[-1])
                    self.expect_line("goal close", b"goal closed")

    def test_agent_replacement_uses_live_exact_grant_and_review(self):
        path = "/work/source.txt"
        with self.boot_shell():
            self.shell.command("mkdir /work")
            self.shell.command("write /outside.txt outside")
            self.shell.command(f"write {path} original")
            self.create_goal("--egress guest-only")
            self.expect_line(f'goal grant-file --stage-write "proposed text" {path}', b"cannot grant file")
            self.expect_line("goal close", b"goal closed")
            for case in ("read", "rename", "outside", "revoked-before", "revoked-after", "cancel", "publish", "empty"):
                with self.subTest(case=case):
                    self.shell.command(f"write {path} original")
                    goal = self.create_goal("--publish-under /work --require-rename-review echo")
                    contents = "" if case == "empty" else "proposed text"
                    if case == "read":
                        grant = f"goal grant-file {path}"
                    elif case == "rename":
                        grant = f"goal grant-file --stage-rename --destination moved.txt {path}"
                    else:
                        source = "/outside.txt" if case == "outside" else path
                        grant = f'goal grant-file --stage-write "{contents}" {source}'
                    self.expect_line(grant, b"file granted")
                    options = "--suspended hello --stage-write" if case == "revoked-before" else "hello --stage-write"
                    launched = self.shell.command(f"agent run {options}")
                    self.agent_child_handle(launched)
                    if case == "revoked-before":
                        self.expect_line("goal revoke-file", b"file revoked")
                        self.expect_line("agent resume", b"agent resumed")
                    admitted = case in ("revoked-after", "cancel", "publish", "empty")
                    status = 0 if admitted else 1
                    self.expect_line("wait hello", f"hello exited 0x{status:016x}".encode())
                    self.expect_line(f"cat {path}", b"original")
                    self.expect_line("cat /outside.txt", b"outside")
                    if not admitted:
                        self.expect_line("goal diff", b"no staged changes")
                    else:
                        self.expect_line("goal diff --via echo", f'replace {path} with "{contents}"'.encode())
                        if case in ("revoked-after", "cancel"):
                            command = "goal revoke-file" if case == "revoked-after" else "goal cancel"
                            self.expect_line(command, b"staged replacement discarded")
                            self.expect_line("goal diff", b"no staged changes")
                            self.expect_line("goal commit", b"supervisor review required (use goal diff --via echo)")
                            self.expect_line(f"cat {path}", b"original")
                            row, = self.expect_transaction_audit(goal, "publication", 1)
                            reason = b"revoke" if case == "revoked-after" else b"cancel"
                            self.assertIn(b"outcome=discarded-by-" + reason, row)
                        else:
                            self.expect_line("goal commit", b"\x1b[32mreplacement committed\x1b[0m")
                            result = self.shell.command(f"cat {path}").splitlines()
                            self.assertNotIn(b"original", result)
                            if contents:
                                self.assertIn(contents.encode(), result)
                    self.expect_line("goal close", b"goal closed")

    def test_agent_replacement_proposal_respects_granted_limit_and_revision(self):
        path = "/work/source.txt"
        with self.boot_shell():
            self.shell.command("mkdir /work")
            self.shell.command(f"write {path} original")
            self.create_goal("--egress guest-only")
            self.expect_line(f"goal grant-file --stage-write-limit 1 {path}", b"cannot grant file")
            self.expect_line(f"goal stage-write {path} private", b"cannot stage replacement")
            self.expect_line(
                "goal audit --replacements",
                b"replacement_bytes=<unavailable> denied=guest-only caller=shell",
            )
            self.expect_line("goal close", b"goal closed")
            for case in ("oversize", "stale", "exact", "read", "no-proposal", "revoke", "empty", "publish"):
                with self.subTest(case=case):
                    self.shell.command(f"write {path} original")
                    self.create_goal("--publish-under /work --require-rename-review echo")
                    self.expect_line(f"goal grant-file --stage-write-limit 257 {path}", b"cannot grant file")
                    proposed = "" if case == "empty" else "new text"
                    if case == "exact":
                        grant = f'goal grant-file --stage-write "fixed" {path}'
                    elif case == "read":
                        grant = f"goal grant-file {path}"
                    else:
                        maximum = len(proposed) - (case == "oversize")
                        grant = f"goal grant-file --stage-write-limit {maximum} {path}"
                    self.expect_line(grant, b"file granted")
                    if case == "stale":
                        self.shell.command("write /work/unrelated.txt newer")
                    argument = "" if case == "no-proposal" else f' "{proposed}"'
                    child = self.launch_agent(f"--stage-write{argument}")
                    admitted = case in ("revoke", "empty", "publish")
                    self.expect_line("wait hello", f"hello exited 0x{int(not admitted):016x}".encode())
                    decision = {
                        "oversize": b"denied=replacement-too-large",
                        "stale": b"denied=base-changed",
                        "exact": b"denied=no-replacement-grant",
                        "read": b"denied=no-replacement-grant",
                        "no-proposal": b"denied=no-replacement-grant",
                    }.get(case, b"staged")
                    size = b"<unavailable>" if case == "no-proposal" else str(len(proposed)).encode()
                    row = b"replacement_bytes=%s %s caller=agent caller_child=%s" % (size, decision, child)
                    audit = self.expect_line("goal audit --replacements", row)
                    if proposed:
                        self.assertNotIn(proposed.encode(), audit)
                    self.expect_line(f"cat {path}", b"original")
                    if admitted:
                        row = f'replace {path} with "{proposed}"'.encode()
                        self.expect_line("goal diff --via echo", row)
                        if case == "revoke":
                            self.expect_line("goal revoke-file", b"staged replacement discarded")
                            self.expect_line("goal diff", b"no staged changes")
                            self.expect_line(f"cat {path}", b"original")
                        else:
                            self.expect_line("goal commit", b"\x1b[32mreplacement committed\x1b[0m")
                            contents = self.shell.command(f"cat {path}").splitlines()
                            self.assertNotIn(b"original", contents)
                            if proposed:
                                self.assertIn(proposed.encode(), contents)
                    else:
                        self.expect_line("goal diff", b"no staged changes")
                    self.expect_line("goal close", b"goal closed")

    def test_replacement_audit_survives_close_with_bounded_history(self):
        with self.boot_shell():
            self.shell.command("mkdir /work")
            self.shell.command("write /work/source.txt original")
            self.shell.command("write /outside.txt sentinel")
            goal = self.create_goal("--publish-under /work")
            for size in range(5):
                literal = "P" * size
                self.expect_line(f'goal stage-write /outside.txt "{literal}"', b"cannot stage replacement")
            self.expect_line('goal stage-write /work/source.txt "new"', b"replacement staged")
            header = b"goal=%s entries=4 overwritten=2" % goal
            opened = self.expect_line("goal audit --replacements", header)
            self.expect_line("goal close", b"goal closed")
            closed = self.expect_line("goal audit --last-closed --replacements", header)
            rows = [
                b"replacement_bytes=%d denied=outside-rename-scope caller=shell" % size
                for size in range(2, 5)
            ] + [b"replacement_bytes=3 staged caller=shell"]
            for snapshot in (opened, closed):
                self.assertEqual([line for line in snapshot.splitlines() if line.startswith(b"replacement_bytes=")], rows)
            self.expect_line("cat /work/source.txt", b"original")
            self.expect_line("cat /outside.txt", b"sentinel")

    def test_mixed_file_changes_publish_as_one_revision(self):
        edit = "/work/edit.txt"
        source = "/work/source.txt"
        final = "/work/final.txt"
        with self.boot_shell():
            self.shell.command("mkdir /work")
            for conflict in (True, False):
                with self.subTest(conflict=conflict):
                    self.shell.command(f"write {edit} original")
                    self.shell.command(f"write {source} approved source")
                    goal = self.create_goal(
                        "--publish-under /work --publish-limit 2 --require-text approved "
                        f"--preserve-file {source} --require-rename-review echo"
                    )
                    self.expect_line(f'goal stage-write {edit} "approved edit"', b"replacement staged")
                    self.expect_line(f'goal stage-write {edit} "approved duplicate"', b"cannot stage replacement")
                    self.expect_line(f"goal grant-file --stage-rename --destination final.txt {source}", b"file granted")
                    self.assertIn(b"goal monitor=0x", self.shell.command("goal observe --on-publication echo"))
                    child = self.launch_agent("--stage-rename")
                    self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                    review = self.shell.command("goal diff --via echo").splitlines()
                    self.assertIn(b'replace /work/edit.txt with "approved edit"', review)
                    self.assertIn(b"rename /work/source.txt -> final.txt", review)
                    self.assertTrue(any(line.startswith(b"ready to commit") for line in review), review)
                    self.expect_line(f"cat {edit}", b"original")
                    self.expect_line(f"cat {source}", b"approved source")
                    self.expect_line(f"cat {final}", b"cannot open path")
                    if conflict:
                        self.shell.command(f"write {source} changed after review")
                        self.expect_line("goal commit", b"\x1b[31mcommit conflict\x1b[0m")
                        self.expect_line(f"cat {edit}", b"original")
                        self.expect_line(f"cat {source}", b"changed after review")
                        self.expect_line(f"cat {final}", b"cannot open path")
                    else:
                        self.expect_line("goal commit", b"\x1b[32mfile changes committed\x1b[0m")
                        self.expect_line(f"cat {edit}", b"approved edit")
                        self.expect_line(f"cat {source}", b"cannot open path")
                        self.expect_line(f"cat {final}", b"approved source")
                        outcome = self.shell.command("goal observe --collect")
                        self.assertIn(b"outcome=published renames=1 replacements=1", outcome)
                    rows = self.expect_transaction_audit(goal, "publication", 2)
                    self.assertIn(b'source="/work/edit.txt" replacement_bytes=13', rows[0])
                    self.assertIn(b'source="/work/source.txt" new_name="final.txt"', rows[1])
                    self.assertTrue(rows[0].endswith(b" staged_by=shell"), rows[0])
                    self.assertTrue(rows[1].endswith(b" staged_by=" + child), rows[1])
                    reviewer = re.search(rb"reviewed by supervisor=(0x[0-9a-f]{16})", b"\n".join(review))
                    self.assertIsNotNone(reviewer, review)
                    for row in rows:
                        self.assertIn(b" reviewer=" + reviewer[1], row)
                    revisions = [re.search(rb"base=(\d+) revision=(\d+)", row) for row in rows]
                    self.assertTrue(all(revisions), rows)
                    self.assertEqual(revisions[0].groups(), revisions[1].groups())
                    if conflict:
                        self.expect_line("goal discard", b"replacement discarded")
                        outcome = self.shell.command("goal observe --collect")
                        self.assertIn(b"outcome=discarded renames=1 replacements=1", outcome)
                    else:
                        base, published = map(int, revisions[0].groups())
                        self.assertEqual(published, base + 1)
                    self.expect_line("goal close", b"goal closed")

            self.create_goal("--publish-under /work --publish-limit 2 --require-rename-review echo")
            self.expect_line(f'goal stage-write {edit} "first replacement"', b"replacement staged")
            self.expect_line(f'goal stage-write {final} "second replacement"', b"replacement staged")
            self.assertIn(b"goal child=0x", self.shell.command("goal run echo"))
            self.expect_line("wait echo", b"echo exited 0x0000000000000000")
            review = self.shell.command("goal diff --via echo").splitlines()
            self.assertIn(b'replace /work/edit.txt with "first replacement"', review)
            self.assertIn(b'replace /work/final.txt with "second replacement"', review)
            self.expect_line("goal discard", b"replacement discarded")
            self.expect_line(f"cat {edit}", b"approved edit")
            self.expect_line(f"cat {final}", b"approved source")
            self.expect_line("goal close", b"goal closed")

    def test_staged_creation_and_rename_publish_as_one_reviewed_batch(self):
        with self.boot_shell():
            self.shell.command("mkdir /work")
            self.shell.command("write /work/source.txt approved original")
            goal = self.create_goal(
                "--publish-under /work --publish-limit 2 --require-rename-review echo "
                "--replacement-bytes 8 --require-text approved --preserve-file /work/source.txt"
            )
            self.expect_line("goal stage-create ../escape approved", b"cannot stage creation")
            self.expect_line("goal stage-create source.txt approved", b"cannot stage creation")
            self.expect_line("goal stage-create report.txt approved", b"creation staged")
            self.expect_line("goal stage-create report.txt approved", b"cannot stage creation")
            self.expect_line("goal stage-rename /work/source.txt report.txt", b"cannot stage rename")
            self.expect_line("goal stage-write /work/source.txt x", b"cannot stage replacement")
            self.expect_line(
                "goal budget",
                b"replacement_staged_bytes=8 replacement_limit_bytes=8 replacement_remaining_bytes=0",
            )
            self.expect_line("goal stage-rename /work/source.txt approved.txt", b"rename staged")
            self.expect_line("cat /work/report.txt", b"cannot open path")
            self.assertNotIn(b"report.txt", self.shell.command("ls /work").splitlines())
            self.assertIn(b"goal monitor=0x", self.shell.command("goal observe --on-publication echo"))
            self.assertIn(b"goal child=0x", self.shell.command("goal run echo"))
            self.expect_line("wait echo", b"echo exited 0x0000000000000000")
            self.expect_line("goal commit", b"supervisor review required (use goal diff --via echo)")
            diff = self.expect_line("goal diff --via echo", b'create /work/report.txt with "approved"')
            self.assertIn(b"rename /work/source.txt -> approved.txt", diff.splitlines())
            self.assertIn(b"ready to commit", diff)
            self.expect_line("goal commit", b"\x1b[32mfile changes committed\x1b[0m")
            self.expect_line("cat /work/report.txt", b"approved")
            self.expect_line("cat /work/approved.txt", b"approved original")
            self.expect_line("cat /work/source.txt", b"cannot open path")
            self.expect_line("cat /escape", b"cannot open path")
            report = self.shell.command("goal observe --collect")
            self.assertIn(b"outcome=published renames=1 creations=1", report)
            rows = self.expect_transaction_audit(goal, "publication-digest", 2)
            self.assertIn(b'target="/work/report.txt" creation_bytes=8', rows[0])
            self.assertIn(b'source="/work/source.txt" new_name="approved.txt"', rows[1])
            revisions = [re.search(rb"base=(\d+) revision=(\d+)", row).groups() for row in rows]
            self.assertEqual(revisions[0], revisions[1])
            self.assertEqual(int(revisions[0][0]) + 1, int(revisions[0][1]))
            self.expect_line("goal close", b"goal closed")
            self.assertEqual(self.expect_transaction_audit(goal, "publication-digest", 2, last_closed=True), rows)

    def test_staged_creation_releases_its_file_slot_on_discard(self):
        with self.boot_shell():
            self.shell.command("mkdir /work")
            self.create_goal("--publish-under /work --require-rename-review echo")
            self.expect_line("goal stage-create report.txt pending", b"creation staged")
            self.assertIn(b"goal child=0x", self.shell.command("goal run echo"))
            self.expect_line("wait echo", b"echo exited 0x0000000000000000")
            self.assertIn(b"ready to commit", self.shell.command("goal diff --via echo"))
            self.shell.command("write /work/report.txt concurrent")
            self.expect_line("goal commit", b"\x1b[31mcommit conflict\x1b[0m")
            self.expect_line("goal discard", b"file changes discarded")
            self.expect_line("cat /work/report.txt", b"concurrent")
            self.expect_line("goal close", b"goal closed")

            for index in range(3):
                self.shell.command(f"write /work/full-{index}.txt occupied")
                self.expect_line(f"cat /work/full-{index}.txt", b"occupied")
            self.create_goal("--publish-under /work")
            self.expect_line("goal stage-create new.txt pending", b"cannot stage creation")
            self.expect_line(
                "goal observe --replay-file-stage",
                b"first retained match operation=creation denied=no-file-slots caller=shell",
            )
            self.shell.command("rm /work/full-2.txt")
            self.expect_line("cat /work/full-2.txt", b"cannot open path")
            self.expect_line('goal stage-create new.txt ""', b"creation staged")
            self.expect_line("goal cancel", b"staged file changes discarded")
            self.expect_line("goal close", b"goal closed")
            self.expect_line("cat /work/new.txt", b"cannot open path")
            self.shell.command("write /work/full-2.txt reused")
            self.expect_line("cat /work/full-2.txt", b"reused")

            self.create_goal("--publish-under /work --egress guest-only")
            self.expect_line("goal stage-create hidden.txt protected", b"cannot stage creation")
            self.expect_line(
                "goal observe --replay-file-stage",
                b"first retained match operation=creation denied=guest-only caller=shell",
            )
            self.expect_line("goal close", b"goal closed")

    def test_agent_creation_grant_is_exact_revision_bound_and_revocable(self):
        with self.boot_shell():
            self.shell.command("mkdir /work")
            self.shell.command("write /work/base.txt original")
            for case in ("missing", "stale", "revoked-before", "revoked-after", "published"):
                with self.subTest(case=case):
                    goal = self.create_goal(
                        "--publish-under /work --replacement-bytes 8 --require-rename-review echo"
                    )
                    if case != "missing":
                        self.expect_line("goal grant-create ../outside approved", b"cannot grant creation")
                        self.expect_line("goal grant-create base.txt approved", b"cannot grant creation")
                        self.expect_line("goal grant-create too-large.txt too-large", b"cannot grant creation")
                        self.expect_line("goal grant-create report.txt approved", b"creation granted")
                        self.expect_line("goal grant-create other.txt other", b"cannot grant creation")
                    if case == "stale":
                        self.shell.command("write /work/base.txt changed")
                    if case == "revoked-before":
                        launch = self.shell.command("agent run --suspended hello --stage-create")
                        child = self.agent_child_handle(launch)
                        self.expect_line("goal revoke-file", b"file revoked")
                        self.expect_line("agent resume", b"agent resumed")
                    else:
                        child = self.launch_agent("--stage-create")
                    self.expect_line("cat /work/report.txt", b"cannot open path")
                    self.expect_line("cat /work/other.txt", b"cannot open path")
                    if case in ("revoked-after", "published"):
                        self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                        diff = self.expect_line("goal diff --via echo", b'create /work/report.txt with "approved"')
                        self.assertIn(b"ready to commit", diff)
                        if case == "revoked-after":
                            self.expect_line("goal revoke-file", b"staged file changes discarded")
                            self.expect_line("goal diff", b"no staged changes")
                            self.expect_line("cat /work/report.txt", b"cannot open path")
                            decision = b"outcome=discarded-by-revoke"
                        else:
                            self.expect_line("goal commit", b"\x1b[32mcreation committed\x1b[0m")
                            self.expect_line("cat /work/report.txt", b"approved")
                            decision = b"outcome=published"
                        row, = self.expect_transaction_audit(goal, "publication", 1)
                        self.assertIn(decision, row)
                        self.assertTrue(row.endswith(b" staged_by=" + child), row)
                    else:
                        self.expect_line("wait hello", b"hello exited 0x0000000000000001")
                        self.expect_line("goal diff", b"no staged changes")
                        reason = b"base-changed" if case == "stale" else b"no-creation-grant"
                        self.expect_line(
                            "goal observe --replay-file-stage",
                            b"first retained match operation=creation denied=%s caller=agent caller_child=%s"
                            % (reason, child),
                        )
                    self.expect_line("goal close", b"goal closed")

    def test_staged_file_deletion_requires_review_and_one_current_revision(self):
        source = "/work/source.txt"
        survivor = "/work/survivor.txt"
        with self.boot_shell():
            self.shell.command("mkdir /work")
            self.shell.command(f"write {source} obsolete text")
            self.shell.command(f"write {survivor} original")
            self.shell.command("write /outside.txt sentinel")

            self.create_goal("--publish-under /work")
            self.expect_line(f"goal stage-delete {source}", b"cannot stage deletion")
            replay = self.shell.command("goal observe --replay-file-stage")
            self.assertIn(b"operation=deletion denied=deletion-review-required caller=shell", replay)
            self.expect_line("goal diff", b"no staged changes")
            self.expect_line("goal close", b"goal closed")

            for case in ("cancel", "preserve", "required-text", "stale", "publish"):
                with self.subTest(case=case):
                    options = "--publish-under /work --publish-limit 2 --require-rename-review echo"
                    if case == "preserve":
                        options += f" --preserve-file {source}"
                    if case == "required-text":
                        options += " --require-text obsolete"
                    goal = self.create_goal(options)
                    self.expect_line("goal stage-delete /outside.txt", b"cannot stage deletion")
                    self.expect_line(f"goal stage-delete {source}", b"deletion staged")
                    self.expect_line(f"cat {source}", b"obsolete text")
                    if case == "cancel":
                        self.expect_line("goal cancel", b"staged file changes discarded")
                        self.expect_line(f"cat {source}", b"obsolete text")
                        self.expect_line("goal diff", b"no staged changes")
                        self.expect_line("goal close", b"goal closed")
                        continue

                    if case in ("stale", "publish"):
                        self.expect_line(f"goal stage-write {survivor} approved", b"replacement staged")
                    if case == "publish":
                        self.assertIn(b"goal monitor=0x", self.shell.command("goal observe --on-publication echo"))
                    self.assertIn(b"goal child=0x", self.shell.command("goal run hello"))
                    self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                    self.expect_line("goal commit", b"supervisor review required (use goal diff --via echo)")
                    staged = self.shell.command("goal diff --digest")
                    digest = re.search(rb"sha256=([0-9a-f]{64})", staged)
                    self.assertIsNotNone(digest, staged)
                    reviewed = self.expect_line("goal diff --via echo", b"delete /work/source.txt")
                    if case in ("preserve", "required-text"):
                        self.assertIn(b"postcondition failed", reviewed)
                    else:
                        self.assertIn(b"ready to commit", reviewed)
                        if case == "stale":
                            self.shell.command("write /outside.txt changed")
                        commit = "goal commit --digest " + digest[1].decode()
                        expected = b"file changes committed" if case == "publish" else b"commit conflict"
                        self.assertIn(expected, self.shell.command(commit))

                    if case == "publish":
                        self.expect_line(f"cat {source}", b"cannot open path")
                        self.expect_line(f"cat {survivor}", b"approved")
                        monitor = self.shell.command("goal observe --collect")
                        self.assertIn(b"outcome=published renames=0 replacements=1 deletions=1", monitor)
                        rows = self.expect_transaction_audit(goal, "publication-digest", 2)
                        self.assertTrue(rows[0].startswith(b'source="/work/source.txt" deletion '), rows)
                        self.assertTrue(all(row.endswith(b" batch_sha256=" + digest[1]) for row in rows), rows)
                    else:
                        self.expect_line("goal discard", b"file changes discarded")
                        self.expect_line(f"cat {source}", b"obsolete text")
                        self.expect_line(f"cat {survivor}", b"original")
                    self.expect_line("goal close", b"goal closed")

            self.expect_line("cat /outside.txt", b"changed")

    def test_agent_deletion_requires_the_exact_live_revision_bound_grant(self):
        source = "/work/source.txt"
        with self.boot_shell():
            self.shell.command("mkdir /work")
            self.shell.command(f"write {source} obsolete")
            self.create_goal("--publish-under /work")
            self.expect_line(f"goal grant-file --stage-delete {source}", b"cannot grant file")
            self.expect_line("goal close", b"goal closed")

            for case in ("read-grant", "stale", "revoke", "publish"):
                with self.subTest(case=case):
                    goal = self.create_goal("--publish-under /work --require-rename-review echo")
                    mode = "" if case == "read-grant" else "--stage-delete "
                    self.expect_line(f"goal grant-file {mode}{source}", b"file granted")
                    if case == "stale":
                        self.shell.command("write /other.txt later revision")
                    child = self.launch_agent("--stage-delete")
                    rejected = case in ("read-grant", "stale")
                    self.expect_line("wait hello", f"hello exited 0x{int(rejected):016x}".encode())
                    self.expect_line(f"cat {source}", b"obsolete")
                    if rejected:
                        reason = b"no-deletion-grant" if case == "read-grant" else b"base-changed"
                        self.expect_line("goal diff", b"no staged changes")
                        self.assertIn(
                            b"operation=deletion denied=" + reason + b" caller=agent caller_child=" + child,
                            self.shell.command("goal observe --replay-file-stage"),
                        )
                    else:
                        self.expect_line("goal diff", b"delete /work/source.txt")
                        if case == "revoke":
                            self.expect_line("goal revoke-file", b"staged file changes discarded")
                            self.expect_line("goal diff", b"no staged changes")
                            self.expect_line(f"cat {source}", b"obsolete")
                            decision = b"discarded-by-revoke"
                        else:
                            self.assertIn(b"ready to commit", self.shell.command("goal diff --via echo"))
                            self.expect_line("goal commit", b"\x1b[32mdeletion committed\x1b[0m")
                            self.expect_line(f"cat {source}", b"cannot open path")
                            decision = b"published"
                        rows = self.expect_transaction_audit(goal, "publication-digest", 1)
                        self.assertIn(b' deletion ', rows[0])
                        self.assertIn(b" outcome=" + decision, rows[0])
                        self.assertIn(b" staged_by=" + child, rows[0])
                    staging = self.expect_transaction_audit(goal, "deletions", 1)
                    if rejected:
                        self.assertEqual(staging, [
                            b"source=<unavailable> denied=" + reason + b" caller=agent caller_child=" + child,
                        ])
                    else:
                        self.assertRegex(staging[0], rb'^source="/work/source.txt" base=\d+ staged caller=agent ')
                        self.assertTrue(staging[0].endswith(b"caller_child=" + child), staging)
                    self.expect_line("goal close", b"goal closed")
                    self.assertEqual(
                        self.expect_transaction_audit(goal, "deletions", 1, last_closed=True),
                        staging,
                    )

    def test_agent_deletion_pair_stages_all_or_nothing(self):
        source = "/work/obsolete.txt"
        survivor = "/work/keep.txt"
        with self.boot_shell():
            self.shell.command("mkdir /work")
            self.shell.command(f"write {source} obsolete")
            self.shell.command(f"write {survivor} original")
            self.shell.command("write /outside.txt untouched")
            for case in ("stale", "outside", "publish"):
                with self.subTest(case=case):
                    goal = self.create_goal("--publish-under /work --publish-limit 2 --require-rename-review echo")
                    delete = f"goal grant-file --stage-delete {source}"
                    written = "/outside.txt" if case == "outside" else survivor
                    replace = f"goal grant-file --stage-write updated {written}"
                    ordered = (replace, delete) if case == "stale" else (delete, replace)
                    for grant in ordered:
                        self.expect_line(grant, b"file granted")
                    if case == "stale":
                        self.shell.command("write /outside.txt changed")
                    if case == "publish":
                        self.expect_line("agent run hello --stage-file-pair write delete", b"cannot start agent")
                    operations = "write delete" if case == "stale" else "delete write"
                    child = self.launch_agent(f"--stage-file-pair {operations}")
                    status = 0 if case == "publish" else 1
                    self.expect_line("wait hello", f"hello exited 0x{status:016x}".encode())
                    self.expect_line(f"cat {source}", b"obsolete")
                    self.expect_line(f"cat {survivor}", b"original")
                    if case == "publish":
                        diff = self.expect_line("goal diff --via echo", b"delete /work/obsolete.txt")
                        self.assertIn(b'replace /work/keep.txt with "updated"', diff.splitlines())
                        self.assertIn(b"ready to commit", diff)
                        self.expect_line("goal commit", b"\x1b[32mfile changes committed\x1b[0m")
                        self.expect_line(f"cat {source}", b"cannot open path")
                        self.expect_line(f"cat {survivor}", b"updated")
                        audit = self.expect_transaction_audit(goal, "publication-digest", 2)
                        self.assertTrue(all(b" staged_by=" + child in row for row in audit), audit)
                    else:
                        self.expect_line("goal diff", b"no staged changes")
                        reason = b"deletion denied=base-changed" if case == "stale" else b"replacement denied=outside-rename-scope"
                        self.assertIn(
                            b"operation=" + reason + b" caller=agent caller_child=" + child,
                            self.shell.command("goal observe --replay-file-stage"),
                        )
                        if case == "outside":
                            rows = self.expect_transaction_audit(goal, "deletions", 1)
                            self.assertEqual(rows, [
                                b"source=<unavailable> denied=batch-aborted caller=agent caller_child=" + child,
                            ])
                    self.expect_line("goal close", b"goal closed")
            self.expect_line("cat /outside.txt", b"changed")

    def test_deletion_staging_audit_retains_the_latest_decisions(self):
        with self.boot_shell():
            self.shell.command("mkdir /work")
            self.shell.command("write /work/source.txt private bytes")
            self.shell.command("write /outside.txt irrelevant")
            goal = self.create_goal("--publish-under /work --require-rename-review echo")
            for _ in range(5):
                self.expect_line("goal stage-delete /outside.txt", b"cannot stage deletion")
            self.expect_line("goal stage-delete /work/source.txt", b"deletion staged")
            header = b"goal=%s entries=4 overwritten=2" % goal
            audit = self.expect_line("goal audit --deletions", header)
            denied = b"source=<unavailable> denied=outside-rename-scope caller=shell"
            self.assertEqual(audit.splitlines().count(denied), 3, audit)
            self.assertRegex(audit, rb'(?m)^source="/work/source.txt" base=\d+ staged caller=shell')
            self.assertNotIn(b"private bytes", audit)
            self.expect_line("goal close", b"goal closed")
            saved = self.expect_line("goal audit --last-closed --deletions", header)
            self.assertEqual(audit.splitlines()[1:], saved.splitlines()[1:])
            self.expect_line("cat /work/source.txt", b"private bytes")

    def test_durable_creation_recovers_contents_and_batch_digest(self):
        self.check_durable_creation()

    def test_offline_reviewed_publication_recovers(self):
        self.check_durable_creation(offline=True)

    def check_durable_creation(self, *, offline=False):
        with TemporaryDirectory(prefix="clavenar-durable-creation-") as directory:
            journal = Path(directory) / "tree.img"
            journal.write_bytes(b"CLVRNM05".ljust(9 * 512, b"\0"))
            with self.boot_shell(journal):
                self.shell.command("mkdir /work")
                self.shell.command("mkdir /work/output")
                egress = " --egress offline" if offline else ""
                self.create_goal(f"--durable --publish-under /work/output --require-rename-review echo{egress}")
                if offline:
                    self.expect_line("goal status", b"egress=offline")
                self.expect_line('goal stage-create report.txt "new output"', b"creation staged")
                self.expect_line("cat /work/output/report.txt", b"cannot open path")
                self.assertIn(b"goal child=0x", self.shell.command("goal run echo"))
                self.expect_line("wait echo", b"echo exited 0x0000000000000000")
                self.assertIn(b"ready to commit", self.shell.command("goal diff --via echo"))
                output = self.shell.command("goal diff --digest")
                match = re.search(rb"file batch base=(\d+) entries=1 sha256=([0-9a-f]{64})", output)
                self.assertIsNotNone(match, output)
                target = b"/work/output/report.txt"
                contents = b"new output"
                prefix = b"clavenar:file-batch:v1\0" + pack("<QQ", int(match[1]), 1)
                entry = pack("<HH", len(target), 0x4000 | len(contents)) + target + contents
                digest = sha256(prefix + entry).hexdigest().encode()
                self.assertEqual(match[2], digest)
                receipt = self.expect_durable_commit(b"creation committed", digest=digest)
                self.expect_durable_receipt(b"tree-digest", receipt, writable=True, digest=digest)
                self.expect_line("cat /work/output/report.txt", contents)
                self.expect_line("goal close", b"goal closed")
            image = journal.read_bytes()
            with self.boot_shell(journal, read_only=True):
                self.expect_line("cat /work/output/report.txt", contents)
                self.expect_durable_receipt(b"tree-digest", receipt, writable=False, digest=digest)
            self.assertEqual(journal.read_bytes(), image)

    def test_durable_deletion_recovers_prior_and_empty_snapshots(self):
        directory = "/work/inbox"
        obsolete = f"{directory}/obsolete.txt"
        survivor = f"{directory}/survivor.txt"

        def finish_and_review():
            self.assertIn(b"goal child=0x", self.shell.command("goal run hello"))
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.assertIn(b"ready to commit", self.shell.command("goal diff --via echo"))
            summary = self.shell.command("goal diff --digest")
            digest = re.search(rb"sha256=([0-9a-f]{64})", summary)
            self.assertIsNotNone(digest, summary)
            return digest[1]

        def stage_mixed_deletion():
            self.create_goal(f"--durable --publish-limit 2 --publish-under {directory}")
            self.expect_line(f"goal stage-delete {obsolete}", b"deletion staged")
            self.expect_line(f"goal stage-write {survivor} updated", b"replacement staged")
            return finish_and_review()

        def expect_original_tree():
            self.expect_line(f"cat {obsolete}", b"obsolete record")
            self.expect_line(f"cat {survivor}", b"original")

        with TemporaryDirectory(prefix="clavenar-durable-deletion-") as temp:
            journal = Path(temp) / "tree.img"
            journal.write_bytes(b"CLVRNM05".ljust(9 * 512, b"\0"))
            with self.boot_shell(journal):
                self.shell.command("mkdir /work")
                self.shell.command(f"mkdir {directory}")
                self.create_goal(f"--durable --publish-limit 2 --publish-under {directory}")
                self.expect_line('goal stage-create obsolete.txt "obsolete record"', b"creation staged")
                self.expect_line("goal stage-create survivor.txt original", b"creation staged")
                initial_digest = finish_and_review()
                initial = self.expect_durable_commit(b"file changes committed", digest=initial_digest)
                self.expect_line("goal close", b"goal closed")

            config = journal.with_suffix(".blkdebug")
            config.write_text('[inject-error]\nevent = "write_aio"\nsector = "8"\nerrno = "5"\n')
            with self.boot_shell(f"blkdebug:{config}:{journal}"):
                attempted = stage_mixed_deletion()
                result = self.shell.command(f"goal commit --digest {attempted.decode()}")
                self.assertIn(b"durable commit outcome unknown", result)
                self.expect_durable_receipt(b"tree-digest", initial, writable=False, digest=initial_digest)
                expect_original_tree()

            with self.boot_shell(journal) as boot:
                self.assertIn(b"durable rename recovered " + initial, boot.splitlines())
                expect_original_tree()
                self.assertEqual(stage_mixed_deletion(), attempted)
                mixed = self.expect_durable_commit(b"file changes committed", digest=attempted)
                self.assertIn(b"generation=0x0000000000000002", mixed)
                self.expect_line(f"cat {obsolete}", b"cannot open path")
                self.expect_line(f"cat {survivor}", b"updated")
                self.expect_line("goal close", b"goal closed")

            with self.boot_shell(journal) as boot:
                self.assertIn(b"durable rename recovered " + mixed, boot.splitlines())
                self.expect_line(f"cat {obsolete}", b"cannot open path")
                self.expect_line(f"cat {survivor}", b"updated")
                self.create_goal(f"--durable --publish-under {directory}")
                self.expect_line(f"goal stage-delete {survivor}", b"deletion staged")
                final_digest = finish_and_review()
                empty = self.expect_durable_commit(b"deletion committed", digest=final_digest)
                self.assertIn(b"generation=0x0000000000000003", empty)
                self.expect_line("goal close", b"goal closed")
                self.shell.command(f"rmdir {directory}")
                self.expect_line(f"ls {directory}", b"cannot open path")

            image = journal.read_bytes()
            with self.boot_shell(journal, read_only=True) as boot:
                self.assertIn(b"durable rename recovered " + empty, boot.splitlines())
                self.expect_durable_receipt(b"tree-digest", empty, writable=False, digest=final_digest)
                self.expect_line("ls /work", b"cannot open path")
                self.expect_line("cat /hello.txt", HELLO_TEXT)
            self.assertEqual(journal.read_bytes(), image)

    def test_versioned_tree_recovers_the_committed_ramfs_revision(self):
        source = "/work/report.txt"

        def finish():
            self.assertIn(b"goal child=0x", self.shell.command("goal run hello"))
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.assertIn(b"ready to commit", self.shell.command("goal diff --via echo"))
            output = self.shell.command("goal diff --digest")
            match = re.search(rb"(?m)^file batch base=(\d+) entries=1 sha256=([0-9a-f]{64})\r?$", output)
            self.assertIsNotNone(match, output)
            return int(match[1]), match[2]

        def status(receipt, digest, revision, writable):
            writes = b"available" if writable else b"unavailable"
            self.expect_line(
                "goal status --durable",
                b"durable_format=tree-revision journal_writes=%s %s batch_sha256=%s revision=%d"
                % (writes, receipt, digest, revision),
            )

        with TemporaryDirectory(prefix="clavenar-durable-revision-") as directory:
            journal = Path(directory) / "tree.img"
            journal.write_bytes(b"CLVRNM06".ljust(9 * 512, b"\0"))
            with self.boot_shell(journal):
                self.expect_durable_receipt(b"tree-revision", b"generation=none", writable=True)
                self.shell.command("mkdir /work")
                self.shell.command("write /volatile.txt scratch")
                goal = self.create_goal("--durable --publish-under /work")
                self.expect_line("goal stage-create report.txt approved", b"creation staged")
                base, digest = finish()
                revision = base + 1
                self.assertGreater(revision, 1)
                initial = self.expect_durable_commit(b"creation committed", digest=digest)
                rows = self.expect_transaction_audit(goal, "publication-digest", 1)
                self.assertIn(b" base=%d revision=%d outcome=published " % (base, revision), rows[0])
                self.expect_line("goal close", b"goal closed")
                status(initial, digest, revision, True)
                self.shell.command("write /volatile.txt changed")
                status(initial, digest, revision, True)

            with self.boot_shell(journal) as boot:
                self.assertIn(b"durable rename recovered " + initial, boot.splitlines())
                status(initial, digest, revision, True)
                self.expect_line(f"cat {source}", b"approved")
                self.expect_line("cat /volatile.txt", b"cannot open path")
                self.create_goal("--durable --publish-under /work")
                self.expect_line(f"goal stage-delete {source}", b"deletion staged")
                base, deletion_digest = finish()
                self.assertEqual(base, revision)
                self.assertNotEqual(deletion_digest, digest)
                final = self.expect_durable_commit(b"deletion committed", digest=deletion_digest)
                status(final, deletion_digest, revision + 1, True)

            image = journal.read_bytes()
            with self.boot_shell(journal, read_only=True) as boot:
                self.assertIn(b"durable rename recovered " + final, boot.splitlines())
                status(final, deletion_digest, revision + 1, False)
                self.expect_line("ls /work", b"cannot open path")
            self.assertEqual(journal.read_bytes(), image)

    def test_full_tree_rejects_contradictory_revisions(self):
        with TemporaryDirectory(prefix="clavenar-durable-revision-order-") as directory:
            journal = Path(directory) / "tree.img"
            journal.write_bytes(b"CLVRNM07".ljust(9 * 512, b"\0"))
            with self.boot_shell(journal):
                self.stage_durable_pair()
                self.expect_durable_commit()
                self.expect_line("goal close", b"goal closed")
                self.review_durable_pair(("/final-a.txt", "/final-b.txt"), ("next-a.txt", "next-b.txt"))
                self.expect_durable_commit()
            image = bytearray(journal.read_bytes())
            older, = unpack_from("<Q", image, 512 + 16 + 32)
            latest = memoryview(image)[2560:]
            pack_into("<Q", latest, 16 + 32, older)
            pack_into("<I", latest, 2044, crc32(latest[:-4]))
            journal.write_bytes(image)
            with self.boot_shell(journal) as boot:
                self.assertIn(b"durable rename journal inconsistent revisions", boot.splitlines())
                self.expect_line("goal status --durable", b"durable journal unavailable")
                self.expect_line("cat /next-a.txt", b"cannot open path")
                self.expect_line("goal create --durable", b"cannot create durable goal")
            self.assertEqual(journal.read_bytes(), image)

    def test_full_tree_exhausted_revision_is_read_only(self):
        with TemporaryDirectory(prefix="clavenar-durable-revision-limit-") as directory:
            journal = Path(directory) / "tree.img"
            journal.write_bytes(b"CLVRNM07".ljust(9 * 512, b"\0"))
            with self.boot_shell(journal):
                self.stage_durable_pair()
                self.expect_durable_commit()
            image = bytearray(journal.read_bytes())
            slot = memoryview(image)[512:2560]
            pack_into("<Q", slot, 16 + 32, 2**64 - 2)
            pack_into("<I", slot, 2044, crc32(slot[:-4]))
            journal.write_bytes(image)
            with self.boot_shell(journal) as boot:
                self.assertIn(b"durable rename journal ready", boot.splitlines())
                self.review_durable_pair(("/final-a.txt", "/final-b.txt"), ("next-a.txt", "next-b.txt"))
                receipt = self.expect_durable_commit()
                status = self.shell.command("goal status --durable")
                self.assertIn(b"durable_format=full-tree journal_writes=unavailable " + receipt, status)
                self.assertIn(b" revision=18446744073709551615", status)
                self.assertIn(b"journal_state=revision-exhausted", status)
                self.expect_line("goal close", b"goal closed")
                self.expect_line("goal create --durable", b"cannot create durable goal")
            final = journal.read_bytes()
            with self.boot_shell(journal) as boot:
                self.assertIn(b"durable rename recovered " + receipt, boot.splitlines())
                self.assertIn(b"durable rename journal writes unavailable", boot.splitlines())
                self.expect_line("cat /next-a.txt", b"alpha")
                self.expect_line("goal create --durable", b"cannot create durable goal")
            self.assertEqual(journal.read_bytes(), final)

    def test_extended_tree_recovers_eight_reviewed_files(self):
        with TemporaryDirectory(prefix="clavenar-extended-tree-") as directory:
            journal = Path(directory) / "tree.img"
            journal.write_bytes(b"CLVRNM08".ljust(17 * 512, b"\0"))
            with self.boot_shell(journal) as boot:
                self.assertIn(b"durable rename journal ready", boot.splitlines())
                self.shell.command("mkdir /work")
                for index in range(8):
                    self.create_goal("--durable --publish-under /work")
                    self.expect_line(f"goal stage-create note{index}.txt content{index}", b"creation staged")
                    self.assertIn(b"goal child=0x", self.shell.command("goal run hello"))
                    self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                    self.assertIn(b"ready to commit", self.shell.command("goal diff --via echo"))
                    receipt = self.expect_durable_commit(b"creation committed")
                    self.expect_line("goal close", b"goal closed")
                self.assertIn(b"generation=0x0000000000000008", receipt)
                self.create_goal("--durable --publish-under /work")
                self.expect_line("goal stage-create extra.txt excess", b"cannot stage creation")
            image = journal.read_bytes()
            with self.boot_shell(journal, read_only=True) as boot:
                self.assertIn(b"durable rename recovered " + receipt, boot.splitlines())
                self.assertIn(b"durable_format=extended-tree journal_writes=unavailable",
                              self.shell.command("goal status --durable"))
                for index in range(8):
                    self.expect_line(f"cat /work/note{index}.txt", f"content{index}".encode())
            self.assertEqual(journal.read_bytes(), image)

    def test_full_tree_rejects_detached_empty_directories(self):
        with TemporaryDirectory() as directory:
            journal = Path(directory) / "tree.img"
            for parent in (1, 2):
                with self.subTest(parent=parent):
                    payload = bytes(32) + pack("<QHB", 2, 0, 1) + bytes([parent, 3]) + b"dir"
                    slot = bytearray(2048)
                    pack_into("<IIQ", slot, 0, 4, len(payload), 1)
                    slot[16:16 + len(payload)] = payload
                    pack_into("<Q", slot, 2036, 1)
                    pack_into("<I", slot, 2044, crc32(slot[:-4]))
                    image = b"CLVRNM07".ljust(512, b"\0") + slot + bytes(2048)
                    journal.write_bytes(image)
                    with self.boot_shell(journal) as boot:
                        self.assertIn(b"durable rename journal invalid slots", boot.splitlines())
                        self.expect_line("goal create --durable", b"cannot create durable goal")
                    self.assertEqual(journal.read_bytes(), image)

    def test_full_tree_recovers_empty_committed_directories(self):
        def finish_publication(message):
            self.assertIn(b"goal child=0x", self.shell.command("goal run hello"))
            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
            self.assertIn(b"ready to commit", self.shell.command("goal diff --via echo"))
            receipt = self.expect_durable_commit(message)
            self.expect_line("goal close", b"goal closed")
            return receipt

        with TemporaryDirectory(prefix="clavenar-durable-directories-") as directory:
            journal = Path(directory) / "tree.img"
            journal.write_bytes(b"CLVRNM07".ljust(9 * 512, b"\0"))
            with self.boot_shell(journal):
                self.expect_durable_receipt(b"full-tree", b"generation=none", writable=True)
                self.shell.command("mkdir /work")
                self.shell.command("mkdir /work/inbox")
                self.shell.command("mkdir /unrelated")
                self.create_goal("--durable --publish-under /work/inbox")
                self.expect_line("goal stage-create note.txt approved", b"creation staged")
                finish_publication(b"creation committed")
                self.create_goal("--durable --publish-under /work/inbox")
                self.expect_line("goal stage-delete /work/inbox/note.txt", b"deletion staged")
                receipt = finish_publication(b"deletion committed")
                self.expect_line("rmdir /work/inbox", b"cannot remove directory")
            image = journal.read_bytes()
            with self.boot_shell(journal, read_only=True) as boot:
                self.assertIn(b"durable rename recovered " + receipt, boot.splitlines())
                status = self.shell.command("goal status --durable")
                self.assertRegex(status, rb"(?m)^durable_format=full-tree journal_writes=unavailable "
                                 + re.escape(receipt) + rb" batch_sha256=[0-9a-f]{64} revision=\d+\r?$")
                self.expect_line("ls /work", b"inbox")
                self.expect_line("cat /work/inbox/note.txt", b"cannot open path")
                self.expect_line("ls /unrelated", b"cannot open path")
                self.shell.command("cd /work/inbox")
                self.expect_line("pwd", b"/work/inbox")
            self.assertEqual(journal.read_bytes(), image)

    def test_goal_replacement_budget_applies_to_the_whole_staged_batch(self):
        def balance(staged, limit, command="goal budget"):
            self.expect_line(
                command,
                f"replacement_staged_bytes={staged} replacement_limit_bytes={limit} "
                f"replacement_remaining_bytes={limit - staged}".encode(),
            )

        with self.boot_shell():
            self.shell.command("mkdir /work")
            self.shell.command("write /work/first.txt original first")
            self.shell.command("write /work/second.txt original second")
            self.create_goal(
                "--publish-under /work --publish-limit 2 --replacement-bytes 7 --require-text ok --require-rename-review echo"
            )
            balance(0, 7)
            self.expect_line("goal stage-write /work/first.txt okay", b"replacement staged")
            self.expect_line("goal stage-write /work/second.txt looks", b"cannot stage replacement")
            balance(4, 7)
            self.expect_line(
                "goal audit --replacements",
                b"replacement_bytes=5 denied=replacement-budget-exceeded caller=shell",
            )
            self.expect_line("goal stage-write /work/second.txt ok!", b"replacement staged")
            balance(7, 7)
            self.assertIn(b"goal child=0x", self.shell.command("goal run echo"))
            self.expect_line("wait echo", b"echo exited 0x0000000000000000")
            self.assertIn(b"ready to commit", self.shell.command("goal diff --via echo"))
            self.expect_line("goal commit", b"\x1b[32mfile changes committed\x1b[0m")
            balance(0, 7)
            self.expect_line("cat /work/first.txt", b"okay")
            self.expect_line("cat /work/second.txt", b"ok!")
            self.expect_line("goal close", b"goal closed")
            balance(0, 7, "goal budget --last-closed")

            self.create_goal("--publish-under /work --publish-limit 2 --replacement-bytes 7")
            self.expect_line("goal grant-file --stage-write new1 /work/first.txt", b"file granted")
            self.expect_line("goal grant-file --stage-write new2 /work/second.txt", b"file granted")
            child = self.launch_agent("--stage-file-pair write write")
            self.expect_line("wait hello", b"hello exited 0x0000000000000001")
            self.expect_line("goal diff", b"no staged changes")
            balance(0, 7)
            audit = self.expect_line(
                "goal audit --replacements",
                b"replacement_bytes=4 denied=replacement-budget-exceeded caller=agent caller_child=" + child,
            )
            self.assertIn(b"replacement_bytes=4 denied=batch-aborted caller=agent caller_child=" + child, audit.splitlines())
            self.expect_line("goal close", b"goal closed")

            self.create_goal("--publish-under /work --publish-limit 2 --replacement-bytes 0")
            self.expect_line("goal stage-write /work/first.txt x", b"cannot stage replacement")
            self.expect_line('goal stage-write /work/first.txt ""', b"replacement staged")
            self.expect_line("goal stage-rename /work/second.txt final.txt", b"rename staged")
            balance(0, 0)
            self.expect_line("goal discard", b"replacement discarded")
            balance(0, 0)
            self.expect_line("goal close", b"goal closed")

            self.create_goal("--publish-under /work")
            self.expect_line("goal stage-write /work/first.txt pending", b"replacement staged")
            self.expect_line(
                "goal budget",
                b"replacement_staged_bytes=7 replacement_limit_bytes=unlimited "
                b"replacement_remaining_bytes=unlimited",
            )
            self.expect_line("goal close", b"goal closed")
            self.expect_line(
                "goal budget --last-closed",
                b"replacement_staged_bytes=0 replacement_limit_bytes=unlimited "
                b"replacement_remaining_bytes=unlimited",
            )

    def test_file_batch_digest_binds_order_base_and_payload(self):
        with self.boot_shell():
            self.shell.command("mkdir /work")
            self.shell.command("write /work/source.txt original source")
            self.shell.command("write /work/edit.txt original edit")
            goal = self.create_goal("--publish-under /work --publish-limit 2 --require-rename-review echo")
            self.expect_line("goal diff --digest", b"no staged changes")

            rename = ("goal stage-rename /work/source.txt final.txt", b"rename staged")
            replace = ('goal stage-write /work/edit.txt "updated edit"', b"replacement staged")
            rename_wire = pack("<HH", len(b"/work/source.txt"), len(b"final.txt")) + b"/work/source.txtfinal.txt"
            replace_wire = pack("<HH", len(b"/work/edit.txt"), 0x8000 | len(b"updated edit")) + b"/work/edit.txtupdated edit"
            pattern = rb"(?m)^file batch base=(\d+) entries=2 sha256=([0-9a-f]{64})\r?$"

            for command, result in (rename, replace):
                self.expect_line(command, result)
            output = self.shell.command("goal diff --digest")
            first = re.search(pattern, output)
            self.assertIsNotNone(first, output)
            base = int(first[1])
            prefix = b"clavenar:file-batch:v1\0" + pack("<QQ", base, 2)
            self.assertEqual(first[2], sha256(prefix + rename_wire + replace_wire).hexdigest().encode())

            self.expect_line("goal discard", b"replacement discarded")
            self.expect_line("goal diff --digest", b"no staged changes")
            for command, result in (replace, rename):
                self.expect_line(command, result)
            second = sha256(prefix + replace_wire + rename_wire).hexdigest().encode()
            self.assertNotEqual(first[2], second)
            expected = b"file batch base=%d entries=2 sha256=%s" % (base, second)
            self.expect_line("goal diff --digest", expected)
            self.assertIn(b"goal child=0x", self.shell.command("goal run echo"))
            self.expect_line("wait echo", b"echo exited 0x0000000000000000")
            self.expect_line("goal commit", b"supervisor review required (use goal diff --via echo)")
            review = self.shell.command("goal diff --via echo")
            self.assertRegex(review, rb"(?m)^reviewed by supervisor=.* base=%d\r?$" % base)
            self.expect_line("goal diff --digest", expected)
            self.expect_line("goal commit", b"\x1b[32mfile changes committed\x1b[0m")
            self.expect_line("goal diff --digest", b"no staged changes")
            rows = self.expect_transaction_audit(goal, "publication-digest", 4)
            for row in rows[:2]:
                self.assertIn(b" outcome=discarded ", row)
                self.assertTrue(row.endswith(b" batch_sha256=" + first[2]), row)
            for row in rows[2:]:
                self.assertIn(b" outcome=published ", row)
                self.assertTrue(row.endswith(b" batch_sha256=" + second), row)
            self.expect_line("goal close", b"goal closed")
            self.assertEqual(self.expect_transaction_audit(goal, "publication-digest", 4, last_closed=True), rows)

    def test_agent_stages_two_exact_file_grants_in_order(self):
        for pair in (("write", "rename"), ("rename", "write"), ("write", "write")):
            with self.subTest(pair=pair), self.boot_shell():
                self.shell.command("mkdir /work")
                self.shell.command("write /work/left.txt original-left")
                self.shell.command("write /work/right.txt original-right")
                goal = self.create_goal("--publish-under /work --publish-limit 2 --require-rename-review echo")
                first, second = [
                    f'--stage-write "new {name}"' if kind == "write" else f'--stage-rename --destination {name}-final.txt'
                    for kind, name in zip(pair, ("left", "right"))
                ]
                self.expect_line(f"goal grant-file {first} /work/left.txt", b"file granted")
                self.expect_line(f"goal grant-file {second} /work/left.txt", b"cannot grant file")
                self.expect_line("goal grant-file --stage-write-limit 16 /work/right.txt", b"cannot grant file")
                self.expect_line("agent run hello --stage-file-pair write write", b"cannot start agent")
                self.expect_line(f"goal grant-file {second} /work/right.txt", b"file granted")
                wrong = "rename" if pair[0] == "write" else "write"
                self.expect_line(f"agent run hello --stage-file-pair {wrong} {pair[1]}", b"cannot start agent")
                self.expect_line("agent run hello --stage-rename a.txt --stage-rename b.txt", b"cannot start agent")
                self.expect_line("goal status", b"Ready")

                child = self.launch_agent(f"--stage-file-pair {' '.join(pair)}")
                self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                self.expect_line("cat /work/left.txt", b"original-left")
                self.expect_line("cat /work/right.txt", b"original-right")
                reviewed = self.shell.command("goal diff --via echo").splitlines()
                expected = [
                    (f'replace /work/{name}.txt with "new {name}"' if kind == "write"
                     else f"rename /work/{name}.txt -> {name}-final.txt").encode()
                    for kind, name in zip(pair, ("left", "right"))
                ]
                self.assertEqual([line for line in reviewed if line.startswith((b"replace ", b"rename "))], expected)
                if pair == ("rename", "write"):
                    self.expect_line("goal revoke-file", b"staged replacement discarded")
                    self.expect_line("goal diff", b"no staged changes")
                    self.expect_line("cat /work/left.txt", b"original-left")
                    self.expect_line("cat /work/right.txt", b"original-right")
                else:
                    self.expect_line("goal commit", b"\x1b[32mfile changes committed\x1b[0m")
                    self.expect_line("cat /work/left.txt", b"new left")
                    if pair[1] == "write":
                        self.expect_line("cat /work/right.txt", b"new right")
                    else:
                        self.expect_line("cat /work/right.txt", b"cannot open path")
                        self.expect_line("cat /work/right-final.txt", b"original-right")
                rows = self.expect_transaction_audit(goal, "publication", 2)
                self.assertTrue(all(row.endswith(b" staged_by=" + child) for row in rows), rows)
                self.expect_line("goal close", b"goal closed")

    def test_file_stage_denial_watch_coalesces_a_shell_burst(self):
        with self.boot_shell():
            self.shell.command("mkdir /work")
            self.shell.command("write /work/source.txt original")
            self.shell.command("write /outside.txt sentinel")
            goal = self.create_goal("--publish-under /work")
            arm = "goal observe --on-file-stage-denial echo --after-denials 16"
            self.assertIn(b"goal monitor=0x", self.shell.command(arm))
            status = b"file-stage-denial watch goal=%s state=%s trigger=file-stage denials=%d/16 action=notify"
            self.expect_line("goal stage-write /work/source.txt allowed", b"replacement staged")
            self.expect_line("goal observe --status", status % (goal, b"armed", 0))
            self.expect_line("goal discard", b"replacement discarded")
            for attempt in range(32):
                if attempt == 15:
                    self.expect_line("goal observe --metrics", b"watch wakeups=0 samples=0")
                if attempt != 0 and attempt % 2 == 0:
                    self.expect_line("goal stage-rename /outside.txt moved.txt", b"cannot stage rename")
                else:
                    self.expect_line("goal stage-write /outside.txt private", b"cannot stage replacement")
            self.expect_line("event", b"goal monitor exited")
            self.expect_line("goal observe --metrics", b"watch wakeups=1 samples=1")
            summary = (
                b"file-stage-denial replay goal=%s trigger=file-stage matches=32 threshold=16"
                b" overwritten=28 result=would-trigger" % goal
            )
            retained = b"first retained match operation=rename denied=outside-rename-scope caller=shell"
            opened = self.expect_line("goal observe --replay-file-stage --after-denials 16", summary)
            self.assertIn(retained, opened.splitlines())
            self.expect_line("goal close", b"goal closed")
            closed = self.expect_line("goal observe --replay-file-stage --last-closed --after-denials 16", summary)
            self.assertIn(retained, closed.splitlines())
            self.expect_line("goal observe --status", status % (goal, b"alert-queued", 32))
            self.expect_line("goal observe --metrics", b"watch wakeups=1 samples=1")
            alert = self.expect_line(
                "goal observe --collect --metrics",
                b"file-stage-denial alert goal=%s operation=replacement denied=outside-rename-scope"
                b" caller=shell suppressed=31" % goal,
            )
            self.assertNotIn(b"private", alert)
            self.assertIn(b"watch wakeups=1 samples=1", alert.splitlines())
            self.expect_line("goal observe --collect", b"no goal monitor to collect")
            self.expect_line("goal observe --metrics", b"no denial watch metrics")
            self.expect_line("cat /outside.txt", b"sentinel")
            fresh = self.create_goal("--publish-under /work")
            self.expect_line(
                "goal observe --replay-file-stage",
                b"file-stage-denial replay goal=%s trigger=file-stage matches=0 threshold=1"
                b" overwritten=0 result=below-threshold" % fresh,
            )
            self.expect_line("goal observe --replay-file-stage --last-closed --after-denials 16", summary)
            self.expect_line("goal close", b"goal closed")

    def test_file_stage_denial_watch_can_revoke_or_preview(self):
        for dry_run in (False, True):
            with self.subTest(dry_run=dry_run), self.boot_shell():
                self.shell.command("mkdir /work")
                self.shell.command("write /work/source.txt original")
                self.shell.command("write /outside.txt sentinel")
                goal = self.create_goal("--publish-under /work --require-rename-review echo")
                self.expect_line('goal grant-file --stage-write "proposed" /work/source.txt', b"file granted")
                self.agent_child_handle(self.shell.command("agent run --suspended hello --stage-write"))
                arm = "goal observe --on-file-stage-denial echo --revoke-file"
                armed = self.shell.command(arm + (" --dry-run" if dry_run else ""))
                monitor = re.search(rb"goal monitor=(0x[0-9a-f]{16})", armed)
                self.assertIsNotNone(monitor, armed)

                self.expect_line("goal stage-write /outside.txt denied", b"cannot stage replacement")
                self.expect_line("event", b"goal monitor exited")
                denial = b"operation=replacement denied=outside-rename-scope caller=shell"
                rows = self.expect_reflex_audit(goal, int(not dry_run))
                if not dry_run:
                    self.assertEqual(rows, [b"monitor=" + monitor[1] + b" " + denial
                                            + b" action=revoke-file revoked_descriptors=1 rename_discarded=no"])

                self.expect_line("agent resume", b"agent resumed")
                self.expect_line("wait hello", f"hello exited 0x{int(not dry_run):016x}".encode())
                self.expect_line("goal diff", b'replace /work/source.txt with "proposed"' if dry_run else b"no staged changes")
                self.expect_line("cat /work/source.txt", b"original")
                self.expect_line("cat /outside.txt", b"sentinel")
                alert = b"file-stage-denial alert goal=%s %s suppressed=%d action=revoke-file" % (goal, denial, int(not dry_run))
                if dry_run:
                    alert += b" mode=dry-run would_revoke_descriptors=1 would_discard_rename=no"
                self.expect_line("goal observe --collect", alert)
                self.expect_line("goal close", b"goal closed")
                self.assertEqual(self.expect_reflex_audit(goal, len(rows), last_closed=True), rows)

    def test_agent_exact_pair_rejection_leaves_no_partial_stage(self):
        for case in ("outside", "duplicate-destination", "pending-owner-change"):
            with self.subTest(case=case), self.boot_shell():
                self.shell.command("mkdir /work")
                self.shell.command("write /work/left.txt original-left")
                right = "/outside.txt" if case == "outside" else "/work/right.txt"
                self.shell.command(f"write {right} original-right")
                goal = self.create_goal("--publish-under /work --publish-limit 2 --require-rename-review echo")
                if case == "duplicate-destination":
                    self.expect_line("goal grant-file --stage-rename --destination final.txt /work/left.txt", b"file granted")
                    operations = "rename rename"
                else:
                    self.expect_line('goal grant-file --stage-write "proposed" /work/left.txt', b"file granted")
                    operations = "write rename"
                self.expect_line(f"goal grant-file --stage-rename --destination final.txt {right}", b"file granted")
                if case == "pending-owner-change":
                    self.expect_line("goal stage-rename /work/left.txt owner.txt", b"rename staged")
                if case == "outside":
                    monitor = self.shell.command("goal observe --on-file-stage-denial echo")
                    self.assertIn(b"goal monitor=0x", monitor)
                child = self.launch_agent(f"--stage-file-pair {operations}")
                self.expect_line("wait hello", b"hello exited 0x0000000000000001")
                caller = b" caller=agent caller_child=" + child

                if case == "pending-owner-change":
                    self.expect_line("goal diff", b"rename /work/left.txt -> owner.txt")
                    self.expect_transaction_audit(goal, "renames", 1)
                else:
                    self.expect_line("goal diff", b"no staged changes")
                    renames = self.expect_transaction_audit(goal, "renames", 2 if case == "duplicate-destination" else 1)
                    if case == "duplicate-destination":
                        self.assertEqual(renames, [
                            b'name="final.txt" denied=batch-aborted' + caller,
                            b'name="final.txt" denied=destination-already-staged' + caller,
                        ])
                    else:
                        self.assertEqual(renames, [b'name="final.txt" denied=outside-rename-scope' + caller])
                        self.expect_line("goal audit --replacements", b"replacement_bytes=8 denied=batch-aborted" + caller)
                        self.expect_line(
                            "goal observe --replay-file-stage --after-denials 2",
                            b"file-stage-denial replay goal=%s trigger=file-stage matches=1 threshold=2"
                            b" overwritten=0 result=below-threshold" % goal,
                        )
                        self.expect_line(
                            "goal observe --collect",
                            b"file-stage-denial alert goal=%s operation=rename denied=outside-rename-scope" % goal
                            + caller + b" suppressed=0",
                        )
                self.expect_line("cat /work/left.txt", b"original-left")
                self.expect_line(f"cat {right}", b"original-right")
                self.expect_line("cat /work/final.txt", b"cannot open path")
                self.expect_line("goal close", b"goal closed")

    def test_rename_discard_audit_after_goal_close(self):
        with self.boot_shell():
            self.expect_line("goal audit --last-closed --publication", b"no closed goal to audit")
            self.shell.command("write /draft.txt keep")
            for expires in (False, True):
                with self.subTest(expires=expires):
                    options = "--preserve-file /draft.txt"
                    if expires:
                        options += " --timeout-ms 1500"
                    goal = self.create_goal(options)
                    self.expect_line("goal stage-rename /draft.txt final.txt", b"rename staged")
                    self.expect_transaction_audit(goal, "publication", 0)
                    if expires:
                        deadline = monotonic() + SHELL_TIMEOUT
                        while b"deadline=expired" not in self.shell.command("goal status").splitlines():
                            self.assertLess(monotonic(), deadline, "The goal did not expire")
                            sleep(0.05)
                        expired = self.expect_transaction_audit(goal, "publication", 1)
                    self.expect_line("goal close", b"goal closed")
                    renames = self.expect_transaction_audit(goal, "renames", 1, last_closed=True)
                    self.assertEqual(renames, [b'name="final.txt" staged caller=shell'])
                    publication = self.expect_transaction_audit(goal, "publication", 1, last_closed=True)
                    outcome = b"discarded-by-expiry" if expires else b"discarded"
                    self.assertRegex(
                        publication[0],
                        rb'^source="/draft.txt" new_name="final.txt" base=\d+ revision=\d+'
                        rb' outcome=' + outcome + b' staged_by=shell$',
                    )
                    if expires:
                        self.assertEqual(publication, expired)
                    self.expect_line("cat /draft.txt", b"keep")
                    self.expect_line("cat /final.txt", b"cannot open path")

    @contextmanager
    def local_checkpoint_journal(self):
        with TemporaryDirectory(prefix="clavenar-checkpoint-") as directory:
            journal = Path(directory) / "checkpoint.img"
            journal.write_bytes(b"CLVCHK01".ljust(1024 * 1024, b"\0"))
            yield journal

    def open_local_checkpoint_goal(self, *, extra_options="", egress="guest-only"):
        policy = f"--egress {egress}" if egress in ("guest-only", "offline") else f"--classification {egress}"
        self.create_goal(
            f"{policy} --children 2 --allow-tool text.search@1 "
            f"--read-bytes 18 --reply-bytes 36 {extra_options}"
        )
        self.expect_line("goal grant-file --delegate-to grep --argument Hello /hello.txt", b"file granted")

    def test_local_checkpoint_read_budget_admission(self):
        with self.local_checkpoint_journal() as journal:
            original = journal.read_bytes()
            with self.boot_shell(journal) as boot:
                self.assertIn(b"agent checkpoint journal ready", boot.splitlines())
                self.open_local_checkpoint_goal(extra_options="--helper-read-bytes 17")
                self.expect_line(LOCAL_CHECKPOINT_COMMAND, b"cannot start agent")
                self.expect_line("goal status", b"Ready")
                self.expect_line("wait hello", b"no pending launch")
                budget = self.expect_line("goal budget", b"available=36 reserved=0 spent=0")
                for line in (
                    b"cpu_ms=0",
                    b"helper_cpu_ms=0 helper_cpu_limit_ms=unlimited helper_cpu_remaining_ms=unlimited",
                    b"read_bytes=0 read_limit_bytes=18 read_remaining_bytes=18",
                    b"helper_read_bytes=0 helper_read_limit_bytes=17 helper_read_remaining_bytes=17",
                ):
                    self.assertIn(line, budget.splitlines(), budget)
                self.assertEqual(journal.read_bytes(), original, "The refused launch wrote to the journal")
                self.expect_line("goal close", b"goal closed")

                paused = self.save_local_checkpoint(extra_options="--helper-read-bytes 18")
                exact_balance = b"helper_read_bytes=18 helper_read_limit_bytes=18 helper_read_remaining_bytes=0"
                self.assertIn(exact_balance, paused.splitlines())

            with self.boot_shell(journal) as boot:
                self.assertIn(b"agent checkpoint recovered (paused)", boot.splitlines())
                self.resume_guest_only_checkpoint(helper_read_limit=18)

    def test_local_checkpoint_cpu_exhaustion_before_pause(self):
        feature = "qemu-goal-cancel-reason-test"
        busy_helper = build_kernel(TARGET_DIR / feature, feature=feature)
        scenarios = (
            ("--cpu-ms 1", "wait hello", b"hello cancelled reason=cpu-budget"),
            ("--helper-cpu-ms 1", "wait --show-protected hello", b"hello exited 0x0000000000000002"),
        )
        for option, wait, completion in scenarios:
            with self.subTest(option=option), self.local_checkpoint_journal() as journal:
                original = journal.read_bytes()
                qemu_args = shell_instruction_clock(10)
                with self.boot_shell(journal, kernel=busy_helper, qemu_args=qemu_args):
                    self.open_local_checkpoint_goal(extra_options=option)
                    self.agent_child_handle(self.shell.command(LOCAL_CHECKPOINT_COMMAND))
                    self.expect_line(wait, completion)
                    if option == "--cpu-ms 1":
                        self.expect_line("goal status", b"reason=cpu-budget")
                    else:
                        balance = self.shell.command("goal budget")
                        self.assertRegex(balance, rb"(?m)^helper_cpu_ms=[0-9]+ helper_cpu_limit_ms=1 helper_cpu_remaining_ms=0\r?$")
                    self.expect_line("goal close", b"goal closed")
                self.assertEqual(journal.read_bytes(), original)
                with self.boot_shell(journal):
                    self.expect_checkpoint_unavailable()

    def save_local_checkpoint(self, *, extra_options="", egress="guest-only"):
        self.open_local_checkpoint_goal(extra_options=extra_options, egress=egress)
        launched = self.shell.command(LOCAL_CHECKPOINT_COMMAND)
        self.assertIn(b"agent=0x", launched)
        # The pause can be reported either before or after the shell prompt.
        saved = b"agent checkpoint saved (paused)\r\n"
        if saved not in launched:
            self.shell.read_until(saved, "checkpoint launch")
        self.expect_line("goal audit --reads", b"read_bytes=18")
        return self.expect_line("goal budget", b"available=0 reserved=18 spent=18")

    def prepare_paused_checkpoint(self, journal):
        with self.boot_shell(journal) as boot:
            self.assertIn(b"agent checkpoint journal ready", boot.splitlines())
            self.save_local_checkpoint()

    def hold_first_checkpoint_write(self, journal, qmp):
        self.set_journal_write_rate(qmp, 1)
        # Spend the first write allowance on an unused sector in this temporary image.
        offset = journal.stat().st_size - 512
        qmp("human-monitor-command", **{
            "command-line": f'qemu-io journal "write -P 90 {offset} 512"',
        })
        self.assertEqual(journal.read_bytes()[offset:], b"Z" * 512)

    def expect_checkpoint_write_submitted(self, trace, writes):
        deadline = monotonic() + 1
        while trace.read_bytes().count(b"virtio_blk_handle_write") < writes:
            self.assertLess(monotonic(), deadline, "The guest did not submit the checkpoint write")
            sleep(0.001)

    def expect_checkpoint_waiting_for_storage(self, trace, peer, qmp, *, submitted_writes):
        self.expect_checkpoint_write_submitted(trace, submitted_writes)
        self.expect_journal_wait_idle(trace)
        check_ethernet_echo(peer)
        stats = self.journal_stats(qmp)
        completed_writes = submitted_writes - 1
        self.assertEqual(stats["wr_operations"], completed_writes, stats)
        self.assertEqual(stats["flush_operations"], completed_writes, stats)

    @contextmanager
    def boot_with_held_checkpoint_pause(self, journal):
        trace = journal.with_suffix(".log")
        with self.boot_journal_with_network(journal, trace) as (nic, qmp, _):
            self.open_local_checkpoint_goal()
            self.hold_first_checkpoint_write(journal, qmp)
            original = journal.read_bytes()
            launched = self.shell.command(LOCAL_CHECKPOINT_COMMAND)
            self.agent_child_handle(launched)
            self.assertNotIn(b"agent checkpoint saved (paused)", launched.splitlines())
            # Measure idle time once, after the shell command whose storage wait is under test.
            self.expect_checkpoint_write_submitted(trace, 1)
            self.assertEqual(journal.read_bytes(), original)
            yield trace, nic, qmp

    def run_command_during_checkpoint_pause(self, command, trace, nic, qmp):
        data = command.encode("ascii")
        self.shell.send(data + b"\n")
        self.shell.read_until(data + b"\r\n", command)
        self.expect_checkpoint_waiting_for_storage(trace, nic, qmp, submitted_writes=1)
        self.set_journal_write_rate(qmp, 0)
        result = self.shell.read_prompt(command)
        self.assertIn(b"agent checkpoint saved (paused)", result.splitlines())
        return result

    def test_local_checkpoint_pause_storage_wait_reboot(self):
        with self.local_checkpoint_journal() as journal:
            with self.boot_with_held_checkpoint_pause(journal) as (trace, nic, qmp):
                self.expect_line("cat /hello.txt", HELLO_TEXT)
                self.expect_line("goal budget", b"available=0 reserved=18 spent=18")
                result = self.run_command_during_checkpoint_pause("wait hello", trace, nic, qmp)
                self.assertIn(b"no pending launch", result.splitlines())
                stats = self.journal_stats(qmp)
                self.assertEqual((stats["wr_operations"], stats["flush_operations"]), (1, 1))
                self.expect_line("recv --show-protected hello", b"no message")

            with self.boot_shell(journal) as boot:
                self.assertIn(b"agent checkpoint recovered (paused)", boot.splitlines())
                self.resume_guest_only_checkpoint()

    def test_local_checkpoint_pause_storage_wait_before_resume(self):
        with self.local_checkpoint_journal() as journal:
            with self.boot_with_held_checkpoint_pause(journal) as (trace, nic, qmp):
                result = self.run_command_during_checkpoint_pause("agent resume", trace, nic, qmp)
                self.assertIn(b"agent resumed", result.splitlines())
                stats = self.journal_stats(qmp)
                self.assertEqual((stats["wr_operations"], stats["flush_operations"]), (2, 2))
                self.expect_line("recv --show-protected hello", HELLO_TEXT)
                self.expect_line("recv --show-protected hello", b"no message")
                self.expect_wait_once(0)
                self.expect_line("goal budget", b"available=0 reserved=0 spent=36")
                self.expect_protected_checkpoint_reply()

    def test_local_checkpoint_pause_storage_wait_before_cancel(self):
        with self.local_checkpoint_journal() as journal:
            with self.boot_with_held_checkpoint_pause(journal) as (trace, nic, qmp):
                result = self.run_command_during_checkpoint_pause("goal cancel", trace, nic, qmp)
                self.assertIn(b"goal cancelled", result.splitlines())
                stats = self.journal_stats(qmp)
                self.assertEqual((stats["wr_operations"], stats["flush_operations"]), (2, 2))
                self.expect_line("wait hello", b"hello cancelled reason=requested")
                self.expect_line("recv --show-protected hello", b"no message")
                self.expect_line("goal budget", b"available=18 reserved=0 spent=18")

            with self.boot_shell(journal) as boot:
                self.assertIn(b"agent checkpoint cancelled", boot.splitlines())
                self.expect_checkpoint_status(b"checkpoint=cancelled journal_writes=available")
                self.expect_checkpoint_unavailable()

    def test_local_checkpoint_pause_storage_timeout_retains_cancellation(self):
        with self.local_checkpoint_journal() as journal:
            self.prepare_paused_checkpoint(journal)
            with self.boot_shell(journal):
                self.expect_line("goal cancel --checkpoint", b"agent checkpoint cancelled")

            with self.boot_with_held_checkpoint_pause(journal) as (trace, nic, qmp):
                self.expect_checkpoint_waiting_for_storage(trace, nic, qmp, submitted_writes=1)
                result = self.expect_line("wait --show-protected hello", b"hello exited 0x0000000000000002")
                self.assertRegex(
                    result,
                    rb"(?m)^agent checkpoint storage outcome unknown "
                    rb"generation=0x0000000000000003 checksum=0x[0-9a-f]{16}\r?$",
                )
                self.assertNotIn(b"agent checkpoint saved (paused)", result.splitlines())
                self.expect_line("wait --show-protected hello", b"no pending launch")
                self.expect_line("recv --show-protected hello", b"no message")
                self.expect_line("goal budget", b"available=18 reserved=0 spent=18")
                self.expect_line("goal close", b"goal closed")
                self.expect_checkpoint_status(b"checkpoint=cancelled journal_writes=unavailable")

    def test_checkpoint_flush_timeout_keeps_guest_running(self):
        with self.local_checkpoint_journal() as journal:
            self.prepare_paused_checkpoint(journal)
            with self.boot_shell(journal):
                self.expect_line("goal cancel --checkpoint", b"agent checkpoint cancelled")

            control = journal.with_suffix(".sock")
            qemu = ("-qmp", f"unix:{control},server=on,wait=off")
            with self.boot_shell(f"blkdebug::{journal}", qemu_args=qemu), qmp_session(control) as qmp:
                hold = 'qemu-io journal "break flush_to_disk checkpoint-flush"'
                self.assertEqual(qmp("human-monitor-command", **{"command-line": hold}).strip(), "")
                self.open_local_checkpoint_goal()
                launched = self.shell.command(LOCAL_CHECKPOINT_COMMAND)
                self.agent_child_handle(launched)
                waited = self.expect_line("wait --show-protected hello", b"hello exited 0x0000000000000002")
                self.assertIn(b"virtio block flush timed out", (launched + waited).splitlines())
                self.assertRegex(launched + waited, rb"agent checkpoint storage outcome unknown generation=0x0+3 checksum=")
                self.expect_line("recv --show-protected hello", b"no message")
                self.expect_line("cat /hello.txt", HELLO_TEXT)
                stats = self.journal_stats(qmp)
                self.assertEqual((stats["wr_operations"], stats["flush_operations"]), (1, 0), stats)
                self.expect_line("goal close", b"goal closed")
                self.expect_checkpoint_status(b"checkpoint=cancelled journal_writes=unavailable", generation=2)
                self.expect_line("agent status", b"attempt_failure=flush-timeout")

                resume = 'qemu-io journal "resume checkpoint-flush"'
                self.assertEqual(qmp("human-monitor-command", **{"command-line": resume}).strip(), "")
                deadline = monotonic() + 2
                while self.journal_stats(qmp)["flush_operations"] == 0:
                    self.assertLess(monotonic(), deadline, "The released checkpoint flush did not complete")
                    sleep(0.01)
                self.expect_checkpoint_status(b"checkpoint=cancelled journal_writes=unavailable", generation=2)
                self.expect_line("agent status", b"attempt_failure=flush-timeout")

            with self.boot_shell(journal, read_only=True):
                self.expect_checkpoint_status(b"checkpoint=paused egress=guest-only journal_writes=unavailable", generation=3)
                self.assertNotIn(b"attempt_failure=", self.shell.command("agent status"))

    def test_checkpoint_resume_storage_wait_live_local(self):
        with self.local_checkpoint_journal() as journal:
            trace = journal.with_suffix(".log")
            with self.boot_journal_with_network(journal, trace) as (peer, qmp, boot):
                self.assertIn(b"agent checkpoint journal ready", boot.splitlines())
                self.set_journal_write_rate(qmp, 1)
                self.save_local_checkpoint()
                pending = journal.read_bytes()
                self.shell.send(b"agent resume\n")
                self.expect_checkpoint_waiting_for_storage(trace, peer, qmp, submitted_writes=2)
                self.assertEqual(journal.read_bytes(), pending)
                self.set_journal_write_rate(qmp, 0)
                self.assertIn(b"agent resumed", self.shell.read_prompt("checkpoint flush").splitlines())
                stats = self.journal_stats(qmp)
                self.assertEqual((stats["wr_operations"], stats["flush_operations"]), (2, 2))
                self.expect_protected_checkpoint_reply()
                self.expect_line("recv --show-protected hello", HELLO_TEXT)
                self.expect_line("recv --show-protected hello", b"no message")
                self.expect_line("goal budget", b"available=0 reserved=0 spent=36")
                self.expect_line("goal close", b"goal closed")
                self.expect_checkpoint_status(b"checkpoint=completed egress=guest-only journal_writes=available")

            with self.boot_shell(journal, read_only=True):
                self.expect_checkpoint_status(b"checkpoint=completed egress=guest-only journal_writes=unavailable")
                self.expect_protected_checkpoint_reply()

    def test_checkpoint_resume_storage_timeout(self):
        with self.local_checkpoint_journal() as journal:
            self.prepare_paused_checkpoint(journal)
            trace = journal.with_suffix(".log")
            with self.boot_journal_with_network(journal, trace) as (peer, qmp, boot):
                self.assertIn(b"agent checkpoint recovered (paused)", boot.splitlines())
                self.hold_first_checkpoint_write(journal, qmp)
                start = monotonic()
                self.shell.send(b"agent resume\n")
                self.expect_checkpoint_waiting_for_storage(trace, peer, qmp, submitted_writes=1)
                result = self.shell.read_prompt("checkpoint storage timeout")
                self.assertGreaterEqual(monotonic() - start, 0.45)
                self.assertRegex(result, rb"agent checkpoint storage outcome unknown generation=0x0+2 checksum=0x[0-9a-f]+")
                self.assertIn(b"no current agent", result.splitlines())
                self.expect_line("goal status", b"no current goal")
                self.expect_line("recv --show-protected --checkpoint hello", b"no completed checkpoint reply")
                self.expect_checkpoint_status(b"checkpoint=paused egress=guest-only journal_writes=unavailable")
                check_ethernet_echo(peer)

    def prepare_cancelled_checkpoint(self, journal):
        self.prepare_paused_checkpoint(journal)
        with self.boot_shell(journal) as boot:
            self.assertIn(b"agent checkpoint recovered (paused)", boot.splitlines())
            self.expect_line("goal cancel --checkpoint", b"agent checkpoint cancelled")

    def expect_protected_checkpoint_reply(self):
        notice = b"protected checkpoint reply. Use recv --show-protected --checkpoint hello."
        denied = self.expect_line("recv --checkpoint hello", notice)
        self.assertNotIn(HELLO_TEXT, denied, "Plain checkpoint read printed the protected reply")
        shown = self.expect_line("recv --show-protected --checkpoint hello", HELLO_TEXT)
        self.assertIn(b"read_bytes=18 reply_bytes=36", shown.splitlines())

    def resume_guest_only_checkpoint(self, *, helper_read_limit=None, egress=b"guest-only"):
        self.expect_line("agent resume", b"agent checkpoint resumed")
        self.expect_line("goal status", b"egress=" + egress)
        self.expect_protected_wait()
        denied = self.expect_line("recv hello", b"protected reply pending. Use recv --show-protected.")
        self.assertNotIn(HELLO_TEXT, denied, "Plain recv printed the recovered reply")
        self.expect_line("recv --show-protected hello", HELLO_TEXT)
        self.expect_line("recv --show-protected hello", b"no message")
        self.expect_protected_checkpoint_reply()
        self.expect_wait_once(0)

        empty_history = rb"(?m)^goal=0x[0-9a-f]{16} entries=0 overwritten=0\r?$"
        self.assertRegex(self.shell.command("goal audit"), empty_history)
        reads = self.expect_line("goal audit --reads", b"read_bytes=18")
        self.assertRegex(reads, empty_history)
        budget = self.expect_line("goal budget", b"available=0 reserved=0 spent=36")
        self.expect_line("goal close", b"goal closed")
        saved_budget = self.shell.command("goal budget --last-closed")
        if helper_read_limit is None:
            limit = remaining = b"unlimited"
        else:
            limit = b"%d" % helper_read_limit
            remaining = b"%d" % (helper_read_limit - 18)
        helper_budget = b"helper_read_bytes=18 helper_read_limit_bytes=%s helper_read_remaining_bytes=%s"
        for output in (budget, saved_budget):
            self.assertIn(b"read_bytes=18 read_limit_bytes=18 read_remaining_bytes=0", output.splitlines())
            self.assertIn(helper_budget % (limit, remaining), output.splitlines())
        self.expect_line("agent resume", b"no current agent")
        return budget

    def checkpoint_payload(self, journal, sector):
        slot = journal.read_bytes()[sector * 512:(sector + 1) * 512]
        version, length, generation = unpack_from("<IIQ", slot)
        self.assertEqual(version, 1)
        self.assertGreater(generation, 0)
        self.assertEqual(crc32(slot[:-4]), unpack_from("<I", slot, len(slot) - 4)[0])
        return slot[16:16 + length]

    def test_local_checkpoint_cpu_balances_survive_reboot(self):
        qemu_args = shell_instruction_clock(10)
        with self.local_checkpoint_journal() as journal:
            with self.boot_shell(journal, qemu_args=qemu_args):
                before = self.save_local_checkpoint(
                    extra_options="--cpu-ms 100 --helper-cpu-ms 20 --helper-read-bytes 20"
                )
                self.assertIn(
                    b"helper_read_bytes=18 helper_read_limit_bytes=20 helper_read_remaining_bytes=2",
                    before.splitlines(),
                )
            paused = self.checkpoint_payload(journal, 1)
            saved_budgets = paused[LOCAL_CHECKPOINT_LEGACY_BYTES:]
            saved_cpu = saved_budgets[:LOCAL_CHECKPOINT_CPU_BYTES]
            self.assertEqual(saved_budgets[LOCAL_CHECKPOINT_CPU_BYTES:], pack("<Q", 20))
            goal_limit, goal_used, helper_limit, helper_used = unpack("<4Q", saved_cpu)
            self.assertEqual((goal_limit, helper_limit), (100_000_000, 20_000_000))
            self.assertGreater(helper_used, 0)
            self.assertLess(helper_used, goal_used)
            self.assertLess(goal_used, goal_limit)
            self.assertLess(helper_used, helper_limit)
            goal_ms = goal_used // 1_000_000
            helper_ms = helper_used // 1_000_000
            expected = (
                b"cpu_ms=%d" % goal_ms,
                b"cpu_limit_ms=100 cpu_remaining_ms=%d" % (100 - goal_ms),
                b"helper_cpu_ms=%d helper_cpu_limit_ms=20 helper_cpu_remaining_ms=%d"
                % (helper_ms, 20 - helper_ms),
            )
            for line in expected:
                self.assertIn(line, before.splitlines())

            with self.boot_shell(journal) as boot:
                self.assertIn(b"agent checkpoint recovered (paused)", boot.splitlines())
                recovered = self.resume_guest_only_checkpoint(helper_read_limit=20)
                for line in expected:
                    self.assertIn(line, recovered.splitlines())

            completed = self.checkpoint_payload(journal, 2)
            self.assertEqual(completed[LOCAL_CHECKPOINT_LEGACY_BYTES:], saved_budgets)

    def test_local_checkpoint_cpu_legacy_and_record_validation(self):
        with self.local_checkpoint_journal() as journal:
            self.prepare_paused_checkpoint(journal)
            initial = journal.read_bytes()
            legacy = self.checkpoint_payload(journal, 1)[:LOCAL_CHECKPOINT_LEGACY_BYTES]
            finite_cpu = pack("<4Q", 30_000_000, 3_500_123, 7_000_000, 1_200_456)
            finite_report = (
                b"cpu_ms=3",
                b"cpu_limit_ms=30 cpu_remaining_ms=27",
                b"helper_cpu_ms=1 helper_cpu_limit_ms=7 helper_cpu_remaining_ms=6",
            )
            scenarios = (
                ("legacy", b"", None, (
                    b"cpu_ms=0",
                    b"cpu_limit_ms=unlimited cpu_remaining_ms=unlimited",
                    b"helper_cpu_ms=0 helper_cpu_limit_ms=unlimited helper_cpu_remaining_ms=unlimited",
                )),
                ("CPU only", finite_cpu, None, finite_report),
                ("exact helper read limit", finite_cpu + pack("<Q", 18), 18, finite_report),
                ("helper read limit below usage", finite_cpu + pack("<Q", 17), None, None),
                ("short helper read limit", finite_cpu + b"\x12", None, None),
                ("inconsistent CPU usage", pack("<4Q", 30_000_000, 1_000_000, 7_000_000, 2_000_000), None, None),
                ("exhausted helper CPU", pack("<4Q", 30_000_000, 8_000_000, 7_000_000, 7_000_000), None, None),
            )
            for name, suffix, helper_read_limit, expected in scenarios:
                with self.subTest(record=name):
                    payload = legacy + suffix
                    body = (pack("<IIQ", 1, len(payload), 1) + payload).ljust(508, b"\0")
                    journal.write_bytes(initial[:512] + body + pack("<I", crc32(body)) + initial[1024:])
                    with self.boot_shell(journal) as boot:
                        if expected is None:
                            self.assertIn(b"agent checkpoint journal invalid slots", boot.splitlines())
                            self.expect_checkpoint_unavailable()
                        else:
                            self.assertIn(b"agent checkpoint recovered (paused)", boot.splitlines())
                            recovered = self.resume_guest_only_checkpoint(helper_read_limit=helper_read_limit)
                            for line in expected:
                                self.assertIn(line, recovered.splitlines())

    def test_local_checkpoint_writable_page_limit_survives_reboot(self):
        limit = 256
        ceiling = f"writable_page_limit={limit}".encode()
        with self.local_checkpoint_journal() as journal:
            empty = journal.read_bytes()
            with self.boot_shell(journal):
                self.open_local_checkpoint_goal(extra_options="--writable-pages 1")
                self.expect_line(LOCAL_CHECKPOINT_COMMAND, b"cannot start agent")
                self.expect_line("goal status", b"Ready")
                self.expect_line("goal budget", b"available=36 reserved=0 spent=0")
                self.assertEqual(self.read_goal_writable_pages(), (0, 0))
                self.assertEqual(journal.read_bytes(), empty)
                self.expect_line("goal close", b"goal closed")

                paused = self.save_local_checkpoint(extra_options=f"--writable-pages {limit} --helper-read-bytes 18")
                self.assertIn(ceiling, paused.splitlines())
                pages, helpers = self.read_goal_writable_pages()
                self.assertGreater(pages, 1)
                self.assertLessEqual(pages, limit)
                self.assertEqual(helpers, 0)

            saved = journal.read_bytes()
            payload = self.checkpoint_payload(journal, 1)
            budgets = payload[LOCAL_CHECKPOINT_LEGACY_BYTES + LOCAL_CHECKPOINT_CPU_BYTES:]
            self.assertEqual(budgets, pack("<QQ", 18, limit))
            for bad_limit, startup in ((0, b"journal invalid slots"), (1, b"recovered (paused)")):
                with self.subTest(saved_limit=bad_limit):
                    changed = payload[:-8] + pack("<Q", bad_limit)
                    slot = (pack("<IIQ", 1, len(changed), 1) + changed).ljust(508, b"\0")
                    image = saved[:512] + slot + pack("<I", crc32(slot)) + saved[1024:]
                    journal.write_bytes(image)
                    with self.boot_shell(journal) as boot:
                        self.assertIn(b"agent checkpoint " + startup, boot.splitlines())
                        self.expect_checkpoint_unavailable()
                    self.assertEqual(journal.read_bytes(), image)

            journal.write_bytes(saved)
            with self.boot_shell(journal) as boot:
                self.assertIn(b"agent checkpoint recovered (paused)", boot.splitlines())
                recovered = self.resume_guest_only_checkpoint(helper_read_limit=18)
                self.assertIn(ceiling, recovered.splitlines())
                self.assertIn(b"writable_pages=0 helper_writable_pages=0", recovered.splitlines())
                closed = self.expect_line("goal budget --last-closed", ceiling)
                self.assertIn(b"writable_pages=0 helper_writable_pages=0", closed.splitlines())

            completed = self.checkpoint_payload(journal, 2)
            self.assertEqual(completed[LOCAL_CHECKPOINT_LEGACY_BYTES:], payload[LOCAL_CHECKPOINT_LEGACY_BYTES:])
            terminal = journal.read_bytes()
            with self.boot_shell(journal, read_only=True) as boot:
                self.assertIn(b"agent checkpoint completed", boot.splitlines())
                self.expect_protected_checkpoint_reply()
            self.assertEqual(journal.read_bytes(), terminal)

    def test_local_checkpoint_helper_writable_page_limit_survives_reboot(self):
        for limit, helper_limit in ((None, 64), (512, 256)):
            with self.subTest(goal_limit=limit), self.local_checkpoint_journal() as journal:
                helper_ceiling = f"helper_writable_page_limit={helper_limit}".encode()
                options = f"--helper-writable-pages {helper_limit} --helper-read-bytes 18"
                if limit is not None:
                    options += f" --writable-pages {limit}"
                with self.boot_shell(journal):
                    paused = self.save_local_checkpoint(extra_options=options)
                    self.assertIn(helper_ceiling, paused.splitlines())
                    self.assertEqual(self.read_goal_writable_pages()[1], 0)

                payload = self.checkpoint_payload(journal, 1)
                budgets = payload[LOCAL_CHECKPOINT_LEGACY_BYTES + LOCAL_CHECKPOINT_CPU_BYTES:]
                self.assertEqual(budgets, pack("<QQQ", 18, limit or 0, helper_limit))
                paused_image = journal.read_bytes()
                zero_helper = bytearray(paused_image)
                slot = memoryview(zero_helper)[512:1024]
                slot[16 + len(payload) - 8:16 + len(payload)] = bytes(8)
                slot[-4:] = pack("<I", crc32(slot[:-4]))
                journal.write_bytes(zero_helper)
                self.expect_checkpoint_history_rejected(journal, error=b"invalid slots")
                journal.write_bytes(paused_image)

                with self.boot_shell(journal) as boot:
                    self.assertIn(b"agent checkpoint recovered (paused)", boot.splitlines())
                    resumed = self.resume_guest_only_checkpoint(helper_read_limit=18)
                    closed = self.expect_line("goal budget --last-closed", helper_ceiling)
                    for report in (resumed, closed):
                        self.assertIn(helper_ceiling, report.splitlines())
                        self.assertIn(b"writable_pages=0 helper_writable_pages=0", report.splitlines())
                        if limit is not None:
                            self.assertIn(f"writable_page_limit={limit}".encode(), report.splitlines())

                completed = self.checkpoint_payload(journal, 2)
                self.assertEqual(completed[LOCAL_CHECKPOINT_LEGACY_BYTES:], payload[LOCAL_CHECKPOINT_LEGACY_BYTES:])
                altered = bytearray(journal.read_bytes())
                slot = memoryview(altered)[1024:1536]
                slot[16 + len(completed) - 8:16 + len(completed)] = pack("<Q", helper_limit + 1)
                slot[-4:] = pack("<I", crc32(slot[:-4]))
                journal.write_bytes(altered)
                self.expect_checkpoint_history_rejected(journal)

    def expect_checkpoint_status(self, status, *, generation=None):
        output = self.expect_line("agent status", status)
        self.assertNotIn(HELLO_TEXT, output)
        self.assertNotIn(HOST_SEARCH_TEXT, output)
        if generation is not None:
            self.assertIn(f"checkpoint_generation={generation:#018x}".encode(), output.splitlines())

    def test_recovered_local_checkpoint_status(self):
        with self.local_checkpoint_journal() as journal:
            self.prepare_paused_checkpoint(journal)
            paused = journal.read_bytes()

            for read_only, writes in ((False, b"available"), (True, b"unavailable")):
                with self.subTest(read_only=read_only):
                    with self.boot_shell(journal, read_only=read_only) as boot:
                        self.assertIn(b"agent checkpoint recovered (paused)", boot.splitlines())
                        self.expect_checkpoint_status(
                            b"checkpoint=paused egress=guest-only journal_writes=" + writes,
                            generation=1,
                        )
                        self.expect_line("goal status", b"no current goal")
                    self.assertEqual(journal.read_bytes(), paused, "The status query changed the journal")

    def test_offline_checkpoint_recovery(self):
        with self.local_checkpoint_journal() as journal:
            with self.boot_shell(journal):
                self.save_local_checkpoint(egress="offline")
            self.assertEqual(self.checkpoint_payload(journal, 1)[0], 0x41)
            with self.boot_shell(journal):
                self.expect_checkpoint_status(b"checkpoint=paused egress=offline journal_writes=available")
                self.expect_line("agent resume", b"agent checkpoint resumed")
                self.expect_line("goal status", b"egress=offline")
                self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                self.expect_line("recv hello", HELLO_TEXT)
                self.expect_line("goal close", b"goal closed")
            completed = journal.read_bytes()
            self.assertEqual(self.checkpoint_payload(journal, 2)[0], 0x43)
            with self.boot_shell(journal, read_only=True):
                self.expect_checkpoint_status(b"checkpoint=completed egress=offline journal_writes=unavailable")
            self.assertEqual(journal.read_bytes(), completed)

    def test_offline_checkpoint_rejects_changed_or_mixed_policy(self):
        with self.local_checkpoint_journal() as journal:
            with self.boot_shell(journal):
                self.save_local_checkpoint(egress="offline")
            with self.boot_shell(journal):
                self.expect_line("agent resume", b"agent checkpoint resumed")
            original = journal.read_bytes()
            for tag in (0x03, 0x83, 0xC3):
                with self.subTest(tag=tag):
                    changed = bytearray(original)
                    terminal = memoryview(changed)[1024:1536]
                    self.assertEqual(terminal[16], 0x43)
                    terminal[16] = tag
                    terminal[-4:] = pack("<I", crc32(terminal[:-4]))
                    modified = journal.with_name(f"offline-policy-{tag:02x}.img")
                    modified.write_bytes(changed)
                    error = b"invalid slots" if tag == 0xC3 else b"invalid generation"
                    self.expect_checkpoint_history_rejected(modified, error=error)

    def test_confidential_checkpoint_recovery(self):
        with self.local_checkpoint_journal() as journal:
            with self.boot_shell(journal):
                for flags in ("--classification confidential --egress offline",
                              "--egress offline --classification confidential"):
                    self.assertIn(b"usage: goal create", self.shell.command(f"goal create {flags}"))
                self.expect_line("goal status", b"no current goal")
                self.save_local_checkpoint(egress="confidential")
                self.expect_line("goal status", b"egress=confidential")
            self.assertEqual(self.checkpoint_payload(journal, 1)[0], 0x21)
            with self.boot_shell(journal):
                self.expect_checkpoint_status(b"checkpoint=paused egress=confidential journal_writes=available", generation=1)
                self.resume_guest_only_checkpoint(egress=b"confidential")
            completed = journal.read_bytes()
            self.assertEqual(self.checkpoint_payload(journal, 2)[0], 0x23)
            with self.boot_shell(journal, read_only=True):
                self.expect_checkpoint_status(b"checkpoint=completed egress=confidential journal_writes=unavailable", generation=2)
                self.expect_protected_checkpoint_reply()
            self.assertEqual(journal.read_bytes(), completed)

            downgraded = bytearray(completed)
            terminal = memoryview(downgraded)[1024:1536]
            terminal[16] = 3  # Grant-controlled result with an otherwise valid checksum.
            terminal[-4:] = pack("<I", crc32(terminal[:-4]))
            modified = journal.with_name("changed-classification.img")
            modified.write_bytes(downgraded)
            self.expect_checkpoint_history_rejected(modified)

    def test_internal_classification_restricts_channels(self):
        with self.local_checkpoint_journal() as journal:
            original = journal.read_bytes()
            with self.boot_shell(journal):
                payload = b"Hello from the Internal file"
                write = "write --internal /internal.txt "
                echoed = self.expect_line(write + payload.decode("ascii"), write.encode("ascii"))
                self.assertNotIn(payload, echoed)
                self.expect_line("cat /internal.txt", b"protected file. Use cat --show-protected.")
                self.assertNotIn(b"internal.txt", self.shell.command("ls /").splitlines())
                self.create_goal("")
                self.expect_line("goal grant-file /internal.txt", b"cannot grant file")
                self.expect_line("goal close", b"goal closed")
                self.create_goal("--classification internal --children 2 --allow-tool text.search@1 "
                                 "--read-bytes 32 --reply-bytes 1056")
                self.expect_line("agent run --checkpoint hello --mcp-call",
                                 b"external checkpoint denied by Internal policy")
                self.expect_line("goal audit --egress", b"operation=mcp-call denied=internal caller=shell")
                self.expect_line("goal grant-file --delegate-to grep --argument Hello /internal.txt", b"file granted")
                self.launch_agent("--mock find-greeting@4")
                self.expect_protected_wait()
                self.expect_line("recv hello", b"protected reply pending. Use recv --show-protected.")
                self.expect_line("recv --show-protected hello", payload)
                self.expect_line("goal close", b"goal closed")
                self.assertEqual(journal.read_bytes(), original)
                self.save_local_checkpoint(egress="internal")
            self.assertEqual(self.checkpoint_payload(journal, 1)[0], 0xA1)
            with self.boot_shell(journal):
                self.expect_checkpoint_status(b"checkpoint=paused egress=internal journal_writes=available")
                self.resume_guest_only_checkpoint(egress=b"internal")
            self.assertEqual(self.checkpoint_payload(journal, 2)[0], 0xA3)
            with self.boot_shell(journal, read_only=True):
                self.expect_checkpoint_status(b"checkpoint=completed egress=internal journal_writes=unavailable")
                self.expect_protected_checkpoint_reply()

    def test_secret_goals_keep_checkpoint_and_input_in_ram(self):
        with self.local_checkpoint_journal() as journal:
            original = journal.read_bytes()
            with self.boot_shell(journal) as boot:
                self.assertIn(b"agent checkpoint journal ready", boot.splitlines())
                self.open_local_checkpoint_goal(egress="secret")
                self.expect_line("goal status", b"egress=secret")
                self.expect_line(LOCAL_CHECKPOINT_COMMAND, b"checkpoint denied by Secret policy")
                self.expect_line("goal audit --egress", b"operation=checkpoint-save denied=secret caller=shell")
                self.expect_line("goal budget", b"available=36 reserved=0 spent=0")
                self.expect_line("goal close", b"goal closed")

                write = "write --secret /sealed.txt "
                payload = b"Hello from Clavenar"
                echoed = self.expect_line(write + payload.decode("ascii"), write.encode("ascii"))
                self.assertNotIn(payload, echoed)
                self.expect_line("cat /sealed.txt", b"protected file. Use cat --show-protected.")
                self.expect_line("write --confidential /sealed.txt replacement", b"cannot open path")
                self.create_goal("--classification confidential")
                self.expect_line("goal grant-file /sealed.txt", b"cannot grant file")
                self.expect_line("goal audit --file-grants", b"mode=read denied=protected-source caller=shell")
                self.expect_line("goal close", b"goal closed")

                self.create_goal("--classification secret --children 2 --allow-tool text.search@1 "
                                 "--read-bytes 21 --reply-bytes 1045")
                self.expect_line("goal grant-file --delegate-to grep --argument Hello /sealed.txt", b"file granted")
                self.launch_agent("--mock find-greeting@4")
                self.expect_protected_wait()
                self.expect_line("recv hello", b"protected reply pending. Use recv --show-protected.")
                self.expect_line("recv --show-protected hello", payload)
                self.expect_line("goal close", b"goal closed")
            self.assertEqual(journal.read_bytes(), original)
            with self.boot_shell(journal, read_only=True):
                self.expect_line("cat --show-protected /sealed.txt", b"cannot open path")

    def test_guest_only_checkpoint_recovery(self):
        with self.local_checkpoint_journal() as journal:
            self.prepare_paused_checkpoint(journal)
            with self.boot_shell(journal) as boot:
                self.assertIn(b"agent checkpoint recovered (paused)", boot.splitlines())
                self.resume_guest_only_checkpoint()
            completed = journal.read_bytes()
            changed = bytearray(completed)
            sector_bytes = 512
            terminal = memoryview(changed)[2 * sector_bytes:3 * sector_bytes]
            self.assertEqual(terminal[16], 0x83)  # Completed with guest-only policy.
            terminal[16] = 3
            terminal[-4:] = pack("<I", crc32(terminal[:-4]))
            changed_journal = journal.with_name("changed-completion-policy.img")
            changed_journal.write_bytes(changed)
            self.expect_checkpoint_history_rejected(changed_journal)

            with self.boot_shell(journal, read_only=True) as boot:
                self.assertIn(b"agent checkpoint completed", boot.splitlines())
                self.expect_checkpoint_status(b"checkpoint=completed egress=guest-only journal_writes=unavailable")
                self.expect_protected_checkpoint_reply()
                self.expect_line("agent resume", b"no current agent")
                self.expect_line("goal status", b"no current goal")
            self.assertEqual(journal.read_bytes(), completed, "The read-only queries changed the journal")

    def test_rejected_checkpoint_journal_resets_block_transport(self):
        def block_status(qmp):
            def read_word(address):
                reply = qmp("human-monitor-command", **{"command-line": f"xp /1wx {address:#x}"})
                return int(reply.rsplit(":", 1)[1], 16)

            windows = range(0x10001000, 0x10009000, 0x1000)
            (block,) = [base for base in windows if read_word(base + 0x08) == 2]
            return read_word(block + 0x70)

        with self.local_checkpoint_journal() as journal:
            self.prepare_cancelled_checkpoint(journal)
            trace = journal.with_suffix(".trace")
            with self.boot_journal_with_network(journal, trace) as (_, qmp, boot):
                self.assertIn(b"agent checkpoint cancelled", boot.splitlines())
                self.assertEqual(block_status(qmp), 0x0F)

            image = bytearray(journal.read_bytes())
            sector = 512
            image[sector:2 * sector] = bytes(sector)
            journal.write_bytes(image)
            with self.boot_journal_with_network(journal, trace) as (peer, qmp, boot):
                self.assertIn(b"agent checkpoint journal invalid generation", boot.splitlines())
                self.assertEqual(block_status(qmp), 0)
                self.expect_checkpoint_unavailable()
                check_ethernet_echo(peer)
            self.assertEqual(journal.read_bytes(), image)

    def expect_checkpoint_unavailable(self, resume_reason=b"no current agent"):
        resumed = self.expect_line("agent resume", resume_reason)
        self.assertNotIn(HELLO_TEXT, resumed)
        self.expect_line("goal status", b"no current goal")
        for command in ("recv --checkpoint hello", "recv --show-protected --checkpoint hello"):
            reply = self.expect_line(command, b"no completed checkpoint reply")
            self.assertNotIn(HELLO_TEXT, reply)

    def expect_checkpoint_history_rejected(self, journal, *, error=b"invalid generation"):
        image = journal.read_bytes()
        with self.boot_shell(journal) as boot:
            self.assertIn(b"agent checkpoint journal " + error, boot.splitlines())
            self.expect_checkpoint_unavailable()
        self.assertEqual(journal.read_bytes(), image)

    def test_guest_only_checkpoint_cancellation(self):
        with self.local_checkpoint_journal() as journal:
            with self.boot_shell(journal) as boot:
                self.assertIn(b"agent checkpoint journal ready", boot.splitlines())
                self.save_local_checkpoint()
                self.expect_line("goal cancel", b"goal cancelled")
                self.expect_line("goal budget", b"available=18 reserved=0 spent=18")
                reply = self.expect_line("recv --show-protected hello", b"no message")
                self.assertNotIn(HELLO_TEXT, reply)
                self.expect_line("goal close", b"goal closed")
                self.expect_line("wait hello", b"hello cancelled reason=requested")
                self.expect_line("wait hello", b"no pending launch")

            cancelled = journal.read_bytes()
            # Give resume a writable journal, as in the successful recovery case.
            with self.boot_shell(journal, read_only=False) as boot:
                self.assertIn(b"agent checkpoint cancelled", boot.splitlines())
                self.expect_checkpoint_unavailable()
            self.assertEqual(journal.read_bytes(), cancelled, "Cancelled checkpoint requests changed the journal")

    def test_checkpoint_cancellation_storage_wait_live_local(self):
        with self.local_checkpoint_journal() as journal:
            trace = journal.with_suffix(".log")
            with self.boot_journal_with_network(journal, trace) as (nic, qmp, boot):
                self.assertIn(b"agent checkpoint journal ready", boot.splitlines())
                self.set_journal_write_rate(qmp, 1)
                self.save_local_checkpoint()
                paused = journal.read_bytes()
                self.shell.send(b"goal cancel\n")
                self.expect_checkpoint_waiting_for_storage(trace, nic, qmp, submitted_writes=2)
                self.assertEqual(journal.read_bytes(), paused)

                self.set_journal_write_rate(qmp, 0)
                result = self.shell.read_prompt("live checkpoint cancellation flush")
                self.assertIn(b"goal cancelled", result.splitlines())
                stats = self.journal_stats(qmp)
                self.assertEqual((stats["wr_operations"], stats["flush_operations"]), (2, 2))
                self.expect_line("goal budget", b"available=18 reserved=0 spent=18")
                self.expect_line("wait hello", b"hello cancelled reason=requested")
                self.expect_line("wait hello", b"no pending launch")
                self.expect_line("recv --show-protected hello", b"no message")

            with self.boot_shell(journal) as boot:
                self.assertIn(b"agent checkpoint cancelled", boot.splitlines())
                self.expect_checkpoint_status(b"checkpoint=cancelled journal_writes=available")
                self.expect_checkpoint_unavailable()

    def test_checkpoint_cancellation_storage_timeout(self):
        with self.local_checkpoint_journal() as journal:
            self.prepare_paused_checkpoint(journal)
            trace = journal.with_suffix(".log")
            with self.boot_journal_with_network(journal, trace) as (nic, qmp, boot):
                self.assertIn(b"agent checkpoint recovered (paused)", boot.splitlines())
                self.hold_first_checkpoint_write(journal, qmp)
                start = monotonic()
                self.shell.send(b"goal cancel --checkpoint\n")
                self.expect_checkpoint_waiting_for_storage(trace, nic, qmp, submitted_writes=1)
                result = self.shell.read_prompt("checkpoint cancellation storage deadline")
                self.assertGreaterEqual(monotonic() - start, 0.45)
                self.assertIn(b"virtio block timed out", result.splitlines())
                self.assertRegex(
                    result,
                    rb"(?m)^agent checkpoint storage outcome unknown "
                    rb"generation=0x0000000000000002 checksum=0x[0-9a-f]{16}\r?$",
                )
                self.assertIn(b"checkpoint cancellation unconfirmed", result.splitlines())
                self.assertNotIn(b"agent checkpoint cancelled", result.splitlines())
                self.expect_checkpoint_status(b"checkpoint=paused egress=guest-only journal_writes=unavailable")
                self.expect_line("goal cancel --checkpoint", b"checkpoint journal writes unavailable")
                self.expect_checkpoint_unavailable(b"checkpoint journal writes unavailable")

    def test_live_checkpoint_cancel_reports_storage_failure(self):
        with self.local_checkpoint_journal() as journal:
            trace = journal.with_suffix(".log")
            with self.boot_journal_with_network(journal, trace) as (nic, qmp, _):
                self.set_journal_write_rate(qmp, 1)
                self.save_local_checkpoint()
                before = self.shell.command("agent status")
                self.assertIn(b"Suspended child=", before)
                self.shell.send(b"goal cancel\n")
                self.expect_checkpoint_waiting_for_storage(trace, nic, qmp, submitted_writes=2)
                result = self.shell.read_prompt("live checkpoint cancellation timeout")
                self.assertIn(b"checkpoint cancellation unconfirmed", result.splitlines())
                self.assertNotIn(b"goal cancelled", result.splitlines())
                self.assertEqual(self.shell.command("agent status"), before)
                self.expect_line("goal budget", b"available=0 reserved=18 spent=18")
                self.expect_line("goal cancel", b"checkpoint journal writes unavailable")

    def test_cancel_recovered_guest_only_checkpoint(self):
        with self.local_checkpoint_journal() as journal:
            self.prepare_paused_checkpoint(journal)
            paused = journal.read_bytes()

            with self.boot_shell(journal, read_only=True) as boot:
                self.assertIn(b"agent checkpoint recovered (paused)", boot.splitlines())
                self.expect_line("agent resume", b"checkpoint journal writes unavailable")
                self.expect_line("goal cancel --checkpoint", b"checkpoint journal writes unavailable")
                self.expect_line("goal status", b"no current goal")
            self.assertEqual(journal.read_bytes(), paused, "The read-only attempt changed the journal")

            with self.boot_shell(journal) as boot:
                self.assertIn(b"agent checkpoint recovered (paused)", boot.splitlines())
                self.expect_line("goal cancel", b"no current goal")
                self.assertIn(b"goal created 0x", self.shell.command("goal create"))
                self.expect_line("agent status", b"no current agent")
                self.expect_line(
                    "goal cancel --checkpoint", b"close the current goal before cancelling a checkpoint",
                )
                self.expect_line("goal status", b"Ready")
                self.expect_line("goal close", b"goal closed")
                self.expect_line("goal cancel --checkpoint", b"agent checkpoint cancelled")
                self.expect_line("goal status", b"no current goal")
            cancelled = journal.read_bytes()
            self.assertNotEqual(cancelled, paused, "Cancellation did not record a terminal state")

            with self.boot_shell(journal, read_only=False) as boot:
                self.assertIn(b"agent checkpoint cancelled", boot.splitlines())
                self.expect_checkpoint_status(b"checkpoint=cancelled journal_writes=available")
                self.expect_checkpoint_unavailable()
                self.expect_line("goal cancel --checkpoint", b"no pending checkpoint")
            self.assertEqual(journal.read_bytes(), cancelled, "Cancelled checkpoint requests changed the journal")

    def test_reuse_cancelled_local_checkpoint(self):
        sector_bytes = 512
        terminal_start = 2 * sector_bytes
        with self.local_checkpoint_journal() as journal:
            self.prepare_cancelled_checkpoint(journal)
            cancelled = journal.read_bytes()

            with self.boot_shell(journal, read_only=True) as boot:
                self.assertIn(b"agent checkpoint cancelled", boot.splitlines())
                self.open_local_checkpoint_goal()
                self.expect_line(LOCAL_CHECKPOINT_COMMAND, b"cannot start agent")
            self.assertEqual(journal.read_bytes(), cancelled)

            with self.boot_shell(journal) as boot:
                self.assertIn(b"agent checkpoint cancelled", boot.splitlines())
                self.expect_checkpoint_unavailable()
                self.save_local_checkpoint()
            paused = journal.read_bytes()
            self.assertEqual(paused[terminal_start:], cancelled[terminal_start:])
            self.assertEqual(int.from_bytes(paused[sector_bytes + 8:sector_bytes + 16], "little"), 3)

            unpaired = bytearray(paused)
            unpaired[terminal_start:terminal_start + sector_bytes] = bytes(sector_bytes)
            unpaired_journal = journal.with_name("unpaired-checkpoint.img")
            unpaired_journal.write_bytes(unpaired)
            with self.boot_shell(unpaired_journal) as boot:
                self.assertIn(b"agent checkpoint journal invalid generation", boot.splitlines())
                self.expect_checkpoint_unavailable()
            self.assertEqual(unpaired_journal.read_bytes(), unpaired)

            with self.boot_shell(journal) as boot:
                self.assertIn(b"agent checkpoint recovered (paused)", boot.splitlines())
                self.expect_checkpoint_status(b"checkpoint=paused egress=guest-only journal_writes=available")
                self.resume_guest_only_checkpoint()
            completed = journal.read_bytes()
            self.assertEqual(completed[:terminal_start], paused[:terminal_start])
            self.assertEqual(int.from_bytes(completed[terminal_start + 8:terminal_start + 16], "little"), 4)

            with self.boot_shell(journal) as boot:
                self.assertIn(b"agent checkpoint completed", boot.splitlines())
                self.expect_protected_checkpoint_reply()
                self.expect_line("agent resume", b"no current agent")
                self.open_local_checkpoint_goal()
                self.expect_line(LOCAL_CHECKPOINT_COMMAND, b"cannot start agent")
            self.assertEqual(journal.read_bytes(), completed)

    def test_checkpoint_slot_read_error_blocks_recovery(self):
        with self.local_checkpoint_journal() as journal:
            self.prepare_paused_checkpoint(journal)
            paused = journal.read_bytes()
            config = journal.with_suffix(".blkdebug")
            config.write_text('[inject-error]\nevent = "read_aio"\nsector = "2"\nerrno = "5"\n')
            with self.boot_shell(f"blkdebug:{config}:{journal}") as boot:
                self.assertIn(b"agent checkpoint journal read failed", boot.splitlines())
                self.assertNotIn(b"agent checkpoint recovered (paused)", boot.splitlines())
                self.expect_checkpoint_unavailable()
            self.assertEqual(journal.read_bytes(), paused)

    def test_reuse_cancelled_local_checkpoint_write_error(self):
        with self.local_checkpoint_journal() as journal:
            self.prepare_cancelled_checkpoint(journal)
            cancelled = journal.read_bytes()
            config = journal.with_suffix(".blkdebug")
            config.write_text('[inject-error]\nevent = "write_aio"\nerrno = "5"\n')

            with self.boot_shell(f"blkdebug:{config}:{journal}") as boot:
                self.assertIn(b"agent checkpoint cancelled", boot.splitlines())
                self.open_local_checkpoint_goal()
                launched = self.shell.command(LOCAL_CHECKPOINT_COMMAND)
                self.assertIn(b"agent=0x", launched)
                unconfirmed = b"agent checkpoint storage outcome unknown generation=0x0000000000000003 checksum="
                if unconfirmed not in launched:
                    launched += self.shell.read_until(unconfirmed, "reused checkpoint write")
                    self.shell.read_until(b"\r\n", "reused checkpoint write")
                self.assertNotIn(b"agent checkpoint saved (paused)", launched)
                self.expect_protected_wait()
                self.expect_wait_once(2)
                self.expect_line("recv --show-protected hello", b"no message")
                self.expect_line("goal budget", b"available=18 reserved=0 spent=18")
                self.expect_line("goal close", b"goal closed")
                self.expect_checkpoint_status(b"checkpoint=cancelled journal_writes=unavailable")
                self.expect_checkpoint_unavailable()
            self.assertEqual(journal.read_bytes(), cancelled, "The rejected write changed the cancelled journal")

            with self.boot_shell(journal) as boot:
                self.assertIn(b"agent checkpoint cancelled", boot.splitlines())
                self.expect_checkpoint_unavailable()
                self.save_local_checkpoint()

    def expect_checkpoint_cancellation_unconfirmed(self, journal, event):
        config = journal.with_suffix(".blkdebug")
        config.write_text(f'[inject-error]\nevent = "{event}"\nerrno = "5"\n')
        with self.boot_shell(f"blkdebug:{config}:{journal}") as boot:
            self.assertIn(b"agent checkpoint recovered (paused)", boot.splitlines())
            output = self.expect_line("goal cancel --checkpoint", b"checkpoint cancellation unconfirmed")
            failure = {"write_aio": b"virtio block write failed", "flush_to_disk": b"virtio block flush failed"}
            self.assertIn(failure[event], output.splitlines())
            self.assertRegex(
                output,
                rb"(?m)^agent checkpoint storage outcome unknown "
                rb"generation=0x0000000000000002 checksum=0x[0-9a-f]{16}\r?$",
            )
            self.assertNotIn(b"agent checkpoint cancelled", output.splitlines())
            self.assertNotIn(HELLO_TEXT, output)
            self.expect_checkpoint_status(
                b"checkpoint=paused egress=guest-only journal_writes=unavailable",
                generation=1,
            )
            attempt = re.search(rb"generation=(0x[0-9a-f]{16}) checksum=(0x[0-9a-f]{16})", output)
            self.expect_line("agent status", b"checkpoint_journal_state=outcome-unknown "
                             b"attempted_generation=%s attempted_checksum=%s" % (attempt[1], attempt[2]))
            cause = {"write_aio": b"write-error", "flush_to_disk": b"flush-error"}
            self.expect_line("agent status", b"attempt_failure=" + cause[event])
            self.expect_checkpoint_unavailable(b"checkpoint journal writes unavailable")

    def test_recovered_checkpoint_cancellation_write_error(self):
        with self.local_checkpoint_journal() as journal:
            self.prepare_paused_checkpoint(journal)
            paused = journal.read_bytes()
            self.expect_checkpoint_cancellation_unconfirmed(journal, "write_aio")
            self.assertEqual(journal.read_bytes(), paused, "The rejected write changed the paused checkpoint")

            with self.boot_shell(journal) as boot:
                self.assertIn(b"agent checkpoint recovered (paused)", boot.splitlines())
                self.expect_line("goal cancel --checkpoint", b"agent checkpoint cancelled")
            with self.boot_shell(journal) as boot:
                self.assertIn(b"agent checkpoint cancelled", boot.splitlines())
                self.expect_checkpoint_unavailable()

    def test_recovered_checkpoint_cancellation_flush_error(self):
        with self.local_checkpoint_journal() as journal:
            self.prepare_paused_checkpoint(journal)
            paused = journal.read_bytes()
            self.expect_checkpoint_cancellation_unconfirmed(journal, "flush_to_disk")
            cancelled = journal.read_bytes()
            self.assertNotEqual(cancelled, paused, "The flush fixture should preserve the completed write")

            with self.boot_shell(journal, read_only=False) as boot:
                self.assertIn(b"agent checkpoint cancelled", boot.splitlines())
                self.expect_checkpoint_status(b"checkpoint=cancelled journal_writes=available", generation=2)
                self.expect_checkpoint_unavailable()
            self.assertEqual(journal.read_bytes(), cancelled, "Cancelled checkpoint requests changed the journal")

    def test_damaged_checkpoint_cancellation_record(self):
        sector_bytes = 512
        terminal_start = 2 * sector_bytes
        # The last four bytes of sector 2 hold the terminal record's CRC-32.
        checksum_offset = terminal_start + sector_bytes - 4

        with self.local_checkpoint_journal() as journal:
            self.prepare_paused_checkpoint(journal)
            paused = journal.read_bytes()
            with self.boot_shell(journal) as boot:
                self.assertIn(b"agent checkpoint recovered (paused)", boot.splitlines())
                self.expect_line("goal cancel --checkpoint", b"agent checkpoint cancelled")

            cancelled = journal.read_bytes()
            self.assertEqual(
                cancelled[:terminal_start], paused[:terminal_start], "The earlier paused record must remain intact",
            )
            damaged = bytearray(cancelled)
            damaged[checksum_offset] ^= 1
            damaged_journal = journal.with_name("damaged-checkpoint.img")
            damaged_journal.write_bytes(damaged)

            with self.boot_shell(damaged_journal, read_only=False) as boot:
                self.assertIn(b"agent checkpoint journal invalid slots", boot.splitlines())
                self.assertNotIn(b"agent checkpoint recovered (paused)", boot.splitlines())
                status = self.expect_line("agent status", b"no current agent")
                self.assertNotIn(b"checkpoint=", status)
                self.expect_checkpoint_unavailable()
            self.assertEqual(damaged_journal.read_bytes(), damaged, "Recovery changed the damaged journal")

            unpaired = bytearray(cancelled)
            unpaired[sector_bytes:terminal_start] = bytes(sector_bytes)
            unpaired_journal = journal.with_name("unpaired-cancellation.img")
            unpaired_journal.write_bytes(unpaired)
            self.expect_checkpoint_history_rejected(unpaired_journal)

            with self.boot_shell(journal) as boot:
                self.assertIn(b"agent checkpoint cancelled", boot.splitlines())
                self.expect_checkpoint_unavailable()

    def launch_host_plan(self, options=""):
        self.create_goal(
            f"--children 2 --allow-tool text.search@1 --read-bytes 18 --reply-bytes 1042 {options}".rstrip()
        )
        self.expect_line("goal grant-file --delegate-to grep --argument Hello /hello.txt", b"file granted")
        return self.launch_agent("--mock find-greeting@5")

    @contextmanager
    def boot_controlled_bridge(self, directory, *, checkpoint=None, trace=None, qemu_args=(),
                               pass_fds=(), kernel=KERNEL):
        path = Path(directory) / "bridge.sock"
        args = ("-chardev", f"socket,id=bridge,path={path},server=off",
                "-device", virtio(ARCH, "serial", "max_ports=1"), "-device", "virtconsole,chardev=bridge,nr=0")
        if checkpoint is None and ARCH == "rv64":
            args += ("-global", "virtio-mmio.force-legacy=off")
        if trace is not None:
            args += ("-cpu", "rv64,sstc=false", "-d", "int", "-D", str(trace))
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.settimeout(5)
            listener.bind(str(path))
            listener.listen(1)
            with closing(QemuShell(checkpoint, kernel=kernel, qemu_args=args + qemu_args,
                                   pass_fds=pass_fds)) as self.shell:
                peer, _ = listener.accept()
                with peer, peer.makefile("rb") as wire:
                    peer.settimeout(5)
                    self.assertEqual(wire.read(4), b"PING")
                    peer.sendall(b"PONG")
                    self.assertIn(b"host bridge ready", self.shell.read_prompt("boot").splitlines())
                    yield peer, wire

    def read_bridge_request(self, wire, selector):
        length = wire.read(1)
        self.assertTrue(length, "The bridge closed before the guest sent its request")
        request = bridge.decode_request(length + wire.read(length[0] - 1))
        self.assertEqual(request.selector, selector)
        return request

    def test_organizer_staging_requires_a_collected_search_decision(self):
        feature = "qemu-organizer-policy-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        with TemporaryDirectory(prefix="clavenar-organizer-policy-") as directory:
            with self.boot_controlled_bridge(directory, kernel=kernel) as (peer, wire):
                self.shell.command("write /source.txt keep")
                for action in (bridge.SKIP, bridge.SEARCH_GREETING):
                    with self.subTest(action=action):
                        goal = self.create_goal("--require-rename-review echo --preserve-file /source.txt")
                        self.expect_line("goal grant-file --stage-rename --destination final.txt /source.txt",
                                         b"file granted")
                        child = self.launch_agent("--plan organize-file@2")
                        request = self.read_bridge_request(wire, bridge.ORGANIZER_PLAN)
                        self.assertEqual((request.goal_id, request.launch_id), (int(goal, 16), int(child, 16)))
                        caller = b" caller=agent caller_child=" + child
                        prefix = b'name="final.txt"'
                        self.assertEqual(self.expect_transaction_audit(goal, "renames", 1),
                                         [prefix + b" denied=plan-required" + caller])
                        self.expect_line("goal diff", b"no staged changes")

                        peer.sendall(bridge.encode_reply(request, bridge.Reply(action)))
                        status = 0 if action == bridge.SEARCH_GREETING else 1
                        self.expect_line("wait hello", f"hello exited 0x{status:016x}".encode())
                        audit = self.expect_transaction_audit(goal, "renames", 2)
                        second = b" staged" if status == 0 else b" denied=plan-required"
                        self.assertEqual(audit, [
                            prefix + b" denied=plan-required" + caller,
                            prefix + second + caller,
                        ])
                        self.expect_line("cat /source.txt", b"keep")
                        self.expect_line("cat /final.txt", b"cannot open path")
                        if status == 0:
                            self.expect_line("goal diff --via echo", b"rename /source.txt -> final.txt")
                            self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
                            self.expect_line("cat /final.txt", b"keep")
                        else:
                            self.expect_line("goal diff", b"no staged changes")
                        self.expect_line("goal close", b"goal closed")

    def test_pinned_search_definition_cannot_stage_file_effects(self):
        feature = "qemu-organizer-policy-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        with self.boot_shell(kernel=kernel):
            self.shell.command("write /source.txt original")
            for grant in ("--stage-rename --destination final.txt", '--stage-write "proposed"'):
                with self.subTest(grant=grant):
                    goal = self.create_goal("")
                    self.expect_line(f"goal grant-file {grant} /source.txt", b"file granted")
                    child = self.launch_agent("--mock find-greeting@2")
                    self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                    denial = b" denied=definition-effect-denied caller=agent caller_child=" + child
                    self.assertEqual(self.expect_transaction_audit(goal, "renames", 1),
                                     [b'name="final.txt"' + denial])
                    self.expect_line("goal audit --replacements", b"replacement_bytes=<unavailable>" + denial)
                    self.expect_line("goal diff", b"no staged changes")
                    self.expect_line("cat /source.txt", b"original")
                    self.expect_line("cat /final.txt", b"cannot open path")
                    self.expect_line("goal close", b"goal closed")

    def test_organizer_requires_an_authenticated_local_mcp_match(self):
        feature = "qemu-organizer-policy-test"
        kernel = build_kernel(TARGET_DIR / feature, feature=feature)
        with TemporaryDirectory(prefix="clavenar-organizer-match-") as directory:
            with self.boot_controlled_bridge(directory, kernel=kernel) as (peer, wire):
                for local, remote in (("ordinary note", None), ("Hello local", b""),
                                      ("Hello local", HOST_SEARCH_TEXT)):
                    with self.subTest(local=local, remote=remote):
                        self.shell.command(f"write /source.txt {local}")
                        goal = self.create_goal(
                            "--children 2 --allow-tool text.search@1 --allow-tool host.text.search@1 "
                            "--reply-bytes 1042 --read-bytes 32 --require-rename-review echo "
                            "--preserve-file /source.txt"
                        )
                        self.expect_line(
                            "goal grant-file --stage-rename --destination final.txt "
                            "--delegate-to grep --argument Hello /source.txt", b"file granted",
                        )
                        child = self.launch_agent("--plan organize-file@4")
                        plan = self.read_bridge_request(wire, bridge.ORGANIZER_MCP_PLAN)
                        owner = (int(goal, 16), int(child, 16))
                        self.assertEqual((plan.goal_id, plan.launch_id), owner)
                        prefix = b'name="final.txt"'
                        caller = b" caller=agent caller_child=" + child
                        denied = prefix + b" denied=host-tool-required" + caller
                        self.assertEqual(self.expect_transaction_audit(goal, "renames", 1), [denied])
                        peer.sendall(bridge.encode_reply(plan, bridge.Reply(bridge.SEARCH_GREETING)))
                        if remote is not None:
                            tool = self.read_bridge_request(wire, bridge.ORGANIZER_MCP_TOOL)
                            self.assertEqual((tool.goal_id, tool.launch_id), owner)
                            self.assertGreater(tool.request_id, plan.request_id)
                            peer.sendall(bridge.encode_reply(tool, bridge.Reply(bridge.TOOL_OK, remote)))
                        status = 0 if remote else 1
                        self.expect_line("wait hello", f"hello exited 0x{status:016x}".encode())
                        self.assertFalse(select([peer], [], [], 0)[0], "Unexpected broker request")
                        staged = prefix + b" staged" + caller
                        self.assertEqual(self.expect_transaction_audit(goal, "renames", 2),
                                         [denied, staged if remote else denied])
                        if remote:
                            self.expect_line("goal diff --via echo", b"rename /source.txt -> final.txt")
                            self.expect_line("goal discard", b"rename discarded")
                        else:
                            self.expect_line("goal diff", b"no staged changes")
                        self.expect_line("cat /source.txt", local.encode())
                        self.expect_line("cat /final.txt", b"cannot open path")
                        self.expect_line("goal close", b"goal closed")

    def test_host_model_can_choose_the_scoped_file_organizer(self):
        failures = {
            "unbound": b"host bridge unavailable",
            "skip": b"host plan skipped the search",
            "budget": b"host plan budget exhausted",
        }
        source = "/work/source.txt"
        contents = "Hello inside this workspace"
        length = len(contents) + 2
        max_tokens = host_bridge.MAX_TOKENS
        with TemporaryDirectory(prefix="clavenar-organizer-model-") as directory, \
                ollama_plan_fixture(("skip", "search")) as (port, calls):
            journal = Path(directory) / "broker.sqlite3"
            args = ("--mode", "ollama", "--journal", str(journal), "--ollama-model", "clavenar-fixture",
                    "--ollama-port", str(port), "--budget-tokens", str(max_tokens + 9))
            owners = []
            with self.boot_shell(broker_args=args) as boot:
                self.assertIn(b"host bridge ready", boot.splitlines())
                self.shell.command("mkdir /work")
                for case in ("unbound", "skip", "stage", "budget"):
                    with self.subTest(case=case):
                        self.shell.command(f"write {source} {contents}")
                        goal = self.create_goal(
                            f"--read-bytes {length} --read-under /work --rename-under /work "
                            f"--preserve-file {source} --require-rename-review echo"
                        )
                        bound = "--destination final.txt " if case != "unbound" else ""
                        self.expect_line(f"goal grant-file --stage-rename {bound}{source}", b"file granted")
                        child = self.launch_agent("--plan organize-file@2")
                        if case != "unbound":
                            owners.append((goal[2:].decode(), child[2:].decode()))
                        if case == "stage":
                            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                            self.expect_line("cat /work/final.txt", b"cannot open path")
                            self.expect_line("goal diff --via echo", b"rename /work/source.txt -> final.txt")
                            self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
                            self.expect_line("cat /work/final.txt", contents.encode())
                        else:
                            self.expect_line("recv hello", failures[case])
                            self.expect_line("wait hello", b"hello exited 0x0000000000000002")
                            self.expect_line("goal diff", b"no staged changes")
                            self.expect_line(f"cat {source}", contents.encode())
                        spent = length if case == "stage" else 0
                        self.expect_line("goal budget", b"read_bytes=%d read_limit_bytes=%d read_remaining_bytes=%d"
                                         % (spent, length, length - spent))
                        self.expect_line("goal close", b"goal closed")

            self.assertEqual(len(calls), 2)
            for prompt in calls:
                self.assertEqual(prompt["model"], "clavenar-fixture")
                self.assertEqual(prompt["messages"], host_bridge.ORGANIZER_MESSAGES)
                payload = json.dumps(prompt)
                for private_input in (contents, source, "final.txt"):
                    self.assertNotIn(private_input, payload)
            with closing(sqlite3.connect(journal)) as db:
                rows = db.execute(
                    "SELECT goal_id, launch_id, selector, state, max_units, used_units "
                    "FROM requests JOIN request_owners USING (session_id, request_id) ORDER BY request_id"
                ).fetchall()
                self.assertEqual(rows, [
                    (*owner, bridge.ORGANIZER_PLAN, state, max_tokens, used)
                    for owner, state, used in zip(owners, ("settled", "settled", "denied"), (9, 9, 0), strict=True)
                ])
                self.assertEqual(db.execute("SELECT COUNT(*) FROM requests").fetchone(), (3,))

    def test_organizer_uses_model_and_both_mcp_searches_before_review(self):
        source = "/work/source.txt"
        contents = "Hello from a scoped workspace"
        max_tokens = host_bridge.MAX_TOKENS
        failures = {
            "ungranted": b"plan tool grants required",
            "wrong-argument": b"host bridge unavailable",
            "skip": b"host plan skipped the search",
            "remote-budget": b"host tool budget exhausted",
        }
        with (
            TemporaryDirectory(prefix="clavenar-organizer-mcp-") as directory,
            ollama_plan_fixture(("skip", "search", "search", "search")) as (ollama_port, prompts),
            mcp_search_fixture() as (mcp_port, calls),
        ):
            journal = Path(directory) / "broker.sqlite3"
            args = ("--mode", "combined", "--journal", journal, "--ollama-model", "clavenar-fixture",
                    "--ollama-port", str(ollama_port), "--mcp-port", str(mcp_port),
                    "--budget-tokens", str(max_tokens + 27), "--budget-calls", "1")
            owners = {}
            with self.boot_shell(broker_args=args):
                self.shell.command("mkdir /work")
                for case in ("ungranted", "wrong-argument", "skip", "local-miss", "publish", "remote-budget"):
                    with self.subTest(case=case):
                        local = "ordinary note" if case == "local-miss" else contents
                        self.shell.command(f"write {source} {local}")
                        length = len(local) + 2
                        tool = "" if case == "ungranted" else " --allow-tool host.text.search@1"
                        goal = self.create_goal(
                            f"--children 2 --allow-tool text.search@1{tool} --reply-bytes 1042 "
                            f"--read-under /work --read-bytes {length} --rename-under /work "
                            f"--preserve-file {source} --require-rename-review echo"
                        )
                        literal = "Other" if case == "wrong-argument" else "Hello"
                        self.expect_line(
                            "goal grant-file --stage-rename --destination final.txt "
                            f"--delegate-to grep --argument {literal} {source}",
                            b"file granted",
                        )
                        child = self.launch_agent("--plan organize-file@4")
                        owners[case] = (goal[2:].decode(), child[2:].decode())
                        status = 2 if case in failures else 0
                        self.expect_line("wait hello", f"hello exited 0x{status:016x}".encode())
                        if case in failures:
                            self.expect_line("recv hello", failures[case])
                        spent = length if case in ("local-miss", "publish", "remote-budget") else 0
                        self.expect_line("goal budget", b"read_bytes=%d read_limit_bytes=%d read_remaining_bytes=%d"
                                         % (spent, length, length - spent))
                        self.expect_line(f"cat {source}", local.encode())
                        self.expect_line("cat /work/final.txt", b"cannot open path")
                        if case == "publish":
                            audit = self.expect_transaction_audit(goal, "renames", 1)
                            self.assertEqual(audit, [b'name="final.txt" staged caller=agent caller_child=' + child])
                            self.expect_line("goal commit", b"supervisor review required (use goal diff --via echo)")
                            self.expect_line("goal diff --via echo", b"rename /work/source.txt -> final.txt")
                            self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
                            self.expect_line("cat /work/final.txt", local.encode())
                            self.expect_line("cat /work/source.txt", b"cannot open path")
                            self.shell.command("rm /work/final.txt")
                        else:
                            self.expect_line("goal diff", b"no staged changes")
                        self.expect_line("goal close", b"goal closed")

            self.assertEqual(len(prompts), 4)
            for prompt in prompts:
                self.assertEqual(prompt["messages"], host_bridge.ORGANIZER_MCP_MESSAGES)
                for private_input in (contents, source, "final.txt"):
                    self.assertNotIn(private_input, json.dumps(prompt))
            with closing(sqlite3.connect(journal)) as db:
                rows = db.execute(
                    "SELECT goal_id, launch_id, selector, state, max_units, used_units "
                    "FROM requests JOIN request_owners USING (session_id, request_id) ORDER BY request_id"
                ).fetchall()
                self.assertEqual(rows, [
                    (*owners["skip"], bridge.ORGANIZER_MCP_PLAN, "settled", max_tokens, 9),
                    (*owners["local-miss"], bridge.ORGANIZER_MCP_PLAN, "settled", max_tokens, 9),
                    (*owners["publish"], bridge.ORGANIZER_MCP_PLAN, "settled", max_tokens, 9),
                    (*owners["publish"], bridge.ORGANIZER_MCP_TOOL, "settled", 1, 1),
                    (*owners["remote-budget"], bridge.ORGANIZER_MCP_PLAN, "settled", max_tokens, 9),
                    (*owners["remote-budget"], bridge.ORGANIZER_MCP_TOOL, "denied", 1, 0),
                ])
                session, request_id = db.execute(
                    "SELECT session_id, request_id FROM requests WHERE selector = ? AND state = 'settled'",
                    (bridge.ORGANIZER_MCP_TOOL,),
                ).fetchone()
                self.assertEqual(calls, [(f"{session}/{request_id}", {
                    "name": "text.search", "arguments": {"pattern": "Hello"},
                })])

    def test_replay_a_recorded_organizer_decision_in_a_fresh_guest(self):
        source_session = "4" * 32
        max_tokens = host_bridge.MAX_TOKENS
        with TemporaryDirectory(prefix="clavenar-organizer-replay-") as directory:
            path = Path(directory)
            source = path / "source.sqlite3"
            cases = ((1, 2, 3, bridge.SEARCH_GREETING), (4, 5, 6, bridge.SKIP))
            with closing(sqlite3.connect(source, isolation_level=None)) as db:
                journal = host_bridge.Journal(db)
                journal.create_session(source_session, max_tokens + 4, "fixture", None)
                for goal, launch, request, action in cases:
                    reply = bridge.Reply(action)
                    result = host_bridge.RequestResult(reply, host_bridge.TokenUsage(3, 1))
                    service = host_bridge.Service(lambda _, result=result: result, max_tokens)
                    wire = bridge.HostRequest(request, bridge.ORGANIZER_PLAN, goal, launch)
                    self.assertEqual(journal.handle_request(source_session, wire, service), reply)
            original = source.read_bytes()

            for source_goal, _, source_request, action in cases:
                with self.subTest(action=action):
                    target = path / f"replay-{source_goal}.sqlite3"
                    replay = host_bridge.load_goal_replay(source, source_session, f"{source_goal:x}")
                    wrong = bridge.HostRequest(99, bridge.COMBINED_PLAN, 20, 30)
                    records = []
                    self.assertEqual(
                        replay.reply(wrong, record=lambda *args: records.append(args)),
                        bridge.Reply(bridge.SERVICE_UNAVAILABLE),
                    )
                    self.assertFalse(records)
                    args = ("--mode", "replay", "--journal", str(target), "--replay-journal", str(source),
                            "--replay-session", source_session, "--replay-goal", f"{source_goal:x}")
                    with self.boot_shell(broker_args=args):
                        for _ in range(source_goal):
                            self.create_goal("")
                            self.expect_line("goal close", b"goal closed")
                        self.shell.command("write /source.txt Hello replay")
                        goal = self.create_goal("--require-rename-review echo --preserve-file /source.txt")
                        self.expect_line("goal grant-file --stage-rename --destination final.txt /source.txt",
                                         b"file granted")
                        child = self.launch_agent("--plan organize-file@2")
                        if action == bridge.SEARCH_GREETING:
                            self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                            self.expect_line("goal diff --via echo", b"rename /source.txt -> final.txt")
                            self.expect_line("goal discard", b"rename discarded")
                        else:
                            self.expect_line("recv hello", b"host plan skipped the search")
                            self.expect_line("wait hello", b"hello exited 0x0000000000000002")
                            self.expect_line("goal diff", b"no staged changes")
                        self.expect_line("cat /source.txt", b"Hello replay")
                        self.expect_line("cat /final.txt", b"cannot open path")
                        self.expect_line("goal close", b"goal closed")
                    with closing(sqlite3.connect(target)) as db:
                        rows = db.execute(
                            "SELECT goal_id, launch_id, source_request_id, stage, reply, result FROM replay_receipts"
                        ).fetchall()
                        self.assertEqual(rows, [
                            (goal[2:].decode(), child[2:].decode(), f"{source_request:016x}", "model", action, b"")
                        ])
            self.assertEqual(source.read_bytes(), original)

    def test_replay_an_organizer_with_recorded_mcp_receipts(self):
        session = "5" * 32
        max_tokens = host_bridge.MAX_TOKENS
        plan_reply = bridge.Reply(bridge.SEARCH_GREETING)
        tool_reply = bridge.Reply(bridge.TOOL_OK, HOST_SEARCH_TEXT)
        plan = host_bridge.Service(
            lambda _: host_bridge.RequestResult(plan_reply, host_bridge.TokenUsage(3, 1)), max_tokens,
        )
        search = host_bridge.Service(lambda _: host_bridge.RequestResult(tool_reply, 1), 1)
        with TemporaryDirectory(prefix="clavenar-organizer-mcp-replay-") as directory:
            path = Path(directory)
            source = path / "source.sqlite3"
            with closing(sqlite3.connect(source, isolation_level=None)) as db:
                journal = host_bridge.Journal(db)
                journal.create_session(session, max_tokens + 4, "fixture", 1)
                for goal in (0x40, 0x50):
                    wire = bridge.HostRequest(goal + 2, bridge.ORGANIZER_MCP_PLAN, goal, goal + 1)
                    self.assertEqual(journal.handle_request(session, wire, plan), plan_reply)
                tool = bridge.HostRequest(0x43, bridge.ORGANIZER_MCP_TOOL, 0x40, 0x41)
                self.assertEqual(journal.handle_request(session, tool, search), tool_reply)

                update_selector = "UPDATE requests SET selector = ? WHERE request_id = '0000000000000043'"
                db.execute(update_selector, (bridge.COMBINED_TOOL,))
                with self.assertRaisesRegex(ValueError, "wrong service selector"):
                    host_bridge.load_goal_replay(source, session, "40")
                db.execute(update_selector, (bridge.ORGANIZER_MCP_TOOL,))
            original = source.read_bytes()

            replay = host_bridge.load_goal_replay(source, session, "40")
            records = []
            new_plan = bridge.HostRequest(3, bridge.ORGANIZER_MCP_PLAN, 1, 2)
            self.assertEqual(replay.reply(new_plan, record=lambda *args: records.append(args)), plan_reply)
            wrong = bridge.HostRequest(4, bridge.COMBINED_TOOL, 1, 2)
            self.assertEqual(replay.reply(wrong, record=lambda *args: records.append(args)),
                             bridge.Reply(bridge.SERVICE_UNAVAILABLE))
            self.assertEqual(len(records), 1)

            cases = (("matching", 0x40, "Hello replay"), ("local-miss", 0x40, "ordinary note"),
                     ("unrecorded-tool", 0x50, "Hello replay"))
            for case, source_goal, local in cases:
                with self.subTest(case=case):
                    target = path / f"replay-{case}.sqlite3"
                    args = ("--mode", "replay", "--journal", target, "--replay-journal", source,
                            "--replay-session", session, "--replay-goal", f"{source_goal:x}")
                    with self.boot_shell(broker_args=args):
                        self.shell.command(f"write /source.txt {local}")
                        goal = self.create_goal(
                            "--children 2 --allow-tool text.search@1 --allow-tool host.text.search@1 "
                            "--reply-bytes 1042 --read-bytes 64 --require-rename-review echo "
                            "--preserve-file /source.txt"
                        )
                        self.expect_line(
                            "goal grant-file --stage-rename --destination final.txt "
                            "--delegate-to grep --argument Hello /source.txt", b"file granted",
                        )
                        child = self.launch_agent("--plan organize-file@4")
                        status = 2 if case == "unrecorded-tool" else 0
                        self.expect_line("wait hello", f"hello exited 0x{status:016x}".encode())
                        self.assertIn(b" caller_child=" + child + b" tool=text.search@1",
                                      self.shell.command("goal audit"))
                        if case == "matching":
                            self.expect_line("goal commit", b"supervisor review required (use goal diff --via echo)")
                            self.expect_line("goal diff --via echo", b"rename /source.txt -> final.txt")
                            self.expect_line("goal discard", b"rename discarded")
                        else:
                            self.expect_line("goal diff", b"no staged changes")
                            if status:
                                self.expect_line("recv hello", b"host MCP tool unavailable")
                        self.expect_line("cat /source.txt", local.encode())
                        self.expect_line("cat /final.txt", b"cannot open path")
                        self.expect_line("goal close", b"goal closed")
                    owner = (goal[2:].decode(), child[2:].decode())
                    expected = [(*owner, f"{source_goal + 2:016x}", "model", bridge.SEARCH_GREETING, b"")]
                    if case == "matching":
                        expected.append((*owner, f"{source_goal + 3:016x}", "tool", bridge.TOOL_OK, HOST_SEARCH_TEXT))
                    with closing(sqlite3.connect(target)) as db:
                        rows = db.execute(
                            "SELECT goal_id, launch_id, source_request_id, stage, reply, result "
                            "FROM replay_receipts ORDER BY request_id"
                        ).fetchall()
                        self.assertEqual(rows, expected)
            self.assertEqual(source.read_bytes(), original)

    def test_host_bridge_wait_delayed_plan(self):
        with TemporaryDirectory(prefix="clavenar-host-wait-") as directory:
            trace = Path(directory) / "interrupts.log"
            # Charge guest instructions while the host controls the reply delay.
            with (
                self.boot_controlled_bridge(directory, trace=trace, qemu_args=shell_instruction_clock(3)) as (peer, wire),
                closing(sqlite3.connect(Path(directory) / "broker.sqlite3", isolation_level=None)) as db,
            ):
                journal = host_bridge.Journal(db)
                journal.create_session("wait", 2, None, None)
                dispatched = []

                def plan(operation):
                    dispatched.append(operation)
                    return host_bridge.RequestResult(bridge.Reply(bridge.SEARCH_GREETING), 1)

                self.launch_host_plan("--cpu-ms 20")
                request = self.read_bridge_request(wire, bridge.MOCK_GREETING)
                reply = journal.handle_request("wait", request, host_bridge.Service(plan, 2))
                frame = bridge.encode_reply(request, reply)
                balances = self.shell.command("goal budget --cpu-ns").splitlines()
                before = next((line for line in balances if line.startswith(b"cpu_ns=")), b"")
                self.assertIn(b"cpu_limit_ns=20000000", before, balances)
                sleep(0.025)  # Let clsh finish writing its prompt and park.
                with trace.open("rb") as interrupts:
                    interrupts.seek(0, os.SEEK_END)
                    sleep(0.1)
                    self.assertNotIn(b"desc=user_ecall", interrupts.read())
                    self.expect_line("goal budget --cpu-ns", before)
                    self.assertIn(b"desc=user_ecall", interrupts.read())

                    self.shell.send(b"wait hello\n")
                    self.shell.read_until(b"wait hello\r\n", "shell waiting for the host plan")
                    sleep(0.025)
                    interrupts.seek(0, os.SEEK_END)
                    peer.sendall(frame[:5])
                    sleep(0.025)
                    self.assertNotIn(b"desc=user_ecall", interrupts.read(), "A partial frame woke the agent")
                peer.sendall(frame[5:])
                self.assertIn(b"hello exited 0x0000000000000000", self.shell.read_prompt("plan reply").splitlines())
                self.expect_line("recv hello", HELLO_TEXT)
                self.expect_line("goal close", b"goal closed")
                self.assertEqual(len(dispatched), 1)
                self.assertEqual(db.execute(BROKER_REQUESTS_SQL).fetchall(), [("settled", 2, 1)])
                self.assertFalse(select([peer], [], [], 0)[0], "Guest sent another request")

    def test_host_bridge_wait_deadlines(self):
        with TemporaryDirectory(prefix="clavenar-host-deadlines-") as directory:
            with self.boot_controlled_bridge(directory) as (_, wire):
                self.launch_host_plan("--cpu-ms 20")
                self.read_bridge_request(wire, bridge.MOCK_GREETING)
                self.expect_line("recv hello", b"host plan timed out")
                self.expect_line("wait hello", b"hello exited 0x0000000000000002")
                self.assertLess(self.read_goal_cpu_time(), 20)
                self.expect_line("goal close", b"goal closed")

                self.launch_host_plan("--timeout-ms 250")
                self.read_bridge_request(wire, bridge.MOCK_GREETING)
                self.expect_line("wait hello", b"hello cancelled reason=deadline")
                self.expect_line("recv hello", b"no message")
                self.expect_line("goal close", b"goal closed")

    def test_host_bridge_wait_discards_cancelled_tool_reply(self):
        with TemporaryDirectory(prefix="clavenar-host-cancel-") as directory:
            with self.boot_controlled_bridge(directory) as (peer, wire):
                self.create_host_search_goal()
                self.launch_agent("--plan find-greeting@7")
                old = self.read_bridge_request(wire, bridge.MCP_SEARCH)
                stale = bridge.encode_reply(old, bridge.Reply(bridge.TOOL_OK, b"old"))
                peer.sendall(stale[:5])
                self.expect_line("goal cancel", b"goal cancelled")
                self.expect_line("wait hello", b"hello cancelled reason=requested")
                self.expect_line("event", b"hello cancelled")
                self.expect_line("recv hello", b"no message")
                self.expect_line("goal close", b"goal closed")

                self.create_host_search_goal()
                self.launch_agent("--plan find-greeting@7")
                current = self.read_bridge_request(wire, bridge.MCP_SEARCH)
                self.assertNotEqual(old.request_id, current.request_id)
                self.shell.send(b"event\n")
                self.shell.read_until(b"event\r\n", "shell waiting for the tool")
                # Both frames can complete in the same receive descriptor.
                peer.sendall(stale[5:] + bridge.encode_reply(current, bridge.Reply(bridge.TOOL_OK, b"fresh")))
                self.assertIn(b"hello exited", self.shell.read_prompt("tool reply").splitlines())
                self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                self.expect_line("recv hello", b"fresh")
                self.expect_line("recv hello", b"no message")
                self.expect_line("goal close", b"goal closed")

    def test_host_bridge_wait_invalid_frame(self):
        with TemporaryDirectory(prefix="clavenar-host-frame-") as directory:
            with self.boot_controlled_bridge(directory) as (peer, wire):
                self.launch_host_plan()
                self.read_bridge_request(wire, bridge.MOCK_GREETING)
                self.shell.send(b"recv hello\n")
                self.shell.read_until(b"recv hello\r\n", "shell waiting for the plan")
                peer.sendall(b"\x01")
                self.assertIn(b"invalid host plan reply", self.shell.read_prompt("invalid frame").splitlines())
                self.expect_line("wait hello", b"hello exited 0x0000000000000002")
                self.expect_line("goal close", b"goal closed")

    def test_guest_only_host_plan_denial(self):
        with TemporaryDirectory(prefix="clavenar-host-plan-") as directory:
            journal = Path(directory) / "bridge.sqlite3"
            broker_args = ("--mode", "search", "--budget-units", "2", "--journal", journal)
            with self.boot_shell(broker_args=broker_args) as boot:
                self.assertIn(b"host bridge ready", boot.splitlines())
                with closing(sqlite3.connect(journal.as_uri() + "?mode=ro", uri=True)) as db:
                    for option, policy, denial, reply_policy in (
                        ("--egress guest-only", b"guest-only", b"guest-only", b"guest-only"),
                        ("--classification confidential", b"confidential", b"guest-only", b"guest-only"),
                        ("--classification secret", b"secret", b"secret", b"guest-only"),
                        ("--classification internal", b"internal", b"internal", b"Internal"),
                    ):
                        child = self.launch_host_plan(option)
                        self.expect_line("goal status", b"egress=" + policy)
                        self.expect_protected_wait()
                        self.expect_line(
                            "goal audit --egress",
                            b"operation=host-plan denied=" + denial + b" caller=agent caller_child=" + child,
                        )
                        self.expect_line("recv --show-protected hello", b"host plan denied by " + reply_policy + b" egress policy")
                        self.expect_line("goal close", b"goal closed")
                        self.assertEqual(db.execute(BROKER_REQUESTS_SQL).fetchall(), [])

                    self.launch_host_plan()
                    self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                    self.expect_line("recv hello", HELLO_TEXT)
                    self.expect_line("goal close", b"goal closed")
                    self.assertEqual(db.execute(BROKER_REQUESTS_SQL).fetchall(), [("settled", 2, 1)])

    def test_offline_host_plan_denial(self):
        with TemporaryDirectory(prefix="clavenar-offline-plan-") as directory:
            journal = Path(directory) / "bridge.sqlite3"
            broker_args = ("--mode", "search", "--budget-units", "2", "--journal", journal)
            with self.boot_shell(broker_args=broker_args):
                child = self.launch_host_plan("--egress offline")
                self.expect_line("goal status", b"egress=offline")
                self.expect_line("wait hello", b"hello exited 0x0000000000000002")
                self.expect_line("recv hello", b"host plan denied by offline egress policy")
                self.expect_line("goal close", b"goal closed")
                self.expect_line("goal audit --last-closed --egress",
                                 b"operation=host-plan denied=offline caller=agent caller_child=" + child)
                with closing(sqlite3.connect(journal.as_uri() + "?mode=ro", uri=True)) as db:
                    self.assertEqual(db.execute(BROKER_REQUESTS_SQL).fetchall(), [])

    def create_host_search_goal(self, *, egress=None, writable_page_limit=None):
        policy = f" --egress {egress}" if egress else ""
        pages = f" --writable-pages {writable_page_limit}" if writable_page_limit is not None else ""
        return self.create_goal(
            f"--children 1 --allow-tool host.text.search@1 --read-bytes 0 --reply-bytes 20{policy}{pages}"
        )

    @contextmanager
    def boot_host_search(self, journal, *, checkpoint=None):
        with socket.socket() as endpoint:
            # Reserve a private port for the broker configuration. Its zero-call budget stops dispatch.
            endpoint.bind(("127.0.0.1", 0))
            port = str(endpoint.getsockname()[1])
            broker_args = [
                "--mode", "mcp", "--mcp-port", port, "--budget-calls", "0",
                "--journal", journal,
            ]
            if checkpoint is not None:
                broker_args.extend(["--checkpoint-disk", checkpoint])
            with self.boot_shell(broker_args=broker_args) as boot:
                lines = boot.splitlines()
                self.assertIn(b"host bridge ready", lines)
                if checkpoint is not None:
                    self.assertIn(b"agent checkpoint journal ready", lines)
                with closing(sqlite3.connect(journal.as_uri() + "?mode=ro", uri=True)) as db:
                    yield db

    def test_guest_only_host_tool_denial(self):
        with TemporaryDirectory(prefix="clavenar-host-tool-") as directory:
            journal = Path(directory) / "bridge.sqlite3"
            with self.boot_host_search(journal) as db:
                self.create_host_search_goal(egress="guest-only")
                child = self.launch_agent("--plan find-greeting@7")
                self.expect_protected_wait()
                self.expect_line(
                    "goal audit --egress",
                    b"operation=host-tool denied=guest-only caller=agent caller_child=" + child,
                )
                denial = b"host tool denied by guest-only egress policy"
                output = self.expect_line("recv hello", b"protected reply pending. Use recv --show-protected.")
                self.assertNotIn(denial, output, "Plain recv printed the protected host-tool reply")
                self.expect_line("recv --show-protected hello", denial)
                self.assertEqual(db.execute(BROKER_REQUESTS_SQL).fetchall(), [])
                self.expect_line("goal close", b"goal closed")

                self.create_host_search_goal()
                self.launch_agent("--plan find-greeting@7")
                self.expect_line("wait hello", b"hello exited 0x0000000000000002")
                self.expect_line("recv hello", b"host tool budget exhausted")
                self.assertEqual(db.execute(BROKER_REQUESTS_SQL).fetchall(), [("denied", 1, 0)])
                self.expect_line("goal close", b"goal closed")

    def test_offline_host_checkpoint_and_tool_denial(self):
        with TemporaryDirectory(prefix="clavenar-offline-tool-") as directory:
            journal = Path(directory) / "bridge.sqlite3"
            checkpoint = Path(directory) / "checkpoint.img"
            with self.boot_host_search(journal, checkpoint=checkpoint) as db:
                initial = checkpoint.read_bytes()
                self.create_host_search_goal(egress="offline")
                self.expect_line(HOST_CHECKPOINT_COMMAND, b"host checkpoint denied by offline egress policy")
                self.expect_line("goal budget", b"available=20 reserved=0 spent=0")
                armed = self.shell.command("goal observe --on-egress-denial echo")
                self.assertRegex(armed, rb"(?m)^goal monitor=0x[0-9a-f]{16}\r?$")
                child = self.launch_agent("--plan find-greeting@7")
                self.expect_line("wait hello", b"hello exited 0x0000000000000002")
                self.expect_line("recv hello", b"host tool denied by offline egress policy")
                tool_denial = b"operation=host-tool denied=offline caller=agent caller_child=" + child
                self.expect_egress_audit([b"operation=host-checkpoint denied=offline caller=shell", tool_denial],
                                         overwritten=0)
                alert = self.shell.command("goal observe --collect")
                self.assertIn(tool_denial, alert)
                self.expect_line("goal close", b"goal closed")
                self.assertEqual(checkpoint.read_bytes(), initial)
                self.assertEqual(db.execute(BROKER_REQUESTS_SQL).fetchall(), [])

    def test_guest_only_host_checkpoint_denial(self):
        with TemporaryDirectory(prefix="clavenar-host-checkpoint-") as directory:
            journal = Path(directory) / "bridge.sqlite3"
            checkpoint = Path(directory) / "checkpoint.img"
            with self.boot_host_search(journal, checkpoint=checkpoint) as db:
                initial = checkpoint.read_bytes()
                checkpoint_denial = b"operation=host-checkpoint denied=guest-only caller=shell"
                goal = self.create_host_search_goal(egress="guest-only")
                for _ in range(6):
                    self.expect_line(HOST_CHECKPOINT_COMMAND, b"host checkpoint denied by guest-only egress policy")
                status = self.expect_line("goal status", b"Ready")
                self.assertIn(b"egress=guest-only", status.splitlines())
                self.expect_line("goal budget", b"available=20 reserved=0 spent=0")
                self.expect_egress_audit([checkpoint_denial] * 4, overwritten=2)

                child = self.launch_agent("--plan find-greeting@7")
                self.expect_protected_wait()
                tool_denial = b"operation=host-tool denied=guest-only caller=agent caller_child=" + child
                audit = self.expect_egress_audit([checkpoint_denial] * 3 + [tool_denial], overwritten=3)
                self.expect_line(
                    "recv --show-protected hello", b"host tool denied by guest-only egress policy",
                )
                self.expect_wait_once(2)
                summary = b"egress-denial replay goal=%s trigger=egress matches=7 threshold=%d overwritten=3 result=%s"
                for threshold, result in ((7, b"would-trigger"), (8, b"below-threshold")):
                    command = f"goal observe --replay-egress --after-denials {threshold}"
                    output = self.expect_line(command, summary % (goal, threshold, result))
                    retained = [line for line in output.splitlines() if line.startswith(b"first retained match ")]
                    self.assertEqual(retained, [b"first retained match " + checkpoint_denial], output)
                summary = (
                    b"egress-denial replay goal=%s trigger=egress operation=%s"
                    b" matches=%d threshold=%d overwritten=3 result=%s"
                )
                cases = (
                    ("host-tool", 1, 1, b"would-trigger", tool_denial),
                    ("host-tool", 1, 2, b"below-threshold", tool_denial),
                    ("host-checkpoint", 6, 6, b"would-trigger", checkpoint_denial),
                    ("host-checkpoint", 6, 7, b"below-threshold", checkpoint_denial),
                )
                for operation, matches, threshold, result, first in cases:
                    command = f"goal observe --replay-egress --operation {operation} --after-denials {threshold}"
                    output = self.expect_line(command, summary % (goal, operation.encode(), matches, threshold, result))
                    retained = [line for line in output.splitlines() if line.startswith(b"first retained match ")]
                    self.assertEqual(retained, [b"first retained match " + first], output)
                self.assertEqual(self.shell.command("goal audit --egress"), audit)
                self.expect_line("goal observe --collect", b"no goal monitor to collect")
                self.assertEqual(checkpoint.read_bytes(), initial, "Guest-only launch modified the checkpoint")
                self.assertEqual(db.execute(BROKER_REQUESTS_SQL).fetchall(), [])
                self.expect_line("goal close", b"goal closed")

                goal = self.create_host_search_goal()
                self.expect_egress_audit([], overwritten=0)
                output = self.expect_line(
                    "goal observe --replay-egress --operation host-checkpoint",
                    b"egress-denial replay goal=%s trigger=egress operation=host-checkpoint"
                    b" matches=0 threshold=1 overwritten=0 result=below-threshold" % goal,
                )
                self.assertNotIn(b"first retained match ", output)
                self.expect_line(HOST_CHECKPOINT_COMMAND, b"agent host checkpoint saved (pending)")
                self.shell.read_until(b" receipt recorded\n", "ordinary host checkpoint", broker=True)
                self.expect_line("goal budget", b"available=0 reserved=20 spent=0")
                self.assertNotEqual(checkpoint.read_bytes(), initial, "Ordinary launch did not write a checkpoint")
                self.assertEqual(db.execute(BROKER_REQUESTS_SQL).fetchall(), [("denied", 1, 0)])

    def test_egress_denial_watch_counts_shell_and_agent(self):
        with TemporaryDirectory(prefix="clavenar-egress-watch-") as directory:
            journal = Path(directory) / "bridge.sqlite3"
            checkpoint = Path(directory) / "checkpoint.img"
            with self.boot_host_search(journal, checkpoint=checkpoint) as db:
                initial = checkpoint.read_bytes()
                goal = self.create_host_search_goal(egress="guest-only")
                arm = "goal observe --on-egress-denial echo --after-denials 2"
                self.assertIn(b"goal monitor=0x", self.shell.command(arm))
                status = b"egress-denial watch goal=%s state=%s trigger=egress denials=%d/2 action=notify"
                self.expect_line("goal observe --status", status % (goal, b"armed", 0))

                self.expect_line(HOST_CHECKPOINT_COMMAND, b"host checkpoint denied by guest-only egress policy")
                self.expect_line("goal observe --status", status % (goal, b"armed", 1))
                self.expect_line("goal observe --collect", b"pending")

                child = self.launch_agent("--plan find-greeting@7")
                self.expect_line("recv --show-protected hello", b"host tool denied by guest-only egress policy")
                self.expect_wait_once(2)
                output = self.shell.command("event") + self.shell.command("event")
                events = (b"hello exited", b"goal monitor exited")
                self.assertCountEqual([line for line in output.splitlines() if line in events], events, output)
                first = b"operation=host-checkpoint denied=guest-only caller=shell"
                self.expect_egress_audit([
                    first,
                    b"operation=host-tool denied=guest-only caller=agent caller_child=" + child,
                ], overwritten=0)
                output = self.expect_line(
                    "goal observe --replay-egress --after-denials 2",
                    b"egress-denial replay goal=%s trigger=egress matches=2 threshold=2 overwritten=0 result=would-trigger"
                    % goal,
                )
                self.assertIn(b"first retained match " + first, output.splitlines(), output)
                self.expect_reflex_audit(goal, 0)
                self.expect_line("goal close", b"goal closed")
                self.expect_line("goal observe --status", status % (goal, b"alert-queued", 2))
                alert = (
                    b"egress-denial alert goal=%s operation=host-checkpoint"
                    b" denied=guest-only caller=shell suppressed=1"
                )
                self.expect_line("goal observe --collect", alert % goal)
                self.expect_line("goal observe --collect", b"no goal monitor to collect")
                self.assertEqual(db.execute(BROKER_REQUESTS_SQL).fetchall(), [])
                self.assertEqual(checkpoint.read_bytes(), initial)

    def test_egress_denial_watch_filters_host_tool(self):
        with TemporaryDirectory(prefix="clavenar-egress-operation-") as directory:
            journal = Path(directory) / "bridge.sqlite3"
            checkpoint = Path(directory) / "checkpoint.img"
            with self.boot_host_search(journal, checkpoint=checkpoint) as db:
                initial = checkpoint.read_bytes()
                goal = self.create_host_search_goal(egress="guest-only")
                arm = "goal observe --on-egress-denial echo --operation host-tool"
                self.assertIn(b"goal monitor=0x", self.shell.command(arm))
                status = (
                    b"egress-denial watch goal=%s state=%s trigger=egress operation=host-tool"
                    b" denials=%d/1 action=notify"
                )
                self.expect_line(HOST_CHECKPOINT_COMMAND, b"host checkpoint denied by guest-only egress policy")
                self.expect_line("goal observe --status", status % (goal, b"armed", 0))
                self.expect_line("goal observe --collect", b"pending")

                child = self.launch_agent("--plan find-greeting@7")
                self.expect_line("recv --show-protected hello", b"host tool denied by guest-only egress policy")
                self.expect_wait_once(2)
                events = (b"hello exited", b"goal monitor exited")
                output = self.shell.command("event") + self.shell.command("event")
                self.assertCountEqual([line for line in output.splitlines() if line in events], events, output)

                checkpoint_denial = b"operation=host-checkpoint denied=guest-only caller=shell"
                tool_denial = b"operation=host-tool denied=guest-only caller=agent caller_child=" + child
                self.expect_egress_audit([checkpoint_denial, tool_denial], overwritten=0)
                self.expect_line("goal close", b"goal closed")
                closed = self.expect_egress_audit([checkpoint_denial, tool_denial], overwritten=0, last_closed=True)
                self.assertIn(b"goal=%s entries=2 overwritten=0" % goal, closed.splitlines(), closed)
                output = self.expect_line(
                    "goal observe --replay-egress --last-closed --operation host-tool --after-denials 2",
                    b"egress-denial replay goal=%s trigger=egress operation=host-tool"
                    b" matches=1 threshold=2 overwritten=0 result=below-threshold" % goal,
                )
                self.assertIn(b"first retained match " + tool_denial, output.splitlines(), output)
                self.expect_line("goal observe --status", status % (goal, b"alert-queued", 1))
                alert = b"egress-denial alert goal=%s %s suppressed=0" % (goal, tool_denial)
                self.expect_line("goal observe --collect", alert)
                self.expect_line("goal observe --collect", b"no goal monitor to collect")
                self.assertEqual(db.execute(BROKER_REQUESTS_SQL).fetchall(), [])
                self.assertEqual(checkpoint.read_bytes(), initial)

    def prepare_host_checkpoint(self, journal, checkpoint, port, *, outcome):
        broker_args = (
            "--mode", "mcp", "--mcp-port", str(port), "--budget-calls", "1",
            "--checkpoint-disk", checkpoint, "--journal", journal,
        )
        with self.boot_shell(broker_args=broker_args) as boot:
            self.assertIn(b"host bridge ready", boot.splitlines())
            self.create_host_search_goal()
            self.expect_line(HOST_CHECKPOINT_COMMAND, b"agent host checkpoint saved (pending)")
            self.shell.read_until(outcome, "host checkpoint call", broker=True)
            self.expect_line("goal budget", b"available=0 reserved=20 spent=0")

    def test_host_checkpoint_shares_boot_with_durable_journal(self):
        with (
            TemporaryDirectory(prefix="clavenar-host-durable-") as directory,
            mcp_search_fixture() as (port, calls),
        ):
            root = Path(directory)
            durable = root / "rename,pair.img"
            durable.write_bytes(b"CLVRNM02".ljust(5 * 512, b"\0"))
            disks = ("--durable-disk", durable, "--checkpoint-disk", root / "checkpoint.img",
                     "--journal", root / "bridge.sqlite3")
            live = ("--mode", "mcp", "--mcp-port", str(port), "--budget-calls", "1", *disks)
            with self.boot_shell(broker_args=live) as boot:
                self.assertIn(b"durable rename journal ready", boot.splitlines())
                self.assertIn(b"agent checkpoint journal ready", boot.splitlines())
                self.stage_durable_pair()
                self.expect_line("goal commit", b"\x1b[32mrename committed\x1b[0m")
                self.expect_line("goal close", b"goal closed")
                self.create_host_search_goal()
                self.expect_line(HOST_CHECKPOINT_COMMAND, b"agent host checkpoint saved (pending)")
                self.shell.read_until(b" receipt recorded\n", "host checkpoint call", broker=True)
            renamed = durable.read_bytes()

            with self.boot_shell(broker_args=("--mode", "recover", *disks)) as boot:
                self.assertRegex(boot, rb"durable rename recovered generation=0x0+1 checksum=0x[0-9a-f]+")
                self.assertIn(b"agent host checkpoint recovered (pending)", boot.splitlines())
                self.expect_line("cat /final-a.txt", b"alpha")
                self.expect_line("cat /final-b.txt", b"beta")
                self.expect_line("agent resume", b"agent checkpoint resumed")
                self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                self.expect_line("recv hello", HOST_SEARCH_TEXT)
                self.expect_line("goal budget", b"available=6 reserved=0 spent=14")
            self.assertEqual(len(calls), 1)
            self.assertEqual(durable.read_bytes(), renamed)

    def test_checkpoint_resume_storage_wait_recovered_host(self):
        with (
            TemporaryDirectory(prefix="clavenar-checkpoint-disk-") as directory,
            mcp_search_fixture() as (port, calls),
        ):
            journal = Path(directory) / "bridge.sqlite3"
            checkpoint = Path(directory) / "checkpoint.img"
            trace = checkpoint.with_suffix(".log")
            self.prepare_host_checkpoint(journal, checkpoint, port, outcome=b" receipt recorded\n")
            session = host_bridge.checkpoint_session(checkpoint)
            with (
                closing(sqlite3.connect(journal.as_uri() + "?mode=ro", uri=True)) as db,
                self.boot_journal_with_network(checkpoint, trace, broker=True) as (peer, qmp, connection),
            ):
                bridge_peer, wire = connection
                original = db.execute(CHECKPOINT_REQUESTS_SQL).fetchall()
                self.hold_first_checkpoint_write(checkpoint, qmp)
                pending = checkpoint.read_bytes()
                self.shell.send(b"agent resume\n")
                lookup = self.read_bridge_request(wire, bridge.CHECKPOINT_LOOKUP)
                receipt = host_bridge.handle_checkpoint_request(db, session, lookup)
                bridge_peer.sendall(bridge.encode_reply(lookup, receipt))
                self.expect_checkpoint_waiting_for_storage(trace, peer, qmp, submitted_writes=1)
                self.assertEqual(checkpoint.read_bytes(), pending)
                self.set_journal_write_rate(qmp, 0)
                resumed = self.shell.read_prompt("host checkpoint flush")
                self.assertIn(b"agent checkpoint resumed", resumed.splitlines())
                stats = self.journal_stats(qmp)
                self.assertEqual((stats["wr_operations"], stats["flush_operations"]), (1, 1))
                self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                self.expect_line("recv hello", HOST_SEARCH_TEXT)
                self.expect_line("recv hello", b"no message")
                self.expect_line("goal budget", b"available=6 reserved=0 spent=14")
                self.expect_line("goal close", b"goal closed")
                self.assertFalse(select([bridge_peer], [], [], 0)[0], "Guest repeated the receipt lookup")
                self.assertEqual(db.execute(CHECKPOINT_REQUESTS_SQL).fetchall(), original)
                self.assertEqual(db.execute(BROKER_REQUESTS_SQL).fetchall(), [("settled", 1, 1)])
            self.assertEqual(len(calls), 1)

            with self.boot_shell(checkpoint, read_only=True) as boot:
                self.assertIn(b"agent host checkpoint completed", boot.splitlines())
                reply = self.expect_line("recv --checkpoint hello", HOST_SEARCH_TEXT)
                self.assertIn(b"read_bytes=0 reply_bytes=14 host_calls=1", reply.splitlines())

    def finish_waiting_checkpoint(self, peer, lookup, receipt, checkpoint, trace, resumed, *, stale=b""):
        pending = checkpoint.read_bytes()
        frame = bridge.encode_reply(lookup, receipt)
        # A partial receipt may interrupt the kernel, but only the whole frame can wake clsh.
        with trace.open("rb") as interrupts:
            self.assertIn(b"desc=user_ecall", interrupts.read(), "Expected the boot and resume syscalls")
            sleep(0.1)
            self.assertNotIn(b"desc=user_ecall", interrupts.read())
            peer.sendall(stale + frame[:5])
            sleep(0.05)
            self.assertNotIn(b"desc=user_ecall", interrupts.read())
            self.assertEqual(checkpoint.read_bytes(), pending)
            peer.sendall(frame[5:])
            self.assertIn(resumed, self.shell.read_prompt("checkpoint receipt").splitlines())
            self.assertIn(b"desc=user_ecall", interrupts.read(), "Expected the shell to wake")
        self.expect_line("wait hello", b"hello exited 0x0000000000000000")
        self.expect_line("recv hello", HOST_SEARCH_TEXT)
        reply = self.expect_line("recv --checkpoint hello", HOST_SEARCH_TEXT)
        self.assertIn(b"read_bytes=0 reply_bytes=14 host_calls=1", reply.splitlines())
        self.expect_line("goal budget", b"available=6 reserved=0 spent=14")
        self.expect_line("goal close", b"goal closed")
        self.expect_checkpoint_status(b"checkpoint=host-completed journal_writes=available")
        self.assertFalse(select([peer], [], [], 0)[0], "Guest sent another broker request")

    @contextmanager
    def fresh_host_checkpoint(self):
        with (
            TemporaryDirectory(prefix="clavenar-host-checkpoint-") as directory,
            closing(sqlite3.connect(Path(directory) / "bridge.sqlite3", isolation_level=None)) as db,
        ):
            checkpoint = Path(directory) / "checkpoint.img"
            session = "0123456789abcdef" * 2
            host_bridge.create_checkpoint_disk(checkpoint, session)
            journal = host_bridge.Journal(db)
            journal.create_session(session, 1, None, 1)
            yield checkpoint, journal, session

    def test_host_checkpoint_launch_storage_wait(self):
        with (
            self.fresh_host_checkpoint() as (checkpoint, journal, session),
            mcp_search_fixture() as (port, calls),
        ):
            trace = checkpoint.with_suffix(".log")
            service = host_bridge.Service(lambda operation: host_bridge.run_mcp_search(port, operation), 1)
            with self.boot_journal_with_network(checkpoint, trace, broker=True) as (nic, qmp, connection):
                peer, wire = connection
                goal = self.create_host_search_goal()
                self.hold_first_checkpoint_write(checkpoint, qmp)
                initial = checkpoint.read_bytes()
                self.shell.send(HOST_CHECKPOINT_COMMAND.encode("ascii") + b"\n")
                self.expect_checkpoint_waiting_for_storage(trace, nic, qmp, submitted_writes=1)
                self.assertEqual(checkpoint.read_bytes(), initial)
                self.assertFalse(select([peer], [], [], 0)[0], "Guest dispatched before the write")
                self.assertEqual(journal.db.execute(BROKER_REQUESTS_SQL).fetchall(), [])

                self.set_journal_write_rate(qmp, 0)
                search = self.read_bridge_request(wire, bridge.CHECKPOINT_SEARCH)
                stats = self.journal_stats(qmp)
                self.assertEqual((stats["wr_operations"], stats["flush_operations"]), (1, 1))
                launched = self.shell.read_prompt("host checkpoint launch")
                self.assertIn(b"agent host checkpoint saved (pending)", launched.splitlines())
                child = self.agent_child_handle(launched)
                self.assertEqual(search.request_id, int(child, 16))
                self.assertEqual(search.goal_id, int(goal, 16))
                self.assertEqual(search.operation, bytes.fromhex(session))
                journal.handle_request(session, search, service)
                self.expect_line("goal budget", b"available=0 reserved=20 spent=0")
                self.assertFalse(select([peer], [], [], 0)[0], "Guest repeated the search")
                self.assertEqual(journal.db.execute(BROKER_REQUESTS_SQL).fetchall(), [("settled", 1, 1)])

            recovery_args = ("--mode", "recover", "--checkpoint-disk", checkpoint,
                             "--journal", checkpoint.with_name("bridge.sqlite3"))
            with self.boot_shell(broker_args=recovery_args) as boot:
                self.assertIn(b"agent host checkpoint recovered (pending)", boot.splitlines())
                self.expect_line("agent resume", b"agent checkpoint resumed")
                self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                self.expect_line("recv hello", HOST_SEARCH_TEXT)
                self.expect_line("recv hello", b"no message")
                self.expect_line("goal budget", b"available=6 reserved=0 spent=14")
                reply = self.expect_line("recv --checkpoint hello", HOST_SEARCH_TEXT)
                self.assertIn(b"read_bytes=0 reply_bytes=14 host_calls=1", reply.splitlines())
            self.assertEqual(len(calls), 1)
            self.assertEqual(journal.db.execute(BROKER_REQUESTS_SQL).fetchall(), [("settled", 1, 1)])

    def expect_failed_host_checkpoint_launch(self, launched, peer, cause):
        self.assertRegex(
            launched,
            rb"(?m)^agent checkpoint storage outcome unknown "
            rb"generation=0x0000000000000001 checksum=0x[0-9a-f]{16}\r?$",
        )
        self.assertNotIn(b"agent host checkpoint saved (pending)", launched.splitlines())
        self.agent_child_handle(launched)
        self.expect_wait_once(2)
        self.expect_line("goal budget", b"available=20 reserved=0 spent=0")
        self.expect_line("goal close", b"goal closed")
        status = self.expect_line("agent status", b"attempt_failure=" + cause)
        self.assertIn(b"no current agent", status.splitlines())
        self.assertIn(b"attempted_generation=0x0000000000000001", status)
        self.expect_checkpoint_unavailable()
        self.assertFalse(select([peer], [], [], 0)[0], "Guest dispatched after an unconfirmed save")

    def test_host_checkpoint_launch_storage_timeout(self):
        with self.fresh_host_checkpoint() as (checkpoint, journal, _):
            trace = checkpoint.with_suffix(".log")
            with self.boot_journal_with_network(checkpoint, trace, broker=True) as (nic, qmp, connection):
                peer, _ = connection
                self.create_host_search_goal()
                self.hold_first_checkpoint_write(checkpoint, qmp)
                start = monotonic()
                self.shell.send(HOST_CHECKPOINT_COMMAND.encode("ascii") + b"\n")
                self.expect_checkpoint_waiting_for_storage(trace, nic, qmp, submitted_writes=1)
                self.assertFalse(select([peer], [], [], 0)[0], "Guest dispatched before the timeout")
                launched = self.shell.read_prompt("host checkpoint storage deadline")
                self.assertGreaterEqual(monotonic() - start, 0.45)
                self.expect_failed_host_checkpoint_launch(launched, peer, b"append-timeout")
            self.assertEqual(journal.db.execute(BROKER_REQUESTS_SQL).fetchall(), [])

    def test_host_checkpoint_launch_storage_flush_error(self):
        with self.fresh_host_checkpoint() as (checkpoint, journal, _):
            config = checkpoint.with_suffix(".blkdebug")
            config.write_text('[inject-error]\nevent = "flush_to_disk"\nerrno = "5"\n')
            with self.boot_controlled_bridge(
                checkpoint.parent, checkpoint=f"blkdebug:{config}:{checkpoint}",
            ) as (peer, _):
                self.create_host_search_goal()
                launched = self.shell.command(HOST_CHECKPOINT_COMMAND)
                self.expect_failed_host_checkpoint_launch(launched, peer, b"flush-error")

            recovery_args = ("--mode", "recover", "--checkpoint-disk", checkpoint,
                             "--journal", checkpoint.with_name("bridge.sqlite3"))
            with self.boot_shell(broker_args=recovery_args) as boot:
                self.assertIn(b"agent host checkpoint recovered (pending)", boot.splitlines())
                self.expect_line("agent resume", b"host checkpoint outcome unknown")
                self.expect_checkpoint_status(b"checkpoint=host-pending journal_writes=available")
                self.expect_line("goal status", b"no current goal")
            self.assertEqual(journal.db.execute(BROKER_REQUESTS_SQL).fetchall(), [])

    def test_host_checkpoint_wait_live_receipt(self):
        with (
            self.fresh_host_checkpoint() as (checkpoint, journal, session),
            mcp_search_fixture() as (port, calls),
        ):
            trace = checkpoint.with_suffix(".log")
            service = host_bridge.Service(lambda operation: host_bridge.run_mcp_search(port, operation), 1)
            with self.boot_controlled_bridge(
                checkpoint.parent, checkpoint=checkpoint, trace=trace,
            ) as (peer, wire):
                self.create_host_search_goal()
                self.expect_line(HOST_CHECKPOINT_COMMAND, b"agent host checkpoint saved (pending)")
                search = self.read_bridge_request(wire, bridge.CHECKPOINT_SEARCH)
                self.assertEqual(search.operation, bytes.fromhex(session))
                journal.handle_request(session, search, service)
                self.expect_line("goal budget", b"available=0 reserved=20 spent=0")

                self.shell.send(b"agent resume\n")
                lookup = self.read_bridge_request(wire, bridge.CHECKPOINT_LOOKUP)
                self.assertEqual(lookup.operation, search.operation)
                receipt = host_bridge.handle_checkpoint_request(journal.db, session, lookup)
                self.finish_waiting_checkpoint(peer, lookup, receipt, checkpoint, trace, b"agent resumed")
            self.assertEqual(len(calls), 1)
            self.assertEqual(journal.db.execute(BROKER_REQUESTS_SQL).fetchall(), [("settled", 1, 1)])

    def test_host_checkpoint_wait_recovered_timeout_and_retry(self):
        with (
            TemporaryDirectory(prefix="clavenar-checkpoint-retry-") as directory,
            mcp_search_fixture() as (port, calls),
        ):
            journal = Path(directory) / "bridge.sqlite3"
            checkpoint = Path(directory) / "checkpoint.img"
            trace = Path(directory) / "interrupts.log"
            self.prepare_host_checkpoint(journal, checkpoint, port, outcome=b" receipt recorded\n")
            session = host_bridge.checkpoint_session(checkpoint)
            pending = checkpoint.read_bytes()
            with (
                closing(sqlite3.connect(journal.as_uri() + "?mode=ro", uri=True)) as db,
                self.boot_controlled_bridge(directory, checkpoint=checkpoint, trace=trace) as (peer, wire),
            ):
                original = db.execute(CHECKPOINT_REQUESTS_SQL).fetchall()
                start = monotonic()
                self.shell.send(b"agent resume\n")
                first = self.read_bridge_request(wire, bridge.CHECKPOINT_LOOKUP)
                timeout = self.shell.read_prompt("lookup timeout")
                self.assertIn(b"host checkpoint outcome unknown", timeout.splitlines())
                self.assertGreaterEqual(monotonic() - start, 9.9)
                # The receive IRQ can arrive before the next resume registers its waiter.
                stale = bridge.encode_reply(first, bridge.Reply(bridge.OUTCOME_UNKNOWN))
                peer.sendall(stale[:5])
                self.expect_checkpoint_status(b"checkpoint=host-pending journal_writes=available")
                self.expect_line("goal status", b"no current goal")
                self.assertEqual(checkpoint.read_bytes(), pending)

                self.shell.send(b"agent resume\n")
                retry = self.read_bridge_request(wire, bridge.CHECKPOINT_LOOKUP)
                self.assertEqual(retry.operation, first.operation)
                self.assertNotEqual(retry.request_id, first.request_id)
                receipt = host_bridge.handle_checkpoint_request(db, session, retry)
                self.finish_waiting_checkpoint(
                    peer, retry, receipt, checkpoint, trace, b"agent checkpoint resumed", stale=stale[5:],
                )
                self.assertEqual(db.execute(CHECKPOINT_REQUESTS_SQL).fetchall(), original)
                self.assertEqual(db.execute(BROKER_REQUESTS_SQL).fetchall(), [("settled", 1, 1)])
            self.assertEqual(len(calls), 1)

    @contextmanager
    def stopped_host_checkpoint(self, *, receipt_committed, writable_page_limit=None):
        tool_called = Event()
        release_reply = Event()

        def hold_tool_reply():
            tool_called.set()
            release_reply.wait(SHELL_TIMEOUT)

        with (
            TemporaryDirectory(prefix="clavenar-host-crash-") as directory,
            mcp_search_fixture(
                drop_reply=not receipt_committed,
                before_tool_reply=None if receipt_committed else hold_tool_reply,
            ) as (port, calls),
        ):
            checkpoint = Path(directory) / "checkpoint.img"
            journal = Path(directory) / "bridge.sqlite3"
            db_uri = journal.as_uri() + "?mode=ro"
            args = ("--mode", "mcp", "--mcp-port", str(port), "--budget-calls", "1",
                    "--checkpoint-disk", checkpoint, "--journal", journal)
            # Keep the broker's socket directory inside the test directory for cleanup.
            with patch.dict(os.environ, TMPDIR=directory), self.boot_shell(broker_args=args) as boot:
                try:
                    self.assertIn(b"host bridge ready", boot.splitlines())
                    self.create_host_search_goal(writable_page_limit=writable_page_limit)
                    self.expect_line(HOST_CHECKPOINT_COMMAND, b"agent host checkpoint saved (pending)")
                    if receipt_committed:
                        self.shell.read_until(b" receipt recorded\n", "committed MCP receipt", broker=True)
                    else:
                        self.assertTrue(tool_called.wait(SHELL_TIMEOUT), "MCP did not reach the held reply")
                    self.assertEqual(len(calls), 1)
                    with closing(sqlite3.connect(db_uri, uri=True)) as db:
                        original = db.execute(CHECKPOINT_REQUESTS_SQL).fetchall()
                    self.assertEqual(len(original), 1)
                    session, request_id, state, reserved, used, _ = original[0]
                    expected = ("settled", 1, 1) if receipt_committed else ("in_flight", 1, 0)
                    self.assertEqual((state, reserved, used), expected)
                    self.assertEqual(calls[0][0], f"{session}/{request_id}")
                    self.assertEqual(self.shell.stop_abruptly(), -SIGKILL)
                finally:
                    release_reply.set()

            with closing(sqlite3.connect(db_uri, uri=True)) as db:
                self.assertEqual(db.execute(CHECKPOINT_REQUESTS_SQL).fetchall(), original)
                self.assertEqual(host_bridge.checkpoint_session(checkpoint), session)
                yield checkpoint, db, session
                self.assertEqual(db.execute(CHECKPOINT_REQUESTS_SQL).fetchall(), original)
            self.assertEqual(len(calls), 1)

    def request_checkpoint_after_crash(self, peer, wire, db, session, status, expected):
        self.shell.send(b"agent resume\n")
        lookup = self.read_bridge_request(wire, bridge.CHECKPOINT_LOOKUP)
        self.assertEqual(lookup.operation, bytes.fromhex(session))
        receipt = host_bridge.handle_checkpoint_request(db, session, lookup)
        self.assertEqual(receipt.status, status)
        peer.sendall(bridge.encode_reply(lookup, receipt))
        result = self.shell.read_prompt("resume after abrupt broker stop")
        self.assertIn(expected, result.splitlines())
        self.assertFalse(select([peer], [], [], 0)[0], "Guest sent another broker request")
        return lookup.request_id

    def test_host_checkpoint_crash_before_receipt(self):
        with self.stopped_host_checkpoint(receipt_committed=False) as (checkpoint, db, session):
            pending = checkpoint.read_bytes()
            with self.boot_controlled_bridge(checkpoint.parent, checkpoint=checkpoint) as (peer, wire):
                self.expect_checkpoint_status(b"checkpoint=host-pending journal_writes=available")
                unknown = b"host checkpoint outcome unknown"
                first = self.request_checkpoint_after_crash(
                    peer, wire, db, session, bridge.OUTCOME_UNKNOWN, unknown,
                )
                retry = self.request_checkpoint_after_crash(
                    peer, wire, db, session, bridge.OUTCOME_UNKNOWN, unknown,
                )
                self.assertNotEqual(first, retry)
                self.expect_checkpoint_status(b"checkpoint=host-pending journal_writes=available")
                self.expect_line("goal status", b"no current goal")
                self.expect_line("recv --checkpoint hello", b"no completed checkpoint reply")
                self.assertEqual(checkpoint.read_bytes(), pending)

    def test_host_checkpoint_crash_after_receipt(self):
        with self.stopped_host_checkpoint(receipt_committed=True) as (checkpoint, db, session):
            charges = b"read_bytes=0 reply_bytes=14 host_calls=1"
            with self.boot_controlled_bridge(checkpoint.parent, checkpoint=checkpoint) as (peer, wire):
                self.expect_checkpoint_status(b"checkpoint=host-pending journal_writes=available")
                self.request_checkpoint_after_crash(
                    peer, wire, db, session, bridge.TOOL_OK, b"agent checkpoint resumed",
                )
                self.expect_wait_once(0)
                self.expect_line("recv hello", HOST_SEARCH_TEXT)
                self.expect_line("recv hello", b"no message")
                self.expect_line("goal budget", b"available=6 reserved=0 spent=14")
                self.expect_line("goal close", b"goal closed")
                self.expect_checkpoint_status(b"checkpoint=host-completed journal_writes=available")
                self.assertFalse(select([peer], [], [], 0)[0], "Guest repeated the search")

            completed = checkpoint.read_bytes()
            with self.boot_shell(checkpoint, read_only=True) as boot:
                self.assertIn(b"agent host checkpoint completed", boot.splitlines())
                reply = self.expect_line("recv --checkpoint hello", HOST_SEARCH_TEXT)
                self.assertIn(charges, reply.splitlines())
                self.expect_line("agent resume", b"no current agent")
            self.assertEqual(checkpoint.read_bytes(), completed)

    def test_host_checkpoint_writable_page_limit_survives_reboot(self):
        limit = 256
        ceiling = f"writable_page_limit={limit}".encode()
        with self.stopped_host_checkpoint(
            receipt_committed=True, writable_page_limit=limit,
        ) as (checkpoint, db, session):
            saved = checkpoint.read_bytes()
            payload = self.checkpoint_payload(checkpoint, 1)
            self.assertEqual(payload[0], 0x85)
            self.assertEqual(payload[-8:], pack("<Q", limit))

            for bad_limit in (0, 1):
                with self.subTest(saved_limit=bad_limit):
                    changed = payload[:-8] + pack("<Q", bad_limit)
                    slot = (pack("<IIQ", 1, len(changed), 1) + changed).ljust(508, b"\0")
                    rejected = saved[:512] + slot + pack("<I", crc32(slot)) + saved[1024:]
                    checkpoint.write_bytes(rejected)
                    bridge_dir = checkpoint.parent / str(bad_limit)
                    bridge_dir.mkdir()
                    with self.boot_controlled_bridge(bridge_dir, checkpoint=checkpoint) as (peer, _):
                        if bad_limit:
                            self.expect_checkpoint_status(b"checkpoint=host-pending journal_writes=available")
                        self.expect_checkpoint_unavailable()
                        self.assertFalse(select([peer], [], [], 0)[0], "The refused recovery asked the broker for a receipt")
                    self.assertEqual(checkpoint.read_bytes(), rejected)

            checkpoint.write_bytes(saved)
            with self.boot_controlled_bridge(checkpoint.parent, checkpoint=checkpoint) as (peer, wire):
                self.request_checkpoint_after_crash(
                    peer, wire, db, session, bridge.TOOL_OK, b"agent checkpoint resumed",
                )
                self.expect_wait_once(0)
                self.expect_line("recv hello", HOST_SEARCH_TEXT)
                self.expect_line("goal budget", ceiling)
                self.assertEqual(self.read_goal_writable_pages(), (0, 0))
                self.expect_line("goal close", b"goal closed")
                self.expect_line("goal budget --last-closed", ceiling)
                self.assertFalse(select([peer], [], [], 0)[0], "The recovered agent repeated the search")

            terminal_payload = self.checkpoint_payload(checkpoint, 2)
            self.assertEqual(terminal_payload[0], 0x86)
            self.assertEqual(terminal_payload[1:len(payload)], payload[1:])
            terminal = checkpoint.read_bytes()
            with self.boot_shell(checkpoint, read_only=True) as boot:
                self.assertIn(b"agent host checkpoint completed", boot.splitlines())
                reply = self.expect_line("recv --checkpoint hello", HOST_SEARCH_TEXT)
                self.assertIn(b"read_bytes=0 reply_bytes=14 host_calls=1", reply.splitlines())
            self.assertEqual(checkpoint.read_bytes(), terminal)

    def test_host_checkpoint_invalid_receipt_stays_pending(self):
        with (
            TemporaryDirectory(prefix="clavenar-invalid-host-receipt-") as directory,
            mcp_search_fixture() as (port, calls),
        ):
            journal = Path(directory) / "bridge.sqlite3"
            checkpoint = Path(directory) / "checkpoint.img"
            recovery_args = ("--mode", "recover", "--checkpoint-disk", checkpoint, "--journal", journal)
            self.prepare_host_checkpoint(journal, checkpoint, port, outcome=b" receipt recorded\n")
            pending = checkpoint.read_bytes()

            with closing(sqlite3.connect(journal, isolation_level=None)) as db:
                db.execute("UPDATE mcp_calls SET result = ?", (b"\x1b[0m",))
                with self.boot_shell(broker_args=recovery_args) as boot:
                    self.assertIn(b"agent host checkpoint recovered (pending)", boot.splitlines())
                    self.expect_line("agent resume", b"host checkpoint outcome unknown")
                    self.expect_checkpoint_status(b"checkpoint=host-pending journal_writes=available")
                    self.expect_line("goal status", b"no current goal")
                self.assertEqual(checkpoint.read_bytes(), pending)

                db.execute("UPDATE mcp_calls SET result = ?", (HOST_SEARCH_TEXT,))
                db.execute("UPDATE requests SET used_units = 0")
                with self.boot_shell(broker_args=recovery_args):
                    self.expect_line("agent resume", b"host checkpoint outcome unknown")
                    self.expect_checkpoint_status(b"checkpoint=host-pending journal_writes=available")
                self.assertEqual(checkpoint.read_bytes(), pending)

                db.execute("UPDATE requests SET used_units = 1, selector = ?", (bridge.MCP_SEARCH,))
                with self.boot_shell(broker_args=recovery_args):
                    self.expect_line("agent resume", b"host checkpoint outcome unknown")
                    self.expect_checkpoint_status(b"checkpoint=host-pending journal_writes=available")
                self.assertEqual(checkpoint.read_bytes(), pending)

                db.execute("UPDATE requests SET selector = ?", (bridge.CHECKPOINT_SEARCH,))
                session = host_bridge.checkpoint_session(checkpoint)
                result = bridge.Reply(bridge.TOOL_OK, b"\x01" + HOST_SEARCH_TEXT)
                self.assertEqual(host_bridge.lookup_checkpoint(db, session), result)
                db.execute("UPDATE requests SET selector = NULL")
                self.assertEqual(host_bridge.lookup_checkpoint(db, session), result)
                db.execute("ALTER TABLE requests DROP COLUMN selector")
                with self.boot_shell(broker_args=recovery_args):
                    self.expect_line("agent resume", b"agent checkpoint resumed")
                    self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                    self.expect_line("recv hello", HOST_SEARCH_TEXT)
                    self.expect_line("goal budget", b"available=6 reserved=0 spent=14")
            self.assertEqual(len(calls), 1)

    def test_recovered_host_checkpoint_status(self):
        with (
            TemporaryDirectory(prefix="clavenar-host-status-") as directory,
            mcp_search_fixture() as (port, calls),
        ):
            journal = Path(directory) / "bridge.sqlite3"
            checkpoint = Path(directory) / "checkpoint.img"
            recovery_args = ("--mode", "recover", "--checkpoint-disk", checkpoint, "--journal", journal)
            self.prepare_host_checkpoint(journal, checkpoint, port, outcome=b" receipt recorded\n")
            pending = checkpoint.read_bytes()

            with closing(sqlite3.connect(journal.as_uri() + "?mode=ro", uri=True)) as db:
                original = db.execute(CHECKPOINT_REQUESTS_SQL).fetchall()
                self.assertEqual(db.execute(BROKER_REQUESTS_SQL).fetchall(), [("settled", 1, 1)])
                self.assertEqual(db.execute("SELECT result FROM mcp_calls").fetchall(), [(HOST_SEARCH_TEXT,)])
                self.assertEqual(len(calls), 1)

                with self.boot_shell(checkpoint, read_only=True) as boot:
                    self.assertIn(b"agent host checkpoint recovered (pending)", boot.splitlines())
                    self.expect_checkpoint_status(b"checkpoint=host-pending journal_writes=unavailable")
                    self.expect_line("agent resume", b"checkpoint journal writes unavailable")
                    self.expect_line("goal status", b"no current goal")
                self.assertEqual(checkpoint.read_bytes(), pending)

                with self.boot_shell(broker_args=recovery_args) as boot:
                    self.assertIn(b"agent host checkpoint recovered (pending)", boot.splitlines())
                    self.expect_checkpoint_status(b"checkpoint=host-pending journal_writes=available")
                    self.assertEqual(checkpoint.read_bytes(), pending)
                    self.expect_line("agent resume", b"agent checkpoint resumed")
                    self.expect_line("wait hello", b"hello exited 0x0000000000000000")
                    self.expect_line("recv hello", HOST_SEARCH_TEXT)
                    self.expect_line("goal budget", b"available=6 reserved=0 spent=14")
                    self.expect_line("goal close", b"goal closed")
                    completed = checkpoint.read_bytes()
                    self.expect_checkpoint_status(b"checkpoint=host-completed journal_writes=available")
                self.assertNotEqual(completed, pending)
                self.assertEqual(checkpoint.read_bytes(), completed)

                sector_bytes = 512
                unpaired = bytearray(completed)
                unpaired[sector_bytes:2 * sector_bytes] = bytes(sector_bytes)
                unpaired_checkpoint = checkpoint.with_name("unpaired-host-completion.img")
                unpaired_checkpoint.write_bytes(unpaired)
                self.expect_checkpoint_history_rejected(unpaired_checkpoint)

                changed = bytearray(completed)
                terminal = memoryview(changed)[2 * sector_bytes:3 * sector_bytes]
                # The reply limit follows the header, tag, operation, definition pin and tool ID.
                limit_offset = 16 + 1 + 16 + 34 + 8
                limit, = unpack_from("<Q", terminal, limit_offset)
                self.assertEqual(limit, 20)
                terminal[limit_offset:limit_offset + 8] = pack("<Q", limit + 1)
                terminal[-4:] = pack("<I", crc32(terminal[:-4]))
                changed_checkpoint = checkpoint.with_name("changed-host-reply-limit.img")
                changed_checkpoint.write_bytes(changed)
                self.expect_checkpoint_history_rejected(changed_checkpoint)

                with self.boot_shell(checkpoint, read_only=True) as boot:
                    self.assertIn(b"agent host checkpoint completed", boot.splitlines())
                    self.expect_checkpoint_status(b"checkpoint=host-completed journal_writes=unavailable")
                    reply = self.expect_line("recv --checkpoint hello", HOST_SEARCH_TEXT)
                    self.assertIn(b"read_bytes=0 reply_bytes=14 host_calls=1", reply.splitlines())
                    self.expect_line("goal status", b"no current goal")
                self.assertEqual(checkpoint.read_bytes(), completed)
                self.assertEqual(db.execute(CHECKPOINT_REQUESTS_SQL).fetchall(), original)
            self.assertEqual(len(calls), 1)

    def test_checkpoint_cancellation_storage_wait_recovered_host(self):
        with (
            TemporaryDirectory(prefix="clavenar-host-cancel-disk-") as directory,
            mcp_search_fixture(drop_reply=True) as (port, calls),
        ):
            journal = Path(directory) / "bridge.sqlite3"
            checkpoint = Path(directory) / "checkpoint.img"
            trace = checkpoint.with_suffix(".log")
            self.prepare_host_checkpoint(journal, checkpoint, port, outcome=b" outcome unknown\n")
            with closing(sqlite3.connect(journal.as_uri() + "?mode=ro", uri=True)) as db:
                original = db.execute(CHECKPOINT_REQUESTS_SQL).fetchall()
                self.assertEqual(db.execute(BROKER_REQUESTS_SQL).fetchall(), [("in_flight", 1, 0)])
                with self.boot_journal_with_network(checkpoint, trace, broker=True) as (nic, qmp, connection):
                    peer, _ = connection
                    self.expect_checkpoint_status(b"checkpoint=host-pending journal_writes=available")
                    self.hold_first_checkpoint_write(checkpoint, qmp)
                    pending = checkpoint.read_bytes()
                    self.shell.send(b"goal cancel --checkpoint\n")
                    self.expect_checkpoint_waiting_for_storage(trace, nic, qmp, submitted_writes=1)
                    self.assertEqual(checkpoint.read_bytes(), pending)
                    self.assertFalse(select([peer], [], [], 0)[0], "Guest sent a broker request during cancellation")

                    self.set_journal_write_rate(qmp, 0)
                    result = self.shell.read_prompt("host checkpoint cancellation flush")
                    self.assertIn(b"agent checkpoint cancelled", result.splitlines())
                    stats = self.journal_stats(qmp)
                    self.assertEqual((stats["wr_operations"], stats["flush_operations"]), (1, 1))
                    self.expect_checkpoint_status(b"checkpoint=host-cancelled journal_writes=available")
                    self.expect_checkpoint_unavailable()
                    self.assertFalse(select([peer], [], [], 0)[0], "Guest sent a broker request after cancellation")

                recovery_args = ("--mode", "recover", "--checkpoint-disk", checkpoint, "--journal", journal)
                with self.boot_shell(broker_args=recovery_args) as boot:
                    self.assertIn(b"agent checkpoint cancelled", boot.splitlines())
                    self.expect_checkpoint_status(b"checkpoint=host-cancelled journal_writes=available")
                    self.expect_checkpoint_unavailable()
                self.assertEqual(db.execute(CHECKPOINT_REQUESTS_SQL).fetchall(), original)
            self.assertEqual(len(calls), 1)

    def test_cancel_recovered_host_checkpoint(self):
        with (
            TemporaryDirectory(prefix="clavenar-host-cancel-") as directory,
            mcp_search_fixture(drop_reply=True) as (port, calls),
        ):
            journal = Path(directory) / "bridge.sqlite3"
            checkpoint = Path(directory) / "checkpoint.img"
            recovery_args = ("--mode", "recover", "--checkpoint-disk", checkpoint, "--journal", journal)
            self.prepare_host_checkpoint(journal, checkpoint, port, outcome=b" outcome unknown\n")
            pending = checkpoint.read_bytes()
            with closing(sqlite3.connect(journal.as_uri() + "?mode=ro", uri=True)) as db:
                original = db.execute(CHECKPOINT_REQUESTS_SQL).fetchall()
                self.assertEqual(len(original), 1)
                session_id, request_id, state, reserved, used, reply = original[0]
                self.assertEqual(session_id, pending[8:24].hex())
                self.assertEqual((state, reserved, used, reply), ("in_flight", 1, 0, None))
                expected_calls = [(
                    f"{session_id}/{request_id}",
                    {"name": "text.search", "arguments": {"pattern": "Hello"}},
                )]
                self.assertEqual(calls, expected_calls)

                with self.boot_shell(checkpoint, read_only=True) as boot:
                    self.assertIn(b"agent host checkpoint recovered (pending)", boot.splitlines())
                    self.expect_line("goal cancel --checkpoint", b"checkpoint journal writes unavailable")
                self.assertEqual(checkpoint.read_bytes(), pending)

                with self.boot_shell(broker_args=recovery_args) as boot:
                    self.assertIn(b"agent host checkpoint recovered (pending)", boot.splitlines())
                    self.expect_line("agent resume", b"host checkpoint outcome unknown")
                    self.create_host_search_goal()
                    self.expect_line(
                        "goal cancel --checkpoint",
                        b"close the current goal before cancelling a checkpoint",
                    )
                    self.expect_line("goal close", b"goal closed")
                    self.expect_line("goal cancel --checkpoint", b"agent checkpoint cancelled")
                    self.expect_checkpoint_unavailable()
                cancelled = checkpoint.read_bytes()
                self.assertNotEqual(cancelled, pending)
                self.assertEqual(cancelled[:1024], pending[:1024])

                with self.boot_shell(broker_args=recovery_args) as boot:
                    self.assertIn(b"agent checkpoint cancelled", boot.splitlines())
                    self.expect_checkpoint_status(b"checkpoint=host-cancelled journal_writes=available")
                    self.expect_checkpoint_unavailable()
                    self.expect_line("goal cancel --checkpoint", b"no pending checkpoint")
                    self.create_host_search_goal()
                    self.expect_line(HOST_CHECKPOINT_COMMAND, b"cannot start agent")
                self.assertEqual(checkpoint.read_bytes(), cancelled)
                self.assertEqual(db.execute(CHECKPOINT_REQUESTS_SQL).fetchall(), original)
            self.assertEqual(calls, expected_calls)


if __name__ == "__main__":
    native_policy = sys.argv[1:] == ["--native-policy"]
    receipt = os.getenv("CLV_NATIVE_POLICY_REPORT")
    if receipt and not native_policy:
        raise SystemExit("CLV_NATIVE_POLICY_REPORT requires --native-policy")
    identity = source_identity(ROOT) if receipt else None
    if native_policy:
        methods = [f"test_{name}" for name in NATIVE_POLICY_CASES]
        missing = [method for method in methods if not callable(getattr(GuestOnlyShellTest, method, None))]
        if missing:
            raise SystemExit(f"native policy cases have no test method {', '.join(missing)}")
        sys.argv[1:] = [f"GuestOnlyShellTest.{method}" for method in methods]
    result = unittest.main(exit=False).result
    if not result.wasSuccessful():
        raise SystemExit(1)
    if receipt:
        if result.testsRun != len(NATIVE_POLICY_CASES) or result.skipped or result.expectedFailures:
            raise SystemExit("the native policy suite did not confirm every case")
        accelerator = os.getenv("CLV_AMD64_ACCEL", "tcg") if ARCH == "amd64" else "tcg"
        write_report(ROOT, receipt, identity, KERNEL, ARCH, accelerator)
