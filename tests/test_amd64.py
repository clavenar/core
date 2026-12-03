"""Boot the AMD64 PC and verify a separately linked native SDK program."""

from contextlib import ExitStack, closing
from hashlib import sha256
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
import re
import sqlite3
from pathlib import Path
from select import select
from subprocess import PIPE, STDOUT, Popen, run
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic, sleep
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "platforms" / "qemu-riscv64-virt"))
from test_qemu_guest_only import QemuShell
from qemu_artifacts import build_cargo_example, newc_archive

TARGET = "x86_64-unknown-none"
BUILD = ROOT / "target"
KERNEL = BUILD / TARGET / "release" / "clavenar-kernel"


def boot_until(payload, marker, *, interactions=(), required=(), kernel=KERNEL, qemu_args=(), timeout=15):
    command = [
        "qemu-system-x86_64", "-machine", "pc", "-accel", os.getenv("CLV_AMD64_ACCEL", "tcg"),
        "-m", "128M", "-smp", "1", "-display", "none", "-monitor", "none",
        "-serial", "stdio", "-nic", "none", "-no-reboot",
    ]
    if kernel is not None:
        command.extend(["-kernel", kernel])
    command.extend(qemu_args)
    if payload is not None:
        command.extend(["-initrd", payload])
    with Popen(command, stdin=PIPE, stdout=PIPE, stderr=STDOUT) as guest:
        data = bytearray()
        deadline = monotonic() + timeout
        position = 0
        try:
            steps = [*interactions, (marker, None)]
            for step, (expected, reply) in enumerate(steps + [(item, None) for item in required]):
                if step >= len(steps):
                    position = 0  # Preemptible tasks can complete in either order.
                while (index := data.find(expected, position)) < 0:
                    remaining = deadline - monotonic()
                    if remaining <= 0 or not select([guest.stdout], [], [], remaining)[0]:
                        raise AssertionError(f"Missing {expected!r} in AMD64 serial output {bytes(data)!r}")
                    chunk = os.read(guest.stdout.fileno(), 4096)
                    if not chunk:
                        raise AssertionError(f"QEMU exited while waiting for {expected!r}: {bytes(data)!r}")
                    data.extend(chunk)
                position = index + len(expected)
                if reply is not None:
                    guest.stdin.write(reply)
                    guest.stdin.flush()
        finally:
            guest.kill()
        return bytes(data)


def pci_disk(image, *, name="disk", slot=6, readonly=False):
    mode = ",readonly=on" if readonly else ""
    return ["-drive", f"if=none,id={name},format=raw,file={image},cache=writeback{mode}",
            "-device", f"virtio-blk-pci,drive={name},addr={slot:x}.0,disable-legacy=on"]


class Amd64Boot(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        run(["cargo", "build", "--locked", "-p", "clavenar-kernel", "--target", TARGET,
             "--target-dir", BUILD, "--release"], cwd=ROOT, check=True)

    def test_native_shell(self):
        output = boot_until(None, b"AMD64 user exited status=0", interactions=[
            (b"clsh> ", b"help\n"), (b"List commands and options", None),
            (b"clsh> ", b"exit\n"),
        ])
        self.assertIn(b"Hello from user mode\r\n", output)
        self.assertIn(b"Exit the shell", output)

    def test_shell_reads_ramfs(self):
        boot_until(None, b"AMD64 user exited status=0", interactions=[
            (b"clsh> ", b"ls\n"), (b"hello.txt", None),
            (b"clsh> ", b"cat /hello.txt\n"), (b"Hello from RamFS", None),
            (b"clsh> ", b"exit\n"),
        ])

    def test_shell_edits_workspace(self):
        boot_until(None, b"AMD64 user exited status=0", interactions=[
            (b"clsh> ", b"mkdir /work\n"), (b"clsh> ", b"cd /work\n"),
            (b"clsh> ", b"pwd\n"), (b"/work\r\n", None),
            (b"clsh> ", b"write note hello-workspace\n"),
            (b"clsh> ", b"cat note\n"), (b"hello-workspace\r\n", None),
            (b"clsh> ", b"rm note\n"), (b"clsh> ", b"cd /\n"),
            (b"clsh> ", b"rmdir /work\n"), (b"clsh> ", b"exit\n"),
        ])

    def test_newc_assets(self):
        with TemporaryDirectory() as directory:
            archive = Path(directory) / "boot.cpio"
            archive.write_bytes(newc_archive([(b"wasm/readme.txt", b"archive asset\r\n")]))
            boot_until(archive, b"AMD64 user exited status=0", interactions=[
                (b"clsh> ", b"cat /initrd/readme.txt\n"), (b"archive asset\r\n", None),
                (b"clsh> ", b"exit\n"),
            ])

    def test_shell_after_external_exit(self):
        image = build_cargo_example(BUILD, "abi_probe", target=TARGET)
        boot_until(image, b"Hello from RamFS", interactions=[
            (b"clsh> ", b"cat /hello.txt\n"),
        ], required=[b"AMD64 user exited status=0"])

    def test_user_fault_releases_cpu_to_shell(self):
        image = build_cargo_example(BUILD, "fault_probe", target=TARGET)
        boot_until(image, b"Hello from RamFS", interactions=[
            (b"clsh> ", b"cat /hello.txt\n"),
        ], required=[b"AMD64 user fault vector=6 "])

    def test_invalid_module_preserves_shell(self):
        with TemporaryDirectory() as directory:
            image = Path(directory) / "bad.bin"
            for contents, reason in [(b"invalid ELF", b"User ELF load failed for external"),
                                     (b"070701short", b"boot module rejected")]:
                with self.subTest(reason=reason):
                    image.write_bytes(contents)
                    boot_until(image, b"AMD64 user exited status=0", interactions=[
                        (reason, None), (b"clsh> ", b"exit\n"),
                    ])

    def test_unoptimized_boot(self):
        run(["cargo", "build", "--locked", "-p", "clavenar-kernel", "--target", TARGET,
             "--target-dir", BUILD], cwd=ROOT, check=True)
        boot_until(None, b"Hello from RamFS", kernel=BUILD / TARGET / "debug/clavenar-kernel",
                   interactions=[(b"clsh> ", b"cat /hello.txt\n")])

    def test_two_independent_archive_programs(self):
        first = build_cargo_example(BUILD, "fault_probe", target=TARGET)
        second = build_cargo_example(BUILD, "abi_probe", target=TARGET)
        with TemporaryDirectory() as directory:
            archive = Path(directory) / "boot.cpio"
            archive.write_bytes(newc_archive([(b"external.elf", first.read_bytes()),
                                             (b"external2.elf", second.read_bytes())]))
            boot_until(archive, b"Hello from RamFS", interactions=[
                (b"clsh> ", b"wait external\n"), (b"no pending launch", None),
                (b"clsh> ", b"run external\n"), (b"clsh> ", b"run external2\n"),
                (b"clsh> ", b"wait external2\n"), (b"external2 exited 0x0000000000000000", None),
                (b"clsh> ", b"cat /hello.txt\n"),
            ], required=[b"AMD64 user fault vector=6 ", b"AMD64 user exited status=0"])

    def test_goal_child_and_typed_reply(self):
        boot_until(None, b"goal closed", interactions=[
            (b"clsh> ", b"goal create --children 1 --reply-bytes 10\n"),
            (b"goal created 0x", None), (b"clsh> ", b"goal run --reply-bytes 10 echo\n"),
            (b"goal child=0x", None), (b"clsh> ", b"wait echo\n"),
            (b"echo exited 0x0000000000000000", None), (b"clsh> ", b"recv echo\n"),
            (b"echo ready", None), (b"clsh> ", b"goal close\n"),
        ])

    def test_virtio_pci_discovery(self):
        for mode in ("on", "off"):
            with self.subTest(disable_legacy=mode):
                output = boot_until(None, b"clsh> ", qemu_args=[
                    "-device", f"virtio-rng-pci,addr=06.0,disable-legacy={mode}",
                ])
                self.assertIn(b"PCI virtio 00:06.0 type=4\r\n", output)
                self.assertIn(b"PCI virtio type=4 version1=1", output)
                self.assertIn(b"virtio rng ready", output)
                self.assertRegex(output, rb"PCI modern transport capabilities present common=0x[1-9a-f][0-9a-f]+ notify=0x[1-9a-f][0-9a-f]+")

    def test_durable_commit_survives_reboot(self):
        with TemporaryDirectory() as directory:
            journal = Path(directory) / "rename.raw"
            journal.write_bytes(b"CLVRNM01".ljust(3 * 512, b"\0"))
            boot_until(None, b"rename committed", qemu_args=pci_disk(journal), interactions=[
                (b"durable rename journal ready", None),
                (b"clsh> ", b"write /draft.txt keep\n"),
                (b"clsh> ", b"goal create --durable --preserve-file /draft.txt --reply-bytes 0\n"),
                (b"goal created", None), (b"clsh> ", b"goal grant-file --stage-rename /draft.txt\n"),
                (b"file granted", None), (b"clsh> ", b"agent run hello --stage-rename final.txt\n"),
                (b"clsh> ", b"wait hello\n"), (b"hello exited 0x0000000000000000", None),
                (b"clsh> ", b"goal diff --via echo\n"), (b"ready to commit", None),
                (b"clsh> ", b"goal commit\n"),
            ])
            saved = journal.read_bytes()
            boot_until(None, b"keep\r\n", qemu_args=pci_disk(journal, readonly=True), interactions=[
                (b"durable rename recovered generation=0x0000000000000001", None),
                (b"durable rename journal writes unavailable", None),
                (b"clsh> ", b"cat /final.txt\n"),
            ])
            self.assertEqual(journal.read_bytes(), saved)

    def test_console_bridge_negotiation(self):
        for mode, expected in [("probe-only", b"host bridge ready"),
                               ("invalid-probe", b"host bridge invalid reply"),
                               ("silent-probe", b"host bridge timed out")]:
            with self.subTest(mode=mode), closing(QemuShell(broker_args=[
                "--arch", "amd64", "--accel", os.getenv("CLV_AMD64_ACCEL", "tcg"), "--mode", mode,
            ])) as guest:
                self.assertIn(expected, guest.read_prompt("boot"))
                self.assertIn(b"Hello from RamFS", guest.command("cat /hello.txt"))

    def test_busy_child_obeys_native_time_limits(self):
        target = BUILD / "amd64-cpu-fixture"
        run(["cargo", "build", "--locked", "-p", "clavenar-kernel", "--target", TARGET, "--release",
             "--features", "qemu-goal-cancel-reason-test", "--target-dir", target], cwd=ROOT, check=True)
        args = ["--arch", "amd64", "--accel", os.getenv("CLV_AMD64_ACCEL", "tcg"), "--mode", "probe-only",
                "--kernel", target / TARGET / "release" / "clavenar-kernel"]
        with closing(QemuShell(broker_args=args)) as guest:
            guest.read_prompt("boot")
            for limit, reason in (("--timeout-ms 300", b"deadline"), ("--cpu-ms 1", b"cpu-budget")):
                self.assertIn(b"goal created", guest.command(f"goal create {limit}"))
                self.assertIn(b"file granted", guest.command("goal grant-file /hello.txt"))
                launched = guest.command("goal run grep")
                self.assertIn(b"goal child=", launched)
                waited = guest.command("wait grep")
                self.assertIn(b"grep cancelled reason=" + reason, waited)
                if reason == b"deadline":
                    self.assertIn(b"CPU fixture spinning", launched + waited)
                self.assertIn(b"goal closed", guest.command("goal close"))

    @unittest.skipIf(os.getenv("CLV_AMD64_ACCEL") == "kvm", "TCG can omit the virtual CPU's APIC")
    def test_pit_fallback_wakes_a_parked_guest(self):
        # The deadline spans several maximum-length 16-bit PIT counts.
        boot_until(None, b"hello cancelled reason=deadline", qemu_args=("-cpu", "qemu64,-apic"), interactions=[
            (b"clsh> ", b"goal create --timeout-ms 600\n"),
            (b"clsh> ", b"agent run --suspended hello\n"),
            (b"clsh> ", b"wait hello\n"),
        ], required=[b"AMD64 scheduler timer=PIT one-shot", b"child=0x"])

    def test_idle_deadlines_are_ordered(self):
        args = ["--arch", "amd64", "--accel", os.getenv("CLV_AMD64_ACCEL", "tcg"), "--mode", "probe-only"]
        with closing(QemuShell(broker_args=args)) as guest:
            guest.read_prompt("boot")
            for command, expected in (
                ("goal create --timeout-ms 900", b"goal created"),
                ("agent run --suspended hello", b"child=0x"),
                ("goal observe --on-read-budget-denial echo --timeout-ms 100", b"goal monitor=0x"),
                ("event", b"goal monitor cancelled"),
                ("goal observe --collect", b"read-denial watch expired"),
                ("agent status", b"Suspended child="),
                ("event", b"hello cancelled"),
                ("wait hello", b"hello cancelled reason=deadline"),
                ("goal close", b"goal closed"),
            ):
                self.assertIn(expected, guest.command(command), command)

    def test_preempted_simd_contexts(self):
        image = build_cargo_example(BUILD, "simd_probe", target=TARGET).read_bytes()
        with TemporaryDirectory() as directory:
            archive = Path(directory) / "workers.cpio"
            archive.write_bytes(newc_archive([(b"external.elf", image), (b"external2.elf", image)]))
            boot_until(archive, b"simd odd preserved", interactions=[
                (b"clsh> ", b"run external\n"), (b"clsh> ", b"run external2\n"),
            ], required=[b"simd even preserved"])

    def test_pinned_boot_inputs(self):
        with TemporaryDirectory() as directory:
            archive = Path(directory) / "assets"
            journal = Path(directory) / "unused.sqlite"
            archive.write_bytes(newc_archive([(b"wasm/pin.txt", b"verified input\r\n")]))
            pins = ["--kernel-sha256", sha256(KERNEL.read_bytes()).hexdigest(),
                    "--initrd", archive, "--initrd-sha256", sha256(archive.read_bytes()).hexdigest()]
            args = ["--arch", "amd64", "--accel", os.getenv("CLV_AMD64_ACCEL", "tcg"), *pins]
            with closing(QemuShell(broker_args=[*args, "--mode", "probe-only"])) as guest:
                self.assertIn(b"host bridge ready", guest.read_prompt("verified boot"))
                self.assertIn(b"verified input", guest.command("cat /initrd/pin.txt"))
            bridge = ROOT / "platforms/qemu-riscv64-virt/host_bridge.py"
            for option in ("--kernel-sha256", "--initrd-sha256"):
                denied = run([sys.executable, bridge, *args, option, "0" * 64, "--mode", "search",
                              "--journal", journal], cwd=ROOT, capture_output=True, timeout=5)
                self.assertEqual(denied.returncode, 2)
                self.assertIn(b"SHA-256 mismatch", denied.stderr)
                self.assertFalse(journal.exists())

    def test_session_records_measured_machine(self):
        with TemporaryDirectory() as directory:
            journal = Path(directory) / "broker.sqlite3"
            archive = Path(directory) / "boot.cpio"
            archive.write_bytes(newc_archive([(b"wasm/readme.txt", b"receipt")]))
            accel = os.getenv("CLV_AMD64_ACCEL", "tcg")
            args = ["--arch", "amd64", "--accel", accel, "--mode", "search", "--journal", journal]
            for extra in ([], ["--initrd", archive]):
                with closing(QemuShell(broker_args=[*args, *extra])) as guest:
                    self.assertIn(b"host bridge ready", guest.read_prompt("measured machine"))
            with closing(sqlite3.connect(journal.as_uri() + "?mode=ro", uri=True)) as db:
                rows = db.execute("SELECT architecture,accelerator,kernel_sha256,initrd_sha256 "
                                  "FROM sessions JOIN machine_boots ON session_id=id ORDER BY sessions.rowid")
                kernel_pin = sha256(KERNEL.read_bytes()).hexdigest()
                self.assertEqual(list(rows), [("amd64", accel, kernel_pin, None),
                                              ("amd64", accel, kernel_pin, sha256(archive.read_bytes()).hexdigest())])

    def test_host_lease_stops_guest_and_broker(self):
        for cancel, expected in ((False, 124), (True, 143)):
            with self.subTest(cancel=cancel), TemporaryDirectory() as directory:
                journal = Path(directory) / "broker.sqlite3"
                duration = "10000" if cancel else "1800"
                args = ["--arch", "amd64", "--accel", os.getenv("CLV_AMD64_ACCEL", "tcg"),
                        "--lease-ms", duration, "--mode", "search", "--journal", journal]
                with closing(QemuShell(broker_args=args)) as guest:
                    self.assertIn(b"host bridge ready", guest.read_prompt("leased boot"))
                    self.assertIn(b"Hello from RamFS", guest.command("cat /hello.txt"))
                    if cancel:
                        guest.guest.terminate()
                    self.assertEqual(guest.guest.wait(timeout=4), expected)
                    self.assertEqual(guest.guest.stdout.read(), b"")

    @unittest.skipUnless(sys.platform == "linux", "Linux parent-death contract")
    def test_supervisor_loss_closes_worker_and_guest(self):
        def child(pid):
            children = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
            self.assertEqual(len(children), 1)
            return int(children[0])

        with TemporaryDirectory() as directory, ExitStack() as stack:
            args = ["--arch", "amd64", "--accel", os.getenv("CLV_AMD64_ACCEL", "tcg"),
                    "--mode", "probe-only", "--lease-ms", "12000"]
            guest = stack.enter_context(closing(QemuShell(
                broker_args=args, env={**os.environ, "TMPDIR": directory})))
            self.assertIn(b"host bridge ready", guest.read_prompt("boot"))
            broker = child(guest.guest.pid)
            qemu = child(broker)
            descriptors = [os.pidfd_open(pid) for pid in (broker, qemu)]
            for descriptor in descriptors:
                stack.callback(os.close, descriptor)
            guest.guest.kill()
            self.assertEqual(guest.guest.wait(timeout=3), -9)
            for descriptor in descriptors:
                self.assertTrue(select([descriptor], [], [], 3)[0], "worker survived supervisor loss")

    @unittest.skipUnless(sys.platform == "linux", "Linux QEMU process restrictions")
    def test_leased_worker_device_profile(self):
        args = ["--arch", "amd64", "--accel", os.getenv("CLV_AMD64_ACCEL", "tcg"),
                "--mode", "probe-only", "--lease-ms", "12000"]
        env = {**os.environ, "CLV_TEST_PROVIDER_SECRET": "only-for-the-broker"}
        with closing(QemuShell(broker_args=args, env=env)) as guest:
            self.assertIn(b"host bridge ready", guest.read_prompt("restricted boot"))
            pid = guest.guest.pid
            for _ in range(2):
                pid = int(Path(f"/proc/{pid}/task/{pid}/children").read_text().strip())
            command = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
            for option in (b"-monitor", b"-display", b"-nic"):
                self.assertEqual(command[command.index(option) + 1], b"none")
            sockets = [value for value in command if value.startswith(b"socket,id=bridge,")]
            self.assertEqual(len(sockets), 1)
            self.assertRegex(sockets[0], rb"^socket,id=bridge,fd=[0-9]+$")
            self.assertIn(b"-nodefaults", command)
            self.assertIn(b"-no-user-config", command)
            worker_env = Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
            names = {field.split(b"=", 1)[0] for field in worker_env if field}
            self.assertTrue(names <= {b"PATH", b"LC_ALL", b"TMPDIR", b"LC_CTYPE"}, names)
            self.assertNotIn(b"CLV_TEST_PROVIDER_SECRET", names)
            status = Path(f"/proc/{pid}/status").read_text()
            self.assertRegex(status, r"(?m)^Seccomp:\s+2$")
            self.assertRegex(status, r"(?m)^NoNewPrivs:\s+1$")
            self.assertIn(b"Hello from RamFS", guest.command("cat /hello.txt"))

    def test_machine_record_survives_expiry(self):
        with TemporaryDirectory() as directory:
            record = Path(directory) / "machine"
            args = ["--arch", "amd64", "--mode", "search", "--journal", Path(directory) / "broker.sqlite",
                    "--lease-ms", "1800", "--machine-dir", record]
            with closing(QemuShell(broker_args=args)) as guest:
                self.assertIn(b"host bridge ready", guest.read_prompt("recorded boot"))
                started = json.loads((record / "machine.json").read_text())
                deadline = monotonic() + 1
                while started["state"] == "booting" and monotonic() < deadline:
                    sleep(0.01)
                    started = json.loads((record / "machine.json").read_text())
                self.assertEqual(started["state"], "running")
                self.assertEqual(started["kernel_sha256"], sha256(KERNEL.read_bytes()).hexdigest())
                with closing(sqlite3.connect(Path(directory) / "broker.sqlite")) as db:
                    session, = db.execute("SELECT id FROM sessions").fetchone()
                    self.assertEqual(started["broker_session"], session)
                self.assertEqual(guest.guest.wait(timeout=4), 124)
            bridge = ROOT / "platforms/qemu-riscv64-virt/host_bridge.py"
            finished = json.loads(run([sys.executable, bridge, "--machine-status", record],
                                      check=True, capture_output=True).stdout)
            self.assertEqual(finished["machine_id"], started["machine_id"])
            self.assertEqual((finished["state"], finished["exit_status"]), ("expired", 124))
            self.assertGreater(finished["finished_unix_ns"], started["created_unix_ns"])
            retry = run([sys.executable, bridge, *args], capture_output=True)
            self.assertNotEqual(retry.returncode, 0)
            self.assertEqual(json.loads((record / "machine.json").read_text()), finished)

    def test_cancel_machine_by_identity(self):
        bridge = ROOT / "platforms/qemu-riscv64-virt/host_bridge.py"
        with TemporaryDirectory() as directory, ExitStack() as stack:
            nested = Path(directory) / ("workspace-" * 14)
            nested.mkdir(mode=0o700)
            records = [nested / "first", Path(directory) / "second"]
            guests = []
            for record in records:
                args = ["--arch", "amd64", "--mode", "probe-only", "--lease-ms", "12000",
                        "--machine-dir", record]
                guest = stack.enter_context(closing(QemuShell(broker_args=args)))
                guest.read_prompt("machine boot")
                guests.append(guest)
            first = run([sys.executable, bridge, "--cancel-machine", records[0]], check=True, capture_output=True)
            self.assertEqual(json.loads(first.stdout)["state"], "cancelled")
            self.assertEqual(guests[0].guest.wait(timeout=2), 143)
            again = run([sys.executable, bridge, "--cancel-machine", records[0]], check=True, capture_output=True)
            self.assertEqual(first.stdout, again.stdout)
            self.assertFalse((records[0] / "control.sock").exists())
            self.assertIn(b"Hello from RamFS", guests[1].command("cat /hello.txt"))

    @unittest.skipUnless(sys.platform == "linux", "Linux machine owner recovery")
    def test_reconcile_interrupted_machine(self):
        bridge = ROOT / "platforms/qemu-riscv64-virt/host_bridge.py"
        with TemporaryDirectory() as directory:
            record = Path(directory) / "machine"
            args = ["--arch", "amd64", "--mode", "probe-only", "--lease-ms", "12000", "--machine-dir", record]
            with closing(QemuShell(broker_args=args)) as guest:
                guest.read_prompt("boot")
                note = record / "owner-note"
                note.write_text("retain")
                self.assertTrue((record / "runtime").is_dir())
                guest.guest.kill()
                guest.guest.wait(timeout=3)
            status = run([sys.executable, bridge, "--machine-status", record], check=True, capture_output=True)
            self.assertEqual(json.loads(status.stdout)["state"], "interrupted")
            self.assertEqual(note.read_text(), "retain")
            self.assertFalse((record / "runtime").exists())
            self.assertFalse((record / "control.sock").exists())

    def commit_workspace_file(self, guest):
        for command, expected in (
            ("mkdir /work", None),
            ("goal create --durable --publish-under /work", b"goal created"),
            ("goal stage-create note.txt approved", b"creation staged"),
            ("goal run hello", b"goal child="),
            ("wait hello", b"hello exited 0x0000000000000000"),
            ("goal diff --via echo", b"ready to commit"),
            ("goal commit", b"creation committed"),
            ("goal close", b"goal closed"),
        ):
            output = guest.command(command)
            if expected:
                self.assertIn(expected, output)

    def test_fresh_machine_scratch_tree(self):
        args = ["--arch", "amd64", "--mode", "probe-only", "--lease-ms", "12000", "--scratch-tree"]
        with TemporaryDirectory() as directory:
            for name in ("first", "second"):
                record = Path(directory) / name
                with closing(QemuShell(broker_args=[*args, "--machine-dir", record])) as guest:
                    self.assertIn(b"durable rename journal ready", guest.read_prompt("scratch boot"))
                    self.assertIn(b"generation=none", guest.command("goal status --durable"))
                    self.assertIn(b"cannot open path", guest.command("cat /work/note.txt"))
                    if name == "first":
                        self.commit_workspace_file(guest)
                result = json.loads((record / "machine.json").read_text())
                self.assertEqual(result["state"], "finished")
                if name == "first":
                    self.assertEqual(result["storage"]["generation"], 1)
                    self.assertRegex(result["storage"]["checksum"], r"^[0-9a-f]{8}$")
                else:
                    self.assertEqual(result["storage"], {"state": "empty"})
                self.assertFalse((record / "runtime").exists())

    def test_stage_only_the_named_machine_artifact(self):
        with TemporaryDirectory() as directory:
            for name in ("note.txt", "missing.txt"):
                record = Path(directory) / name
                args = ["--arch", "amd64", "--mode", "probe-only", "--lease-ms", "12000",
                        "--machine-dir", record, "--scratch-tree", "--artifact-path", f"/work/{name}"]
                with closing(QemuShell(broker_args=args)) as guest:
                    guest.read_prompt("boot")
                    self.commit_workspace_file(guest)
                status = json.loads((record / "machine.json").read_text())
                self.assertGreater(status["storage"]["revision"], 0)
                if name == "note.txt":
                    self.assertEqual(status["artifact"]["state"], "pending")
                    self.assertEqual(status["artifact"]["sha256"], sha256(b"approved").hexdigest())
                    self.assertEqual((record / "candidate.bin").read_bytes(), b"approved")
                else:
                    self.assertEqual(status["state"], "failed")
                    self.assertEqual(status["artifact"]["state"], "unavailable")
                    self.assertFalse((record / "candidate.bin").exists())
                self.assertFalse(list(record.rglob("*.img")))

    def test_resource_limits_require_real_cgroup_controllers(self):
        bridge = ROOT / "platforms/qemu-riscv64-virt/host_bridge.py"
        with TemporaryDirectory() as directory:
            record = Path(directory) / "machine"
            result = run([sys.executable, bridge, "--machine-dir", record, "--lease-ms", "12000",
                          "--arch", "amd64", "--run-goal", "publish-note", "--cgroup-parent", directory],
                         capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            state = json.loads((record / "machine.json").read_bytes())
            self.assertEqual(state["state"], "failed")
            self.assertNotIn("kernel_sha256", state)
            self.assertFalse((record / "candidate.bin").exists())

    def test_cancel_machine_after_model_dispatch(self):
        accepted, release = Event(), Event()

        class PendingModel(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"cloud":{"disabled":true}}')

            def do_POST(self):
                if self.path == "/api/chat":
                    self.rfile.read(int(self.headers["Content-Length"]))
                    accepted.set()
                    release.wait(10)

        bridge = ROOT / "platforms/qemu-riscv64-virt/host_bridge.py"
        with HTTPServer(("127.0.0.1", 0), PendingModel) as server, TemporaryDirectory() as directory:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            record = Path(directory) / "machine"
            try:
                with Popen([sys.executable, bridge, "--machine-dir", record, "--lease-ms", "12000",
                            "--arch", "amd64", "--accel", os.getenv("CLV_AMD64_ACCEL", "tcg"),
                            "--run-goal", "model-search", "--mode", "ollama", "--ollama-model", "fixture",
                            "--ollama-port", str(server.server_port)], stderr=PIPE) as owner:
                    self.assertTrue(accepted.wait(8), "guest never reached the model")
                    live = json.loads((record / "machine.json").read_bytes())
                    deadline = monotonic() + 2
                    while "child_id" not in live["goal"] and monotonic() < deadline:
                        sleep(0.01)
                        live = json.loads((record / "machine.json").read_bytes())
                    self.assertRegex(live["goal"]["child_id"], r"^0x[0-9a-f]{16}$")
                    self.assertGreater(live["goal"]["steps_completed"], 2)
                    result = run([sys.executable, bridge, "--cancel-machine", record],
                                 check=True, capture_output=True, timeout=6)
                    self.assertEqual(owner.wait(timeout=3), 143)
            finally:
                release.set()
                server.shutdown()
                thread.join()
            state = json.loads(result.stdout)
            self.assertEqual(state["state"], "cancelled")
            self.assertEqual(state["accounting"]["outcome"], "pending-reconciliation")
            self.assertEqual(state["accounting"]["in_flight"], 1)
            self.assertEqual(state["accounting"]["reserved_units"], 2080)
            self.assertEqual(state["accounting"]["generation_tokens"], 0)
            self.assertFalse((record / "candidate.bin").exists())
            self.assertFalse((record / "runtime").exists())

    def test_unattended_goal_stages_a_reviewable_file(self):
        bridge = ROOT / "platforms/qemu-riscv64-virt/host_bridge.py"
        with TemporaryDirectory() as directory:
            for lease, expected in (("10000", "finished"), ("1", "expired")):
                record = Path(directory) / lease
                result = run([sys.executable, bridge, "--arch", "amd64", "--accel",
                              os.getenv("CLV_AMD64_ACCEL", "tcg"), "--mode", "probe-only",
                              "--run-goal", "publish-note", "--machine-dir", record,
                              "--lease-ms", lease], capture_output=True, timeout=15)
                state = json.loads((record / "machine.json").read_bytes())
                self.assertEqual(state["state"], expected)
                if expected == "finished":
                    self.assertEqual(result.returncode, 0)
                    self.assertEqual(state["goal"]["state"], "completed")
                    self.assertEqual(state["artifact"]["state"], "pending")
                    self.assertEqual((record / "candidate.bin").read_bytes(), b"approved")
                else:
                    self.assertEqual(result.returncode, 124)
                    self.assertFalse((record / "candidate.bin").exists())
                self.assertFalse((record / "runtime").exists())

    def test_owner_decides_the_pinned_artifact(self):
        bridge = ROOT / "platforms/qemu-riscv64-virt/host_bridge.py"
        with TemporaryDirectory() as directory:
            for approve in (True, False):
                record = Path(directory) / str(approve)
                args = ["--arch", "amd64", "--mode", "probe-only", "--lease-ms", "12000",
                        "--machine-dir", record, "--scratch-tree", "--artifact-path", "/work/note.txt"]
                with closing(QemuShell(broker_args=args)) as guest:
                    guest.read_prompt("boot")
                    self.commit_workspace_file(guest)
                option = "--approve-artifact" if approve else "--reject-artifact"
                command = [sys.executable, bridge, option, record, "--artifact-sha256"]
                self.assertNotEqual(run([*command, "0" * 64], capture_output=True).returncode, 0)
                self.assertFalse((record / "approved.bin").exists())
                digest = sha256(b"approved").hexdigest()
                output = Path(directory) / f"exported-{approve}"
                export = [sys.executable, bridge, "--export-artifact", record, "--artifact-sha256", digest,
                          "--output", output]
                self.assertNotEqual(run(export, capture_output=True).returncode, 0)
                self.assertFalse(output.exists())
                first = run([*command, digest], check=True, capture_output=True)
                decision = json.loads(first.stdout)["artifact"]
                self.assertEqual(decision["state"], "approved" if approve else "rejected")
                self.assertFalse((record / "candidate.bin").exists())
                self.assertEqual((record / "approved.bin").exists(), approve)
                again = run([*command, digest], check=True, capture_output=True)
                self.assertEqual(first.stdout, again.stdout)
                if approve:
                    run(export, check=True, capture_output=True)
                    self.assertEqual(output.read_bytes(), b"approved")
                    run(export, check=True, capture_output=True)
                    output.write_bytes(b"existing file")
                    self.assertNotEqual(run(export, capture_output=True).returncode, 0)
                    self.assertEqual(output.read_bytes(), b"existing file")
                else:
                    self.assertNotEqual(run(export, capture_output=True).returncode, 0)


    def test_supervisor_page_protection_profiles(self):
        capable = "host" if os.getenv("CLV_AMD64_ACCEL") == "kvm" else "max"
        profiles = [(f"{capable},smep=off,smap=off", False, False)]
        if capable == "max" or {"smep", "smap"} <= set(Path("/proc/cpuinfo").read_text().split()):
            profiles.extend([(capable, True, True), (f"{capable},smap=off", True, False),
                             (f"{capable},smep=off", False, True)])
        for cpu, smep, smap in profiles:
            with self.subTest(cpu=cpu):
                output = boot_until(None, b"Hello from RamFS", qemu_args=["-cpu", cpu],
                                    interactions=[(b"clsh> ", b"cat /hello.txt\n")])
                self.assertEqual(b"supervisor execute protection enabled" in output, smep)
                self.assertEqual(b"supervisor user-copy protection enabled" in output, smap)

    def test_terminal_idle_after_shell_exit(self):
        boot_until(None, b"all tasks exited\r\n", interactions=[(b"clsh> ", b"exit\n")])


    def test_native_abi(self):
        image = build_cargo_example(BUILD, "abi_probe", target=TARGET)
        output = boot_until(image, b"AMD64 user exited status=0 task=")
        with (ROOT / "native/kernel/Cargo.toml").open("rb") as source:
            version = tomllib.load(source)["package"]["version"]
        self.assertIn(f"Clavenar kernel booted (v{version})".encode(), output)
        self.assertIn(b"W^X enabled", output)
        clock = re.search(rb"AMD64 TSC frequency=(\d+) Hz, uptime=(\d+) ns", output)
        self.assertIsNotNone(clock, output)
        frequency, uptime = map(int, clock.groups())
        self.assertGreater(frequency, 1_000_000)
        self.assertGreaterEqual(uptime, 9_000_000)
        self.assertIn(b"User ELF measured program=external sha256=" + sha256(image.read_bytes()).hexdigest().encode(), output)


if __name__ == "__main__":
    unittest.main()
