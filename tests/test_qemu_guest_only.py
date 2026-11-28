"""Exercise the guest-only shell boundary on the default RV64 kernel."""

import os
from pathlib import Path
from select import select
from subprocess import PIPE, STDOUT, Popen, TimeoutExpired, run
from time import monotonic
import unittest


ROOT = Path(__file__).resolve().parents[1]
TARGET = "riscv64gc-unknown-none-elf"
KERNEL = ROOT / "target" / TARGET / "release" / "clavenar-kernel"
PROMPT = b"\x1b[32mclsh> \x1b[0m"
SHELL_TIMEOUT = 12

PROTECTED_PATH = "/notes.txt"
PROTECTED_TEXT = b"Hello from the guest-only check"


class QemuShell:
    def __init__(self):
        self.pending = bytearray()
        self.guest = Popen(
            [
                "qemu-system-riscv64", "-machine", "virt", "-smp", "1", "-m", "128M",
                "-bios", "default", "-display", "none", "-monitor", "none",
                "-serial", "stdio", "-nic", "none", "-kernel", KERNEL,
            ],
            cwd=ROOT,
            stdin=PIPE,
            stdout=PIPE,
            stderr=STDOUT,
        )

    def read_prompt(self, action):
        deadline = monotonic() + SHELL_TIMEOUT
        while (end := self.pending.find(PROMPT)) < 0:
            remaining = deadline - monotonic()
            if remaining <= 0 or not select([self.guest.stdout], [], [], remaining)[0]:
                raise AssertionError(f"Timed out waiting for clsh> after {action}: {bytes(self.pending)!r}")
            chunk = os.read(self.guest.stdout.fileno(), 4096)
            if not chunk:
                raise AssertionError(f"QEMU closed its console after {action}: {bytes(self.pending)!r}")
            self.pending.extend(chunk)

        # Preserve any asynchronous output that followed the prompt in this read.
        output = bytes(self.pending[:end])
        del self.pending[:end + len(PROMPT)]
        return output

    def command(self, command):
        self.guest.stdin.write(command.encode("ascii") + b"\n")
        self.guest.stdin.flush()
        return self.read_prompt(repr(command))

    def close(self):
        try:
            self.guest.terminate()
            try:
                self.guest.wait(timeout=5)
            except TimeoutExpired:
                self.guest.kill()
                self.guest.wait(timeout=5)
        finally:
            self.guest.stdin.close()
            self.guest.stdout.close()


class GuestOnlyShellTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        env = os.environ.copy()
        env.pop("CLV_NET_PROFILE", None)
        run(
            [
                "cargo", "rustc", "--locked", "--manifest-path", "native/kernel/Cargo.toml",
                "--target", TARGET, "--target-dir", "target", "--release", "--",
                "-C", f"link-arg=-T{ROOT / 'native/linker/riscv64.ld'}",
                "-C", "link-arg=--no-relax",
            ],
            cwd=ROOT,
            env=env,
            check=True,
        )

    def setUp(self):
        self.shell = QemuShell()
        self.addCleanup(self.shell.close)
        boot = self.shell.read_prompt("boot")
        self.assertIn(b"Clavenar kernel booted", boot)
        self.assertIn(b"Sv39 paging enabled", boot)

    def expect_line(self, command, line):
        output = self.shell.command(command)
        self.assertIn(line, output.splitlines(), f"{command!r} returned {output!r}")
        return output

    def write_protected_file(self):
        prefix = f"write --guest-only {PROTECTED_PATH} "
        output = self.expect_line(prefix + PROTECTED_TEXT.decode("ascii"), prefix.encode("ascii"))
        self.assertNotIn(PROTECTED_TEXT, output, "The write echoed protected text")

    def expect_protected_wait(self):
        output = self.expect_line("wait hello", b"hello exited (detail protected). Use wait --show-protected.")
        self.assertNotIn(b"hello exited 0x", output, "Plain wait printed protected exit details")

    def expect_wait_once(self, status):
        self.expect_line("wait --show-protected hello", f"hello exited 0x{status:016x}".encode("ascii"))
        self.expect_line("wait --show-protected hello", b"no pending launch")

    def test_guest_only_file_display(self):
        self.write_protected_file()
        command = f"cat {PROTECTED_PATH}"
        notice = b"protected file. Use cat --show-protected."
        output = self.expect_line(command, notice)
        self.assertNotIn(PROTECTED_TEXT, output, "Plain cat printed protected text")
        self.expect_line(f"cat --show-protected {PROTECTED_PATH}", PROTECTED_TEXT)
        output = self.expect_line(command, notice)
        self.assertNotIn(PROTECTED_TEXT, output, "Plain cat printed protected text after opt-in")

    def test_reply_and_wait_after_goal_close(self):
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
        self.assertIn(b"goal created 0x", self.shell.command("goal create --egress guest-only --reply-bytes 11"))
        launched = self.shell.command("goal run hello")
        self.assertIn(b"goal child=0x", launched)
        self.expect_protected_wait()
        self.expect_line("goal close", b"goal closed")
        self.expect_protected_wait()
        # hello exits with status 1 when the guest-only policy denies its serial write.
        self.expect_wait_once(1)

    def test_ordinary_reads_and_wait(self):
        self.expect_line("cat /hello.txt", b"Hello from RamFS")
        self.expect_line("ask echo sample", b"sample")
        self.expect_line("wait echo", b"echo exited 0x0000000000000000")


if __name__ == "__main__":
    unittest.main()
