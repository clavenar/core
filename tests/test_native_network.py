"""Regression checks for the native network receipt gate."""

from hashlib import sha256
import json
from pathlib import Path
from subprocess import TimeoutExpired
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import verify_native_network as network


class SerialTest(unittest.TestCase):
    def test_wait_matches_message_started_in_the_previous_read(self):
        serial = object()
        guest = SimpleNamespace(stdout=serial)
        log = bytearray(network.fixture.prompt + b"netd TLS probe entro")
        marker = b"netd TLS probe entropy unavailable"
        with (patch.object(network.fixture, "select", return_value=([serial], [], [])),
              patch.object(network.fixture, "read_serial", side_effect=[b"py unavail", b"able\r\n"])):
            self.assertIs(network.fixture.wait_for_serial(guest, marker, log=log), log)
        self.assertEqual(log, network.fixture.prompt + marker + b"\r\n")

    def test_guest_shutdown_preserves_the_original_fixture_failure(self):
        fixture = network.fixture
        guest = Mock()
        guest.communicate.side_effect = [TimeoutExpired("qemu", 5), (b"", None)]
        error = RuntimeError("expected checkpoint flush did not complete")

        def verify(*_):
            raise error

        with (patch.object(fixture, "Popen", return_value=guest),
              patch.object(fixture, "wait_for_serial", return_value=b"virtio net ready mac=52:54:00:12:34:56"),
              patch.object(fixture, "check_shell", return_value=b""),
              self.assertRaises(RuntimeError) as failed):
            fixture.boot(Path("fixture.elf"), verify=verify)
        self.assertIs(failed.exception, error)
        self.assertIn("QEMU did not stop after the network fixture's termination request.", error.__notes__)
        guest.terminate.assert_called_once_with()
        guest.kill.assert_called_once_with()
        self.assertEqual(guest.communicate.call_count, 2)


class TlsClosureTest(unittest.TestCase):
    def test_only_a_settled_organizer_exchange_can_end_with_a_reset(self):
        fixture = network.fixture
        peer = object.__new__(fixture.TlsPeer)
        peer.host, peer.guest_next, peer.guest_received, peer.server_next = object(), 200, 80, 450
        peer.close_notify, peer.responded, peer.pending = True, True, b""
        reset = (176, 0, fixture.tcp_rst, b"")
        peer.receive = Mock(return_value=reset)
        guest = SimpleNamespace(stdout=object())
        settled = b"netd MCP call complete"
        with patch.object(fixture, "select", return_value=([peer.host], [], [])):
            peer.exchange(guest, bytearray(), Mock(), settled_message=settled)
            self.assertTrue(peer.shutdown_unconfirmed)
            with self.assertRaisesRegex(RuntimeError, "Unexpected TCP control"):
                peer.exchange(guest, bytearray(), Mock())
            for name, value in (("close_notify", False), ("responded", False), ("pending", b"reply"),
                                ("guest_received", 12)):
                with patch.object(peer, name, value), self.assertRaisesRegex(RuntimeError, "Unexpected TCP control"):
                    peer.exchange(guest, bytearray(), Mock(), settled_message=settled)

    def test_guest_completion_can_settle_an_authenticated_reply_without_a_fin(self):
        fixture = network.fixture
        peer = object.__new__(fixture.TlsPeer)
        peer.host, peer.receive = object(), Mock()
        peer.close_notify, peer.responded, peer.pending = True, True, b""
        guest = SimpleNamespace(stdout=object())
        settled = b"netd MCP call complete"
        log = bytearray()
        with (patch.object(fixture, "select", side_effect=[([guest.stdout], [], []), ([], [], [])]),
              patch.object(fixture, "read_serial", return_value=settled + b"\r\n")):
            peer.exchange(guest, log, Mock(), settled_message=settled)
        self.assertIn(settled, log)
        self.assertTrue(peer.shutdown_unconfirmed)
        peer.receive.assert_not_called()


class ReceiptTest(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory(prefix="clv-net-evidence-")))
        self.identity = {"revision": "a" * 40, "core_version": "0.9.0",
                         "abi_version": "0.0.200", "abi_source_sha256": "b" * 64}
        self.roster, self.roster_sha256 = network.load_roster()

    def observation(self, mode="tls-smoke", arch="rv64", accel="tcg", **fields):
        record = {"schema": 1, **self.identity, "architecture": arch, "accelerator": accel,
                  "mode": mode, "cases": sorted(self.roster[mode]), "booted_kernel_sha256": ["c" * 64],
                  "roster_sha256": self.roster_sha256}
        data = (json.dumps(record | fields) + "\n").encode()
        digest = sha256(data).hexdigest()
        path = self.directory / f"{digest}.json"
        path.write_bytes(data)
        return path, digest

    def test_release_and_roster_measurements_are_checked(self):
        path, digest = self.observation()
        key, record = network.pinned_observation(path, digest, self.identity, self.roster, self.roster_sha256)
        self.assertEqual(key, ("tls-smoke", "rv64", "tcg"))
        self.assertEqual(record["receipt_sha256"], digest)
        with self.assertRaisesRegex(ValueError, "manifest pin"):
            network.pinned_observation(path, "0" * 64, self.identity, self.roster, self.roster_sha256)
        for override, failure in (({"revision": "d" * 40}, "different release or ABI"),
                                  ({"abi_source_sha256": "0" * 64}, "different release or ABI"),
                                  ({"roster_sha256": "0" * 64}, "different case roster")):
            path, digest = self.observation(**override)
            with self.assertRaisesRegex(ValueError, failure):
                network.pinned_observation(path, digest, self.identity, self.roster, self.roster_sha256)

    def test_a_pinned_receipt_still_needs_host_cases_and_boot_measurements(self):
        case, = self.roster["tls-smoke"]
        for override, failure in (({"cases": []}, "missing or invalid"),
                                  ({"cases": [case, case]}, "missing or invalid"),
                                  ({"booted_kernel_sha256": []}, "boot image inventory"),
                                  ({"schema": True}, "unexpected schema")):
            path, digest = self.observation(**override)
            with self.assertRaisesRegex(ValueError, failure):
                network.pinned_observation(path, digest, self.identity, self.roster, self.roster_sha256)

    def test_native_service_evidence_requires_the_full_selected_matrix(self):
        modes = [name for name, cases in self.roster.items() if cases]
        tcg = [self.observation(mode, arch) for mode in modes for arch in ("rv64", "amd64")]
        report = network.qualify(tcg, self.identity)
        self.assertEqual(len(report["profiles"]), len(modes) * 2)
        with self.assertRaisesRegex(ValueError, "matrix is incomplete"):
            network.qualify(tcg[:-1], self.identity)
        with self.assertRaisesRegex(ValueError, "matrix is incomplete"):
            network.qualify(tcg, self.identity, require_kvm=True)
        kvm = [self.observation(mode, "amd64", "kvm") for mode in modes]
        complete = network.qualify(tcg + kvm, self.identity, require_kvm=True)
        self.assertEqual(len(complete["profiles"]), len(modes) * 3)
        with self.assertRaisesRegex(ValueError, "appear more than once"):
            network.qualify(tcg + kvm + tcg[:1], self.identity, require_kvm=True)

    def test_archived_roster_cannot_satisfy_current_coverage(self):
        history = (
            ("47fee01c79c8859573e1ddb10e4adfc6e4eb1e73e8bacf7de97be881a1d2b0ac",
             222, "mcp-peers", "mcp_peer6_requires_pinned_tool"),
            ("906f84eda34eaaccee7669b582854d8d1e7d61a85ac2bbb5a44293f0e16c9d6f",
             230, "mcp-peers", "mcp_peer6_resource_scope"),
            ("0eada1f6e4f283ce63849888799a88ddf71e6d4ace88b5d9f74f33bfa980a860",
             234, "mcp-routed", "checkpoint_launch_flush_timeout_never_dispatches"),
        )
        for archived, count, updated_mode, new_case in history:
            with self.subTest(archived=archived):
                roster, digest = network.load_roster(archived)
                self.assertEqual(digest, archived)
                self.assertLess(roster[updated_mode], self.roster[updated_mode])
                self.assertIn(new_case, self.roster[updated_mode] - roster[updated_mode])
                old = [self.observation(mode, arch, cases=sorted(cases), roster_sha256=digest)
                       for mode, cases in roster.items() if cases for arch in ("rv64", "amd64")]
                self.assertEqual(network.qualify(old, self.identity, expected_roster=archived)["required_cases"], count)
                with self.assertRaisesRegex(ValueError, "different case roster"):
                    network.qualify(old, self.identity)
                path, pin = self.observation(updated_mode, cases=sorted(roster[updated_mode]))
                with self.assertRaisesRegex(ValueError, "missing or invalid"):
                    network.pinned_observation(path, pin, self.identity, self.roster, self.roster_sha256)
        with self.assertRaisesRegex(ValueError, "unavailable"):
            network.load_roster("0" * 64)


if __name__ == "__main__":
    unittest.main()
