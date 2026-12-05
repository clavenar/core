"""Run the native networking walkthroughs on a private QEMU link."""

import argparse
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timedelta, timezone
from fcntl import LOCK_EX, flock
from functools import partial
from hashlib import sha256
from http.client import HTTPConnection, parse_headers
from io import BytesIO
import json
import os
from pathlib import Path
import re
from select import select
from shutil import copyfile
from socket import SOCK_DGRAM, SOCK_STREAM, inet_aton, inet_ntoa, socketpair
import ssl
from struct import iter_unpack, pack, unpack
from subprocess import PIPE, STDOUT, Popen, TimeoutExpired, run
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, sleep
from typing import NamedTuple

from machine_checkpoint import EMPTY_CHECKPOINT, native_checkpoint_receipt
from qemu_monitor import block_stats, qmp_session
from qemu_native import NETWORK_PEERS, TARGETS, dump_virt_dtb, machine, virtio
from qemu_artifacts import build_cargo_example, newc_archive

core_root = Path(__file__).resolve().parents[2]
arch = os.getenv("CLV_TEST_ARCH", "rv64")
accel = os.getenv("CLV_AMD64_ACCEL", "tcg") if arch == "amd64" else "tcg"
target_triple = TARGETS[arch]
MODES = (
    "ethernet", "http", "rng", "rtc", "tls", "tls-smoke", "mcp", "mcp-list", "mcp-call",
    "mcp-routed", "mcp-packaged", "mcp-peers", "mcp-modern", "netd-restart", "netd-restart-smoke",
    "netd-restart-budget", "netd-restart-cleanup", "netd-restart-entropy",
)


def verified(case, message):
    """Emit the stable case name only after the host fixture has checked it."""
    print(f"{message} [{case.replace('-', '_')}]", flush=True)

guest_mac = bytes.fromhex("52 54 00 12 34 56")
host_mac = bytes.fromhex("02 00 00 00 00 01")
guest_ip = inet_aton("192.0.2.2")
host_ip = inet_aton("192.0.2.1")
https_ip = inet_aton("192.0.2.3")
udp_echo_port = 49152
tcp_echo_port = 49153
fallback_probe_port = 49154
dns_port = 53
http_port = 8080
tcp_fin, tcp_syn, tcp_rst, tcp_ack = 0x01, 0x02, 0x04, 0x10
prompt = b"\x1b[32mclsh> \x1b[0m"
DEFAULT_HTTPS_BODY = "Hello from native HTTPS\n"
AUTHENTICATION_CHALLENGE = (
    b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"fixture\"\r\n"
    b"Content-Length: 0\r\nConnection: close\r\n\r\n"
)
FORBIDDEN_DETAIL = b"private peer policy detail"
FORBIDDEN_RESPONSE = (
    f"HTTP/1.1 403 Forbidden\r\nContent-Length: {len(FORBIDDEN_DETAIL)}\r\n"
    "Connection: close\r\n\r\n"
).encode() + FORBIDDEN_DETAIL
RATE_LIMIT_RESPONSE = (
    b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\n"
    b"Content-Length: 0\r\nConnection: close\r\n\r\n"
)
MCP_FIXTURE_BEARERS = {
    "bearer": "clavenar-qemu-fixture.".ljust(127, "x") + "=",
    "token-in-result": "clavenar-qemu-private-token",
    "redirected-call": "clavenar-qemu-redirect-token",
    "forbidden-call": "clavenar-qemu-forbidden-token",
    "resource-token-echo": "res-secret",
}


class HttpsFixture(NamedTuple):
    client_ip: bytes
    resolver_ip: bytes
    peer_ip: bytes
    hostname: str
    port: int
    gateway_ip: bytes | None = None
    selection: str | None = None
    result_text: str | None = None
    mcp_path: str = "/mcp"
    mcp_version: str = "2025-11-25"
    mcp_bearer_required: bool = False
    leaf_sha256: str | tuple[str, str] | None = None
    mcp_tool: str = "text.search"
    mcp_argument: str = "pattern"
    mcp_pattern: str | int | bool = "Hello"
    mcp_arguments: tuple[tuple[str, str | int | bool], ...] | None = None
    mcp_catalog_pages: int | None = None
    mcp_result_max_bytes: int | None = None
    mcp_resource: tuple[str, int] | None = None
    ollama_model: str | None = None
    https_path: str = "/probe"
    https_timeout_ms: int | None = None
    https_body: str = DEFAULT_HTTPS_BODY
    https_response_max_bytes: int | None = None

    @property
    def approved_arguments(self):
        return dict(self.mcp_arguments or ((self.mcp_argument, self.mcp_pattern),))


default_https = HttpsFixture(guest_ip, host_ip, https_ip, "probe.clavenar.test", 8443)
routed_https = HttpsFixture(
    inet_aton("10.23.0.2"), inet_aton("192.0.2.53"), inet_aton("198.51.100.7"),
    "mcp.lab.clavenar.test", 9443, inet_aton("10.23.0.1"),
)
secondary_https = routed_https._replace(
    peer_ip=inet_aton("198.51.100.8"), hostname="mcp2.lab.clavenar.test",
    port=9444, selection="secondary", result_text="Hello from Lab", mcp_path="/api/v1/search-mcp/",
    https_path="/diagnostics/ready", https_timeout_ms=1500, https_body="Lab ready λ\n",
)
modern_https = secondary_https._replace(mcp_version="2026-07-28")
authenticated_https = modern_https._replace(mcp_bearer_required=True)
tertiary_https = routed_https._replace(
    peer_ip=inet_aton("198.51.100.9"), hostname="mcp3.lab.clavenar.test",
    port=9445, selection="tertiary", result_text="Hello from Red", mcp_path="/services/search",
    mcp_tool="catalog.ready", mcp_argument="detailed", mcp_pattern=False,
    https_body="x" * 63 + "\n", mcp_result_max_bytes=16,
)
quaternary_https = routed_https._replace(
    peer_ip=inet_aton("198.51.100.10"), hostname="mcp4.lab.clavenar.test",
    port=9446, selection="quaternary", result_text="Hello from Sun", mcp_path="/rpc/text",
    mcp_version="2026-07-28",
    mcp_tool="catalog.size", mcp_argument="offset", mcp_pattern=-2147483648,
    mcp_catalog_pages=1,
    mcp_result_max_bytes=16,
    https_path="/status/ready", https_response_max_bytes=16, https_body="Lab ready λ\n",
)
extended_https_peers = tuple(
    routed_https._replace(
        peer_ip=inet_aton(f"198.51.100.{6 + slot}"), hostname=f"mcp{slot}.lab.clavenar.test",
        port=9442 + slot, selection=f"peer{slot}", result_text=f"Hello from Peer {slot}",
        mcp_path=f"/rpc/peer{slot}",
        mcp_tool={5: "library.lookup", 6: "inventory.find", 7: "catalog.match"}.get(slot, "text.search"),
        mcp_argument={5: "query", 6: "term", 7: "filter"}.get(slot, "pattern"),
        mcp_version="2026-07-28" if slot in (6, 7) else "2025-11-25",
        mcp_pattern={6: 'Znajdź "Łódź" \\ 📚', 7: "=?base64?SGVsbG8=?="}.get(slot, "Hello"),
        mcp_arguments={
            5: (("query", "Hello"), ("exact", True)),
            7: (("filter", "=?base64?SGVsbG8=?="), ("limit", -7)),
        }.get(slot),
        mcp_resource={
            5: ("catalog://lab/approved-notes", 18),
            6: ("catalog://lab/" + "x" * 114, 12),
        }.get(slot),
    )
    for slot in range(5, 9)
)


def ethernet_frame(destination, source, ethertype, payload):
    return (destination + source + pack("!H", ethertype) + payload).ljust(60, b"\0")


def check_ethernet_echo(host):
    host.send(ethernet_frame(guest_mac, host_mac, 0x88b5, b"CLVNET01"))
    if host.recv(2048) != ethernet_frame(host_mac, guest_mac, 0x88b5, b"CLVNET02"):
        raise RuntimeError("The Ethernet reply differs from the expected frame")


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(word for (word,) in iter_unpack("!H", data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def with_checksum(packet, offset):
    return packet[:offset] + pack("!H", checksum(packet)) + packet[offset + 2:]


def check_arp(host):
    format_fields = pack("!HHBB", 1, 0x0800, 6, 4)
    request = format_fields + pack("!H", 1) + host_mac + host_ip + bytes(6) + guest_ip
    host.send(ethernet_frame(b"\xff" * 6, host_mac, 0x0806, request))
    reply = format_fields + pack("!H", 2) + guest_mac + guest_ip + host_mac + host_ip
    if host.recv(2048) != ethernet_frame(host_mac, guest_mac, 0x0806, reply):
        raise RuntimeError("ARP did not resolve 192.0.2.2 to the guest MAC")


def send_ipv4(host, protocol, identifier, payload, *, peer_ip=host_ip, client_ip=guest_ip):
    header = pack("!BBHHHBBH4s4s",
                  0x45, 0, 20 + len(payload), identifier, 0, 64, protocol, 0, peer_ip, client_ip)
    host.send(ethernet_frame(guest_mac, host_mac, 0x0800, with_checksum(header, 10) + payload))


def receive_ipv4(host, protocol, payload_length=None, *, peer_ip=host_ip, client_ip=guest_ip):
    return ipv4_payload(host.recv(2048), protocol, payload_length, peer_ip=peer_ip, client_ip=client_ip)


def ipv4_payload(frame, protocol, payload_length=None, *, peer_ip=host_ip, client_ip=guest_ip):
    if frame[:14] != host_mac + guest_mac + pack("!H", 0x0800):
        raise RuntimeError("Expected a guest Ethernet frame carrying IPv4")
    ip = frame[14:]
    total_length = int.from_bytes(ip[2:4], "big")
    if (not 20 <= total_length <= len(ip) or
            (payload_length is not None and total_length != 20 + payload_length) or
            ip[0] != 0x45 or ip[9] != protocol or ip[12:20] != client_ip + peer_ip or
            checksum(ip[:20]) != 0):
        raise RuntimeError("Invalid guest IPv4 header")
    return ip[20:total_length]


def check_echo(host, sequence, payload):
    identifier = 0x1234 + sequence
    request = with_checksum(pack("!BBHHH", 8, 0, 0, identifier, sequence) + payload, 2)
    send_ipv4(host, 1, sequence, request)
    reply = receive_ipv4(host, 1, len(request))
    if (reply[:2] != b"\0\0" or reply[4:] != pack("!HH", identifier, sequence) + payload or
            checksum(reply) != 0):
        raise RuntimeError(f"Invalid ICMP echo reply for sequence {sequence}")


def transport_checksum(protocol, source, destination, segment):
    header = source + destination + pack("!BBH", 0, protocol, len(segment))
    return checksum(header + segment)


def send_udp(host, source, destination, payload, *, peer_ip=host_ip, client_ip=guest_ip):
    length = 8 + len(payload)
    datagram = pack("!HHHH", source, destination, length, 0) + payload
    # UDP encodes a computed zero checksum as all ones.
    value = transport_checksum(17, peer_ip, client_ip, datagram) or 0xffff
    send_ipv4(host, 17, source, datagram[:6] + pack("!H", value) + payload,
              peer_ip=peer_ip, client_ip=client_ip)


def check_udp(host, port, payload):
    send_udp(host, port, udp_echo_port, payload)
    length = 8 + len(payload)
    reply = receive_ipv4(host, 17, length)
    source, destination, reply_length, reply_checksum = unpack("!HHHH", reply[:8])
    if ((source, destination, reply_length) != (udp_echo_port, port, length) or
            not reply_checksum or transport_checksum(17, guest_ip, host_ip, reply) != 0 or
            reply[8:] != payload):
        raise RuntimeError(f"Invalid UDP echo reply for port {port}")


def send_tcp(host, port, sequence, acknowledgement, flags, payload=b"", window=4096,
             *, guest_port=tcp_echo_port, peer_ip=host_ip, client_ip=guest_ip):
    segment = pack("!HHIIBBHHH", port, guest_port, sequence, acknowledgement,
                   5 << 4, flags, window, 0, 0) + payload
    value = transport_checksum(6, peer_ip, client_ip, segment)
    send_ipv4(host, 6, sequence & 0xffff, segment[:16] + pack("!H", value) + segment[18:],
              peer_ip=peer_ip, client_ip=client_ip)


def read_tcp_segment(host, port, *, peer_ip=host_ip, client_ip=guest_ip):
    segment = receive_ipv4(host, 6, peer_ip=peer_ip, client_ip=client_ip)
    if len(segment) < 20 or transport_checksum(6, client_ip, peer_ip, segment) != 0:
        raise RuntimeError("Invalid TCP segment or checksum")
    source, destination, sequence, acknowledgement, offset, flags, _, _, _ = unpack(
        "!HHIIBBHHH", segment[:20])
    header_length = (offset >> 4) * 4
    if destination != port or not 20 <= header_length <= len(segment):
        raise RuntimeError("Invalid TCP ports or header length")
    control = flags & (tcp_syn | tcp_ack | tcp_fin | tcp_rst)
    return source, (sequence, acknowledgement, control, segment[header_length:])


def receive_tcp(host, port, *, guest_port=tcp_echo_port, peer_ip=host_ip, client_ip=guest_ip):
    source, segment = read_tcp_segment(host, port, peer_ip=peer_ip, client_ip=client_ip)
    if source != guest_port:
        raise RuntimeError("Unexpected TCP source port")
    return segment


def check_tcp(host, guest):
    port = 50010
    client_sequence = 0x12345678
    send_tcp(host, port, client_sequence, 0, tcp_syn)
    server_sequence, acknowledgement, flags, payload = receive_tcp(host, port)
    client_sequence += 1
    if (acknowledgement, flags, payload) != (client_sequence, tcp_syn | tcp_ack, b""):
        raise RuntimeError("Expected TCP SYN-ACK")
    server_sequence = (server_sequence + 1) & 0xffffffff

    # The first data segment also acknowledges the handshake.
    for index, payload in enumerate((b"TCP ", b"echoes ", b"a byte stream.")):
        send_tcp(host, port, client_sequence, server_sequence, tcp_ack, payload)
        client_sequence += len(payload)
        expected = (server_sequence, client_sequence, tcp_ack, payload)
        if receive_tcp(host, port) != expected:
            raise RuntimeError("TCP echo returned different stream bytes or sequence numbers")
        if index == 0:
            # Keep the link silent while the guest retransmits the unacknowledged bytes.
            check_shell(guest)
            if receive_tcp(host, port) != expected:
                raise RuntimeError("Expected retransmission of the unacknowledged TCP bytes")
        server_sequence = (server_sequence + len(payload)) & 0xffffffff

    send_tcp(host, port, client_sequence, server_sequence, tcp_fin | tcp_ack)
    client_sequence += 1
    reply = receive_tcp(host, port)
    if reply == (server_sequence, client_sequence, tcp_ack, b""):
        reply = receive_tcp(host, port)
    if reply != (server_sequence, client_sequence, tcp_fin | tcp_ack, b""):
        raise RuntimeError("Expected an orderly TCP close")
    send_tcp(host, port, client_sequence, (server_sequence + 1) & 0xffffffff, tcp_ack)
    check_shell(guest)


def expect_guest_arp(host, peer_ip, client_ip):
    format_fields = pack("!HHBB", 1, 0x0800, 6, 4)
    request = host.recv(2048)
    expected = b"\xff" * 6 + guest_mac + pack("!H", 0x0806)
    expected += format_fields + pack("!H", 1) + guest_mac + client_ip
    if request[:32] != expected or request[38:42] != peer_ip:
        raise RuntimeError(f"Expected the guest to resolve {inet_ntoa(peer_ip)} by ARP")


def answer_guest_arp(host, peer_ip=host_ip, *, client_ip=guest_ip):
    expect_guest_arp(host, peer_ip, client_ip)
    format_fields = pack("!HHBB", 1, 0x0800, 6, 4)
    reply = format_fields + pack("!H", 2) + host_mac + peer_ip + guest_mac + client_ip
    host.send(ethernet_frame(guest_mac, host_mac, 0x0806, reply))


INFORMATIONAL_RESPONSES = (
    b"HTTP/1.1 103 Early Hints\r\nLink: </probe>; rel=preload\r\n\r\n",
    b"HTTP/1.1 100 Continue\r\n\r\n",
)


def chunked_response(head, body):
    head += b"Transfer-Encoding: ChUnKeD\r\nConnection: close\r\n\r\n"
    encoded = b"".join(
        f"{len(part):x};fixture=yes\r\n".encode() + part + b"\r\n"
        for part in (body[:5], body[5:]) if part
    )
    chunks = (encoded[:2], encoded[2:]) if encoded else ()
    return (head, *chunks, b"0\r\nX-Clavenar-Fixture: complete\r\n\r\n")


def check_http(host, guest, case, response_delay):
    answer_guest_arp(host)
    probe_port, (initial_sequence, _, flags, data) = read_tcp_segment(host, http_port)
    if (flags, data) != (tcp_syn, b""):
        raise RuntimeError("Expected the guest to initiate TCP to port 8080")
    connection = (initial_sequence, probe_port)
    guest_sequence = (initial_sequence + 1) & 0xffffffff
    server_sequence = 0x76543210
    send_tcp(host, http_port, server_sequence, guest_sequence, tcp_syn | tcp_ack,
             guest_port=probe_port)
    server_sequence += 1

    expected = (
        b"GET /probe HTTP/1.1\r\nHost: 192.0.2.1:8080\r\nConnection: close\r\n"
        b"Accept-Encoding: identity\r\n\r\n"
    )
    request = bytearray()
    while len(request) < len(expected):
        sequence, acknowledged, flags, data = receive_tcp(host, http_port, guest_port=probe_port)
        if (sequence, acknowledged, flags) != (guest_sequence, server_sequence, tcp_ack):
            raise RuntimeError("Unexpected TCP segment while receiving HTTP request")
        request.extend(data)
        if not expected.startswith(request):
            raise RuntimeError(f"Unexpected HTTP request {request!r}")
        guest_sequence = (guest_sequence + len(data)) & 0xffffffff

    if case == "silent" or response_delay:
        send_tcp(host, http_port, server_sequence, guest_sequence, tcp_ack, guest_port=probe_port)
    if case == "silent":
        log = wait_for_serial(guest, b"netd HTTP probe timed out", timeout=8)
        return connection, log
    log = b""
    if response_delay:
        log = check_shell(guest)
        sleep(response_delay)

    body = b"Hello from native HTTP\n"
    chunks = (
        b"HTTP/1.1 200 OK\r\nContent-Len",
        f"gth: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body[:5],
        body[5:],
    )
    if case in ("chunked", "chunked-truncated"):
        chunks = chunked_response(b"HTTP/1.1 200 OK\r\n", body)
    if case == "informational":
        chunks = INFORMATIONAL_RESPONSES + chunks
    if case in ("identity", "unsupported-encoding"):
        coding = "IdEnTiTy" if case == "identity" else "gzip"
        chunks = (
            f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n"
            f"Content-Encoding: {coding}\r\nConnection: close\r\n\r\n".encode() + body,
        )
    if case in ("truncated", "chunked-truncated"):
        chunks = chunks[:-1]
    for index, chunk in enumerate(chunks):
        final = index == len(chunks) - 1
        flags = tcp_ack | (tcp_fin if final else 0)
        send_tcp(host, http_port, server_sequence, guest_sequence, flags, chunk,
                 guest_port=probe_port)
        server_sequence += len(chunk) + int(final)
        if not final:
            reply = receive_tcp(host, http_port, guest_port=probe_port)
            if reply != (guest_sequence, server_sequence, tcp_ack, b""):
                raise RuntimeError("Expected an ACK for the HTTP response segment")

    if case in ("truncated", "chunked-truncated"):
        log += wait_for_serial(guest, b"netd HTTP probe truncated response")
        return connection, log
    if case == "unsupported-encoding":
        log += wait_for_serial(guest, b"netd HTTP probe invalid response")
        return connection, log
    reply = receive_tcp(host, http_port, guest_port=probe_port)
    if reply == (guest_sequence, server_sequence, tcp_ack, b""):
        reply = receive_tcp(host, http_port, guest_port=probe_port)
    if reply != (guest_sequence, server_sequence, tcp_fin | tcp_ack, b""):
        raise RuntimeError("Expected the guest to close the HTTP connection")
    send_tcp(host, http_port, server_sequence, (guest_sequence + 1) & 0xffffffff,
             tcp_ack, guest_port=probe_port)
    log += wait_for_serial(guest, b"netd HTTP probe received Hello from native HTTP")
    return connection, log


def read_serial(guest):
    chunk = os.read(guest.stdout.fileno(), 4096)
    if not chunk:
        raise RuntimeError("QEMU stopped while reading the serial console")
    sys.stdout.buffer.write(chunk)
    sys.stdout.buffer.flush()
    return chunk


def wait_for_serial(guest, expected, timeout=5, *, log=None):
    # A previous read can include the prompt and the beginning of a later message.
    serial = bytearray() if log is None else log
    deadline = monotonic() + timeout
    while expected not in serial:
        remaining = deadline - monotonic()
        if remaining <= 0 or not select([guest.stdout], [], [], remaining)[0]:
            raise RuntimeError(f"Timed out waiting for {expected!r}")
        serial.extend(read_serial(guest))
    return serial


def wait_for_shell(guest):
    return wait_for_serial(guest, prompt)


def guest_command(guest, command):
    guest.stdin.write(command.encode() + b"\n")
    guest.stdin.flush()
    return wait_for_shell(guest)


def check_shell(guest):
    log = guest_command(guest, "cat /hello.txt")
    if b"Hello from RamFS" not in log:
        raise RuntimeError("The shell could not read /hello.txt")
    return log


def scheduler_trace(trace, *, legacy_timer=False):
    if arch == "amd64":
        return ("-debugcon", f"file:{trace}")
    cpu = ("-cpu", "rv64,sstc=false") if legacy_timer else ()
    return (*cpu, "-d", "int", "-D", str(trace))


def check_parked_netd(host, guest, _log, *, trace):
    for command, expected in (
        ("goal create --timeout-ms 1000 --cpu-ms 1", b"goal created 0x"),
        ("agent run --suspended hello", b"child=0x"),
        ("agent status", b"Suspended child="),
    ):
        if expected not in guest_command(guest, command):
            raise RuntimeError(f"Could not set up a timed wait with {command!r}")

    guest.stdin.write(b"event\n")
    guest.stdin.flush()
    wait_for_serial(guest, b"event\r\n")
    if select([guest.stdout], [], [], 0.025)[0]:
        raise RuntimeError("The shell returned before the host sent an echo")
    check_ethernet_echo(host)

    # Let netd finish the echo before sampling a quiet interval on the link.
    sleep(0.025)
    start = trace.stat().st_size
    if select([guest.stdout], [], [], 0.1)[0]:
        raise RuntimeError("The shell returned during the idle network wait")
    with trace.open("rb") as interrupts:
        interrupts.seek(start)
        sample = interrupts.read(trace.stat().st_size - start)
    timer_irq = b"T" if arch == "amd64" else b"desc=s_timer"
    user_call = b"S" if arch == "amd64" else b"desc=user_ecall"
    if timer_irq in sample or (arch == "rv64" and b"desc=supervisor_ecall" in sample):
        raise RuntimeError("The idle kernel woke for a timer on a silent link")
    if user_call in sample:
        raise RuntimeError("netd kept making syscalls on a silent link")
    check_ethernet_echo(host)
    if select([guest.stdout], [], [], 0)[0]:
        raise RuntimeError("The shell returned before the second Ethernet reply")

    if b"hello cancelled" not in wait_for_shell(guest).splitlines():
        raise RuntimeError("The goal deadline did not wake the shell")
    if b"hello cancelled reason=deadline" not in guest_command(guest, "wait hello").splitlines():
        raise RuntimeError("The child did not report deadline cancellation")
    if b"goal closed" not in guest_command(guest, "goal close").splitlines():
        raise RuntimeError("Could not close the expired goal")
    with trace.open("rb") as interrupts:
        interrupts.seek(start + len(sample))
        resumed = interrupts.read()
    # RV64 may wake from WFI with interrupts masked, inspect SIP, then rearm
    # through SBI without taking an S-timer trap. The PC always enters its IDT.
    timer_activity = timer_irq if arch == "amd64" else b"desc=supervisor_ecall"
    if timer_activity not in resumed or user_call not in resumed:
        raise RuntimeError("Missing timer and user activity after the idle observation")



def build_kernel(target, *, feature=None, ca=None, profile=None, netd_test_case=None):
    command = ["cargo", "rustc", "--locked", "--manifest-path", "native/kernel/Cargo.toml",
               "--target", target_triple, "--target-dir", target, "--release"]
    if feature:
        command.extend(["--features", feature])
    if arch == "rv64":
        command.extend(["--", "-C", f"link-arg=-T{core_root / 'native/linker/riscv64.ld'}",
                        "-C", "link-arg=--no-relax"])
    env = os.environ.copy()
    env.pop("CLV_NET_PROFILE", None)
    env.pop("CLV_QEMU_NETD_TEST", None)
    if profile is not None:
        env["CLV_NET_PROFILE"] = str(profile)
    if ca is not None:
        env["CLV_TLS_CA_DER"] = str(ca)
    if netd_test_case is not None:
        env["CLV_QEMU_NETD_TEST"] = netd_test_case
    run(command, cwd=core_root, env=env, check=True)
    return core_root / target / target_triple / "release/clavenar-kernel"


def service_exit(status):
    return f"netd exit status=0x{status:016x}\r\n".encode()


def task_exit(task, status=0):
    if arch == "amd64":
        return f"AMD64 user exited status={status} task={task}\r\n".encode()
    return f"task {task} user exit status=0x{status:016x}\r\n".encode()


def boot(image, *, exercise_network=False, http_case=None, response_delay=0, extra_args=(),
         extra_fds=(), verify=None, shell_exits=False):
    host, nic = socketpair(type=SOCK_DGRAM)
    with host, nic:
        fd = nic.fileno()
        guest = Popen([
            *machine(arch, accel), "-smp", "1", "-m", "128M",
            "-display", "none", "-monitor", "none",
            "-serial", "stdio", "-nic", "none",
            "-kernel", image,
            "-netdev", f"dgram,id=net0,local.type=fd,local.str={fd}",
            "-device", virtio(arch, "net", "netdev=net0,mac=52:54:00:12:34:56"),
            *extra_args,
        ], stdin=PIPE, stdout=PIPE, stderr=STDOUT, pass_fds=(fd, *extra_fds))
        nic.close()
        fixture_error = None
        try:
            ready = task_exit(2) if shell_exits else prompt
            boot_log = wait_for_serial(guest, ready)
            if b"virtio net ready mac=52:54:00:12:34:56" not in boot_log:
                raise RuntimeError("VirtIO-net did not report the configured MAC")
            host.settimeout(2)
            if not shell_exits:
                boot_log += check_shell(guest)
            connection = None
            if http_case is not None:
                connection, http_log = check_http(host, guest, http_case, response_delay)
                boot_log += http_log + check_shell(guest)
            elif verify is not None:
                verify(host, guest, boot_log)
                if not shell_exits:
                    check_shell(guest)
            elif exercise_network:
                for _ in range(3):
                    check_ethernet_echo(host)
                    check_shell(guest)
                check_arp(host)
                check_shell(guest)
                payloads = (b"", b"hello from host", bytes(index % 256 for index in range(1472)))
                for sequence, payload in enumerate(payloads, start=1):
                    check_echo(host, sequence, payload)
                    check_shell(guest)
                    check_udp(host, 50000 + sequence, payload)
                    check_shell(guest)
                check_tcp(host, guest)
            print()
            return boot_log, connection
        except BaseException as error:
            fixture_error = error
            raise
        finally:
            guest.terminate()
            try:
                guest.communicate(timeout=5)
            except TimeoutExpired as timeout:
                guest.kill()
                try:
                    guest.communicate(timeout=5)
                except TimeoutExpired as killed:
                    timeout = killed
                if fixture_error is None:
                    raise RuntimeError("QEMU did not shut down after the network fixture") from timeout
                fixture_error.add_note("QEMU did not stop after the network fixture's termination request.")


def read_entropy_request(peer):
    request = bytearray()
    while len(request) < 2:
        data = peer.recv(2 - len(request))
        if not data:
            if not request:
                return None
            raise RuntimeError("QEMU closed during an entropy request")
        request.extend(data)
    if request[0] != 2 or not request[1]:
        raise RuntimeError(f"Unexpected entropy request {request.hex()}")
    return request[1]


def boot_with_egd(image, supplier, quota, *, period_ms, extra_args, verify, shell_exits):
    peer, source = socketpair(type=SOCK_STREAM)
    with peer, source, ThreadPoolExecutor(max_workers=1) as workers:
        peer.settimeout(7 if verify is not None else 2)
        pending = workers.submit(supplier, peer)
        fd = source.fileno()
        args = (
            "-chardev", f"socket,id=rng-source,fd={fd}",
            "-object", "rng-egd,id=rng0,chardev=rng-source",
            "-device", virtio(arch, "rng", f"rng=rng0,max-bytes={quota},period={period_ms}"),
        )
        try:
            result = boot(image, http_case="complete" if verify is None else None,
                          extra_args=args + extra_args, extra_fds=(fd,), verify=verify, shell_exits=shell_exits)
        except Exception:
            if pending.done():
                pending.result()
            raise
        finally:
            source.close()
        pending.result()
        return result


def boot_with_entropy(image, chunks, quota, *, period_ms=40, extra_args=()):
    def supply(peer):
        outstanding = 0
        for chunk in chunks:
            remaining = memoryview(chunk)
            while remaining:
                if not outstanding:
                    outstanding = read_entropy_request(peer)
                    if outstanding is None:
                        raise RuntimeError("QEMU closed before taking the required entropy sample")
                count = min(outstanding, len(remaining))
                peer.sendall(remaining[:count])
                outstanding -= count
                remaining = remaining[count:]

    return boot_with_egd(image, supply, quota, period_ms=period_ms,
                         extra_args=extra_args, verify=None, shell_exits=False)


def check_rng(image):
    ready = b"netd crypto entropy ready"
    unavailable = b"netd crypto entropy unavailable"
    device = ("-device", virtio(arch, "rng", "rng=rng0"))
    system_rng = ("-object", "rng-random,id=rng0,filename=/dev/urandom")
    sequences = []
    for _ in range(2):
        log, (sequence, port) = boot(image, http_case="complete", extra_args=system_rng + device)
        if b"virtio rng ready" not in log or ready not in log or port < 57344:
            raise RuntimeError("The entropy device did not supply both boot seeds")
        sequences.append(sequence)
    if sequences[0] == sequences[1]:
        raise RuntimeError("The two seeded boots had the same TCP SYN sequence")

    log, absent = boot(image, http_case="complete")
    if b"virtio rng" in log or unavailable not in log or absent[1] != fallback_probe_port:
        raise RuntimeError("Expected the fallback when the entropy device is absent")
    log, stalled = boot_with_entropy(image, (), 40)
    if b"virtio rng timed out" not in log or unavailable not in log or stalled != absent:
        raise RuntimeError("Expected the fallback when the entropy device stalls")

    transport = bytes.fromhex("92 31 4f 0a 12 51 d9 b3")
    crypto = bytes(range(32))
    chunks = (transport, *(crypto[index:index + 8] for index in range(0, 32, 8)))
    full_log, full = boot_with_entropy(image, (transport, crypto), 40)
    split_log, split = boot_with_entropy(image, chunks, 8)
    # The first ChaCha20 word for this test key, with counter and nonce zero.
    expected_port = 0xe000 | (0x7d2bfd39 & 0x1fff)
    if ready not in full_log or ready not in split_log or full[1] != expected_port or full != split:
        raise RuntimeError("Short entropy reads did not reproduce the expected seeded connection")

    log, partial = boot_with_entropy(image, chunks[:2], 8)
    if (b"virtio rng ready" not in log or unavailable not in log or
            partial != (full[0], fallback_probe_port)):
        raise RuntimeError("An incomplete cryptographic seed affected the connection fallback")
    verified("tcp_entropy_fallback", "Host verified TCP seeding and fallback with VirtIO RNG")
    verified(
        "crypto_entropy_split_reads",
        "Host verified complete, split and incomplete cryptographic seed reads",
    )


def check_rtc(image):
    if arch == "rv64":
        with TemporaryDirectory() as work:
            dtb = Path(work) / "no-rtc.dtb"
            blob = dump_virt_dtb(dtb)
            compatible = b"google,goldfish-rtc\0"
            if blob.count(compatible) != 1:
                raise RuntimeError("The firmware DTB lacks a unique Goldfish RTC")
            dtb.write_bytes(blob.replace(compatible, b"absent,clock-device\0"))
            log, _ = boot(image, http_case="complete", extra_args=("-dtb", dtb))
        for event in (b"start", b"done"):
            if b"netd HTTP probe unix_ns_" + event + b"=unavailable\r\n" not in log:
                raise RuntimeError("The guest reported Unix time without an advertised clock")

    nanos_per_second = 1_000_000_000
    for base in ("2026-01-01T00:00:00", "2031-07-15T12:34:56"):
        log, _ = boot(image, http_case="complete", response_delay=0.5,
                      extra_args=("-rtc", f"base={base},clock=vm"))
        stamps = dict(re.findall(rb"netd HTTP probe unix_ns_(start|done)=(0x[0-9a-f]{16})", log))
        if stamps.keys() != {b"start", b"done"}:
            raise RuntimeError("The guest did not report both Unix timestamps")
        start, done = (int(stamps[key], 16) for key in (b"start", b"done"))
        reference = int(datetime.fromisoformat(base).replace(tzinfo=timezone.utc).timestamp())
        if not 0 <= start - reference * nanos_per_second < 2 * nanos_per_second:
            raise RuntimeError(f"Guest Unix time {start} did not match RTC base {base}")
        if not 450_000_000 <= done - start < 5 * nanos_per_second:
            raise RuntimeError(f"Unexpected guest elapsed time {done - start} ns")
        verified(
            f"rtc_{base[:4]}_progression",
            f"Host verified RTC base {base} UTC and clock progression",
        )


def read_dns_query(host, profile=default_https, *, retired_tls=None):
    frame = host.recv(2048)
    if retired_tls is not None and retired_tls.delayed_shutdown(frame):
        frame = host.recv(2048)
    datagram = ipv4_payload(frame, 17, peer_ip=profile.resolver_ip, client_ip=profile.client_ip)
    if len(datagram) < 20:
        raise RuntimeError("Expected a UDP datagram with a DNS header")
    source, destination, length, value = unpack("!HHHH", datagram[:8])
    if (not source or destination != dns_port or length != len(datagram) or
            not value or transport_checksum(17, profile.client_ip, profile.resolver_ip, datagram) != 0):
        raise RuntimeError("Invalid DNS query ports, length or checksum")

    transaction, flags, questions, answers, authority, additional = unpack("!6H", datagram[8:20])
    question = datagram[20:]
    name = b"".join(bytes([len(label)]) + label.encode("ascii") for label in profile.hostname.split("."))
    if ((flags, questions, answers, authority, additional) != (0x0100, 1, 0, 0, 0) or
            question != name + b"\0" + pack("!HH", 1, 1)):
        raise RuntimeError(f"Expected one DNS A question for {profile.hostname}")
    return source, transaction, question


def send_dns_answer(host, query, address, profile=default_https):
    port, transaction, question = query
    if address is None:
        header = pack("!6H", transaction, 0x8183, 1, 0, 0, 0)
        record = b""
    else:
        header = pack("!6H", transaction, 0x8180, 1, 1, 0, 0)
        # The answer name points back to the question at offset 12.
        record = b"\xc0\x0c" + pack("!HHIH", 1, 1, 60, 4) + address
    send_udp(host, dns_port, port, header + question + record,
             peer_ip=profile.resolver_ip, client_ip=profile.client_ip)


def start_https_goal(guest, log, *, operation="https-probe", grant=True, timeout_ms=None,
                     allowance=None, peer=None, tx_limit=None, rx_limit=None, egress=None,
                     bearer=None, program="hello", agent_digest=None, checkpoint=False,
                     replace_checkpoint=None, model_tokens=None, writable_pages=None):
    if allowance is None:
        allowance = {"https-probe": 24, "mcp-init": 16, "mcp-list": 12, "mcp-call": 14, "mcp-read": 14,
                     "native-model-plan": 5}[operation]
    command = f"goal create --reply-bytes {allowance}"
    other_grant = {"mcp-init": "https-probe", "mcp-list": "mcp-init", "mcp-call": "mcp-list",
                   "mcp-read": "mcp-call", "native-model-plan": "https-probe"}
    granted_operation = operation if grant else other_grant.get(operation)
    if granted_operation:
        command += f" --allow-{granted_operation}"
    if peer is not None:
        command += f" --https-peer {peer}"
    if tx_limit is not None:
        command += f" --https-tx-bytes {tx_limit}"
    if rx_limit is not None:
        command += f" --https-rx-bytes {rx_limit}"
    if model_tokens is not None:
        command += f" --model-tokens {model_tokens}"
    if writable_pages is not None:
        command += f" --writable-pages {writable_pages}"
    if egress is not None:
        flag = "--classification" if egress == "internal" else "--egress"
        command += f" {flag} {egress}"
    if timeout_ms is not None:
        command += f" --timeout-ms {timeout_ms}"
    if agent_digest is not None:
        command += f" --agent-sha256 {agent_digest}"
    created = guest_command(guest, command)
    if b"goal created" not in created:
        raise RuntimeError("Could not create the HTTPS goal")
    log.extend(created)
    if bearer is not None:
        token = bearer.encode()
        guest.stdin.write(b"goal mcp-token " + token + b"\n")
        guest.stdin.flush()
        output = wait_for_shell(guest)
        if token in output or b"MCP token set" not in output.splitlines():
            raise RuntimeError("The guest did not accept the bearer token silently")
    if egress == "guest-only":
        granted_file = guest_command(guest, "goal grant-file /guest-only.txt")
        if b"file granted" not in granted_file:
            raise RuntimeError("Could not grant the protected file to the HTTPS goal")
        log.extend(granted_file)
    if egress is not None:
        watch = f" --operation {operation}" if operation in ("mcp-read", "native-model-plan") else ""
        armed = guest_command(guest, f"goal observe --on-egress-denial echo{watch}")
        if b"goal monitor=0x" not in armed:
            raise RuntimeError("Could not arm the HTTPS goal's egress denial watch")
        log.extend(armed)
    flags = "--checkpoint " if checkpoint else ""
    if replace_checkpoint is not None:
        flags = f"--replace-checkpoint {replace_checkpoint:#018x} "
    launched = guest_command(guest, f"agent run {flags}{program} --{operation}")
    if b"child=0x" not in launched:
        raise RuntimeError("Could not launch the HTTPS goal")
    checkpoint_service = b"model" if operation == "native-model-plan" else b"MCP"
    if flags and b"agent native %s checkpoint saved (pending)" % checkpoint_service not in launched.splitlines():
        raise RuntimeError("The agent launched without a confirmed checkpoint")
    log.extend(launched)
    return allowance


def finish_https_goal(guest, expected, *, spent=1, allowance=24, exit_status=1, cancel_reason=None,
                      expected_denial=None, protected=False, https_status=(), https_outcome=None, https_elapsed=None,
                      log=None, program="hello", wire_reply=None, https_collected=True, https_result=True):
    def command(text):
        output = guest_command(guest, text)
        if log is not None:
            log.extend(output)
        return output

    def audit_lines(*, last_closed=False):
        text = "goal audit --https" + (" --last-closed" if last_closed else "")
        # A device diagnostic can interrupt a shell row at its console write boundary.
        # The exchange is settled. Retry a truncated transcript and still verify every field.
        for _ in range(2):
            rows = [line for line in command(text).splitlines() if line.startswith((b"goal=", b"request="))]
            header = re.fullmatch(rb"goal=0x[0-9a-f]{16} entries=(\d+) overwritten=\d+", rows[0]) if rows else None
            if (header and len(rows) == 1 + int(header[1]) and
                    all(re.search(rb" elapsed_ms=\d+$", row) for row in rows[1:])):
                return rows
        raise RuntimeError(f"Incomplete HTTPS audit transcript: {rows!r}")

    collect = "--show-protected " if protected else ""
    if protected and cancel_reason is None:
        plain = command(f"wait {program}").splitlines()
        if f"{program} exited (detail protected). Use wait --show-protected.".encode() not in plain:
            raise RuntimeError("The plain wait did not protect HTTPS completion details")
    status = command(f"wait {collect}{program}")
    if protected:
        withheld = command(f"recv {program}")
        if b"protected reply pending" not in withheld or expected in withheld.splitlines():
            raise RuntimeError("Unexpected result from the protected HTTPS reply check")
    reply = command(f"recv {collect}{program}")
    budget = command("goal budget")
    if https_status:
        peer_status = command("goal status --https")
        lines = peer_status.splitlines()
        if any(expected not in lines for expected in https_status):
            raise RuntimeError(f"Expected HTTPS grant status {https_status!r}")
        if sum(re.fullmatch(rb"https_peer_policy_sha256=[0-9a-f]{64}", line) is not None
               for line in lines) != 1:
            raise RuntimeError("The TLS build did not report a peer policy fingerprint")
    audit = command("goal audit --egress")
    denied_locally = expected_denial is not None
    audit_counts = f"entries={int(denied_locally)} overwritten=0".encode()
    if audit_counts not in audit or (denied_locally and expected_denial not in audit.splitlines()):
        raise RuntimeError("Unexpected HTTPS egress audit")
    if denied_locally:
        goal = re.search(rb"(?m)^goal=(0x[0-9a-f]{16}) ", audit)
        alert = command("goal observe --collect")
        expected_alert = b"egress-denial alert goal=%s %s suppressed=0"
        if goal is None or expected_alert % (goal[1], expected_denial) not in alert.splitlines():
            raise RuntimeError("Unexpected HTTPS egress denial alert")
        denied = audit_lines()
        if len(denied) != 1 or not denied[0].endswith(b" entries=0 overwritten=0"):
            raise RuntimeError("A local egress denial appeared in the HTTPS exchange audit")
    completed = None
    if https_outcome is not None:
        operation, peer, result = https_outcome
        launches = re.findall(rb"(?m)^agent=0x[0-9a-f]{16} child=(0x[0-9a-f]{16})\r?$", log)
        if not launches:
            raise RuntimeError("Could not identify the caller of the terminal HTTPS exchange")
        child = launches[-1]
        completed = audit_lines()
        sent = re.search(rb"(?m)^https_tx_sent=(\d+) ", budget)
        received = re.search(rb"(?m)^https_rx_received=(\d+) ", budget)
        if sent is None or received is None:
            raise RuntimeError("Could not read the HTTPS goal's Ethernet byte counts")
        suffix = b" child=%s operation=%s peer=%s status=%s tx_bytes=%s rx_bytes=%s" % (
            child, operation.encode(), peer.encode(), result.encode(), sent[1], received[1],
        )
        if len(completed) != 2 or not completed[0].endswith(b" entries=1 overwritten=0"):
            raise RuntimeError(f"Expected one HTTPS exchange row, got {completed!r}")
        match = re.fullmatch(rb"request=(0x[0-9a-f]{16})" + re.escape(suffix) + rb" elapsed_ms=(\d+)",
                             completed[1])
        if match is None or (match[1] == child) != (operation == "https-probe"):
            raise RuntimeError(f"Unexpected HTTPS exchange audit metadata: {completed!r}")
        if https_elapsed is not None:
            low, high = https_elapsed
            if not low <= int(match[2]) <= high:
                raise RuntimeError(f"Expected elapsed time in {https_elapsed!r} ms, got {completed[1]!r}")
    closed = command("goal close")
    if completed is not None and completed != audit_lines(last_closed=True):
        raise RuntimeError("Closing the goal changed its HTTPS exchange audit")
    if https_outcome is not None and https_outcome[0] in ("mcp-call", "mcp-read", "native-model-plan"):
        results = command("goal audit --https-results --last-closed")
        collection = b"collected=yes" if https_collected and cancel_reason is None else b"collected=no"
        if collection not in results:
            raise RuntimeError(f"Unexpected caller collection status: {results!r}")
        if https_outcome[2] == "complete" and https_result:
            payload = expected if wire_reply is None else wire_reply
            fingerprint = f"result_bytes={len(payload)} result_sha256={sha256(payload).hexdigest()}".encode()
            if fingerprint not in results:
                raise RuntimeError(f"The native result fingerprint differs from the reply: {results!r}")
        elif b"result_sha256=" in results or b"result_bytes=" in results:
            raise RuntimeError("The HTTPS audit published an unexpected result fingerprint or length")
    if cancel_reason is None:
        outcome = f"{program} exited 0x{exit_status:016x}".encode()
    else:
        outcome = f"{program} cancelled reason={cancel_reason}".encode()
    if (outcome not in status.splitlines() or expected.removesuffix(b"\n") not in reply.splitlines() or
            f"available={allowance - spent} reserved=0 spent={spent}".encode() not in budget or
            b"goal closed" not in closed):
        raise RuntimeError("Unexpected goal result, reply budget or close")
    return budget


def check_dns_failure(host, guest, log, *, case, operation="https-probe", profile=default_https,
                      outside_address=inet_aton("192.0.2.4")):
    expected, reason = {
        "nxdomain": (b"netd DNS lookup failed", b" DNS lookup failed"),
        "unusable": (b"netd DNS address rejected", b" destination denied"),
        "outside-grant": (b"netd DNS address rejected", b" destination denied"),
        "silent": (b"netd DNS lookup timed out", b" timed out"),
    }[case]
    allowance = start_https_goal(guest, log, operation=operation, peer=profile.selection)
    answer_guest_arp(host, profile.gateway_ip or profile.resolver_ip, client_ip=profile.client_ip)
    query = read_dns_query(host, profile)
    if case != "silent":
        address = {"nxdomain": None, "unusable": profile.client_ip,
                   "outside-grant": outside_address}[case]
        send_dns_answer(host, query, address, profile)

    deadline = monotonic() + 7
    while expected not in log:
        ready = select([host, guest.stdout], [], [], max(0, deadline - monotonic()))[0]
        if not ready or monotonic() >= deadline:
            raise RuntimeError(f"Timed out waiting for {expected!r}")
        if host in ready and (case != "silent" or read_dns_query(host, profile) != query):
            raise RuntimeError("Unexpected traffic during a failed DNS lookup")
        if guest.stdout in ready:
            log.extend(read_serial(guest))
    if select([host], [], [], 0.1)[0]:
        raise RuntimeError("Expected the guest to stop sending traffic after DNS failure")
    label = b"HTTPS probe" if operation == "https-probe" else b"MCP call"
    finish_https_goal(guest, label + reason, allowance=allowance)


def tls_context(credentials, profile=default_https):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.num_tickets = 0
    context.load_cert_chain(*credentials)

    def check_sni(_server, requested, _context):
        if requested != profile.hostname:
            return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME

    context.sni_callback = check_sni
    return context


def resolve_tls_peer(host, *, profile=default_https, cached=False, before_dns_answer=None, retired_tls=None):
    if not cached:
        answer_guest_arp(host, profile.gateway_ip or profile.resolver_ip, client_ip=profile.client_ip)
    query = read_dns_query(host, profile, retired_tls=retired_tls)
    if before_dns_answer is not None:
        before_dns_answer()
    send_dns_answer(host, query, profile.peer_ip, profile)
    if not cached and profile.gateway_ip is None and profile.peer_ip != profile.resolver_ip:
        answer_guest_arp(host, profile.peer_ip, client_ip=profile.client_ip)


def cancel_https_goal(guest, log):
    cancelled = guest_command(guest, "goal cancel")
    if b"goal cancelled" not in cancelled:
        raise RuntimeError("Could not cancel the HTTPS goal")
    log.extend(cancelled)


def check_https_result_idle(guest, trace):
    def goal_cpu_ms():
        match = re.search(rb"(?m)^cpu_ms=(\d+)\r?$", guest_command(guest, "goal budget"))
        if match is None:
            raise RuntimeError("Missing goal CPU balance during the HTTPS wait")
        return int(match[1])

    before = goal_cpu_ms()
    # Give the shell time to park after printing the budget and prompt.
    sleep(0.025)
    with trace.open("rb") as interrupts:
        interrupts.seek(0, os.SEEK_END)
        sleep(0.1)
        syscall = b"S" if arch == "amd64" else b"desc=user_ecall"
        calls = interrupts.read(trace.stat().st_size - interrupts.tell()).count(syscall)
        after = goal_cpu_ms()
        if syscall not in interrupts.read():
            raise RuntimeError("QEMU did not trace the shell's goal budget syscall")
    if calls or before != after:
        raise RuntimeError(f"Held DNS answer: {calls} user syscalls, goal CPU {before} -> {after} ms")
    verified(
        "idle_https_cpu_accounting",
        f"Host verified 0 user syscalls and goal CPU steady at {after} ms over 100 ms",
    )


def check_https_parent_wait(host, guest, log, *, command, expected):
    start_https_goal(guest, log)
    answer_guest_arp(host)
    query = read_dns_query(host)
    # Let both the requesting agent and netd block before issuing the shell command.
    sleep(0.025)
    guest.stdin.write(command.encode() + b"\n")
    guest.stdin.flush()
    output = wait_for_serial(guest, command.encode() + b"\r\n")
    if prompt in output or select([guest.stdout], [], [], 0.025)[0]:
        raise RuntimeError(f"{command!r} returned while DNS was pending")
    send_dns_answer(host, query, None)
    if expected not in wait_for_shell(guest).splitlines():
        raise RuntimeError(f"{command!r} did not deliver the HTTPS child's result")


class TlsPeer:
    def __init__(self, host, context, profile=default_https, *, segment_bytes=512):
        self.host = host
        self.profile = profile
        self.segment_bytes = segment_bytes
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.server = context.wrap_bio(self.incoming, self.outgoing, server_side=True)
        self.port, (sequence, _, flags, data) = read_tcp_segment(
            host, profile.port, peer_ip=profile.peer_ip, client_ip=profile.client_ip)
        if self.port < 57344 or flags != tcp_syn or data:
            raise RuntimeError("Expected a TLS SYN from a seeded source port")
        self.guest_next = (sequence + 1) & 0xffffffff
        self.guest_received = 0
        self.server_next = 0x23456789
        self.send = partial(send_tcp, host, profile.port, guest_port=self.port,
                            peer_ip=profile.peer_ip, client_ip=profile.client_ip)
        self.receive = partial(receive_tcp, host, profile.port, guest_port=self.port,
                               peer_ip=profile.peer_ip, client_ip=profile.client_ip)
        self.send(self.server_next, self.guest_next, tcp_syn | tcp_ack)
        self.server_next += 1
        self.pending = b""
        self.request = bytearray()
        self.authenticated = self.close_notify = self.responded = False
        self.shutdown_unconfirmed = False
        self.sent_fin = False

    def delayed_shutdown(self, frame):
        if not self.shutdown_unconfirmed or frame[23:24] != b"\x06":
            return False
        # A final ACK can arrive late or elicit a second reset after socket close.
        profile = self.profile
        segment = ipv4_payload(frame, 6, peer_ip=profile.peer_ip, client_ip=profile.client_ip)
        if len(segment) < 20 or transport_checksum(6, profile.client_ip, profile.peer_ip, segment) != 0:
            return False
        source, destination, sequence, ack, offset, flags, window, _, urgent = unpack("!HHIIBBHHH", segment[:20])
        if (source, destination, sequence) != (self.port, profile.port, self.guest_next):
            return False
        if flags == tcp_rst:
            return (ack, offset, window, urgent, len(segment)) == (0, 0x50, 0, 0, 20)
        return (self.sent_fin and flags == tcp_ack and ack == self.server_next and not urgent
                and len(segment) == (offset >> 4) * 4)

    def exchange(self, guest, log, respond, *, terminal=None, cancel_on_fin=False,
                 withhold_peer_fin=False, settled_message=None):
        deadline = monotonic() + 7
        retry_interval = 0.25
        retry_at = deadline
        unacknowledged = b""
        start = len(log)

        def settled():
            return (settled_message is not None and self.responded and self.close_notify
                    and not self.pending and not unacknowledged)

        def result_complete():
            return settled() and log.find(settled_message, start) >= 0

        def settled_reset(segment):
            sequence, acknowledged, flags, data = segment
            self.shutdown_unconfirmed = (
                settled() and flags in (tcp_rst, tcp_rst | tcp_ack) and not data
                and acknowledged <= self.server_next
                and ((self.guest_next - sequence) & 0xffffffff) <= self.guest_received
            )
            return self.shutdown_unconfirmed

        def final_ack():
            if not settled():
                return self.receive()
            while not result_complete():
                ready = select([self.host, guest.stdout], [], [], max(0, deadline - monotonic()))[0]
                if self.host in ready:
                    return self.receive()
                if not ready:
                    raise RuntimeError("Timed out waiting for final TCP ACK or the settled result")
                log.extend(read_serial(guest))
            self.shutdown_unconfirmed = True
            return None

        while terminal is None or log.find(terminal, start) < 0:
            ready = select([self.host, guest.stdout], [], [], max(0, retry_at - monotonic()))[0]
            if monotonic() >= deadline:
                raise RuntimeError(f"Timed out during TLS exchange waiting for {terminal!r}")
            if self.host in ready:
                segment = self.receive()
                if settled_reset(segment):
                    return
                sequence, acknowledged, flags, data = segment
                if (flags == tcp_syn and not data and not self.guest_received
                        and sequence == (self.guest_next - 1) & 0xffffffff):
                    # The SYN-ACK may still be queued while the guest retransmits its SYN.
                    self.send(self.server_next - 1, self.guest_next, tcp_syn | tcp_ack)
                    continue
                if (flags & tcp_syn or (terminal is None and flags & tcp_rst) or
                        acknowledged > self.server_next):
                    raise RuntimeError(
                        f"Unexpected TCP control during TLS flags={flags:#04x} "
                        f"seq={sequence} expected={self.guest_next} "
                        f"ack={acknowledged} sent={self.server_next} "
                        f"unacknowledged={len(unacknowledged)} pending={len(self.pending)}"
                    )
                finished = bool(flags & tcp_fin)
                if data or finished:
                    if sequence != self.guest_next:
                        # The guest can retransmit bytes while the fixture drives the shell.
                        overlap = (self.guest_next - sequence) & 0xffffffff
                        if overlap > self.guest_received:
                            raise RuntimeError("Unexpected TCP stream sequence during TLS")
                        if overlap >= len(data) + finished:
                            data, finished = b"", False
                        else:
                            data = data[overlap:]
                    received = len(data) + finished
                    self.guest_next = (self.guest_next + received) & 0xffffffff
                    self.guest_received += received
                    if not (finished and cancel_on_fin):
                        if finished and acknowledged == self.server_next:
                            unacknowledged = b""
                        peer_fin = finished and not withhold_peer_fin
                        self.send(self.server_next, self.guest_next, tcp_ack | (tcp_fin if peer_fin else 0))
                        self.server_next += int(peer_fin)
                        self.sent_fin |= peer_fin
                if data:
                    self.consume(data, respond)
                if finished:
                    if cancel_on_fin:
                        cancel_https_goal(guest, log)
                    elif not withhold_peer_fin:
                        ack = (self.guest_next, self.server_next, tcp_ack, b"")
                        segment = final_ack()
                        if segment is not None and segment != ack and not settled_reset(segment):
                            raise RuntimeError("Expected the guest's final TCP ACK")
                    return
                if acknowledged == self.server_next:
                    unacknowledged = self.pending[:self.segment_bytes]
                    self.pending = self.pending[len(unacknowledged):]
                    retry_at = deadline
                    if unacknowledged:
                        self.send(self.server_next, self.guest_next, tcp_ack, unacknowledged)
                        self.server_next += len(unacknowledged)
                        retry_at = min(deadline, monotonic() + retry_interval)
            if guest.stdout in ready:
                log.extend(read_serial(guest))
            if result_complete() and not select([self.host], [], [], 0)[0]:
                self.shutdown_unconfirmed = True
                return
            if unacknowledged and monotonic() >= retry_at:
                # Retry the same ciphertext if the guest missed the frame or its ACK.
                self.send(self.server_next - len(unacknowledged), self.guest_next, tcp_ack, unacknowledged)
                retry_at = min(deadline, monotonic() + retry_interval)

    def consume(self, data, respond):
        self.incoming.write(data)
        try:
            if not self.authenticated:
                self.server.do_handshake()
                self.authenticated = True
            while True:
                plaintext = self.server.read(4096)
                if not plaintext:
                    self.close_notify = True
                    break
                if self.responded:
                    raise RuntimeError("Unexpected HTTP bytes after the request")
                self.request.extend(plaintext)
                self.responded = respond(self.server, bytes(self.request))
        except ssl.SSLWantReadError:
            pass
        self.pending += self.outgoing.read()

    def require_shutdown(self):
        if self.server.version() != "TLSv1.3" or not self.close_notify or not self.responded:
            raise RuntimeError("Expected a completed exchange and an authenticated TLS close notification")

    def send_late_reply(self, reply):
        self.server.write(reply)
        self.send(self.server_next, self.guest_next, tcp_ack, self.outgoing.read())
        deadline = monotonic() + 1
        while select([self.host], [], [], 0.1)[0]:
            if monotonic() >= deadline or not self.receive()[2] & tcp_rst:
                raise RuntimeError("Unexpected traffic after the cancelled connection's late response")


def check_tls_peer(host, guest, log, *, credentials, case, profile=default_https, cached=False,
                   tx_limit=None, on_stop=None, before_dns_answer=None, alpn=False, reply_limit=None,
                   withhold_peer_fin=False, response_override=None):
    fault = b"AMD64 user fault vector=6 " if arch == "amd64" else b" fault scause=0x0000000000000003"
    fault_body = b"Clavenar netd restart test\n"
    restarted = b"netd restarted\r\n"
    clean_exit = service_exit(0)
    stalled = b"netd HTTPS test stalled\r\n"
    hang = (b"Clavenar netd hang test\n", stalled, stalled)
    termination = {
        "netd-restarted": (fault_body, fault, restarted),
        "netd-offline": (fault_body, fault, b"netd restart unavailable\r\n"),
        "netd-waiting": (fault_body, fault, fault),
        "netd-failed-exit": (
            b"Clavenar netd exit 1 test\n", service_exit(1), restarted,
        ),
        "netd-clean-exit": (b"Clavenar netd exit 0 test\n", clean_exit, clean_exit),
        "netd-hung": hang,
        "netd-hung-expiry": hang,
    }.get(case)
    if termination is None:
        body = profile.https_body.encode()
        complete_message = (
            b"netd HTTPS probe received Hello from native HTTPS"
            if profile.https_body == DEFAULT_HTTPS_BODY else b"netd HTTPS probe complete"
        )
        expected = {
            "complete": complete_message,
            "malformed": b"netd HTTPS probe invalid response",
            "conflicting-framing": b"netd HTTPS probe invalid response",
            "chunked-too-large": b"netd HTTPS probe invalid response",
            "chunked-bad-delimiter": b"netd HTTPS probe invalid response",
            "informational-framing": b"netd HTTPS probe invalid response",
            "too-many-informational": b"netd HTTPS probe invalid response",
            "unexpected-upgrade": b"netd HTTPS probe invalid response",
            "large-record": b"netd HTTPS probe invalid response",
            "authentication-required": b"netd HTTPS authentication required",
            "forbidden": b"netd HTTPS forbidden by peer",
            "unsupported-encoding": b"netd HTTPS probe invalid response",
            "rate-limited": b"netd HTTPS rate limited",
            "redirect-denied": b"netd HTTPS redirect denied",
            "missing-challenge": b"netd HTTPS probe invalid response",
            "truncated": b"netd HTTPS probe truncated response",
            "stalled": b"netd HTTPS probe timed out",
            "wrong-body": b"netd HTTPS probe unexpected body",
            "rejected": b"netd TLS probe certificate rejected",
            "cancelled": b"netd HTTPS probe cancelled",
        }[case]
    else:
        body, marker, expected = termination
    media_type = "" if profile.https_response_max_bytes is None else "Accept: text/plain\r\n"
    expected_request = (
        f"GET {profile.https_path} HTTP/1.1\r\n"
        f"Host: {profile.hostname}:{profile.port}\r\n"
        "Connection: close\r\n"
        f"Accept-Encoding: identity\r\n{media_type}\r\n"
    ).encode("ascii")
    content_type = "" if profile.https_response_max_bytes is None else "Content-Type: text/plain; charset=utf-8\r\n"
    chunks = (
        b"HTTP/1.1 200 OK\r\nContent-Len",
        f"gth: {len(body)}\r\n{content_type}Connection: close\r\n\r\n".encode() + body[:5],
        body[5:],
    )
    if case in ("truncated", "stalled"):
        chunks = chunks[:-1]
    elif case == "malformed":
        chunks = (b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",)
    elif case == "conflicting-framing":
        head = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"
        chunks = chunked_response(head, b"")
    elif case in ("chunked-too-large", "chunked-bad-delimiter"):
        malformed = b"401\r\n" if case == "chunked-too-large" else b"1\r\nx\n\r"
        chunks = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + malformed,)
    elif case == "informational-framing":
        chunks = (b"HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n",)
    elif case == "too-many-informational":
        chunks = (INFORMATIONAL_RESPONSES[1],) * 3
    elif case == "unexpected-upgrade":
        chunks = (b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: fixture\r\n\r\n",)
    elif case == "large-record":
        head = b"HTTP/1.1 200 OK\r\nContent-Length: 16000\r\nConnection: close\r\n\r\n"
        chunks = (head + b"x" * 16000,)
    elif case == "authentication-required":
        chunks = (AUTHENTICATION_CHALLENGE,)
    elif case == "rate-limited":
        chunks = (RATE_LIMIT_RESPONSE,)
    elif case == "forbidden":
        chunks = (FORBIDDEN_RESPONSE,)
    elif case == "redirect-denied":
        chunks = (b"HTTP/1.1 302 Found\r\nLocation: /another-path\r\nContent-Length: 0\r\n\r\n",)
    elif case == "missing-challenge":
        chunks = (b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n",)
    elif case == "wrong-body":
        chunks = chunks[:-1] + (body[5:].upper(),)
    elif case == "unsupported-encoding":
        head = (f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n"
                "Content-Encoding: gzip\r\nConnection: close\r\n\r\n").encode()
        chunks = (head + body,)
    if response_override is not None:
        chunks = response_override

    def respond(server, request):
        if not expected_request.startswith(request):
            raise RuntimeError(f"Unexpected HTTPS request {request!r}")
        if request != expected_request:
            return False
        if case == "cancelled":
            cancel_https_goal(guest, log)
        else:
            for chunk in chunks:
                server.write(chunk)
            if case == "truncated":
                server.unwrap()
        return True

    goal_timeout = 1500 if case == "netd-hung-expiry" else None
    if reply_limit is None and case == "complete":
        reply_limit = len(body)
    allowance = start_https_goal(
        guest, log, peer=profile.selection, tx_limit=tx_limit, timeout_ms=goal_timeout,
        allowance=reply_limit,
    )
    resolve_tls_peer(host, profile=profile, cached=cached, before_dns_answer=before_dns_answer)
    context = tls_context(credentials, profile)
    if alpn:
        context.set_alpn_protocols(["h2", "http/1.1"])
    peer = TlsPeer(host, context, profile)
    peer.exchange(guest, log, respond, terminal=None if case == "complete" else expected,
                  withhold_peer_fin=withhold_peer_fin)
    wait_for_serial(guest, expected, timeout=2 if withhold_peer_fin else 5, log=log)

    authenticated = case != "rejected"
    if peer.authenticated != authenticated or (authenticated and peer.server.version() != "TLSv1.3"):
        raise RuntimeError("Unexpected TLS handshake result")
    if alpn and peer.server.selected_alpn_protocol() != "http/1.1":
        raise RuntimeError("Expected HTTP/1.1 application protocol negotiation")
    if peer.request != (expected_request if authenticated else b""):
        raise RuntimeError(f"Unexpected decrypted request bytes {peer.request!r}")
    if case == "complete":
        peer.require_shutdown()
    audit = ("https-probe", profile.selection or "primary")
    if termination is not None:
        if marker not in log:
            raise RuntimeError(f"The service did not stop as expected for {case}")
        if on_stop is not None:
            on_stop(guest, log)
        if case == "netd-hung-expiry":
            return finish_https_goal(
                guest, b"no message", spent=0, cancel_reason="deadline",
                https_outcome=(*audit, "cancelled reason=deadline"), log=log,
            )
        result = "timed out" if case == "netd-hung" else "unavailable"
        return finish_https_goal(guest, b"HTTPS probe " + result.encode(),
                                 https_outcome=(*audit, result), log=log)

    if case == "cancelled":
        finish_https_goal(
            guest, b"no message", spent=0, cancel_reason="requested",
            https_outcome=(*audit, "cancelled reason=requested"), log=log,
        )
        # Deliver the old connection's result after its goal closes.
        peer.send_late_reply(b"".join(chunks))
        check_tls_peer(host, guest, bytearray(), credentials=credentials,
                       case="complete", profile=profile, cached=True)
        return

    reply = {
        "complete": body.removesuffix(b"\n"),
        "authentication-required": b"HTTPS probe authentication required",
        "forbidden": b"HTTPS probe forbidden by peer",
        "rate-limited": b"HTTPS probe rate limited",
        "redirect-denied": b"HTTPS probe redirect denied",
        "stalled": b"HTTPS probe timed out",
        "rejected": b"HTTPS probe TLS failed",
    }.get(case, b"HTTPS probe invalid response")
    complete = case == "complete"
    result = {"complete": "complete", "redirect-denied": "redirect denied",
              "unsupported-encoding": "invalid response",
              "forbidden": "forbidden by peer", "stalled": "timed out"}.get(case)
    https_outcome = None if result is None else (*audit, result)
    https_status = (
        f"https_peer={audit[1]} grants=none".encode(),
        f"https_timeout_ms={profile.https_timeout_ms or 5000}".encode(),
    ) if complete else ()
    spent, exit_status = 1, 1
    if complete:
        if allowance < len(body):
            reply, spent = b"no message", 0
        else:
            spent, exit_status = len(body), 0
    elapsed = None
    if case == "stalled":
        timeout = profile.https_timeout_ms or 5000
        elapsed = (timeout - 1, timeout + 250)
    budget = finish_https_goal(guest, reply, spent=spent, exit_status=exit_status, allowance=allowance,
                               https_outcome=https_outcome, https_status=https_status,
                               https_elapsed=elapsed, log=log)
    if case in ("redirect-denied", "forbidden") and select([host], [], [], 0.1)[0]:
        raise RuntimeError(f"Unexpected traffic after terminal HTTPS result {case}")
    if case == "forbidden" and FORBIDDEN_DETAIL in log:
        raise RuntimeError("The guest console displayed the HTTPS denial body")
    return budget


def check_bounded_https_text(host, guest, *, credentials, profile):
    limit = profile.https_response_max_bytes
    plain = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"

    def exchange(case, peer=profile, *, response=None, reply_limit=None):
        log = bytearray()
        check_tls_peer(host, guest, log, credentials=credentials, case=case, profile=peer,
                       cached=True, response_override=response, reply_limit=reply_limit)
        return log

    exchange("complete")
    at_limit = profile._replace(https_body="λ" * (limit // 2))
    body = at_limit.https_body.encode("utf-8")
    exchange("complete", at_limit, response=chunked_response(plain, body))
    exchange("complete", at_limit, reply_limit=limit - 1)

    rejected = (
        (plain + f"Content-Length: {limit + 1}\r\n\r\n".encode(),),
        (plain + f"Transfer-Encoding: chunked\r\n\r\n{limit + 1:x}\r\n".encode(),),
        (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1\r\n\r\nx",),
        (plain + b"Content-Length: 6\r\n\r\nx\x1b[y\r\n",),
    )
    for fragments in rejected:
        log = exchange("malformed", response=fragments)
        if b"x\x1b[y" in log:
            raise RuntimeError("The guest console displayed an invalid HTTPS reply")
    exchange("complete", profile._replace(https_body="Fresh result\n"))
    verified(
        f"https_{profile.selection}_text_response_limit",
        f"Host verified {profile.selection} bounded plain-text replies with both HTTP framings",
    )


def check_tls_prerequisite(host, guest, log, *, reason):
    start_https_goal(guest, log)
    expected = f"netd TLS probe {reason} unavailable".encode()
    wait_for_serial(guest, expected, log=log)
    if select([host], [], [], 0.1)[0]:
        raise RuntimeError(f"Unexpected guest traffic without {reason}")
    finish_https_goal(guest, b"HTTPS probe unavailable")


def check_https_authority(host, guest, log, *, grant, profile=default_https, cached=False):
    start_https_goal(guest, log, grant=grant, timeout_ms=600 if grant else None, peer=profile.selection)
    if grant:
        if not cached:
            answer_guest_arp(host, profile.gateway_ip or profile.resolver_ip, client_ip=profile.client_ip)
        read_dns_query(host, profile)
        start = monotonic()
        finish_https_goal(
            guest, b"no message", spent=0, cancel_reason="deadline",
            https_outcome=("https-probe", profile.selection or "primary", "cancelled reason=deadline"),
            https_elapsed=(100, 850),
            log=log,
        )
        if monotonic() - start > 2:
            raise RuntimeError("The probe did not stop at the earlier goal deadline")
    else:
        finish_https_goal(guest, b"HTTPS probe grant required")
    if select([host], [], [], 0.1)[0]:
        raise RuntimeError("An ungranted or expired goal sent network traffic")


def check_egress_denial(host, guest, log, *, operation, policy="guest-only",
                        profile=default_https, tx_limit=None, program="hello", agent_digest=None):
    log_start = len(log)
    allowance = start_https_goal(
        guest, log, operation=operation, peer=profile.selection, tx_limit=tx_limit, egress=policy,
        program=program, agent_digest=agent_digest,
    )
    launch = re.search(rb"^agent=0x[0-9a-f]{16} child=(0x[0-9a-f]{16})\r?$", log[log_start:], re.MULTILINE)
    if launch is None:
        raise RuntimeError(f"Could not identify the caller of the denied {operation} request")
    expected_denial = (
        f"operation={operation} denied={policy} caller=agent caller_child=".encode() + launch[1]
    )
    label = {"https-probe": b"HTTPS probe", "native-model-plan": b"native model plan"}.get(
        operation, operation.replace("mcp-", "MCP ").encode()
    )
    display = "Internal" if policy == "internal" else policy
    budget = finish_https_goal(
        guest, label + f" denied by {display} egress policy".encode(),
        allowance=allowance, expected_denial=expected_denial, protected=policy != "offline", program=program,
    )
    local_denials = guest_command(guest, "goal audit --https-denials --last-closed")
    peer = profile.selection or "primary"
    expected_status = f" operation={operation} peer={peer} status=denied by {display} egress policy".encode()
    if b"child=" + launch[1] + expected_status not in local_denials.splitlines():
        raise RuntimeError(f"The admission audit did not record the {policy} denial")
    require_transmit_balance(budget, 0, tx_limit)
    require_receive_balance(budget, 0)
    if select([host], [], [], 0.1)[0]:
        raise RuntimeError(f"The denied {policy} {operation} sent network traffic")
    return budget


def check_offline_native_checkpoint(host, guest, journal):
    blank = journal.read_bytes()
    commands = (
        ("goal create --egress offline --allow-mcp-call --reply-bytes 24", b"goal created"),
        ("agent run --checkpoint hello --mcp-call", b"native MCP checkpoint denied by offline egress policy"),
        ("goal audit --egress", b"operation=mcp-call denied=offline caller=shell"),
        ("goal budget", b"available=24 reserved=0 spent=0"),
        ("goal close", b"goal closed"),
    )
    for command, expected in commands:
        if expected not in guest_command(guest, command):
            raise RuntimeError(f"Unexpected offline checkpoint result after {command!r}")
    if journal.read_bytes() != blank or select([host], [], [], 0.1)[0]:
        raise RuntimeError("The refused native checkpoint changed its journal or transmitted a frame")


def check_offline_token_admission(host, guest):
    created = guest_command(guest, "goal create --egress offline --allow-mcp-call --reply-bytes 24")
    if b"goal created" not in created:
        raise RuntimeError("Could not create an offline credential test goal")
    token = "fixture-offline-credential"
    denied = guest_command(guest, f"goal mcp-token {token}")
    if token.encode() in denied or b"cannot set MCP token" not in denied.splitlines():
        raise RuntimeError("An offline goal accepted or displayed a bearer token")
    budget = guest_command(guest, "goal budget")
    require_transmit_balance(budget, 0, None)
    require_receive_balance(budget, 0)
    if select([host], [], [], 0.1)[0] or b"goal closed" not in guest_command(guest, "goal close"):
        raise RuntimeError("The offline credential check did not close without traffic")


MCP_PAGE_IDS = (2, 4, 5)
MCP_CURSORS = ('page "two" π \\', "page three", "page four")
MCP_PAGE_COUNTS = {"paginated": 2, "cross-page-duplicate": 2, "page-limit": 3, "annotated-pattern": 2}
MCP_PATTERN_HEADERS = {
    "annotated-pattern": "Search-Pattern",
    "configured-pattern": "Search-Pattern",
    "invalid-pattern-header": "Search Pattern",
}
MCP_UNICODE_RESULT = "Hello from Łódź 🌿"
MCP_TOOL_ERROR_DETAIL = "private diagnostic from the fixture tool"
MCP_RPC_ERROR_DETAIL = "private diagnostic from the fixture RPC"
MCP_INPUT_STATE = "private continuation state from the fixture MCP peer"
MCP_RPC_ERRORS = {
    "rpc-error-initialize": "initialize",
    "rpc-error-discover": "server/discover",
    "rpc-error-list": "tools/list",
    "rpc-error-call": "tools/call",
    "rpc-error-read": "resources/read",
    "rpc-error-wrong-id": "tools/call",
    "rpc-error-malformed": "tools/call",
}
MCP_NOT_FOUND = {
    "session-expired-list": "tools/list",
    "session-expired-call": "tools/call",
    "stateless-not-found": "tools/list",
}
MCP_AUTHENTICATION_CHALLENGES = {
    "authentication-required-list": "tools/list",
    "authentication-required-call": "tools/call",
}
MCP_RATE_LIMITS = {"rate-limited-list": "tools/list", "rate-limited-call": "tools/call"}
MCP_SESSION_RESTARTS = {
    "session-restored-notification": "notifications/initialized",
    "session-restored-list": "tools/list",
    "session-expired-list": "tools/list",
}


def modern_mcp_reply(method, message_id, case):
    result = {"resultType": "complete"}
    if method == "server/discover":
        versions = ["2025-11-25"] if case == "unsupported-version" else ["2026-07-28"]
        result.update(supportedVersions=versions, capabilities={"tools": {}}, ttlMs=0, cacheScope="private")
    elif method == "tools/list":
        tool = {
            "name": "text.search",
            "inputSchema": {"type": "object", "properties": {"pattern": {"type": "string"}},
                            "required": ["pattern"]},
        }
        if case in MCP_PATTERN_HEADERS:
            tool["inputSchema"]["properties"]["pattern"]["x-mcp-header"] = MCP_PATTERN_HEADERS[case]
        result.update(tools=[tool], ttlMs=0, cacheScope="private")
    elif method == "tools/call":
        result["content"] = [{"type": "text", "text": "Hello from MCP"}]
        if case == "input-required":
            result = {"resultType": "input_required", "requestState": MCP_INPUT_STATE}
        elif case == "input-required-malformed":
            result = {"resultType": "input_required", "requestState": MCP_INPUT_STATE, "inputRequests": []}
        elif case == "input-required-incomplete":
            result = {"resultType": "input_required"}
    else:
        raise RuntimeError(f"Unexpected per-request MCP method {method}")
    return json.dumps({"jsonrpc": "2.0", "id": message_id, "result": result}).encode()


def mcp_header_value(value):
    if not isinstance(value, str):
        return json.dumps(value)
    if not value.isascii() or (value.startswith("=?base64?") and value.endswith("?=")):
        return f"=?base64?{b64encode(value.encode()).decode('ascii')}?="
    return value


def mcp_resource_reply(profile, message_id, case):
    uri, _ = profile.mcp_resource
    content = {"uri": uri, "mimeType": "text/plain", "text": profile.result_text}
    if case == "resource-wrong-uri":
        content["uri"] += "/other"
    elif case == "resource-blob":
        del content["text"]
        content["blob"] = "SGVsbG8="
    elif case == "resource-token-echo":
        content["text"] = MCP_FIXTURE_BEARERS[case]
    result = {"contents": [content]}
    if profile.mcp_version == "2026-07-28":
        result["resultType"] = "complete"
        if case == "input-required":
            result = {"resultType": "input_required", "requestState": MCP_INPUT_STATE}
    if case == "resource-multiple":
        result["contents"].append(content)
    return json.dumps({"jsonrpc": "2.0", "id": message_id, "result": result}).encode()


def relay_mcp(server, request, *, method, case, page=1, attempt=1, profile=default_https, hold_reply=None):
    head, separator, body = request.partition(b"\r\n\r\n")
    if len(head) > 1024 or len(body) > 1024:
        raise RuntimeError("The HTTP request exceeded the fixture bounds")
    if not separator:
        return False
    line, _, headers = head.partition(b"\r\n")
    headers = parse_headers(BytesIO(headers + b"\r\n\r\n"))
    version = profile.mcp_version
    modern = version == "2026-07-28"
    protocol_header = None if method == "initialize" else version
    session = f"clavenar-qemu-session-{attempt}"
    stateful = not modern and (case in ("stateful", "session-changed", "paginated", "chunked", "sse")
                               or case in MCP_SESSION_RESTARTS or case in MCP_RATE_LIMITS
                               or case == "session-expired-call")
    expected_session = [session] if stateful and method != "initialize" else []
    pattern_header = MCP_PATTERN_HEADERS.get(case)
    arguments = profile.approved_arguments
    argument_headers = {}
    if modern and pattern_header is not None:
        argument_headers[profile.mcp_argument] = pattern_header
    if modern and profile.mcp_arguments is not None and case in ("configured-pattern", "duplicate-argument-header"):
        second = next(name for name in arguments if name != profile.mcp_argument)
        if case == "duplicate-argument-header":
            argument_headers = {profile.mcp_argument: "Search-Pattern", second: "search-pattern"}
        else:
            argument_headers[second] = "Limit"
    expected_params = [
        (f"mcp-param-{header.lower()}", mcp_header_value(arguments[name]))
        for name, header in sorted(argument_headers.items())
    ] if method == "tools/call" else []
    expected_name = []
    if modern and method == "tools/call":
        expected_name = [profile.mcp_tool]
    elif modern and method == "resources/read":
        expected_name = [profile.mcp_resource[0]]
    bearer = MCP_FIXTURE_BEARERS.get(case)
    expected_auth = [f"Bearer {bearer}"] if bearer is not None else []
    params = [(name.lower(), value) for name, value in headers.items() if name.lower().startswith("mcp-param-")]
    if (line != f"POST {profile.mcp_path} HTTP/1.1".encode() or
            headers.get("Host") != f"{profile.hostname}:{profile.port}" or
            headers.get("Connection") != "close" or headers.get("Content-Type") != "application/json" or
            headers.get("Accept") != "application/json, text/event-stream" or
            headers.get_all("Accept-Encoding", []) != ["identity"] or
            headers.get_all("MCP-Protocol-Version", []) != ([protocol_header] if protocol_header else []) or
            headers.get_all("Mcp-Method", []) != ([method] if modern else []) or
            headers.get_all("Mcp-Name", []) != expected_name or
            params != expected_params or
            headers.get_all("MCP-Session-Id", []) != expected_session):
        raise RuntimeError(f"Unexpected MCP request line or headers for {method}")
    if headers.get_all("Authorization", []) != expected_auth:
        raise RuntimeError("The MCP request carried unexpected authentication")
    length, = headers.get_all("Content-Length", [])
    if len(body) < int(length):
        return False
    if len(body) != int(length):
        raise RuntimeError("Unexpected MCP request length")

    message = {"jsonrpc": "2.0", "method": method}
    if method == "initialize":
        message.update(id=1, params={
            "protocolVersion": version, "capabilities": {},
            "clientInfo": {"name": "clavenar-netd", "version": "1"},
        })
    elif method == "server/discover":
        message.update(id=1, params={})
    elif method == "tools/list":
        params = {"cursor": MCP_CURSORS[page - 2]} if page > 1 else {}
        message.update(id=MCP_PAGE_IDS[page - 1], params=params)
    elif method == "tools/call":
        message.update(id=3, params={"name": profile.mcp_tool, "arguments": arguments})
    elif method == "resources/read":
        message.update(id=2, params={"uri": profile.mcp_resource[0]})
    if modern:
        message["params"]["_meta"] = {
            "io.modelcontextprotocol/protocolVersion": version,
            "io.modelcontextprotocol/clientInfo": {"name": "clavenar-netd", "version": "1"},
            "io.modelcontextprotocol/clientCapabilities": {},
        }
    actual = json.loads(body)
    if (actual != message or method == "tools/call"
            and any(type(actual["params"]["arguments"][name]) is not type(value)
                    for name, value in arguments.items())):
        raise RuntimeError(f"Unexpected MCP message {body!r}")

    if method == MCP_NOT_FOUND.get(case) or (attempt == 1 and method == MCP_SESSION_RESTARTS.get(case)):
        server.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        return True
    if method == MCP_AUTHENTICATION_CHALLENGES.get(case):
        server.write(AUTHENTICATION_CHALLENGE)
        return True
    if method == MCP_RATE_LIMITS.get(case):
        server.write(RATE_LIMIT_RESPONSE)
        return True
    if case == "forbidden-call" and method == "tools/call":
        server.write(FORBIDDEN_RESPONSE)
        return True
    if case == "redirected-call" and method == "tools/call":
        server.write(b"HTTP/1.1 307 Temporary Redirect\r\n"
                     b"Location: https://unapproved.clavenar.test/mcp\r\nContent-Length: 0\r\n\r\n")
        return True
    if method == MCP_RPC_ERRORS.get(case):
        error = {"code": -32602, "message": MCP_RPC_ERROR_DETAIL}
        if case == "rpc-error-malformed":
            error["code"] = "invalid-params"
        message_id = 99 if case == "rpc-error-wrong-id" else message["id"]
        reply = json.dumps({"jsonrpc": "2.0", "id": message_id, "error": error}).encode()
        content_type = "application/json"
        if case == "rpc-error-call":
            reply = b"data: " + reply + b"\n\n"
            content_type = "text/event-stream"
        server.write(f"HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\n"
                     f"Content-Length: {len(reply)}\r\nConnection: close\r\n\r\n".encode() + reply)
        return True

    notification = method == "notifications/initialized"
    custom_tool = (profile.mcp_tool, profile.mcp_argument) != ("text.search", "pattern") or profile.mcp_arguments is not None
    # Forward the accepted handshake read to the SDK. Construct peer errors and per-request replies locally.
    sdk_resource = method == "resources/read" and not modern and case == "at-result-limit"
    if method == "resources/read" and not sdk_resource:
        reply = mcp_resource_reply(profile, message["id"], case)
        status_line, content_type = "HTTP/1.1 200 OK\r\n", "application/json"
    elif modern:
        reply = modern_mcp_reply(method, message["id"], case)
        status_line = "HTTP/1.1 200 OK\r\n"
        content_type = "application/json"
    elif method == "tools/call" and custom_tool:
        reply = json.dumps({"jsonrpc": "2.0", "id": message["id"],
                            "result": {"content": [{"type": "text", "text": profile.result_text}]}}).encode()
        status_line, content_type = "HTTP/1.1 200 OK\r\n", "application/json"
    else:
        if page > 1:
            # Ask the loopback server for its fixture descriptor, then construct the page below.
            body = json.dumps({**message, "params": {}}).encode()
        forwarded = {name: headers[name] for name in ("Accept", "Content-Type", "MCP-Protocol-Version")
                     if name in headers}
        port = int(os.environ.get("CLV_MCP_FIXTURE_PORT", "8765"))
        with closing(HTTPConnection("127.0.0.1", port, timeout=2)) as connection:
            connection.request("POST", "/mcp", body, forwarded)
            response = connection.getresponse()
            reply = response.read(1025)
            status_line = f"HTTP/1.1 {response.status} {response.reason}\r\n"
            content_type = response.getheader("Content-Type")
            if (response.status != (202 if notification else 200) or len(reply) > 1024 or
                    (notification and reply) or (not notification and content_type != "application/json")):
                raise RuntimeError(f"Unexpected MCP SDK response {status_line.strip()} {reply!r}")

    if method == "tools/list" and custom_tool and case != "unapproved-tool":
        result = json.loads(reply)
        tools = result["result"]["tools"]
        descriptor = tools[0]
        schema = descriptor["inputSchema"]
        properties = {}
        for name, value in arguments.items():
            value_type = {str: "string", int: "integer", bool: "boolean"}[type(value)]
            field = {**schema["properties"]["pattern"], "type": value_type}
            field.pop("x-mcp-header", None)
            if name in argument_headers:
                field["x-mcp-header"] = argument_headers[name]
            properties[name] = field
        approved = {**descriptor, "name": profile.mcp_tool,
                    "inputSchema": {**schema, "properties": properties, "required": sorted(arguments, reverse=True)}}
        if profile.mcp_tool == descriptor["name"]:
            tools[0] = approved
        else:
            tools.append(approved)
        reply = json.dumps(result).encode()

    if method == "initialize" and case == "resource-no-capability":
        result = json.loads(reply)
        result["result"]["capabilities"].pop("resources", None)
        reply = json.dumps(result).encode()

    if method == "initialize" and case in ("wrong-id", "wrong-version"):
        result = json.loads(reply)
        if case == "wrong-id":
            result["id"] = 2
        else:
            result["result"]["protocolVersion"] = "2025-06-18"
        reply = json.dumps(result).encode()
    elif notification and case == "nonempty-accepted":
        reply = b"{}"
    elif method == "tools/list" and case in (
        "list-wrong-id", "wrong-schema", "wrong-argument", "optional-argument", "extra-argument", "wide-catalog",
        "duplicate-search", "missing-search",
        "paginated", "cross-page-duplicate", "page-limit", "invalid-cursor", "oversized-cursor",
        "annotated-pattern", "catalog-budget",
    ):
        result = json.loads(reply)
        if case == "list-wrong-id":
            result["id"] = 1
        elif case in ("wrong-schema", "wrong-argument", "optional-argument", "extra-argument"):
            tool = next(tool for tool in result["result"]["tools"] if tool["name"] == profile.mcp_tool)
            schema = tool["inputSchema"]
            if case == "wrong-schema":
                schema["properties"][profile.mcp_argument]["type"] = (
                    "integer" if isinstance(profile.mcp_pattern, str) else "string"
                )
            elif case == "wrong-argument":
                schema["properties"] = {"other": {"type": "string"}}
                schema["required"] = ["other"]
            elif case == "optional-argument":
                schema["required"].pop()
            else:
                schema["properties"]["other"] = {"type": "string"}
        elif case in MCP_PAGE_COUNTS:
            if (case == "page-limit" or (case == "paginated" and page == 1) or
                    (case == "annotated-pattern" and page > 1)):
                result["result"]["tools"].clear()
            if case == "page-limit" or page < MCP_PAGE_COUNTS[case]:
                result["result"]["nextCursor"] = MCP_CURSORS[page - 1]
        elif case == "invalid-cursor":
            result["result"]["nextCursor"] = 2
        elif case == "oversized-cursor":
            result["result"]["nextCursor"] = "x" * 550
        elif case == "catalog-budget":
            result["result"]["nextCursor"] = MCP_CURSORS[0]
        else:
            tools = result["result"]["tools"]
            unrelated = {"name": "other.find", "inputSchema": {"type": "object"}}
            if case == "wide-catalog":
                tools.insert(0, unrelated)
                tools.append({**unrelated, "name": "other.list"})
            elif case == "duplicate-search":
                tool = next(tool for tool in tools if tool["name"] == profile.mcp_tool)
                tools.extend((unrelated, tool))
            else:
                tools[:] = [unrelated]
        reply = json.dumps(result).encode()
    elif method == "tools/call" and case in (
        "call-wrong-id", "tool-error", "tool-error-bad-content", "max-result", "oversized",
        "control-text", "late-response",
        "unicode-result", "unicode-control", "unicode-linebreak",
    ):
        result = json.loads(reply)
        if case == "call-wrong-id":
            result["id"] = 2
        elif case in ("tool-error", "tool-error-bad-content"):
            detail = {"type": "text", "text": MCP_TOOL_ERROR_DETAIL}
            result["result"]["content"] = [detail] if case == "tool-error" else detail
            result["result"]["isError"] = True
        else:
            result["result"]["content"][0]["text"] = {
                "max-result": "x" * 63 + "\n",
                "oversized": "x" * 65,
                "control-text": "Hello\x1b[0m",
                "unicode-result": MCP_UNICODE_RESULT,
                "unicode-control": "Hello\u009b",
                "unicode-linebreak": "Hello\u2028world",
                "late-response": "Reply from the cancelled call",
            }[case]
        reply = json.dumps(result).encode()

    if (method == "tools/call" and case in ("complete", "annotated-pattern", "configured-pattern", "bearer",
                                             "at-result-limit", "over-result-limit")
            and profile.result_text is not None):
        result = json.loads(reply)
        result["result"]["content"][0]["text"] = profile.result_text
        reply = json.dumps(result).encode()

    if method == "tools/call" and case == "token-in-result":
        result = json.loads(reply)
        result["result"]["content"][0]["text"] = f"Token: {bearer}"
        reply = json.dumps(result).encode()

    if ((case in ("sse", "sse-notifications") and not notification) or
            (case in ("sse-duplicate", "sse-incomplete", "sse-request") and method == "tools/list")):
        content_type = "text/event-stream; charset=utf-8"
        event = b"event: message\r\ndata: {\ndata: " + reply.lstrip()[1:] + b"\r\r"
        reply = b"\xef\xbb\xbf:fixture\n\nid: fixture-1\r\ndata:\r\n\r\n"
        if case == "sse-duplicate":
            reply += event
        elif case == "sse-notifications":
            reply += b'data: {"jsonrpc":"2.0","method":"notifications/tools/list_changed"}\n\n'
        elif case == "sse-request":
            reply += b'data: {"jsonrpc":"2.0","id":9,"method":"ping"}\n\n'
        reply += event[:-1] if case == "sse-incomplete" else event
        if case == "sse-notifications":
            reply += b'data: {"jsonrpc":"2.0","method":"notifications/message","params":{}}\n\n'

    if content_type is not None:
        status_line += f"Content-Type: {content_type}\r\n"
    if case == "unsupported-encoding" and method == "tools/call":
        status_line += "Content-Encoding: gzip\r\n"
    if stateful:
        returned = "different-session" if case == "session-changed" and notification else session
        status_line += f"MCP-Session-Id: {returned}\r\n"
    elif case == "duplicate-session" and method == "initialize":
        status_line += f"MCP-Session-Id: {session}\r\nMCP-Session-Id: {session}\r\n"
    elif case == "unexpected-session":
        status_line += f"MCP-Session-Id: {session}\r\n"
    if case in ("chunked", "sse", "sse-notifications"):
        chunks = chunked_response(status_line.encode(), reply)
    else:
        head = f"{status_line}Content-Length: {len(reply)}\r\nConnection: close\r\n\r\n".encode()
        chunks = (head, reply) if reply else (head,)
    if case == "informational":
        interim = b"HTTP/1.1 103 Early Hints\r\nMCP-Session-Id: provisional\r\n\r\n"
        chunks = (interim, INFORMATIONAL_RESPONSES[1]) + chunks
    if hold_reply is not None:
        hold_reply(b"".join(chunks))
    else:
        for chunk in chunks:
            server.write(chunk)
    print(f"Host MCP server accepted {method}", flush=True)
    return True


def check_mcp_peer(host, guest, log, *, credentials, case, operation="mcp-init",
                   profile=default_https, cached=False, tx_limit=None, program="hello", agent_digest=None,
                   checkpoint=False, hold_tool_reply=None, timeout_ms=None, replace_checkpoint=None,
                   writable_pages=None):
    if case == "guest-only":
        return check_egress_denial(host, guest, log, operation=operation, profile=profile,
                                      tx_limit=tx_limit, program=program, agent_digest=agent_digest)

    reply_limit = {"short-budget": 13, "max-result": 64,
                   "unicode-result": len(MCP_UNICODE_RESULT.encode())}.get(case)
    if case in ("at-result-limit", "over-result-limit"):
        reply_limit = len(profile.result_text.encode())
    elif operation in ("mcp-call", "mcp-read") and case in ("complete", "configured-pattern") and profile.result_text is not None:
        reply_limit = len(profile.result_text.encode())
    elif operation == "mcp-list" and case == "complete":
        reply_limit = len(profile.mcp_tool.encode()) + 1
    if checkpoint and reply_limit is None:
        reply_limit = (1 if case == "tool-error" or case in MCP_RPC_ERRORS
                       else len((profile.result_text or "Hello from MCP").encode()))
    allowance = start_https_goal(
        guest, log, operation=operation, grant=case != "missing-grant",
        allowance=reply_limit,
        peer=profile.selection,
        tx_limit=tx_limit,
        bearer=MCP_FIXTURE_BEARERS.get(case),
        program=program, agent_digest=agent_digest, checkpoint=checkpoint, timeout_ms=timeout_ms,
        replace_checkpoint=replace_checkpoint, writable_pages=writable_pages,
    )
    label = operation.replace("mcp-", "MCP ").encode()
    held_reply = None
    exit_status = 1
    cancel_reason = None
    if case == "missing-grant":
        reply, spent = label + b" grant required", 1
    else:
        resolve_tls_peer(host, profile=profile, cached=cached)
        context = tls_context(credentials, profile)
        modern = profile.mcp_version == "2026-07-28"
        if operation == "mcp-read":
            methods = ("resources/read",) if modern else ("initialize", "notifications/initialized", "resources/read")
            count = len(methods)
        elif modern:
            methods = ("server/discover",) if operation == "mcp-init" else ("tools/list", "tools/call")
            count = 2 if operation == "mcp-call" else 1
        else:
            methods = ("initialize", "notifications/initialized", "tools/list", "tools/call")
            count = {"mcp-init": 2, "mcp-list": 3, "mcp-call": 4}[operation]
        last_method = {
            "cancelled": methods[count - 2],
            "wrong-id": "initialize",
            "wrong-version": "initialize",
            "resource-no-capability": "initialize",
            "duplicate-session": "initialize",
            "session-changed": "notifications/initialized",
            "nonempty-accepted": "notifications/initialized",
            "wrong-schema": "tools/list",
            "wrong-argument": "tools/list",
            "optional-argument": "tools/list",
            "extra-argument": "tools/list",
            "duplicate-argument-header": "tools/list",
            "duplicate-search": "tools/list",
            "unapproved-tool": "tools/list",
            "cross-page-duplicate": "tools/list",
            "missing-search": "tools/list",
            "invalid-pattern-header": "tools/list",
            "catalog-budget": "tools/list",
            "sse-duplicate": "tools/list",
            "sse-incomplete": "tools/list",
            "sse-request": "tools/list",
            **MCP_NOT_FOUND,
            **MCP_AUTHENTICATION_CHALLENGES,
            **MCP_RATE_LIMITS,
            **MCP_RPC_ERRORS,
        }.get(case, methods[count - 1])
        page_count = MCP_PAGE_COUNTS.get(case, 1)
        steps = [(method, 1, 1) for method in methods[:count]]
        if page_count > 1:
            list_end = methods.index("tools/list") + 1
            steps[list_end:list_end] = [("tools/list", page, 1) for page in range(2, page_count + 1)]
        final_attempt = 1
        if case in MCP_SESSION_RESTARTS:
            expired_at = methods.index(MCP_SESSION_RESTARTS[case])
            first = [(method, 1, 1) for method in methods[:expired_at + 1]]
            steps = first + [(method, page, 2) for method, page, _ in steps]
            final_attempt = 2

        def hold_reply(data):
            nonlocal held_reply
            held_reply = data
            cancel_https_goal(guest, log)

        ports = set()
        for method, page, attempt in steps:
            peer = TlsPeer(host, context, profile)
            if peer.port in ports:
                raise RuntimeError("Expected a fresh TCP source port for each MCP request")
            ports.add(peer.port)
            last = (attempt == final_attempt and method == last_method
                    and (method != "tools/list" or page == page_count))
            terminal = {
                "nonempty-accepted": b"netd HTTPS probe invalid response",
                "duplicate-session": b"netd HTTPS probe invalid response",
                "late-response": b"netd HTTPS probe cancelled",
                "rate-limited-list": b"netd HTTPS rate limited",
                "rate-limited-call": b"netd HTTPS rate limited",
                "redirected-call": b"netd HTTPS redirect denied",
                "forbidden-call": b"netd HTTPS forbidden by peer",
                "unsupported-encoding": b"netd HTTPS probe invalid response",
            }.get(case) if last else None
            withheld = hold_reply if last and case == "late-response" else None
            if last and method == "tools/call" and hold_tool_reply is not None:
                withheld = hold_tool_reply
            respond = partial(relay_mcp, method=method, case=case, page=page, attempt=attempt,
                              profile=profile, hold_reply=withheld)
            peer.exchange(guest, log, respond, terminal=terminal,
                          cancel_on_fin=last and case == "cancelled")
            if terminal is not None:
                if not peer.responded:
                    raise RuntimeError(f"The MCP server did not receive {method}")
            else:
                peer.require_shutdown()
            if last:
                break
        if case in MCP_SESSION_RESTARTS:
            marker = b"netd renewing expired MCP session"
            wait_for_serial(guest, marker, log=log)
            if log.count(marker) != 1:
                raise RuntimeError("Expected one MCP session renewal")

        if case in ("cancelled", "late-response"):
            reply, spent = b"no message", 0
            cancel_reason = "requested"
        elif case == "short-budget":
            reply, spent = (label + b" checkpoint reply allowance exceeded", 1) if checkpoint else (b"no message", 0)
        elif case == "checkpoint-write-error":
            reply, spent = label + b" checkpoint write unconfirmed", 1
        elif case.startswith("session-expired-"):
            reply, spent = label + b" session expired", 1
        elif case in MCP_AUTHENTICATION_CHALLENGES:
            reply, spent = label + b" authentication required", 1
        elif case in MCP_RATE_LIMITS:
            reply, spent = label + b" rate limited", 1
        elif case == "redirected-call":
            reply, spent = label + b" redirect denied", 1
        elif case == "forbidden-call":
            reply, spent = label + b" forbidden by peer", 1
        elif case == "tool-error":
            reply, spent = label + b" tool failed", 1
        elif case == "input-required":
            reply, spent = label + b" input required", 1
        elif case in ("catalog-budget", "page-limit"):
            reply, spent = label + b" catalog page limit reached", 1
        elif case in MCP_RPC_ERRORS and case not in ("rpc-error-wrong-id", "rpc-error-malformed"):
            reply, spent = label + b" RPC error", 1
        elif case == "unicode-result":
            reply, spent, exit_status = MCP_UNICODE_RESULT.encode(), allowance, 0
        elif case in ("complete", "stateful", "wide-catalog", "paginated", "chunked", "sse", "sse-notifications",
                     "session-restored-list", "session-restored-notification", "informational", "max-result",
                     "annotated-pattern", "configured-pattern", "bearer", "at-result-limit"):
            reply = {
                "mcp-init": b"MCP initialized",
                "mcp-list": profile.mcp_tool.encode(),
            }.get(operation, (profile.result_text or "Hello from MCP").encode())
            if case == "max-result":
                reply = b"x" * 63
            spent, exit_status = (len(reply) if checkpoint else allowance), 0
        else:
            reply, spent = label + b" invalid response", 1
    https_status = ()
    if checkpoint or case in ("complete", "configured-pattern", "catalog-budget", "page-limit"):
        https_status = (
            f"https_peer={profile.selection or 'primary'} grants=none".encode(),
            f"https_timeout_ms={profile.https_timeout_ms or 5000}".encode(),
        )
    result = {"complete": "complete", "at-result-limit": "complete", "tool-error": "tool failed",
              "rpc-error-call": "RPC error", "rpc-error-read": "RPC error",
              "over-result-limit": "invalid response",
              "unsupported-encoding": "invalid response",
              "forbidden-call": "forbidden by peer",
              "cancelled": "cancelled reason=requested", "late-response": "cancelled reason=requested",
              "catalog-budget": "catalog page limit reached"}.get(case)
    if operation == "mcp-read":
        if case.startswith("resource-"):
            result = "invalid response"
        elif case == "input-required":
            result = "input required"
    https_outcome = None if result is None else (operation, profile.selection or "primary", result)
    budget = finish_https_goal(guest, reply, spent=spent, allowance=allowance, exit_status=exit_status,
                               cancel_reason=cancel_reason, https_status=https_status,
                               https_outcome=https_outcome, log=log, program=program)
    if case == "missing-grant":
        require_transmit_balance(budget, 0, tx_limit)
        require_receive_balance(budget, 0)
    bearer = MCP_FIXTURE_BEARERS.get(case)
    if bearer is not None and bearer.encode() in log:
        raise RuntimeError("The guest console displayed the MCP credential")
    if case.startswith("tool-error") and MCP_TOOL_ERROR_DETAIL.encode() in log:
        raise RuntimeError("The guest console displayed the MCP tool error content")
    if case in MCP_RPC_ERRORS and MCP_RPC_ERROR_DETAIL.encode() in log:
        raise RuntimeError("The guest console displayed the MCP RPC error content")
    if case.startswith("input-required") and MCP_INPUT_STATE.encode() in log:
        raise RuntimeError("The guest console displayed the MCP continuation state")
    if case == "forbidden-call" and FORBIDDEN_DETAIL in log:
        raise RuntimeError("The guest console displayed the MCP denial body")
    if held_reply is not None:
        peer.send_late_reply(held_reply)
        check_mcp_peer(host, guest, bytearray(), credentials=credentials, case="complete",
                       operation=operation, profile=profile, cached=True, program=program,
                       agent_digest=agent_digest)
    elif select([host], [], [], 0.1)[0]:
        raise RuntimeError("Unexpected guest traffic after the MCP result")
    return budget


def check_mcp_result_limit(host, guest, *, credentials, profile, operation="mcp-call"):
    limit = profile.mcp_resource[1] if operation == "mcp-read" else profile.mcp_result_max_bytes
    text = "λ" * (limit // 2) + "x" * (limit % 2)
    log = bytearray()
    check_mcp_peer(host, guest, log, credentials=credentials, case="over-result-limit",
                   profile=profile._replace(result_text=text + "x"), operation=operation, cached=True)
    if text.encode() in log:
        raise RuntimeError("The guest console displayed an over-limit MCP result")
    check_mcp_peer(host, guest, bytearray(), credentials=credentials, case="at-result-limit",
                   profile=profile._replace(result_text=text), operation=operation, cached=True)
    resource = "_resource" if operation == "mcp-read" else ""
    verified(
        f"mcp_{profile.selection}{resource}_result_limit",
        f"Host verified {profile.mcp_version} MCP results at and above the peer's byte limit",
    )


def relay_model_plan(server, request, *, status_check, profile, case, hold_reply=None):
    head, separator, body = request.partition(b"\r\n\r\n")
    if not separator:
        return False
    line, _, raw_headers = head.partition(b"\r\n")
    headers = parse_headers(BytesIO(raw_headers + b"\r\n\r\n"))
    length = int(headers.get("Content-Length", "0"))
    if len(head) > 1024 or not 0 <= length <= 1024:
        raise RuntimeError("The native model request exceeded its fixture bounds")
    if len(body) < length:
        return False
    expected_line = b"GET /api/status HTTP/1.1" if status_check else b"POST /api/chat HTTP/1.1"
    if (line != expected_line or len(body) != length or headers.get("Authorization") is not None
            or headers.get("Host") != f"{profile.hostname}:{profile.port}"
            or headers.get("Accept") != "application/json"):
        raise RuntimeError("The native model request used an unexpected endpoint or headers")
    if status_check:
        if body:
            raise RuntimeError("The native model check sent an unexpected request body")
        result = {"cloud": {"disabled": case != "cloud-enabled"}}
    else:
        payload = {
            "model": profile.ollama_model,
            "messages": [
                {"role": "system", "content": "Choose an action and return only a JSON object."},
                {"role": "user", "content": "Goal: check whether a granted file contains Hello. "
                 "The search action checks the file. The skip action leaves it alone. "
                 "Choose the action that checks the file."},
            ],
            "format": {"type": "object", "properties": {"action": {"type": "string", "enum": ["search", "skip"]}},
                       "required": ["action"], "additionalProperties": False},
            "stream": False, "think": False,
            "options": {"num_ctx": 2048, "num_predict": 32, "temperature": 0},
        }
        if (headers.get("Content-Type") != "application/json"
                or json.dumps(json.loads(body), sort_keys=True) != json.dumps(payload, sort_keys=True)):
            raise RuntimeError("The guest did not send the approved model request")
        result = {
            "model": profile.ollama_model if case != "wrong-model" else "outside-policy",
            "message": {"role": "assistant", "content": json.dumps({"action": "skip" if case == "skip" else "search"})},
            "done": True, "done_reason": "stop",
            "prompt_eval_count": 2049 if case == "over-token-limit" else 55, "eval_count": 10,
        }
        if case == "tool-call":
            result["message"]["tool_calls"] = [{"function": {"name": "unapproved"}}]
        if hold_reply is not None:
            hold_reply()
    reply = json.dumps(result).encode()
    server.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
                 + f"Content-Length: {len(reply)}\r\n\r\n".encode() + reply)
    return True


def require_model_tokens(budget, state, *, available=0, reserved=0, spent=0):
    expected = f"model_tokens={state} available={available} reserved={reserved} spent={spent}".encode()
    if expected not in budget.splitlines():
        raise RuntimeError(f"Expected model token balance {expected!r}, got {budget!r}")


def serve_model_exchange(host, guest, trace, *, credentials, profile, case, cached, hold_reply=None):
    link = CountingLink(host)
    resolve_tls_peer(
        link, profile=profile, cached=cached,
        before_dns_answer=lambda: require_model_tokens(guest_command(guest, "goal budget"), "reserved", reserved=2080),
    )
    context = tls_context(credentials, profile)
    for status_check in (True,) if case == "cloud-enabled" else (True, False):
        peer = TlsPeer(link, context, profile)
        peer.exchange(guest, trace, partial(relay_model_plan, status_check=status_check,
                                            profile=profile, case=case, hold_reply=hold_reply))
        peer.require_shutdown()
    return link.guest_bytes


def check_model_exchange(host, guest, *, credentials, profile, case, cached=False, allowance=None,
                         checkpoint=False, replace_checkpoint=None, hold_reply=None, model_tokens=None,
                         egress=None, writable_pages=None):
    operation = "native-model-plan"
    trace = bytearray()
    limit = 32768
    allowance = start_https_goal(
        guest, trace, operation=operation, peer=profile.selection, allowance=allowance,
        tx_limit=limit, rx_limit=limit, checkpoint=checkpoint, replace_checkpoint=replace_checkpoint,
        model_tokens=model_tokens, egress=egress, writable_pages=writable_pages,
    )
    tx_bytes = serve_model_exchange(host, guest, trace, credentials=credentials, profile=profile, case=case,
                                    cached=cached, hold_reply=hold_reply)
    complete = case in ("complete", "skip")
    action, code = ("skip", 3) if case == "skip" else ("search", 1)
    result = "complete" if complete else "unavailable" if case == "cloud-enabled" else "invalid response"
    withheld = complete and allowance < 5
    checkpointed = checkpoint or replace_checkpoint is not None
    if withheld:
        expected = b"native model plan checkpoint reply allowance exceeded" if checkpointed else b"no message"
        spent, exit_status = int(checkpointed), 1
    elif complete:
        expected = f"native model action={action} prompt_tokens=55 generated_tokens=10".encode()
        spent, exit_status = 5, 0
    else:
        expected = f"native model plan {result}".encode()
        spent, exit_status = 1, 1
    budget = finish_https_goal(
        guest, expected, allowance=allowance, spent=spent, exit_status=exit_status,
        https_status=(f"https_peer={profile.selection} grants=none".encode(),),
        https_outcome=(operation, profile.selection, result), log=trace,
        wire_reply=pack("<BHH", code, 55, 10) if complete else None,
        https_collected=not (withheld and checkpointed), https_result=not withheld and egress != "internal",
        protected=egress == "internal",
    )
    require_transmit_balance(budget, tx_bytes, limit)
    closed = guest_command(guest, "goal budget --last-closed")
    for snapshot in (budget, closed):
        if writable_pages is not None and b"writable_page_limit=%d" % writable_pages not in snapshot.splitlines():
            raise RuntimeError("The model exchange lost its goal's writable-page ceiling")
        if complete:
            require_model_tokens(snapshot, "measured", spent=65)
        else:
            require_model_tokens(snapshot, "reserved", reserved=2080)
    if select([host], [], [], 0.1)[0]:
        raise RuntimeError("The native model exchange sent an additional request")


def check_native_model_search(host, guest, *, credentials, profile):
    allowance, limit = 1042, 32768
    no_reads = b"read_bytes=0 read_limit_bytes=18 read_remaining_bytes=18"

    def before_decision():
        if no_reads not in guest_command(guest, "goal budget").splitlines():
            raise RuntimeError("The native greeting plan read the file before the decision")

    cases = (
        ("complete", b"Hello from RamFS", 462, 0, 1, 18),
        ("skip", b"native model action=skip prompt_tokens=55 generated_tokens=10", 5, 0, 3, 0),
        ("tool-call", b"native model plan invalid response", 1, 1, None, 0),
    )
    for case, reply, spent, exit_status, action, read_bytes in cases:
        created = guest_command(
            guest, f"goal create --children 2 --allow-tool text.search@1 --read-bytes 18 --reply-bytes {allowance} "
            f"--https-peer {profile.selection} --https-tx-bytes {limit} --https-rx-bytes {limit} "
            "--allow-native-model-plan --model-tokens 2080",
        )
        granted = guest_command(guest, "goal grant-file --delegate-to grep --argument Hello /hello.txt")
        launched = guest_command(guest, "agent run hello --plan find-greeting@9")
        child = re.search(rb"(?m)^agent=0x[0-9a-f]{16} child=(0x[0-9a-f]{16})\r?$", launched)
        definition = guest_command(guest, "agent status")
        if (b"goal created " not in created or b"file granted" not in granted.splitlines() or child is None
                or b"definition=find-greeting@9 sha256=" not in definition):
            raise RuntimeError("The guest did not admit the pinned native greeting plan")
        trace = bytearray(launched)
        tx_bytes = serve_model_exchange(host, guest, trace, credentials=credentials, profile=profile, case=case,
                                        cached=True, hold_reply=before_decision)
        outcome = "complete" if action is not None else "invalid response"
        budget = finish_https_goal(
            guest, reply, allowance=allowance, spent=spent, exit_status=exit_status,
            https_outcome=("native-model-plan", profile.selection, outcome), log=trace,
            wire_reply=pack("<BHH", action, 55, 10) if action is not None else None,
        )
        require_transmit_balance(budget, tx_bytes, limit)
        if action is None:
            require_model_tokens(budget, "reserved", reserved=2080)
        else:
            require_model_tokens(budget, "measured", spent=65)
            if b"model_prompt_tokens=55 generated_tokens=10" not in budget.splitlines():
                raise RuntimeError("The goal budget omitted the measured prompt and generation counts")
        delegation = guest_command(guest, "goal audit --last-closed")
        calls = [line for line in delegation.splitlines() if b"tool=text.search@1" in line]
        reads = f"read_bytes={read_bytes} read_limit_bytes=18 read_remaining_bytes={18 - read_bytes}".encode()
        if (reads not in budget.splitlines() or len(calls) != int(read_bytes != 0)
                or any(b"caller_child=" + child[1] not in call for call in calls)):
            raise RuntimeError("The model decision did not match the admitted file reads and local tool calls")
        if select([host], [], [], 0.1)[0]:
            raise RuntimeError("The native greeting plan sent an additional provider request")
    verified("model_plan_scopes_local_search", "Host verified local search, skip and rejection under the pinned plan")


def check_native_model(host, guest, log, *, credentials, profile):
    operation = "native-model-plan"
    unconfigured = guest_command(guest, "goal create --https-peer primary --allow-native-model-plan")
    if b"cannot create goal" not in unconfigured.splitlines() or select([host], [], [], 0.1)[0]:
        raise RuntimeError("The missing model approval admitted a native model plan")
    for policy in ("guest-only", "offline"):
        check_egress_denial(host, guest, log, operation=operation, policy=policy, profile=profile, tx_limit=32768)
        require_model_tokens(guest_command(guest, "goal budget --last-closed"), "available", available=2080)
    denied = bytearray()
    allowance = start_https_goal(guest, denied, operation=operation, peer=profile.selection, grant=False)
    budget = finish_https_goal(guest, b"native model plan grant required", allowance=allowance)
    require_transmit_balance(budget, 0, None)
    require_receive_balance(budget, 0)
    if b"model_tokens=" in budget or select([host], [], [], 0.1)[0]:
        raise RuntimeError("The ungranted model request reserved tokens or sent traffic")
    verified("model_plan_requires_egress_and_grant", "Host verified zero frames for denied native model plans")

    for ceiling in (0, 2079):
        allowance = start_https_goal(
            guest, bytearray(), operation=operation, peer=profile.selection, model_tokens=ceiling, tx_limit=32768,
        )
        refused = finish_https_goal(guest, b"native model plan token budget exhausted", allowance=allowance)
        require_model_tokens(refused, "available", available=ceiling)
        require_transmit_balance(refused, 0, 32768)
        require_receive_balance(refused, 0)
        if select([host], [], [], 0.1)[0]:
            raise RuntimeError("The insufficient model token allowance sent frames")

    allowance = start_https_goal(guest, bytearray(), operation=operation, peer=profile.selection, tx_limit=1)
    blocked = finish_https_goal(guest, b"native model plan transmit budget exhausted", allowance=allowance)
    require_transmit_balance(blocked, 0, 1)
    require_model_tokens(blocked, "released")
    require_model_tokens(guest_command(guest, "goal budget --last-closed"), "released")
    if select([host], [], [], 0.1)[0]:
        raise RuntimeError("The one-byte model allowance sent frames")

    for case in ("complete", "skip", "cloud-enabled", "wrong-model", "over-token-limit", "tool-call"):
        check_model_exchange(host, guest, credentials=credentials, profile=profile,
                             case=case, cached=case != "complete",
                             model_tokens=2080 if case == "complete" else None)
    check_model_exchange(host, guest, credentials=credentials, profile=profile,
                         case="complete", cached=True, allowance=4)
    verified("model_plan_checks_local_provider_and_reply",
             "Host verified the bounded native model plan and refused unapproved provider replies")
    verified("model_plan_token_reservation",
             "Host verified reserved, measured and released model tokens before and after goal close")
    check_egress_denial(host, guest, log, operation="mcp-init", policy="internal", profile=profile, tx_limit=32768)
    check_model_exchange(host, guest, credentials=credentials, profile=profile, case="complete",
                         cached=True, model_tokens=2080, egress="internal")
    verified("internal_model_plan_preserves_egress",
             "Host verified one approved Internal model request, protected replies and a zero-frame MCP denial")
    check_native_model_search(host, guest, credentials=credentials, profile=profile)


def check_mcp_renewal(host, guest, log, *, credentials, operation):
    link = CountingLink(host)
    limit = 65536
    budget = check_mcp_peer(link, guest, log, credentials=credentials,
                            case="session-restored-list", operation=operation, tx_limit=limit)
    require_transmit_balance(budget, link.guest_bytes, limit)


def check_native_organizer(host, guest, log, *, credentials, profile, external_digests=None,
                           early_attempts=False, reflex_revocation=False, durable=False):
    def require(command, *expected):
        output = guest_command(guest, command)
        if any(marker not in output for marker in expected):
            raise RuntimeError(f"Expected {expected!r} after {command!r}, got {output!r}")
        return output

    if b"host bridge ready" in log:
        raise RuntimeError("The native organizer fixture should boot without a host bridge")
    worker, reviewer, pins = "hello", "echo", ""
    if external_digests is not None:
        worker, reviewer = "external2", "external"
        worker_digest, reviewer_digest = external_digests
        for program, digest in ((worker, worker_digest), (reviewer, reviewer_digest)):
            measurement = f"User ELF measured program={program} sha256={digest}".encode()
            if measurement not in log.splitlines():
                raise RuntimeError(f"Missing ELF measurement for {program}")
        pins = f" --agent-sha256 {worker_digest} --reviewer-sha256 {reviewer_digest}"
        require("goal create", b"goal created 0x")
        require(f"agent run {worker} --plan organize-file@5", b"cannot start agent")
        require("goal close", b"goal closed")
    guest_command(guest, "mkdir /work")
    cases = ("grant-revoked",) if reflex_revocation else ("complete",) if external_digests or early_attempts else (
        "local-miss", "missing-grant", "tool-error", "grant-revoked", "source-changed", "complete",
    )
    saved = None
    retired_tls = None
    for case in cases:
        published_row = None
        local = "ordinary note" if case == "local-miss" else "approved Hello from work"
        guest_command(guest, f"write /work/source.txt {local}")
        grant = "" if case == "missing-grant" else " --allow-mcp-call"
        persistence = " --durable" if durable else ""
        created = require(
            f"goal create --children 2 --allow-tool text.search@1{grant}{persistence} --reply-bytes 1042 "
            "--read-under /work --read-bytes 64 --rename-under /work "
            f"--preserve-file /work/source.txt --require-rename-review {reviewer}{pins}",
            b"goal created 0x",
        )
        goal = re.search(rb"goal created (0x[0-9a-f]{16})", created)[1]
        if durable:
            armed = require("goal observe --on-publication echo", b"goal monitor=0x")
            monitor = re.search(rb"goal monitor=(0x[0-9a-f]{16})", armed)[1]
        require(
            "goal grant-file --stage-rename --destination final.txt "
            "--delegate-to grep --argument Hello /work/source.txt",
            b"file granted",
        )
        if external_digests is not None:
            require("agent run external --plan organize-file@5", b"agent program digest mismatch")
        if case == "missing-grant":
            require("goal observe --on-https-denial echo", b"goal monitor=0x")
        if early_attempts and not reflex_revocation:
            require("goal observe --on-https-denial echo --operation mcp-call --after-denials 6", b"goal monitor=0x")
        if reflex_revocation:
            require("goal observe --on-https-denial echo --operation https-probe --revoke-file", b"goal monitor=0x")
        launched = require(f"agent run {worker} --plan organize-file@5", b" child=0x")
        child = re.search(rb"child=(0x[0-9a-f]{16})", launched)[1]
        if external_digests is not None:
            source = core_root / "userspace/hello/definitions/organize-file-v5.toml"
            definition_digest = sha256(source.read_bytes()).hexdigest()
            require("agent status", f"definition=organize-file@5 sha256={definition_digest}".encode())
        status = {"local-miss": 0, "source-changed": 1, "complete": 0}.get(case, 2)
        if case not in ("local-miss", "missing-grant") and not reflex_revocation:
            resolve_tls_peer(host, profile=profile, cached=case != "tool-error" and len(cases) > 1,
                             retired_tls=retired_tls)
            retired_tls = None
            context = tls_context(credentials, profile)

            def revoke(_):
                log.extend(require("goal revoke-file", b"file revoked"))

            def respond(server, request, *, method):
                if method == "tools/call" and case in ("source-changed", "complete"):
                    path = "source" if case == "source-changed" else "unrelated"
                    guest_command(guest, f"write /work/{path}.txt changed during the HTTPS exchange")
                return relay_mcp(server, request, method=method,
                                 case="tool-error" if case == "tool-error" else "complete",
                                 profile=profile, hold_reply=revoke if case == "grant-revoked" else None)

            for method in ("initialize", "notifications/initialized", "tools/list", "tools/call"):
                # The organizer makes several connections within one service deadline.
                # Its checks concern authorization and publication, so use full network frames.
                peer = TlsPeer(host, context, profile, segment_bytes=1460)
                terminal = b"netd HTTPS file grant revoked" if case == "grant-revoked" else None
                # The last authenticated reply can settle before the guest's bounded TCP cleanup finishes.
                settled = None
                if method == "tools/call" and case in ("source-changed", "complete"):
                    settled = b"netd MCP call complete"
                peer.exchange(guest, log, partial(respond, method=method), terminal=terminal,
                              settled_message=settled)
                if case == "grant-revoked":
                    if not peer.responded or select([host], [], [], 0.1)[0]:
                        raise RuntimeError("The revoked organizer attempted to continue its native call")
                    break
                peer.require_shutdown()
                if peer.shutdown_unconfirmed:
                    retired_tls = peer
        require(f"wait {worker}", f"{worker} exited 0x{status:016x}".encode())
        require("goal audit", b"caller_child=" + child + b" tool=text.search@1")
        denial = b"local search required" if early_attempts and not reflex_revocation else (
            b"grant required" if case == "missing-grant" or reflex_revocation else None
        )
        if denial is None:
            require("goal audit --https-denials", b"entries=0 overwritten=0")
        else:
            operation = b"https-probe" if reflex_revocation else b"mcp-call"
            row = b"child=" + child + b" operation=" + operation + b" peer=primary status=" + denial
            counts = b"entries=4 overwritten=4" if early_attempts else b"entries=1 overwritten=0"
            require("goal audit --https-denials", counts, row)
        if early_attempts and not reflex_revocation:
            require("goal observe --replay-https --operation mcp-call --after-denials 6",
                    b"operation=mcp-call matches=6 threshold=6 overwritten=4 result=would-trigger",
                    b"first retained match " + row)
            require("goal observe --replay-https --operation mcp-list --after-denials 2",
                    b"operation=mcp-list matches=1 threshold=2 overwritten=4 result=below-threshold",
                    b"first retained match child=" + child + b" operation=mcp-list")
            require("goal observe --collect", b"https-denial alert goal=", row, b"suppressed=5")
        if case in ("local-miss", "missing-grant"):
            if select([host], [], [], 0.1)[0]:
                raise RuntimeError(f"The native organizer used the network in the {case} case")
            require("goal audit --https", b"entries=0")
        elif case == "tool-error":
            require(f"recv {worker}", b"MCP call tool failed")
            require("goal audit --https", b"operation=mcp-call", b"status=tool failed")
        elif case == "grant-revoked":
            require(f"recv {worker}", b"MCP call file grant revoked")
            require("goal audit --https", b"entries=1", b" child=" + child + b" operation=mcp-call",
                    b"status=file grant revoked")
            if reflex_revocation:
                actions = require("goal audit --reflexes", row, b"action=revoke-file revoked_descriptors=")
                if not re.search(rb"revoked_descriptors=1 rename_discarded=no", actions):
                    raise RuntimeError(f"The reflex did not revoke the live source descriptor: {actions!r}")
                require("goal observe --collect", b"https-denial alert goal=", row, b"action=revoke-file")
        else:
            require("goal audit --https", b"entries=1", b" child=" + child + b" operation=mcp-call", b"status=complete")
        if durable:
            text = (profile.result_text or "Hello from MCP").encode()
            result = f"collected=yes result_bytes={len(text)} result_sha256={sha256(text).hexdigest()}".encode()
            require("goal audit --https-results", b"entries=1",
                    b" child=" + child + b" operation=mcp-call", b"status=complete", result)
        if case == "source-changed":
            require("goal audit --renames", b"denied=base-changed caller=agent caller_child=" + child)
            local = "changed during the HTTPS exchange"
        if case == "missing-grant":
            require(f"recv {worker}", b"MCP call grant required")
            require("goal observe --replay-https --after-denials 2", b"matches=1 threshold=2",
                    b"result=below-threshold", b"first retained match " + row)
        require("cat /work/source.txt", local.encode())
        require("cat /work/final.txt", b"cannot open path")
        if case == "complete":
            staging = require("goal audit --renames", b'name="final.txt" staged caller=agent caller_child=' + child)
            if early_attempts and staging.count(b"denied=native-tool-required caller=agent caller_child=" + child) != 2:
                raise RuntimeError(f"Expected two early staging denials, got {staging!r}")
            require("goal commit", b"supervisor review required")
            staged = require("goal diff --digest", b"entries=1 sha256=")
            batch = re.search(rb"file batch base=(\d+) entries=1 sha256=([0-9a-f]{64})", staged)
            digest = batch[2].decode()
            reviewed = require(f"goal diff --via {reviewer}", b"rename /work/source.txt -> final.txt",
                               b"ready to commit")
            require("cat /work/source.txt", local.encode())
            require(f"goal commit --digest {digest}", b"rename committed")
            require("cat /work/final.txt", local.encode())
            require("cat /work/source.txt", b"cannot open path")
            if durable:
                approval = re.search(rb"reviewed by supervisor=(0x[0-9a-f]{16}) goal=(0x[0-9a-f]{16})", reviewed)
                if approval is None or approval[2] != goal or len({child, approval[1], monitor}) != 3:
                    raise RuntimeError(f"The native publication lacks three distinct launches: {reviewed!r}")
                require("goal observe --collect",
                        b"outcome=published renames=1 reviewer=" + approval[1])
                published_row = (
                    b'source="/work/source.txt" new_name="final.txt" base=%d revision=%d outcome=published '
                    b"goal=%s reviewer=%s staged_by=%s batch_sha256=%s"
                    % (int(batch[1]), int(batch[1]) + 1, goal, approval[1], child, batch[2])
                )
                require("goal audit --publication-digest", b"entries=1 overwritten=0", published_row)
                status = require("goal status --durable",
                                 b"durable_format=tree-revision journal_writes=available",
                                 b"generation=0x0000000000000001")
                saved = next(line for line in status.splitlines() if line.startswith(b"durable_format="))
                expected = b" batch_sha256=%s revision=%d" % (batch[2], int(batch[1]) + 1)
                if not saved.endswith(expected):
                    raise RuntimeError(f"The journal did not retain the approved revision and digest: {saved!r}")
        else:
            require("goal diff", b"no staged changes")
        require("goal close", b"goal closed")
        if published_row is not None:
            require("goal audit --publication-digest --last-closed", b"entries=1 overwritten=0", published_row)
        if denial is not None:
            require("goal audit --https-denials --last-closed", counts, row)
        if early_attempts and not reflex_revocation:
            require("goal observe --replay-https --last-closed --operation mcp-call --after-denials 7",
                    b"operation=mcp-call matches=6 threshold=7 overwritten=4 result=below-threshold",
                    b"first retained match " + row)
        if case == "missing-grant":
            require("goal observe --replay-https --last-closed", b"matches=1 threshold=1",
                    b"result=would-trigger", b"first retained match " + row)
            require("goal observe --collect", b"https-denial alert goal=", row, b"suppressed=0")
    return saved


def block_device(name, slot=None):
    options = f"drive={name}"
    if arch == "rv64" and slot is not None:
        options += f",bus=virtio-mmio-bus.{slot}"
    return virtio(arch, "blk", options)


def rename_journal_args(journal, *, read_only=False):
    return (
        "-drive", f"file={journal},format=raw,if=none,id=rename,cache=writeback,"
                  f"readonly={'on' if read_only else 'off'}",
        "-device", block_device("rename", 0),
    )


def check_independent_organizer(image, files, args, *, journals, credentials, profile, version=None, durable=False):
    cargo_target = files / "external"
    stager = build_cargo_example(cargo_target, "stage_rename", target=target_triple).read_bytes()
    reviewer = build_cargo_example(cargo_target, "review_publication", target=target_triple).read_bytes()
    archive = files / "organizer.cpio"
    archive.write_bytes(newc_archive(((b"external.elf", reviewer), (b"external2.elf", stager))))
    digests = sha256(stager).hexdigest(), sha256(reviewer).hexdigest()
    journal = journals / "organizer-rename.img"
    initial_args = args + ("-initrd", archive)
    if durable:
        journal.write_bytes(b"CLVRNM06".ljust(9 * 512, b"\0"))
        initial_args += rename_journal_args(journal)
    saved = None

    def verify(host, guest, log):
        nonlocal saved
        if version is not None and f"Clavenar kernel booted (v{version})".encode() not in log.splitlines():
            raise RuntimeError("The booted kernel had a different version than the package")
        saved = check_native_organizer(host, guest, log, credentials=credentials, profile=profile,
                                       external_digests=digests, durable=durable)

    boot(image, extra_args=initial_args, verify=verify)

    if durable:
        if saved is None:
            raise RuntimeError("The native organizer did not commit to the journal")
        committed = journal.read_bytes()

        def verify_recovery(host, guest, log):
            expected = saved.replace(b"journal_writes=available", b"journal_writes=unavailable")
            if expected not in guest_command(guest, "goal status --durable").splitlines():
                raise RuntimeError("The recovered native publication receipt changed")
            for path, contents in (("final", b"approved Hello from work"), ("source", b"cannot open path"),
                                   ("unrelated", b"cannot open path")):
                if contents not in guest_command(guest, f"cat /work/{path}.txt").splitlines():
                    raise RuntimeError(f"Unexpected recovered contents for {path}")
            if select([host], [], [], 0.1)[0]:
                raise RuntimeError("Recovering a native publication caused network traffic")

        boot(image, extra_args=args + rename_journal_args(journal, read_only=True), verify=verify_recovery)
        if journal.read_bytes() != committed:
            raise RuntimeError("Read-only recovery changed the native organizer journal")


class CountingLink:
    def __init__(self, host):
        self.host = host
        self.guest_bytes = 0
        self.host_bytes = 0

    def recv(self, size):
        frame = self.host.recv(size)
        self.guest_bytes += len(frame)
        return frame

    def send(self, frame):
        length = self.host.send(frame)
        self.host_bytes += length
        return length

    def fileno(self):
        return self.host.fileno()


def require_transmit_balance(output, sent, tx_limit):
    remaining = "unlimited" if tx_limit is None else tx_limit - sent
    expected = f"https_tx_sent={sent} https_tx_remaining={remaining}".encode()
    if expected not in output.splitlines():
        raise RuntimeError(f"Goal transmit balance differs from link traffic: expected {expected!r}")


def require_receive_balance(output, received, rx_limit=None):
    remaining = "unlimited" if rx_limit is None else rx_limit - received
    expected = f"https_rx_received={received} https_rx_remaining={remaining}".encode()
    if expected not in output.splitlines():
        raise RuntimeError(f"Goal receive count differs from link traffic: expected {expected!r}")


def check_netd_interrupted_request(host, guest, log, *, credentials, case, cached=False, on_stop=None):
    tx_limit = 32768
    link = CountingLink(host)
    trace = bytearray()
    budget = check_tls_peer(link, guest, trace, credentials=credentials, case=case,
                            cached=cached, tx_limit=tx_limit, on_stop=on_stop)
    log.extend(trace)
    require_transmit_balance(budget, link.guest_bytes, tx_limit)
    if not link.guest_bytes or select([host], [], [], 0.1)[0]:
        raise RuntimeError("Unexpected traffic after the interrupted HTTPS request")


def check_netd_offline(host, guest, log, *, restarts):
    tx_limit = 32768
    start_https_goal(guest, log, tx_limit=tx_limit)
    budget = finish_https_goal(guest, b"HTTPS probe unavailable", log=log)
    require_transmit_balance(budget, 0, tx_limit)
    if select([host], [], [], 0.1)[0] or log.count(b"netd restarted\r\n") != restarts:
        raise RuntimeError("Expected networking to stay offline")


def check_netd_transmit_timeout(host, guest, log):
    tx_limit = 32768
    link = CountingLink(host)
    start_https_goal(guest, log, tx_limit=tx_limit)
    # The first queued frame goes out, and its completion stays pending in the driver.
    answer_guest_arp(link)
    timeout = b"virtio net transmit timed out\r\n"
    log.extend(check_shell(guest))
    if timeout in log:
        raise RuntimeError("The shell read completed only after the transmit timed out")
    log.extend(wait_for_serial(guest, timeout))
    restarted = b"netd restarted\r\n"
    if restarted not in log:
        log.extend(wait_for_serial(guest, restarted))
    budget = finish_https_goal(guest, b"HTTPS probe unavailable", log=log)
    require_transmit_balance(budget, link.guest_bytes, tx_limit)
    if select([host], [], [], 0.1)[0]:
        raise RuntimeError("Unexpected traffic from the interrupted goal after the transmit timeout")


def check_netd_restart(host, guest, log, *, credentials, first_stop):
    if first_stop in ("transmit-timeout", "transmit-timeout-syscall"):
        check_netd_transmit_timeout(host, guest, log)
    else:
        check_netd_interrupted_request(host, guest, log, credentials=credentials, case=first_stop)
    check_tls_peer(host, guest, log, credentials=credentials, case="complete")
    check_netd_interrupted_request(host, guest, log, credentials=credentials, case="netd-offline", cached=True)
    check_netd_offline(host, guest, log, restarts=1)
    first_cause = {"netd-restarted": b"fault", "netd-failed-exit": b"failed-exit"}.get(first_stop, b"device")
    assert b"netd restart cause=" + first_cause + b"\r\n" in log


def check_netd_restart_budget(host, guest, log, *, credentials):
    for attempt in range(3):
        if attempt:
            sleep(2.2)
        check_netd_interrupted_request(host, guest, log, credentials=credentials, case="netd-restarted",
                                       cached=attempt != 0)
        check_tls_peer(host, guest, log, credentials=credentials, case="complete")
    sleep(2.2)
    check_netd_interrupted_request(host, guest, log, credentials=credentials, case="netd-offline", cached=True)
    check_netd_offline(host, guest, log, restarts=3)


def check_netd_clean_exit(host, guest, log, *, credentials):
    check_netd_interrupted_request(host, guest, log, credentials=credentials, case="netd-clean-exit")
    if b"netd stopped stack cleared\r\n" not in log:
        log.extend(wait_for_serial(guest, b"netd stopped stack cleared\r\n"))
    check_netd_offline(host, guest, log, restarts=0)


def check_netd_startup(host, guest, log, *, credentials, release):
    awaiting = b"netd test awaiting readiness\r\n"
    timeout = b"netd startup timed out\r\n"
    restarted = b"netd restarted\r\n"
    if release:
        check_netd_interrupted_request(host, guest, log, credentials=credentials, case="netd-waiting")
    if awaiting not in log:
        log.extend(wait_for_serial(guest, awaiting))
    log.extend(check_shell(guest))
    check_netd_offline(host, guest, log, restarts=0)
    if timeout in log:
        raise RuntimeError("The shell checks completed only after the startup deadline")

    if release:
        host.send(ethernet_frame(guest_mac, host_mac, 0x88b5, b"CLVREADY"))
        log.extend(wait_for_serial(guest, restarted, timeout=2))
        if timeout in log:
            raise RuntimeError("Expected acknowledgement before the startup deadline")
        check_tls_peer(host, guest, log, credentials=credentials, case="complete")
        return

    log.extend(wait_for_serial(guest, b"netd restart unavailable\r\n", timeout=2))
    if (log.count(awaiting) != 2 or log.count(timeout) != 2 or
            log.count(b"netd restart pending\r\n") != 1 or b"netd ready\r\n" in log):
        raise RuntimeError("Expected the initial and replacement startups to time out")
    check_netd_offline(host, guest, log, restarts=0)


def check_netd_https_hang(host, guest, log, *, credentials):
    cleanup_timeout = b"netd HTTPS cleanup timed out\r\n"

    def check_shell_while_hung(guest, trace):
        trace.extend(check_shell(guest))
        if cleanup_timeout in trace:
            raise RuntimeError("The shell read completed only after cleanup timed out")

    check_netd_interrupted_request(host, guest, log, credentials=credentials, case="netd-hung",
                                   on_stop=check_shell_while_hung)
    if cleanup_timeout in log:
        raise RuntimeError("The HTTPS goal did not close during the cleanup grace period")
    log.extend(wait_for_serial(guest, b"netd restarted\r\n", timeout=2))
    if cleanup_timeout not in log or select([host], [], [], 0.1)[0]:
        raise RuntimeError("Expected a restart after the cleanup deadline and no replay")
    check_tls_peer(host, guest, log, credentials=credentials, case="complete")

    # Let the replacement finish the healthy interval before testing a
    # second recovery. The fault and budget checks exercise refusal.
    sleep(2.2)
    trace = bytearray()
    check_netd_interrupted_request(host, guest, trace, credentials=credentials, case="netd-hung-expiry",
                                   cached=True)
    restarted = b"netd restarted\r\n"
    if restarted not in trace:
        trace.extend(wait_for_serial(guest, restarted, timeout=2))
    if cleanup_timeout not in trace or b"netd restart cause=cleanup-timeout\r\n" not in trace:
        raise RuntimeError("The expired goal lost its pending cleanup")
    log.extend(trace)
    if log.count(restarted) != 2:
        raise RuntimeError("Expected one restart for each HTTPS cleanup deadline")
    check_tls_peer(host, guest, log, credentials=credentials, case="complete")


def check_netd_claim_timeout(host, guest, log, *, credentials):
    stalled = b"netd test stalled before claim\r\n"
    timed_out = b"netd HTTPS claim timed out\r\n"
    restarted = b"netd restarted\r\n"
    tx_limit = 32768
    bearer = MCP_FIXTURE_BEARERS["bearer"]
    options = dict(operation="mcp-call", bearer=bearer, tx_limit=tx_limit)
    if stalled not in log:
        log.extend(wait_for_serial(guest, stalled))

    allowance = start_https_goal(guest, log, timeout_ms=600, **options)
    budget = finish_https_goal(guest, b"no message", spent=0, cancel_reason="deadline",
                               https_outcome=("mcp-call", "primary", "cancelled reason=deadline"),
                               allowance=allowance, log=log)
    require_transmit_balance(budget, 0, tx_limit)

    allowance = start_https_goal(guest, log, **options)
    if select([host], [], [], 0.1)[0]:
        raise RuntimeError("An unclaimed HTTPS goal sent a frame")
    cancel_https_goal(guest, log)
    budget = finish_https_goal(guest, b"no message", spent=0, cancel_reason="requested",
                               https_outcome=("mcp-call", "primary", "cancelled reason=requested"),
                               allowance=allowance, log=log)
    require_transmit_balance(budget, 0, tx_limit)
    if timed_out in log or b"netd restart pending\r\n" in log:
        raise RuntimeError("A cancelled queued request used the restart allowance")

    allowance = start_https_goal(guest, log, **options)
    log.extend(check_shell(guest))
    if timed_out in log:
        raise RuntimeError("The shell read completed only after the claim timeout")
    log.extend(wait_for_serial(guest, restarted, timeout=7))
    if log.count(timed_out) != 1:
        raise RuntimeError("Expected recovery after the unclaimed HTTPS request timed out")
    budget = finish_https_goal(guest, b"MCP call timed out", allowance=allowance,
                               https_outcome=("mcp-call", "primary", "timed out"), log=log)
    require_transmit_balance(budget, 0, tx_limit)
    if select([host], [], [], 0.1)[0]:
        raise RuntimeError("The queued HTTPS request sent traffic during recovery")

    check_tls_peer(host, guest, log, credentials=credentials, case="complete")
    check_netd_interrupted_request(host, guest, log, credentials=credentials, case="netd-offline", cached=True)
    check_netd_offline(host, guest, log, restarts=1)
    if bearer.encode() in log:
        raise RuntimeError("The guest console displayed the queued MCP credential")


def check_netd_device_reset(host, guest, log, *, credentials):
    reset_requested = b"virtio net device requested reset\r\n"
    pending = b"netd restart pending\r\n"
    restarted = b"netd restarted\r\n"
    unavailable = b"netd restart unavailable\r\n"

    def interrupt_goal(*, cached, terminal):
        tx_limit = 32768
        link = CountingLink(host)
        trace = bytearray()
        start_https_goal(guest, trace, tx_limit=tx_limit)
        if cached:
            read_dns_query(link)
        else:
            expect_guest_arp(link, host_ip, guest_ip)
        # Ask the test image to observe DEVICE_NEEDS_RESET while awaiting the reply.
        host.send(ethernet_frame(guest_mac, host_mac, 0x88b5, b"CLVRESET"))
        trace.extend(wait_for_serial(guest, terminal))
        if reset_requested not in trace:
            raise RuntimeError("Expected a device-requested reset during the HTTPS goal")
        trace.extend(check_shell(guest))
        if terminal == pending:
            if b"virtio net ready mac=" in trace or restarted in trace:
                raise RuntimeError("The shell read completed only after the NIC reset wait ended")
            trace.extend(wait_for_serial(guest, restarted))
        budget = finish_https_goal(guest, b"HTTPS probe unavailable", log=trace)
        require_transmit_balance(budget, link.guest_bytes, tx_limit)
        if select([host], [], [], 0.1)[0]:
            raise RuntimeError("Unexpected traffic from the interrupted goal after a device reset request")
        log.extend(trace)

    interrupt_goal(cached=False, terminal=pending)
    check_tls_peer(host, guest, log, credentials=credentials, case="complete")
    interrupt_goal(cached=True, terminal=unavailable)
    check_netd_offline(host, guest, log, restarts=1)


def check_netd_reset_wait(host, guest, log, *, credentials, times_out):
    pending = b"netd restart pending\r\n"
    ready = b"virtio net ready mac="
    timeout = b"virtio net reset timed out\r\n"
    unavailable = b"netd restart unavailable\r\n"

    def check_shell_while_resetting(guest, trace):
        if pending not in trace:
            trace.extend(wait_for_serial(guest, pending))
        trace.extend(check_shell(guest))
        if ready in trace or timeout in trace or unavailable in trace:
            raise RuntimeError("The shell read completed only after the NIC reset wait ended")

    recovery_start = len(log)
    check_netd_interrupted_request(host, guest, log, credentials=credentials, case="netd-waiting",
                                   on_stop=check_shell_while_resetting)
    check_netd_offline(host, guest, log, restarts=0)
    if times_out:
        if unavailable not in log[recovery_start:]:
            log.extend(wait_for_serial(guest, unavailable))
        recovery = log[recovery_start:]
        if timeout not in recovery or ready in recovery or b"virtio rng ready" in recovery:
            raise RuntimeError("Expected the reset deadline to end recovery before NIC and RNG setup")
        check_netd_offline(host, guest, log, restarts=0)
        return

    if ready in log[recovery_start:]:
        raise RuntimeError("The HTTPS denial completed only after the NIC reset wait ended")
    log.extend(wait_for_serial(guest, b"netd restarted\r\n"))
    check_tls_peer(host, guest, log, credentials=credentials, case="complete")


def check_netd_entropy_wait(host, guest, log, *, credentials, arm, requested, release):
    restarted = b"netd restarted\r\n"
    unavailable = b"netd restart unavailable\r\n"

    check_ethernet_echo(host)
    arm()
    host.send(ethernet_frame(guest_mac, host_mac, 0x88b5, b"CLVRESET"))
    log.extend(wait_for_serial(guest, b"netd restart pending\r\n"))
    if not requested.wait(timeout=2):
        raise RuntimeError("The restart did not request transport entropy")
    log.extend(check_shell(guest))
    if restarted in log or unavailable in log:
        raise RuntimeError("The shell read completed only after the entropy wait ended")

    if release is None:
        check_netd_offline(host, guest, log, restarts=0)
        if unavailable not in log:
            log.extend(wait_for_serial(guest, unavailable))
        if b"virtio rng timed out\r\n" not in log:
            raise RuntimeError("The missing restart seed did not time out")
        check_netd_offline(host, guest, log, restarts=0)
        return

    release.set()
    log.extend(wait_for_serial(guest, restarted))
    check_tls_peer(host, guest, log, credentials=credentials, case="complete")


def check_idle_netd_restart(host, guest, boot_log, *, trace, arm, requested, release):
    if b"retained handle test passed" not in boot_log:
        raise RuntimeError("The test shell did not finish before recovery")
    wait_for_serial(guest, task_exit(1), log=boot_log)
    check_ethernet_echo(host)
    restart_trace_start = trace.stat().st_size
    arm()
    host.send(ethernet_frame(guest_mac, host_mac, 0x88b5, b"CLVRESET"))
    pending = wait_for_serial(guest, b"netd restart pending\r\n")
    if b"virtio net device requested reset\r\n" not in pending:
        raise RuntimeError("The frame syscall did not request recovery")

    try:
        if not requested.wait(timeout=2):
            raise RuntimeError("The restart did not request transport entropy")
        with trace.open("rb") as interrupts:
            if arch == "amd64":
                # EGD can request bytes before the guest returns to its idle
                # loop. Wait for the trace emitted after it arms that deadline.
                interrupts.seek(restart_trace_start)
                deadline = monotonic() + 0.2
                while b"R" not in interrupts.read():
                    if monotonic() >= deadline:
                        raise RuntimeError("AMD64 did not park with restart entropy pending")
                    sleep(0.001)
            start = interrupts.seek(0, os.SEEK_END)
            sleep(0.1)
            sample = interrupts.read(trace.stat().st_size - start)
        timers = (b"T",) if arch == "amd64" else (b"desc=m_timer", b"desc=s_timer")
        if any(marker in sample for marker in timers):
            raise RuntimeError("The timer woke the idle hart while restart entropy was pending")
        if (b"S" if arch == "amd64" else b"desc=user_ecall") in sample:
            raise RuntimeError("A task ran before the entropy device completed")
        verified(
            "idle_entropy_no_syscalls_or_timer",
            "Host verified zero timer interrupts and user-mode syscalls over 100 ms of entropy wait",
        )
    finally:
        if release is not None:
            release.set()

    if release is not None:
        wait_for_serial(guest, b"netd restarted\r\n")
        check_ethernet_echo(host)
        return

    terminal = wait_for_serial(guest, b"all tasks exited\r\n")
    if b"virtio rng timed out\r\n" not in terminal or b"netd restart unavailable\r\n" not in terminal:
        raise RuntimeError("The restart did not reach terminal idle after the entropy deadline")
    sleep(0.025)
    with trace.open("rb") as interrupts:
        interrupts.seek(0, os.SEEK_END)
        host.send(ethernet_frame(guest_mac, host_mac, 0x88b5, b"CLVNET01"))
        if select([host], [], [], 0.1)[0] or interrupts.read():
            raise RuntimeError("The expired restart did not leave networking offline and the hart idle")


def boot_with_held_restart_seed(image, *, completes, verify, extra_args=(), shell_exits=False):
    armed = Event()
    requested = Event()
    release = Event() if completes else None

    def supply(peer):
        offset = 0
        while (count := read_entropy_request(peer)) is not None:
            if armed.is_set() and not requested.is_set():
                requested.set()
                if release is None:
                    return
                if not release.wait(timeout=5):
                    raise RuntimeError("The fixture did not release the restart seed")
            # This private fixture can answer duplicate backend requests
            # without changing when it withholds the restart sample.
            sample = bytes((offset + index) & 0xff for index in range(count))
            offset += count
            try:
                peer.sendall(sample)
            except BrokenPipeError:
                return

    boot_with_egd(
        image, supply, 256, period_ms=2000, extra_args=extra_args, shell_exits=shell_exits,
        verify=partial(verify, arm=armed.set, requested=requested, release=release),
    )


def check_https_transmit_limit(host, guest, log, *, credentials, profile):
    link = CountingLink(host)
    # A cached gateway lets the DNS query and TCP SYN fit. The next frame exceeds the balance.
    tx_limit = 192
    allowance = start_https_goal(guest, log, operation="mcp-call", peer=profile.selection,
                                 tx_limit=tx_limit)
    resolve_tls_peer(link, profile=profile, cached=True)
    TlsPeer(link, tls_context(credentials, profile), profile)
    budget = finish_https_goal(guest, b"MCP call transmit budget exhausted", allowance=allowance)
    if not 0 <= tx_limit - link.guest_bytes < 60 or select([host], [], [], 0.1)[0]:
        raise RuntimeError("Unexpected guest traffic after reaching the HTTPS transmit limit")
    require_transmit_balance(budget, link.guest_bytes, tx_limit)


def check_https_receive_limit(host, guest, log, *, credentials, profile):
    link = CountingLink(host)
    # Cached ARP lets the DNS response fit, leaving too little for the next frame.
    rx_limit = 128
    allowance = start_https_goal(guest, log, peer=profile.selection, rx_limit=rx_limit)
    resolve_tls_peer(link, profile=profile, cached=True)
    dns_bytes = link.host_bytes
    TlsPeer(link, tls_context(credentials, profile), profile)
    budget = finish_https_goal(
        guest, b"HTTPS probe receive budget exhausted", allowance=allowance,
        https_outcome=("https-probe", profile.selection or "primary", "receive budget exhausted"),
        log=log,
    )
    if not 0 < dns_bytes <= rx_limit < link.host_bytes or select([host], [], [], 0.1)[0]:
        raise RuntimeError("The HTTPS receive limit did not stop the exchange before TLS")
    require_receive_balance(budget, dns_bytes, rx_limit)
    saved = guest_command(guest, "goal budget --last-closed")
    require_receive_balance(saved, dns_bytes, rx_limit)
    check_tls_peer(host, guest, log, credentials=credentials, case="complete", profile=profile, cached=True)


def check_mcp_certificate_denial(host, guest, log, *, credentials, profile, bearer=None):
    allowance = start_https_goal(guest, log, operation="mcp-call", peer=profile.selection, bearer=bearer)
    resolve_tls_peer(host, profile=profile)
    peer = TlsPeer(host, tls_context(credentials, profile), profile)

    def no_request(_server, _request):
        raise RuntimeError("Unexpected MCP request with an untrusted certificate")

    peer.exchange(guest, log, no_request, terminal=b"netd TLS probe certificate rejected")
    if peer.authenticated or peer.request:
        raise RuntimeError("Expected rejection before any MCP POST")
    finish_https_goal(guest, b"MCP call TLS failed", allowance=allowance, log=log)
    if bearer is not None and bearer.encode() in log:
        raise RuntimeError("The guest console displayed the MCP credential")


def check_unconfigured_peer(host, guest, _log):
    for selection in tuple(NETWORK_PEERS)[1:]:
        result = guest_command(guest, f"goal create --https-peer {selection} --allow-mcp-call")
        if b"cannot create goal" not in result or select([host], [], [], 0.1)[0]:
            raise RuntimeError(f"Expected goal creation to reject unconfigured peer {selection}")


def profile_endpoint(section, profile, ca):
    https_path = "" if profile.https_path == "/probe" else f'https_path = "{profile.https_path}"\n'
    timeout = "" if profile.https_timeout_ms is None else f"https_timeout_ms = {profile.https_timeout_ms}\n"
    response = ""
    if profile.https_response_max_bytes is not None:
        response = f"https_response_max_bytes = {profile.https_response_max_bytes}\n"
    elif profile.https_body != DEFAULT_HTTPS_BODY:
        response = f"https_body = {json.dumps(profile.https_body, ensure_ascii=False)}\n"
    path = "" if profile.mcp_path == "/mcp" else f'mcp_path = "{profile.mcp_path}"\n'
    version = "" if profile.mcp_version == "2025-11-25" else f'mcp_version = "{profile.mcp_version}"\n'
    bearer = "mcp_bearer_required = true\n" if profile.mcp_bearer_required else ""
    pin = "" if profile.leaf_sha256 is None else f"leaf_sha256 = {json.dumps(profile.leaf_sha256)}\n"
    tool = "" if profile.mcp_tool == "text.search" else f"mcp_tool = {json.dumps(profile.mcp_tool)}\n"
    value = json.dumps(profile.mcp_pattern, ensure_ascii=False)
    if profile.mcp_arguments is not None:
        fields = ", ".join(f"{json.dumps(name)} = {json.dumps(value, ensure_ascii=False)}"
                           for name, value in profile.mcp_arguments)
        argument = f"mcp_arguments = {{ {fields} }}\n"
    elif profile.mcp_argument != "pattern" or not isinstance(profile.mcp_pattern, str):
        argument = f"mcp_argument = {{ name = {json.dumps(profile.mcp_argument)}, value = {value} }}\n"
    else:
        argument = "" if profile.mcp_pattern == "Hello" else f"mcp_pattern = {value}\n"
    pages = "" if profile.mcp_catalog_pages is None else f"mcp_catalog_pages = {profile.mcp_catalog_pages}\n"
    result = "" if profile.mcp_result_max_bytes is None else f"mcp_result_max_bytes = {profile.mcp_result_max_bytes}\n"
    resource = ""
    if profile.mcp_resource is not None:
        uri, maximum = profile.mcp_resource
        resource = f"mcp_resource = {{ uri = {json.dumps(uri)}, max_bytes = {maximum} }}\n"
    model = "" if profile.ollama_model is None else f"ollama_model = {json.dumps(profile.ollama_model)}\n"
    return (
        f'\n[{section}]\nhostname = "{profile.hostname}"\nipv4 = "{inet_ntoa(profile.peer_ip)}"\n'
        f'port = {profile.port}\nca_der = "{ca.name}"\n'
        f'{https_path}{timeout}{response}{path}{version}{bearer}{pin}{tool}{argument}{pages}{result}{resource}{model}'
    )


def check_required_mcp_token(host, guest, log, *, credentials, profile):
    limit = 32768

    def expect_local_denial(grant, reason):
        allowance = start_https_goal(
            guest, log, operation="mcp-call", peer=profile.selection, grant=grant, tx_limit=limit,
        )
        remaining = "mcp-call" if grant else "mcp-list"
        https_status = (
            f"https_peer={profile.selection or 'primary'} grants={remaining}".encode(),
            f"https_timeout_ms={profile.https_timeout_ms or 5000}".encode(),
        )
        budget = finish_https_goal(guest, reason, spent=1, allowance=allowance, https_status=https_status)
        require_transmit_balance(budget, 0, limit)
        if select([host], [], [], 0.1)[0]:
            raise RuntimeError("The denied MCP goal sent network traffic")

    expect_local_denial(False, b"MCP call grant required")
    expect_local_denial(True, b"MCP call authentication required")
    link = CountingLink(host)
    budget = check_mcp_peer(link, guest, log, credentials=credentials, profile=profile,
                            operation="mcp-call", case="bearer", tx_limit=limit)
    require_transmit_balance(budget, link.guest_bytes, limit)
    expect_local_denial(True, b"MCP call authentication required")
    check_tls_peer(host, guest, log, credentials=credentials,
                   profile=profile, case="complete", cached=True)


def check_https_with_journals(image, directory, args, *, credentials, profile):
    rename = directory / "native-rename.img"
    checkpoint = directory / "native-checkpoint.img"
    rename.write_bytes(b"CLVRNM03".ljust(7 * 512, b"\0"))
    checkpoint.write_bytes(b"CLVCHK01".ljust(1024 * 1024, b"\0"))
    args += (
        "-drive", f"file={rename},format=raw,if=none,id=rename,cache=writeback",
        "-device", block_device("rename", 0),
        "-drive", f"file={checkpoint},format=raw,if=none,id=checkpoint,cache=writeback",
        "-device", block_device("checkpoint", 1),
    )
    generation = b"0x0000000000000001"
    saved_rename = b"durable_format=snapshot journal_writes=available generation=" + generation

    def require(guest, commands):
        for command, expected in commands:
            if expected not in guest_command(guest, command):
                raise RuntimeError(f"Expected {expected!r} after {command!r}")

    def save(host, guest, log):
        for marker in (b"durable rename journal ready", b"agent checkpoint journal ready"):
            if marker not in log.splitlines():
                raise RuntimeError(f"Missing journal boot line {marker!r}")
        check_tls_peer(host, guest, log, credentials=credentials, profile=profile, case="complete")
        guest_command(guest, "write /native-draft.txt saved with networking ready")
        require(guest, (
            ("goal create --durable --preserve-file /native-draft.txt", b"goal created 0x"),
            ("goal grant-file --stage-rename /native-draft.txt", b"file granted"),
            ("agent run hello --stage-rename native-ready.txt", b" child=0x"),
            ("wait hello", b"hello exited 0x0000000000000000"),
            ("goal diff --via echo", b"rename /native-draft.txt -> native-ready.txt"),
            ("goal commit", b"rename committed"),
            ("goal status --durable", saved_rename),
            ("goal close", b"goal closed"),
            ("goal create --children 2 --allow-tool text.search@1 --read-bytes 18 --reply-bytes 36",
             b"goal created 0x"),
            ("goal grant-file --delegate-to grep --argument Hello /hello.txt", b"file granted"),
        ))
        launched = guest_command(guest, "agent run --checkpoint hello --mock find-greeting@2")
        if b" child=0x" not in launched:
            raise RuntimeError("Could not launch the local checkpoint")
        paused = b"agent checkpoint saved (paused)\r\n"
        if paused not in launched:
            wait_for_serial(guest, paused)

    def recover(host, guest, log):
        if (b"durable rename recovered generation=" + generation not in log or
                b"agent checkpoint recovered (paused)" not in log.splitlines()):
            raise RuntimeError("The networking image did not recover both journal records")
        require(guest, (
            ("goal status --durable", saved_rename),
            ("cat /native-ready.txt", b"saved with networking ready"),
            ("agent status", b"checkpoint_generation=" + generation),
            ("agent resume", b"agent checkpoint resumed"),
            ("wait hello", b"hello exited 0x0000000000000000"),
            ("recv hello", b"Hello from RamFS"),
            ("goal close", b"goal closed"),
        ))
        check_tls_peer(host, guest, log, credentials=credentials, profile=profile, case="complete")

    boot(image, extra_args=args, verify=save)
    boot(image, extra_args=args, verify=recover)
    verified(
        "https_with_both_journals",
        "Host verified native HTTPS, durable rename and local checkpoint recovery in the same image",
    )


def checkpoint_journal_args(journal, *, read_only=False):
    mode = "on" if read_only else "off"
    return (
        "-drive", f"file={journal},format=raw,if=none,id=checkpoint,cache=writeback,readonly={mode}",
        "-device", block_device("checkpoint"),
    )


def check_native_model_checkpoint(image, directory, args, *, credentials, profile):
    journal = directory / "native-model-checkpoint.img"
    journal.write_bytes(EMPTY_CHECKPOINT)
    writable = args + checkpoint_journal_args(journal)
    readonly = args + checkpoint_journal_args(journal, read_only=True)
    exchange = partial(check_model_exchange, credentials=credentials, profile=profile, case="complete")
    create = f"goal create --https-peer {profile.selection} --reply-bytes 5 --allow-native-model-plan"
    launch = "agent run --checkpoint hello --native-model-plan"
    initial_ceiling = (1 << 64) - 1
    page_limit = 256

    def save(host, guest, log):
        original = journal.read_bytes()
        goal = guest_command(guest, create + " --egress offline").splitlines()
        denied = guest_command(guest, launch).splitlines()
        if (not any(line.startswith(b"goal created ") for line in goal)
                or b"native model checkpoint denied by offline egress policy" not in denied
                or select([host], [], [], 0.1)[0] or journal.read_bytes() != original):
            raise RuntimeError("The offline model checkpoint changed the journal or sent frames")
        guest_command(guest, "goal close")
        allowed = guest_command(guest, create + " --model-tokens 2079").splitlines()
        denied = guest_command(guest, launch).splitlines()
        if (not any(line.startswith(b"goal created ") for line in allowed)
                or b"model token budget exhausted" not in denied
                or select([host], [], [], 0.1)[0] or journal.read_bytes() != original):
            raise RuntimeError("The insufficient model token allowance mutated the checkpoint or sent frames")
        guest_command(guest, "goal close")
        allowed = guest_command(guest, create + " --writable-pages 1").splitlines()
        denied = guest_command(guest, launch).splitlines()
        if (not any(line.startswith(b"goal created ") for line in allowed)
                or b"cannot start agent" not in denied
                or select([host], [], [], 0.1)[0] or journal.read_bytes() != original):
            raise RuntimeError("The insufficient page allowance changed the journal or sent frames")
        guest_command(guest, "goal close")
        exchange(host, guest, checkpoint=True, model_tokens=initial_ceiling, writable_pages=page_limit)

    def read_only(host, guest, log, *, state, generation, ceiling, size, expected, protected=False):
        status = guest_command(guest, "agent status").splitlines()
        policy = " egress=internal" if protected else ""
        markers = (
            f"checkpoint=native-{state}{policy} journal_writes=unavailable".encode(),
            f"checkpoint_generation={generation:#018x}".encode(),
            b"checkpoint_https_operation=native-model-plan",
            f"checkpoint_model_token_ceiling={ceiling}".encode(),
        )
        if (not all(marker in status for marker in markers)
                or not any(re.fullmatch(
                    rb"checkpoint_https_peer=" + profile.selection.encode()
                    + rb" policy_sha256=[0-9a-f]{64} peer_policy_matches=yes", line,
                ) for line in status)):
            raise RuntimeError(f"The model checkpoint lost its operation or policy: {status!r}")
        if state == "failed" and b"checkpoint_https_terminal=checkpoint-reply-limit" not in status:
            raise RuntimeError("The model checkpoint lost its typed failure")
        if (state in ("completed", "failed")
                and b"checkpoint_model_prompt_tokens=55 generated_tokens=10" not in status):
            raise RuntimeError("The terminal model checkpoint lost its measured token usage")
        if protected:
            reply = guest_command(guest, "recv --checkpoint hello").splitlines()
            if expected in reply or not any(line.startswith(b"protected checkpoint reply.") for line in reply):
                raise RuntimeError("A plain receive exposed an Internal checkpoint reply")
        flags = "--show-protected " if protected else ""
        for _ in range(2):
            reply = guest_command(guest, f"recv {flags}--checkpoint hello").splitlines()
            if expected not in reply or (size and b"read_bytes=0 reply_bytes=%d" % size not in reply):
                raise RuntimeError(f"The model checkpoint did not recover its result: {reply!r}")
        if select([host], [], [], 0.1)[0]:
            raise RuntimeError("Reading the model checkpoint contacted the peer")

    def replace(host, guest, log):
        original = journal.read_bytes()
        guest_command(guest, create)
        implicit = guest_command(guest, launch).splitlines()
        stale = guest_command(guest, "agent run --replace-checkpoint 1 hello --native-model-plan").splitlines()
        if (b"cannot start agent" not in implicit
                or b"checkpoint replacement requires the matching completed generation" not in stale
                or select([host], [], [], 0.1)[0] or journal.read_bytes() != original):
            raise RuntimeError("An implicit or stale model checkpoint replacement changed state")
        guest_command(guest, "goal close")
        exchange(host, guest, allowance=4, replace_checkpoint=2, model_tokens=2081, writable_pages=512)

    boot(image, extra_args=writable, verify=save)
    original = journal.read_bytes()
    receipt = native_checkpoint_receipt(original)
    if receipt.get("writable_page_limit") != page_limit or receipt.get("model_token_ceiling") != initial_ceiling:
        raise RuntimeError("The Native model journal lost a configured ceiling")
    boot(image, extra_args=readonly, verify=partial(
        read_only, state="completed", generation=2, ceiling=initial_ceiling, size=5,
        expected=b"native model action=search prompt_tokens=55 generated_tokens=10",
    ))
    if journal.read_bytes() != original:
        raise RuntimeError("Cold recovery changed the completed model checkpoint")
    boot(image, extra_args=writable, verify=replace)
    failed = journal.read_bytes()
    boot(image, extra_args=readonly, verify=partial(
        read_only, state="failed", generation=4, ceiling=2081, size=1,
        expected=b"native model plan checkpoint reply allowance exceeded",
    ))
    if journal.read_bytes() != failed:
        raise RuntimeError("Cold recovery changed the failed model checkpoint")
    verified("model_plan_checkpoint_recovers_verified_reply",
             "Host verified cold recovery of a model decision and its generation-checked replacement")
    verified("model_plan_checkpoint_retains_limited_usage",
             "Host verified measured token usage survived a reply-limit failure and cold recovery")
    verified("model_plan_honors_goal_token_ceiling",
             "Host verified zero frames and unchanged storage below the required model reservation")
    verified("model_plan_audit_respects_reply_allowance",
             "Host verified model usage remains visible with the decision fingerprint withheld")

    class InterruptedPlan(Exception):
        pass

    def interrupt(host, guest, log):
        def stop_before_reply():
            guest.kill()
            raise InterruptedPlan

        exchange(host, guest, replace_checkpoint=4, hold_reply=stop_before_reply, model_tokens=2082,
                 writable_pages=page_limit)

    def recover_pending(host, guest, log):
        read_only(host, guest, log, state="pending", generation=5, ceiling=2082, size=0,
                  expected=b"no completed checkpoint reply")
        resumed = guest_command(guest, "agent resume").splitlines()
        if b"native model checkpoint outcome unknown" not in resumed or select([host], [], [], 0.1)[0]:
            raise RuntimeError("Interrupted model recovery did not retain uncertainty without replay")

    try:
        boot(image, extra_args=writable, verify=interrupt)
    except InterruptedPlan:
        pass
    else:
        raise RuntimeError("The model checkpoint test did not interrupt the decision request")
    pending = journal.read_bytes()
    boot(image, extra_args=readonly, verify=recover_pending)
    if journal.read_bytes() != pending:
        raise RuntimeError("Cold recovery changed the pending model checkpoint")
    verified("model_plan_checkpoint_does_not_repeat_unknown_request",
             "Host verified a pending model checkpoint survived interruption without replay")
    verified("model_plan_checkpoint_recovers_token_ceiling",
             "Host verified distinct saved token ceilings after complete, limited and interrupted model exchanges")

    internal_journal = directory / "native-internal-model-checkpoint.img"
    internal_journal.write_bytes(EMPTY_CHECKPOINT)

    def save_internal(host, guest, log):
        exchange(host, guest, checkpoint=True, model_tokens=2080, egress="internal", writable_pages=page_limit)

    boot(image, extra_args=args + checkpoint_journal_args(internal_journal), verify=save_internal)
    protected = internal_journal.read_bytes()
    boot(image, extra_args=args + checkpoint_journal_args(internal_journal, read_only=True),
         verify=partial(read_only, state="completed", generation=2, ceiling=2080, size=5, protected=True,
                        expected=b"native model action=search prompt_tokens=55 generated_tokens=10"))
    if internal_journal.read_bytes() != protected:
        raise RuntimeError("Cold recovery changed the Internal model checkpoint")
    verified("internal_model_checkpoint_preserves_protected_reply",
             "Host verified read-only Internal model recovery with protected display and no additional requests")


def worker_archive(directory, worker):
    archive = directory / "network-worker.cpio"
    archive.write_bytes(newc_archive(((b"external.elf", worker.read_bytes()),)))
    return archive


def check_native_checkpoint(image, directory, args, *, credentials, profile, worker=None, case="complete",
                            different_peer_image=None, operation="mcp-call", writable_pages=None):
    program = "hello" if worker is None else "external"
    worker_digest = None if worker is None else sha256(worker.read_bytes()).hexdigest()
    resource = operation == "mcp-read"
    suffix = f"_{profile.selection}_resource" if resource else ""
    journal = directory / f"native-mcp-{program}-{case}{suffix}.img"
    blank = EMPTY_CHECKPOINT
    journal.write_bytes(blank)
    expected_metadata = ()
    goal_options = "" if profile.selection is None else f" --https-peer {profile.selection}"

    archive = worker_archive(directory, worker) if worker else None

    def journal_args(read_only, *, include_worker=True):
        initrd = ("-initrd", archive) if archive is not None and include_worker else ()
        return args + checkpoint_journal_args(journal, read_only=read_only) + initrd

    def no_dispatch(host, guest, log):
        pin = "" if worker_digest is None else f" --agent-sha256 {worker_digest}"
        created = guest_command(guest, f"goal create --reply-bytes 64 --allow-{operation}{goal_options}{pin}")
        if b"goal created" not in created:
            raise RuntimeError("Could not create the native checkpoint test goal")
        launch = guest_command(guest, f"agent run --checkpoint {program} --{operation}")
        if b"cannot start agent" not in launch or select([host], [], [], 0.1)[0]:
            raise RuntimeError("A read-only journal allowed a checkpointed MCP launch")

    def dispatch(host, guest, log):
        nonlocal expected_metadata
        if case == "bearer":
            created = guest_command(guest, f"goal create --reply-bytes 14 --allow-mcp-call{goal_options}")
            launch = guest_command(guest, f"agent run --checkpoint {program} --mcp-call").splitlines()
            policy = guest_command(guest, "goal status --https").splitlines()
            if (b"goal created" not in created or
                    b"native MCP checkpoint requires a bearer token" not in launch or
                    f"https_peer={profile.selection} grants=mcp-call".encode() not in policy or
                    journal.read_bytes() != blank or select([host], [], [], 0.1)[0]):
                raise RuntimeError("The missing bearer token changed checkpoint or network state")
            guest_command(guest, "goal close")
        if worker is not None:
            guest_command(guest, f"goal create --reply-bytes 64 --allow-{operation}{goal_options}")
            unpinned = guest_command(guest, f"agent run --checkpoint external --{operation}")
            if b"cannot start agent" not in unpinned or select([host], [], [], 0.1)[0]:
                raise RuntimeError("An unpinned external worker attempted a checkpointed MCP operation")
            guest_command(guest, "goal close")
        link = CountingLink(host)
        budget = check_mcp_peer(link, guest, log, credentials=credentials, profile=profile,
                                case=case, operation=operation, checkpoint=True,
                                program=program, agent_digest=worker_digest, timeout_ms=4000,
                                writable_pages=writable_pages)
        if writable_pages is not None and b"writable_page_limit=%d" % writable_pages not in budget.splitlines():
            raise RuntimeError("The MCP exchange lost its goal's writable-page ceiling")
        require_transmit_balance(budget, link.guest_bytes, None)
        digest = re.search(rb"(?m)^https_peer_policy_sha256=([0-9a-f]{64})\r?$", log)
        received = re.search(rb"(?m)^https_rx_received=(\d+) ", budget)
        if digest is None or received is None:
            raise RuntimeError("The live checkpoint test omitted the peer policy or receive count")
        peer = (profile.selection or "primary").encode()
        expected_metadata = (
            b"checkpoint_https_peer=%s policy_sha256=%s peer_policy_matches=yes" % (peer, digest[1]),
            b"checkpoint_https_tx_bytes=%d https_rx_bytes=%s" % (link.guest_bytes, received[1]),
        )
        if resource:
            expected_metadata += (b"checkpoint_https_operation=mcp-read",)

    def recover(host, guest, log):
        if b"agent native MCP checkpoint completed" not in log.splitlines():
            raise RuntimeError("QEMU did not recover the completed native record")
        status = guest_command(guest, "agent status").splitlines()
        terminal = {
            "tool-error": b"mcp-tool-failed", "rpc-error-call": b"mcp-rpc-error", "rpc-error-read": b"mcp-rpc-error",
            "short-budget": b"checkpoint-reply-limit",
        }.get(case)
        state = b"failed" if terminal else b"completed"
        terminal_rows = [line for line in status if line.startswith(b"checkpoint_https_terminal=")]
        expected_terminal = [b"checkpoint_https_terminal=" + terminal] if terminal else []
        if (b"checkpoint=native-" + state + b" journal_writes=unavailable" not in status or
                b"checkpoint_generation=0x0000000000000002" not in status or
                terminal_rows != expected_terminal):
            raise RuntimeError(f"Unexpected native checkpoint state {status!r}")
        if not all(line in status for line in expected_metadata):
            raise RuntimeError(f"Recovered native checkpoint metadata differs from the live exchange: {status!r}")
        if worker_digest is not None:
            executable = f"checkpoint_program=external elf_sha256={worker_digest} boot_image_matches=yes".encode()
            wrong_program = guest_command(guest, "recv --checkpoint hello").splitlines()
            if executable not in status or b"no completed checkpoint reply" not in wrong_program:
                raise RuntimeError("External checkpoint identity differs from the pinned worker")
        if terminal:
            label = operation.replace("mcp-", "MCP ").encode()
            message = {
                b"mcp-tool-failed": b" tool failed", b"mcp-rpc-error": b" RPC error",
                b"checkpoint-reply-limit": b" checkpoint reply allowance exceeded",
            }[terminal]
            expected, reply_bytes = label + message, 1
        else:
            text = (profile.result_text or "Hello from MCP").encode()
            expected, reply_bytes = text.removesuffix(b"\n"), len(text)
        for _ in range(2):
            reply = guest_command(guest, f"recv --checkpoint {program}").splitlines()
            if expected not in reply or b"read_bytes=0 reply_bytes=%d" % reply_bytes not in reply:
                raise RuntimeError(f"The native checkpoint did not recover its result: {reply!r}")
        if select([host], [], [], 0.1)[0]:
            raise RuntimeError("Reading the completed checkpoint contacted the peer")

    def missing_worker(host, guest, log):
        status = guest_command(guest, "agent status").splitlines()
        executable = f"checkpoint_program=external elf_sha256={worker_digest} boot_image_matches=no".encode()
        reply = guest_command(guest, "recv --checkpoint external").splitlines()
        if (executable not in status or b"no completed checkpoint reply" not in reply
                or select([host], [], [], 0.1)[0]):
            raise RuntimeError("A boot without the pinned external ELF retrieved the checkpoint result")

    def different_peer(host, guest, log):
        if b"agent native MCP checkpoint peer policy mismatch" not in log.splitlines():
            raise RuntimeError("The kernel accepted the saved checkpoint under a different peer policy")
        status = guest_command(guest, "agent status").splitlines()
        identity = expected_metadata[0].replace(b"peer_policy_matches=yes", b"peer_policy_matches=no")
        reply = guest_command(guest, f"recv --checkpoint {program}").splitlines()
        if (identity not in status or expected_metadata[1] not in status or
                b"no completed checkpoint reply" not in reply or select([host], [], [], 0.1)[0]):
            raise RuntimeError("A peer policy mismatch altered metadata, disclosed the result or sent traffic")

    boot(image, extra_args=journal_args(True), verify=no_dispatch)
    if journal.read_bytes() != blank:
        raise RuntimeError("The denied MCP launch changed the journal")
    boot(image, extra_args=journal_args(False), verify=dispatch)
    completed = journal.read_bytes()
    if completed == blank:
        raise RuntimeError("The completed test call left no record")
    if writable_pages is not None and worker is None:
        if native_checkpoint_receipt(completed).get("writable_page_limit") != writable_pages:
            raise RuntimeError("The Native MCP journal lost the configured page ceiling")
    if MCP_TOOL_ERROR_DETAIL.encode() in completed:
        raise RuntimeError("The native checkpoint stored the tool's error text")
    if MCP_RPC_ERROR_DETAIL.encode() in completed:
        raise RuntimeError("The native checkpoint stored the RPC error text")
    if case == "short-budget" and (profile.result_text or "Hello from MCP").encode() in completed:
        raise RuntimeError("The checkpoint stored result bytes outside the agent's reply allowance")
    if case == "bearer" and MCP_FIXTURE_BEARERS[case].encode() in completed:
        raise RuntimeError("The checkpoint stored the MCP bearer token")
    boot(image, extra_args=journal_args(True), verify=recover)
    if worker is not None:
        boot(image, extra_args=journal_args(True, include_worker=False), verify=missing_worker)
    if different_peer_image is not None:
        boot(different_peer_image, extra_args=journal_args(True), verify=different_peer)
        verified(
            "checkpoint_requires_original_trust_anchor",
            "Host verified native checkpoint recovery requires the original peer trust anchor",
        )
    if journal.read_bytes() != completed:
        raise RuntimeError("Read-only recovery changed the native checkpoint")
    verified(
        f"checkpoint_{program}_{case}{suffix}",
        f"Host verified {program} native {operation} {case} recovery without a peer request",
    )
    if worker is None and case in ("complete", "at-result-limit"):
        check_native_checkpoint_replacement(image, journal, args, credentials=credentials, profile=profile,
                                            operation=operation)
    return completed


def check_native_checkpoint_replacement(image, journal, args, *, credentials, profile, operation="mcp-call"):
    original = journal.read_bytes()
    peer = "" if profile.selection is None else f" --https-peer {profile.selection}"
    resource = operation == "mcp-read"
    case = "rpc-error-read" if resource else "tool-error"
    terminal = b"mcp-rpc-error" if resource else b"mcp-tool-failed"
    expected = b"MCP read RPC error" if resource else b"MCP call tool failed"

    def replace(host, guest, log):
        created = guest_command(guest, f"goal create --reply-bytes 14 --allow-{operation}{peer}")
        if b"goal created" not in created:
            raise RuntimeError("Could not create the checkpoint replacement goal")
        implicit = guest_command(guest, f"agent run --checkpoint hello --{operation}").splitlines()
        stale = guest_command(guest, f"agent run --replace-checkpoint 1 hello --{operation}").splitlines()
        if (b"cannot start agent" not in implicit or
                b"checkpoint replacement requires the matching completed generation" not in stale or
                journal.read_bytes() != original or select([host], [], [], 0.1)[0]):
            raise RuntimeError("An implicit or stale native checkpoint replacement changed state")
        guest_command(guest, "goal close")
        check_mcp_peer(host, guest, log, credentials=credentials, profile=profile,
                       case=case, operation=operation, checkpoint=True, replace_checkpoint=2)

    def recover(host, guest, log):
        status = guest_command(guest, "agent status").splitlines()
        reply = guest_command(guest, "recv --checkpoint hello").splitlines()
        if (b"checkpoint=native-failed journal_writes=unavailable" not in status or
                b"checkpoint_https_terminal=" + terminal not in status or
                b"checkpoint_generation=0x0000000000000004" not in status or
                (b"checkpoint_https_operation=mcp-read" in status) != resource or
                expected not in reply or select([host], [], [], 0.1)[0]):
            raise RuntimeError("The replacement result did not recover as generation four")

    boot(image, extra_args=args + checkpoint_journal_args(journal), verify=replace)
    boot(image, extra_args=args + checkpoint_journal_args(journal, read_only=True), verify=recover)
    verified(
        f"checkpoint_{profile.selection}_resource_replacement" if resource else "checkpoint_generation_replacement",
        "Host verified generation-checked native checkpoint replacement",
    )


def check_native_checkpoint_interruption(image, directory, args, *, credentials, profile):
    journal = directory / "native-mcp-interrupted.img"
    journal.write_bytes(EMPTY_CHECKPOINT)
    identity = None

    class InterruptedCall(Exception):
        pass

    def interrupt(host, guest, log):
        def stop_before_reply(_reply):
            guest.kill()
            raise InterruptedCall

        check_mcp_peer(host, guest, log, credentials=credentials, profile=profile,
                       case="complete", operation="mcp-call", checkpoint=True,
                       hold_tool_reply=stop_before_reply, writable_pages=256)

    def abandon(host, guest, log):
        nonlocal identity
        status = guest_command(guest, "agent status").splitlines()
        identity = next((line for line in status if line.startswith(b"checkpoint_https_peer=")), None)
        if (b"checkpoint=native-pending journal_writes=available" not in status or
                b"checkpoint_generation=0x0000000000000001" not in status or identity is None):
            raise RuntimeError(f"The interrupted call lost its pending record: {status!r}")
        resumed = guest_command(guest, "agent resume").splitlines()
        if b"native MCP checkpoint outcome unknown" not in resumed:
            raise RuntimeError("The kernel did not report the interrupted call's uncertainty")
        cancelled = guest_command(guest, "goal cancel --checkpoint").splitlines()
        if b"agent checkpoint cancelled" not in cancelled or select([host], [], [], 0.1)[0]:
            raise RuntimeError("Retiring the interrupted call failed or contacted the peer")

    def recover_cancelled(host, guest, log):
        if b"agent native MCP checkpoint cancelled" not in log.splitlines():
            raise RuntimeError("The native checkpoint cancellation did not survive reboot")
        status = guest_command(guest, "agent status").splitlines()
        if (b"checkpoint=native-cancelled journal_writes=unavailable" not in status or
                b"checkpoint_generation=0x0000000000000002" not in status or identity not in status):
            raise RuntimeError(f"The cancelled native checkpoint changed its identity: {status!r}")
        reply = guest_command(guest, "recv --checkpoint hello").splitlines()
        if b"no completed checkpoint reply" not in reply or select([host], [], [], 0.1)[0]:
            raise RuntimeError("Recovery of a cancelled native checkpoint contacted the peer or returned bytes")

    writable = args + checkpoint_journal_args(journal)
    try:
        boot(image, extra_args=writable, verify=interrupt)
    except InterruptedCall:
        pass
    else:
        raise RuntimeError("The test did not interrupt the guest after MCP invocation")
    pending = native_checkpoint_receipt(journal.read_bytes(), allow_pending=True)
    if pending["phase"] != "native-pending" or pending.get("writable_page_limit") != 256:
        raise RuntimeError("The interrupted MCP journal lost the configured page ceiling")
    boot(image, extra_args=writable, verify=abandon)
    cancelled = journal.read_bytes()
    boot(image, extra_args=args + checkpoint_journal_args(journal, read_only=True), verify=recover_cancelled)
    if journal.read_bytes() != cancelled:
        raise RuntimeError("Read-only recovery changed the cancelled native checkpoint")
    verified(
        "checkpoint_interrupted_recovery_and_cancel",
        "Host verified interrupted native MCP recovery and cancellation without replay",
    )


def check_native_checkpoint_deadline(image, directory, args, *, profile):
    journal = directory / "native-mcp-expired.img"
    journal.write_bytes(b"CLVCHK01".ljust(1024 * 1024, b"\0"))

    def expire(host, guest, log):
        start_https_goal(guest, log, operation="mcp-call", allowance=64,
                         timeout_ms=1000, peer=profile.selection, checkpoint=True)
        if not select([host], [], [], 2)[0] or not host.recv(2048):
            raise RuntimeError("The timed native checkpoint never started its exchange")
        # Leave the initial request unanswered so the goal deadline wins.
        waited = guest_command(guest, "wait hello").splitlines()
        if b"hello cancelled reason=deadline" not in waited:
            raise RuntimeError(f"The checkpointed call exceeded its goal deadline: {waited!r}")
        guest_command(guest, "goal close")
        status = guest_command(guest, "agent status").splitlines()
        if (b"checkpoint=native-pending journal_writes=available" not in status or
                b"checkpoint_generation=0x0000000000000001" not in status):
            raise RuntimeError(f"The timed goal lost its pending checkpoint: {status!r}")
        reply = guest_command(guest, "recv --checkpoint hello").splitlines()
        if b"no completed checkpoint reply" not in reply:
            raise RuntimeError("A timed-out exchange created a completed native checkpoint")

    boot(image, extra_args=args + checkpoint_journal_args(journal), verify=expire)
    verified(
        "checkpoint_mcp_goal_deadline",
        "Host verified checkpointed MCP stops at the goal deadline",
    )


def check_native_checkpoint_write_failure(image, directory, args, *, credentials, profile):
    journal = directory / "native-mcp-write-error.img"
    journal.write_bytes(b"CLVCHK01".ljust(1024 * 1024, b"\0"))
    failure = journal.with_suffix(".blkdebug")
    failure.write_text('[inject-error]\nevent = "write_aio"\nsector = "2"\nerrno = "5"\n')

    def fail_result(host, guest, log):
        check_mcp_peer(host, guest, log, credentials=credentials, profile=profile,
                       case="checkpoint-write-error", operation="mcp-call", checkpoint=True)
        if (b"virtio block write failed" not in log or
                b"agent checkpoint storage outcome unknown generation=0x0000000000000002" not in log):
            raise RuntimeError("The completed-result write did not hit the injected storage error")
        status = guest_command(guest, "agent status").splitlines()
        if b"checkpoint=native-pending journal_writes=unavailable" not in status:
            raise RuntimeError(f"The failed result append changed checkpoint state: {status!r}")
        audit = guest_command(guest, "goal audit --https-results --last-closed")
        expected = (profile.result_text or "Hello from MCP").encode()
        if (b"result_sha256=" + sha256(expected).hexdigest().encode() not in audit
                or b"collected=no" not in audit or expected in log):
            raise RuntimeError(f"The result was not verified or escaped before its write confirmed: {audit!r}")

    def recover(host, guest, log):
        status = guest_command(guest, "agent status").splitlines()
        resumed = guest_command(guest, "agent resume").splitlines()
        reply = guest_command(guest, "recv --checkpoint hello").splitlines()
        if (b"checkpoint=native-pending journal_writes=unavailable" not in status or
                b"checkpoint_generation=0x0000000000000001" not in status or
                b"native MCP checkpoint outcome unknown" not in resumed or
                b"no completed checkpoint reply" not in reply or select([host], [], [], 0.1)[0]):
            raise RuntimeError("Recovery after a checkpoint write failure delivered a result or retried the call")

    boot(image, extra_args=args + checkpoint_journal_args(f"blkdebug:{failure}:{journal}"), verify=fail_result)
    pending = journal.read_bytes()
    if pending[512:1024] == bytes(512) or pending[1024:1536] != bytes(512):
        raise RuntimeError("The injected write error did not preserve the pending journal slot")
    boot(image, extra_args=args + checkpoint_journal_args(journal, read_only=True), verify=recover)
    if journal.read_bytes() != pending:
        raise RuntimeError("Recovery rewrote the journal after the failed result write")
    verified(
        "checkpoint_write_failure_withholds_reply",
        "Host verified an unconfirmed native checkpoint write withholds the reply and preserves pending recovery",
    )


def check_native_checkpoint_launch_flush_timeout(image, directory, args, *, profile):
    journal = directory / "native-mcp-pending-flush.img"
    journal.write_bytes(EMPTY_CHECKPOINT)
    monitor = journal.with_suffix(".sock")
    peer = profile.selection or "primary"
    attempt = b"attempt_failure=flush-timeout"

    def launch(host, guest, log):
        created = guest_command(guest, f"goal create --reply-bytes 18 --allow-mcp-call --https-peer {peer}")
        if b"goal created" not in created:
            raise RuntimeError("Could not create the pending flush test goal")
        with qmp_session(monitor) as qmp:
            hold = 'qemu-io checkpoint "break flush_to_disk pending-flush"'
            if qmp("human-monitor-command", **{"command-line": hold}).strip():
                raise RuntimeError("Could not hold the initial checkpoint flush")
            launched = guest_command(guest, "agent run --checkpoint hello --mcp-call")
            if (b"virtio block flush timed out" not in launched.splitlines()
                    or b"checkpoint storage outcome unknown generation=0x0000000000000001" not in launched):
                raise RuntimeError("The initial checkpoint flush did not report an unconfirmed outcome")
            if b"entries=0 overwritten=0" not in guest_command(guest, "goal audit --https"):
                raise RuntimeError("The unconfirmed checkpoint admitted an HTTPS exchange")
            budget = finish_https_goal(guest, b"no message", spent=0, allowance=18, exit_status=2, log=log)
            require_transmit_balance(budget, 0, None)
            require_receive_balance(budget, 0)
            if attempt not in guest_command(guest, "agent status").splitlines() or select([host], [], [], 0.1)[0]:
                raise RuntimeError("The failed launch lost its journal attempt or transmitted a frame")
            stats = block_stats(qmp, "checkpoint")
            if (stats["wr_operations"], stats["flush_operations"]) != (1, 0):
                raise RuntimeError("The initial checkpoint did not leave exactly one held flush")
            release = 'qemu-io checkpoint "resume pending-flush"'
            if qmp("human-monitor-command", **{"command-line": release}).strip():
                raise RuntimeError("Could not release the held checkpoint flush")
            deadline = monotonic() + 2
            while block_stats(qmp, "checkpoint")["flush_operations"] != 1:
                if monotonic() >= deadline:
                    raise RuntimeError("The released checkpoint flush did not complete")
                sleep(0.01)
            if attempt not in guest_command(guest, "agent status").splitlines() or select([host], [], [], 0.1)[0]:
                raise RuntimeError("The late flush changed live checkpoint state or dispatched a request")

    def recover(host, guest, _):
        status = guest_command(guest, "agent status").splitlines()
        if (b"checkpoint=native-pending journal_writes=unavailable" not in status
                or b"checkpoint_generation=0x0000000000000001" not in status
                or b"native MCP checkpoint outcome unknown" not in guest_command(guest, "agent resume").splitlines()
                or b"no completed checkpoint reply" not in guest_command(guest, "recv --checkpoint hello").splitlines()
                or select([host], [], [], 0.1)[0]):
            raise RuntimeError("The late pending record was not recovered offline with an unknown outcome")

    staged = checkpoint_journal_args(f"blkdebug::{journal}")
    boot(image, extra_args=args + staged + ("-qmp", f"unix:{monitor},server=on,wait=off"), verify=launch)
    saved = journal.read_bytes()
    boot(image, extra_args=args + checkpoint_journal_args(journal, read_only=True), verify=recover)
    if saved != journal.read_bytes():
        raise RuntimeError("Inspecting the pending record changed the checkpoint journal")
    verified("checkpoint_launch_flush_timeout_never_dispatches",
             "Host verified zero dispatch after a timed-out first flush and cold recovery of its late record")


def check_native_checkpoints(image, directory, args, *, journals, credentials, profile, different_peer_image=None):
    check_native_checkpoint(image, journals, args, credentials=credentials, profile=profile,
                            different_peer_image=different_peer_image, writable_pages=256)
    worker = build_cargo_example(directory / "external", "read_grant", target=target_triple)
    for options in (
        {"worker": worker, "writable_pages": 256}, {"case": "tool-error"}, {"case": "short-budget"},
        {"case": "rpc-error-call"}, {"case": "rpc-error-call", "worker": worker},
    ):
        check_native_checkpoint(image, journals, args, credentials=credentials, profile=profile, **options)
    check_native_checkpoint_interruption(image, journals, args, credentials=credentials, profile=profile)
    check_native_checkpoint_deadline(image, journals, args, profile=profile)
    check_native_checkpoint_write_failure(image, journals, args, credentials=credentials, profile=profile)
    check_native_checkpoint_launch_flush_timeout(image, journals, args, profile=profile)


def check_tls(*, mcp_operation=None, profile=default_https, secondary=None, extra_peers=(),
              restart=False, pin_secondary=False, packaged=False, smoke=False):
    def openssl(*args):
        run(["openssl", *args], check=True)

    routed = profile.gateway_ip is not None
    name = "mcp-routed" if routed else "tls-probe"
    if restart:
        name = "qemu-netd-restart-test"
    if secondary is not None:
        name = "mcp-modern" if secondary.mcp_version == "2026-07-28" else "mcp-peers"
        if secondary.mcp_bearer_required:
            name = "mcp-required"
    target = core_root / "target" / name
    with (
        TemporaryDirectory(prefix="clavenar-tls-") as directory,
        TemporaryDirectory(prefix="journals-", dir=os.environ.get("CLV_NETWORK_JOURNAL_DIR", directory)) as storage,
    ):
        files = Path(directory)
        journals = Path(storage)
        keygen = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc")
        authorities = ("fixture", "other") if routed or not (mcp_operation or restart) else ("fixture",)
        authorities += tuple(peer.selection for peer in extra_peers)
        for authority in authorities:
            openssl("req", "-x509", *keygen, "-days", "4", "-subj", f"/CN={authority} CA",
                    "-addext", "basicConstraints=critical,CA:TRUE",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                    "-keyout", files / f"{authority}.key", "-out", files / f"{authority}.pem")
        ca = files / "fixture.der"
        openssl("x509", "-in", files / "fixture.pem", "-outform", "DER", "-out", ca)
        if secondary is not None:
            secondary_ca = files / "other.der"
            openssl("x509", "-in", files / "other.pem", "-outform", "DER", "-out", secondary_ca)

        def leaf(label, name, authority, serial):
            key, csr, pem = (files / f"{label}.{suffix}" for suffix in ("key", "csr", "pem"))
            openssl("req", "-new", *keygen, "-subj", f"/CN={profile.hostname}", "-keyout", key, "-out", csr)
            extensions = files / "leaf.conf"
            extensions.write_text(f"subjectAltName=DNS:{name}\n"
                                  "basicConstraints=critical,CA:FALSE\n"
                                  "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n")
            openssl("x509", "-req", "-in", csr, "-CA", files / f"{authority}.pem",
                    "-CAkey", files / f"{authority}.key", "-set_serial", str(serial), "-days", "2",
                    "-sha256", "-extfile", extensions, "-out", pem)
            return pem, key

        valid = leaf("valid", profile.hostname, "fixture", 1)
        additional = []
        for peer in extra_peers:
            authority = peer.selection
            peer_ca = files / f"{authority}.der"
            openssl("x509", "-in", files / f"{authority}.pem", "-outform", "DER", "-out", peer_ca)
            additional.append((peer, leaf(f"{authority}-leaf", peer.hostname, authority, 1), peer_ca))
        if secondary is not None:
            secondary_leaf = leaf("secondary", secondary.hostname, "other", 1)
            if pin_secondary:
                rotated_leaf = leaf("rotated-secondary", secondary.hostname, "other", 2)
                unpinned_leaf = leaf("different-secondary-leaf", secondary.hostname, "other", 3)

                def fingerprint(credentials):
                    der = ssl.PEM_cert_to_DER_cert(credentials[0].read_text())
                    return sha256(der).hexdigest()

                profile = profile._replace(leaf_sha256=fingerprint(valid))
                secondary = secondary._replace(
                    leaf_sha256=(fingerprint(secondary_leaf), fingerprint(rotated_leaf)),
                )
        profile_path = None
        if routed:
            profile_path = files / "network.toml"
            text = (
                f'guest_ipv4 = "{inet_ntoa(profile.client_ip)}"\nprefix = 24\n'
                f'gateway = "{inet_ntoa(profile.gateway_ip)}"\nresolver = "{inet_ntoa(profile.resolver_ip)}"\n'
                + profile_endpoint("https", profile, ca)
            )
            if secondary is not None:
                text += profile_endpoint("https_secondary", secondary, secondary_ca)
            for peer, _, peer_ca in additional:
                text += profile_endpoint(f"https_{peer.selection}", peer, peer_ca)
            profile_path.write_text(text)
        if packaged:
            bundle = Path(run([
                sys.executable, "-B", core_root / "xtask/native_release.py", "--arch", arch,
                "--network-profile", profile_path, "--bundle-dir", files,
                "--verify-reproducible",
            ], cwd=core_root, check=True, stdout=PIPE, text=True).stdout.strip())
            run(["sha256sum", "--strict", "-c", "SHA256SUMS"], cwd=bundle, check=True)
            metadata = json.loads((bundle / "build.json").read_text())
            revision = run(["git", "rev-parse", "HEAD"], cwd=core_root, check=True,
                           stdout=PIPE, text=True).stdout.strip()
            expected = {
                "profile_sha256": sha256(profile_path.read_bytes()).hexdigest(),
                "trust_anchor_sha256": {"https": sha256(ca.read_bytes()).hexdigest()},
            }
            if (metadata["target"] != target_triple or metadata["network_profile"] != expected or
                    metadata["git_revision"] != revision or
                    metadata["kernel_features"] != ["tls-probe"] or metadata.get("rebuild_verified") is not True):
                raise RuntimeError("The TLS bundle is missing verified build metadata")
            args = ("-object", "rng-random,id=rng0,filename=/dev/urandom",
                    "-device", virtio(arch, "rng", "rng=rng0"))
            image = bundle / f"{bundle.name}.elf"
            check_independent_organizer(image, files, args, journals=journals, credentials=valid, profile=profile,
                                        version=metadata["kernel_version"], durable=True)
            alternate_ca = files / "alternate.der"
            openssl("x509", "-in", files / "other.pem", "-outform", "DER", "-out", alternate_ca)
            alternate_profile = files / "alternate-network.toml"
            alternate_profile.write_text(profile_path.read_text().replace(
                f'ca_der = "{ca.name}"', f'ca_der = "{alternate_ca.name}"', 1,
            ))
            different_peer_image = build_kernel(files / "alternate-target", feature="tls-probe",
                                                profile=alternate_profile)
            check_native_checkpoints(image, files, args, journals=journals, credentials=valid, profile=profile,
                                     different_peer_image=different_peer_image)
            verified(
                "packaged_review_and_checkpoint",
                "Host verified reviewed publication and native MCP recovery from the packaged TLS ELF",
            )
            return
        # Each run must keep the image that trusts its own temporary CA.
        target.mkdir(parents=True, exist_ok=True)
        image = files / "clavenar-kernel"
        organizer_policy_image = files / "clavenar-kernel-organizer-policy"
        idle_restart_image = files / "clavenar-kernel-idle-restart"
        netd_test_images = {}
        with (target / ".fixture.lock").open("a") as lock:
            flock(lock, LOCK_EX)
            feature = "qemu-netd-restart-test" if restart else "tls-probe"
            if arch == "amd64" and not smoke and not mcp_operation and not restart:
                feature += ",qemu-scheduler-trace"
            copyfile(build_kernel(target, feature=feature, profile=profile_path,
                                  ca=ca if profile_path is None else None), image)
            if mcp_operation == "mcp-call" and not routed:
                copyfile(build_kernel(target, feature="tls-probe,qemu-organizer-policy-test", ca=ca),
                         organizer_policy_image)
            if restart and restart not in ("budget", "cleanup", "entropy"):
                cases = ("claim-timeout",)
                if restart is True:
                    cases += ("reset-delay", "reset-timeout", "transmit-timeout", "transmit-timeout-syscall",
                              "device-reset", "device-reset-syscall", "startup-delay", "startup-timeout")
                for case in cases:
                    test_image = files / f"clavenar-kernel-{case}"
                    copyfile(build_kernel(target, feature=feature, ca=ca, netd_test_case=case), test_image)
                    netd_test_images[case] = test_image
            if restart == "entropy":
                test_image = files / "clavenar-kernel-device-reset-syscall"
                copyfile(build_kernel(target, feature=feature, ca=ca, netd_test_case="device-reset-syscall"),
                         test_image)
                netd_test_images["device-reset-syscall"] = test_image
            if restart is True or restart == "entropy":
                idle_features = f"{feature},qemu-retained-handle-test"
                if arch == "amd64":
                    idle_features += ",qemu-scheduler-trace"
                copyfile(build_kernel(target, feature=idle_features,
                                      ca=ca, netd_test_case="device-reset-syscall"), idle_restart_image)

        now = datetime.now(timezone.utc) + timedelta(seconds=1)
        system_rng = ("-object", "rng-random,id=rng0,filename=/dev/urandom",
                      "-device", virtio(arch, "rng", "rng=rng0"))

        def rtc(time):
            return "-rtc", f"base={time:%Y-%m-%dT%H:%M:%S},clock=vm"

        if smoke:
            wrong_name = leaf("wrong-name", "other.clavenar.test", "fixture", 2)
            checkpoint = journals / "offline-checkpoint.img"
            checkpoint.write_bytes(b"CLVCHK01".ljust(3 * 512, b"\0"))
            disk = ("-drive", f"file={checkpoint},format=raw,if=none,id=checkpoint,cache=writeback",
                    "-device", block_device("checkpoint", 0))

            def verify_policy_and_peer(host, guest, log):
                check_offline_token_admission(host, guest)
                check_offline_native_checkpoint(host, guest, checkpoint)
                for policy in ("offline", "guest-only"):
                    for operation in ("https-probe", "mcp-init", "mcp-list", "mcp-call"):
                        check_egress_denial(host, guest, log, operation=operation, policy=policy, tx_limit=32768)
                check_tls_peer(host, guest, log, credentials=valid, case="complete")

            boot(image, extra_args=system_rng + rtc(now) + disk, verify=verify_policy_and_peer)
            boot(image, extra_args=system_rng + rtc(now),
                 verify=partial(check_tls_peer, credentials=wrong_name, case="rejected"))
            boot(image, extra_args=system_rng + rtc(now),
                 verify=partial(check_tls_peer, credentials=valid, case="complete", withhold_peer_fin=True))
            verified(
                "tls_authenticated_get_and_wrong_name",
                "Host verified native DNS, a rejected peer name and an authenticated HTTPS response without peer FIN",
            )
            return

        if restart == "budget":
            boot(image, extra_args=system_rng + rtc(now), verify=partial(check_netd_restart_budget, credentials=valid))
            verified(
                "restart_budget_terminal_fourth_failure",
                "Verified three spaced native network restarts and a terminal fourth failure",
            )
            return

        def verify_cleanup():
            boot(image, extra_args=system_rng + rtc(now), verify=partial(check_netd_https_hang, credentials=valid))
            verified(
                "restart_hung_https_cleanup",
                "Host verified the HTTPS deadline, cleanup after goal close and expiry, and bounded netd recovery",
            )

        if restart == "cleanup":
            verify_cleanup()
            return

        def verify_entropy():
            for completes in (True, False):
                boot_with_held_restart_seed(
                    netd_test_images["device-reset-syscall"], completes=completes, extra_args=rtc(now),
                    verify=partial(check_netd_entropy_wait, credentials=valid),
                )
                outcome = "resumed after release" if completes else "went offline at the deadline"
                verified(
                    f"restart_entropy_wait_{completes:d}",
                    f"Host verified clsh responds during entropy wait and netd {outcome}",
                )
            trace = files / "idle-restart.log"
            for completes in (True, False):
                boot_with_held_restart_seed(
                    idle_restart_image, completes=completes, shell_exits=True,
                    extra_args=scheduler_trace(trace, legacy_timer=True),
                    verify=partial(check_idle_netd_restart, trace=trace),
                )
                outcome = ("the entropy interrupt restarted netd and an Ethernet echo succeeded"
                           if completes else "the seed deadline left networking offline and the hart idle")
                verified(f"restart_idle_entropy_{completes:d}", f"Host verified {outcome}")

        if restart == "entropy":
            verify_entropy()
            return

        if restart:
            if restart == "smoke":
                boot(image, extra_args=system_rng + rtc(now),
                     verify=partial(check_netd_restart, credentials=valid, first_stop="netd-restarted"))
                boot(image, extra_args=system_rng + rtc(now), verify=partial(check_netd_clean_exit, credentials=valid))
                boot(netd_test_images["claim-timeout"], extra_args=system_rng + rtc(now),
                     verify=partial(check_netd_claim_timeout, credentials=valid))
                verified(
                    "restart_smoke_fault_expiry_and_timeout",
                    "Verified supervised restart, goal expiry before claim, and service timeout recovery",
                )
                return
            first_stops = (("netd-restarted", "a fault"), ("netd-failed-exit", "exit status 1"),
                           ("transmit-timeout", "a transmit timeout"),
                           ("transmit-timeout-syscall", "a transmit timeout in the frame call"))
            for first_stop, reason in first_stops:
                test_image = netd_test_images.get(first_stop, image)
                boot(test_image, extra_args=system_rng + rtc(now),
                     verify=partial(check_netd_restart, credentials=valid, first_stop=first_stop))
                verified(
                    f"restart_after_{first_stop}",
                    f"Host verified netd recovery after {reason}, HTTPS accounting and the shared restart limit",
                )
            for case in ("startup-delay", "startup-timeout"):
                release = case == "startup-delay"
                boot(netd_test_images[case], extra_args=system_rng + rtc(now),
                     verify=partial(check_netd_startup, credentials=valid, release=release))
                outcome = "served HTTPS after acknowledgement" if release else "went offline after two deadlines"
                verified(
                    f"restart_{case}",
                    f"Host verified clsh responds while netd starts and networking {outcome}",
                )
            boot(netd_test_images["claim-timeout"], extra_args=system_rng + rtc(now),
                 verify=partial(check_netd_claim_timeout, credentials=valid))
            verified(
                "restart_unclaimed_request_cancellation",
                "Host verified queued HTTPS cancellation and recovery after an unclaimed request",
            )
            verify_cleanup()
            for case, observer in (("device-reset", "the timer"), ("device-reset-syscall", "the frame call")):
                boot(netd_test_images[case], extra_args=system_rng + rtc(now),
                     verify=partial(check_netd_device_reset, credentials=valid))
                verified(
                    f"restart_{case}",
                    f"Host verified device-requested recovery from {observer}, HTTPS accounting and the "
                    "offline state after a second reset request",
                )
            for case in ("reset-delay", "reset-timeout"):
                times_out = case == "reset-timeout"
                boot(netd_test_images[case], extra_args=system_rng + rtc(now),
                     verify=partial(check_netd_reset_wait, credentials=valid, times_out=times_out))
                outcome = "went offline at the deadline" if times_out else "restarted after acknowledgement"
                verified(
                    f"restart_{case}",
                    f"Host verified clsh responds during NIC reset and netd {outcome}",
                )
            verify_entropy()
            boot(image, extra_args=system_rng + rtc(now), verify=partial(check_netd_clean_exit, credentials=valid))
            verified(
                "restart_clean_exit_stays_offline",
                "Host verified networking stays offline after a clean netd exit",
            )
            return

        if secondary is not None:
            wrong_ca = leaf("wrong-secondary-ca", secondary.hostname, "fixture", 2)
            args = system_rng + rtc(now)
            if secondary.mcp_bearer_required:
                boot(image, extra_args=args,
                     verify=partial(check_required_mcp_token, credentials=secondary_leaf, profile=secondary))
                verified(
                    "mcp_credentials_required_before_frames",
                    "Host verified required MCP tokens, zero-frame denials and a regular HTTPS GET",
                )
                check_native_checkpoint(image, journals, args, credentials=secondary_leaf,
                                        profile=secondary, case="bearer")
                boot(image, extra_args=args,
                     verify=partial(check_mcp_certificate_denial, credentials=wrong_ca, profile=secondary,
                                    bearer=MCP_FIXTURE_BEARERS["bearer"]))
                verified(
                    "mcp_credentials_stop_at_tls_rejection",
                    "Host verified the credentialed MCP exchange stops at certificate rejection",
                )
                if pin_secondary:
                    boot(image, extra_args=args,
                         verify=partial(check_tls_peer, credentials=valid, profile=profile, case="complete"))
                    boot(image, extra_args=args,
                         verify=partial(check_mcp_peer, credentials=rotated_leaf, profile=secondary,
                                        operation="mcp-call", case="bearer"))
                    verified(
                        "tls_leaf_rotation_both_certificates",
                        "Host verified a single pin and both certificates in a rotation pair",
                    )
                    openssl("verify", "-CAfile", files / "other.pem", "-purpose", "sslserver",
                            "-verify_hostname", secondary.hostname, unpinned_leaf[0])
                    boot(image, extra_args=args,
                         verify=partial(check_mcp_certificate_denial, credentials=unpinned_leaf,
                                        profile=secondary, bearer=MCP_FIXTURE_BEARERS["bearer"]))
                    verified(
                        "tls_leaf_pin_rejects_same_name",
                        "Host verified the leaf pin rejects a trusted same-name certificate",
                    )
                return

            def check_peers(host, guest, log):
                link = CountingLink(host)
                tx_limit = 32768
                budget = check_mcp_peer(link, guest, log, credentials=valid, profile=profile,
                                        operation="mcp-call", case="complete", tx_limit=tx_limit)
                require_transmit_balance(budget, link.guest_bytes, tx_limit)
                verified(
                    "https_tx_charge_matches_link",
                    "Host verified the HTTPS transmit charge matches the link bytes",
                )
                check_https_transmit_limit(host, guest, bytearray(), credentials=secondary_leaf,
                                           profile=secondary)
                verified(
                    "https_tx_limit_blocks_frame",
                    "Host verified the first over-budget frame stayed off the link",
                )

                link = CountingLink(host)
                budget = check_mcp_peer(link, guest, bytearray(), credentials=valid,
                                        profile=profile._replace(selection="primary"),
                                        operation="mcp-call", case="complete", cached=True)
                require_transmit_balance(budget, link.guest_bytes, None)
                check_mcp_peer(host, guest, bytearray(), credentials=secondary_leaf,
                               profile=secondary, operation="mcp-call", case="complete", cached=True,
                               tx_limit=tx_limit)
                check_mcp_peer(host, guest, bytearray(), credentials=valid,
                               profile=profile, operation="mcp-list", case="complete", cached=True)
                check_tls_peer(host, guest, bytearray(), credentials=secondary_leaf,
                               profile=secondary, case="complete", cached=True)
                check_tls_peer(host, guest, bytearray(), credentials=valid,
                               profile=profile, case="complete", cached=True)
                verified(
                    "https_primary_and_secondary_paths",
                    "Host verified the primary and secondary GETs use their own HTTPS paths",
                )
                check_tls_peer(host, guest, bytearray(), credentials=secondary_leaf,
                               profile=secondary, case="wrong-body", cached=True)
                verified(
                    "https_secondary_body_mismatch",
                    "Host verified the secondary rejects a body other than its configured text",
                )
                started = monotonic()
                check_tls_peer(host, guest, bytearray(), credentials=secondary_leaf,
                               profile=secondary, case="stalled", cached=True)
                elapsed = monotonic() - started
                if not 1 <= elapsed < 3:
                    raise RuntimeError(f"Expected the secondary request to time out after 1.5 s, took {elapsed:.2f} s")
                check_tls_peer(host, guest, bytearray(), credentials=secondary_leaf,
                               profile=secondary, case="complete", cached=True)
                check_https_authority(host, guest, bytearray(), grant=True, profile=secondary, cached=True)
                verified(
                    "https_secondary_deadline_cleanup",
                    "Host verified the secondary HTTPS deadline and recovery on the same link",
                )
                for peer, credentials, _ in additional:
                    if peer.https_response_max_bytes is not None:
                        check_bounded_https_text(host, guest, credentials=credentials, profile=peer)
                    elif peer.https_body != DEFAULT_HTTPS_BODY:
                        check_tls_peer(host, guest, bytearray(), credentials=credentials,
                                       profile=peer, case="complete", cached=True)
                        verified(
                            f"https_{peer.selection}_configured_body",
                            f"Host verified the {peer.selection} HTTPS body at {len(peer.https_body.encode())} bytes",
                        )
                    if peer.mcp_catalog_pages == 1:
                        check_mcp_peer(host, guest, bytearray(), credentials=credentials, profile=peer,
                                       operation="mcp-call", case="catalog-budget", cached=True)
                        verified(
                            "mcp_catalog_page_limit_blocks_invocation",
                            "Host verified the peer's catalog page limit stopped discovery before invocation",
                        )
                    configured = peer.mcp_pattern != "Hello" or peer.mcp_arguments is not None
                    case = "configured-pattern" if configured else "complete"
                    check_mcp_peer(host, guest, bytearray(), credentials=credentials,
                                   profile=peer, operation="mcp-call", case=case, cached=True)
                    if peer.mcp_tool != "text.search":
                        check_mcp_peer(host, guest, bytearray(), credentials=credentials,
                                       profile=peer, operation="mcp-list", case="complete", cached=True)
                        for rejected in ("unapproved-tool", "wrong-schema", "wrong-argument", "duplicate-search"):
                            check_mcp_peer(host, guest, bytearray(), credentials=credentials,
                                           profile=peer, operation="mcp-call", case=rejected, cached=True)
                        verified(
                            f"mcp_{peer.selection}_requires_pinned_tool",
                            f"Host verified {peer.mcp_version} admission for {peer.mcp_tool} with {peer.mcp_argument}",
                        )
                        if not isinstance(peer.mcp_pattern, str):
                            kind = "boolean" if isinstance(peer.mcp_pattern, bool) else "integer"
                            verified(
                                f"mcp_{peer.selection}_requires_{kind}",
                                f"Host verified the exact pinned MCP {kind} and refused a different schema",
                            )
                    if peer.mcp_arguments is not None:
                        for rejected in ("optional-argument", "extra-argument"):
                            check_mcp_peer(host, guest, bytearray(), credentials=credentials, profile=peer,
                                           operation="mcp-call", case=rejected, cached=True)
                        if peer.mcp_version == "2026-07-28":
                            check_mcp_peer(host, guest, bytearray(), credentials=credentials, profile=peer,
                                           operation="mcp-call", case="duplicate-argument-header", cached=True)
                        verified(
                            f"mcp_{peer.selection}_requires_both_arguments",
                            "Host verified both pinned MCP arguments and rejected a different contract",
                        )
                    if peer.mcp_result_max_bytes is not None:
                        check_mcp_result_limit(host, guest, credentials=credentials, profile=peer)
                    if peer.mcp_resource is not None:
                        check_mcp_result_limit(host, guest, credentials=credentials, profile=peer, operation="mcp-read")
                        rejections = ["missing-grant", "guest-only", "resource-wrong-uri",
                                      "resource-blob", "resource-multiple", "resource-token-echo"]
                        rejections.append("resource-no-capability" if peer.mcp_version == "2025-11-25" else "input-required")
                        for rejected in rejections:
                            check_mcp_peer(host, guest, bytearray(), credentials=credentials, profile=peer,
                                           operation="mcp-read", case=rejected, cached=True)
                        verified(
                            f"mcp_{peer.selection}_resource_scope",
                            f"Host verified {peer.mcp_version} resource grant, URI, text and credentials",
                        )
                if profile.mcp_resource is None:
                    denied = guest_command(guest, "goal create --allow-mcp-read")
                    if b"cannot create goal" not in denied.splitlines() or select([host], [], [], 0.1)[0]:
                        raise RuntimeError("The primary peer admitted a resource read without a configured URI")

            boot(image, extra_args=args, verify=check_peers)
            original_peers = 2 + sum(peer.selection in ("tertiary", "quaternary") for peer, _, _ in additional)
            verified(
                f"https_{original_peers}_peers_after_exhaustion",
                f"Host verified the original {original_peers} peer scopes and a fresh goal after exhaustion",
            )
            if 2 + len(additional) == len(NETWORK_PEERS):
                verified("https_eight_peer_scopes", "Host verified all eight configured peer scopes")
            boot(image, extra_args=args,
                 verify=partial(check_mcp_peer, credentials=secondary_leaf, profile=secondary,
                                operation="mcp-call", case="missing-grant"))
            verified(
                "mcp_secondary_requires_grant",
                "Host verified a secondary selection still requires the call grant",
            )
            boot(image, extra_args=args,
                 verify=partial(check_dns_failure, profile=secondary, operation="mcp-call",
                                case="outside-grant", outside_address=profile.peer_ip))
            verified(
                "mcp_secondary_rejects_primary_address",
                "Host verified the secondary rejects the primary's DNS address",
            )
            boot(image, extra_args=args,
                 verify=partial(check_mcp_certificate_denial, credentials=wrong_ca, profile=secondary))
            verified(
                "mcp_secondary_rejects_primary_ca",
                "Host verified the secondary rejects the primary's CA",
            )
            for peer, credentials, _ in additional:
                if peer.mcp_resource is not None:
                    limit = peer.mcp_resource[1]
                    ending = "\n" if peer.mcp_version == "2026-07-28" else ""
                    body_bytes = limit - len(ending)
                    reply = "λ" * (body_bytes // 2) + "x" * (body_bytes % 2) + ending
                    profile_with_reply = peer._replace(result_text=reply)
                    completed = check_native_checkpoint(
                        image, journals, args, credentials=credentials, profile=profile_with_reply,
                        case="at-result-limit", operation="mcp-read", writable_pages=256,
                    )
                    receipt = native_checkpoint_receipt(completed)
                    if (receipt.get("checkpoint_operation") != "mcp-read" or receipt["peer"] != peer.selection
                            or receipt.get("reply_sha256") != sha256(reply.encode()).hexdigest()):
                        raise RuntimeError("The retained resource journal differs from the verified reply")
                    if peer.mcp_version == "2026-07-28":
                        worker = build_cargo_example(files / "external", "read_grant", target=target_triple)
                        check_native_checkpoint(
                            image, journals, args, credentials=credentials, profile=profile_with_reply,
                            worker=worker, case="rpc-error-read", operation="mcp-read",
                        )
                if peer.selection not in ("quaternary", "peer8"):
                    continue
                wrong_peer_ca = leaf(f"wrong-{peer.selection}-ca", peer.hostname, "fixture", 3)
                boot(image, extra_args=args,
                     verify=partial(check_dns_failure, profile=peer, operation="mcp-call",
                                    case="outside-grant", outside_address=profile.peer_ip))
                boot(image, extra_args=args,
                     verify=partial(check_mcp_certificate_denial, credentials=wrong_peer_ca, profile=peer))
                slot = "fourth_peer" if peer.selection == "quaternary" else "eighth_peer"
                verified(
                    f"mcp_{slot}_rejects_primary_address_and_ca",
                    f"Host verified that {peer.selection} rejects the primary address and CA",
                )
                if peer.selection == "peer8":
                    completed = check_native_checkpoint(image, journals, args, credentials=credentials, profile=peer)
                    receipt = native_checkpoint_receipt(completed)
                    if (receipt["peer"] != peer.selection or
                            receipt.get("reply_sha256") != sha256(peer.result_text.encode()).hexdigest()):
                        raise RuntimeError("The retained journal differs from the eighth peer's reply")
                    verified("checkpoint_eighth_peer", "Host verified the recovered eighth-peer MCP journal")
            if additional:
                check_https_with_journals(image, journals, args, credentials=secondary_leaf, profile=secondary)
            if secondary.ollama_model is not None:
                boot(image, extra_args=args, verify=partial(check_native_model, credentials=secondary_leaf, profile=secondary))
                check_native_model_checkpoint(image, journals, args, credentials=secondary_leaf, profile=secondary)
            if secondary.mcp_version == "2026-07-28":
                for operation, case in (
                    ("mcp-init", "complete"), ("mcp-init", "unsupported-version"),
                    ("mcp-list", "paginated"), ("mcp-list", "unexpected-session"),
                    ("mcp-call", "input-required"), ("mcp-call", "annotated-pattern"),
                    ("mcp-call", "input-required-malformed"), ("mcp-call", "input-required-incomplete"),
                    ("mcp-call", "invalid-pattern-header"), ("mcp-call", "bearer"),
                    ("mcp-call", "token-in-result"), ("mcp-call", "rate-limited-call"),
                    ("mcp-call", "redirected-call"),
                    ("mcp-call", "forbidden-call"),
                    ("mcp-call", "tool-error"),
                    ("mcp-init", "rpc-error-discover"), ("mcp-call", "rpc-error-call"),
                ):
                    boot(image, extra_args=args,
                         verify=partial(check_mcp_peer, credentials=secondary_leaf, profile=secondary,
                                        operation=operation, case=case))
                    verified(
                        f"mcp_modern_{operation}_{case}",
                        f"Host verified MCP 2026-07-28 {operation} case {case}",
                    )
            return

        if routed:
            args = system_rng + rtc(now)
            boot(image, extra_args=args,
                 verify=partial(check_tls_peer, credentials=valid, profile=profile, case="complete"))
            verified("https_routed_get", "Host verified routed HTTPS GET")
            for case in ("complete", "missing-grant"):
                boot(image, extra_args=args,
                     verify=partial(check_mcp_peer, credentials=valid, profile=profile,
                                    operation="mcp-call", case=case))
                verified(f"mcp_routed_{case}", f"Host verified routed MCP {case}")
            boot(image, extra_args=args,
                 verify=partial(check_dns_failure, profile=profile, operation="mcp-call",
                                case="outside-grant"))
            verified(
                "mcp_routed_rejects_dns_address",
                "Host verified routed MCP stops at DNS for an unapproved address",
            )
            untrusted = leaf("untrusted", profile.hostname, "other", 1)
            boot(image, extra_args=args,
                 verify=partial(check_mcp_certificate_denial, credentials=untrusted, profile=profile))
            verified(
                "mcp_routed_rejects_untrusted_ca",
                "Host verified routed MCP rejects the untrusted CA before any POST",
            )
            check_native_checkpoints(image, files, args, journals=journals, credentials=valid, profile=profile)
            return

        if mcp_operation:
            if mcp_operation == "mcp-call":
                boot(image, extra_args=system_rng + rtc(now), verify=check_unconfigured_peer)
                verified(
                    "mcp_rejects_unconfigured_peer",
                    "Host verified goal creation rejects unconfigured peer slots",
                )
                boot(image, extra_args=system_rng + rtc(now),
                     verify=partial(check_native_organizer, credentials=valid, profile=profile))
                verified(
                    "mcp_organizer_requires_both_searches",
                    "Host verified the native organizer requires both searches before review",
                )
                cargo_target = files / "external"
                worker = build_cargo_example(cargo_target, "read_grant", target=target_triple)
                digest = sha256(worker.read_bytes()).hexdigest()

                def verify_external(host, guest, log):
                    for case in ("missing-grant", "guest-only", "complete"):
                        check_mcp_peer(host, guest, log, credentials=valid, case=case, operation=mcp_operation,
                                       program="external", agent_digest=digest)

                boot(image, extra_args=system_rng + rtc(now) + ("-initrd", worker_archive(files, worker)),
                     verify=verify_external)
                verified(
                    "mcp_independent_agent_digest",
                    "Host verified native MCP authorization and result for a pinned independent ELF",
                )
                boot(organizer_policy_image, extra_args=system_rng + rtc(now),
                     verify=partial(check_native_organizer, credentials=valid, profile=profile,
                                    early_attempts=True, reflex_revocation=True))
                verified(
                    "mcp_organizer_denial_reflex_revokes_grant",
                    "Host verified the native denial reflex revokes an in-flight organizer's grant",
                )
                check_independent_organizer(image, files, system_rng + rtc(now), journals=journals,
                                            credentials=valid, profile=profile)
                verified(
                    "mcp_independent_organizer_and_reviewer",
                    "Host verified independent native organizer and reviewer ELF programs",
                )
                boot(organizer_policy_image, extra_args=system_rng + rtc(now),
                     verify=partial(check_native_organizer, credentials=valid, profile=profile, early_attempts=True))
                verified(
                    "mcp_organizer_rejects_early_tool_and_stage",
                    "Host verified early native tool and staging requests are denied",
                )
            cases = {
                "mcp-init": ("complete", "session-restored-notification", "missing-grant", "wrong-id", "wrong-version",
                             "cancelled", "nonempty-accepted", "duplicate-session", "session-changed",
                             "rpc-error-initialize"),
                "mcp-list": ("complete", "missing-grant", "wrong-version", "list-wrong-id",
                             "wrong-schema", "missing-search", "cancelled", "page-limit",
                             "invalid-cursor", "oversized-cursor", "rpc-error-list"),
                "mcp-call": ("complete", "stateful", "wide-catalog", "duplicate-search",
                             "paginated", "cross-page-duplicate", "chunked", "informational",
                             "sse", "sse-duplicate", "sse-incomplete", "sse-notifications", "sse-request",
                             "session-restored-list", "session-expired-list", "session-expired-call",
                             "stateless-not-found", "authentication-required-list", "authentication-required-call",
                             "rate-limited-list", "rate-limited-call",
                             "bearer", "token-in-result", "redirected-call", "forbidden-call",
                             "unsupported-encoding",
                             "rpc-error-list", "rpc-error-call", "rpc-error-wrong-id", "rpc-error-malformed",
                             "missing-grant", "guest-only", "wrong-schema", "call-wrong-id",
                             "tool-error", "tool-error-bad-content", "max-result", "oversized", "control-text",
                             "unicode-result", "unicode-control", "unicode-linebreak",
                             "short-budget", "cancelled", "late-response"),
            }
            label = {"mcp-init": "initialization", "mcp-list": "discovery",
                     "mcp-call": "invocation"}[mcp_operation]
            for case in cases[mcp_operation]:
                if case == "session-restored-list":
                    verify = partial(check_mcp_renewal, credentials=valid, operation=mcp_operation)
                else:
                    verify = partial(check_mcp_peer, credentials=valid, case=case, operation=mcp_operation)
                boot(image, extra_args=system_rng + rtc(now), verify=verify)
                verified(f"mcp_{label}_{case}", f"Host verified MCP {label} case {case}")
            return

        wrong_name = leaf("wrong-name", "other.clavenar.test", "fixture", 2)
        other_ca = leaf("other-ca", "probe.clavenar.test", "other", 1)
        for label, credentials, time in (
            ("expired certificate", valid, now + timedelta(days=3)),
            ("wrong certificate name", wrong_name, now),
            ("untrusted CA", other_ca, now),
        ):
            boot(image, extra_args=system_rng + rtc(time),
                 verify=partial(check_tls_peer, credentials=credentials, case="rejected"))
            verified(
                f"tls_rejects_{label.lower().replace(' ', '_')}",
                f"Host verified TLS rejected the {label} before HTTP",
            )

        def chained_leaf(authority, depth):
            issuer = authority
            intermediates = []
            extensions = files / "intermediate.conf"
            for remaining in reversed(range(depth)):
                subject = f"{authority}-d{depth}-issuer-{remaining}"
                csr, pem, key = (files / f"{subject}.{suffix}" for suffix in ("csr", "pem", "key"))
                openssl("req", "-new", *keygen, "-subj", f"/CN={subject}", "-keyout", key, "-out", csr)
                extensions.write_text(f"basicConstraints=critical,CA:TRUE,pathlen:{remaining}\n"
                                      "keyUsage=critical,keyCertSign,cRLSign\n")
                openssl("x509", "-req", "-in", csr, "-CA", files / f"{issuer}.pem",
                        "-CAkey", files / f"{issuer}.key", "-set_serial", str(10 * depth + remaining),
                        "-days", "3", "-sha256", "-extfile", extensions, "-out", pem)
                issuer = subject
                intermediates.append(pem.read_bytes())
            certificate, key = leaf(f"{issuer}-leaf", profile.hostname, issuer, 4)
            chain = files / f"{issuer}-chain.pem"
            chain.write_bytes(certificate.read_bytes() + b"".join(reversed(intermediates)))
            return chain, key

        for authority, depth, case in (
            ("fixture", 1, "complete"), ("other", 1, "rejected"),
            ("fixture", 2, "complete"), ("other", 2, "rejected"), ("fixture", 3, "rejected"),
        ):
            credentials = chained_leaf(authority, depth)
            boot(image, extra_args=system_rng + rtc(datetime.now(timezone.utc)),
                 verify=partial(check_tls_peer, credentials=credentials, case=case))
            verified(
                f"tls_chain_{depth}_{authority}_{case}",
                f"Host verified {depth}-intermediate chain with {authority} CA is {case}",
            )
            if authority == "fixture" and depth == 2:
                chain, key = credentials
                for appended, expected in (("fixture", "complete"), ("other", "rejected")):
                    combined = files / f"chain-with-{appended}-ca.pem"
                    combined.write_bytes(chain.read_bytes() + (files / f"{appended}.pem").read_bytes())
                    boot(image, extra_args=system_rng + rtc(datetime.now(timezone.utc)),
                         verify=partial(check_tls_peer, credentials=(combined, key), case=expected))
                    verified(
                        f"tls_chain_appended_{appended}_{expected}",
                        f"Host verified the two-intermediate chain with appended {appended} CA is {expected}",
                    )

        trace = files / "https-wait-interrupts.log"

        def check_guest_only_then_get(host, guest, log):
            tx_limit = 32768
            for operation in ("https-probe", "mcp-init", "mcp-list", "mcp-call"):
                check_egress_denial(host, guest, log, operation=operation, tx_limit=tx_limit)
                verified(
                    f"guest_only_{operation}_zero_frames",
                    f"Host verified guest-only {operation} sent zero frames",
                )
            link = CountingLink(host)
            budget = check_tls_peer(link, guest, log, credentials=valid, case="complete", tx_limit=tx_limit,
                                    before_dns_answer=partial(check_https_result_idle, guest, trace))
            require_transmit_balance(budget, link.guest_bytes, tx_limit)
            saved = guest_command(guest, "goal budget --last-closed")
            require_transmit_balance(saved, link.guest_bytes, tx_limit)
            require_receive_balance(budget, link.host_bytes)
            require_receive_balance(saved, link.host_bytes)
            log.extend(saved)

        interrupt_trace = scheduler_trace(trace, legacy_timer=True)
        boot(image, extra_args=system_rng + rtc(now) + interrupt_trace, verify=check_guest_only_then_get)
        verified(
            "https_closed_goal_link_accounting",
            "Host verified both HTTPS byte counts against link traffic after goal close",
        )

        def check_receive_limit(host, guest, log):
            check_tls_peer(host, guest, log, credentials=valid, case="complete")
            check_https_receive_limit(host, guest, log, credentials=valid, profile=profile)

        boot(image, extra_args=system_rng + rtc(now), verify=check_receive_limit)
        verified(
            "https_rx_drops_frame_and_recovers",
            "Host verified the receive budget dropped the next frame and a fresh goal could connect",
        )

        for command, expected in (("wait hello", b"hello exited 0x0000000000000001"),
                                  ("recv hello", b"HTTPS probe DNS lookup failed"),
                                  ("event", b"hello exited")):
            boot(image, extra_args=system_rng + rtc(now),
                 verify=partial(check_https_parent_wait, command=command, expected=expected))
            verified(
                f"https_parent_{command.split()[0]}_wakeup",
                f"Host verified {command!r} wakes when the HTTPS child finishes DNS",
            )

        for case in ("malformed", "truncated", "wrong-body", "conflicting-framing",
                     "chunked-too-large", "chunked-bad-delimiter", "informational-framing",
                     "too-many-informational", "unexpected-upgrade", "large-record",
                     "authentication-required", "missing-challenge", "rate-limited", "redirect-denied",
                     "forbidden", "unsupported-encoding"):
            boot(image, extra_args=system_rng + rtc(now),
                 verify=partial(check_tls_peer, credentials=valid, case=case))
            verified(f"https_response_{case}", f"Host verified HTTPS response case {case}")

        boot(image, extra_args=system_rng + rtc(now),
             verify=partial(check_tls_peer, credentials=valid, case="complete", alpn=True))
        verified("tls_alpn_http1", "Host verified HTTP/1.1 application protocol negotiation")
        boot(image, extra_args=system_rng + rtc(now),
             verify=partial(check_tls_peer, credentials=valid, case="complete", reply_limit=23))
        verified(
            "https_response_reply_budget",
            "Host verified the authenticated GET body respects the agent reply budget",
        )

        def check_stalled_then_get(host, guest, log):
            check_tls_peer(host, guest, log, credentials=valid, case="stalled")
            check_tls_peer(host, guest, log, credentials=valid, case="complete", cached=True)
            if b"netd restart" in log:
                raise RuntimeError("Expected netd to clean up after the peer stalled")

        boot(image, extra_args=system_rng + rtc(now), verify=check_stalled_then_get)
        verified(
            "https_service_timeout_cleanup",
            "Host verified HTTPS timeout cleanup and a fresh GET on the same service",
        )
        verified(
            "https_connects_to_approved_dns_answer",
            "Host verified HTTPS connects to the DNS answer at 192.0.2.3",
        )

        for case in ("nxdomain", "unusable", "outside-grant", "silent"):
            boot(image, extra_args=system_rng + rtc(now),
                 verify=partial(check_dns_failure, case=case))
            verified(f"dns_failure_{case}", f"Host verified DNS failure case {case}")

        for grant in (False, True):
            boot(image, extra_args=system_rng + rtc(now),
                 verify=partial(check_https_authority, grant=grant))
        verified(
            "https_grant_and_goal_deadline",
            "Host verified HTTPS grant denial and the earlier goal deadline",
        )

        boot(image, extra_args=system_rng + rtc(now),
             verify=partial(check_tls_peer, credentials=valid, case="cancelled"))
        verified(
            "https_cancellation_rejects_stale_reply",
            "Host verified cancellation, stale reply rejection and a fresh HTTPS goal",
        )

        for reason, args in (
            ("entropy", rtc(now)),
            ("clock", system_rng + ("-rtc", "base=1969-12-31T23:59:30,clock=vm")),
        ):
            boot(image, extra_args=args, verify=partial(check_tls_prerequisite, reason=reason))
            verified(
                f"tls_requires_{reason}",
                f"Host verified TLS refuses to connect without {reason}",
            )


def run_mode(mode):
    if mode == "ethernet":
        image = build_kernel("target")
        boot(image, exercise_network=True)
        verified(
            "ethernet_arp_icmp_udp_tcp",
            "Host verified Ethernet probes, ARP, ICMP, UDP and TCP echo after clsh>",
        )
        boot(image)
        verified("silent_ethernet_peer_boot", "Silent peer reached clsh>")
        with TemporaryDirectory(prefix="clavenar-netd-idle-") as directory:
            trace = Path(directory) / "interrupts.log"
            if arch == "amd64":
                # KVM handles guest SYSCALL and the local APIC in the host kernel.
                # A fixture-only debug port observes the same events under both accelerators.
                image = build_kernel("target/pc-scheduler-trace", feature="qemu-scheduler-trace")
            boot(image, extra_args=scheduler_trace(trace), verify=partial(check_parked_netd, trace=trace))
        verified(
            "ethernet_idle_netd_and_shell_deadline",
            "Host verified netd echoes and parks while the shell waits for deadline cancellation",
        )
    elif mode == "tls-smoke":
        check_tls(smoke=True)
    elif mode == "netd-restart-smoke":
        check_tls(restart="smoke")
    elif mode == "netd-restart-budget":
        check_tls(restart="budget")
    elif mode == "netd-restart-cleanup":
        check_tls(restart="cleanup")
    elif mode == "netd-restart-entropy":
        check_tls(restart="entropy")
    elif mode == "netd-restart":
        check_tls(restart=True)
    elif mode == "mcp-routed":
        check_tls(mcp_operation="mcp-call", profile=routed_https)
    elif mode == "mcp-packaged":
        check_tls(profile=routed_https, packaged=True)
    elif mode == "mcp-peers":
        check_tls(mcp_operation="mcp-call", profile=routed_https,
                  secondary=secondary_https._replace(ollama_model="qwen2.5:0.5b"),
                  extra_peers=(tertiary_https, quaternary_https, *extended_https_peers))
    elif mode == "mcp-modern":
        check_tls(mcp_operation="mcp-call", profile=routed_https, secondary=modern_https)
        check_tls(mcp_operation="mcp-call", profile=routed_https, secondary=authenticated_https,
                  pin_secondary=True)
    elif mode in ("tls", "mcp", "mcp-list", "mcp-call"):
        operation = {"tls": None, "mcp": "mcp-init", "mcp-list": "mcp-list", "mcp-call": "mcp-call"}[mode]
        check_tls(mcp_operation=operation)
    else:
        image = build_kernel("target/http-probe", feature="http-probe")
        if mode == "rtc":
            check_rtc(image)
        elif mode == "rng":
            check_rng(image)
        else:
            for case in ("complete", "truncated", "chunked", "chunked-truncated", "informational",
                         "identity", "unsupported-encoding", "silent"):
                boot(image, http_case=case)
            verified(
                "http_framing_body_and_timeout",
                "Host verified HTTP requests, response framing, content encoding, truncation and timeout",
            )


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="For the MCP modes, start mcp_fixture.py on 127.0.0.1:8765 first.",
    )
    parser.add_argument("mode", nargs="?", default="ethernet", choices=MODES,
                        help="walkthrough to run (default: ethernet)")
    run_mode(parser.parse_args().mode)


if __name__ == "__main__":
    main()
