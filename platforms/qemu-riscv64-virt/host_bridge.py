"""Launch Clavenar in QEMU with journaled planning and read-only host tools."""

import argparse
from collections.abc import Callable
from contextlib import ExitStack, closing
from functools import partial
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
from shutil import which
import socket
import sqlite3
from stat import S_ISFIFO
import subprocess
import sys
from tempfile import TemporaryDirectory
from typing import BinaryIO, NamedTuple
from uuid import uuid4

from boot_bundle import boot_bundle, command_boot_archive, load_publisher_key, native_bundle_directory
from boot_images import digest_argument, snapshot, verify_sealed_boot_file
from bridge_protocol import (
    BUDGET_EXHAUSTED, CHECKPOINT_LOOKUP, CHECKPOINT_SEARCH, COMBINED_PLAN, COMBINED_TOOL,
    HostRequest, INVALID_REPLY, MCP_SEARCH, MOCK_GREETING, MODEL_GREETING, ORGANIZER_MCP_PLAN,
    ORGANIZER_MCP_TOOL, ORGANIZER_PLAN,
    OUTCOME_UNKNOWN, REQUEST_SIZES, Reply, SEARCH_GREETING, SERVICE_UNAVAILABLE, SKIP, TOOL_OK,
    TOOL_RESULT_BYTES, decode_request, encode_reply, valid_tool_text,
)
from machine_checkpoint import (
    EMPTY_CHECKPOINT, MODEL_PLAN, checkpoint_image, checkpoint_seed, claim_checkpoint,
    local_checkpoint_policy, native_checkpoint_seed, reconcile_checkpoint,
)
from machine_artifact import (
    EMPTY_EXTENDED_TREE, EXTENDED_TREE, added_file, approved_seed, approved_tree_seed, artifact_path,
    cancel_and_revoke, decide_artifact, decide_tree, deleted_file, export_artifact, export_tree,
    export_tree_file, load_base, model_publication_checkpoint, owner_status, renamed_files,
    replaced_file, select_tree_file, tree_base, tree_inventory,
)
from machine_checkpoint_backup import backup_native_checkpoint, restore_native_backup, verify_native_backup
from machine_tree_backup import backup_tree, prune_tree_history, restore_tree_backup, upgrade_tree, verify_tree_backup
from native_tap import tap_descriptor, tap_name, validate_tap
from machine_record import MachineRecord
from machine_resources import Limits, systemd_parent
from machine_goal import (
    COUNTER_GUEST_FILE, DEFINITIONS, INPUT_METRICS, MEASURE_INPUT_GOAL, NATIVE_CHECKPOINT_GOAL, NATIVE_INSPECT_GOAL,
    NATIVE_GOALS, NATIVE_ORGANIZER_GOAL, READ_ONLY_RECOVERY_GOALS,
    RECOVERY_GOALS, SERVICE_MODES, UPDATE_TREE_GOAL, WASI_COMMAND_GOAL, goal_from_spec, default_goal,
    public_rank_result, public_wasi_result, read_goal_spec,
)
from machine_lease import notify_ready, owned_command, receive_secret_initrd_digest, supervise
from firecracker_native import MAX_FIRECRACKER_BYTES, run_firecracker
from mcp_backend import search_fixture
from ollama_backend import (
    COMBINED_MESSAGES, GREETING_MESSAGES, MAX_TOKENS, ORGANIZER_MCP_MESSAGES, ORGANIZER_MESSAGES,
    TokenUsage, choose_action,
)
from qemu_native import (
    MAX_QBOOT_BYTES, MODERN_MMIO_ARGS, NETWORK_PEERS, QBOOT_ROM, RV64_VECTOR_WIDTHS, TARGETS,
    UNLEASHED_SD_HARTS, UNLEASHED_SD_MEMORY_MIB,
    kernel_path, machine, sd_arguments, uboot_arguments, uefi_arguments, unleashed_gem_boot_data,
    virtio, worker_console,
)
from qemu_monitor import qemu_cpu_measurement, qmp_connection
from release_qualification import (
    measured_digest, qualified_qemu_cpu, qualified_qemu_digest, qualified_snapshot_digest, qualified_unleashed_qemu_digest,
    read_signed_qualification, stage_qualified_archive,
    verify_native_qualification,
)
from release_withdrawals import add_withdrawal_options, load_withdrawals
from uboot_media import VOLUME_BYTES, gem_boot_options, verify_payloads as verify_uboot, verify_sd_input
from uefi_media import verify_payloads
from unleashed_sd import (
    SD_BYTES, SD_PRIVATE_COPY, SD_SPL, SPL_MAX_BYTES,
    boot_firmware as unleashed_sd_firmware, confirm_derived_tree, derived_tree_firmware, read_writable_tree,
    tree_journal_receipt, verify_image as verify_unleashed_sd,
)
from replay_backend import ReplayJournal, journal_files, load_goal_replay

KERNEL = kernel_path("rv64")
JOURNAL = Path("target/host-bridge.sqlite3")
REPLAY_JOURNAL = Path("target/host-bridge-replay.sqlite3")
SOCKET_TIMEOUT = 5
CHECKPOINT_HEADER = b"CLVHCP01"
CHECKPOINT_SECTOR_BYTES = 512

MOCK_MAX_UNITS = 2
MOCK_USED_UNITS = 1
MOCK_ACTIONS = {"search": SEARCH_GREETING, "invalid-plan": INVALID_REPLY, "silent-plan": None}
PROBE_REPLIES = {"probe-only": b"PONG", "invalid-probe": b"PONX", "silent-probe": b""}


class RequestResult(NamedTuple):
    reply: Reply
    usage: int | TokenUsage


RequestRunner = Callable[[str], RequestResult | None]


class Service(NamedTuple):
    run: RequestRunner
    max_units: int


class BootIdentity(NamedTuple):
    architecture: str
    accelerator: str
    kernel_sha256: str
    initrd_sha256: str | None
    firmware: dict | None = None
    board: str | None = None
    qemu_sha256: str | None = None
    opensbi_sha256: str | None = None
    firecracker_sha256: str | None = None


class Journal:
    def __init__(self, db: sqlite3.Connection):
        self.db = db
        (mode,) = db.execute("PRAGMA journal_mode = WAL").fetchone()
        if mode != "wal":
            raise RuntimeError("could not enable WAL for the host journal")
        db.executescript("""
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY NOT NULL,
                budget_units INTEGER NOT NULL CHECK (budget_units >= 0)
            );
            CREATE TABLE IF NOT EXISTS machine_boots (
                session_id TEXT PRIMARY KEY NOT NULL REFERENCES sessions(id),
                architecture TEXT NOT NULL,
                accelerator TEXT NOT NULL,
                kernel_sha256 TEXT NOT NULL CHECK (length(kernel_sha256) = 64),
                initrd_sha256 TEXT CHECK (length(initrd_sha256) = 64)
            );
            CREATE TABLE IF NOT EXISTS machine_leases (
                session_id TEXT PRIMARY KEY NOT NULL REFERENCES sessions(id),
                machine_id TEXT NOT NULL UNIQUE CHECK (length(machine_id) = 32)
            );
            CREATE TABLE IF NOT EXISTS requests (
                session_id TEXT NOT NULL REFERENCES sessions(id),
                request_id TEXT NOT NULL,
                selector INTEGER,
                state TEXT NOT NULL,
                max_units INTEGER NOT NULL CHECK (max_units > 0),
                used_units INTEGER NOT NULL DEFAULT 0
                    CHECK (used_units BETWEEN 0 AND max_units),
                reply INTEGER CHECK (reply BETWEEN 0 AND 255),
                PRIMARY KEY (session_id, request_id),
                CHECK (
                    (state = 'in_flight' AND used_units = 0 AND reply IS NULL)
                    OR (state = 'denied' AND used_units = 0 AND reply IS 0)
                    OR (state = 'settled' AND reply IS NOT NULL AND reply > 0)
                )
            );
            CREATE TABLE IF NOT EXISTS model_sessions (
                session_id TEXT PRIMARY KEY NOT NULL REFERENCES sessions(id),
                model TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS token_usage (
                session_id TEXT NOT NULL REFERENCES model_sessions(session_id),
                request_id TEXT NOT NULL,
                prompt_tokens INTEGER NOT NULL CHECK (prompt_tokens >= 0),
                generation_tokens INTEGER NOT NULL CHECK (generation_tokens >= 0),
                PRIMARY KEY (session_id, request_id),
                FOREIGN KEY (session_id, request_id) REFERENCES requests(session_id, request_id)
            );
            CREATE TABLE IF NOT EXISTS mcp_calls (
                session_id TEXT NOT NULL,
                request_id TEXT NOT NULL,
                goal_id TEXT NOT NULL,
                result BLOB CHECK (length(result) <= 20),
                PRIMARY KEY (session_id, request_id),
                FOREIGN KEY (session_id, request_id) REFERENCES requests(session_id, request_id)
            );
            CREATE TABLE IF NOT EXISTS mcp_budgets (
                session_id TEXT PRIMARY KEY NOT NULL REFERENCES sessions(id),
                budget_calls INTEGER NOT NULL CHECK (budget_calls >= 0)
            );
            CREATE TABLE IF NOT EXISTS request_owners (
                session_id TEXT NOT NULL,
                request_id TEXT NOT NULL,
                goal_id TEXT NOT NULL,
                launch_id TEXT NOT NULL,
                PRIMARY KEY (session_id, request_id),
                FOREIGN KEY (session_id, request_id) REFERENCES requests(session_id, request_id)
            );
            CREATE TABLE IF NOT EXISTS checkpoint_calls (
                session_id TEXT PRIMARY KEY NOT NULL,
                request_id TEXT NOT NULL,
                FOREIGN KEY (session_id, request_id) REFERENCES mcp_calls(session_id, request_id)
            );
        """)
        # Older recordings remain readable with a NULL selector on existing rows.
        with db:
            db.execute("BEGIN IMMEDIATE")
            column = db.execute(
                "SELECT 1 FROM pragma_table_info('requests') WHERE name = 'selector'"
            ).fetchone()
            if column is None:
                db.execute("ALTER TABLE requests ADD COLUMN selector INTEGER")

    def create_session(
        self, session: str, budget_units: int, model: str | None, budget_calls: int | None,
        *, boot_identity: BootIdentity | None = None,
    ) -> None:
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute(
                "INSERT INTO sessions (id, budget_units) VALUES (?, ?)",
                (session, budget_units),
            )
            if boot_identity is not None:
                self.db.execute(
                    "INSERT INTO machine_boots VALUES (?, ?, ?, ?, ?)",
                    (session, boot_identity.architecture, boot_identity.accelerator,
                     boot_identity.kernel_sha256, boot_identity.initrd_sha256),
                )
            machine_id = os.environ.get("CLV_MACHINE_OWNER_ID") if os.getenv("CLV_LEASED_WORKER") == "1" else None
            if machine_id is not None:
                self.db.execute("INSERT INTO machine_leases VALUES (?, ?)", (session, machine_id))
            if model is not None:
                self.db.execute(
                    "INSERT INTO model_sessions (session_id, model) VALUES (?, ?)",
                    (session, model),
                )
            if budget_calls is not None:
                self.db.execute(
                    "INSERT INTO mcp_budgets (session_id, budget_calls) VALUES (?, ?)",
                    (session, budget_calls),
                )

    def handle_request(
        self,
        session: str,
        request: HostRequest,
        service: Service,
    ) -> Reply | None:
        # Store unsigned wire IDs as fixed-width hex for SQLite and host inspection.
        key = (session, f"{request.request_id:016x}")
        goal = None if request.goal_id is None else f"{request.goal_id:016x}"
        launch = None if request.launch_id is None else f"{request.launch_id:016x}"
        tool_goal = goal if request.is_tool else None
        owner_goal = goal if launch is not None else None
        max_units = service.max_units
        checkpoint = request.selector == CHECKPOINT_SEARCH
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if checkpoint and self.db.execute(
                "SELECT 1 FROM checkpoint_calls WHERE session_id = ?", (session,)
            ).fetchone() is not None:
                return None
            stored = self.db.execute(
                """
                SELECT selector, reply, result, mcp_calls.goal_id, request_owners.goal_id, launch_id
                FROM requests
                LEFT JOIN mcp_calls USING (session_id, request_id)
                LEFT JOIN request_owners USING (session_id, request_id)
                WHERE requests.session_id = ? AND requests.request_id = ?
                """,
                key,
            ).fetchone()
            if stored is not None:
                selector, status, data, *stored_owner = stored
                if selector != request.selector or stored_owner != [tool_goal, owner_goal, launch]:
                    raise ValueError("repeated host request changed its owner or service")
                return None if status is None else Reply(status, data or b"")

            remaining = self.db.execute(
                """
                SELECT (CASE WHEN :tool THEN COALESCE(budget_calls, budget_units)
                             ELSE budget_units END) - (
                    SELECT COALESCE(SUM(
                        CASE WHEN state = 'in_flight' THEN max_units ELSE used_units END
                    ), 0)
                    FROM requests LEFT JOIN mcp_calls USING (session_id, request_id)
                    WHERE requests.session_id = :session
                      AND (mcp_calls.request_id IS NOT NULL) = :tool
                )
                FROM sessions LEFT JOIN mcp_budgets ON id = session_id
                WHERE id = :session
                """,
                {"session": session, "tool": request.is_tool},
            ).fetchone()
            if remaining is None:
                raise ValueError("unknown VM session")
            can_dispatch = remaining[0] >= max_units
            state, status = ("in_flight", None) if can_dispatch else ("denied", BUDGET_EXHAUSTED)
            self.db.execute(
                """
                INSERT INTO requests (session_id, request_id, selector, state, max_units, reply)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (*key, request.selector, state, max_units, status),
            )
            if tool_goal is not None:
                self.db.execute(
                    "INSERT INTO mcp_calls (session_id, request_id, goal_id) VALUES (?, ?, ?)",
                    (*key, tool_goal),
                )
            if checkpoint:
                self.db.execute(
                    "INSERT INTO checkpoint_calls (session_id, request_id) VALUES (?, ?)", key
                )
            if launch is not None:
                self.db.execute(
                    "INSERT INTO request_owners (session_id, request_id, goal_id, launch_id) VALUES (?, ?, ?, ?)",
                    (*key, owner_goal, launch),
                )

        if not can_dispatch:
            return Reply(BUDGET_EXHAUSTED)

        # The reservation is committed before dispatch. An unknown outcome keeps it.
        result = service.run(f"{session}/{key[1]}")
        if result is None:
            return None

        reply, usage = result
        used = sum(usage) if isinstance(usage, TokenUsage) else usage
        if not (1 <= reply.status <= 255 and 0 <= used <= max_units):
            raise ValueError("host result falls outside its reservation or reply format")
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            updated = self.db.execute(
                """
                UPDATE requests SET state = 'settled', used_units = ?, reply = ?
                WHERE session_id = ? AND request_id = ? AND state = 'in_flight'
                """,
                (used, reply.status, *key),
            ).rowcount
            if updated != 1:
                raise RuntimeError("could not settle the host request reservation")
            if isinstance(usage, TokenUsage):
                self.db.execute(
                    """
                    INSERT INTO token_usage
                        (session_id, request_id, prompt_tokens, generation_tokens)
                    VALUES (?, ?, ?, ?)
                    """,
                    (*key, *usage),
                )
            if request.is_tool and reply.status == TOOL_OK:
                self.db.execute(
                    "UPDATE mcp_calls SET result = ? WHERE session_id = ? AND request_id = ?",
                    (reply.data, *key),
                )
        return reply


def run_ollama_plan(
    model: str, port: int, _operation_id: str, *, messages: list[dict[str, str]]
) -> RequestResult | None:
    result = choose_action(model, port, messages)
    if result is None:
        return None
    decision, usage = result
    actions = {"search": SEARCH_GREETING, "skip": SKIP, "unavailable": SERVICE_UNAVAILABLE}
    return RequestResult(Reply(actions.get(decision, INVALID_REPLY)), usage)


def run_mcp_search(port: int, operation_id: str) -> RequestResult | None:
    result = search_fixture(port, operation_id)
    if result is None:
        return None
    if result.used_calls == 0:
        reply = Reply(SERVICE_UNAVAILABLE)
    elif result.text is None:
        reply = Reply(INVALID_REPLY)
    else:
        reply = Reply(TOOL_OK, result.text)
    return RequestResult(reply, result.used_calls)


def handle_live_request(
    journal: Journal, session: str, services: dict[int, Service], request: HostRequest
) -> Reply | None:
    service = services.get(request.selector)
    if service is None:
        return Reply(SERVICE_UNAVAILABLE)
    reply = journal.handle_request(session, request, service)
    if reply is None and request.selector != MOCK_GREETING:
        return Reply(SERVICE_UNAVAILABLE)
    return reply


def lookup_checkpoint(db: sqlite3.Connection, session: str) -> Reply:
    # Recovery opens both current and pre-selector journals read-only.
    column = db.execute(
        "SELECT 1 FROM pragma_table_info('requests') WHERE name = 'selector'"
    ).fetchone()
    selector = "requests.selector" if column is not None else "NULL"
    row = db.execute(
        f"""
        SELECT {selector}, state, max_units, reply, used_units, result IS NULL,
               CASE WHEN length(result) <= ? THEN result END
        FROM checkpoint_calls
        JOIN requests USING (session_id, request_id)
        JOIN mcp_calls USING (session_id, request_id)
        WHERE session_id = ?
        """,
        (TOOL_RESULT_BYTES, session),
    ).fetchone()
    if row is None:
        return Reply(OUTCOME_UNKNOWN)
    service, state, limit, status, used_calls, absent, result = row
    if (
        service not in (None, CHECKPOINT_SEARCH) or limit != 1
        or type(status) is not int or type(used_calls) is not int
    ):
        return Reply(OUTCOME_UNKNOWN)

    outcome = (state, status, used_calls)
    if absent and outcome in (
        ("denied", BUDGET_EXHAUSTED, 0),
        ("settled", SERVICE_UNAVAILABLE, 0),
        ("settled", INVALID_REPLY, 1),
    ):
        return Reply(status, bytes([used_calls]))
    if outcome == ("settled", TOOL_OK, 1) and isinstance(result, bytes) and valid_tool_text(result):
        return Reply(status, b"\x01" + result)
    return Reply(OUTCOME_UNKNOWN)


def handle_checkpoint_request(
    db: sqlite3.Connection,
    session: str,
    request: HostRequest,
    dispatch: Callable[[HostRequest], None] | None = None,
) -> Reply | None:
    if request.selector == CHECKPOINT_LOOKUP:
        if request.operation != bytes.fromhex(session):
            return Reply(OUTCOME_UNKNOWN)
        return lookup_checkpoint(db, session)
    if request.selector == CHECKPOINT_SEARCH:
        if dispatch is not None and request.operation == bytes.fromhex(session):
            dispatch(request)
        return None
    return Reply(SERVICE_UNAVAILABLE)


def dispatch_checkpoint(journal: Journal, session: str, service: Service, request: HostRequest) -> None:
    journal.handle_request(session, request, service)
    receipt = lookup_checkpoint(journal.db, session)
    message = "outcome unknown" if receipt.status == OUTCOME_UNKNOWN else "receipt recorded"
    print(f"host checkpoint {session} {message}", file=sys.stderr, flush=True)


def create_checkpoint_disk(path: Path, session: str) -> None:
    # A live boot always starts with a fresh image and a fresh broker session.
    with path.open("xb") as disk:
        disk.write((CHECKPOINT_HEADER + bytes.fromhex(session)).ljust(CHECKPOINT_SECTOR_BYTES, b"\0"))
        disk.truncate(1024 * 1024)
        disk.flush()
        os.fsync(disk.fileno())


def checkpoint_session(path: Path) -> str:
    with path.open("rb") as disk:
        header = disk.read(CHECKPOINT_SECTOR_BYTES)
    operation = header[8:24]
    if (
        len(header) != CHECKPOINT_SECTOR_BYTES
        or not header.startswith(CHECKPOINT_HEADER)
        or not any(operation)
        or any(header[24:])
    ):
        raise ValueError("invalid host checkpoint disk header")
    return operation.hex()


def serve_requests(
    peer: socket.socket,
    wire: BinaryIO,
    handle: Callable[[HostRequest], Reply | None],
) -> None:
    while first := wire.read(1):
        length = first[0]
        if length not in REQUEST_SIZES:
            raise ValueError("invalid host request length")
        peer.settimeout(SOCKET_TIMEOUT)
        body = wire.read(length - 1)
        if len(body) != length - 1:
            raise ValueError("truncated host request")
        request = decode_request(first + body)
        reply = handle(request)
        if reply is not None:
            peer.sendall(encode_reply(request, reply))
        peer.settimeout(None)


def run_qemu(
    boot_reply: bytes,
    serve: Callable[[socket.socket, BinaryIO], None] | None = None,
    checkpoint_disk: Path | None = None,
    *,
    durable_disk: Path | None = None,
    kernel: Path = KERNEL,
    arch: str = "rv64",
    accel: str = "tcg",
    board: str | None = None,
    restricted: bool = False,
    standalone: bool = False,
    checkpoint_read_only: bool = False,
    durable_read_only: bool = False,
    native_tap: str | None = None,
    on_ready=None,
    session=None,
    initrd: Path | None = None,
    boot_files=None,
    memory_mib=128,
    qemu_executable=None,
    qemu_cpu_sha256=None,
    opensbi_firmware=None,
    qboot_firmware=None,
    rv64_vector_bits=None,
    sd_spl=None,
    sd_tcg_thread=None,
) -> int:
    if boot_files is None:
        boot_files = ["-kernel", str(kernel)]
        if initrd is not None:
            boot_files.extend(["-initrd", str(initrd)])
    drives = []
    for drive_id, image, read_only in (("rename", durable_disk, durable_read_only),
                                       ("checkpoint", checkpoint_disk, checkpoint_read_only)):
        if image is None:
            continue
        filename = str(image).replace(",", ",,")
        mode = ",readonly=on" if read_only else ""
        drives.extend([
            "-drive", f"file={filename},format=raw,if=none,id={drive_id},cache=writeback{mode}",
            "-device", virtio(arch, "blk", f"drive={drive_id}", board=board),
        ])
    harts = "2" if board == "sifive_u" else "1"
    if sd_spl is not None:
        harts = str(UNLEASHED_SD_HARTS)
        memory_mib = UNLEASHED_SD_MEMORY_MIB
    emulator, *platform = machine(arch, accel, board=board, opensbi=opensbi_firmware, qboot=qboot_firmware,
                                  rv64_vector_bits=rv64_vector_bits, sd_spl=sd_spl, sd_tcg_thread=sd_tcg_thread)
    if drives and board == "microvm":
        platform.extend(MODERN_MMIO_ARGS)
    command = [str(qemu_executable) if qemu_executable is not None else emulator, *platform,
               "-m", f"{memory_mib}M", "-smp", harts, *worker_console(restricted),
               "-nic", "none", *boot_files, *drives]
    # The VMM needs only its private temporary root.
    env = {"PATH": os.defpath, "LC_ALL": "C", "TMPDIR": os.environ["TMPDIR"]} if restricted else None
    if standalone:
        with tap_descriptor(native_tap) as descriptor, ExitStack() as controls:
            fds = []
            if descriptor is not None:
                if sd_spl is not None:
                    boot_fd, options = controls.enter_context(unleashed_gem_boot_data())
                    command.extend(("-nic", f"tap,fd={descriptor}", *options))
                    fds.append(boot_fd)
                else:
                    command.extend([
                        "-netdev", f"tap,id=native,fd={descriptor}",
                        "-device", virtio(arch, "net", "netdev=native"),
                        "-object", "rng-random,id=entropy,filename=/dev/urandom",
                        "-device", virtio(arch, "rng", "rng=entropy"),
                    ])
                fds.append(descriptor)
            monitor = None
            if qemu_cpu_sha256 is not None or rv64_vector_bits is not None:
                monitor, guest_monitor = socket.socketpair()
                controls.enter_context(monitor)
                controls.enter_context(guest_monitor)
                fd = guest_monitor.fileno()
                command.extend(["-S", "-chardev", f"socket,id=cpu-check,fd={fd}",
                                "-mon", "chardev=cpu-check,mode=control"])
                fds.append(fd)
            with subprocess.Popen(owned_command(command), env=env, pass_fds=fds) as guest:
                try:
                    cpu = None
                    if monitor is not None:
                        guest_monitor.close()
                        with qmp_connection(monitor) as query:
                            cpu = qemu_cpu_measurement(query, arch)
                            if qemu_cpu_sha256 is not None and cpu["sha256"] != qemu_cpu_sha256:
                                raise ValueError("the QEMU CPU differs from the approved configuration")
                            if cpu.get("rv64_vector_bits") != rv64_vector_bits:
                                raise ValueError("the QEMU CPU differs from the requested RV64 vector width")
                            query("cont")
                        monitor.close()
                    if on_ready is not None:
                        on_ready(None, readiness="vmm-started", qemu_cpu=cpu)
                    return guest.wait()
                finally:
                    if guest.poll() is None:
                        guest.terminate()
    # Only the mediated machine receives a connected host-service descriptor.
    peer, link = socket.socketpair()
    with peer, link:
        fd = link.fileno()
        command.extend(["-chardev", f"socket,id=bridge,fd={fd}",
                        "-device", virtio(arch, "serial", "max_ports=1"),
                        "-device", "virtconsole,chardev=bridge,nr=0"])
        guest = subprocess.Popen(owned_command(command), pass_fds=(fd,), env=env)
        link.close()  # A failed exec or guest exit must immediately produce EOF.
        try:
            with peer.makefile("rb") as wire:
                peer.settimeout(SOCKET_TIMEOUT)
                if wire.read(4) != b"PING":
                    raise ValueError("expected PING from the guest")
                if boot_reply:
                    peer.sendall(boot_reply)
                    if boot_reply == b"PONG" and on_ready is not None:
                        on_ready(session)
                if serve is not None:
                    peer.settimeout(None)
                    serve(peer, wire)
                return guest.wait()
        finally:
            if guest.poll() is None:
                guest.terminate()
                guest.wait()


def validate_launch_options(args, parser, release, managed_checkpoint):
    if args.accel == "kvm" and args.arch != "amd64":
        parser.error("--accel kvm requires --arch amd64")
    if args.rv64_vector_bits is not None and (not args.standalone or args.arch != "rv64" or args.board is not None):
        parser.error("--rv64-vector-bits requires a standalone RV64 virt machine")
    if args.board == "microvm" and (args.arch != "amd64" or not args.standalone or args.uefi_boot):
        parser.error("--board microvm requires standalone AMD64 ELF boot")
    if args.board == "sifive_u" and (args.arch != "rv64" or args.accel != "tcg" or not args.standalone):
        parser.error("--board sifive_u requires RV64 TCG and --standalone")
    if args.firecracker_executable is not None:
        if args.arch != "amd64":
            parser.error("Firecracker requires an AMD64 guest")
        if release is not None and release.get("firecracker_pvh") is not True:
            parser.error("this native bundle does not provide Firecracker PVH boot support")
    if any((args.durable_disk, args.checkpoint_disk, args.scratch_tree and not args.unleashed_sd,
            managed_checkpoint)):
        if args.board == "sifive_u":
            parser.error("--board sifive_u runs without VirtIO disks")
        if args.board == "microvm" and release is not None and release.get("microvm_virtio_block") is not True:
            parser.error("this native bundle does not provide microvm VirtIO block support")
    checkpoint_disk = args.checkpoint_disk
    if args.mode == "recover" and checkpoint_disk is None:
        parser.error("--mode recover requires --checkpoint-disk")
    if checkpoint_disk is not None and not args.standalone and args.mode not in ("mcp", "recover"):
        parser.error("--checkpoint-disk requires --mode mcp or --mode recover")
    replay_source = (args.replay_journal, args.replay_session, args.replay_goal)
    if args.mode == "replay":
        if None in replay_source:
            parser.error("--mode replay requires --replay-journal, --replay-session and --replay-goal")
    elif any(value is not None for value in replay_source):
        parser.error("replay options require --mode replay")
    if not 0 <= args.budget_units < 2**63:
        parser.error("--budget-units must be a nonnegative SQLite integer")
    if not 0 <= args.budget_tokens < 2**63:
        parser.error("--budget-tokens must be a nonnegative SQLite integer")
    if not 0 <= args.budget_calls < 2**63:
        parser.error("--budget-calls must be a nonnegative SQLite integer")
    if args.mode in ("ollama", "combined") and not args.ollama_model:
        parser.error(f"--mode {args.mode} requires --ollama-model")
    if not 1 <= args.ollama_port <= 65535:
        parser.error("--ollama-port must be between 1 and 65535")
    if args.mode in ("mcp", "combined") and (
        args.mcp_port is None or not 1 <= args.mcp_port <= 65535
    ):
        parser.error(f"--mode {args.mode} requires --mcp-port between 1 and 65535")
    if not args.kernel.is_file():
        parser.error(f"{args.arch} kernel ELF does not exist ({args.kernel})")
    if args.initrd_sha256 is not None and args.initrd is None:
        parser.error("--initrd-sha256 requires --initrd")
    if args.initrd is not None and not args.initrd.is_file():
        parser.error(f"initial RAM disk does not exist ({args.initrd})")
    if args.durable_read_only and (not args.standalone or args.durable_disk is None):
        parser.error("--durable-read-only requires a standalone durable disk")
    if args.durable_disk is not None and not args.durable_disk.is_file():
        parser.error("--durable-disk must be an existing image file")


def main() -> int:
    if sys.argv[1:2] == ["snapshot"]:
        from machine_snapshot import main as snapshot_main

        snapshot_main(sys.argv[2:], prog=f"{Path(sys.argv[0]).name} snapshot")
        return 0
    lease_options = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    lease_options.add_argument("--lease-ms", type=int, help="host wall-clock limit for the VM and its broker")
    delegation = lease_options.add_mutually_exclusive_group()
    delegation.add_argument("--systemd-resources", action="store_true", help="use this systemd service's delegated controllers")
    delegation.add_argument("--cgroup-parent", type=Path, help="delegated Linux cgroup v2 parent for the worker")
    lease_options.add_argument("--cpu-ms", type=int, help="cumulative worker CPU limit in milliseconds")
    lease_options.add_argument("--cpu-percent", type=int, help="aggregate worker CPU quota (100 is one logical CPU)")
    lease_options.add_argument("--memory-mib", type=int, help="host memory limit for the VM and broker (default 512 MiB)")
    lease_options.add_argument("--max-tasks", type=int, help="maximum broker and VM threads (default 64 with cgroups)")
    lease_options.add_argument("--machine-dir", type=Path, help="new directory for the machine lifecycle record")
    lease_options.add_argument("--review-ms", type=int, help="time to approve a retained file after the guest finishes")
    lease_options.add_argument("--artifact-path", type=artifact_path, help="exact committed guest file to retain for review")
    lease_options.add_argument("--bundle", type=Path, help="boot a native release directory or archive")
    lease_options.add_argument("--bundle-sha256", type=digest_argument, help="pin the release SHA256SUMS file")
    lease_options.add_argument("--bundle-publisher-key", type=Path, help="verify the release with this OpenSSH public key")
    lease_options.add_argument("--qualification", type=Path, help="require a signed paired deployment report before boot")
    lease_options.add_argument("--qualification-publisher-key", type=Path, help="approved Ed25519 key for the deployment report")
    lease_options.add_argument("--qualification-sha256", type=digest_argument, help="pin the reviewed qualification report")
    lease_options.add_argument("--require-archive-digest", action="store_true", help="match the compressed release to its signed measurement")
    lease_options.add_argument("--firmware-from-qualification", action="store_true",
                               help="use signed boot profile digests for the supplied firmware files")
    qemu_options = lease_options.add_mutually_exclusive_group()
    qemu_options.add_argument("--qemu-sha256", type=digest_argument, help="execute a private copy of the pinned QEMU binary")
    qemu_options.add_argument("--qemu-from-qualification", action="store_true", help="use the QEMU digest from the signed boot profile")
    qemu_options.add_argument("--qemu-cpu-from-qualification", action="store_true",
                              help="use the signed QEMU executable and confirm its CPU configuration before boot")
    lease_options.add_argument("--qemu-cpu-sha256", type=digest_argument, help="pin the QEMU CPU configuration before boot")
    firecracker_options = lease_options.add_mutually_exclusive_group()
    firecracker_options.add_argument("--firecracker-sha256", type=digest_argument,
                                     help="approve the Firecracker executable digest")
    firecracker_options.add_argument("--firecracker-from-qualification", action="store_true",
                                     help="use the Firecracker executable digest from the signed report")
    lease_options.add_argument("--rv64-vector-bits", type=int, choices=RV64_VECTOR_WIDTHS,
                               help="enable and measure the RV64 virt vector CPU before boot")
    add_withdrawal_options(lease_options)
    definitions = lease_options.add_mutually_exclusive_group()
    definitions.add_argument("--goal-spec", type=Path, help="execute a bounded JSON goal specification")
    definitions.add_argument("--run-goal", choices=DEFINITIONS, help="execute a native goal unattended")
    lease_options.add_argument("--wasi-command", type=Path, help="use a caller-approved WASI command for this launch")
    lease_options.add_argument("--module-sha256", type=digest_argument, help="required digest of the WASI command")
    command_input = lease_options.add_mutually_exclusive_group()
    command_input.add_argument("--wasi-stdin-file", type=Path, help="use caller-approved sealed stdin for this launch")
    command_input.add_argument("--wasi-files", type=Path, help="mount a caller-approved newc archive as WASI preopened files")
    lease_options.add_argument("--stdin-sha256", type=digest_argument, help="required digest of the sealed WASI input")
    lease_options.add_argument("--input-metric", choices=INPUT_METRICS, help="select the measure-input result")
    lease_options.add_argument("--private-input-result", action="store_true", help="keep the input measurement reply in the guest")
    lease_options.add_argument("--rank-counts", nargs=2, type=int, metavar=("GREETINGS", "FAREWELLS"),
                               help="select the two counts for the built-in local-rank goal")
    result = lease_options.add_mutually_exclusive_group()
    result.add_argument("--rank-result", action="store_true", help="write the confirmed public rank as four binary bytes")
    result.add_argument("--wasi-result", action="store_true", help="write the confirmed WASI status and captured stdout as bytes")
    result.add_argument("--protected-wasi-result", action="store_true", help=argparse.SUPPRESS)
    lease_options.add_argument("--goal-sha256", type=digest_argument, help="required digest of the goal specification")
    seeds = lease_options.add_mutually_exclusive_group()
    seeds.add_argument("--input-from-machine", type=Path, help="seed private scratch with a reviewed machine output")
    lease_options.add_argument("--input-sha256", type=digest_argument, help="required digest of the approved source file")
    seeds.add_argument("--tree-from-machine", type=Path, help="seed private scratch with an approved tree snapshot")
    lease_options.add_argument("--tree-sha256", type=digest_argument, help="pin the retained RamFS journal")
    lease_options.add_argument("--tree-generation", type=int, help="select a committed generation during tree backup restore")
    lease_options.add_argument("--add-to-tree", action="store_true", help="create one reviewed note in the approved tree")
    lease_options.add_argument("--tree-file", "--rename-tree-path", type=artifact_path,
                               help="select one path from the approved tree for a reviewed update")
    seeds.add_argument("--scratch-base", type=Path, help="copy an existing full-tree image into private scratch")
    lease_options.add_argument("--scratch-base-sha256", type=digest_argument, help="pin the initial scratch image")
    lease_options.add_argument("--tree-review-ms", type=int, help="time to approve a retained tree")
    lease_options.add_argument("--retain-tree", action="store_true", help="retain the confirmed private RamFS journal for owner review")
    lease_options.add_argument("--retain-checkpoint", action="store_true", help="keep a verified paused search in the private machine directory")
    checkpoints = lease_options.add_mutually_exclusive_group()
    checkpoints.add_argument("--checkpoint-from-machine", type=Path, help="copy an owner-retained local checkpoint")
    lease_options.add_argument("--checkpoint-sha256", type=digest_argument, help="required digest of the source checkpoint")
    checkpoints.add_argument("--scratch-checkpoint", action="store_true", help="attach a disposable local checkpoint journal")
    lease_options.add_argument("--extended-tree", action="store_true", help="use the eight-file format for a blank scratch tree")
    lease_options.add_argument("--scratch-tree", action="store_true", help="attach a blank, private RamFS journal")
    parser = argparse.ArgumentParser(description=__doc__, parents=[lease_options], allow_abbrev=False,
                                     epilog="Use snapshot --help for offline VM snapshot operations.")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--export-artifact", type=Path, help="copy an approved machine artifact")
    parser.add_argument("--output", type=Path, help="host destination for an approved artifact or backup")
    actions.add_argument("--approve-artifact", type=Path, help="approve a machine candidate with its SHA-256")
    actions.add_argument("--reject-artifact", type=Path, help="discard a machine candidate with its SHA-256")
    actions.add_argument("--tree-inventory", type=Path, help="list paths and hashes in a retained tree")
    actions.add_argument("--prune-tree-history", type=Path, help="copy an approved tree with only its latest committed slot")
    actions.add_argument("--upgrade-tree", type=Path, help="copy an approved legacy tree into the extended format")
    actions.add_argument("--restore-tree-backup", type=Path, help="restore a pinned tree into a new owner review")
    actions.add_argument("--verify-tree-backup", type=Path, help="verify a pinned native tree backup offline")
    parser.add_argument("--backup-sha256", type=digest_argument, help="pin the exact native backup bytes")
    actions.add_argument("--backup-tree", type=Path, help="save an approved tree and commit receipt as one backup")
    actions.add_argument("--export-tree", type=Path, help="copy an approved RamFS journal")
    actions.add_argument("--approve-tree", type=Path, help="approve a retained RamFS journal with its SHA-256")
    actions.add_argument("--reject-tree", type=Path, help="discard a retained RamFS journal with its SHA-256")
    parser.add_argument("--artifact-sha256", type=digest_argument, help="digest authorized for artifact review")
    actions.add_argument("--restore-native-checkpoint-backup", type=Path, help="restore a pinned MCP result for offline inspection")
    actions.add_argument("--verify-native-checkpoint-backup", type=Path, help="verify a pinned native MCP backup offline")
    actions.add_argument("--backup-native-checkpoint", type=Path, help="archive a settled native MCP checkpoint")
    actions.add_argument("--reconcile-checkpoint", type=Path, help="record the outcome of an existing checkpoint claim")
    parser.add_argument("--consumer-machine", type=Path, help="machine that owns the checkpoint claim")
    actions.add_argument("--cancel-machine", type=Path, help="revoke an existing machine lease by its directory")
    actions.add_argument("--machine-status", type=Path, help="print a recorded machine lifecycle as JSON")
    parser.add_argument("--standalone", action="store_true", help="omit the host service device and boot without a NIC by default")
    parser.add_argument("--native-tap", type=tap_name, help="attach an existing TAP to a pinned standalone TLS bundle")
    parser.add_argument("--arch", choices=TARGETS, help="native guest architecture")
    parser.add_argument("--accel", choices=("tcg", "kvm"), default="tcg", help="native VM accelerator")
    parser.add_argument("--opensbi-firmware", type=Path, help="use a measured RV64 OpenSBI firmware image")
    parser.add_argument("--opensbi-sha256", type=digest_argument, help="pin the RV64 OpenSBI firmware")
    parser.add_argument("--qboot-firmware", type=Path, help="use a measured qboot ROM on AMD64 microvm")
    parser.add_argument("--qboot-sha256", type=digest_argument, help="pin the AMD64 microvm qboot ROM")
    parser.add_argument("--board", choices=("sifive_u", "microvm"), help="QEMU machine type for a standalone guest")
    parser.add_argument("--unleashed-sd", action="store_true", help="boot the packaged HiFive Unleashed SPL and SD image")
    parser.add_argument("--qemu-executable", type=Path, help="use this executable with the approved QEMU SHA-256")
    parser.add_argument("--firecracker-executable", type=Path, help="use this measured Firecracker executable")
    parser.add_argument("--uefi-boot", choices=("optical", "usb"), help="boot measured AMD64 UEFI media offline")
    parser.add_argument("--uefi-code", type=Path, help="OVMF read-only code image")
    parser.add_argument("--uefi-code-sha256", type=digest_argument, help="pin the OVMF code image")
    parser.add_argument("--uefi-vars", type=Path, help="OVMF variables template")
    parser.add_argument("--uefi-vars-sha256", type=digest_argument, help="pin the OVMF variables template")
    parser.add_argument("--uboot-firmware", type=Path, help="boot measured RV64 media with this U-Boot ELF")
    parser.add_argument("--uboot-firmware-sha256", type=digest_argument, help="pin the RV64 U-Boot ELF")
    parser.add_argument("--kernel", type=Path, help="native kernel ELF (defaults to the selected target)")
    parser.add_argument("--initrd", type=Path, help="external ELF or newc boot archive")
    parser.add_argument("--kernel-sha256", type=digest_argument, help="required digest of the boot ELF")
    parser.add_argument("--initrd-sha256", type=digest_argument, help="required digest of the initial RAM disk")
    parser.add_argument("--journal", type=Path, help="SQLite journal for live requests or replay receipts")
    parser.add_argument("--checkpoint-read-only", action="store_true", help="attach a standalone checkpoint without granting writes")
    parser.add_argument("--checkpoint-disk", type=Path, help="local standalone journal or session-bound MCP checkpoint image")
    parser.add_argument("--durable-read-only", action="store_true", help="attach an existing durable disk without granting writes")
    parser.add_argument("--durable-disk", type=Path, help="existing raw rename journal image")
    parser.add_argument("--replay-journal", type=Path, help="source SQLite journal for offline replay")
    parser.add_argument("--replay-session", help="recorded session ID")
    parser.add_argument("--replay-goal", help="recorded hexadecimal goal handle")
    parser.add_argument("--budget-units", type=int, default=2, help="mock units per VM session")
    parser.add_argument(
        "--budget-tokens", type=int, default=MAX_TOKENS, help="tokens per model session"
    )
    parser.add_argument("--ollama-model", help="name of an installed local Ollama model")
    parser.add_argument("--ollama-port", type=int, default=11434, help="Ollama port on 127.0.0.1")
    parser.add_argument("--mcp-port", type=int, help="MCP server port on 127.0.0.1")
    parser.add_argument("--budget-calls", type=int, default=1, help="MCP tool calls per VM session")
    parser.add_argument(
        "--mode",
        choices=(*MOCK_ACTIONS, "ollama", "mcp", "combined", "replay", "recover", *PROBE_REPLIES),
        help="host response to exercise (interactive default: search)",
    )
    args = parser.parse_args()
    with ExitStack() as boot_sources:
        return run_command(parser, lease_options, args, boot_sources)


def qualified_firmware_pins(args, report, profile):
    pins = {}
    if args.qboot_firmware is not None:
        pins["qboot_sha256"] = qualified_snapshot_digest(report, profile, "qboot ROM", "qboot_sha256")
    if args.opensbi_firmware is not None:
        pins["opensbi_sha256"] = qualified_snapshot_digest(report, profile, "supervisor firmware", "opensbi_sha256")
    if args.uboot_firmware is not None:
        pins["uboot_firmware_sha256"] = qualified_snapshot_digest(report, profile, "U-Boot firmware", "uboot", "code_sha256")
    if args.uefi_boot is not None:
        pins["uefi_code_sha256"] = qualified_snapshot_digest(report, profile, "UEFI firmware code", "uefi", "code_sha256")
        pins["uefi_vars_sha256"] = qualified_snapshot_digest(report, profile, "UEFI variables template",
                                                             "uefi", "initial_variables_sha256")
    return pins


def run_command(parser, lease_options, args, boot_sources):
    if args.tree_generation is not None and (args.restore_tree_backup is None or not 1 <= args.tree_generation < 2**64):
        parser.error("--tree-generation requires tree backup restore and a positive 64-bit generation")
    if args.unleashed_sd:
        if args.board not in (None, "sifive_u"):
            parser.error("--unleashed-sd requires the sifive_u board")
        args.board = "sifive_u"
    if (args.qualification is None) != (args.qualification_publisher_key is None):
        parser.error("--qualification and --qualification-publisher-key are used together")
    if args.qualification_sha256 is not None and args.qualification is None:
        parser.error("--qualification-sha256 requires --qualification")
    if args.qualification is not None and args.bundle is None:
        parser.error("qualification checks require --bundle")
    if args.require_archive_digest and args.qualification is None:
        parser.error("--require-archive-digest requires --qualification")
    qualified_qemu = args.qemu_from_qualification or args.qemu_cpu_from_qualification
    if args.firecracker_from_qualification and args.qualification is None:
        parser.error("--firecracker-from-qualification requires --qualification")
    approved_firecracker = args.firecracker_sha256 is not None or args.firecracker_from_qualification
    if (args.firecracker_executable is not None) != approved_firecracker:
        parser.error("Firecracker requires --firecracker-executable and an explicit or signed executable digest")
    if args.firecracker_executable is not None:
        if not (sys.platform == "linux" and args.standalone and args.accel == "kvm"):
            parser.error("Firecracker requires Linux, --standalone and --accel kvm")
        if any((args.board, args.native_tap, args.uefi_boot, args.uboot_firmware, args.opensbi_firmware,
                args.qboot_firmware, args.qemu_sha256, args.qemu_executable, args.qemu_cpu_sha256,
                args.rv64_vector_bits, qualified_qemu, args.firmware_from_qualification)):
            parser.error("Firecracker uses direct offline boot with its own executable pin")
    if qualified_qemu and (args.qualification is None or (args.board not in (None, "microvm") and not args.unleashed_sd)):
        parser.error("qualified QEMU pins require a signed reference, microvm or packaged Unleashed SD boot profile")
    if (args.qemu_cpu_from_qualification or args.qemu_cpu_sha256) and not (
            args.standalone and args.board in (None, "microvm")):
        parser.error("a QEMU CPU pin requires standalone virt, PC or microvm boot")
    if args.qemu_cpu_sha256 is not None and not (args.qemu_sha256 or qualified_qemu):
        parser.error("a QEMU CPU pin requires a pinned QEMU executable")
    if args.qemu_executable is not None and not (args.qemu_sha256 or qualified_qemu):
        parser.error("--qemu-executable requires an approved QEMU SHA-256")
    if args.firmware_from_qualification:
        if (args.qualification is None or args.board not in (None, "microvm")
                or not any((args.opensbi_firmware, args.uboot_firmware, args.uefi_boot, args.qboot_firmware))):
            parser.error("--firmware-from-qualification requires a signed boot profile and firmware files")
        if any((args.opensbi_sha256, args.uboot_firmware_sha256, args.uefi_code_sha256, args.uefi_vars_sha256,
                args.qboot_sha256)):
            parser.error("--firmware-from-qualification supplies the firmware SHA-256 pins")
    if args.bundle is None and any(option is not None for option in (
            args.release_withdrawals, args.release_withdrawals_publisher_key, args.release_withdrawals_sha256)):
        parser.error("release withdrawal checks require --bundle")
    pinned_bundle = args.bundle is not None and (args.bundle_sha256 is not None or args.qualification is not None)
    if args.unleashed_sd:
        if not (pinned_bundle and args.standalone):
            parser.error("--unleashed-sd requires standalone boot and a pinned RV64 bundle")
        if any((args.opensbi_firmware, args.uboot_firmware, args.uefi_boot)):
            parser.error("--unleashed-sd supplies the packaged boot firmware")
    wasi_input = args.wasi_files or args.wasi_stdin_file
    if bool(args.wasi_command) != bool(args.module_sha256) or bool(wasi_input) != bool(args.stdin_sha256):
        parser.error("per-run WASI files require their corresponding SHA-256 pins")
    per_run_wasi = args.wasi_command is not None or wasi_input is not None
    if per_run_wasi and not (pinned_bundle and args.standalone and not args.native_tap
                            and not args.uefi_boot and not args.uboot_firmware and not args.unleashed_sd
                            and (args.run_goal == WASI_COMMAND_GOAL or args.goal_spec)):
        parser.error("per-run WASI files require direct standalone boot, a pinned bundle and a wasi-command goal")
    firmware_inputs = (args.uefi_code, args.uefi_vars, args.uefi_code_sha256, args.uefi_vars_sha256)
    if args.uefi_boot:
        if not (pinned_bundle and args.standalone and not args.native_tap):
            parser.error("--uefi-boot requires an offline standalone machine and a pinned AMD64 bundle")
        if args.uefi_code is None or args.uefi_vars is None:
            parser.error("--uefi-boot requires the OVMF code and variables files")
        if not (args.firmware_from_qualification or args.uefi_code_sha256 and args.uefi_vars_sha256):
            parser.error("--uefi-boot requires both OVMF SHA-256 pins or --firmware-from-qualification")
    elif any(value is not None for value in firmware_inputs):
        parser.error("OVMF options require --uefi-boot")
    if args.uboot_firmware is not None:
        if not (pinned_bundle and args.standalone and not args.native_tap
                and (args.uboot_firmware_sha256 or args.firmware_from_qualification)
                and not args.uefi_boot):
            parser.error("--uboot-firmware requires an offline RV64 machine, pinned bundle and firmware SHA-256")
        if any((args.durable_disk, args.checkpoint_disk, args.scratch_tree, args.scratch_checkpoint,
                args.input_from_machine, args.tree_from_machine, args.checkpoint_from_machine)):
            parser.error("U-Boot boot uses the verified media as its sole disk")
    elif args.uboot_firmware_sha256 is not None:
        parser.error("--uboot-firmware-sha256 requires --uboot-firmware")
    if not args.firmware_from_qualification and bool(args.opensbi_firmware) != bool(args.opensbi_sha256):
        parser.error("--opensbi-firmware and --opensbi-sha256 are required together")
    if ((args.qboot_firmware is not None and args.board != "microvm") or
            (not args.firmware_from_qualification and (args.qboot_firmware is None) != (args.qboot_sha256 is None))):
        parser.error("--qboot-firmware and --qboot-sha256 require each other and --board microvm")
    if args.input_metric is not None and args.run_goal != MEASURE_INPUT_GOAL:
        parser.error("--input-metric requires --run-goal measure-input")
    if args.private_input_result and args.run_goal != MEASURE_INPUT_GOAL:
        parser.error("--private-input-result requires --run-goal measure-input")
    if args.rank_counts and args.run_goal != "local-rank":
        parser.error("--rank-counts requires --run-goal local-rank")
    if args.rank_result and (not args.standalone or not pinned_bundle
                             or not (args.run_goal == "local-rank" or args.goal_spec)):
        parser.error("--rank-result requires a standalone rank goal with a pinned native bundle")
    if args.wasi_result and not (args.run_goal == WASI_COMMAND_GOAL or args.goal_spec):
        parser.error("--wasi-result requires a wasi-command goal")
    if args.protected_wasi_result:
        output = os.fstat(sys.stdout.fileno())
        if (not (pinned_bundle and args.standalone and args.goal_spec and args.goal_sha256)
                or output.st_uid != os.geteuid()
                or not S_ISFIFO(output.st_mode) or not os.readlink("/proc/self/fd/1").startswith("pipe:[")):
            parser.error("protected WASI collection requires a pinned standalone goal and a private output pipe")
    if args.verify_tree_backup is not None:
        if args.backup_sha256 is None:
            parser.error("tree backup verification requires --backup-sha256")
        try:
            print(json.dumps(verify_tree_backup(args.verify_tree_backup, args.backup_sha256), sort_keys=True))
        except (OSError, ValueError, RecursionError) as error:
            parser.error(str(error))
        return 0
    if args.tree_review_ms is not None and not 1 <= args.tree_review_ms < 2**43:
        parser.error("--tree-review-ms requires a positive duration below 2^43 ms")
    if args.prune_tree_history is not None:
        if args.tree_sha256 is None or args.machine_dir is None or args.lease_ms is not None:
            parser.error("tree history pruning requires --tree-sha256 and a new --machine-dir")
        try:
            print(json.dumps(prune_tree_history(args.prune_tree_history, args.tree_sha256,
                                                args.machine_dir, args.tree_review_ms), sort_keys=True))
        except (OSError, ValueError) as error:
            parser.error(str(error))
        return 0
    if args.upgrade_tree is not None:
        if args.tree_sha256 is None or args.machine_dir is None or args.lease_ms is not None:
            parser.error("tree upgrade requires --tree-sha256 and a new --machine-dir")
        try:
            print(json.dumps(upgrade_tree(args.upgrade_tree, args.tree_sha256, args.machine_dir, args.tree_review_ms),
                             sort_keys=True))
        except (OSError, ValueError) as error:
            parser.error(str(error))
        return 0
    if args.restore_tree_backup is not None:
        if args.backup_sha256 is None or args.machine_dir is None or args.lease_ms is not None:
            parser.error("tree restore requires --backup-sha256 and a new --machine-dir")
        try:
            print(json.dumps(restore_tree_backup(args.restore_tree_backup, args.backup_sha256,
                                                 args.machine_dir, args.tree_review_ms, generation=args.tree_generation),
                             sort_keys=True))
        except (OSError, ValueError, RecursionError) as error:
            parser.error(str(error))
        return 0
    if args.restore_native_checkpoint_backup is not None:
        if args.backup_sha256 is None or args.machine_dir is None or args.lease_ms is not None:
            parser.error("native checkpoint restore requires --backup-sha256 and a new --machine-dir")
        try:
            print(json.dumps(restore_native_backup(args.restore_native_checkpoint_backup, args.backup_sha256,
                                                   args.machine_dir), sort_keys=True))
        except (OSError, ValueError, RecursionError) as error:
            parser.error(str(error))
        return 0
    if args.verify_native_checkpoint_backup is not None:
        if args.backup_sha256 is None or args.lease_ms is not None:
            parser.error("native checkpoint backup verification requires --backup-sha256")
        try:
            print(json.dumps(verify_native_backup(args.verify_native_checkpoint_backup, args.backup_sha256),
                             sort_keys=True))
        except (OSError, ValueError, RecursionError) as error:
            parser.error(str(error))
        return 0
    if args.backup_sha256 is not None:
        parser.error("--backup-sha256 requires backup verification or restore")
    if args.tree_inventory is not None:
        if args.tree_sha256 is None:
            parser.error("tree inventory requires --tree-sha256")
        try:
            print(json.dumps(tree_inventory(args.tree_inventory, args.tree_sha256), sort_keys=True))
        except (OSError, ValueError) as error:
            parser.error(str(error))
        return 0
    if args.backup_tree is not None:
        if args.tree_sha256 is None or args.output is None:
            parser.error("tree backup requires --tree-sha256 and --output")
        try:
            print(json.dumps(backup_tree(args.backup_tree, args.tree_sha256, args.output), sort_keys=True))
        except (OSError, ValueError) as error:
            parser.error(str(error))
        return 0
    if args.export_tree is not None:
        if args.tree_sha256 is None or args.output is None:
            parser.error("tree export requires --tree-sha256 and --output")
        try:
            if args.tree_file:
                exported = export_tree_file(args.export_tree, args.tree_sha256, args.tree_file,
                                            args.output, args.artifact_sha256)
            else:
                exported = export_tree(args.export_tree, args.tree_sha256, args.output)
            print(json.dumps(exported, sort_keys=True, separators=(",", ":")))
        except (OSError, ValueError) as error:
            parser.error(str(error))
        return 0
    tree_review = args.approve_tree or args.reject_tree
    if tree_review is not None:
        if args.tree_sha256 is None:
            parser.error("tree review requires --tree-sha256")
        try:
            print(json.dumps(decide_tree(tree_review, args.tree_sha256, args.approve_tree is not None), sort_keys=True))
        except (OSError, ValueError) as error:
            parser.error(str(error))
        return 0
    if bool(args.tree_from_machine) != bool(args.tree_sha256):
        parser.error("tree handoff requires --tree-from-machine and --tree-sha256")
    if args.backup_native_checkpoint is not None:
        if args.checkpoint_sha256 is None or args.output is None or args.lease_ms is not None:
            parser.error("native checkpoint backup requires --checkpoint-sha256 and --output")
        try:
            print(json.dumps(backup_native_checkpoint(args.backup_native_checkpoint, args.checkpoint_sha256,
                                                      args.output), sort_keys=True))
        except (OSError, ValueError, RecursionError) as error:
            parser.error(str(error))
        return 0
    if args.export_artifact is not None:
        if args.artifact_sha256 is None or args.output is None:
            parser.error("artifact export requires --artifact-sha256 and --output")
        print(json.dumps(export_artifact(args.export_artifact, args.artifact_sha256, args.output), sort_keys=True))
        return 0
    if args.output is not None:
        parser.error("--output requires an artifact export or backup")
    review = args.approve_artifact or args.reject_artifact
    if review is not None:
        if args.artifact_sha256 is None:
            parser.error("artifact review requires --artifact-sha256")
        decision = decide_artifact(review, args.artifact_sha256, args.approve_artifact is not None)
        print(json.dumps(decision, sort_keys=True))
        return 0
    if args.artifact_sha256 is not None:
        parser.error("--artifact-sha256 requires an artifact decision")
    if args.reconcile_checkpoint is not None:
        if args.consumer_machine is None or args.checkpoint_sha256 is None:
            parser.error("checkpoint reconciliation requires --consumer-machine and --checkpoint-sha256")
        try:
            print(json.dumps(reconcile_checkpoint(args.reconcile_checkpoint, args.checkpoint_sha256,
                                                  args.consumer_machine), sort_keys=True))
        except (OSError, ValueError) as error:
            parser.error(str(error))
        return 0
    if args.consumer_machine is not None:
        parser.error("--consumer-machine requires --reconcile-checkpoint")
    if args.cancel_machine is not None:
        print(json.dumps(cancel_and_revoke(args.cancel_machine), sort_keys=True))
        return 0
    if args.machine_status is not None:
        print(json.dumps(owner_status(args.machine_status), sort_keys=True))
        return 0
    release = sd_firmware = None
    qualification_sha256 = None
    qualified_archive = None
    firmware_pins = {}
    archive_arch = None
    withdrawals = None
    if args.bundle_sha256 and not args.bundle:
        parser.error("--bundle-sha256 requires --bundle")
    if args.bundle_publisher_key is not None and args.bundle is None:
        parser.error("--bundle-publisher-key requires --bundle")
    if args.bundle:
        if any((args.kernel, args.initrd, args.kernel_sha256, args.initrd_sha256)):
            parser.error("--bundle supplies the kernel, initrd and their digests")
        try:
            publisher = load_publisher_key(args.bundle_publisher_key) if args.bundle_publisher_key else None
            withdrawals = load_withdrawals(args.release_withdrawals, args.release_withdrawals_publisher_key,
                                           expected_sha256=args.release_withdrawals_sha256)
            qualified = None
            if args.qualification is not None:
                qualification_key = load_publisher_key(args.qualification_publisher_key)
                qualified = read_signed_qualification(args.qualification, qualification_key,
                                                      expected_sha256=args.qualification_sha256)
            source = args.bundle
            if args.require_archive_digest:
                work = Path(boot_sources.enter_context(TemporaryDirectory(prefix="clv-native-archive-")))
                labels = (args.arch,) if args.arch is not None else ("rv64", "amd64")
                source, archive_arch, qualified_archive = stage_qualified_archive(source, work / "release.tar.gz",
                                                                                qualified, labels)
            directory = boot_sources.enter_context(native_bundle_directory(source, expected=args.bundle_sha256))
            bundle = boot_bundle(directory, args.bundle_sha256, publisher_key=publisher,
                                 verify_files=directory != args.bundle or qualified is not None or withdrawals is not None)
            if archive_arch is not None and bundle.arch != archive_arch:
                raise ValueError("the signed archive is listed under a different native architecture")
            args.bundle = directory
            if withdrawals is not None:
                withdrawals.check(bundle.identity["manifest_sha256"])
            if qualified is not None:
                qualification_sha256 = verify_native_qualification(bundle, qualified)
                args.bundle_sha256 = bundle.identity["manifest_sha256"]
                if args.firecracker_from_qualification:
                    args.firecracker_sha256 = measured_digest(qualified, "Firecracker executable digest",
                                                              "qualification", "firecracker_sha256")
                if (qualified_qemu and not args.unleashed_sd) or args.firmware_from_qualification:
                    profile = f"{bundle.arch}-{args.accel}"
                    medium = "microvm" if args.board == "microvm" else args.uefi_boot or (
                        "uboot" if args.uboot_firmware else None)
                    if medium:
                        profile = f"{profile}-{medium}"
                if qualified_qemu:
                    args.qemu_sha256 = (qualified_unleashed_qemu_digest(qualified, bundle) if args.unleashed_sd
                                        else qualified_qemu_digest(qualified, profile))
                if args.qemu_cpu_from_qualification:
                    cpu = qualified_qemu_cpu(qualified, profile, bundle.arch)
                    if args.qemu_cpu_sha256 not in (None, cpu["sha256"]):
                        raise ValueError("the signed QEMU CPU differs from the requested configuration")
                    width = cpu.get("rv64_vector_bits")
                    if args.rv64_vector_bits not in (None, width):
                        raise ValueError("the signed QEMU CPU differs from the requested RV64 vector width")
                    args.qemu_cpu_sha256 = cpu["sha256"]
                    args.rv64_vector_bits = width
                if args.firmware_from_qualification:
                    firmware_pins = qualified_firmware_pins(args, qualified, profile)
                    for option, pin in firmware_pins.items():
                        setattr(args, option, pin)
        except (OSError, ValueError, RecursionError) as error:
            parser.error(str(error))
        release = bundle.identity
        if args.arch is not None and args.arch != bundle.arch:
            parser.error("release target differs from the requested architecture")
        if args.uefi_boot and (bundle.arch != "amd64" or "boot_media" not in release):
            parser.error("--uefi-boot requires packaged AMD64 UEFI media")
        if args.uboot_firmware and (bundle.arch != "rv64" or "uboot_media" not in release):
            parser.error("--uboot-firmware requires packaged RV64 U-Boot media")
        if args.unleashed_sd:
            sd_firmware = unleashed_sd_firmware(release)
            if sd_firmware is None:
                parser.error("--unleashed-sd requires a bundle with packaged HiFive Unleashed SD media")
        args.arch = bundle.arch
        args.kernel, args.kernel_sha256 = bundle.kernel, bundle.kernel_sha256
        args.initrd, args.initrd_sha256 = bundle.initrd, bundle.initrd_sha256
    if args.native_tap is not None:
        if args.board == "microvm":
            parser.error("--native-tap requires a board with a supported Ethernet device")
        if not (args.standalone and args.bundle_sha256 and release and release.get("native_network")):
            parser.error("--native-tap requires --standalone and a pinned native TLS bundle")
        if args.board is not None and not (sd_firmware is not None and release.get("unleashed_gem_boot_data") is True):
            parser.error("HiFive Unleashed TAP requires pinned SD media with GEM TLS boot support")
        try:
            validate_tap(args.native_tap)
        except (OSError, ValueError) as error:
            parser.error(str(error))
    args.arch = args.arch or "rv64"
    if args.opensbi_firmware and args.arch != "rv64":
        parser.error("--opensbi-firmware requires an RV64 machine")
    args.kernel = args.kernel or kernel_path(args.arch)
    base = provenance = None
    if bool(args.input_from_machine) != bool(args.input_sha256):
        parser.error("machine input requires --input-from-machine and --input-sha256")
    if args.input_from_machine:
        try:
            base, provenance = approved_seed(args.input_from_machine, args.input_sha256)
        except (OSError, ValueError) as error:
            parser.error(str(error))
        args.scratch_tree = True
    tree_source = input_data = None
    if args.tree_from_machine:
        try:
            base, tree_source = approved_tree_seed(args.tree_from_machine, args.tree_sha256)
        except (OSError, ValueError) as error:
            parser.error(str(error))
        args.scratch_tree = True
    if args.tree_file:
        if tree_source is None:
            parser.error("--tree-file requires an approved tree")
        try:
            provenance = select_tree_file(base, args.tree_file, tree_source)
            input_data = base.files[args.tree_file.encode("utf-8")]
        except ValueError as error:
            parser.error(str(error))
    if args.scratch_base_sha256 and not args.scratch_base:
        parser.error("--scratch-base-sha256 requires --scratch-base")
    if args.scratch_base:
        try:
            base = load_base(args.scratch_base, args.scratch_base_sha256)
        except (OSError, ValueError) as error:
            parser.error(str(error))
        args.scratch_tree = True
    sd_media = release["unleashed_sd"] if sd_firmware is not None else None
    sd_base = None
    if sd_media is not None and "writable_tree" in sd_media:
        try:
            tree = sd_media["writable_tree"]
            sd_base = tree_base(read_writable_tree(args.bundle / sd_media["file"], tree), tree["sha256"])
            if base is not None and base.format != EXTENDED_TREE:
                raise ValueError("the SD journal requires an extended tree base")
        except (OSError, ValueError) as error:
            parser.error(str(error))
        if (args.add_to_tree and tree_source is None and sd_base.generation
                and (base is None or base.digest == sd_base.digest)):
            tree_source = tree | {"format": sd_base.format.name, "source": "unleashed-sd",
                                  "release_manifest_sha256": release["manifest_sha256"]}
            base = sd_base
    if args.add_to_tree and (tree_source is None or not args.retain_tree or args.tree_file):
        parser.error("--add-to-tree requires an approved tree and --retain-tree")
    if bool(args.checkpoint_from_machine) != bool(args.checkpoint_sha256):
        parser.error("checkpoint transfer requires --checkpoint-from-machine and --checkpoint-sha256")
    explicit_mode = args.mode
    goal = definition = None
    command_initrd = None
    if args.goal_sha256 and not (args.run_goal or args.goal_spec):
        parser.error("--goal-sha256 requires a goal")
    if args.run_goal or args.goal_spec:
        if args.machine_dir is None:
            parser.error("a managed goal requires --machine-dir for the result")
        try:
            goal_release = release
            spec, goal_source = read_goal_spec(args.goal_spec) if args.goal_spec else (None, None)
            classification = spec.get("classification") if isinstance(spec, dict) else None
            if classification == "secret" and (not (pinned_bundle and args.standalone and args.goal_sha256)
                    or any((args.native_tap, args.scratch_tree, args.scratch_checkpoint, args.durable_disk,
                            args.checkpoint_disk, args.checkpoint_from_machine, args.retain_checkpoint,
                            args.retain_tree, args.artifact_path))):
                raise ValueError("Secret goals require a pinned standalone machine with volatile state")
            if per_run_wasi:
                input_classification = classification if wasi_input is not None else None
                command_initrd, command = command_boot_archive(bundle, args.wasi_command, args.module_sha256,
                                                               wasi_input, args.stdin_sha256,
                                                               preopened_files=args.wasi_files is not None,
                                                               input_classification=input_classification)
                goal_release = release | {"approved_wasi_command": command}
            sd_tree = release["unleashed_sd"].get("tree") if sd_firmware is not None else None
            sd_tree_audit = (release or {}).get("unleashed_tree_audit", 0)
            sd_inspect = sd_tree if sd_tree_audit == 2 else None
            if sd_base is not None and tree_source is not None and not args.add_to_tree:
                sd_inspect = tree_journal_receipt(base.image)
            goal_inputs = {"tree": tree_source, "bundle": args.bundle, "input_data": input_data,
                           "sd_tree": sd_inspect}
            if args.goal_spec:
                sd_input = release.get("unleashed_input") if sd_firmware is not None else None
                approved_base = base if args.tree_from_machine is not None else None
                goal = goal_from_spec(spec, goal_source, provenance, goal_release, sd_input=sd_input,
                                  approved_base=approved_base, **goal_inputs)
            else:
                goal = default_goal(args.run_goal, provenance, goal_release, args.rank_counts or (4, 1),
                                    input_metric=args.input_metric, private_input=args.private_input_result,
                                    **goal_inputs)
        except (OSError, ValueError, RecursionError) as error:
            parser.error(str(error))
        goal.require_gem_loopback = sd_firmware is not None and release.get("unleashed_gem_loopback", False)
        goal.sd_tree = sd_tree
        goal.sd_tree_audit = sd_tree_audit in (1, 2)
        definition = goal.receipt["definition"]
        if args.wasi_result and definition != WASI_COMMAND_GOAL:
            parser.error("--wasi-result requires a wasi-command goal")
        if args.wasi_result and "classification" in goal.receipt:
            label = goal.receipt["classification"].capitalize()
            parser.error(f"a {label} WASI command exposes a protected result receipt")
        if args.protected_wasi_result:
            if definition != WASI_COMMAND_GOAL or goal.receipt.get("input_classification") not in ("confidential", "internal"):
                parser.error("protected WASI collection requires an approved Confidential or Internal boot input")
            goal.retain_protected_wasi_reply = True
        if per_run_wasi and definition != WASI_COMMAND_GOAL:
            parser.error("per-run WASI files require a wasi-command goal")
        if per_run_wasi and "packaged_sample" in goal.receipt:
            parser.error("a packaged WASI sample uses the module and input from its boot bundle")
        if definition == WASI_COMMAND_GOAL and not (args.standalone and args.bundle_sha256 and not args.native_tap):
            parser.error("wasi-command requires an offline standalone machine and a pinned native bundle")
        if definition in NATIVE_GOALS and not args.native_tap:
            parser.error("this goal requires --native-tap")
        if definition == NATIVE_ORGANIZER_GOAL and base is not None:
            parser.error("native-organize requires a blank scratch tree")
        if definition == "reflex-revoke" and release is not None and release.get("reflex_recipe") != 1:
            parser.error("this native bundle does not provide the managed reflex recipe")
        if definition == NATIVE_CHECKPOINT_GOAL and not args.scratch_checkpoint:
            parser.error(f"{definition} requires --scratch-checkpoint")
        if definition == "pause-search" and not args.scratch_checkpoint:
            parser.error("pause-search requires --scratch-checkpoint")
        if "classification" in goal.receipt and (not args.standalone or not args.bundle_sha256 or args.native_tap):
            parser.error("a classified local goal requires a pinned standalone bundle without a network attachment")
        if "writable_page_limit" in goal.receipt and (not args.standalone or not args.bundle_sha256 or args.native_tap):
            parser.error("a capped local checkpoint requires a pinned standalone bundle without a network attachment")
        if args.standalone:
            try:
                goal.use_standalone()
            except ValueError as error:
                parser.error(str(error))
        required_mode = SERVICE_MODES.get(definition, "probe-only")
        args.mode = args.mode or required_mode
        if args.mode != required_mode:
            parser.error(f"this goal requires --mode {required_mode}")
        if args.goal_sha256 and goal.receipt["spec_sha256"] != args.goal_sha256:
            parser.error("goal specification SHA-256 mismatch")
        if args.artifact_path and args.artifact_path != goal.output_path:
            parser.error("artifact path differs from the declared goal output")
        try:
            if definition == "rename-input":
                goal.expected_tree_files = renamed_files(base, provenance["guest_path"], goal.output_path)
            if definition == "replace-input" and args.tree_file:
                goal.expected_tree_files = replaced_file(base, goal.output_path, goal.output_data)
            if definition == "delete-input" and args.tree_file:
                goal.expected_tree_files = deleted_file(base, provenance["guest_path"])
            if args.add_to_tree and definition == "publish-note":
                goal.expected_tree_files = added_file(base, goal.output_path, goal.output_data)
        except ValueError as error:
            parser.error(str(error))
        if goal.expected_tree_files is not None:
            goal.expected_base_revision = base.revision
        args.scratch_tree |= goal.output_path is not None
        args.artifact_path = goal.output_path
    if tree_source and (not args.standalone or args.machine_dir is None):
        parser.error("tree handoff requires a standalone machine record")
    if args.add_to_tree and definition != "publish-note":
        parser.error("--add-to-tree requires the publish-note goal")
    if definition == UPDATE_TREE_GOAL and args.tree_file is not None:
        parser.error("update-tree selects both files in the goal specification")
    file_update = definition == UPDATE_TREE_GOAL or (
        args.tree_file is not None and definition in ("rename-input", "replace-input", "delete-input")
    )
    if file_update and not args.retain_tree:
        parser.error("a tree file update requires --retain-tree")
    tree_read_only = tree_source is not None and not (file_update or args.add_to_tree)
    if tree_read_only and goal and goal.output_path:
        parser.error("approved tree handoff is read-only")
    if args.scratch_tree and sd_media is not None:
        if sd_base is None:
            parser.error("an SD scratch tree requires a packaged writable tree journal")
        base = base or sd_base
        if tree_read_only and goal:
            goal.sd_tree = sd_inspect
            goal.sd_tree_audit = True
        if base.generation and tree_source is None and definition == "publish-note":
            parser.error("publication on a seeded SD journal requires --add-to-tree")
    if definition == MEASURE_INPUT_GOAL and (f"/work/{COUNTER_GUEST_FILE}".encode("ascii") in base.files
                                             or f"/work/{COUNTER_GUEST_FILE}".encode("ascii") in base.directories):
        parser.error("the approved tree contains the file counter's ephemeral path")
    searches_approved_file = goal is not None and "search_tree_sha256" in goal.receipt
    if (args.tree_file and not file_update and not searches_approved_file
            and definition not in ("inspect-tree", MEASURE_INPUT_GOAL)):
        parser.error("--tree-file requires an inspection or reviewed tree update")
    if definition in ("replace-input", "delete-input") and not args.tree_file:
        parser.error(f"{definition} requires --tree-file")
    if args.native_tap and any((tree_source, args.input_from_machine, args.checkpoint_from_machine, args.rank_result)):
        parser.error("tree and checkpoint transfers and public rank export require an offline standalone machine")
    if args.rank_result and (definition != "local-rank" or goal.receipt["private"]
                             or any((args.scratch_tree, args.scratch_checkpoint, args.checkpoint_disk,
                                     args.durable_disk, args.checkpoint_from_machine, args.input_from_machine))):
        parser.error("--rank-result requires a public rank goal without attached data disks")
    args.mode = args.mode or ("probe-only" if args.standalone else "search")
    if args.tree_review_ms is not None and not args.retain_tree:
        parser.error("--tree-review-ms requires an operation that retains a tree for review")
    if args.extended_tree:
        if not args.scratch_tree or (base is not None and (sd_base is None or base.generation)):
            parser.error("--extended-tree requires a blank scratch tree")
        base = tree_base(EMPTY_EXTENDED_TREE)
    if base and base.format == EXTENDED_TREE and release is not None and not release.get("extended_tree_template"):
        parser.error("this native bundle does not provide the extended tree format")
    if args.retain_tree and (goal is None or goal.output_path is None and goal.expected_tree_files is None):
        parser.error("--retain-tree requires a managed guest publication")
    if args.retain_checkpoint and definition not in ("pause-search", NATIVE_CHECKPOINT_GOAL):
        parser.error("--retain-checkpoint requires pause-search or native-record-search")
    native_inspection = goal is not None and goal.inspects_native_checkpoint
    read_only_checkpoint = definition in READ_ONLY_RECOVERY_GOALS or native_inspection
    publication_checkpoint = None
    if args.checkpoint_from_machine is None and definition == NATIVE_INSPECT_GOAL and searches_approved_file:
        publication_checkpoint = model_publication_checkpoint(tree_source, provenance)
    source_checkpoint = args.checkpoint_from_machine is not None or publication_checkpoint is not None
    if (definition in RECOVERY_GOALS or native_inspection) != source_checkpoint:
        parser.error("checkpoint recovery goals require a pinned source checkpoint")
    managed_checkpoint = args.scratch_checkpoint or source_checkpoint
    if managed_checkpoint and (not args.standalone or args.machine_dir is None or args.checkpoint_disk is not None):
        parser.error("a managed checkpoint requires a standalone machine with its own checkpoint disk slot")
    if args.checkpoint_read_only and (not args.standalone or args.checkpoint_disk is None):
        parser.error("--checkpoint-read-only requires a standalone checkpoint disk")
    if args.standalone and any((args.journal, args.mcp_port is not None, args.ollama_model,
                                args.replay_journal, args.replay_session, args.replay_goal)):
        parser.error("standalone machines cannot attach a host service or its journal")
    if args.standalone and args.mode != "probe-only":
        parser.error("--standalone requires a local workload without a broker service")
    if args.review_ms is not None and (not args.artifact_path or not 1 <= args.review_ms < 2**43):
        parser.error("--review-ms requires a retained artifact and a positive duration below 2^43 ms")
    if args.artifact_path and (not args.scratch_tree or args.machine_dir is None):
        parser.error("--artifact-path requires --scratch-tree and --machine-dir")
    if args.scratch_tree and (args.lease_ms is None or args.durable_disk is not None):
        parser.error("--scratch-tree requires a lease and its own durable disk slot")
    if args.machine_dir is not None and args.lease_ms is None:
        parser.error("--machine-dir requires --lease-ms")
    if args.lease_ms is not None and not 0 < args.lease_ms < 2**63:
        parser.error("--lease-ms requires a positive 63-bit duration")
    # Reject invalid launch options before recording a machine or spending a checkpoint claim.
    validate_launch_options(args, parser, release, managed_checkpoint)
    if args.systemd_resources:
        if args.lease_ms is None or sys.platform != "linux":
            parser.error("--systemd-resources requires a Linux machine lease")
        try:
            args.cgroup_parent = systemd_parent()
        except (OSError, ValueError) as error:
            parser.error(str(error))
    if args.cgroup_parent is not None and (sys.platform != "linux" or args.lease_ms is None):
        parser.error("--cgroup-parent requires a Linux machine lease")
    if args.cpu_ms is not None and (args.cgroup_parent is None or not 1 <= args.cpu_ms < 2**53):
        parser.error("--cpu-ms requires a cgroup parent and a positive CPU allowance below 2^53 ms")
    if args.cpu_percent is not None and (args.cgroup_parent is None or not 1 <= args.cpu_percent <= (2**63-1)//1000):
        parser.error("--cpu-percent requires a cgroup parent and a positive CPU quota")
    if args.memory_mib is not None and (args.cgroup_parent is None or not 1 <= args.memory_mib < 2**43):
        parser.error("--memory-mib requires a cgroup parent and a positive memory limit")
    if args.max_tasks is not None and (args.cgroup_parent is None or not 1 <= args.max_tasks < 2**31):
        parser.error("--max-tasks requires a cgroup parent and a positive task limit")
    if args.lease_ms is not None:
        checkpoint = EMPTY_CHECKPOINT if args.scratch_checkpoint else None
        checkpoint_source = None
        if args.checkpoint_from_machine:
            try:
                seed = native_checkpoint_seed if native_inspection else checkpoint_seed
                checkpoint, checkpoint_source = seed(args.checkpoint_from_machine, args.checkpoint_sha256)
                if checkpoint_classification := checkpoint_source.get("classification"):
                    if not args.bundle_sha256:
                        raise ValueError("classified recovery requires a pinned standalone bundle")
                    goal.expect_classified_checkpoint(release, checkpoint_classification, checkpoint_source.get("journal_tag"))
                if limit := checkpoint_source.get("writable_page_limit"):
                    if not args.bundle_sha256:
                        raise ValueError("capped checkpoint recovery requires a pinned standalone bundle")
                    if native_inspection and tuple(map(int, release["version"].split("."))) < (0, 11, 276):
                        raise ValueError("the pinned release lacks native HTTPS checkpoint writable-page limits")
                    goal.expect_checkpoint_page_limit(release, limit)
            except (OSError, ValueError) as error:
                parser.error(str(error))
        elif publication_checkpoint is not None:
            checkpoint, checkpoint_source = publication_checkpoint
        if native_inspection:
            section = NETWORK_PEERS[checkpoint_source["peer"]]
            anchors = (release or {}).get("native_network", {}).get("trust_anchor_sha256", {})
            if not args.bundle_sha256 or anchors.get(section) != checkpoint_source["trust_anchor_sha256"]:
                parser.error("native checkpoint inspection requires a pinned bundle with the same peer trust anchor")
            if (checkpoint_source.get("checkpoint_operation") == "mcp-read"
                    and release.get("native_resource_checkpoint") is not True):
                parser.error("the pinned bundle does not support Native MCP resource checkpoints")
            if (checkpoint_source.get("checkpoint_operation") == MODEL_PLAN
                    and release.get("native_model_checkpoint") is not True):
                parser.error("the pinned bundle does not support Native model checkpoints")
            if (checkpoint_source.get("terminal_status") == "checkpoint-reply-limit"
                    and "model_prompt_tokens" in checkpoint_source
                    and release.get("native_model_checkpoint_usage") is not True):
                parser.error("the pinned bundle does not support Native model checkpoint usage")
            if ("model_token_ceiling" in checkpoint_source
                    and release.get("native_model_checkpoint_ceiling") is not True):
                parser.error("the pinned bundle does not support saved Native model token ceilings")
            try:
                goal.expect_native_inspection(checkpoint_source,
                                              require_failure_status=release.get("native_checkpoint_status") == 1)
            except ValueError as error:
                parser.error(str(error))
        _, worker_args = lease_options.parse_known_args()
        if args.qemu_sha256 is not None:
            worker_args.extend(["--qemu-sha256", args.qemu_sha256])
        if args.firecracker_sha256 is not None:
            worker_args.extend(["--firecracker-sha256", args.firecracker_sha256])
        if args.qemu_cpu_sha256 is not None:
            worker_args.extend(["--qemu-cpu-sha256", args.qemu_cpu_sha256])
        if args.rv64_vector_bits is not None:
            worker_args.extend(["--rv64-vector-bits", str(args.rv64_vector_bits)])
        for option, pin in firmware_pins.items():
            worker_args.extend(["--" + option.replace("_", "-"), pin])
        if args.native_tap is not None or args.uefi_boot or args.uboot_firmware or args.unleashed_sd:
            worker_args.extend(["--bundle", str(args.bundle), "--bundle-sha256", args.bundle_sha256])
            if args.bundle_publisher_key is not None:
                worker_args.extend(["--bundle-publisher-key", str(args.bundle_publisher_key)])
        elif release:
            worker_args.extend(["--arch", args.arch, "--kernel", str(args.kernel), "--kernel-sha256", args.kernel_sha256])
            if command_initrd is None:
                worker_args.extend(["--initrd", str(args.initrd), "--initrd-sha256", args.initrd_sha256])
        if goal and explicit_mode is None:
            worker_args.extend(["--mode", args.mode])
        record = None
        if args.machine_dir:
            secret = goal is not None and goal.receipt.get("classification") == "secret"
            record = MachineRecord(args.machine_dir, args.arch, args.accel, args.lease_ms, secret=secret)
        if record:
            transport = "native-network" if args.native_tap else "standalone" if args.standalone else "mediated"
            record.update("starting", transport=transport)
            if qualification_sha256 is not None:
                record.update("starting", qualification_report_sha256=qualification_sha256)
            if qualified_archive is not None:
                record.update("starting", qualified_archive=qualified_archive)
            if withdrawals is not None:
                record.update("starting", release_withdrawals_sha256=withdrawals.sha256)
            if args.qemu_sha256 is not None:
                record.update("starting", qemu_request_sha256=args.qemu_sha256)
            if args.firecracker_sha256 is not None:
                record.update("starting", vmm="firecracker", firecracker_request_sha256=args.firecracker_sha256)
            if args.qemu_cpu_sha256 is not None:
                record.update("starting", qemu_cpu_request_sha256=args.qemu_cpu_sha256)
            if args.rv64_vector_bits is not None:
                record.update("starting", rv64_vector_bits=args.rv64_vector_bits)
            if args.opensbi_sha256 is not None:
                record.update("starting", opensbi_request_sha256=args.opensbi_sha256)
            if args.board is not None:
                record.update("starting", board=args.board)
            if args.native_tap:
                network = {"interface": args.native_tap, **release["native_network"]}
                if sd_firmware is not None:
                    network.update(controller="gem", boot_data="host-ram")
                record.update("starting", network=network)
        if record and args.uefi_boot:
            record.update("starting", firmware_request={
                "medium": args.uefi_boot, "image_sha256": release["boot_media"]["sha256"],
                "code_sha256": args.uefi_code_sha256, "variables_sha256": args.uefi_vars_sha256,
            })
        if record and args.uboot_firmware:
            media = release["uboot_media"]
            record.update("starting", firmware_request={
                "medium": "uboot-extlinux", "image_sha256": media["sha256"],
                "code_sha256": args.uboot_firmware_sha256, "kernel_image_sha256": media["kernel_image_sha256"],
            })
        if record and args.qboot_firmware is not None:
            record.update("starting", firmware_request={"medium": "qboot", "code_sha256": args.qboot_sha256})
        if record and sd_firmware is not None:
            record.update("starting", firmware_request=sd_firmware)
        if checkpoint_source:
            record.update("starting", checkpoint_source=checkpoint_source)
            if read_only_checkpoint:
                worker_args.append("--checkpoint-read-only")
        if checkpoint_source and not read_only_checkpoint:
            completion = {
                "state": "unconfirmed", "source_sha256": checkpoint_source["sha256"],
                "phase": "completed" if definition == "resume-search" else "cancelled",
            }
            completion.update(local_checkpoint_policy(checkpoint_source))
            record.update("starting", checkpoint_completion=completion)
        if record and provenance:
            record.update("starting", input_artifact=provenance)
        if record and tree_source:
            record.update("starting", input_tree=tree_source)
            if tree_read_only and sd_media is None:
                worker_args.append("--durable-read-only")
        if record and release:
            record.update("starting", release=release)
        journal = None
        if record and args.mode not in (*PROBE_REPLIES, "recover", "replay"):
            journal = args.journal or record.directory / "broker.sqlite3"
            record.update("starting", journal_path=str(journal.resolve()))
            if args.journal is None:
                worker_args.extend(["--journal", str(journal)])
        elif record and args.mode == "replay" and args.journal is None:
            worker_args.extend(["--journal", str(record.directory / "broker.sqlite3")])
        sd_boot = None
        if sd_media is not None and (args.scratch_tree or goal is not None and sd_media.get("scratch", False)):
            sd_boot = args.bundle / sd_media["file"], sd_media
        try:
            if checkpoint_source and not read_only_checkpoint:
                try:
                    claim_checkpoint(args.checkpoint_from_machine, checkpoint_source, record.data["machine_id"], definition)
                except (OSError, ValueError) as error:
                    record.finish("failed", 1)
                    parser.error(str(error))
            code = supervise([sys.executable, "-B", __file__, *worker_args], args.lease_ms, record,
                             scratch=args.scratch_tree, artifact_path=args.artifact_path, review_ms=args.review_ms,
                             goal=goal, journal=journal, retain_checkpoint=args.retain_checkpoint, initrd=command_initrd,
                             checkpoint=checkpoint, keep_tree=args.retain_tree, tree_read_only=tree_read_only,
                             tree_review_ms=args.tree_review_ms, sd_boot=sd_boot,
                             cgroup_parent=args.cgroup_parent, limits=Limits(args.max_tasks or 64, args.memory_mib or 512,
                                                                         args.cpu_percent or 100, args.cpu_ms), base=base)
            if code == 0 and (args.rank_result or args.wasi_result or args.protected_wasi_result):
                try:
                    if args.protected_wasi_result:
                        result_bytes = goal.take_protected_wasi_reply(record.data)
                    else:
                        result_bytes = public_wasi_result(record.data) if args.wasi_result else public_rank_result(record.data)
                except ValueError as error:
                    parser.error(str(error))
                sys.stdout.buffer.write(result_bytes)
            return code
        finally:
            if record:
                record.close()
    default_journal = REPLAY_JOURNAL if args.mode == "replay" else JOURNAL
    path = (args.journal or default_journal).resolve()
    checkpoint_disk = args.checkpoint_disk
    if checkpoint_disk is not None and args.standalone:
        try:
            checkpoint_image(checkpoint_disk)
        except (OSError, ValueError) as error:
            parser.error(str(error))
    durable_disk = args.durable_disk
    if durable_disk is not None:
        durable_disk = durable_disk.resolve()
        if (
            checkpoint_disk is not None and checkpoint_disk.exists() and durable_disk.samefile(checkpoint_disk)
        ):
            parser.error("--durable-disk must be separate from --checkpoint-disk")
        stat = durable_disk.stat()
        identity = (stat.st_dev, stat.st_ino)
        for sqlite_path in (path, args.replay_journal):
            if sqlite_path is not None and identity in journal_files(sqlite_path.resolve()):
                parser.error("--durable-disk must be separate from SQLite journals and their sidecars")
    # Resolve release inputs before creating a journal session or checkpoint disk.
    with TemporaryDirectory(prefix="clavenar-boot-inputs-") as directory:
        root = Path(directory)
        boot_files = firmware = qemu = opensbi = qboot = sd_spl = firecracker = None
        restricted = os.getenv("CLV_LEASED_WORKER") == "1"
        try:
            if args.qemu_sha256 is not None:
                emulator = machine(args.arch, args.accel, board=args.board)[0]
                executable = args.qemu_executable or which(emulator, path=os.defpath if restricted else None)
                if executable is None:
                    raise ValueError(f"could not locate {emulator} for the QEMU pin")
                qemu = snapshot(Path(executable), root / emulator, args.qemu_sha256,
                                maximum=64 * 1024 * 1024, executable=True)
            if args.firecracker_executable is not None:
                firecracker = snapshot(args.firecracker_executable, root / "firecracker", args.firecracker_sha256,
                                       maximum=MAX_FIRECRACKER_BYTES, executable=True)
            if args.opensbi_firmware is not None:
                opensbi = snapshot(args.opensbi_firmware, root / "opensbi.bin", args.opensbi_sha256,
                                   maximum=2 * 1024 * 1024)
            if args.qboot_firmware is not None:
                qboot = snapshot(args.qboot_firmware, root / QBOOT_ROM, args.qboot_sha256, maximum=MAX_QBOOT_BYTES)
                firmware = {"medium": "qboot", "code_sha256": qboot.digest}
            kernel = snapshot(args.kernel, root / "kernel.elf", args.kernel_sha256)
            if restricted and os.environ.pop("CLV_LEASED_SECRET_INITRD", None) == "1":
                if args.initrd is None or args.initrd_sha256 is not None:
                    raise ValueError("the Secret initrd requires a private supervisor approval")
                initrd = verify_sealed_boot_file(args.initrd, receive_secret_initrd_digest())
            else:
                initrd = snapshot(args.initrd, root / "initrd", args.initrd_sha256) if args.initrd else None
            if args.uefi_boot:
                media = release["boot_media"]
                image = snapshot(args.bundle / media["file"], root / media["file"],
                                 media["sha256"], maximum=64 * 1024 * 1024)
                code = snapshot(args.uefi_code, root / "code.fd", args.uefi_code_sha256,
                                maximum=8 * 1024 * 1024)
                variables = snapshot(args.uefi_vars, root / "variables.fd", args.uefi_vars_sha256,
                                     maximum=8 * 1024 * 1024)
                variables.path.chmod(0o600)
                loader = verify_payloads(image.path, root, kernel.digest, initrd.digest)
                firmware = {
                    "medium": args.uefi_boot, "image_sha256": image.digest,
                    "code_sha256": code.digest, "variables_sha256": variables.digest,
                    "efi_loader_sha256": loader,
                }
                boot_files = uefi_arguments(image.path, code.path, variables.path, args.uefi_boot)
            if args.uboot_firmware:
                media = release["uboot_media"]
                image = snapshot(args.bundle / media["file"], root / media["file"],
                                 media["sha256"], maximum=VOLUME_BYTES)
                code = snapshot(args.uboot_firmware, root / "uboot.elf", args.uboot_firmware_sha256,
                                maximum=8 * 1024 * 1024)
                verify_uboot(image.path, media["kernel_image_sha256"], initrd.digest,
                             **gem_boot_options(release))
                firmware = {
                    "medium": "uboot-extlinux", "image_sha256": image.digest,
                    "code_sha256": code.digest, "kernel_image_sha256": media["kernel_image_sha256"],
                }
                boot_files = uboot_arguments(image.path, code.path, board=args.board)
            if sd_firmware is not None:
                prepared = restricted and (sd_media.get("scratch") or "writable_tree" in sd_media)
                scratch = Path(os.environ["TMPDIR"]) / SD_PRIVATE_COPY if prepared else None
                private_copy = scratch is not None and scratch.is_file()
                signed_sd = args.bundle / sd_media["file"]
                derived_tree_pin = os.environ.get("CLV_LEASED_SD_TREE_SHA256") if restricted else None
                read_only_sd_tree = derived_tree_pin is not None and os.getenv("CLV_LEASED_SD_TREE_READ_ONLY") == "1"
                if derived_tree_pin is not None and (not private_copy or "writable_tree" not in sd_media):
                    raise ValueError("a derived SD journal requires a private copy of the signed writable image")
                firmware = sd_firmware
                if private_copy:
                    sd_image = scratch
                    with sd_image.open("rb") as source:
                        image_pin = file_digest(source, "sha256").hexdigest()
                    if derived_tree_pin is not None:
                        initial_tree = read_writable_tree(signed_sd, sd_media["writable_tree"])
                        seed = confirm_derived_tree(sd_image, sd_media, initial_tree, read_only=read_only_sd_tree)
                        if sha256(seed).hexdigest() != derived_tree_pin:
                            raise ValueError("the private SD tree differs from the approved journal seed")
                        firmware = derived_tree_firmware(sd_firmware, image_pin, derived_tree_pin, read_only=read_only_sd_tree)
                    elif image_pin != sd_media["sha256"]:
                        raise ValueError("the private SD boot copy differs from the signed image")
                else:
                    sd_image = snapshot(signed_sd, root / sd_media["file"],
                                        sd_media["sha256"], maximum=SD_BYTES).path
                sd_spl = snapshot(args.bundle / SD_SPL, root / SD_SPL,
                                  sd_media["spl_sha256"], maximum=SPL_MAX_BYTES)
                media = release["uboot_media"]
                volume = snapshot(args.bundle / media["file"], root / media["file"],
                                  media["sha256"], maximum=VOLUME_BYTES)
                verify_uboot(volume.path, media["kernel_image_sha256"], initrd.digest,
                             **gem_boot_options(release))
                verify_unleashed_sd(signed_sd if derived_tree_pin is not None else sd_image, sd_media)
                if "unleashed_input" in release:
                    verify_sd_input(volume.path, release["unleashed_input"])
                boot_files = sd_arguments(sd_image, private_copy=private_copy)
        except (OSError, ValueError) as error:
            parser.error(str(error))
        identity = BootIdentity(args.arch, args.accel, kernel.digest, initrd.digest if initrd else None,
                                firmware=firmware, board=args.board, qemu_sha256=qemu.digest if qemu else None,
                                opensbi_sha256=opensbi.digest if opensbi else None,
                                firecracker_sha256=firecracker.digest if firecracker else None)
        if firecracker is not None:
            disks = (("rename", durable_disk, args.durable_read_only),
                     ("checkpoint", checkpoint_disk, args.checkpoint_read_only))
            return run_firecracker(firecracker.path, root, kernel.path, initrd.path if initrd else None,
                                   disks, partial(notify_ready, identity))
        boot = partial(run_qemu, durable_disk=durable_disk, kernel=kernel.path,
                       initrd=initrd.path if initrd else None, arch=args.arch, accel=args.accel, board=args.board,
                       restricted=restricted, standalone=args.standalone,
                       checkpoint_read_only=args.checkpoint_read_only, durable_read_only=args.durable_read_only,
                       native_tap=args.native_tap, boot_files=boot_files,
                       memory_mib=256 if args.uboot_firmware else 128,
                       qemu_executable=qemu.path if qemu else None,
                       qemu_cpu_sha256=args.qemu_cpu_sha256,
                       rv64_vector_bits=args.rv64_vector_bits,
                       sd_spl=sd_spl.path if sd_spl else None,
                       sd_tcg_thread=sd_firmware.get("tcg_thread") if sd_firmware else None,
                       opensbi_firmware=opensbi.path if opensbi else None,
                       qboot_firmware=qboot.path if qboot else None,
                       on_ready=partial(notify_ready, identity, journal=path))
        if args.standalone:
            return boot(b"", checkpoint_disk=checkpoint_disk)
        return run_session(args, parser, path, checkpoint_disk, boot, identity)


def run_session(args, parser, path, checkpoint_disk, boot, identity):
    if args.mode == "replay":
        source = args.replay_journal.resolve()
        if journal_files(source) & journal_files(path):
            parser.error("--journal must be separate from --replay-journal")
        replay = load_goal_replay(source, args.replay_session, args.replay_goal)
        with closing(sqlite3.connect(path)) as db:
            journal = ReplayJournal(db, source, replay)
            print(f"replay session={journal.session} journal={path}", file=sys.stderr, flush=True)
            print(
                f"replay source session={replay.session} goal={replay.goal} launch={replay.launch} "
                f"journal={source}", file=sys.stderr, flush=True,
            )
            handle = partial(replay.reply, record=journal.record)
            return boot(b"PONG", partial(serve_requests, handle=handle), session=journal.session)

    if args.mode in PROBE_REPLIES:
        return boot(PROBE_REPLIES[args.mode])

    if checkpoint_disk is not None and checkpoint_disk.resolve() == path:
        parser.error("--checkpoint-disk and --journal must be different files")
    if args.mode == "recover":
        session = checkpoint_session(checkpoint_disk)
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            print(f"recovering host checkpoint {session} journal={path}", file=sys.stderr, flush=True)
            handle = partial(handle_checkpoint_request, db, session)
            return boot(b"PONG", partial(serve_requests, handle=handle), checkpoint_disk, session=session)

    model = None
    call_budget = None
    combined = args.mode == "combined"
    if args.mode in ("ollama", "combined"):
        model = args.ollama_model
        budget = args.budget_tokens
        budget_info = f"budget_tokens={budget} model={model}"
        selector = COMBINED_PLAN if combined else MODEL_GREETING
        messages = COMBINED_MESSAGES if combined else GREETING_MESSAGES
        run_model = partial(run_ollama_plan, model, args.ollama_port, messages=messages)
        services = {selector: Service(run_model, MAX_TOKENS)}
        if combined:
            call_budget = args.budget_calls
            budget_info += f" budget_calls={call_budget} mcp_port={args.mcp_port}"
            search = Service(partial(run_mcp_search, args.mcp_port), 1)
            services[COMBINED_TOOL] = search
            services[ORGANIZER_MCP_TOOL] = search
            organize = partial(run_ollama_plan, model, args.ollama_port, messages=ORGANIZER_MCP_MESSAGES)
            services[ORGANIZER_MCP_PLAN] = Service(organize, MAX_TOKENS)
        else:
            organize = partial(run_ollama_plan, model, args.ollama_port, messages=ORGANIZER_MESSAGES)
            services[ORGANIZER_PLAN] = Service(organize, MAX_TOKENS)
    elif args.mode == "mcp":
        budget = args.budget_calls
        budget_info = f"budget_calls={budget} mcp_port={args.mcp_port}"
        services = {MCP_SEARCH: Service(partial(run_mcp_search, args.mcp_port), 1)}
    else:
        budget = args.budget_units
        budget_info = f"budget_units={budget}"
        action = MOCK_ACTIONS[args.mode]

        def run_request(_operation_id: str) -> RequestResult | None:
            return None if action is None else RequestResult(Reply(action), MOCK_USED_UNITS)

        services = {MOCK_GREETING: Service(run_request, MOCK_MAX_UNITS)}

    with closing(sqlite3.connect(path, isolation_level=None)) as db:
        journal = Journal(db)
        session = uuid4().hex
        if checkpoint_disk is not None:
            create_checkpoint_disk(checkpoint_disk, session)
        journal.create_session(session, budget, model, call_budget, boot_identity=identity)
        print(
            f"host session {session} {budget_info} journal={path}",
            file=sys.stderr,
            flush=True,
        )

        if checkpoint_disk is None:
            handle = partial(handle_live_request, journal, session, services)
        else:
            dispatch = partial(dispatch_checkpoint, journal, session, services[MCP_SEARCH])
            handle = partial(handle_checkpoint_request, db, session, dispatch=dispatch)
        return boot(b"PONG", partial(serve_requests, handle=handle), checkpoint_disk, session=session)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as error:
        print(f"host bridge: {error}", file=sys.stderr)
        raise SystemExit(1) from None
    except KeyboardInterrupt:
        raise SystemExit(130) from None
