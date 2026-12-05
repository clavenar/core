"""Bounded local checkpoint images for standalone native machines."""

from fcntl import LOCK_EX, LOCK_SH, flock
from hashlib import sha256
import os
import re
import stat
from struct import Struct, pack_into, unpack_from
from zlib import crc32

from machine_record import load_state, read_status, retain_read_only, sync_directory, write_state
from qemu_native import NETWORK_PEERS


SECTOR = 512
HEADER = b"CLVCHK01".ljust(SECTOR, b"\0")
MIN_BYTES = 3 * SECTOR
MAX_BYTES = 1024 * 1024
EMPTY_CHECKPOINT = HEADER.ljust(MIN_BYTES, b"\0")

SLOT_HEADER = Struct("<IIQ")
SLOT_CHECKSUM_OFFSET = SECTOR - 4
GUEST_ONLY_PAUSED = 0x81
GUEST_ONLY_COMPLETED = 0x83
CONFIDENTIAL_PAUSED = 0x21
CONFIDENTIAL_COMPLETED = 0x23
# Core 0.11.238 used the legacy tags on full-size Internal local records.
LEGACY_INTERNAL_PAUSED = 0x11
LEGACY_INTERNAL_COMPLETED = 0x13
INTERNAL_PAUSED = 0xA1
INTERNAL_COMPLETED = 0xA3
LOCAL_CHECKPOINT_TAGS = {
    GUEST_ONLY_PAUSED: (None, (GUEST_ONLY_COMPLETED,)),
    CONFIDENTIAL_PAUSED: ("confidential", (CONFIDENTIAL_COMPLETED,)),
    LEGACY_INTERNAL_PAUSED: ("internal", (LEGACY_INTERNAL_COMPLETED, INTERNAL_COMPLETED)),
    INTERNAL_PAUSED: ("internal", (INTERNAL_COMPLETED,)),
}
NATIVE_PENDING = 9
NATIVE_COMPLETED = 10
NATIVE_TOOL_FAILED = 15
NATIVE_REPLY_LIMIT = 17
NATIVE_RPC_ERROR = 19
NATIVE_RESOURCE_READ = 0x20
NATIVE_MODEL_PLAN = 0x40
NATIVE_MODEL_CEILING = 0x80
NATIVE_OPERATION_MASK = NATIVE_RESOURCE_READ | NATIVE_MODEL_PLAN
NATIVE_RECORD_FLAGS = NATIVE_OPERATION_MASK | NATIVE_MODEL_CEILING
NATIVE_PAGE_LIMIT_FLAG = 0x40
MODEL_PLAN = "native-model-plan"
MODEL_PLAN_ACTIONS = {"search": 1, "skip": 3}
MODEL_PLAN_RECORD = Struct("<BHH")
MODEL_USAGE_RECORD = Struct("<HH")
MODEL_PLAN_FIELDS = ("model_action", "model_prompt_tokens", "model_generated_tokens")
MODEL_PROMPT_TOKEN_LIMIT = 2048
MODEL_GENERATED_TOKEN_LIMIT = 32
MODEL_TOKEN_RESERVATION = MODEL_PROMPT_TOKEN_LIMIT + MODEL_GENERATED_TOKEN_LIMIT
MODEL_TOKEN_BUDGET_EXHAUSTED = "model-token-budget-exhausted"
NATIVE_FAILURES = {
    NATIVE_TOOL_FAILED: "mcp-tool-failed",
    NATIVE_REPLY_LIMIT: "checkpoint-reply-limit",
    NATIVE_RPC_ERROR: "mcp-rpc-error",
}
NATIVE_HEADER_BYTES = 34
NATIVE_PEERS = tuple(NETWORK_PEERS)
CANCELLED = b"\x04"
# Tag and 34-byte definition pin, then three u64 fields before spent and reserved.
REPLY_BALANCE_OFFSET = 1 + 34 + 3 * 8
PAGE_LIMIT_OFFSET = 133
CAPPED_PAUSE_BYTES = PAGE_LIMIT_OFFSET + 8
HELPER_CAPPED_PAUSE_BYTES = CAPPED_PAUSE_BYTES + 8
CHECKPOINT_PAGE_OPTIONS = {
    "writable_page_limit": "--writable-pages",
    "helper_writable_page_limit": "--helper-writable-pages",
}


def checkpoint_page_limits(record):
    limits = {field: record[field] for field in CHECKPOINT_PAGE_OPTIONS if field in record}
    for field, limit in limits.items():
        if type(limit) is not int or not 1 <= limit < 1 << 64:
            raise ValueError(f"{field} requires a positive 64-bit integer")
    return limits


def supports_checkpoint_page_limits(release, limits, *, https=False):
    if not limits:
        return True
    version = tuple(map(int, release.get("version", "0").split(".")))
    layouts = release.get("goal_create_support", {}).get("layout_bitmap", 0)
    if "helper_writable_page_limit" in limits:
        return not https and version >= (0, 11, 279) and bool(layouts & (1 << 13))
    minimum_patch = 276 if https else 273
    return version >= (0, 11, minimum_patch) and bool(layouts & (1 << 12))


def checkpoint_page_limit_steps(limits):
    return tuple(("goal budget", rb"(?m)^" + f"{field}={limit}".encode("ascii") + rb"\r?$")
                 for field, limit in limits.items())


def cap_checkpoint_pause(steps, limits):
    if not limits:
        return steps
    boot, (create, expected), *rest = steps
    options = " ".join(f"{CHECKPOINT_PAGE_OPTIONS[field]} {limit}" for field, limit in limits.items())
    return (boot, (f"{create} {options}", expected), *rest, *checkpoint_page_limit_steps(limits))


def checkpoint_image(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as source:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not MIN_BYTES <= info.st_size <= MAX_BYTES or info.st_size % SECTOR:
            raise ValueError("expected a sector-aligned local checkpoint image between 1536 bytes and 1 MiB")
        data = source.read(MAX_BYTES + 1)
    if len(data) != info.st_size or data[:SECTOR] != HEADER:
        raise ValueError("invalid native local checkpoint image")
    return data


def _slot_payload(slot, expected_generation):
    version, length, generation = SLOT_HEADER.unpack_from(slot)
    start = SLOT_HEADER.size
    end = start + length
    checksum = unpack_from("<I", slot, SLOT_CHECKSUM_OFFSET)[0]
    if (version != 1 or generation != expected_generation or end > SLOT_CHECKSUM_OFFSET
            or any(slot[end:SLOT_CHECKSUM_OFFSET]) or crc32(slot[:SLOT_CHECKSUM_OFFSET]) != checksum):
        return None
    return slot[start:end]


def _paused_payload(data):
    # The managed recipe starts with a fresh disk and pauses a built-in search once.
    if len(data) != MIN_BYTES or data[:SECTOR] != HEADER or any(data[2 * SECTOR:]):
        raise ValueError("expected an initial local checkpoint")
    paused = _slot_payload(data[SECTOR:2 * SECTOR], 1)
    # Older records omit one or both page limits, the helper read limit or CPU balances.
    if (not paused or len(paused) not in (93, 125, 133, CAPPED_PAUSE_BYTES, HELPER_CAPPED_PAUSE_BYTES)
            or paused[0] not in LOCAL_CHECKPOINT_TAGS
            or paused[0] == LEGACY_INTERNAL_PAUSED and len(paused) != 133):
        raise ValueError("expected a verified protected pause in generation one")
    limits = {}
    if len(paused) == HELPER_CAPPED_PAUSE_BYTES:
        whole, helper = unpack_from("<QQ", paused, PAGE_LIMIT_OFFSET)
        if whole:
            limits["writable_page_limit"] = whole
        limits["helper_writable_page_limit"] = helper
    elif len(paused) == CAPPED_PAUSE_BYTES:
        limits["writable_page_limit"] = unpack_from("<Q", paused, PAGE_LIMIT_OFFSET)[0]
    return paused, checkpoint_page_limits(limits)


def local_checkpoint_policy(receipt):
    policy = checkpoint_page_limits(receipt)
    if "classification" in receipt:
        policy["classification"] = receipt["classification"]
    return policy


def pause_receipt(data):
    paused, limits = _paused_payload(data)
    classification, _ = LOCAL_CHECKPOINT_TAGS[paused[0]]
    receipt = {"state": "retained", "phase": "paused", "generation": 1,
               "bytes": len(data), "sha256": sha256(data).hexdigest(), **limits}
    if classification is not None:
        receipt["classification"] = classification
    if classification == "internal":
        receipt["journal_tag"] = paused[0]
    return receipt


def retain_pause(path, directory, goal):
    receipt = pause_receipt(checkpoint_image(path))
    if local_checkpoint_policy(receipt) != local_checkpoint_policy(goal):
        raise ValueError("the checkpoint policy differs from the admitted goal")
    retain_read_only(path, directory / "checkpoint.img")
    return receipt


def checkpoint_seed(directory, expected):
    if read_status(directory)["state"] != "finished":
        raise ValueError("the checkpoint producer must have finished")
    with (directory / "lease.lock").open("rb") as lock:
        flock(lock, LOCK_SH)
        machine = load_state(directory)
        receipt = machine.get("checkpoint", {})
        if (machine["state"] != "finished" or receipt.get("state") != "retained"
                or receipt.get("sha256") != expected):
            raise ValueError("expected an available checkpoint with the specified SHA-256")
        data = checkpoint_image(directory / "checkpoint.img")
        if pause_receipt(data) != receipt:
            raise ValueError("checkpoint bytes differ from the producer receipt")
        source = {"machine_id": machine["machine_id"], "architecture": machine["architecture"],
                  "sha256": expected, "generation": receipt["generation"]}
        source.update(local_checkpoint_policy(receipt))
        if "journal_tag" in receipt:
            source["journal_tag"] = receipt["journal_tag"]
        return data, source


def claim_checkpoint(directory, source, consumer, definition):
    # A durable claim precedes guest execution. A lost consumer cannot replay a reservation.
    with (directory / "lease.lock").open("rb") as lock:
        flock(lock, LOCK_EX)
        machine = load_state(directory)
        receipt = machine.get("checkpoint", {})
        if (machine["machine_id"] != source["machine_id"] or machine["state"] != "finished"
                or receipt.get("state") != "retained" or receipt.get("sha256") != source["sha256"]
                or local_checkpoint_policy(receipt) != local_checkpoint_policy(source)):
            raise ValueError("the source checkpoint is no longer available")
        receipt.update(state="claimed", consumer_id=consumer, operation=definition)
        write_state(directory, machine)


def confirm_terminal(image, original, phase):
    # The second slot must settle the identical paused definition, reply and budgets.
    if len(image) != MIN_BYTES or image[:2 * SECTOR] != original[:2 * SECTOR]:
        raise ValueError("the checkpoint lost its original pause")
    paused, limits = _paused_payload(original)
    classification, completion_tags = LOCAL_CHECKPOINT_TAGS[paused[0]]
    terminal = _slot_payload(image[2 * SECTOR:], 2)
    if phase == "cancelled":
        valid = terminal == CANCELLED
    else:
        expected = bytearray(paused)
        pack_into("<QQ", expected, REPLY_BALANCE_OFFSET, 36, 0)
        valid = bool(terminal) and terminal[0] in completion_tags and terminal[1:] == expected[1:]
    if not valid:
        raise ValueError("unconfirmed local checkpoint transition")
    disposition = {"state": "discarded", "phase": phase, "generation": 2, **limits}
    checksum = unpack_from("<I", image, len(image) - 4)[0]
    receipt = {"state": "confirmed", "phase": phase, "generation": 2,
               "source_sha256": sha256(original).hexdigest(), "checksum": f"{checksum:08x}", **limits}
    if classification is not None:
        disposition["classification"] = receipt["classification"] = classification
    return disposition, receipt


def reconcile_checkpoint(directory, digest, consumer_directory):
    consumer = read_status(consumer_directory)
    if consumer["state"] in ("starting", "booting", "running"):
        raise ValueError("the checkpoint consumer has not finished")
    if read_status(directory)["state"] != "finished":
        raise ValueError("the checkpoint producer must have finished")
    with (directory / "lease.lock").open("rb") as lock:
        flock(lock, LOCK_EX)
        machine = load_state(directory)
        claim = machine.get("checkpoint", {})
        admitted = consumer.get("checkpoint_source", {})
        completion = consumer.get("checkpoint_completion", {})
        phase = {"resume-search": "completed", "cancel-search": "cancelled"}.get(claim.get("operation"))
        policy = local_checkpoint_policy(claim)
        if (claim.get("state") not in ("claimed", "revoked") or claim.get("sha256") != digest
                or claim.get("consumer_id") != consumer["machine_id"]
                or admitted.get("machine_id") != machine["machine_id"] or admitted.get("sha256") != digest
                or completion.get("source_sha256") != digest or phase is None or completion.get("phase") != phase
                or local_checkpoint_policy(admitted) != policy
                or local_checkpoint_policy(completion) != policy):
            raise ValueError("the consumer does not match the recorded checkpoint claim")
        state = completion.get("state")
        if state == "confirmed":
            checksum = completion.get("checksum")
            if (consumer["state"] != "finished" or consumer.get("exit_status") != 0
                    or completion.get("generation") != 2 or not isinstance(checksum, str)
                    or not re.fullmatch(r"[a-f0-9]{8}", checksum)):
                raise ValueError("the consumer has an invalid terminal checkpoint receipt")
        elif state != "unconfirmed" or consumer["state"] == "finished":
            raise ValueError("the consumer has no terminal checkpoint disposition")
        if "completion" in claim and claim["completion"] != completion:
            raise ValueError("the checkpoint claim already has a different terminal receipt")
        if "completion" not in claim:
            claim["completion"] = completion
            write_state(directory, machine)
        return machine


def native_checkpoint_receipt(data, *, allow_pending=False):
    if len(data) != MIN_BYTES or data[:SECTOR] != HEADER:
        raise ValueError("expected a bounded local native HTTPS journal")
    pending_slot, terminal_slot = data[SECTOR:2 * SECTOR], data[2 * SECTOR:]
    pending = _slot_payload(pending_slot, 1)
    if (pending is None or len(pending) < NATIVE_HEADER_BYTES
            or pending[0] & ~NATIVE_RECORD_FLAGS != NATIVE_PENDING
            or pending[0] & NATIVE_OPERATION_MASK == NATIVE_OPERATION_MASK
            or (pending[1] & ~NATIVE_PAGE_LIMIT_FLAG) >= len(NATIVE_PEERS)):
        raise ValueError("native HTTPS journal has no valid pending record")
    operation = pending[0] & NATIVE_OPERATION_MASK
    has_ceiling = bool(pending[0] & NATIVE_MODEL_CEILING)
    has_page_limit = bool(pending[1] & NATIVE_PAGE_LIMIT_FLAG)
    page_limit_offset = NATIVE_HEADER_BYTES + (8 if has_ceiling else 0)
    header_bytes = page_limit_offset + (8 if has_page_limit else 0)
    if len(pending) != header_bytes or has_ceiling and operation != NATIVE_MODEL_PLAN:
        raise ValueError("invalid native HTTPS pending record length or operation")
    binding = {"bytes": len(data), "sha256": sha256(data).hexdigest(),
               "peer": NATIVE_PEERS[pending[1] & ~NATIVE_PAGE_LIMIT_FLAG],
               "peer_policy_sha256": pending[2:NATIVE_HEADER_BYTES].hex()}
    if operation == NATIVE_RESOURCE_READ:
        binding["checkpoint_operation"] = "mcp-read"
    elif operation == NATIVE_MODEL_PLAN:
        binding["checkpoint_operation"] = MODEL_PLAN
    if has_ceiling:
        ceiling = unpack_from("<Q", pending, NATIVE_HEADER_BYTES)[0]
        if ceiling < MODEL_TOKEN_RESERVATION:
            raise ValueError("the saved model ceiling cannot cover the required reservation")
        binding["model_token_ceiling"] = ceiling
    if has_page_limit:
        limit = unpack_from("<Q", pending, page_limit_offset)[0]
        if not limit:
            raise ValueError("invalid native HTTPS checkpoint writable-page limit")
        binding["writable_page_limit"] = limit
    if allow_pending and not any(terminal_slot):
        checksum = unpack_from("<I", pending_slot, SLOT_CHECKSUM_OFFSET)[0]
        return {**binding, "phase": "native-pending", "generation": 1, "checksum": f"{checksum:08x}"}

    terminal = _slot_payload(terminal_slot, 2)
    if (terminal is None or len(terminal) < header_bytes + 16
            or pending[1:] != terminal[1:header_bytes]
            or (pending[0] ^ terminal[0]) & NATIVE_RECORD_FLAGS):
        raise ValueError("native HTTPS journal does not contain a matching pending and terminal pair")
    tag = terminal[0] & ~NATIVE_RECORD_FLAGS
    tx, rx = unpack_from("<QQ", terminal, header_bytes)
    reply = terminal[header_bytes + 16:]
    outcome = NATIVE_FAILURES.get(tag)
    if not tx or not rx:
        raise ValueError("native HTTPS terminal checkpoint has no exchanged traffic")
    usage_only = (operation == NATIVE_MODEL_PLAN and tag == NATIVE_REPLY_LIMIT
                  and len(reply) == MODEL_USAGE_RECORD.size)
    if outcome is not None and (not reply or usage_only):
        if (tag == NATIVE_TOOL_FAILED and operation or
                tag == NATIVE_RPC_ERROR and operation == NATIVE_MODEL_PLAN):
            raise ValueError("native checkpoint failure belongs to a different operation")
        details = {"phase": "native-failed", "terminal_status": outcome}
        if usage_only:
            details.update(native_model_usage(*MODEL_USAGE_RECORD.unpack(reply)))
    elif tag == NATIVE_COMPLETED and operation == NATIVE_MODEL_PLAN:
        if len(reply) != MODEL_PLAN_RECORD.size:
            raise ValueError("invalid native model checkpoint reply length")
        code, prompt, generated = MODEL_PLAN_RECORD.unpack(reply)
        action = next((name for name, value in MODEL_PLAN_ACTIONS.items() if value == code), None)
        details = {"phase": "native-completed", **native_model_plan_receipt(action, prompt, generated)}
    elif tag == NATIVE_COMPLETED and valid_native_checkpoint_text(reply, operation == NATIVE_RESOURCE_READ):
        details = {"phase": "native-completed", "reply_sha256": sha256(reply).hexdigest()}
    else:
        raise ValueError("invalid native HTTPS terminal checkpoint payload")
    checksum = unpack_from("<I", terminal_slot, SLOT_CHECKSUM_OFFSET)[0]
    return {**binding, **details, "generation": 2, "checksum": f"{checksum:08x}",
            "network_tx": tx, "network_rx": rx}


def confirm_native_checkpoint(path, goal):
    receipt = native_checkpoint_receipt(checkpoint_image(path))
    for key in ("peer", "peer_policy_sha256", "network_tx", "network_rx", "reply_sha256", "terminal_status",
                "checkpoint_operation", "writable_page_limit", *MODEL_PLAN_FIELDS):
        if receipt.get(key) != goal.get(key):
            raise ValueError("native HTTPS journal differs from the completed guest audit")
    if receipt.get("model_token_ceiling") != goal.get("checkpoint_model_token_ceiling"):
        raise ValueError("the saved model ceiling differs from the completed guest audit")
    return receipt


def confirm_pending_native_checkpoint(path, goal):
    receipt = native_checkpoint_receipt(checkpoint_image(path), allow_pending=True)
    if (receipt["phase"] != "native-pending" or receipt["peer"] != goal["peer"]
            or receipt.get("checkpoint_operation") != goal.get("checkpoint_operation")
            or receipt.get("model_token_ceiling") != goal.get("expected_checkpoint_model_ceiling")
            or receipt.get("writable_page_limit") != goal.get("writable_page_limit")):
        raise ValueError("the pending journal differs from the admitted HTTPS operation")
    # Model journals extend the active peer digest with the fixed inference request.
    if (receipt.get("checkpoint_operation") != MODEL_PLAN
            and receipt["peer_policy_sha256"] != goal.get("peer_policy_sha256")):
        raise ValueError("the pending journal differs from the admitted peer policy")
    return receipt


def confirm_native_checkpoint_inspection(recovered, source):
    actual = {
        "generation": int(recovered["checkpoint_generation"], 16),
        "peer": recovered["checkpoint_peer"],
        "peer_policy_sha256": recovered["checkpoint_policy"],
        "network_tx": int(recovered["checkpoint_tx"]) if "checkpoint_tx" in recovered else None,
        "network_rx": int(recovered["checkpoint_rx"]) if "checkpoint_rx" in recovered else None,
        "reply_sha256": recovered.get("reply_sha256"),
        "terminal_status": recovered.get("terminal_status"),
        "checkpoint_operation": recovered.get("checkpoint_operation"),
        "model_token_ceiling": recovered.get("checkpoint_model_token_ceiling"),
        **{key: recovered.get(key) for key in MODEL_PLAN_FIELDS},
    }
    pending = recovered.get("checkpoint_phase") == "native-pending"
    if actual != {key: source.get(key) for key in actual} or pending != (source["phase"] == "native-pending"):
        raise ValueError("recovered native checkpoint differs from the admitted receipt")


def native_model_usage(prompt, generated):
    if not 0 <= prompt <= MODEL_PROMPT_TOKEN_LIMIT or not 0 <= generated <= MODEL_GENERATED_TOKEN_LIMIT:
        raise ValueError("invalid native model checkpoint token usage")
    return {"model_prompt_tokens": prompt, "model_generated_tokens": generated}


def native_model_plan_receipt(action, prompt, generated):
    if action not in MODEL_PLAN_ACTIONS:
        raise ValueError("invalid native model checkpoint decision")
    usage = native_model_usage(prompt, generated)
    reply = MODEL_PLAN_RECORD.pack(MODEL_PLAN_ACTIONS[action], prompt, generated)
    return {**usage, "model_action": action, "reply_sha256": sha256(reply).hexdigest()}


def model_search_reply(data):
    # The guest grep worker preserves line feeds in matching lines.
    lines = data.split(b"\n")
    matches = [line + b"\n" for line in lines[:-1] if b"Hello" in line]
    if b"Hello" in lines[-1]:
        matches.append(lines[-1])
    return b"".join(matches)


def valid_native_checkpoint_text(reply, resource):
    if not resource:
        return 1 <= len(reply) <= 63 and all(0x20 <= byte <= 0x7e for byte in reply)
    if len(reply) > 64:
        return False
    try:
        text = reply.decode("utf-8").removesuffix("\n")
    except UnicodeDecodeError:
        return False
    return all(ord(char) >= 0x20 and not 0x7f <= ord(char) <= 0x9f and char not in "\u2028\u2029" for char in text)


def native_checkpoint_seed(directory, expected):
    stopped = ("finished", "expired")
    if read_status(directory)["state"] not in stopped:
        raise ValueError("the native checkpoint producer must have stopped")
    with (directory / "lease.lock").open("rb") as lock:
        flock(lock, LOCK_SH)
        machine = load_state(directory)
        retained = machine.get("checkpoint", {})
        if (machine["state"] not in stopped or retained.get("state") != "retained-native"
                or retained.get("sha256") != expected):
            raise ValueError("expected a retained native checkpoint with the specified SHA-256")
        data = checkpoint_image(directory / "checkpoint.img")
        receipt = native_checkpoint_receipt(data, allow_pending=True)
        offline_restore = machine.get("transport") == "offline-native-checkpoint-restore"
        if (not offline_restore and (receipt["phase"] == "native-pending") != (machine["state"] == "expired")):
            raise ValueError("the retained checkpoint phase differs from the producer outcome")
        if {"state": "retained-native", **receipt} != retained:
            raise ValueError("native checkpoint bytes differ from the producer receipt")
        peer = receipt["peer"]
        section = "https" if peer == "primary" else f"https_{peer}"
        anchor = machine.get("network", {}).get("trust_anchor_sha256", {}).get(section)
        if not isinstance(anchor, str) or not re.fullmatch(r"[a-f0-9]{64}", anchor):
            raise ValueError("the retained checkpoint has no measured trust anchor")
        source = {"machine_id": machine["machine_id"], "architecture": machine["architecture"],
                  "trust_anchor_sha256": anchor, **receipt}
        if offline_restore:
            restored = machine.get("restored_from")
            if (not isinstance(restored, dict) or set(restored) != {"machine_id", "architecture",
                                                                    "trust_anchor_sha256", "backup_sha256"}
                    or not isinstance(restored["machine_id"], str)
                    or not re.fullmatch(r"[a-f0-9]{32}", restored["machine_id"])
                    or not isinstance(restored["backup_sha256"], str)
                    or not re.fullmatch(r"[a-f0-9]{64}", restored["backup_sha256"])
                    or restored["architecture"] != source["architecture"] or restored["trust_anchor_sha256"] != anchor):
                raise ValueError("native checkpoint restore provenance differs from its receipt")
            source["restored_from"] = restored
        return data, source


def revoke_checkpoint(directory, machine):
    receipt = machine.get("checkpoint", {})
    if receipt.get("state") not in ("retained", "retained-native", "claimed", "revoked"):
        return
    if receipt["state"] != "revoked":
        receipt["state"] = "revoked"
        write_state(directory, machine)
    # Durable revocation precedes unlink so a restarted owner cannot reissue the image.
    (directory / "checkpoint.img").unlink(missing_ok=True)
    sync_directory(directory)
