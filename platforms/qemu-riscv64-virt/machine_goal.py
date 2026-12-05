"""Drive one bounded native goal through the boot shell of a leased machine."""

from codecs import escape_decode
from hashlib import sha256
import json
import os
import re
from select import select
import stat

from boot_bundle import (
    PORTABLE_DEFAULT_FUEL, PORTABLE_MAX_FUEL, PORTABLE_MODULE_BYTES, PORTABLE_SCORE_INPUTS, PORTABLE_STDIN_BYTES,
    portable_fuel_limit, read_limited, resolve_wasi_import_approval, supports_confidential_goals,
    supports_checkpoint_page_limit, supports_internal_goals, supports_model_token_ceiling,
    supports_secret_goals, supports_wasi_import_inspection,
)
from host_json import decode_json, measured_digest, qualification_bytes, report_value
from machine_artifact import SHELL_PATH_COMPONENT, TREE_FILE_MAX_BYTES, WORK_FILE_PATH, tree_slots
from machine_checkpoint import (
    INTERNAL_PAUSED, MODEL_PLAN, MODEL_PLAN_ACTIONS, MODEL_PLAN_RECORD, MODEL_TOKEN_BUDGET_EXHAUSTED, MODEL_TOKEN_RESERVATION,
    confirm_native_checkpoint_inspection, model_search_reply, native_model_plan_receipt, native_model_usage,
    valid_native_checkpoint_text,
)
from qemu_native import NETWORK_PEERS
from uboot_media import SD_GUEST_INPUT_NAME
from unleashed_sd import confirm_scratch_write, valid_gem_loopback

PROMPT = b"\x1b[32mclsh> \x1b[0m"
TREE_TEXT = r"[A-Za-z0-9_.-]{1,32}"
HANDLE = rb"0x[0-9a-f]{16}"
CREATED = rb"(?m)^goal created (?P<goal_id>" + HANDLE + rb")\r?$"
LAUNCHED = rb"(?m)^agent=" + HANDLE + rb" child=(?P<child_id>" + HANDLE + rb")\r?$"
CHILD_LAUNCHED = rb"(?m)^goal child=(?P<child_id>" + HANDLE + rb")\r?$"

# ConsoleLine::quoted uses Rust byte escaping, including non-UTF-8 stdout.
WASI_MAX_REPLY_BYTES = 64
WASI_STDOUT = rb"(?P<wasi_stdout>(?:[\x20-\x21\x23-\x5b\x5d-\x7e]|\\(?:[nrt\\'\"]|x[0-9a-f]{2})){1,60})"
WASI_REPLY_LINE = (rb"(?m)^WASI exit status (?P<wasi_status>[0-9]{1,10})\r?$"
                   rb"(?:\nWasm stdout \"" + WASI_STDOUT + rb"\"\r?$)?")


FILE_BATCH = rb"(?m)^file batch base=(?P<base_revision>[0-9]+) entries=%d sha256=(?P<batch_sha256>[0-9a-f]{64})\r?$"
BATCH = FILE_BATCH % 1
REVIEW = (rb"(?ms)^reviewed by supervisor=(?P<reviewer_id>" + HANDLE + rb") goal=(?P<review_goal>"
          + HANDLE + rb").*ready to commit")
COMMIT_REVIEWED_BATCH = "goal commit --digest {batch_sha256}"
OFFLINE_GOAL_STATUS = ("goal status", rb"(?m)^egress=(?P<egress_policy>offline)\r?$")


def publication_audit_step(source, destination):
    return (
        "goal audit --publication-digest --last-closed",
        rb'(?m)^source="' + re.escape(source.encode("ascii"))
        + rb'" new_name="' + re.escape(destination.encode("ascii"))
        + rb'" base=(?P<published_base>[0-9]+)'
        rb" revision=(?P<publication_revision>[0-9]+) outcome=published goal=(?P<published_goal>" + HANDLE + rb")"
        rb" reviewer=(?P<published_reviewer>" + HANDLE + rb") staged_by=(?P<published_child>" + HANDLE
        + rb") batch_sha256=(?P<published_batch>[0-9a-f]{64})\r?$",
    )


def unleashed_gem_loopback(response):
    rows = [line for line in response.splitlines() if line.startswith(b"gem loopback ")]
    if len(rows) == 1:
        match = re.fullmatch(rb"gem loopback frames=(" + HANDLE + rb") bytes=(" + HANDLE
                             + rb") elapsed_ns=(" + HANDLE + rb")", rows[0])
        if match:
            frames, count, elapsed = (int(value, 16) for value in match.groups())
            receipt = {"frames": frames, "bytes": count, "elapsed_ns": elapsed}
            if valid_gem_loopback(receipt):
                return receipt
    raise ValueError("the guest did not confirm the admitted Unleashed Ethernet loopback")


def confirm_unleashed_tree(response, tree, audit):
    observed = [line for line in response.splitlines() if line.startswith(b"spi sd tree recovered ")]
    expected = f"spi sd tree recovered generation=0x{tree['generation']:016x} checksum=0x00000000{tree['checksum']}"
    if audit:
        expected += (f" revision=0x{tree['revision']:016x} batch_sha256={tree['batch_sha256']}"
                     f" sha256={tree['sha256']}")
    if observed != [expected.encode("ascii")]:
        raise ValueError("the recovered Unleashed tree differs from the admitted SD journal")
    return tree if audit else {key: tree[key] for key in ("generation", "checksum")}


def unconfirmed_publication(response):
    outcome = rb"(?m)^(?:\x1b\[33m)?durable commit outcome unknown(?:\x1b\[0m)?\r?$"
    if re.search(outcome, response) is None:
        return None
    receipts = re.findall(rb"(?m)^durable commit generation=0x([0-9a-f]{16}) "
                          rb"checksum=0x0{8}([0-9a-f]{8})\r?$", response)
    if len(receipts) != 1 or int(receipts[0][0], 16) == 0:
        raise ValueError("the guest omitted an exact unconfirmed publication receipt")
    generation, checksum = receipts[0]
    return {"generation": int(generation, 16), "checksum": checksum.decode("ascii")}


def publication_failure_cause(response, attempt):
    state = re.findall(rb"(?m)^journal_state=outcome-unknown(?: invalid_slot_sector=" + HANDLE
                       + rb")? attempted_generation=(0x[0-9a-f]{16}) "
                       rb"attempted_checksum=(0x0{8}[0-9a-f]{8})\r?$", response)
    expected = (f"{attempt['generation']:#018x}".encode("ascii"),
                f"0x00000000{attempt['checksum']}".encode("ascii"))
    causes = re.findall(rb"(?m)^attempt_failure=([a-z-]+)\r?$", response)
    if (state == [expected] and len(causes) == 1
            and causes[0] in (b"device-unavailable", b"write-error", b"flush-error", b"invalid-completion",
                              b"append-timeout", b"flush-timeout")):
        return causes[0].decode("ascii")
    return None


def publication_path(spec, existing_tree):
    name = spec.get("name")
    if not isinstance(name, str) or not re.fullmatch(SHELL_PATH_COMPONENT, name):
        raise ValueError("publication requires a shell-safe basename")
    directory = spec.get("directory", "/work")
    if (not isinstance(directory, str) or not directory.startswith("/")
            or directory != "/" and not all(re.fullmatch(SHELL_PATH_COMPONENT, part)
                                             for part in directory.split("/")[1:])):
        raise ValueError("publication requires an absolute shell-safe directory")
    if directory != "/work" and not existing_tree:
        raise ValueError("a custom publication directory requires an approved tree")
    return directory.rstrip("/") + "/" + name


def approved_tree_history(approved_base, generation):
    if approved_base is None or type(generation) is not int or not 1 <= generation < 2**64:
        raise ValueError("file restoration requires an approved tree and a positive generation")
    slots = tree_slots(approved_base.image, approved_base.format)
    if len(slots) != 2 or slots[0].generation != generation:
        raise ValueError("the approved tree lacks the requested earlier committed generation")
    previous = slots[0]
    return previous, {"tree_sha256": approved_base.digest, "generation": generation,
                      "checksum": f"{previous.checksum:08x}", "batch_sha256": previous.contents.batch_digest}


def historical_payload(contents):
    if re.fullmatch(TREE_TEXT.encode("ascii"), contents):
        return {"text": contents.decode("ascii")}
    return {"text_hex": contents.hex()}


def historical_file_spec(spec, approved_base):
    definition = spec.get("definition")
    if (definition not in ("publish-note", "replace-input", "delete-input")
            or spec.keys() & {"text", "text_hex", "apply_model_action"}):
        raise ValueError("a historical file update uses only the retained generation")
    previous, history = approved_tree_history(approved_base, spec["restore_generation"])
    path = publication_path(spec, existing_tree=True) if definition == "publish-note" else spec.get("source")
    if not isinstance(path, str):
        raise ValueError("file restoration requires a path")
    encoded_path = path.encode("utf-8")
    contents = previous.contents.files.get(encoded_path)
    resolved = {key: value for key, value in spec.items() if key != "restore_generation"}
    if definition == "delete-input":
        if contents is not None or encoded_path in previous.contents.directories:
            raise ValueError("the path must be absent from the earlier generation to undo creation")
        measurement = {"bytes": None, "sha256": None}
    else:
        if contents is None:
            raise ValueError("the requested file is absent from the earlier generation")
        resolved.update(historical_payload(contents))
        measurement = {"bytes": len(contents), "sha256": sha256(contents).hexdigest()}
    return resolved, history | {"path": path, **measurement}


def historical_tree_spec(spec, approved_base):
    if spec.keys() != {"schema", "definition", "restore_generation"}:
        raise ValueError("a tree rollback selects only the earlier generation")
    previous, history = approved_tree_history(approved_base, spec["restore_generation"])
    if approved_base.directories != previous.contents.directories:
        raise ValueError("a two-file rollback requires the same retained directories")
    current = approved_base.files
    earlier = previous.contents.files
    introduced = current.keys() - earlier.keys()
    operations = []
    for path in sorted(earlier.keys() - current.keys()):
        parent, _, name = path.rpartition(b"/")
        # A same-directory rename can restore an unchanged file at its earlier name.
        source = next((candidate for candidate in sorted(introduced)
                       if candidate.rpartition(b"/")[0] == parent and current[candidate] == earlier[path]), None)
        if source is None:
            operations.append(("create", path, historical_payload(earlier[path])))
        else:
            introduced.remove(source)
            operations.append(("rename", source, {"destination": name.decode("ascii")}))
    for path in sorted(current.keys() & earlier.keys()):
        if current[path] != earlier[path]:
            operations.append(("replace", path, historical_payload(earlier[path])))
    operations.extend(("delete", path, {}) for path in sorted(introduced))
    if len(operations) != 2:
        raise ValueError("use a retained generation requiring exactly two file changes")
    changes = []
    for operation, path, arguments in operations:
        if operation == "create":
            selected = {"destination": path.decode("ascii")}
        else:
            selected = {"source": path.decode("ascii"), "input_sha256": sha256(current[path]).hexdigest()}
        changes.append({"operation": operation, **selected, **arguments})
    resolved = {"schema": spec["schema"], "definition": spec["definition"], "changes": changes}
    return resolved, history, earlier


def read_goal_spec(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError("expected a regular goal specification")
        data = source.read(4097)
    if len(data) > 4096:
        raise ValueError("goal specification exceeds 4096 bytes")
    return decode_json(data), data


def goal_from_spec(spec, data, provenance=None, release=None, tree=None, bundle=None, *, input_data=None, sd_input=None,
               sd_tree=None, approved_base=None):
    restored = None
    previous_files = None
    if isinstance(spec, dict) and "restore_generation" in spec:
        if spec.get("definition") == UPDATE_TREE_GOAL:
            spec, restored, previous_files = historical_tree_spec(spec, approved_base)
        else:
            spec, restored = historical_file_spec(spec, approved_base)
    goal = MachineGoal(spec, source=data, provenance=provenance, release=release,
                       tree=tree, bundle=bundle, input_data=input_data, sd_input=sd_input, sd_tree=sd_tree,
                       approved_base=approved_base)
    if previous_files is not None:
        if goal.expected_tree_files != previous_files:
            raise ValueError("the rollback batch differs from the earlier tree")
        goal.receipt["tree_restore"] = restored
    elif restored is not None:
        goal.receipt["file_restore"] = restored
    return goal


def read_goal(path, provenance=None, release=None, tree=None, bundle=None, *, input_data=None, sd_input=None,
              sd_tree=None, approved_base=None):
    return goal_from_spec(*read_goal_spec(path), provenance, release, tree, bundle, input_data=input_data,
                      sd_input=sd_input, sd_tree=sd_tree, approved_base=approved_base)


def reviewed_file_bytes(spec, hex_supported):
    if "text" in spec and "text_hex" not in spec:
        text = spec["text"]
        if isinstance(text, str) and re.fullmatch(TREE_TEXT, text):
            return text.encode("ascii"), text, ""
        raise ValueError("expected 1 to 32 ASCII word characters in the file grant")
    if "text_hex" not in spec or "text" in spec:
        raise ValueError("choose exactly one file grant payload")
    if not hex_supported:
        raise ValueError("the pinned release does not provide hexadecimal file grants")
    encoded = spec["text_hex"]
    if (not isinstance(encoded, str) or len(encoded) > 2 * TREE_FILE_MAX_BYTES or len(encoded) % 2
            or not re.fullmatch(r"[0-9a-fA-F]*", encoded)):
        raise ValueError(f"expected at most {TREE_FILE_MAX_BYTES} hexadecimal byte pairs")
    return bytes.fromhex(encoded), encoded or '""', " --hex"


def publication(spec, existing_tree=False, *, hex_supported=False):
    if spec.keys() - {"directory", "text", "text_hex"} != {"schema", "definition", "name"}:
        raise ValueError("publication requires a filename and file bytes")
    path = publication_path(spec, existing_tree)
    directory, name = path.rsplit("/", 1)
    directory = directory or "/"
    data, literal, option = reviewed_file_bytes(spec, hex_supported)
    # The boot shell owns the scope, hello stages the granted bytes, and
    # echo independently reviews the change before the durable commit.
    setup = () if existing_tree else (("mkdir /work", rb"(?m)^mkdir /work\r?$"),)
    steps = (
        (None, b"durable rename journal ready"),
        *setup,
        (f"goal create --durable --publish-under {directory} --replacement-bytes {len(data)} --require-rename-review echo", CREATED),
        (f"goal grant-create {name} {literal}{option}", b"creation granted"),
        ("agent run hello --stage-create", LAUNCHED),
        ("wait hello", b"hello exited 0x0000000000000000"),
        ("goal diff --digest", BATCH),
        ("goal diff --via echo", REVIEW),
        (COMMIT_REVIEWED_BATCH, b"creation committed"),
        ("goal close", b"goal closed"),
    )
    return steps, path, data


def rename_input(spec, provenance, *, search_bytes=None):
    if set(spec) != {"schema", "definition", "source", "destination", "input_sha256"} or not provenance:
        raise ValueError("rename-input requires a pinned approved file and a destination name")
    source, dest = spec["source"], spec["destination"]
    if source != provenance["guest_path"] or spec["input_sha256"] != provenance["sha256"]:
        raise ValueError("rename input differs from the declared file")
    parts = source.split("/")[1:]
    if not isinstance(dest, str) or not all(re.fullmatch(SHELL_PATH_COMPONENT, p)
                                            for p in [*parts, dest]) or dest == parts[-1]:
        raise ValueError("rename requires distinct shell-safe path components")
    directory = source.rsplit("/", 1)[0] or "/"
    create = f"goal create --durable --publish-under {directory} --preserve-file {source} --require-rename-review echo"
    grant = f"goal grant-file --stage-rename --destination {dest}"
    launch = "agent run hello --stage-rename"
    policy, searched = (), ()
    if search_bytes is not None:
        create += (f" --egress offline --children 2 --allow-tool text.search@1 --read-under {directory} "
                   f"--read-bytes {search_bytes} --reply-bytes 1042")
        grant += " --delegate-to grep --argument Hello"
        launch = "agent run hello --mock organize-file@3"
        policy = (OFFLINE_GOAL_STATUS,)
        reads = f"read_bytes={search_bytes} read_limit_bytes={search_bytes} read_remaining_bytes=0".encode("ascii")
        searched = (
            ("goal audit", rb"(?m)^goal=" + HANDLE + rb" entries=1 overwritten=0\r?\n" + LOCAL_SEARCH_AUDIT),
            ("goal budget", rb"(?m)^" + reads + rb"\r?$"),
        )
    if len(create) > 511:
        raise ValueError("rename scope exceeds the shell command limit")
    steps = (
        (None, b"durable rename journal ready"),
        (create, CREATED),
        *policy,
        (f"{grant} {source}", b"file granted"),
        (launch, LAUNCHED),
        ("wait hello", b"hello exited 0x0000000000000000"),
        *searched,
        ("goal diff --digest", BATCH),
        ("goal diff --via echo", REVIEW),
        (COMMIT_REVIEWED_BATCH, b"rename committed"),
        ("goal close", b"goal closed"),
    )
    if search_bytes is not None:
        steps += (publication_audit_step(source, dest),)
    return steps, directory.rstrip("/") + "/" + dest, provenance["sha256"]


def replace_input(spec, provenance, *, offline=False, hex_supported=False):
    if spec.keys() - {"text", "text_hex"} != {"schema", "definition", "source", "input_sha256"} or not provenance:
        raise ValueError("replace-input requires a pinned approved file and replacement bytes")
    path = spec["source"]
    if path != provenance["guest_path"] or spec["input_sha256"] != provenance["sha256"]:
        raise ValueError("replacement source differs from the declared file")
    parts = path.split("/")[1:]
    if not all(re.fullmatch(SHELL_PATH_COMPONENT, part) for part in parts):
        raise ValueError("replacement requires shell-safe path components")
    data, literal, option = reviewed_file_bytes(spec, hex_supported)
    directory = path.rsplit("/", 1)[0] or "/"
    create = (f"goal create --durable --publish-under {directory} "
              f"--replacement-bytes {len(data)} --require-rename-review echo")
    policy = ()
    if offline:
        create += " --egress offline"
        policy = (OFFLINE_GOAL_STATUS,)
    if len(create) > 511:
        raise ValueError("replacement scope exceeds the shell command limit")
    grant = f"goal grant-file --stage-write {literal} {path}{option}"
    if len(grant) > 768:
        raise ValueError("replacement grant exceeds the shell command limit")
    steps = (
        (None, b"durable rename journal ready"),
        (create, CREATED),
        *policy,
        (grant, b"file granted"),
        ("agent run hello --stage-write", LAUNCHED),
        ("wait hello", b"hello exited 0x0000000000000000"),
        ("goal diff --digest", BATCH),
        ("goal diff --via echo", REVIEW),
        (COMMIT_REVIEWED_BATCH, b"replacement committed"),
        ("goal close", b"goal closed"),
    )
    return steps, path, data


def delete_input(spec, provenance, *, offline=False):
    if set(spec) != {"schema", "definition", "source", "input_sha256"} or not provenance:
        raise ValueError("delete-input requires a pinned approved file")
    path = spec["source"]
    if path != provenance["guest_path"] or spec["input_sha256"] != provenance["sha256"]:
        raise ValueError("deletion source differs from the declared file")
    if not all(re.fullmatch(SHELL_PATH_COMPONENT, part) for part in path.split("/")[1:]):
        raise ValueError("deletion requires shell-safe path components")
    directory = path.rsplit("/", 1)[0] or "/"
    create = f"goal create --durable --publish-under {directory} --require-rename-review echo"
    policy = ()
    if offline:
        create += " --egress offline"
        policy = (OFFLINE_GOAL_STATUS,)
    return (
        (None, b"durable rename journal ready"),
        (create, CREATED),
        *policy,
        (f"goal grant-file --stage-delete {path}", b"file granted"),
        ("agent run hello --stage-delete", LAUNCHED),
        ("wait hello", b"hello exited 0x0000000000000000"),
        ("goal diff --digest", BATCH),
        ("goal diff --via echo", REVIEW),
        (COMMIT_REVIEWED_BATCH, b"deletion committed"),
        ("goal close", b"goal closed"),
    )


PRIVATE_SEARCH = (
    (None, b"host bridge ready"),
    ("goal create --egress guest-only --children 2 --allow-tool text.search@1 --read-bytes 18 --reply-bytes 36", CREATED),
    ("goal grant-file --delegate-to grep --argument Hello /hello.txt", b"file granted"),
    ("agent run hello --mock find-greeting@2", LAUNCHED),
    ("wait hello", rb"hello exited \(detail protected\)"),
    ("goal audit --reads", b"read_bytes=18"),
    ("goal close", b"goal closed"),
    ("recv hello", b"protected reply pending"),
)

PAUSE_SEARCH = (
    (None, b"agent checkpoint journal ready"),
    *PRIVATE_SEARCH[1:3],
    ("agent run --checkpoint hello --mock find-greeting@2", LAUNCHED),
    ("goal audit --reads", b"read_bytes=18"),
    ("goal budget", b"available=0 reserved=18 spent=18"),
)


def checkpoint_page_limit_step(limit):
    return "goal budget", rb"(?m)^writable_page_limit=" + str(limit).encode("ascii") + rb"\r?$"


HOST_SEARCH = (
    (None, b"host bridge ready"),
    ("goal create --children 1 --allow-tool host.text.search@1 --read-bytes 0 --reply-bytes 20", CREATED),
    ("agent run hello --plan find-greeting@7", LAUNCHED),
    ("wait hello", b"hello exited 0x0000000000000000"),
    ("goal audit --reads", b"read_bytes=0"),
    ("goal close", b"goal closed"),
)

MODEL_SEARCH = (
    (None, b"host bridge ready"),
    ("goal create --children 2 --allow-tool text.search@1 --read-bytes 18 --reply-bytes 1042", CREATED),
    ("goal grant-file --delegate-to grep --argument Hello /hello.txt", b"file granted"),
    ("agent run hello --plan find-greeting@6", LAUNCHED),
    ("wait hello", b"hello exited 0x0000000000000000"),
    ("recv hello", rb"(?m)^(?:Hello from RamFS|host plan skipped the search)\r?$"),
    ("goal close", b"goal closed"),
)

INSPECT_SEARCH = (
    (None, rb"agent checkpoint recovered \(paused\)"),
    ("agent status", b"checkpoint=paused egress=guest-only journal_writes=unavailable"),
    ("goal status", b"no current goal"),
)

RESUME_SEARCH = (
    (None, rb"agent checkpoint recovered \(paused\)"),
    ("agent resume", b"agent checkpoint resumed"),
    ("wait hello", rb"hello exited \(detail protected\)"),
    ("recv hello", b"protected reply pending"),
    ("goal audit --reads", b"read_bytes=18"),
    ("goal budget", b"available=0 reserved=0 spent=36"),
    ("goal close", b"goal closed"),
)

CANCEL_SEARCH = (
    (None, rb"agent checkpoint recovered \(paused\)"),
    ("goal cancel --checkpoint", b"agent checkpoint cancelled"),
    ("agent status", b"checkpoint=cancelled"),
    ("agent resume", b"no current agent"),
    ("recv --checkpoint hello", b"no completed checkpoint reply"),
)

NATIVE_INSPECT_GOAL = "inspect-native-search"
READ_ONLY_RECOVERY_GOALS = ("inspect-search", NATIVE_INSPECT_GOAL)
NATIVE_FAILURE_REPLIES = {
    "mcp-tool-failed": b"MCP call tool failed",
    "mcp-rpc-error": b"MCP call RPC error",
    "checkpoint-reply-limit": b"MCP call checkpoint reply allowance exceeded",
}


MODEL_PLAN_REPLY = (
    rb"native model action=(?P<model_action>search|skip) prompt_tokens=(?P<model_prompt_tokens>[0-9]{1,4})"
    rb" generated_tokens=(?P<model_generated_tokens>[0-9]{1,2})"
)


def native_failure_reply(failure, operation):
    label = {"mcp-read": b"MCP read", MODEL_PLAN: b"native model plan"}.get(operation, b"MCP call")
    return NATIVE_FAILURE_REPLIES[failure].replace(b"MCP call", label, 1)


def native_checkpoint_status_step(failure, operation, *, require_failure_status=False,
                                  writable=False, pending=False, usage=False, model_ceiling=None):
    state = b"native-pending" if pending else b"native-completed"
    terminal = b""
    operation_line = b""
    if operation in ("mcp-read", MODEL_PLAN):
        operation_line = (
            rb".*^checkpoint_https_operation=(?P<checkpoint_operation>"
            + operation.encode("ascii") + rb")\r?$"
        )
    if failure is not None:
        state = b"native-failed"
        terminal = rb".*^checkpoint_https_terminal=(?P<checkpoint_failure>[a-z-]+)\r?$"
        # Older bundles report some failures as completed and may omit the terminal reason.
        if not require_failure_status:
            state = rb"native-(?:failed|completed)"
            terminal = b"(?:" + terminal + b")?"
    writes = b"available" if writable else b"unavailable"
    saved_ceiling = (rb".*^checkpoint_model_token_ceiling=(?P<checkpoint_model_token_ceiling>"
                     + str(model_ceiling).encode("ascii") + rb")\r?$") if model_ceiling is not None else b""
    model_usage = (
        rb".*^checkpoint_model_prompt_tokens=(?P<model_prompt_tokens>[0-9]{1,4})"
        rb" generated_tokens=(?P<model_generated_tokens>[0-9]{1,2})\r?$"
    ) if usage else b""
    traffic = b"" if pending else (
        rb".*^checkpoint_https_tx_bytes=(?P<checkpoint_tx>[0-9]+) https_rx_bytes=(?P<checkpoint_rx>[0-9]+)\r?$"
    )
    return (
        "agent status",
        rb"(?ms)^checkpoint=" + state + rb" journal_writes=" + writes + rb"\r?$"
        rb".*^checkpoint_generation=(?P<checkpoint_generation>" + HANDLE + rb")\r?$"
        rb".*^checkpoint_https_peer=(?P<checkpoint_peer>[a-z0-9]+) "
        rb"policy_sha256=(?P<checkpoint_policy>[0-9a-f]{64}) peer_policy_matches=yes\r?$"
        + operation_line
        + terminal
        + saved_ceiling
        + model_usage
        + traffic,
    )


def native_inspection_steps(failure=None, *, require_failure_status=False, operation="mcp-call", usage=False,
                            model_ceiling=None):
    model = operation == MODEL_PLAN
    reply = rb"(?P<checkpoint_reply>[ -~]{1,63})"
    ending = rb"\r?\n"
    reply_bytes = rb"(?P<checkpoint_reply_bytes>[0-9]+)"
    if operation == "mcp-read":
        reply = rb"(?P<checkpoint_reply>[^\x00-\x1f\x7f]{0,64})"
        ending = rb"(?P<checkpoint_line_end>\r?\n)"
    elif model:
        reply = MODEL_PLAN_REPLY
        reply_bytes = str(MODEL_PLAN_RECORD.size).encode("ascii")
    if failure is not None:
        reply = re.escape(native_failure_reply(failure, operation))
        reply_bytes = b"1"
    service = b"model" if model else b"MCP"
    return (
        (None, b"agent native " + service + b" checkpoint completed"),
        native_checkpoint_status_step(failure, operation, require_failure_status=require_failure_status,
                                      usage=usage, model_ceiling=model_ceiling),
        ("recv --checkpoint hello",
         rb"(?m)^" + reply + ending + rb"read_bytes=0 reply_bytes=" + reply_bytes + rb"\r?$"),
    )


RECOVERY_GOALS = {"inspect-search": INSPECT_SEARCH, NATIVE_INSPECT_GOAL: native_inspection_steps(),
                  "resume-search": RESUME_SEARCH, "cancel-search": CANCEL_SEARCH}
SEARCHES = {"private-search": PRIVATE_SEARCH, "pause-search": PAUSE_SEARCH, **RECOVERY_GOALS, "host-search": HOST_SEARCH, "model-search": MODEL_SEARCH}
NATIVE_CHECKPOINT_GOAL = "native-record-search"
NATIVE_ORGANIZER_GOAL = "native-organize"
NATIVE_SEARCH = "native-search"
ORGANIZER_SOURCE = "approved Hello from work"
NATIVE_GOALS = {"native-probe": "https-probe", NATIVE_SEARCH: "mcp-call",
                NATIVE_CHECKPOINT_GOAL: "mcp-call", NATIVE_ORGANIZER_GOAL: "mcp-call"}
MEASURE_INPUT_GOAL = "measure-input"
UPDATE_TREE_GOAL = "update-tree"
WASI_COMMAND_GOAL = "wasi-command"
INPUT_METRICS = {"bytes": ("text_bytes", 64), "words": ("text_words", 40)}
COUNTER_GUEST_FILE = ".clv-file-counter.wasm"
DEFINITIONS = ("publish-note", "rename-input", "replace-input", "delete-input", "inspect-tree", UPDATE_TREE_GOAL, MEASURE_INPUT_GOAL,
               "local-rank", WASI_COMMAND_GOAL, "reflex-revoke", *SEARCHES, *NATIVE_GOALS)
SERVICE_MODES = {"host-search": "mcp", "model-search": "ollama"}


NATIVE_MAX_TRAFFIC = 32768
GREETING_REPLY = b"Hello from RamFS\r\n"
LOCAL_SEARCH_AUDIT = (
    rb"^agent=" + HANDLE + rb" program=grep bytes=1024 file=yes accepted child=(?P<search_helper>"
    + HANDLE + rb") caller=agent caller_child=(?P<search_caller>" + HANDLE
    + rb") tool=text\.search@1 elf_sha256=(?P<search_elf_sha256>[0-9a-f]{64})\r?$"
)


def recovered_model_search(spec, provenance, tree, data, *, before_publication=False):
    fields = {"schema", "definition", "apply_model_action"}
    expectation = {"apply_model_action": "search"}
    confirm_tree, read_scope = (), ""
    if set(spec) == fields:
        path, data, reply = "/hello.txt", GREETING_REPLY, GREETING_REPLY
    elif set(spec) == fields | {"source", "input_sha256"} and provenance and tree and data is not None:
        path = spec["source"]
        if (not isinstance(path, str) or not re.fullmatch(r"/work(?:/[A-Za-z0-9][A-Za-z0-9_.-]{0,62})+", path)
                or path != provenance["guest_path"] or spec["input_sha256"] != provenance["sha256"]
                or provenance.get("tree_sha256") != tree["sha256"] or sha256(data).hexdigest() != provenance["sha256"]):
            raise ValueError("the offline search source must match the selected file from the approved snapshot")
        reply = model_search_reply(data)
        try:
            display = reply.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ValueError("the approved search reply must use valid UTF-8") from error
        if len(reply) > 64 or not re.fullmatch(r"(?:[^\x00-\x1f\x7f-\x9f\u2028\u2029]|\t|\r?\n)*", display):
            raise ValueError("the approved search reply exceeds the 64-byte displayable text envelope")
        confirm_tree = inspect_tree({"schema": 1, "definition": "inspect-tree"}, tree, writable=before_publication)[1:]
        read_scope = " --read-under /work"
        expectation["search_tree_sha256"] = tree["sha256"]
    else:
        raise ValueError("the offline search needs a file selection from the approved snapshot")
    read_bytes = len(data)
    reply_limit = 1024 + max(len(GREETING_REPLY), len(reply))
    expectation.update(search_source_path=path, search_input_sha256=sha256(data).hexdigest(),
                       search_read_bytes=read_bytes, search_reply_limit=reply_limit)
    read_balance = f"read_bytes={read_bytes} read_limit_bytes={read_bytes} read_remaining_bytes=0".encode("ascii")
    output = reply if not reply or reply.endswith(b"\n") else reply + b"\r\n"
    exit_code = int(not reply)
    created, launched = CREATED, LAUNCHED
    if before_publication:
        created = created.replace(b"(?P<goal_id>", b"(?P<search_goal_id>")
        launched = launched.replace(b"(?P<child_id>", b"(?P<search_child_id>")
    steps = (
        *confirm_tree,
        ("goal create --egress offline --children 2 --allow-tool text.search@1 "
         f"--read-bytes {read_bytes} --reply-bytes {reply_limit}{read_scope}", created),
        OFFLINE_GOAL_STATUS,
        (f"goal grant-file --delegate-to grep --argument Hello {path}", b"file granted"),
        ("agent run hello --mock find-greeting@4", launched),
        ("agent status", rb"(?m)^definition=find-greeting@4 sha256=(?P<definition_sha256>[0-9a-f]{64})\r?$"),
        ("wait hello", f"hello exited 0x{exit_code:016x}".encode("ascii")),
        ("recv hello", rb"(?m)^recv hello\r?\n" + re.escape(output) + rb"\Z"),
        ("goal budget", rb"(?ms)^available=(?P<search_reply_available>[0-9]{1,4}) reserved=0 "
         rb"spent=(?P<search_reply_spent>[0-9]{1,4})\r?$.*^" + read_balance + rb"\r?$"),
        ("goal audit", rb"(?m)^goal=" + HANDLE + rb" entries=1 overwritten=0\r?\n" + LOCAL_SEARCH_AUDIT),
        ("goal close", b"goal closed"),
    )
    return steps, reply, expectation


def native_steps(spec, release, *, page_limit=None):
    fields = set(spec) - {"timeout_ms", "tx_bytes", "rx_bytes"}
    checkpoint = spec["definition"] == NATIVE_CHECKPOINT_GOAL
    if page_limit is not None:
        fields.remove("writable_page_limit")
    operation = NATIVE_GOALS[spec["definition"]]
    if checkpoint and "operation" in spec:
        fields.remove("operation")
        operation = spec["operation"]
        if operation not in ("mcp-call", "mcp-read", MODEL_PLAN):
            raise ValueError("the Native checkpoint operation must be mcp-call, mcp-read or native-model-plan")
    elif spec["definition"] == NATIVE_SEARCH and "operation" in spec:
        fields.remove("operation")
        operation = spec["operation"]
        if operation != MODEL_PLAN:
            raise ValueError("the Native model search operation must be native-model-plan")
    resource = operation == "mcp-read"
    model = operation == MODEL_PLAN
    model_search = model and not checkpoint
    if resource and (release or {}).get("native_resource_checkpoint") is not True:
        raise ValueError("the measured release does not support Native MCP resource checkpoints")
    if model and checkpoint and (release or {}).get("native_model_checkpoint") is not True:
        raise ValueError("the measured release does not support Native model checkpoints")
    if model_search and not (release or {}).get("native_model_search"):
        raise ValueError("the measured release does not include the Native model search plan")
    model_limit = spec.get("model_tokens")
    if "model_tokens" in fields:
        if not model or type(model_limit) is not int or not 0 <= model_limit < 2**64:
            raise ValueError("model_tokens requires a Native model plan and an unsigned 64-bit integer")
        fields.remove("model_tokens")
    elif model_search:
        model_limit = MODEL_TOKEN_RESERVATION
    if model_limit is not None and not supports_model_token_ceiling(release):
        raise ValueError("the measured release does not support goal model token ceilings")
    organizer = spec["definition"] == NATIVE_ORGANIZER_GOAL
    if organizer:
        fields -= {"destination", "source_name", "text", "input_sha256"}
    required = {"schema", "definition", "peer"}
    failure = spec.get("expected_failure")
    if fields == required | {"expected_failure"} and checkpoint:
        if (not isinstance(failure, str) or failure not in NATIVE_FAILURE_REPLIES
                or resource and failure == "mcp-tool-failed"
                or model and failure != "checkpoint-reply-limit"):
            raise ValueError("unrecognized expected native checkpoint failure")
    elif fields != required | {"reply"}:
        raise ValueError("a native network goal requires a peer and the expected reply or checkpoint failure")
    peer = spec["peer"]
    anchors = (release or {}).get("native_network", {}).get("trust_anchor_sha256", {})
    if not isinstance(peer, str) or NETWORK_PEERS.get(peer) not in anchors:
        raise ValueError("the measured native profile does not include that HTTPS peer")
    timeout = spec.get("timeout_ms", 5000)
    if type(timeout) is not int or not 100 <= timeout <= 30000:
        raise ValueError("native goal timeout must be between 100 and 30000 milliseconds")
    tx_limit = spec.get("tx_bytes", NATIVE_MAX_TRAFFIC)
    rx_limit = spec.get("rx_bytes", NATIVE_MAX_TRAFFIC)
    if any(type(n) is not int or not 1 <= n <= NATIVE_MAX_TRAFFIC for n in (tx_limit, rx_limit)):
        raise ValueError("native traffic allowances must be between 1 and 32768 bytes per direction")
    if failure is None and model:
        action = spec["reply"]
        if not isinstance(action, str) or action not in MODEL_PLAN_ACTIONS:
            raise ValueError("expected a search or skip model decision")
        reply_pattern = rb"(?m)^" + MODEL_PLAN_REPLY + rb"\r?$"
        reply_bytes, exit_code, network_status = MODEL_PLAN_RECORD.size, b"0", b"complete"
        expectation = {"expected_model_action": action}
    elif failure is None:
        reply = spec["reply"]
        if resource:
            if not isinstance(reply, str) or not reply:
                raise ValueError("expected a nonempty resource reply")
            wire_reply = reply.encode("utf-8")
            if not valid_native_checkpoint_text(wire_reply, True):
                raise ValueError("expected a resource reply of at most 64 UTF-8 bytes on one line")
        else:
            if not isinstance(reply, str) or not re.fullmatch(r"[ -~]{1,63}", reply):
                raise ValueError("expected 1 to 63 printable ASCII characters for the native response")
            wire_reply = reply.encode("ascii") + (b"\n" if operation == "https-probe" else b"")
        reply_pattern = rb"(?m)^" + re.escape(wire_reply.removesuffix(b"\n")) + rb"\r?$"
        reply_bytes, exit_code, network_status = len(wire_reply), b"0", b"complete"
        expectation = {"expected_reply_sha256": sha256(wire_reply).hexdigest()}
    else:
        reply_pattern = rb"(?m)^" + re.escape(native_failure_reply(failure, operation)) + rb"\r?$"
        reply_bytes, exit_code = 1, b"1"
        network_status = {
            "mcp-tool-failed": b"tool failed", "mcp-rpc-error": b"RPC error", "checkpoint-reply-limit": b"complete",
        }[failure]
        expectation = {"expected_failure": failure}
    if resource or model and checkpoint:
        expectation["checkpoint_operation"] = operation
    audit = (
        rb"(?m)^goal=(?P<network_goal>" + HANDLE + rb") entries=1 overwritten=0\r?\n"
        rb"request=(?P<network_request>" + HANDLE + rb") child=(?P<network_child>" + HANDLE + rb")"
        b" operation=" + operation.encode("ascii") + b" peer=" + peer.encode("ascii")
        + b" status=" + network_status
        + rb" tx_bytes=(?P<network_tx>[1-9][0-9]*) rx_bytes=(?P<network_rx>[1-9][0-9]*)"
          rb" elapsed_ms=(?P<network_elapsed>[0-9]+)"
    )
    if failure is None:
        audit += (rb" collected=yes result_bytes=(?P<network_reply_bytes>[0-9]+)"
                  rb" result_sha256=(?P<network_reply_sha256>[0-9a-f]{64})")
        expectation["reply_bytes"] = reply_bytes
    elif failure != "checkpoint-reply-limit":
        audit += b" collected=yes"
    audit += rb"\r?$"
    network = (f"--allow-{operation} --https-peer {peer} --https-tx-bytes {tx_limit} "
               f"--https-rx-bytes {rx_limit} --timeout-ms {timeout}")
    peer_status = (
        "goal status --https",
        rb"(?m)^https_peer=" + peer.encode("ascii") + b" grants=" + operation.encode("ascii")
        + rb"\r?\nhttps_timeout_ms=(?P<peer_timeout>[0-9]+)\r?\n"
          rb"https_peer_policy_sha256=(?P<peer_policy_sha256>[0-9a-f]{64})\r?$",
    )
    policy_status = (peer_status, ("goal status", rb"(?m)^deadline_ns=(?P<deadline_ns>[1-9][0-9]*)\r?$"))
    if page_limit is not None:
        network += f" --writable-pages {page_limit}"
        policy_status += (checkpoint_page_limit_step(page_limit),)
    if model_limit is not None:
        network += f" --model-tokens {model_limit}"
        balance = f"model_tokens=available available={model_limit} reserved=0 spent=0".encode("ascii")
        policy_status += (("goal budget", rb"(?m)^" + balance + rb"\r?$"),)
        expectation["model_token_ceiling"] = model_limit
    if model_search:
        search = action == "search"
        expectation["expected_definition_sha256"] = release["native_model_search"]["plan_sha256"]
        expectation["local_search_read_bytes"] = len(GREETING_REPLY) if search else 0
        expectation["model_plan_bytes"] = reply_bytes
        if search:
            expectation["reply_bytes"] = len(GREETING_REPLY)
            expectation["expected_reply_sha256"] = sha256(GREETING_REPLY).hexdigest()
            reply_pattern = rb"(?m)^" + re.escape(GREETING_REPLY.rstrip(b"\r\n")) + rb"\r?$"
        return native_model_search_steps(network, policy_status, audit, reply_pattern, search), expectation
    if organizer:
        destination = spec.get("destination", "final.txt")
        source_name = spec.get("source_name", "source.txt")
        if any(not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}", name)
               for name in (source_name, destination)) or source_name == destination:
            raise ValueError("the organizer needs distinct source and destination filenames under /work")
        source_text = spec.get("text", ORGANIZER_SOURCE)
        if not isinstance(source_text, str) or not re.fullmatch(r"[ -~]{1,62}", source_text):
            raise ValueError("expected 1 to 62 printable ASCII characters for the organizer source")
        input_digest = sha256(source_text.encode("ascii") + b"\r\n").hexdigest()
        if "input_sha256" in spec and spec["input_sha256"] != input_digest:
            raise ValueError("the organizer scratch data differs from its declared SHA-256")
        expectation.update(source_path="/work/" + source_name, input_sha256=input_digest,
                           publication_path="/work/" + destination)
        admitted = release.get("native_organizer", {})
        worker_pin = admitted.get("worker_sha256")
        worker = "external2" if worker_pin else "hello"
        expectation["agent_program"] = worker
        if admitted:
            expectation["expected_definition_sha256"] = admitted["plan_sha256"]
        if worker_pin:
            expectation["expected_worker_sha256"] = worker_pin
        return native_organizer_steps(network, policy_status, audit, source_name, destination,
                                      source_text, worker, worker_pin), expectation
    checkpoint_flag = "--checkpoint " if checkpoint else ""
    steps = (
        (None, b"Clavenar kernel booted"),
        (f"goal create --reply-bytes {reply_bytes} {network}", CREATED),
        *policy_status,
        (f"agent run {checkpoint_flag}hello --{operation}", LAUNCHED),
        ("wait hello", b"hello exited 0x000000000000000" + exit_code),
        ("recv hello", reply_pattern),
        ("goal budget", rb"(?m)^available=0 reserved=0 spent=" + str(reply_bytes).encode("ascii") + rb"\r?$"),
        ("goal close", b"goal closed"),
        ("goal audit --https-results --last-closed" if failure != "checkpoint-reply-limit"
         else "goal audit --https --last-closed", audit),
    )
    if model:
        usage = failure == "checkpoint-reply-limit" and (
            model_limit is not None or release.get("native_model_checkpoint_usage") is True
        )
        saved_ceiling = model_limit if release.get("native_model_checkpoint_ceiling") is True else None
        if saved_ceiling is not None:
            expectation["expected_checkpoint_model_ceiling"] = saved_ceiling
        steps += (native_checkpoint_status_step(
            failure, operation, require_failure_status=True, writable=True, usage=usage, model_ceiling=saved_ceiling,
        ),)
        if model_limit is not None:
            steps += ((
                "goal budget --last-closed",
                rb"(?ms)^goal=(?P<model_budget_goal>" + HANDLE + rb")\r?\n"
                rb".*^model_tokens=measured available=0 reserved=0 spent=(?P<model_tokens_spent>[0-9]{1,4})\r?$",
            ),)
    return steps, expectation


def native_model_search_steps(network, policy_status, audit, reply, search):
    if search:
        limits = "--children 2 --allow-tool text.search@1 --read-bytes 18 --reply-bytes 1042"
        grant = (("goal grant-file --delegate-to grep --argument Hello /hello.txt", b"file granted"),)
        available, spent, read_bytes = 580, 462, 18
        delegation = rb"(?m)^goal=" + HANDLE + rb" entries=1 overwritten=0\r?\n" + LOCAL_SEARCH_AUDIT
    else:
        limits = "--read-bytes 0 --reply-bytes 5"
        grant = ()
        available, spent, read_bytes = 0, 5, 0
        delegation = rb"(?m)^goal=" + HANDLE + rb" entries=0 overwritten=0\r?$"
    reply_balance = f"available={available} reserved=0 spent={spent}".encode("ascii")
    read_balance = f"read_bytes={read_bytes} read_limit_bytes={read_bytes} read_remaining_bytes=0".encode("ascii")
    closed_budget = (
        rb"(?ms)^goal=(?P<model_budget_goal>" + HANDLE + rb")\r?\n^" + reply_balance + rb"\r?$"
        rb".*^model_tokens=measured available=0 reserved=0 spent=(?P<model_tokens_spent>[0-9]{1,4})\r?$"
        rb".*^model_prompt_tokens=(?P<model_prompt_tokens>[0-9]{1,4})"
        rb" generated_tokens=(?P<model_generated_tokens>[0-9]{1,2})\r?$.*^" + read_balance + rb"\r?$"
    )
    return (
        (None, b"Clavenar kernel booted"),
        (f"goal create {limits} {network}", CREATED),
        *policy_status,
        *grant,
        ("agent run hello --plan find-greeting@9", LAUNCHED),
        ("agent status", rb"(?m)^definition=find-greeting@9 sha256=(?P<definition_sha256>[0-9a-f]{64})\r?$"),
        ("wait hello", b"hello exited 0x0000000000000000"),
        ("recv hello", reply),
        ("goal close", b"goal closed"),
        ("goal budget --last-closed", closed_budget),
        ("goal audit --last-closed", delegation),
        ("goal audit --https-results --last-closed", audit),
    )


def native_organizer_steps(network, policy_status, audit, source_name, destination, source_text, worker, worker_pin):
    pin = f" --agent-sha256 {worker_pin}" if worker_pin else ""
    source = "/work/" + source_name
    contents = source_text.encode("ascii") + b"\r\n"
    write = f"write --hex {source} {contents.hex()}"
    return (
        (None, b"durable rename journal ready"),
        ("mkdir /work", rb"(?m)^mkdir /work\r?$"),
        (write, rb"(?m)^" + re.escape(write.encode("ascii")) + rb"\r?$"),
        (f"cat {source}", rb"(?m)^" + re.escape(source_text.encode("ascii")) + rb"\r?$"),
        ("goal create --durable --children 2 --allow-tool text.search@1 --reply-bytes 1042 "
         f"--read-under /work --read-bytes 64 --rename-under /work --preserve-file {source} "
         f"--require-rename-review echo {network}{pin}", CREATED),
        *policy_status,
        ("goal observe --on-publication echo", rb"(?m)^goal monitor=(?P<monitor_id>" + HANDLE + rb")\r?$"),
        (f"goal grant-file --stage-rename --destination {destination} --delegate-to grep --argument Hello {source}",
         b"file granted"),
        (f"agent run --suspended {worker} --plan organize-file@5", LAUNCHED),
        ("agent status",
         rb"(?m)^definition=organize-file@5 sha256=(?P<definition_sha256>[0-9a-f]{64})\r?\n"
         rb"Suspended child=(?P<suspended_organizer>" + HANDLE + rb")\r?$"),
        ("agent resume", rb"(?m)^agent resumed\r?$"),
        (f"wait {worker}", rb"(?m)^" + worker.encode("ascii") + rb" exited 0x0000000000000000\r?$"),
        ("goal audit", rb"(?m)" + LOCAL_SEARCH_AUDIT),
        ("goal audit --https-results", audit),
        ("goal diff --digest", BATCH),
        ("goal diff --via echo", REVIEW),
        (COMMIT_REVIEWED_BATCH, b"rename committed"),
        ("goal observe --collect",
         rb"(?m)^publication goal=(?P<observed_goal>" + HANDLE
         + rb") outcome=published renames=1 reviewer=(?P<observed_reviewer>" + HANDLE + rb")\r?$"),
        ("goal close", b"goal closed"),
        publication_audit_step(source, destination),
    )


def inspect_tree(spec, tree, *, from_sd=False, writable=False):
    if set(spec) != {"schema", "definition"} or tree is None:
        raise ValueError("inspect-tree requires an approved tree snapshot")
    checkpoint = f"generation={tree['generation']:#018x} checksum={int(tree['checksum'], 16):#018x}"
    writes = "available" if writable else "unavailable"
    status = (
        f"durable_format={tree['format']} journal_writes={writes} {checkpoint} "
        f"batch_sha256={tree['batch_sha256']} revision={tree['revision']}"
    )
    prefix = b"spi sd tree recovered " if from_sd else b"durable rename recovered "
    return (
        (None, prefix + checkpoint.encode("ascii")),
        ("goal status --durable", rb"(?m)^" + re.escape(status.encode("ascii")) + rb"\r?$"),
    )


def measure_input_steps(spec, provenance, tree, release, bundle, input_data, *, from_sd=False):
    if (set(spec) - {"metric", "private"} != {"schema", "definition", "path", "input_sha256"}
            or provenance is None or tree is None):
        raise ValueError("measure-input requires a selected file from an approved tree")
    path = provenance["guest_path"]
    if (path != spec["path"] or spec["input_sha256"] != provenance["sha256"]
            or not re.fullmatch(WORK_FILE_PATH, path)):
        raise ValueError("the measurement requires the pinned input filename under /work")
    stdin = path.removeprefix("/work/")
    if len(stdin) > 64:
        raise ValueError("the measurement's relative input path exceeds the native limit of 64 bytes")
    metric = spec.get("metric", "bytes")
    if not isinstance(metric, str) or metric not in INPUT_METRICS:
        raise ValueError("expected a portable input metric of bytes or words")
    private = spec.get("private", False)
    if type(private) is not bool:
        raise ValueError("measure-input private must be a boolean")
    identifier, maximum = INPUT_METRICS[metric]
    if metric == "bytes":
        maximum = (release or {}).get("file_counter_input_bytes", maximum)
    value = provenance["bytes"]
    if not 0 <= value <= maximum:
        raise ValueError(f"the {metric} measurement accepts at most {maximum} input bytes")
    if input_data is None or len(input_data) != value or sha256(input_data).hexdigest() != provenance["sha256"]:
        raise ValueError("the selected input differs from its approved tree bytes")
    counter = (release or {}).get(identifier)
    worker = (release or {}).get("local_rank", {}).get("worker_sha256")
    if bundle is None or counter is None or worker is None:
        raise ValueError(f"measure-input requires the measured {metric} module")
    module = read_limited(bundle / counter["name"], PORTABLE_MODULE_BYTES)
    if len(module) != counter["bytes"] or sha256(module).hexdigest() != counter["sha256"]:
        raise ValueError("the portable file counter changed after release admission")
    write = f"write --hex /work/{COUNTER_GUEST_FILE} {module.hex()}"
    if len(write) > 511:
        raise ValueError("the measured file counter exceeds the shell command limit")
    pin = provenance["sha256"]
    audit_prefix = (rb"(?m)^agent=" + HANDLE + rb" child=(?P<wasm_child>" + HANDLE
                    + rb") source=file args=0 fuel=1024 stdout=disabled ")
    verified_sizes = f"verified_module_bytes={len(module)} ".encode("ascii")
    stdin_size = f" verified_stdin_bytes={value}".encode("ascii")
    measurement = {}
    if private:
        policy = " --egress guest-only"
        collect = (
            ("wait external", rb"(?m)^external exited \(detail protected\)"),
            ("recv external", rb"(?m)^protected reply pending"),
        )
        reply_view = (b"protected" if release.get("protected_wasm_reply") == 1
                      else rb"(?:protected|value reply_bytes=4)")
        audit = (audit_prefix + b"reply=" + reply_view + rb" queued=yes collected=no completion=exited "
                 + verified_sizes + rb"stdin=bound" + stdin_size + rb"\r?$")
    else:
        policy = ""
        collect = (
            ("wait external", rb"(?m)^external exited 0x0000000000000000\r?$"),
            ("recv external", rb"(?m)^Wasm result (?P<measured_value>[0-9]+)\r?$"),
        )
        audit = (
            audit_prefix + b"expected_sha256=" + counter["sha256"].encode("ascii")
            + rb" reply=value reply_bytes=4 queued=yes collected=yes completion=exited "
            + verified_sizes + rb"result_sha256=(?P<result_sha256>[0-9a-f]{64}) stdin=bound expected_stdin_sha256="
            + pin.encode("ascii") + stdin_size + rb"\r?$"
        )
        expected = value if metric == "bytes" else len(re.findall(rb"[\x21-\xff]+", input_data))
        measurement.update(expected_value=expected,
                           expected_result_sha256=sha256(expected.to_bytes(4, "little")).hexdigest())
    steps = (
        *inspect_tree({"schema": 1, "definition": "inspect-tree"}, tree, from_sd=from_sd),
        (write, rb"(?m)^" + re.escape(write.encode("ascii")) + rb"\r?$"),
        (f"goal create{policy} --read-under /work --read-bytes {len(module) + value} --reply-bytes 4 "
         f"--agent-sha256 {worker}", CREATED),
        ("goal grant-file --directory /work", b"file granted"),
        (f"agent run external --wasm-file {COUNTER_GUEST_FILE} --module-sha256 {counter['sha256']} "
         f"--fuel 1024 --wasi-stdin {stdin} --stdin-sha256 {pin}", LAUNCHED),
        *collect,
        ("goal audit --reads", rb"(?m)^.*\bread_bytes=(?P<read_bytes>[0-9]+)\b"),
        ("goal audit --wasm", audit),
        ("goal budget", rb"(?m)^available=0 reserved=0 spent=4\r?$"),
        ("goal budget --cpu-ns", rb"(?m)^cpu_ns=(?P<cpu_ns>[1-9][0-9]*) "),
        ("goal close", b"goal closed"),
        ("goal audit --last-closed --wasm", audit),
    )
    if private:
        steps += (("recv external", rb"(?m)^protected reply pending"),)
        measurement["result_visibility"] = "guest-only"
    return steps, {"input_sha256": pin, "input_bytes": value, "module_sha256": counter["sha256"],
                   "module_bytes": len(module), "agent_program": "external", "expected_worker_sha256": worker,
                   "metric": metric, "private": private, "fuel_limit": 1024, **measurement}


def reflex_steps(spec):
    if set(spec) - {"threshold", "preview"} != {"schema", "definition"}:
        raise ValueError("unexpected fields for the reflex goal")
    threshold = spec.get("threshold", 4)
    if type(threshold) is not int or not 1 <= threshold <= 16:
        raise ValueError("reflex threshold must be between 1 and 16")
    preview = spec.get("preview", False)
    if type(preview) is not bool:
        raise ValueError("reflex preview must be a boolean")
    arm = f"goal observe --on-file-stage-denial echo --revoke-file --after-denials {threshold}"
    alert = (rb"(?m)^file-stage-denial alert goal=(?P<reflex_goal>" + HANDLE + rb")"
             rb" operation=replacement denied=outside-rename-scope caller=shell"
             rb" suppressed=(?P<suppressed>[0-9]+) action=revoke-file")
    if preview:
        arm += " --dry-run"
        alert += rb" mode=dry-run would_revoke_descriptors=1 would_discard_rename=no"
    completion = b"hello exited 0x%016x" % (0 if preview else 1)
    diff = b'replace /work/source.txt with "proposed"' if preview else b"no staged changes"
    return (
        (None, b"host bridge ready"),
        ("mkdir /work", rb"(?m)^mkdir /work\r?$"),
        ("write /work/source.txt original", rb"(?m)^write /work/source.txt original\r?$"),
        ("write /outside.txt sentinel", rb"(?m)^write /outside.txt sentinel\r?$"),
        ("goal create --publish-under /work --require-rename-review echo", CREATED),
        ("goal grant-file --stage-write proposed /work/source.txt", b"file granted"),
        ("agent run --suspended hello --stage-write", LAUNCHED),
        (arm, b"goal monitor=0x"),
        ("goal observe --metrics", b"watch wakeups=0 samples=0"),
        *((("goal stage-write /outside.txt denied", b"cannot stage replacement"),) * threshold),
        ("event", b"goal monitor exited"),
        ("goal observe --collect --metrics", alert + rb"\r?\nwatch wakeups=(?P<wakeups>1) samples=(?P<samples>1)\r?$"),
        ("agent resume", b"agent resumed"),
        ("wait hello", completion),
        ("goal diff", diff),
        ("cat /work/source.txt", rb"(?m)^original\r?$"),
        ("cat /outside.txt", rb"(?m)^sentinel\r?$"),
        ("goal close", b"goal closed"),
    )


def rank_steps(spec, release):
    if set(spec) - {"fuel", "private"} != {"schema", "definition", "greetings", "farewells"}:
        raise ValueError("local-rank requires greeting and farewell token counts")
    private = spec.get("private", False)
    if type(private) is not bool:
        raise ValueError("local-rank private must be a boolean")
    fuel = spec.get("fuel", 32)
    if type(fuel) is not int or not 1 <= fuel <= 1024:
        raise ValueError("local-rank fuel must be an integer between 1 and 1024")
    counts = [spec["greetings"], spec["farewells"]]
    if any(type(n) is not int or not 0 <= n <= 127 for n in counts):
        raise ValueError("local-rank counts must be integers between 0 and 127")
    model = (release or {}).get("local_rank")
    if model is None:
        raise ValueError("local-rank requires a native bundle containing the measured model")
    policy = " --egress guest-only" if private else ""
    collection = (
        (("wait external", rb"external exited \(detail protected\)"),
         ("goal audit --wasm", rb"queued=yes collected=no completion=exited"),
         ("recv external", b"protected reply pending")) if private else
        (("wait external", b"external exited 0x0000000000000000"),
         ("goal audit --wasm", rb"(?m)\bresult_sha256=(?P<result_sha256>[a-f0-9]{64})\b"),
         ("recv external", rb"(?m)^Wasm result (?P<score>-?[0-9]+)\r?$"))
    )
    return (
        (None, b"host bridge ready"),
        (f"goal create{policy} --agent-sha256 {model['worker_sha256']} --read-under /initrd "
         f"--read-bytes {model['bytes']} --reply-bytes 4", CREATED),
        ("goal grant-file --directory /initrd", b"file granted"),
        (f"agent run external --wasm-file {model['name']} --module-sha256 {model['sha256']} "
         f"--fuel {fuel} {counts[0]} {counts[1]}", LAUNCHED),
        *collection,
        ("goal audit --reads", rb"(?m)^.*\bread_bytes=(?P<read_bytes>[0-9]+)\b"),
        ("goal budget", rb"(?m)^available=0 reserved=0 spent=(?P<reply_bytes>4)\r?$"),
        ("goal budget --cpu-ns", rb"(?m)^cpu_ns=(?P<cpu_ns>[0-9]+) "),
        ("goal close", b"goal closed"),
    )


def completed_standalone_goal(record, definition):
    goal = record.get("goal", {})
    if (record.get("state") != "finished" or record.get("exit_status") != 0
            or record.get("transport") != "standalone" or record.get("broker_session") is not None
            or goal.get("definition") != definition or goal.get("state") != "completed"):
        raise ValueError(f"the machine did not confirm a standalone {definition} result")
    return goal


def public_rank_result(record):
    goal = completed_standalone_goal(record, "local-rank")
    score = goal.get("score")
    if (goal.get("private") is not False or goal.get("reply_bytes") != 4
            or type(score) is not int or not -(2**31) <= score < 2**31):
        raise ValueError("the machine did not confirm a public rank result")
    encoded = score.to_bytes(4, "little", signed=True)
    if sha256(encoded).hexdigest() != goal.get("result_sha256"):
        raise ValueError("machine result differs from the guest receipt")
    return encoded


def wasi_console_reply(status, stdout):
    return status.to_bytes(4, "little") + escape_decode(stdout)[0]


def wasi_result_bytes(status, stdout):
    if (type(status) is not int or not 0 <= status < 2**32
            or not isinstance(stdout, str) or re.fullmatch(r"(?:[0-9a-f]{2}){0,60}", stdout) is None):
        raise ValueError("invalid WASI exit status or stdout bytes")
    return status.to_bytes(4, "little") + bytes.fromhex(stdout)


def public_wasi_result(record):
    goal = completed_standalone_goal(record, WASI_COMMAND_GOAL)
    if "classification" in goal:
        raise ValueError("a classified WASI command exposes a protected result receipt")
    if goal.get("egress_policy") != "offline":
        raise ValueError("the machine did not confirm an offline WASI result")
    if goal.get("imports_sha256") != goal.get("expected_imports_sha256"):
        raise ValueError("the machine did not confirm the approved WASI command imports")
    reply = wasi_result_bytes(goal.get("wasi_status"), goal.get("stdout_hex"))
    if len(reply) != goal.get("reply_bytes") or sha256(reply).hexdigest() != goal.get("result_sha256"):
        raise ValueError("WASI result differs from the guest receipt")
    return reply


def classified_wasi_spec(workload, classification, *, boot_input):
    spec = {"schema": 1, "definition": WASI_COMMAND_GOAL, "classification": classification,
            "arguments": workload["arguments"], "expected_imports_sha256": workload["runtime_imports_sha256"],
            "expected_result_sha256": workload["result_sha256"]}
    if not boot_input:
        spec["packaged_sample"] = "linear_score"
    if "fuel_limit" in workload:
        spec["fuel"] = workload["fuel_limit"]
    return spec


def requires_classified_machines(report, classification):
    return classification == "internal" or tuple(map(int, report["core_version"].split("."))) >= (0, 11, 232)


def classified_machine_wasi_limits(workload, classification):
    limits = {}
    if workload["arguments"]:
        limits["arguments"] = workload["arguments"]
    if "fuel_limit" in workload:
        limits["fuel"] = workload["fuel_limit"]
    limits.update(expected_result_sha256=workload["result_sha256"],
                  expected_imports_sha256=workload["runtime_imports_sha256"], classification=classification)
    return limits


CONFIDENTIAL_WASI_QUALIFICATION_SINCE = (0, 11, 226)
CONFIDENTIAL_BOOT_QUALIFICATION_SINCE = (0, 11, 229)
INTERNAL_WASI_QUALIFICATION_SINCE = (0, 11, 248)
INTERNAL_WASI_DEFINITION = {"name": "wasi-qualification", "workflow": "find-greeting@2", "model_tokens": 64,
                            "provider": {"kind": "mock", "action": "search", "prompt_tokens": 8, "generation_tokens": 4}}
INTERNAL_WASI_DEFINITION_SHA256 = sha256(json.dumps(INTERNAL_WASI_DEFINITION, separators=(",", ":")).encode("ascii")).hexdigest()


def internal_wasi_inference(run):
    audit = measured_digest(run, "Internal WASI audit digest", "audit_sha256")
    expected = {"definition_sha256": INTERNAL_WASI_DEFINITION_SHA256, "requests": 1, "charged_tokens": 12}
    if audit == "0" * 64 or qualification_bytes(report_value(run, "inference")) != qualification_bytes(expected):
        raise ValueError("the signed Internal WASI audit lacks its approved inference accounting")
    return {"audit_sha256": audit, "inference": expected}


def confirm_classified_machines(report, workload, proof, classification):
    ordinary = {name: workload[name] for name in ("hosted_kvm", "hosted_firecracker") if name in workload}
    machines = proof["machines"]
    feature = report.get(f"hosted_{classification}_wasi")
    if (type(feature) is not int or feature != 1
            or "hosted_kvm" not in ordinary or not isinstance(machines, dict) or machines.keys() != ordinary.keys()):
        raise ValueError(f"the signed release lacks its {classification.title()} Hosted Goal Machine runs")
    boot = report["native"]["amd64"]
    initrd = next(run["initrd_sha256"] for run in proof["native"] if run["architecture"] == "amd64")
    spec = {"definition": WASI_COMMAND_GOAL, "schema": 1, **classified_machine_wasi_limits(workload, classification)}
    spec_sha256 = sha256(json.dumps(spec, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()
    common = {"hosted_manifest_sha256": report["hosted_manifest_sha256"], "bundle_sha256": boot["manifest_sha256"],
              "kernel_sha256": boot["kernel_sha256"], "initrd_sha256": initrd, "spec_sha256": spec_sha256,
              "launcher_manifest_sha256": report["launcher_manifest_sha256"], "classification": classification,
              f"{classification}_input_sha256": workload["input_sha256"], "output_sha256": workload["result_sha256"],
              "inspected_imports_sha256": workload["runtime_imports_sha256"], "reply_bytes": workload["stdout_bytes"] + 4}
    identifiers = {proof["hosted"]["goal_id"], *(run["machine_id"] for run in proof["native"])}
    for name, run in machines.items():
        if not isinstance(run, dict):
            raise ValueError(f"invalid {classification.title()} Hosted Goal Machine receipt")
        expected = common.copy()
        for field in ("goal_id", "machine_id"):
            identifier = run.get(field)
            if not isinstance(identifier, str) or re.fullmatch(r"[a-f0-9]{32}", identifier) is None or identifier in identifiers:
                raise ValueError(f"{classification.title()} Hosted Goal Machines require distinct run identities")
            identifiers.add(identifier)
            expected[field] = identifier
        for field in ("policy_sha256", "audit_sha256"):
            digest = run.get(field)
            if not isinstance(digest, str) or re.fullmatch(r"[a-f0-9]{64}", digest) is None or digest == "0" * 64:
                raise ValueError(f"the {classification.title()} Hosted Goal Machine lacks a measured policy or audit")
            expected[field] = digest
        if classification == "internal":
            expected.update(internal_wasi_inference(run))
        field = "qemu_sha256" if name == "hosted_kvm" else "firecracker_sha256"
        if field in ordinary[name]:
            expected[field] = ordinary[name][field]
        cpu = run.get("guest_cpu_ns")
        if (type(cpu) is not int or cpu <= 0 or type(run.get("reply_bytes")) is not int
                or run != expected | {"guest_cpu_ns": cpu}):
            raise ValueError(f"the {classification.title()} Hosted Goal Machine differs from its approved workload or boot")


def requires_confidential_boot_wasi(report):
    return tuple(map(int, report["core_version"].split("."))) >= CONFIDENTIAL_BOOT_QUALIFICATION_SINCE


def requires_internal_wasi(report):
    return tuple(map(int, report["core_version"].split("."))) >= INTERNAL_WASI_QUALIFICATION_SINCE


def classified_wasi_qemu_pins(workload):
    native = report_value(workload, "native")
    if not isinstance(native, list):
        raise ValueError("the approved WASI workload lacks its Native QEMU profiles")
    pins = {}
    for row in native:
        arch = report_value(row, "architecture")
        if arch not in ("rv64", "amd64"):
            raise ValueError("invalid Native WASI architecture")
        pin = measured_digest(row, "Native QEMU digest", "qemu_sha256") if "qemu_sha256" in row else None
        if pins.setdefault(arch, pin) != pin:
            raise ValueError("the approved WASI workload used different QEMU executables on one architecture")
    if pins.keys() != {"rv64", "amd64"}:
        raise ValueError("the approved WASI workload lacks a Native QEMU architecture")
    return pins


def confirm_classified_wasi(report, classification, native_profiles):
    workload = report_value(report, "acceptance", "linear_score")
    proof = report_value(workload, classification)
    internal = classification == "internal"
    since = INTERNAL_WASI_QUALIFICATION_SINCE if internal else CONFIDENTIAL_WASI_QUALIFICATION_SINCE
    if proof is None and tuple(map(int, report["core_version"].split("."))) < since:
        return
    fields = {"module_bytes", "input_bytes", "hosted", "native"}
    machines = requires_classified_machines(report, classification)
    if machines:
        fields.add("machines")
    policy = "hosted_internal_wasi" if internal else "hosted_confidential_goal_policy"
    if (report.get(policy) != 1 or not isinstance(proof, dict)
            or proof.keys() != fields):
        raise ValueError(f"the signed report lacks the {classification.title()} WASI qualification")
    digest = measured_digest(workload, f"{classification.title()} WASI expected result", "result_sha256")
    imports = measured_digest(workload, f"{classification.title()} WASI expected imports", "runtime_imports_sha256")
    module = measured_digest(report, f"{classification.title()} WASI module digest", "linear_score", "module_sha256")
    input_pin = measured_digest(report, f"{classification.title()} WASI input digest", "linear_score", "input_sha256")
    output_bytes = workload.get("stdout_bytes")
    if (workload.get("module_sha256") != module or workload.get("input_sha256") != input_pin
            or type(output_bytes) is not int or not 0 <= output_bytes <= 60
            or any(type(proof[field]) is not int or not 1 <= proof[field] <= limit
                   for field, limit in (("module_bytes", PORTABLE_MODULE_BYTES), ("input_bytes", PORTABLE_STDIN_BYTES)))):
        raise ValueError(f"the {classification.title()} WASI qualification differs from the approved workload")
    reply_bytes = output_bytes + 4
    hosted = report_value(proof, "hosted")
    goal_id = report_value(hosted, "goal_id")
    hosted_goal = {"goal_id": goal_id, "manifest_sha256": report["hosted_manifest_sha256"],
                   "worker_sha256": measured_digest(workload, "classified WASI Hosted worker", "hosted", "worker_sha256"),
                   "policy_sha256": measured_digest(workload, "classified WASI Hosted sandbox", "hosted", "policy_sha256"),
                   "classification": classification, "result_sha256": digest, "reply_bytes": reply_bytes}
    if internal:
        hosted_goal.update(internal_wasi_inference(hosted))
    if (not isinstance(goal_id, str) or re.fullmatch(r"[a-f0-9]{32}", goal_id) is None
            or qualification_bytes(hosted) != qualification_bytes(hosted_goal)):
        raise ValueError(f"the {classification.title()} WASI result differs from the approved Hosted worker")

    boot_input = internal or requires_confidential_boot_wasi(report)
    spec = classified_wasi_spec(workload, classification, boot_input=boot_input)
    expected_goal = {"classification": classification, "egress_policy": classification, "result_sha256": digest,
                     "module_sha256": module, "input_sha256": input_pin, "spec_sha256": sha256(qualification_bytes(spec)).hexdigest(),
                     "imports_sha256": imports, "inspected_imports_sha256": imports, "reply_bytes": reply_bytes,
                     "read_bytes": proof["module_bytes"] + proof["input_bytes"]}
    if boot_input:
        expected_goal["input_classification"] = classification
    records = proof["native"]
    if not isinstance(records, list) or len(records) != len(native_profiles):
        raise ValueError(f"the signed {classification.title()} WASI qualification lacks the Native profiles")
    profiles, identities = set(), {goal_id}
    archives = {}
    qemu = classified_wasi_qemu_pins(workload) if internal else {}
    for record in records:
        arch, accelerator = (report_value(record, key) for key in ("architecture", "accelerator"))
        identity = report_value(record, "machine_id")
        if (not isinstance(arch, str) or not isinstance(accelerator, str)
                or (arch, accelerator) not in native_profiles or (arch, accelerator) in profiles
                or not isinstance(identity, str) or re.fullmatch(r"[a-f0-9]{32}", identity) is None
                or identity in identities):
            raise ValueError(f"the {classification.title()} WASI qualification lacks distinct Native measurements")
        boot = report["native"][arch]
        initrd = boot["initrd_sha256"]
        if boot_input:
            initrd = measured_digest(record, f"{classification.title()} boot archive", "initrd_sha256")
            feature = boot.get(f"{classification}_boot_input")
            if type(feature) is not int or feature != 1 or initrd == boot["initrd_sha256"] or initrd == "0" * 64:
                raise ValueError(f"the {classification.title()} WASI qualification lacks a classified boot archive")
            if archives.setdefault(arch, initrd) != initrd:
                raise ValueError(f"the Native profiles launched different {classification.title()} boot archives")
        expected = expected_goal | {"machine_id": identity, "architecture": arch, "accelerator": accelerator,
                                    "manifest_sha256": boot["manifest_sha256"], "kernel_sha256": boot["kernel_sha256"],
                                    "initrd_sha256": initrd}
        if qemu.get(arch) is not None:
            expected["qemu_sha256"] = qemu[arch]
        supports_label = supports_internal_goals(boot) if internal else supports_confidential_goals(boot)
        if not supports_label or qualification_bytes(record) != qualification_bytes(expected):
            raise ValueError(f"the {classification.title()} WASI result differs from the approved Native deployment")
        profiles.add((arch, accelerator))
        identities.add(identity)
    if machines:
        confirm_classified_machines(report, workload, proof, classification)


def wasi_command_options(spec, *, hex_arguments=False, fuel_limit=PORTABLE_MAX_FUEL):
    optional_fields = {"arguments", "fuel", "reply_bytes", "expected_result_sha256",
                       "expected_imports_sha256", "packaged_sample", "classification"}
    if set(spec) - optional_fields != {"schema", "definition"}:
        raise ValueError("unexpected fields for a WASI command goal")
    if "packaged_sample" in spec:
        sample = spec["packaged_sample"]
        if not isinstance(sample, str) or sample not in PORTABLE_SCORE_INPUTS:
            raise ValueError("unknown packaged WASI sample")
    fuel = spec.get("fuel", PORTABLE_DEFAULT_FUEL)
    if type(fuel) is not int or not 1 <= fuel <= fuel_limit:
        raise ValueError(f"wasi-command fuel must be an integer between 1 and {fuel_limit}")
    reply_limit = spec.get("reply_bytes", WASI_MAX_REPLY_BYTES)
    if type(reply_limit) is not int or not 4 <= reply_limit <= WASI_MAX_REPLY_BYTES:
        raise ValueError("wasi-command reply allowance must be between 4 and 64 bytes")
    arguments = spec.get("arguments", [])
    if (not isinstance(arguments, list) or len(arguments) > 4
            or any(not isinstance(value, str) or "\0" in value for value in arguments)
            or sum(len(value.encode("utf-8")) + 1 for value in arguments) > 64):
        raise ValueError("wasi-command accepts up to four NUL-free arguments in 64 bytes including terminators")
    options = []
    for argument in arguments:
        if hex_arguments:
            literal = argument.encode("utf-8").hex() or '""'
            options.append(" --wasi-arg-hex " + literal)
            continue
        if re.fullmatch(r"[ -~]*", argument) is None:
            raise ValueError("this native release requires printable ASCII WASI arguments")
        if argument and " " not in argument and argument[0] not in "\"'":
            literal = argument
        elif '"' not in argument:
            literal = f'"{argument}"'
        elif "'" not in argument:
            literal = f"'{argument}'"
        else:
            raise ValueError("the Clavenar shell cannot quote this WASI argument")
        options.append(" --wasi-arg " + literal.replace("{", "{{").replace("}", "}}"))
    expected = spec.get("expected_result_sha256")
    if "expected_result_sha256" in spec and (not isinstance(expected, str) or re.fullmatch(r"[0-9a-f]{64}", expected) is None):
        raise ValueError("the expected WASI reply requires a lowercase SHA-256 digest")
    imports = spec.get("expected_imports_sha256")
    if "expected_imports_sha256" in spec and (not isinstance(imports, str) or re.fullmatch(r"[0-9a-f]{64}", imports) is None):
        raise ValueError("the expected WASI imports require a lowercase SHA-256 digest")
    return fuel, reply_limit, options


def packaged_wasi_command(release, sample):
    if sample is None:
        return release.get("approved_wasi_command")
    model = release.get(sample)
    worker = release.get("portable_worker")
    if model is None or worker is None:
        raise ValueError("the bundle lacks the measured WASI sample or its worker")
    return model | {"worker_sha256": worker["sha256"]}


def wasi_import_inspection_audit(pin, length, *, protected=False):
    audit = (
        rb"(?m)^goal=(?P<inspected_goal>" + HANDLE + rb") entries=1 overwritten=0\r?\n"
        + rb"agent=" + HANDLE + rb" child=(?P<inspected_child>" + HANDLE + rb") "
        + f"source=file args=0 fuel={PORTABLE_DEFAULT_FUEL} stdout=disabled ".encode("ascii")
    )
    if protected:
        return (audit + rb"reply=protected queued=yes collected=yes completion=exited "
                + f"verified_module_bytes={length} entry=command".encode("ascii") + rb"\r?$")
    return (
        audit + f"expected_sha256={pin} ".encode("ascii")
        + rb"reply=wasi-import-digest reply_bytes=32 queued=yes collected=yes completion=exited "
        + f"verified_module_bytes={length} ".encode("ascii")
        + rb"result_sha256=(?P<inspection_reply_sha256>[0-9a-f]{64}) entry=command\r?$"
    )


def wasi_import_inspection_steps(command, *, protected=False):
    worker = command["worker_sha256"]
    pin, length = command["sha256"], command["bytes"]
    return (
        (f"goal create --agent-sha256 {worker} --read-under /initrd --read-bytes {length} --reply-bytes 32",
         CREATED.replace(b"<goal_id>", b"<inspection_goal_id>")),
        ("goal grant-file --directory /initrd", b"file granted"),
        (f"agent run external --wasm-file {command['name']} --module-sha256 {pin} "
         "--wasi-command --wasi-inspect-imports",
         LAUNCHED.replace(b"<child_id>", b"<inspection_child_id>")),
        ("wait external", rb"(?m)^external exited 0x0000000000000000\r?$"),
        ("recv external", rb"(?m)^WASI imports sha256=(?P<inspection_digest>[0-9a-f]{64})\r?$"),
        ("goal close", b"goal closed"),
        ("goal audit --last-closed --wasm", wasi_import_inspection_audit(pin, length, protected=protected)),
    )


def confirm_wasi_import_audit(audit, goal_id, child_id, digest):
    if (digest is None or audit["inspected_goal"] != goal_id or audit["inspected_child"] != child_id
            or audit["inspection_reply_sha256"] != sha256(bytes.fromhex(digest)).hexdigest()):
        raise ValueError("the WASI import inspection differs from its guest audit")


def inspect_wasi_imports(guest, command):
    steps = wasi_import_inspection_steps(command)
    create, created = steps[0]
    steps = ((create.replace("goal create ", "goal create --egress offline ", 1), created),
             ("goal status", rb"(?m)^egress=offline\r?$"), *steps[1:])
    fields = {}
    for action, expected in steps:
        response = guest.command(action)
        match = re.search(expected, response)
        if match is None:
            raise RuntimeError(f"The offline WASI inspection failed at {action!r}")
        fields.update({key: value.decode("ascii") for key, value in match.groupdict().items()})
    goal_id = fields["inspection_goal_id"]
    child_id = fields["inspection_child_id"]
    digest = fields["inspection_digest"]
    confirm_wasi_import_audit(fields, goal_id, child_id, digest)
    return {"goal_id": goal_id, "child_id": child_id, "imports_sha256": digest,
            "reply_sha256": fields["inspection_reply_sha256"]}


def wasi_command_steps(spec, release, sd_input=None):
    release = release or {}
    board_stdin = None
    if "unleashed_input_sha256" in spec:
        spec = spec.copy()
        requested = spec.pop("unleashed_input_sha256")
        if sd_input is None or requested != sd_input["sha256"]:
            raise ValueError("a WASI boot input requires a matching digest from the approved Unleashed SD boot")
        board_stdin = sd_input | {"name": SD_GUEST_INPUT_NAME}
    fuel, reply_limit, options = wasi_command_options(
        spec, hex_arguments=release.get("wasi_hex_arguments") == 1, fuel_limit=portable_fuel_limit(release)
    )
    classification = spec.get("classification")
    protected = classification is not None
    sample = spec.get("packaged_sample")
    command = packaged_wasi_command(release, sample)
    if command is None or release.get("offline_goal_policy") != 1:
        raise ValueError("wasi-command requires an offline release with an approved command")
    arity = len(options)
    pin, length, worker = command["sha256"], command["bytes"], command["worker_sha256"]
    measurement = {"module_sha256": pin, "module_bytes": length, "expected_worker_sha256": worker,
                   "agent_program": "external", "fuel_limit": fuel, "reply_limit": reply_limit}
    if sample is not None:
        measurement["packaged_sample"] = sample
    if "expected_result_sha256" in spec:
        measurement["expected_result_sha256"] = spec["expected_result_sha256"]
    import_audit = b""
    import_check = ()
    inspection = ()
    imports_pin = resolve_wasi_import_approval(release, pin, spec.get("expected_imports_sha256"))
    if protected and (imports_pin is None or not supports_wasi_import_inspection(release)):
        raise ValueError("a protected WASI command requires approved imports and import inspection")
    if imports_pin is not None:
        measurement["expected_imports_sha256"] = imports_pin
        if supports_wasi_import_inspection(release):
            inspection = wasi_import_inspection_steps(command, protected=protected)
        options.append(f" --wasi-imports-sha256 {imports_pin}")
        import_audit = rb" expected_imports_sha256=(?P<imports_sha256>[0-9a-f]{64}) imports=matched"
        import_check = (("goal audit --wasm",
                         rb"(?m)^agent=" + HANDLE + rb" child=(?P<import_child>" + HANDLE + rb") "
                         + rb"[^\r\n]* expected_imports_sha256=(?P<import_digest>[0-9a-f]{64}) "
                         + rb"imports=(?P<import_status>matched|mismatch|unchecked)\r?$"),)
    reads = length
    input_audit = b""
    if board_stdin is not None:
        measurement["input_source"] = "unleashed-sd"
    if stdin := board_stdin or command.get("input"):
        stdin_pin, stdin_bytes = stdin["sha256"], stdin["bytes"]
        reads += stdin_bytes
        measurement.update(input_sha256=stdin_pin, input_bytes=stdin_bytes)
        if input_classification := stdin.get("classification"):
            if input_classification != classification:
                raise ValueError("the boot input classification differs from the WASI goal")
            measurement["input_classification"] = input_classification
        kind = "stdin"
        if stdin.get("format") == "newc":
            kind = "files"
            measurement["input_format"] = "newc"
        options.append(f" --wasi-{kind} {stdin['name']} --stdin-sha256 {stdin_pin}")
        input_audit = f" {kind}=bound expected_{kind}_sha256={stdin_pin} verified_{kind}_bytes={stdin_bytes}".encode("ascii")
        if protected:
            input_audit = f" {kind}=bound verified_{kind}_bytes={stdin_bytes}".encode("ascii")
    audit_prefix = (
        rb"(?m)^agent=" + HANDLE + rb" child=(?P<wasm_child>" + HANDLE + rb") "
        + f"source=file args={arity} fuel={fuel} stdout=enabled ".encode("ascii")
    )
    audit = (
        audit_prefix + f"expected_sha256={pin} ".encode("ascii")
        + rb"reply=wasi-exit reply_bytes=(?P<reply_bytes>[0-9]+) queued=yes collected=yes completion=exited "
        + f"verified_module_bytes={length} ".encode("ascii")
        + rb"result_sha256=(?P<result_sha256>[0-9a-f]{64}) entry=command" + input_audit + import_audit + rb"\r?$"
    )
    if protected:
        import_check = ()
        audit = (audit_prefix + rb"reply=protected queued=yes collected=yes completion=exited "
                 + f"verified_module_bytes={length} entry=command".encode("ascii") + input_audit + rb"\r?$")
    steps = (
        (None, b"Clavenar kernel booted"),
        *inspection,
        (f"goal create --agent-sha256 {worker} --read-under /initrd --read-bytes {reads} --reply-bytes {reply_limit}", CREATED),
        ("goal grant-file --directory /initrd", b"file granted"),
        (f"agent run external --wasm-file {command['name']} --module-sha256 {pin} --fuel {fuel} "
         "--wasi-command --wasi-stdout" + "".join(options), LAUNCHED),
        ("wait external", rb"(?m)^external exited 0x000000000000000(?P<worker_exit_status>[01])\r?$"),
        *import_check,
        ("recv external", WASI_REPLY_LINE),
        ("goal audit --reads", rb"(?m)^.*\bread_bytes=(?P<read_bytes>[0-9]+)\b"),
        ("goal budget --cpu-ns", rb"(?m)^cpu_ns=(?P<cpu_ns>[1-9][0-9]*) "),
        ("goal close", b"goal closed"),
        ("goal audit --last-closed --wasm", audit),
    )
    if protected:
        protected_steps = []
        for action, expected in steps:
            if action == "wait external":
                protected_steps.append((action, rb"external exited \(detail protected\)"))
                action = "wait --show-protected external"
            elif action == "recv external":
                protected_steps.append((action, b"protected reply pending"))
                action = "recv --show-protected external"
            protected_steps.append((action, expected))
        steps = tuple(protected_steps)
    return steps, measurement


def default_goal(name, provenance=None, release=None, rank_counts=(4, 1), tree=None, bundle=None, *,
                 input_data=None, input_metric=None, private_input=False, sd_tree=None):
    spec = {"schema": 1, "definition": name}
    if name == "publish-note":
        spec.update(name="note.txt", text="approved")
    elif name == "rename-input" and provenance:
        spec.update(source=provenance["guest_path"], input_sha256=provenance["sha256"], destination="final.txt")
    elif name == "replace-input" and provenance:
        spec.update(source=provenance["guest_path"], input_sha256=provenance["sha256"], text="updated")
    elif name == "delete-input" and provenance:
        spec.update(source=provenance["guest_path"], input_sha256=provenance["sha256"])
    elif name == MEASURE_INPUT_GOAL and provenance:
        spec.update(path=provenance["guest_path"], input_sha256=provenance["sha256"])
        if input_metric is not None:
            spec["metric"] = input_metric
        if private_input:
            spec["private"] = True
    elif name == "native-probe":
        spec.update(peer="primary", reply="Hello from native HTTPS")
    elif name in ("native-search", NATIVE_CHECKPOINT_GOAL, NATIVE_ORGANIZER_GOAL):
        spec.update(peer="primary", reply="Hello from MCP")
    elif name == "local-rank":
        spec.update(greetings=rank_counts[0], farewells=rank_counts[1])
    return MachineGoal(spec, provenance=provenance, release=release, tree=tree,
                       bundle=bundle, input_data=input_data, sd_tree=sd_tree)


FILE_UPDATE_KINDS = {"publish-note": "create", "rename-input": "rename",
                     "replace-input": "replace", "delete-input": "delete"}


def file_update(definition, provenance, output, digest):
    kind = FILE_UPDATE_KINDS.get(definition)
    if kind is None:
        return None
    update = {"operation": kind}
    if provenance and kind != "create":
        update.update(source=provenance["guest_path"], input_sha256=provenance["sha256"])
    if output is not None:
        update.update(destination=output, output_sha256=digest)
    return update


def update_tree_steps(spec, base, release):
    changes = spec.get("changes")
    if (base is None or spec.keys() != {"schema", "definition", "changes"}
            or not isinstance(changes, list) or len(changes) != 2 or not all(isinstance(item, dict) for item in changes)):
        raise ValueError("update-tree requires an approved tree and two exact file changes")
    owner_stages = any(change.get("operation") == "create" for change in changes)
    if owner_stages and release.get("relative_file_creation") is not True:
        raise ValueError("the pinned release lacks scoped creation in reviewed pairs")
    hex_supported = release.get("hex_file_grants") is True
    expected = base.files.copy()
    sources = set()
    updates, commands, actions = [], [], []
    replacement_bytes = 0
    for change in changes:
        operation = change.get("operation")
        if operation == "create":
            if change.keys() - {"text", "text_hex"} != {"operation", "destination"}:
                raise ValueError("creation requires a destination and exact file bytes")
            destination = change["destination"]
            if not isinstance(destination, str) or not re.fullmatch(WORK_FILE_PATH, destination):
                raise ValueError("a creation requires a shell-safe destination under /work")
            relative = destination.removeprefix("/work/")
            if len(relative) > 64:
                raise ValueError("a creation requires a relative path within 64 bytes")
            encoded = destination.encode("ascii")
            if encoded.rpartition(b"/")[0] not in base.directories:
                raise ValueError("the creation directory is absent from the approved tree")
            if encoded in base.files or encoded in base.directories or encoded in expected:
                raise ValueError("the creation destination must be unused in the approved tree and requested batch")
            data, literal, option = reviewed_file_bytes(change, hex_supported)
            expected[encoded] = data
            replacement_bytes += len(data)
            commands.append((f"goal stage-create {relative} {literal}{option}", b"creation staged"))
            actions.append("create")
            updates.append(file_update("publish-note", None, destination, sha256(data).hexdigest()))
            continue
        source = change.get("source")
        if not isinstance(source, str) or not re.fullmatch(WORK_FILE_PATH, source) or len(source) > 64:
            raise ValueError("a tree update requires a shell-safe file path under /work within 64 bytes")
        path = source.encode("ascii")
        current = base.files.get(path)
        if path in sources or current is None or change.get("input_sha256") != sha256(current).hexdigest():
            raise ValueError("each tree update requires a distinct file and its approved digest")
        sources.add(path)
        required = {"operation", "source", "input_sha256"}
        provenance = {"guest_path": source, "sha256": change["input_sha256"]}
        if operation == "replace" and change.keys() - {"text", "text_hex"} == required:
            data, literal, option = reviewed_file_bytes(change, hex_supported)
            if data == current:
                raise ValueError("replacement bytes match the existing approved file")
            expected[path] = data
            replacement_bytes += len(data)
            if owner_stages:
                commands.append((f"goal stage-write {source} {literal}{option}", b"replacement staged"))
            else:
                commands.append((f"goal grant-file --stage-write {literal} {source}{option}", b"file granted"))
            actions.append("write")
            updates.append(file_update("replace-input", provenance, source, sha256(data).hexdigest()))
        elif operation == "delete" and change.keys() == required:
            del expected[path]
            if owner_stages:
                commands.append((f"goal stage-delete {source}", b"deletion staged"))
            else:
                commands.append((f"goal grant-file --stage-delete {source}", b"file granted"))
            actions.append("delete")
            updates.append(file_update("delete-input", provenance, None, None))
        elif operation == "rename" and change.keys() == required | {"destination"}:
            name = change["destination"]
            if not isinstance(name, str) or not re.fullmatch(SHELL_PATH_COMPONENT, name):
                raise ValueError("a tree rename requires a shell-safe destination basename")
            destination = source.rsplit("/", 1)[0] + "/" + name
            encoded = destination.encode("ascii")
            if encoded in base.files or encoded in base.directories or encoded in expected:
                raise ValueError("the rename destination must be unused in the approved tree and requested batch")
            expected[encoded] = expected.pop(path)
            if owner_stages:
                commands.append((f"goal stage-rename {source} {name}", b"rename staged"))
            else:
                commands.append((f"goal grant-file --stage-rename --destination {name} {source}", b"file granted"))
            actions.append("rename")
            updates.append(file_update("rename-input", provenance, destination, provenance["sha256"]))
        else:
            raise ValueError("a tree update must specify an exact replacement, deletion or rename")
    if len(expected) > base.format.max_files:
        raise ValueError("both changes must fit the approved tree format")
    create = (f"goal create --durable --publish-under /work --publish-limit 2 --replacement-bytes {replacement_bytes} "
              "--require-rename-review echo")
    committed = b"rename committed" if actions == ["rename", "rename"] else b"file changes committed"
    launch = (("goal run hello", CHILD_LAUNCHED) if owner_stages
              else ("agent run hello --stage-file-pair " + " ".join(actions), LAUNCHED))
    steps = (
        (None, b"durable rename journal ready"),
        (create, CREATED),
        *commands,
        launch,
        ("wait hello", b"hello exited 0x0000000000000000"),
        ("goal diff --digest", FILE_BATCH % 2),
        ("goal diff --via echo", REVIEW),
        (COMMIT_REVIEWED_BATCH, committed),
        ("goal close", b"goal closed"),
    )
    return steps, expected, updates


class MachineGoal:
    def __init__(self, spec, *, source=None, provenance=None, release=None, tree=None, bundle=None,
                 input_data=None, sd_input=None, sd_tree=None, approved_base=None):
        if (not isinstance(spec, dict) or type(spec.get("schema")) is not int or spec["schema"] != 1
                or spec.get("definition") not in DEFINITIONS):
            raise ValueError("unrecognized goal specification")
        page_limit = spec.get("writable_page_limit")
        if "writable_page_limit" in spec:
            if (spec["definition"] not in ("pause-search", NATIVE_CHECKPOINT_GOAL)
                    or type(page_limit) is not int or not 1 <= page_limit < 1 << 64):
                raise ValueError("writable_page_limit requires a checkpoint search and a positive 64-bit integer")
            if not supports_checkpoint_page_limit(release or {}, https=spec["definition"] == NATIVE_CHECKPOINT_GOAL):
                raise ValueError("the pinned release lacks checkpoint writable-page limits")
        classification = spec.get("classification")
        if "classification" in spec:
            if classification == "secret":
                if spec["definition"] not in ("private-search", WASI_COMMAND_GOAL):
                    raise ValueError("Secret classification requires a volatile local search or WASI command")
                if not supports_secret_goals(release or {}):
                    raise ValueError("the pinned release does not support Secret goals")
            elif classification == "internal":
                if spec["definition"] not in ("private-search", "pause-search", WASI_COMMAND_GOAL):
                    raise ValueError("Internal classification requires a protected local search or WASI command")
                if not supports_internal_goals(release or {}):
                    raise ValueError("the pinned release does not support Internal goals")
            elif (classification != "confidential"
                  or spec["definition"] not in ("private-search", "pause-search", WASI_COMMAND_GOAL)):
                raise ValueError("Confidential classification requires a protected local search or WASI command")
            elif not supports_confidential_goals(release or {}):
                raise ValueError("the pinned release does not support Confidential goals")
        self.offline_policy_supported = (release or {}).get("offline_goal_policy") == 1
        hex_supported = (release or {}).get("hex_file_grants") is True
        separate_publication = spec["definition"] in ("replace-input", "delete-input")
        apply_model_action = ((separate_publication or spec["definition"] in (NATIVE_INSPECT_GOAL, "rename-input"))
                              and "apply_model_action" in spec)
        if apply_model_action and (spec["apply_model_action"] != "search" or not self.offline_policy_supported):
            raise ValueError("applying a saved search decision requires an explicit search action and offline goal support")
        self.checkpoint_search_source = None
        self.output_path = self.output_sha256 = None
        self.expected_base_revision = None
        self.expected_tree_files = self.output_data = None
        self.wasi_reply = None
        self.protected_wasi_exit = None
        self.retain_protected_wasi_reply = False
        self.wasi_import_digest = None
        self.require_gem_loopback = False
        self.sd_scratch = None
        self.sd_tree = None
        self.sd_tree_audit = False
        self.publication_attempt = None
        self.publication_status_requested = False
        file_updates = None
        if spec["definition"] == "publish-note":
            self.steps, self.output_path, self.output_data = publication(spec, existing_tree=tree is not None,
                                                                        hex_supported=hex_supported)
            self.output_sha256 = sha256(self.output_data).hexdigest()
        elif spec["definition"] == "rename-input":
            rename_spec = spec
            search_bytes = None
            if apply_model_action:
                if (not tree or not provenance or input_data is None or provenance.get("tree_sha256") != tree["sha256"]
                        or sha256(input_data).hexdigest() != provenance["sha256"]):
                    raise ValueError("a reviewed model rename requires a selected file from an approved snapshot")
                search_bytes = len(input_data)
                rename_spec = {key: value for key, value in spec.items() if key != "apply_model_action"}
                search = {"apply_model_action": "search", "search_read_bytes": search_bytes,
                          "search_tree_sha256": tree["sha256"]}
            self.steps, self.output_path, self.output_sha256 = rename_input(rename_spec, provenance, search_bytes=search_bytes)
            if apply_model_action:
                checked_tree = inspect_tree({"schema": 1, "definition": "inspect-tree"}, tree, writable=True)[1:]
                self.checkpoint_search_steps = (*checked_tree, *self.steps[1:])
        elif separate_publication:
            publication_spec = spec
            if apply_model_action:
                publication_spec = {key: value for key, value in spec.items() if key != "apply_model_action"}
            if spec["definition"] == "replace-input":
                self.steps, self.output_path, self.output_data = replace_input(
                    publication_spec, provenance, offline=apply_model_action, hex_supported=hex_supported,
                )
                self.output_sha256 = sha256(self.output_data).hexdigest()
            else:
                self.steps = delete_input(publication_spec, provenance, offline=apply_model_action)
            if apply_model_action:
                search_spec = {"schema": 1, "definition": NATIVE_INSPECT_GOAL, "apply_model_action": "search",
                               "source": spec["source"], "input_sha256": spec["input_sha256"]}
                checked, self.checkpoint_search_reply, search = recovered_model_search(
                    search_spec, provenance, tree, input_data, before_publication=True,
                )
                self.checkpoint_search_steps = checked + (self.steps[1:] if self.checkpoint_search_reply else ())
        elif spec["definition"] == "inspect-tree":
            from_sd = sd_tree is not None
            if from_sd:
                tree = sd_tree | {"format": "extended-tree"}
            self.steps = inspect_tree(spec, tree, from_sd=from_sd)
        elif spec["definition"] == UPDATE_TREE_GOAL:
            self.steps, self.expected_tree_files, file_updates = update_tree_steps(spec, approved_base, release or {})
        elif spec["definition"] == MEASURE_INPUT_GOAL:
            self.steps, measurement = measure_input_steps(spec, provenance, tree, release, bundle, input_data,
                                                          from_sd=sd_tree is not None)
        elif spec["definition"] == "local-rank":
            self.steps = rank_steps(spec, release)
        elif spec["definition"] == WASI_COMMAND_GOAL:
            self.steps, measurement = wasi_command_steps(spec, release, sd_input)
        elif spec["definition"] in NATIVE_GOALS:
            self.steps, network_expectation = native_steps(spec, release, page_limit=page_limit)
            if spec["definition"] == NATIVE_ORGANIZER_GOAL:
                self.output_path = network_expectation["publication_path"]
                self.output_data = spec.get("text", ORGANIZER_SOURCE).encode("ascii") + b"\r\n"
                self.output_sha256 = sha256(self.output_data).hexdigest()
        elif spec["definition"] == "reflex-revoke":
            self.steps = reflex_steps(spec)
        elif apply_model_action:
            self.checkpoint_search_steps, self.checkpoint_search_reply, search = recovered_model_search(
                spec, provenance, tree, input_data,
            )
            self.steps = SEARCHES[NATIVE_INSPECT_GOAL]
        elif spec.keys() - {"classification", "writable_page_limit"} == {"schema", "definition"}:
            self.steps = SEARCHES[spec["definition"]]
            if page_limit is not None:
                boot, (create, expected), *steps = self.steps
                self.steps = (boot, (f"{create} --writable-pages {page_limit}", expected),
                              *steps, checkpoint_page_limit_step(page_limit))
        else:
            raise ValueError("unexpected fields for a search goal")
        self.index = 0
        self.buffer = bytearray()
        if source is None:
            source = json.dumps(spec, sort_keys=True, separators=(",", ":")).encode("ascii")
        self.receipt = {"definition": spec["definition"], "spec_sha256": sha256(source).hexdigest(),
                        "state": "running", "steps_completed": 0}
        if "classification" in spec:
            self.receipt["classification"] = spec["classification"]
        if page_limit is not None:
            self.receipt["writable_page_limit"] = page_limit
        if apply_model_action:
            self.receipt.update(search)

        if spec["definition"] in NATIVE_GOALS:
            operation = NATIVE_GOALS[spec["definition"]]
            if spec.get("operation") == MODEL_PLAN:
                operation = MODEL_PLAN
            self.receipt.update(peer=spec["peer"], operation=operation,
                                timeout_ms=spec.get("timeout_ms", 5000),
                                tx_limit=spec.get("tx_bytes", NATIVE_MAX_TRAFFIC),
                                rx_limit=spec.get("rx_bytes", NATIVE_MAX_TRAFFIC), **network_expectation)

        change = file_update(spec["definition"], provenance, self.output_path, self.output_sha256)
        if change:
            self.receipt["file_update"] = change
        if file_updates is not None:
            self.receipt["file_updates"] = file_updates

        if spec["definition"] in ("inspect-tree", MEASURE_INPUT_GOAL):
            self.receipt["tree_sha256"] = tree["sha256"]
        if spec["definition"] in (MEASURE_INPUT_GOAL, WASI_COMMAND_GOAL):
            self.receipt.update(measurement)

        if spec["definition"] == "reflex-revoke":
            self.receipt["threshold"] = spec.get("threshold", 4)
            self.receipt["preview"] = spec.get("preview", False)

        if spec["definition"] == "local-rank":
            self.receipt["private"] = spec.get("private", False)
            self.receipt["module_bytes"] = release["local_rank"]["bytes"]
            if not self.receipt["private"]:
                self.receipt["counts"] = [spec["greetings"], spec["farewells"]]
                self.receipt["module_sha256"] = release["local_rank"]["sha256"]
            self.receipt["fuel_limit"] = spec.get("fuel", 32)

    @property
    def inspects_native_checkpoint(self):
        return self.receipt["definition"] == NATIVE_INSPECT_GOAL or self.receipt.get("apply_model_action") == "search"

    def take_protected_wasi_reply(self, record):
        goal = completed_standalone_goal(record, WASI_COMMAND_GOAL)
        reply, self.wasi_reply = self.wasi_reply, None
        classification = goal.get("classification")
        if (classification not in ("confidential", "internal") or goal.get("egress_policy") != classification
                or goal.get("input_classification") != classification
                or reply is None or len(reply) != goal.get("reply_bytes")
                or sha256(reply).hexdigest() != goal.get("result_sha256")):
            raise ValueError("the machine did not confirm the protected WASI result")
        return reply

    def expect_native_inspection(self, receipt, *, require_failure_status=False):
        status = receipt.get("terminal_status")
        operation = receipt.get("checkpoint_operation", "mcp-call")
        model_ceiling = receipt.get("model_token_ceiling")
        if self.receipt.get("apply_model_action") == "search":
            if receipt["phase"] != "native-completed" or operation != MODEL_PLAN or receipt.get("model_action") != "search":
                raise ValueError("the offline local search requires a completed model search decision")
            self.checkpoint_search_source = receipt
            self.receipt["expected_model_action"] = "search"
        if receipt["phase"] == "native-pending":
            service = b"model" if operation == MODEL_PLAN else b"MCP"
            self.steps = (
                (None, re.escape(b"agent native " + service + b" checkpoint recovered (pending)")),
                native_checkpoint_status_step(None, operation, pending=True, model_ceiling=model_ceiling),
                ("agent resume", b"native " + service + b" checkpoint outcome unknown"),
                ("recv --checkpoint hello", b"no completed checkpoint reply"),
            )
            self.receipt["checkpoint_phase"] = "native-pending"
            return
        if status is None and operation == "mcp-call":
            return
        if status is not None and status not in NATIVE_FAILURE_REPLIES:
            raise ValueError("unknown retained native checkpoint outcome")
        self.steps = native_inspection_steps(
            status, require_failure_status=require_failure_status, operation=operation,
            usage=status == "checkpoint-reply-limit" and "model_prompt_tokens" in receipt,
            model_ceiling=model_ceiling,
        )
        if self.checkpoint_search_source is not None:
            self.steps += self.checkpoint_search_steps
        if status is not None:
            self.receipt["expected_failure"] = status

    def use_standalone(self):
        if self.receipt["definition"] in SERVICE_MODES:
            raise ValueError("the selected goal requires a service transport")
        if self.steps[0][1] == b"host bridge ready":
            self.steps = ((None, b"Clavenar kernel booted"), *self.steps[1:])
        if (self.offline_policy_supported or "classification" in self.receipt) and self.receipt["definition"] not in NATIVE_GOALS:
            self.enforce_local_egress()

    def expect_classified_checkpoint(self, release, classification, journal_tag):
        support = {"confidential": supports_confidential_goals, "internal": supports_internal_goals}
        if not support[classification](release or {}):
            raise ValueError(f"the pinned release cannot recover a {classification.capitalize()} checkpoint")
        if journal_tag == INTERNAL_PAUSED and tuple(map(int, release["version"].split("."))) < (0, 11, 239):
            raise ValueError("the pinned release cannot read the Internal local checkpoint tag")
        self.receipt["classification"] = classification
        definition = self.receipt["definition"]
        boot, *steps = RECOVERY_GOALS[definition]
        if definition == "inspect-search":
            status = f"checkpoint=paused egress={classification} journal_writes=unavailable".encode("ascii")
            self.steps = (boot, ("agent status", status), steps[-1])
        else:
            status = f"checkpoint=paused egress={classification} journal_writes=available".encode("ascii")
            self.steps = (boot, ("agent status", status), *steps)
            self.enforce_local_egress()

    def expect_checkpoint_page_limit(self, release, limit, *, https=False):
        if not supports_checkpoint_page_limit(release or {}, https=https):
            kind = "native HTTPS" if https else "local"
            raise ValueError(f"the pinned release lacks {kind} checkpoint writable-page limits")
        self.receipt["writable_page_limit"] = limit
        if self.receipt["definition"] == "resume-search":
            self.steps = (*self.steps[:-1], checkpoint_page_limit_step(limit), self.steps[-1])

    def enforce_local_egress(self):
        steps = []
        for command, result in self.steps:
            if command == "agent resume" and self.receipt["definition"] == "resume-search":
                policy = self.receipt.get("classification", "guest-only")
            elif command is not None and command.startswith("goal create "):
                policy = "guest-only" if " --egress guest-only" in command else "offline"
                if classification := self.receipt.get("classification"):
                    if policy == "guest-only":
                        command = command.replace(" --egress guest-only", f" --classification {classification}", 1)
                    else:
                        command = command.replace("goal create ", f"goal create --classification {classification} ", 1)
                    policy = classification
                elif policy == "offline":
                    command = command.replace("goal create ", "goal create --egress offline ", 1)
            else:
                steps.append((command, result))
                continue
            if len(command) > 511:
                raise ValueError("the offline goal exceeds the shell command limit")
            confirmed = rb"(?m)^egress=(?P<egress_policy>" + policy.encode("ascii") + rb")\r?$"
            steps.extend(((command, result), ("goal status", confirmed)))
        self.steps = tuple(steps)

    def advance(self, worker, timeout):
        if self.receipt["state"] != "running":
            return
        if self.publication_attempt is not None and not self.publication_status_requested:
            worker.stdin.write(b"goal status --durable\n")
            worker.stdin.flush()
            self.publication_status_requested = True
            return
        if not select([worker.stdout], [], [], timeout)[0]:
            return
        data = os.read(worker.stdout.fileno(), 4096)
        self.buffer.extend(data)
        if not data or len(self.buffer) > 32768:
            raise ValueError("incomplete goal response")
        if PROMPT not in self.buffer:
            return
        response, _, remainder = self.buffer.partition(PROMPT)
        if self.publication_attempt is not None:
            if cause := publication_failure_cause(response, self.publication_attempt):
                self.publication_attempt["cause"] = cause
            raise ValueError("the guest reported an unconfirmed durable publication")
        command, pattern = self.steps[self.index]
        if command == COMMIT_REVIEWED_BATCH and (attempted := unconfirmed_publication(response)) is not None:
            self.publication_attempt = attempted | {"batch_sha256": self.receipt["batch_sha256"]}
            self.receipt["failure"] = "publication-storage-unconfirmed"
            # Give the supervisor a chance to persist the attempt before querying status.
            self.buffer = remainder
            return
        match = re.search(pattern, response)
        if match is None:
            worker = self.receipt.get("agent_program", "hello")
            if (command == "wait external" and "inspection_child_id" in self.receipt
                    and "child_id" not in self.receipt
                    and b"external exited 0x0000000000000001" in response.splitlines()):
                self.receipt["failure"] = "wasi-import-approval-unchecked"
            if (self.receipt["definition"] in NATIVE_GOALS and command == f"wait {worker}"
                    and f"{worker} cancelled reason=deadline".encode("ascii") in response.splitlines()):
                self.receipt["failure"] = "goal-deadline"
            if (pattern == LAUNCHED and "model_token_ceiling" in self.receipt
                    and b"model token budget exhausted" in response.splitlines()):
                self.receipt["failure"] = MODEL_TOKEN_BUDGET_EXHAUSTED
            if (self.inspects_native_checkpoint
                    and any(line in response.splitlines() for line in (
                        b"agent native MCP checkpoint peer policy mismatch",
                        b"agent native model checkpoint peer policy mismatch",
                    ))):
                self.receipt["failure"] = "peer-policy-mismatch"
            if (command == "goal diff --digest" and self.checkpoint_search_source is not None
                    and b"no staged changes" in response.splitlines()):
                self.receipt["failure"] = "local-search-no-match"
            raise ValueError("guest did not confirm the requested goal step")
        # Devices may finish the accepted save on either side of the prompt.
        if (self.receipt["definition"] == "pause-search" and pattern == LAUNCHED
                and b"agent checkpoint saved (paused)\r\n" not in self.buffer):
            return
        if (self.index == 0 and self.receipt["definition"] in NATIVE_GOALS
                and b"netd ready\r\n" not in self.buffer):
            return
        worker_pin = self.receipt.get("expected_worker_sha256")
        if self.index == 0 and worker_pin:
            measurement = f"User ELF measured program={self.receipt['agent_program']} sha256={worker_pin}".encode("ascii")
            if measurement not in response.splitlines():
                raise ValueError("the guest worker ELF differs from its measured release")
            self.receipt["worker_sha256"] = worker_pin
        if self.index == 0 and self.receipt.get("input_source") == "unleashed-sd":
            expected = self.receipt["input_sha256"].encode("ascii")
            measured = re.findall(rb"(?m)^spi sd input sha256=([0-9a-f]{64})\r?$", response)
            if measured != [expected]:
                raise ValueError("the guest did not confirm the admitted SD boot input")
            self.receipt["boot_input_sha256"] = expected.decode("ascii")
        if self.index == 0 and self.require_gem_loopback:
            try:
                self.receipt["gem_loopback"] = unleashed_gem_loopback(response)
            except ValueError:
                self.receipt["failure"] = "gem-loopback-unconfirmed"
                raise
        if self.index == 0 and self.sd_scratch is not None:
            markers = [line for line in response.splitlines() if line.startswith(b"spi sd scratch ")]
            if markers != [b"spi sd scratch marker written and verified"]:
                self.receipt["failure"] = "sd-scratch-unconfirmed"
                raise ValueError("the guest did not confirm the admitted Unleashed SD scratch write")
            try:
                digest = confirm_scratch_write(self.sd_scratch.path, self.sd_scratch.digest)
            except (OSError, ValueError):
                self.receipt["failure"] = "sd-scratch-media-mismatch"
                raise
            self.receipt["sd_scratch"] = {"state": "write-confirmed", "medium": "private-copy", "sha256": digest}
        if self.index == 0 and self.sd_tree is not None:
            try:
                self.receipt["sd_tree"] = confirm_unleashed_tree(response, self.sd_tree, self.sd_tree_audit)
            except ValueError:
                self.receipt["failure"] = "sd-tree-unconfirmed"
                raise
        if self.receipt["definition"] == NATIVE_CHECKPOINT_GOAL and pattern == LAUNCHED:
            service = b"model" if self.receipt.get("checkpoint_operation") == MODEL_PLAN else b"MCP"
            if b"agent native %s checkpoint saved (pending)" % service not in response.splitlines():
                raise ValueError("the managed native goal was dispatched without a confirmed checkpoint")
        groups = match.groupdict()
        checkpoint_reply = groups.pop("checkpoint_reply", None)
        checkpoint_line_end = groups.pop("checkpoint_line_end", None)
        fields = {key: value.decode("ascii") for key, value in groups.items() if value is not None}
        if "inspection_digest" in fields:
            self.wasi_import_digest = fields.pop("inspection_digest")
        protected = "classification" in self.receipt
        if "inspected_goal" in fields:
            digest = self.wasi_import_digest
            if protected and digest is not None:
                fields["inspection_reply_sha256"] = sha256(bytes.fromhex(digest)).hexdigest()
            confirm_wasi_import_audit(
                fields, self.receipt["inspection_goal_id"], self.receipt["inspection_child_id"], digest
            )
            del fields["inspected_goal"], fields["inspected_child"]
            fields["inspected_imports_sha256"] = digest
            if digest != self.receipt["expected_imports_sha256"]:
                self.receipt.update(fields, failure="wasi-import-approval-mismatch")
                raise ValueError("the WASI inspection found different imports before execution")
        if "import_status" in fields:
            if (fields.pop("import_child") != self.receipt["child_id"]
                    or fields.pop("import_digest") != self.receipt["expected_imports_sha256"]):
                raise ValueError("the WASI import audit differs from the admitted approval")
            status = fields.pop("import_status")
            if status != "matched":
                self.receipt["failure"] = f"wasi-import-approval-{status}"
                raise ValueError(f"the guest reported an import approval {status}")
        if "checkpoint_failure" in fields and fields["checkpoint_failure"] != self.receipt["expected_failure"]:
            raise ValueError("the guest reports a different saved native failure")
        if "model_prompt_tokens" in fields:
            prompt = int(fields["model_prompt_tokens"])
            generated = int(fields["model_generated_tokens"])
            model_search = self.receipt["definition"] == NATIVE_SEARCH and self.receipt.get("operation") == MODEL_PLAN
            action = fields.get("model_action")
            if model_search:
                action = action or self.receipt["expected_model_action"]
                if (prompt != self.receipt.get("model_prompt_tokens", prompt)
                        or generated != self.receipt.get("model_generated_tokens", generated)):
                    raise ValueError("the reported model decision and settled token usage differ")
            if action is not None:
                if action != self.receipt.get("expected_model_action", action):
                    raise ValueError("the native model decision differs from the approved action")
                fields.update(native_model_plan_receipt(action, prompt, generated))
                if model_search:
                    fields["model_plan_sha256"] = fields["reply_sha256"]
            else:
                fields.update(native_model_usage(prompt, generated))
        if "model_tokens_spent" in fields:
            spent = int(fields["model_tokens_spent"])
            usage = fields if "model_prompt_tokens" in fields else self.receipt
            if (fields.pop("model_budget_goal") != self.receipt["goal_id"]
                    or spent != usage["model_prompt_tokens"] + usage["model_generated_tokens"]
                    or spent > self.receipt["model_token_ceiling"]):
                raise ValueError("the closed goal model token balance differs from the measured usage or ceiling")
            fields["model_tokens_spent"] = spent
        if "checkpoint_policy" in fields and self.receipt["definition"] == NATIVE_CHECKPOINT_GOAL:
            if (fields["checkpoint_generation"] != "0x0000000000000002"
                    or fields["checkpoint_peer"] != self.receipt["peer"]
                    or fields["checkpoint_policy"] == self.receipt["peer_policy_sha256"]
                    or int(fields["checkpoint_tx"]) != self.receipt["network_tx"]
                    or int(fields["checkpoint_rx"]) != self.receipt["network_rx"]):
                raise ValueError("the saved native model policy or traffic differs from the live goal")
            fields["peer_policy_sha256"] = fields["checkpoint_policy"]
        if "reviewer_id" in fields and (fields.pop("review_goal") != self.receipt["goal_id"]
                                        or fields["reviewer_id"] == self.receipt["child_id"]):
            raise ValueError("guest review did not come from a separate launch in this goal")
        if "suspended_organizer" in fields and fields.pop("suspended_organizer") != self.receipt["child_id"]:
            raise ValueError("the admitted organizer launch was not suspended")
        expected_definition = self.receipt.get("expected_definition_sha256")
        if ("definition_sha256" in fields and expected_definition
                and fields["definition_sha256"] != expected_definition):
            raise ValueError("the guest organizer definition differs from its measured release")
        if "search_caller" in fields:
            caller = self.receipt.get("search_child_id", self.receipt.get("child_id"))
            if fields.pop("search_caller") != caller or fields["search_helper"] == caller:
                raise ValueError("local search did not come from the scoped helper of this launch")
        if "observed_goal" in fields and (fields.pop("observed_goal") != self.receipt["goal_id"]
                                          or fields.pop("observed_reviewer") != self.receipt["reviewer_id"]
                                          or self.receipt["monitor_id"] in
                                          (self.receipt["child_id"], self.receipt["reviewer_id"])):
            raise ValueError("the monitor did not observe the independently reviewed publication")
        if "published_goal" in fields:
            revision = self.receipt["base_revision"]
            if (fields.pop("published_goal") != self.receipt["goal_id"]
                    or fields.pop("published_reviewer") != self.receipt["reviewer_id"]
                    or fields.pop("published_child") != self.receipt["child_id"]
                    or fields.pop("published_batch") != self.receipt["batch_sha256"]
                    or int(fields.pop("published_base")) != revision
                    or int(fields["publication_revision"]) != revision + 1):
                raise ValueError("the publication audit differs from the native organizer review")
            fields["publication_revision"] = revision + 1
        if "reflex_goal" in fields and (fields.pop("reflex_goal") != self.receipt["goal_id"]
                                         or int(fields["suppressed"]) != self.receipt["threshold"] - 1):
            raise ValueError("the reflex alert differs from the admitted goal or threshold")
        if "network_goal" in fields and (fields.pop("network_goal") != self.receipt["goal_id"]
                                          or fields.pop("network_child") != self.receipt["child_id"]
                                          or not 0 < int(fields["network_tx"]) <= self.receipt["tx_limit"]
                                          or not 0 < int(fields["network_rx"]) <= self.receipt["rx_limit"]):
            raise ValueError("native HTTPS audit differs from the admitted launch or traffic budget")
        if "network_reply_sha256" in fields:
            expected = self.receipt.get("model_plan_sha256") or self.receipt.get(
                "expected_reply_sha256", self.receipt.get("reply_sha256")
            )
            length = self.receipt.get("model_plan_bytes", self.receipt["reply_bytes"])
            if fields["network_reply_sha256"] != expected or int(fields["network_reply_bytes"]) != length:
                self.receipt["failure"] = "native-reply-mismatch"
                raise ValueError("native HTTPS result metadata differs from the admitted reply")
        for name in ("base_revision", "cpu_ns", "read_bytes", "reply_bytes", "suppressed", "wakeups",
                     "samples", "network_tx", "network_rx", "network_elapsed", "peer_timeout",
                     "network_reply_bytes", "deadline_ns", "worker_exit_status", "checkpoint_model_token_ceiling"):
            if name in fields:
                fields[name] = int(fields[name])
        if ("base_revision" in fields and self.expected_base_revision is not None
                and fields["base_revision"] != self.expected_base_revision):
            raise ValueError("the guest reviewed a different base revision")
        if "read_bytes" in fields:
            expected_reads = self.receipt["module_bytes"] + self.receipt.get("input_bytes", 0)
            if fields["read_bytes"] != expected_reads:
                raise ValueError("Wasm read count differs from the admitted module and input sizes")
        if protected and "worker_exit_status" in fields:
            self.protected_wasi_exit = fields.pop("worker_exit_status")
        if "wasi_status" in fields:
            status = int(fields.pop("wasi_status"))
            worker_exit = self.protected_wasi_exit if protected else self.receipt.get("worker_exit_status")
            if status >= 2**32 or int(status != 0) != worker_exit:
                raise ValueError("WASI status differs from the worker exit")
            self.wasi_reply = wasi_console_reply(status, fields.pop("wasi_stdout", "").encode("ascii"))
        if "wasm_child" in fields:
            if protected:
                if self.wasi_reply is None:
                    raise ValueError("the trusted shell did not collect the protected WASI reply")
                fields["imports_sha256"] = self.receipt["inspected_imports_sha256"]
                fields["reply_bytes"] = len(self.wasi_reply)
            if fields.get("imports_sha256") != self.receipt.get("expected_imports_sha256"):
                self.receipt["failure"] = "wasi-import-approval-mismatch"
                raise ValueError("the WASI import audit differs from the admitted approval")
            pin = self.receipt.get("expected_result_sha256")
            if self.wasi_reply is not None:
                if fields["reply_bytes"] != len(self.wasi_reply) or len(self.wasi_reply) > self.receipt["reply_limit"]:
                    raise ValueError("WASI result differs from the reply allowance or byte count")
                verified_pin = sha256(self.wasi_reply).hexdigest()
                if pin is not None and pin != verified_pin:
                    self.receipt["failure"] = "wasi-result-mismatch"
                    raise ValueError("the WASI reply differs from its approved digest")
                pin = verified_pin
                if protected:
                    fields["result_sha256"] = verified_pin
                    if not self.retain_protected_wasi_reply:
                        self.wasi_reply = None
                else:
                    fields["wasi_status"] = int.from_bytes(self.wasi_reply[:4], "little")
                    fields["stdout_hex"] = self.wasi_reply[4:].hex()
            if fields.pop("wasm_child") != self.receipt["child_id"] or fields.get("result_sha256") != pin:
                raise ValueError("Wasm result audit differs from the measured input or launched worker")
        if "measured_value" in fields:
            measured = int(fields.pop("measured_value"))
            if measured != self.receipt["expected_value"]:
                raise ValueError("the portable result differs from the selected input measurement")
            fields[f"measured_{self.receipt['metric']}"] = measured
        if "score" in fields:
            score = int(fields["score"])
            if not -(2**31) <= score < 2**31 or sha256(score.to_bytes(4, "little", signed=True)).hexdigest() != self.receipt["result_sha256"]:
                raise ValueError("local inference reply differs from its guest audit")
            fields["score"] = score
        if checkpoint_reply is not None:
            reply = checkpoint_reply + (b"\n" if checkpoint_line_end == b"\n" else b"")
            resource = self.receipt.get("checkpoint_operation") == "mcp-read"
            if len(reply) != int(fields.pop("checkpoint_reply_bytes")) or not valid_native_checkpoint_text(reply, resource):
                raise ValueError("recovered native reply length differs from its guest report")
            fields["reply_sha256"] = sha256(reply).hexdigest()
        if self.checkpoint_search_source is not None:
            if command == "recv --checkpoint hello":
                confirm_native_checkpoint_inspection(self.receipt | fields, self.checkpoint_search_source)
            elif command == "recv hello":
                fields["search_reply_sha256"] = sha256(self.checkpoint_search_reply).hexdigest()
                fields["search_reply_bytes"] = len(self.checkpoint_search_reply)
            if "search_reply_spent" in fields:
                available, spent = (int(fields[name]) for name in ("search_reply_available", "search_reply_spent"))
                if (available + spent != self.receipt["search_reply_limit"]
                        or spent < self.receipt["search_reply_bytes"]):
                    raise ValueError("the offline search reply budget differs from its grant and collected result")
                fields.update(search_reply_available=available, search_reply_spent=spent)
        self.receipt.update(fields)
        self.index += 1
        self.receipt["steps_completed"] = self.index
        self.buffer = remainder
        if self.index == len(self.steps):
            if (self.receipt["definition"] in ("replace-input", "delete-input") and self.checkpoint_search_source is not None
                    and not self.checkpoint_search_reply):
                self.receipt["failure"] = "local-search-no-match"
                raise ValueError("the saved search returned no match for the reviewed file update")
            if "expected_reply_sha256" in self.receipt:
                self.receipt["reply_sha256"] = self.receipt["expected_reply_sha256"]
            if "expected_failure" in self.receipt:
                self.receipt["terminal_status"] = self.receipt["expected_failure"]
            self.receipt["state"] = "completed"
        else:
            command = self.steps[self.index][0].format_map(self.receipt)
            worker.stdin.write(command.encode("ascii") + b"\n")
            worker.stdin.flush()
