"""Verify a packaged native ELF and launch independently built programs in QEMU."""

import argparse
from contextlib import closing, nullcontext
from hashlib import sha256
import json
from pathlib import Path
import os
import re
import sqlite3
from struct import pack
from subprocess import run
import sys
from tempfile import TemporaryDirectory
import tomllib

from test_qemu_guest_only import (
    ARCH, HELLO_TEXT, HOST_SEARCH_TEXT, ROOT, TARGET, QemuShell, bridge, build_cargo_example,
    build_external_probe, host_bridge,
    mcp_search_fixture, ollama_plan_fixture, shell_instruction_clock, shell_program_archive,
)
from boot_bundle import PUBLICATION_PROGRAMS, boot_bundle, read_build_metadata, verify_release_files
from qemu_artifacts import newc_archive


def verify_managed_goal(bundle, directory, manifest, *, local_rank):
    host = ROOT / "platforms/qemu-riscv64-virt/host_bridge.py"
    record = directory / "managed-machine"
    pins = ["--bundle", bundle, "--bundle-sha256", manifest]
    launch = [sys.executable, host, *pins,
              "--lease-ms", "15000", "--machine-dir", record, "--run-goal", "publish-note"]
    if ARCH == "amd64":
        launch.extend(["--accel", os.getenv("CLV_AMD64_ACCEL", "tcg")])
    run(launch, check=True, timeout=20)
    machine = json.loads((record / "machine.json").read_bytes())
    digest = sha256(b"approved").hexdigest()
    assert machine["state"] == "finished" and machine["artifact"]["state"] == "pending", machine
    assert machine["architecture"] == ARCH and machine["release"]["manifest_sha256"] == manifest, machine
    assert machine["artifact"]["sha256"] == digest and not (record / "runtime").exists(), machine
    decision = [sys.executable, host, "--approve-artifact", record, "--artifact-sha256"]
    assert run([*decision, "0" * 64], capture_output=True).returncode != 0
    run([*decision, digest], check=True, capture_output=True)
    output = directory / "export.txt"
    run([sys.executable, host, "--export-artifact", record, "--artifact-sha256", digest,
         "--output", output], check=True, capture_output=True)
    assert output.read_bytes() == b"approved"
    consumer = directory / "managed-consumer"
    second = [sys.executable, host, *pins, "--machine-dir", consumer, "--lease-ms", "15000",
              "--input-from-machine", record, "--input-sha256", digest, "--run-goal", "rename-input"]
    if ARCH == "amd64":
        second.extend(["--accel", os.getenv("CLV_AMD64_ACCEL", "tcg")])
    run(second, check=True, timeout=20)
    child = json.loads((consumer / "machine.json").read_bytes())
    assert child["state"] == "finished" and child["machine_id"] != machine["machine_id"], child
    assert child["input_artifact"]["machine_id"] == machine["machine_id"], child
    assert child["input_artifact"]["source_batch_sha256"] == machine["storage"]["batch_sha256"], child
    assert child["goal"]["batch_sha256"] == child["storage"]["batch_sha256"], child
    assert child["storage"]["generation"] == 2 and child["artifact"]["state"] == "pending", child
    assert child["artifact"]["guest_path"] == "/work/final.txt" and child["artifact"]["sha256"] == digest
    assert (consumer / "candidate.bin").read_bytes() == output.read_bytes()
    assert not (consumer / "approved.bin").exists() and (record / "approved.bin").is_file()
    cancelled = run([sys.executable, host, "--cancel-machine", consumer], check=True, capture_output=True)
    assert json.loads(cancelled.stdout)["artifact"]["state"] == "revoked"
    assert not (consumer / "candidate.bin").exists() and (record / "approved.bin").read_bytes() == b"approved"
    if local_rank:
        local = directory / "managed-local-rank"
        result = [sys.executable, host, *pins, "--machine-dir", local, "--lease-ms", "15000",
                  "--run-goal", "local-rank", "--standalone"]
        if ARCH == "amd64":
            result.extend(["--accel", os.getenv("CLV_AMD64_ACCEL", "tcg")])
        run(result, check=True, timeout=20)
        ranked = json.loads((local / "machine.json").read_bytes())
        goal = ranked["goal"]
        assert ranked["state"] == "finished" and ranked["broker_session"] is None
        assert ranked["transport"] == "standalone" and ranked["readiness"] == "guest-shell"
        assert not (local / "broker.sqlite3").exists()
        assert goal["score"] == 9 and goal["result_sha256"] == sha256(pack("<i", 9)).hexdigest()
        assert goal["reply_bytes"] == 4 and goal["cpu_ns"] > 0
    if machine["release"].get("reflex_recipe") == 1:
        verify_managed_reflex(pins, directory, host)
    verify_revoked_machine(pins, directory, host)
    print("Verified a pinned disposable machine, owner review, artifact export and teardown.")


def verify_managed_reflex(pins, directory, host):
    for preview in (False, True):
        scenario = "preview" if preview else "revoke"
        machine = directory / f"reflex-{scenario}"
        spec = directory / f"reflex-{scenario}.json"
        data = json.dumps({"schema": 1, "definition": "reflex-revoke", "threshold": 16, "preview": preview})
        spec.write_text(data)
        command = [sys.executable, "-B", host, *pins, "--machine-dir", machine, "--lease-ms", "15000",
                   "--standalone", "--goal-spec", spec]
        if ARCH == "amd64":
            command.extend(["--accel", os.getenv("CLV_AMD64_ACCEL", "tcg")])
        run(command, check=True, timeout=20)
        record = json.loads((machine / "machine.json").read_bytes())
        assert record["state"] == "finished" and record["readiness"] == "guest-shell", record
        assert record["transport"] == "standalone" and record["broker_session"] is None, record
        goal = record["goal"]
        assert goal["spec_sha256"] == sha256(data.encode("ascii")).hexdigest(), goal
        assert (goal["threshold"], goal["preview"], goal["suppressed"]) == (16, preview, 15), goal
        assert (goal["wakeups"], goal["samples"]) == (1, 1) and goal["state"] == "completed", goal
        assert not (machine / "broker.sqlite3").exists() and not (machine / "runtime").exists()


def verify_revoked_machine(pins, directory, host):
    record = directory / "revoked-machine"
    options = [*pins, "--machine-dir", record, "--lease-ms", "15000", "--mode", "probe-only",
               "--scratch-tree", "--artifact-path", "/work/note.txt"]
    with closing(QemuShell(broker_args=options)) as guest:
        guest.read_prompt("packaged lease boot")
        for command, expected in (
            ("goal create --timeout-ms 900", b"goal created"),
            ("agent run --suspended hello", b"child=0x"),
            ("wait hello", b"hello cancelled reason=deadline"),
            ("goal close", b"goal closed"),
            ("mkdir /work", b"mkdir /work"),
            ("goal create --durable --publish-under /work --replacement-bytes 8 --require-rename-review echo",
             b"goal created"),
            ("goal grant-create note.txt withheld", b"creation granted"),
            ("agent run hello --stage-create", b"child=0x"),
            ("wait hello", b"hello exited 0x0000000000000000"),
            ("goal diff --via echo", b"ready to commit"),
        ):
            output = guest.command(command)
            assert expected in output, (command, output)
        result = run([sys.executable, host, "--cancel-machine", record], check=True,
                     capture_output=True, timeout=7)
        assert guest.guest.wait(timeout=3) == 143
    machine = json.loads(result.stdout)
    assert machine["state"] == "cancelled" and machine["storage"]["state"] == "discarded", machine
    assert machine["artifact"]["state"] == "unavailable", machine
    assert not list(record.glob("*.bin")) and not (record / "runtime").exists()
    print("Verified a guest deadline and host revocation after review, before publication.")


def verify(bundle, revision, ollama_model=None, ollama_port=11434, mcp_port=None, *, manifest_sha256=None):
    manifest, sums = verify_release_files(bundle, manifest_sha256)
    metadata = read_build_metadata(bundle, sums.get("build.json"))
    if metadata["target"] != TARGET or (revision and metadata["git_revision"] != revision):
        raise SystemExit("The bundle target or Git revision differs from the requested build.")
    abi_manifest = ROOT / "crates/clv-abi/Cargo.toml"
    with abi_manifest.open("rb") as source:
        abi_version = tomllib.load(source)["package"]["version"]
    if metadata["abi_version"] != abi_version:
        raise SystemExit("The bundle differs from the checkout's native ABI version.")
    portable_fixtures = {
        "wasm_fixture": "lookup.wasm",
        "wasi_stdout_fixture": "stdout.wasm",
        "wasi_stream_fixture": "stream.wasm",
        "wasi_command_fixture": "command.wasm",
        "wasi_stream_input": "stdin.bin",
        "portable_initrd": "portable.cpio",
    }
    if any(metadata.get(key) != name for key, name in portable_fixtures.items()):
        raise SystemExit("The bundle does not identify the portable fixtures and their input.")
    if metadata.get("ramfs_journal_template") != "ramfs-tree.img":
        raise SystemExit("The bundle does not identify the RamFS journal template.")
    publication = boot_bundle(bundle, manifest).identity.get("publication_programs")

    version = metadata["kernel_version"]
    banner = f"Clavenar kernel booted (v{version})".encode()
    suffix = "-tls" if "network_profile" in metadata else ""
    label = "riscv64" if ARCH == "rv64" else ARCH
    kernel = bundle / f"clavenar-{label}-{version}{suffix}.elf"
    with closing(QemuShell(kernel=kernel)) as guest:
        boot = guest.read_prompt("boot").splitlines()
        paging = b"Sv39 paging enabled" if ARCH == "rv64" else b"W^X enabled"
        assert banner in boot and any(paging in line for line in boot), boot
        read = guest.command("cat /hello.txt").splitlines()
        assert HELLO_TEXT in read, read
        denied = guest.command("goal create --require-rename-review external").splitlines()
        assert b"cannot create goal" in denied, denied

    with TemporaryDirectory(prefix="clavenar-boot-bundle-") as directory:
        program = Path(directory) / "external.elf"
        build_external_probe(program, writable=True)
        with closing(QemuShell(kernel=kernel, qemu_args=("-initrd", shell_program_archive(program)))) as guest:
            boot = guest.read_prompt("external ELF boot")
            assert banner in boot.splitlines() and b" program=external" in boot, boot
            for _ in range(2):
                guest.command("run external")
                result = guest.command("wait external").splitlines()
                assert b"external exited 0x000000000000002a" in result, result

        verify_managed_goal(bundle, Path(directory), manifest, local_rank="local_rank_model" in metadata)
        target_dir = Path(directory) / "cargo"
        template = bundle / metadata["ramfs_journal_template"]
        journal = Path(directory) / "ramfs-work.img"
        prepare_packaged_ramfs_tree(kernel, template, journal)
        wasm_worker = build_cargo_example(target_dir, "wasm_const")
        verify_packaged_wasm(kernel, wasm_worker, bundle, metadata, journal)
        grant_example = build_cargo_example(target_dir, "read_grant")
        grant_elf = grant_example.read_bytes()
        archive = Path(directory) / "programs.cpio"
        archive.write_bytes(newc_archive(((b"external.elf", grant_elf),)))
        grant_digest = sha256(grant_elf).hexdigest()
        verify_external_grants(kernel, archive, grant_digest)
        verify_external_checkpoint(kernel, archive, program, grant_digest, Path(directory) / "checkpoint.img")
        verify_external_host_checkpoint(kernel, archive, program, grant_digest, Path(directory))
        stager = (bundle / PUBLICATION_PROGRAMS["stage_rename"] if publication
                  else build_cargo_example(target_dir, "stage_rename"))
        reviewer = (bundle / PUBLICATION_PROGRAMS["review_publication"] if publication
                    else build_cargo_example(target_dir, "review_publication"))
        reviewer_elf, stager_elf = reviewer.read_bytes(), stager.read_bytes()
        reviewer_digest = sha256(reviewer_elf).hexdigest()
        stager_digest = sha256(stager_elf).hexdigest()
        if publication is not None and publication != {stager.name: stager_digest, reviewer.name: reviewer_digest}:
            raise ValueError("the packaged publication programs changed after verification")
        stager_archive = Path(directory) / "stager.cpio"
        stager_archive.write_bytes(newc_archive(((b"external.elf", stager_elf),)))
        verify_external_publication(kernel, stager_archive, Path(directory) / "publication.img")
        archive.write_bytes(newc_archive((
            (b"external.elf", reviewer_elf), (b"external2.elf", stager_elf),
        )))
        verify_external_review(kernel, archive, reviewer_digest, stager_digest)
        model = ollama_plan_fixture(("search", "search")) if ollama_model is None else nullcontext((ollama_port, None))
        mcp = mcp_search_fixture() if mcp_port is None else nullcontext((mcp_port, None))
        with model as (model_port, _), mcp as (tool_port, calls):
            verify_brokered_review(
                kernel, archive, reviewer_digest, stager_digest, Path(directory) / "broker.sqlite3",
                model=ollama_model or "clavenar-fixture", model_port=model_port,
                mcp_port=tool_port, calls=calls,
            )
    print(f"{ARCH} bundle {version} booted and ran independently compiled ELFs and the portable fixtures.")


def prepare_packaged_ramfs_tree(kernel, template, journal):
    blank = template.read_bytes()
    assert blank == b"CLVRNM07".ljust(9 * 512, b"\0"), "The RamFS journal template must be blank."
    journal.write_bytes(blank)
    with closing(QemuShell(journal, kernel=kernel)) as guest:
        boot = guest.read_prompt("RamFS journal template boot")
        assert b"durable rename journal ready" in boot.splitlines(), boot
        guest.command("mkdir /work")
        guest.command("mkdir /work/inbox")
        for operation, staged, committed in (
            ("goal stage-create note.txt approved", b"creation staged", b"creation committed"),
            ("goal stage-delete /work/inbox/note.txt", b"deletion staged", b"deletion committed"),
        ):
            assert b"goal created 0x" in guest.command("goal create --durable --publish-under /work/inbox")
            assert staged in guest.command(operation).splitlines()
            assert b"goal child=0x" in guest.command("goal run hello")
            assert b"hello exited 0x0000000000000000" in guest.command("wait hello").splitlines()
            assert b"ready to commit" in guest.command("goal diff --via echo")
            result = guest.command("goal commit")
            assert committed in result, result
            assert b"goal closed" in guest.command("goal close").splitlines()
    assert template.read_bytes() == blank


def verify_packaged_wasm(kernel, worker, bundle, metadata, journal):
    digest = sha256(worker.read_bytes()).hexdigest()
    assert digest == metadata.get("portable_worker_sha256")
    initrd = bundle / metadata["portable_initrd"]
    assert sha256(initrd.read_bytes()).hexdigest() == metadata.get("portable_initrd_sha256")
    stdin_name = metadata["wasi_stream_input"]
    stdin = (bundle / stdin_name).read_bytes()
    stdin_pin = metadata.get("wasi_stream_input_sha256")
    assert stdin == b"AB\n" and sha256(stdin).hexdigest() == stdin_pin
    timing = shell_instruction_clock(0) if ARCH == "rv64" else ()
    boot_args = ("-initrd", str(initrd), *timing)
    saved_image = journal.read_bytes()
    with closing(QemuShell(journal, read_only=True, kernel=kernel, qemu_args=boot_args)) as guest:
        boot = guest.read_prompt("portable boot with read-only RamFS recovery")
        assert b"User ELF measured program=external sha256=" + digest.encode() in boot, boot
        assert b"durable rename recovered generation=0x0000000000000002" in boot, boot
        assert b"inbox" in guest.command("ls /work").splitlines()
        assert b"cannot open path" in guest.command("cat /work/inbox/note.txt").splitlines()
        assert b"cannot remove directory" in guest.command("rmdir /work/inbox").splitlines()
        assert b"durable_format=full-tree journal_writes=unavailable" in guest.command("goal status --durable")
        listing = guest.command("ls /initrd").splitlines()
        assert stdin_name.encode() in listing, listing
        cases = (
            ("wasm_fixture", "--fuel 16 0", 0, pack("<i", 42), (b"Wasm result 42",)),
            ("wasi_stdout_fixture", "--wasi-stdout --fuel 64 1", 0, pack("<i", 4) + b"Hi\x1b\n",
             (b"Wasm result 4", b'Wasm stdout "Hi\\x1b\\n"')),
            ("wasi_stream_fixture", f"--fuel 96 --wasi-stdin {stdin_name} --stdin-sha256 {stdin_pin} --wasi-stdout",
             0, pack("<i", 0) + stdin, (b"Wasm result 0", b'Wasm stdout "AB\\n"')),
            ("wasi_command_fixture", '--wasi-command --wasi-arg "portable demo" --wasi-stdout --fuel 192',
             1, pack("<I", 134) + b"exit!\n", (b"WASI exit status 134", b'Wasm stdout "exit!\\n"')),
        )
        if "local_rank_model" in metadata:
            cases += tuple(("local_rank_model", f"--fuel 32 {positive} {negative}", 0,
                            pack("<i", score), (f"Wasm result {score}".encode(),))
                           for positive, negative, score in ((4, 1, 9), (0, 3, -9), (2, 2, 0)))
        if "text_words_module" in metadata:
            cases += (("text_words_module", f"--wasi-stdin {stdin_name} --stdin-sha256 {stdin_pin}",
                       0, pack("<i", 1), (b"Wasm result 1",)),)
        stdin_cases = {"wasi_stream_fixture", "text_words_module"}
        for fixture, options, worker_status, payload, expected in cases:
            name = metadata[fixture]
            module = (bundle / name).read_bytes()
            pin = metadata.get(f"{fixture}_sha256")
            assert sha256(module).hexdigest() == pin, f"build.json digest differs for {name}"
            assert name.encode() in listing, listing
            read_bytes = len(module) + (len(stdin) if fixture in stdin_cases else 0)
            reply_bytes = len(payload)
            result_fingerprint = b"result_sha256=" + sha256(payload).hexdigest().encode()
            goal = (
                f"goal create --agent-sha256 {digest} --read-under /initrd "
                f"--read-bytes {read_bytes} --reply-bytes {reply_bytes}"
            )
            samples = []
            for _ in range(2):
                assert b"goal created 0x" in guest.command(goal)
                assert b"file granted" in guest.command("goal grant-file --directory /initrd").splitlines()
                assert b"agent=0x" in guest.command(f"agent run external --wasm-file {name} --module-sha256 {pin} {options}")
                status = f"external exited 0x{worker_status:016x}".encode()
                assert status in guest.command("wait external").splitlines()
                queued = guest.command("goal audit --wasm")
                assert b"queued=yes collected=no completion=exited" in queued, queued
                assert f"expected_sha256={pin}".encode() in queued, queued
                assert f"verified_module_bytes={len(module)}".encode() in queued, queued
                assert result_fingerprint in queued, queued
                if fixture in stdin_cases:
                    assert f"expected_stdin_sha256={stdin_pin}".encode() in queued, queued
                    assert f"verified_stdin_bytes={len(stdin)}".encode() in queued, queued

                output = guest.command("recv external").splitlines()
                assert all(line in output for line in expected), output
                assert f"read_bytes={read_bytes}".encode() in guest.command("goal audit --reads")
                budget = f"available=0 reserved=0 spent={reply_bytes}".encode()
                assert budget in guest.command("goal budget").splitlines()
                cpu = guest.command("goal budget --cpu-ns")
                measured = re.search(rb"(?m)^(cpu_ns=([0-9]+) .+)\r?$", cpu)
                assert measured and int(measured[2]) > 0, cpu
                samples.append(int(measured[2]))
                assert b"goal closed" in guest.command("goal close").splitlines()
                closed_cpu = guest.command("goal budget --last-closed --cpu-ns").splitlines()
                assert measured[1].rstrip(b"\r") in closed_cpu, closed_cpu
                saved = guest.command("goal audit --last-closed --wasm")
                assert b"queued=yes collected=yes completion=exited" in saved, saved
                assert result_fingerprint in saved, saved
            print(f"{ARCH} guest CPU for {name} (ns) {samples}")
        if "text_words_module" in metadata:
            verify_word_fuel_denial(guest, digest, bundle, metadata, len(stdin))
        verify_protected_wasm_reply(guest, digest, bundle, metadata, len(stdin))
    assert journal.read_bytes() == saved_image


def verify_word_fuel_denial(guest, worker, bundle, metadata, stdin_bytes):
    name = metadata["text_words_module"]
    module = metadata["text_words_module_sha256"]
    read_bytes = (bundle / name).stat().st_size + stdin_bytes
    start = (f"goal create --agent-sha256 {worker} --read-under /initrd "
             f"--read-bytes {read_bytes} --reply-bytes 4")
    assert b"goal created" in guest.command(start)
    assert b"file granted" in guest.command("goal grant-file --directory /initrd")
    launch = (
        f"agent run external --wasm-file {name} --module-sha256 {module} --fuel 1 "
        f"--wasi-stdin {metadata['wasi_stream_input']} --stdin-sha256 {metadata['wasi_stream_input_sha256']}"
    )
    assert b"agent=0x" in guest.command(launch)
    assert b"external exited 0x0000000000000001" in guest.command("wait external")
    assert b"Wasm execution limit reached" in guest.command("recv external")
    assert b"available=4 reserved=0 spent=0" in guest.command("goal budget")
    assert b"goal closed" in guest.command("goal close")
    saved = guest.command("goal audit --last-closed --wasm")
    assert b"fuel=1" in saved and b"reply=fuel-exhausted reply_bytes=0" in saved, saved


def verify_protected_wasm_reply(guest, worker_pin, bundle, metadata, stdin_bytes):
    module = metadata["wasi_stream_fixture"]
    module_bytes = (bundle / module).stat().st_size
    reply_bytes = 4 + stdin_bytes
    goal = (
        f"goal create --egress guest-only --agent-sha256 {worker_pin} --read-under /initrd "
        f"--read-bytes {module_bytes + stdin_bytes} --reply-bytes {reply_bytes}"
    )
    assert b"goal created 0x" in guest.command(goal)
    assert b"file granted" in guest.command("goal grant-file --directory /initrd").splitlines()
    launch = (
        f"agent run external --wasm-file {module} --module-sha256 {metadata['wasi_stream_fixture_sha256']} "
        f"--wasi-stdin {metadata['wasi_stream_input']} --stdin-sha256 {metadata['wasi_stream_input_sha256']} "
        "--wasi-stdout --fuel 96"
    )
    assert b"agent=0x" in guest.command(launch)
    notice = b"external exited (detail protected). Use wait --show-protected."
    assert notice in guest.command("wait external").splitlines()
    assert b"external exited 0x0000000000000000" in guest.command("wait --show-protected external").splitlines()
    assert b"goal closed" in guest.command("goal close").splitlines()

    pending = guest.command("recv external").splitlines()
    assert b"protected reply pending. Use recv --show-protected." in pending, pending
    stdout = b'Wasm stdout "AB\\n"'
    assert stdout not in pending and b"Wasm result 0" not in pending, pending
    audit = guest.command("goal audit --last-closed --wasm")
    assert b"queued=yes collected=no completion=exited" in audit, audit
    assert f"verified_module_bytes={module_bytes}".encode() in audit, audit
    assert f"verified_stdin_bytes={stdin_bytes}".encode() in audit, audit
    assert b"sha256=" not in audit and stdout not in audit, audit

    output = guest.command("recv --show-protected external").splitlines()
    assert b"Wasm result 0" in output and stdout in output, output
    audit = guest.command("goal audit --last-closed --wasm")
    assert b"queued=yes collected=yes completion=exited" in audit and b"sha256=" not in audit, audit
    budget = f"available=0 reserved=0 spent={reply_bytes}".encode()
    assert budget in guest.command("goal budget --last-closed").splitlines()
    print("Protected WASI reply verified across goal close.")


def verify_external_file_grant(guest, *, allow_abi_refusal=False):
    guest.command("run external")
    result = guest.command("wait external").splitlines()
    if allow_abi_refusal and b"external exited 0x0000000000000003" in result:
        return {"abi_version_refused": True}
    assert b"external exited 0x0000000000000002" in result, result

    created = guest.command("goal create --read-bytes 18 --reply-bytes 18")
    assert b"goal created 0x" in created, created
    grant = guest.command("goal grant-file /hello.txt").splitlines()
    assert b"file granted" in grant, grant
    launch = guest.command("goal run external")
    assert b"goal child=0x" in launch, launch
    result = guest.command("recv external").splitlines()
    assert HELLO_TEXT in result, result
    result = guest.command("wait external").splitlines()
    assert b"external exited 0x0000000000000000" in result, result
    budget = guest.command("goal budget").splitlines()
    assert b"read_bytes=18 read_limit_bytes=18 read_remaining_bytes=0" in budget, budget
    assert b"available=0 reserved=0 spent=18" in budget, budget
    closed = guest.command("goal close").splitlines()
    assert b"goal closed" in closed, closed
    return {"read_bytes": 18, "reply_bytes": 18}


def verify_external_read_pair(guest):
    guest.command("mkdir /pair")
    guest.command("write /pair/left.txt left")
    guest.command("write /pair/right.txt right")
    created = guest.command("goal create --read-under /pair --read-bytes 13 --reply-bytes 13")
    assert b"goal created 0x" in created, created
    grant = guest.command("goal grant-file --read-pair /pair/left.txt /pair/right.txt")
    assert b"file granted" in grant.splitlines(), grant
    launch = guest.command("goal run external")
    assert b"goal child=0x" in launch, launch
    reply = guest.command("recv external").splitlines()
    assert [line for line in reply if line in (b"left", b"right")] == [b"left", b"right"], reply
    completion = guest.command("wait external").splitlines()
    assert b"external exited 0x0000000000000000" in completion, completion
    budget = guest.command("goal budget").splitlines()
    assert b"read_bytes=13 read_limit_bytes=13 read_remaining_bytes=0" in budget, budget
    assert b"available=0 reserved=0 spent=13" in budget, budget
    closed = guest.command("goal close").splitlines()
    assert b"goal closed" in closed, closed
    return {"read_bytes": 13, "reply_bytes": 13}


def verify_external_grants(kernel, program, program_digest):
    with closing(QemuShell(kernel=kernel, qemu_args=("-initrd", str(program)))) as guest:
        boot = guest.read_prompt("external grant boot")
        assert b" program=external" in boot, boot
        verify_external_file_grant(guest)
        search_goal = "goal create --children 2 --allow-tool text.search@1 --read-bytes 18 --reply-bytes 36"
        assert b"goal created 0x" in guest.command(search_goal)
        denied = guest.command("agent run external --mock find-greeting@2")
        assert b"cannot start agent" in denied.splitlines(), denied
        assert b"goal closed" in guest.command("goal close").splitlines()

        assert b"goal created 0x" in guest.command(search_goal + " --agent-sha256 " + program_digest)
        grant = guest.command("goal grant-file --delegate-to grep --argument Hello /hello.txt")
        assert b"file granted" in grant, grant
        launch = guest.command("agent run external --mock find-greeting@2")
        assert b"agent=0x" in launch, launch
        status = guest.command("agent status")
        assert b"definition=find-greeting@2 sha256=" in status, status
        assert b"external exited 0x0000000000000000" in guest.command("wait external").splitlines()
        assert HELLO_TEXT in guest.command("recv external").splitlines()
        assert b"tool=text.search@1" in guest.command("goal audit")
        budget = guest.command("goal budget")
        assert b"available=0 reserved=0 spent=36" in budget, budget
        assert b"read_bytes=18 read_limit_bytes=18 read_remaining_bytes=0" in budget, budget
        assert b"goal closed" in guest.command("goal close").splitlines()

        guest.command("mkdir /work")
        guest.command("mkdir /private")
        guest.command("write /work/message.txt inside the grant")
        guest.command("write /private/message.txt outside the grant")
        for launch, marker, code in (
            ("goal run external", b"goal child=0x", 2),
            ("agent run external", b"agent=0x", 1),
        ):
            assert b"goal created 0x" in guest.command("goal create --publish-under /work --require-rename-review echo")
            assert b"file granted" in guest.command("goal grant-file --stage-delete /work/message.txt").splitlines()
            started = guest.command(launch)
            assert marker in started, started
            result = guest.command("wait external")
            assert f"external exited 0x{code:016x}".encode() in result.splitlines(), result
            reply = guest.command("recv external")
            assert b"inside the grant" not in reply, reply
            assert b"goal closed" in guest.command("goal close").splitlines()
        result = guest.command("askat --read external /work message.txt").splitlines()
        assert b"inside the grant" in result, result
        result = guest.command("wait external").splitlines()
        assert b"external exited 0x0000000000000000" in result, result
        result = guest.command("cat /private/message.txt").splitlines()
        assert b"outside the grant" in result, result
        assert b"goal created 0x" in guest.command("goal create --read-under /work --read-bytes 18")
        assert b"file granted" in guest.command("goal grant-file --directory /work").splitlines()
        assert b"agent=0x" in guest.command("agent run external --read message.txt")
        assert b"external exited 0x0000000000000000" in guest.command("wait external").splitlines()
        assert b"inside the grant" in guest.command("recv external").splitlines()
        assert b"read_bytes=18 read_limit_bytes=18 read_remaining_bytes=0" in guest.command("goal budget")
        assert b"goal closed" in guest.command("goal close").splitlines()
        for path in ("/private/message.txt", "../private/message.txt"):
            result = guest.command(f"askat external /work {path}").splitlines()
            assert b"cannot read requested file" in result and b"outside the grant" not in result, result
            result = guest.command("wait external").splitlines()
            assert b"external exited 0x0000000000000001" in result, result


def verify_external_checkpoint(kernel, archive, other_program, program_digest, journal):
    journal.write_bytes(b"CLVCHK01".ljust(3 * 512, b"\0"))
    options = ("-initrd", str(archive))
    executable = b"checkpoint_program=external elf_sha256=" + program_digest.encode()
    with closing(QemuShell(journal, kernel=kernel, qemu_args=options)) as guest:
        boot = guest.read_prompt("external checkpoint boot")
        assert b"agent checkpoint journal ready" in boot.splitlines(), boot
        created = guest.command(
            "goal create --children 2 --allow-tool text.search@1 --read-bytes 18 --reply-bytes 36"
            " --agent-sha256 " + program_digest
        )
        assert b"goal created 0x" in created, created
        grant = guest.command("goal grant-file --delegate-to grep --argument Hello /hello.txt")
        assert b"file granted" in grant, grant
        launched = guest.command("agent run --checkpoint external --mock find-greeting@2")
        assert b"agent=0x" in launched, launched
        paused = b"agent checkpoint saved (paused)\r\n"
        if paused not in launched:
            guest.read_until(paused, "external checkpoint pause")
        assert b"available=0 reserved=18 spent=18" in guest.command("goal budget").splitlines()

    image = journal.read_bytes()
    for args in ((), ("-initrd", str(other_program))):
        with closing(QemuShell(journal, kernel=kernel, qemu_args=args)) as guest:
            boot = guest.read_prompt("external checkpoint with mismatched image")
            assert b"agent checkpoint recovered (paused)" in boot.splitlines(), boot
            status = guest.command("agent status")
            assert executable + b" boot_image_matches=no" in status.splitlines(), status
            denied = guest.command("agent resume")
            assert b"checkpoint program digest mismatch" in denied.splitlines(), denied
            assert b"no current goal" in guest.command("goal status").splitlines()
        assert journal.read_bytes() == image

    with closing(QemuShell(journal, kernel=kernel, qemu_args=options)) as guest:
        boot = guest.read_prompt("external checkpoint recovery")
        assert b"agent checkpoint recovered (paused)" in boot.splitlines(), boot
        status = guest.command("agent status")
        assert executable + b" boot_image_matches=yes" in status.splitlines(), status
        resumed = guest.command("agent resume")
        assert b"agent checkpoint resumed" in resumed.splitlines(), resumed
        assert b"external exited 0x0000000000000000" in guest.command("wait external").splitlines()
        assert HELLO_TEXT in guest.command("recv external").splitlines()
        assert b"no pending launch" in guest.command("wait hello").splitlines()
        budget = guest.command("goal budget").splitlines()
        assert b"available=0 reserved=0 spent=36" in budget, budget
        assert b"read_bytes=18 read_limit_bytes=18 read_remaining_bytes=0" in budget, budget
        assert b"entries=0 overwritten=0" in guest.command("goal audit")
        assert b"goal closed" in guest.command("goal close").splitlines()

    completed = journal.read_bytes()
    with closing(QemuShell(journal, read_only=True, kernel=kernel)) as guest:
        boot = guest.read_prompt("read-only external checkpoint receipt")
        assert b"agent checkpoint completed" in boot.splitlines(), boot
        status = guest.command("agent status")
        assert executable + b" boot_image_matches=no" in status.splitlines(), status
        assert b"no completed checkpoint reply" in guest.command("recv --checkpoint hello").splitlines()
        receipt = guest.command("recv --checkpoint external").splitlines()
        assert HELLO_TEXT in receipt and b"read_bytes=18 reply_bytes=36" in receipt, receipt
    assert journal.read_bytes() == completed


def verify_external_host_checkpoint(kernel, archive, other_program, program_digest, directory):
    disk = directory / "host-checkpoint.img"
    journal = directory / "host-checkpoint.sqlite3"
    boot_args = ("--kernel", kernel, "--journal", journal, "--initrd", archive)
    checkpoint_disk = ("--checkpoint-disk", disk)
    goal = "goal create --children 1 --allow-tool host.text.search@1 --read-bytes 0 --reply-bytes 20 --agent-sha256 "
    with mcp_search_fixture() as (port, calls):
        live = ("--mode", "mcp", "--mcp-port", str(port), "--budget-calls", "1")
        with closing(QemuShell(broker_args=boot_args + live)) as guest:
            guest.read_prompt("external host search boot")
            assert b"goal created 0x" in guest.command(goal + program_digest)
            launched = guest.command("agent run external --plan find-greeting@7")
            assert b"agent=0x" in launched, launched
            assert b"external exited 0x0000000000000000" in guest.command("wait external").splitlines()
            assert HOST_SEARCH_TEXT in guest.command("recv external").splitlines()
            assert b"goal closed" in guest.command("goal close").splitlines()

        with closing(QemuShell(broker_args=boot_args + checkpoint_disk + live)) as guest:
            guest.read_prompt("external host checkpoint boot")
            assert b"goal created 0x" in guest.command(goal + program_digest)
            launched = guest.command("agent run --checkpoint external --plan find-greeting@7")
            assert b"agent=0x" in launched, launched
            assert b"agent host checkpoint saved (pending)" in launched.splitlines(), launched
            guest.read_until(b" receipt recorded", "external host checkpoint call", broker=True)

        assert len(calls) == 2, calls
        image = disk.read_bytes()
        with closing(QemuShell(disk, kernel=kernel, qemu_args=("-initrd", str(other_program)))) as guest:
            boot = guest.read_prompt("external host checkpoint with mismatched image")
            assert b"agent host checkpoint recovered (pending)" in boot.splitlines(), boot
            status = guest.command("agent status")
            assert b"checkpoint_program=external elf_sha256=" + program_digest.encode() + b" boot_image_matches=no" in status.splitlines(), status
            assert b"checkpoint program digest mismatch" in guest.command("agent resume").splitlines()
        assert disk.read_bytes() == image

        with closing(QemuShell(broker_args=boot_args + checkpoint_disk + ("--mode", "recover"))) as guest:
            boot = guest.read_prompt("external host checkpoint receipt recovery")
            assert b"agent host checkpoint recovered (pending)" in boot.splitlines(), boot
            resumed = guest.command("agent resume")
            assert b"agent checkpoint resumed" in resumed.splitlines(), resumed
            assert b"external exited 0x0000000000000000" in guest.command("wait external").splitlines()
            assert HOST_SEARCH_TEXT in guest.command("recv external").splitlines()
            receipt = guest.command("recv --checkpoint external").splitlines()
            assert HOST_SEARCH_TEXT in receipt and b"read_bytes=0 reply_bytes=14 host_calls=1" in receipt, receipt
            assert b"goal closed" in guest.command("goal close").splitlines()
        assert len(calls) == 2, calls
    with closing(sqlite3.connect(journal)) as db:
        rows = db.execute(
            "SELECT selector, state, used_units FROM requests ORDER BY selector"
        ).fetchall()
    assert rows == [(bridge.MCP_SEARCH, "settled", 1), (bridge.CHECKPOINT_SEARCH, "settled", 1)], rows


def verify_external_publication(kernel, program, journal):
    journal.write_bytes(b"CLVRNM05".ljust(9 * 512, b"\0"))
    with closing(QemuShell(journal, kernel=kernel, qemu_args=("-initrd", str(program)))) as guest:
        boot = guest.read_prompt("external publication boot")
        assert b" program=external" in boot, boot
        assert b"durable rename journal ready" in boot.splitlines(), boot
        guest.command("mkdir /work")
        guest.command("write /work/source-a.txt alpha")
        guest.command("write /work/source-b.txt beta")
        created = guest.command("goal create --rename-under /work")
        assert b"goal created 0x" in created, created
        grant = guest.command("goal grant-file /work/source-a.txt").splitlines()
        assert b"file granted" in grant, grant
        launch = guest.command("agent run external --stage-rename")
        child = re.search(rb"(?m)^agent=0x[0-9a-f]{16} child=(0x[0-9a-f]{16})\r?$", launch)
        assert child, launch
        result = guest.command("wait external").splitlines()
        assert b"external exited 0x0000000000000001" in result, result
        audit = guest.command("goal audit --renames")
        assert b"denied=no-rename-grant caller=agent caller_child=" + child[1] in audit, audit
        closed = guest.command("goal close").splitlines()
        assert b"goal closed" in closed, closed

        created = guest.command("goal create --rename-under /work --rename-limit 2")
        assert b"goal created 0x" in created, created
        staged = guest.command("goal stage-rename /work/source-a.txt owner.txt").splitlines()
        assert b"rename staged" in staged, staged
        grant = guest.command("goal grant-file --stage-rename /work/source-a.txt").splitlines()
        assert b"file granted" in grant, grant
        launch = guest.command("agent run external --stage-rename agent.txt")
        assert b"agent=0x" in launch, launch
        result = guest.command("wait external").splitlines()
        assert b"external exited 0x0000000000000001" in result, result
        audit = guest.command("goal audit --renames")
        assert b'name="owner.txt" staged caller=shell' in audit, audit
        assert b'name="agent.txt" denied=source-already-staged caller=agent' in audit, audit
        closed = guest.command("goal close").splitlines()
        assert b"goal closed" in closed, closed

        created = guest.command("goal create --publish-under /work --publish-limit 2")
        assert b"goal created 0x" in created, created
        staged = guest.command('goal stage-write /work/source-a.txt "owner bytes"')
        assert b"replacement staged" in staged, staged
        grant = guest.command('goal grant-file --stage-write "agent bytes" /work/source-a.txt')
        assert b"file granted" in grant, grant
        launch = guest.command("agent run external --stage-write")
        assert b"agent=0x" in launch, launch
        result = guest.command("wait external").splitlines()
        assert b"external exited 0x0000000000000001" in result, result
        reply = guest.command("recv external").splitlines()
        assert b"no message" in reply and b"owner bytes" not in reply, reply
        assert b"goal closed" in guest.command("goal close").splitlines()

        for limit, contents in ((False, "approved bytes"), (False, ""), (True, "proposal"), (True, "")):
            created = guest.command("goal create --publish-under /work --require-rename-review echo")
            assert b"goal created 0x" in created, created
            if limit:
                mode = f"--stage-write-limit {len(contents)}"
                request = f'--stage-write "{contents}"'
            else:
                mode = f'--stage-write "{contents}"'
                request = "--stage-write"
            grant = guest.command(f"goal grant-file {mode} /work/source-a.txt")
            assert b"file granted" in grant, grant
            launch = guest.command(f"agent run external {request}")
            assert b"agent=0x" in launch, launch
            result = guest.command("wait external").splitlines()
            assert b"external exited 0x0000000000000000" in result, result
            reply = guest.command("recv external").splitlines()
            assert b"no message" not in reply, reply
            if contents:
                assert contents.encode() in reply, reply
            reviewed = guest.command("goal diff --via echo").splitlines()
            assert f'replace /work/source-a.txt with "{contents}"'.encode() in reviewed, reviewed
            discarded = guest.command("goal discard").splitlines()
            assert b"replacement discarded" in discarded, discarded
            original = guest.command("cat /work/source-a.txt").splitlines()
            assert b"alpha" in original, original
            assert b"goal closed" in guest.command("goal close").splitlines()

        created = guest.command("goal create --publish-under /work --publish-limit 2 --require-rename-review echo")
        assert b"goal created 0x" in created, created
        first = guest.command('goal grant-file --stage-write "new alpha" /work/source-a.txt')
        second = guest.command("goal grant-file --stage-rename --destination next.txt /work/source-b.txt")
        assert b"file granted" in first.splitlines() and b"file granted" in second.splitlines(), (first, second)
        launch = guest.command("agent run external --stage-file-pair write rename")
        assert b"agent=0x" in launch, launch
        result = guest.command("wait external").splitlines()
        assert b"external exited 0x0000000000000000" in result, result
        reviewed = guest.command("goal diff --via echo").splitlines()
        assert b'replace /work/source-a.txt with "new alpha"' in reviewed, reviewed
        assert b"rename /work/source-b.txt -> next.txt" in reviewed, reviewed
        assert b"replacement discarded" in guest.command("goal discard").splitlines()
        assert b"goal closed" in guest.command("goal close").splitlines()

        created = guest.command(
            "goal create --durable --rename-under /work --rename-limit 2 --require-rename-review echo "
            "--preserve-file /work/source-a.txt --preserve-file /work/source-b.txt"
        )
        assert b"goal created 0x" in created, created
        for suffix in ("a.txt", "b.txt"):
            grant = guest.command(
                f"goal grant-file --stage-rename --destination final-{suffix} /work/source-{suffix}"
            ).splitlines()
            assert b"file granted" in grant, grant
        launch = guest.command("agent run external --stage-rename final-a.txt --stage-rename final-b.txt")
        assert b"agent=0x" in launch and b" child=0x" in launch, launch
        result = guest.command("wait external").splitlines()
        assert b"external exited 0x0000000000000000" in result, result
        named = guest.command("ls /work").splitlines()
        assert b"source-a.txt" in named and b"source-b.txt" in named, named
        assert b"final-a.txt" not in named and b"final-b.txt" not in named, named
        denied = guest.command("goal commit")
        assert b"supervisor review required" in denied, denied
        staged = guest.command("goal diff --digest")
        digest_match = re.search(rb"(?m)^file batch base=\d+ entries=2 sha256=([0-9a-f]{64})\r?$", staged)
        assert digest_match, staged
        digest = digest_match[1]
        reviewed = guest.command("goal diff --via echo")
        reviewer = re.search(rb"(?m)^reviewed by supervisor=(0x[0-9a-f]{16}) ", reviewed)
        assert reviewer and b"ready to commit" in reviewed, reviewed
        result = guest.command(f"goal commit --digest {digest.decode()}")
        assert b"rename committed" in result, result
        receipt = re.search(rb"(?m)^durable commit (generation=0x0+1 checksum=0x[0-9a-f]{16})\r?$", result)
        assert receipt, result
        digest_field = b" batch_sha256=" + digest
        confirmed = receipt[1] + digest_field
        status = guest.command("goal status --durable").splitlines()
        assert b"durable_format=tree-digest journal_writes=available " + confirmed in status, status
        for name, contents in (("final-a.txt", b"alpha"), ("final-b.txt", b"beta")):
            result = guest.command(f"cat /work/{name}").splitlines()
            assert contents in result, result
        audit = guest.command("goal audit --publication-digest").splitlines()
        published = [row for row in audit if b"outcome=published" in row]
        assert len(published) == 2, audit
        assert all(b"reviewer=" + reviewer[1] in row and row.endswith(digest_field) for row in published), audit

        assert b"goal closed" in guest.command("goal close").splitlines()
        created = guest.command("goal create --durable --publish-under /work")
        assert b"goal created 0x" in created, created
        grant = guest.command('goal grant-create report.txt "approved output"').splitlines()
        assert b"creation granted" in grant, grant
        launch = guest.command("agent run external --stage-create")
        child = re.search(rb"(?m)^agent=0x[0-9a-f]{16} child=(0x[0-9a-f]{16})\r?$", launch)
        assert child, launch
        assert b"external exited 0x0000000000000000" in guest.command("wait external").splitlines()
        assert b"cannot open path" in guest.command("cat /work/report.txt").splitlines()
        reviewed = guest.command("goal diff --via echo")
        assert b'create /work/report.txt with "approved output"' in reviewed and b"ready to commit" in reviewed, reviewed
        staged = guest.command("goal diff --digest")
        digest_match = re.search(rb"(?m)^file batch base=\d+ entries=1 sha256=([0-9a-f]{64})\r?$", staged)
        assert digest_match, staged
        digest = digest_match[1]
        result = guest.command(f"goal commit --digest {digest.decode()}")
        assert b"creation committed" in result, result
        receipt = re.search(rb"(?m)^durable commit (generation=0x0+2 checksum=0x[0-9a-f]{16})\r?$", result)
        assert receipt, result
        confirmed = receipt[1] + b" batch_sha256=" + digest
        audit = guest.command("goal audit --publication-digest").splitlines()
        assert any(
            row.startswith(b'target="/work/report.txt" creation_bytes=15 ')
            and b"outcome=published" in row and b" staged_by=" + child[1] in row
            and row.endswith(b" batch_sha256=" + digest)
            for row in audit
        ), audit

    durable_image = journal.read_bytes()
    with closing(QemuShell(journal, read_only=True, kernel=kernel)) as guest:
        boot = guest.read_prompt("read-only publication recovery").splitlines()
        assert b"durable rename recovered " + receipt[1] in boot, boot
        status = guest.command("goal status --durable").splitlines()
        assert b"durable_format=tree-digest journal_writes=unavailable " + confirmed in status, status
        for name, contents in (("final-a.txt", b"alpha"), ("final-b.txt", b"beta"), ("report.txt", b"approved output")):
            result = guest.command(f"cat /work/{name}").splitlines()
            assert contents in result, result
    assert journal.read_bytes() == durable_image, "The read-only boot changed the journal."


def verify_external_review(kernel, archive, reviewer_digest, stager_digest, *, arch=ARCH, accel=None, version=None):
    with closing(QemuShell(kernel=kernel, arch=arch, accel=accel, qemu_args=("-initrd", str(archive)))) as guest:
        boot = guest.read_prompt("external reviewer boot")
        if version is not None:
            assert f"Clavenar kernel booted (v{version})".encode() in boot.splitlines(), boot
        assert any(line.endswith(b" program=external") for line in boot.splitlines()), boot
        assert any(line.endswith(b" program=external2") for line in boot.splitlines()), boot
        assert b"User ELF measured program=external sha256=" + reviewer_digest.encode() in boot.splitlines(), boot
        assert b"User ELF measured program=external2 sha256=" + stager_digest.encode() in boot.splitlines(), boot
        guest.command("mkdir /work")
        create = "goal create --publish-under /work --require-rename-review external --reviewer-sha256 "
        denied = guest.command(create + stager_digest).splitlines()
        assert b"cannot create goal" in denied, denied
        denied = guest.command("goal create --agent-sha256 " + "00" * 32).splitlines()
        assert b"cannot create goal" in denied, denied
        assert b"no current goal" in guest.command("goal status").splitlines()
        created = guest.command("goal create --agent-sha256 " + stager_digest)
        assert b"goal created 0x" in created, created
        assert b"goal closed" in guest.command("goal close").splitlines()
        created = guest.command(create + reviewer_digest + " --replacement-bytes 0")
        assert b"goal created 0x" in created, created
        budget = guest.command("goal budget").splitlines()
        assert b"replacement_staged_bytes=0 replacement_limit_bytes=0 replacement_remaining_bytes=0" in budget, budget
        assert b"goal closed" in guest.command("goal close").splitlines()
        required = b"supervisor review required (use goal diff --via external)"
        for approved, contents in ((False, "draft result"), (True, "approved result")):
            options = f" --replacement-bytes {len(contents)} --require-text approved" if approved else ""
            created = guest.command(create + reviewer_digest + " --agent-sha256 " + stager_digest + options)
            assert b"goal created 0x" in created, created
            limit = str(len(contents)).encode() if approved else b"unlimited"
            budget = guest.command("goal budget").splitlines()
            assert b"replacement_staged_bytes=0 replacement_limit_bytes=%s replacement_remaining_bytes=%s" % (limit, limit) in budget, budget
            observed = guest.command("goal observe --on-publication echo")
            assert b"goal monitor=0x" in observed, observed
            grant = guest.command(f'goal grant-create report.txt "{contents}"').splitlines()
            assert b"creation granted" in grant, grant
            for wrong in ("agent run hello", "agent run external --stage-create"):
                denied = guest.command(wrong).splitlines()
                assert b"agent program digest mismatch" in denied, denied
            assert b"no staged changes" in guest.command("goal diff").splitlines()
            launch = guest.command("agent run external2 --stage-create")
            child = re.search(rb"(?m)^agent=0x[0-9a-f]{16} child=(0x[0-9a-f]{16})\r?$", launch)
            assert child, launch
            assert b"external2 exited 0x0000000000000000" in guest.command("wait external2").splitlines()
            assert required in guest.command("goal diff").splitlines()
            assert b"cannot review rename via echo" in guest.command("goal diff --via echo").splitlines()
            assert required in guest.command("goal commit").splitlines()
            staged = guest.command("goal diff --digest")
            match = re.search(rb"(?m)^(file batch base=\d+ entries=1 sha256=([0-9a-f]{64}))\r?$", staged)
            assert match, staged
            digest = match[2]
            review = guest.command("goal diff --via external")
            reviewer = re.search(rb"reviewed by supervisor=(0x[0-9a-f]{16}) ", review)
            assert reviewer and reviewer[1] != child[1], review
            assert b"cannot open path" in guest.command("cat /work/report.txt").splitlines()
            if approved:
                assert b"ready to commit" in review, review
                committed = guest.command(f"goal commit --digest {digest.decode()}")
                assert b"creation committed" in committed, committed
                assert contents.encode() in guest.command("cat /work/report.txt").splitlines()
                decision = b"outcome=published"
                report = b"outcome=published renames=0 creations=1 reviewer=" + reviewer[1]
            else:
                assert b"review rejected by supervisor" in review.splitlines(), review
                assert b"ready to commit" not in review, review
                assert required in guest.command("goal commit").splitlines()
                assert match[1] in guest.command("goal diff --digest").splitlines()
                assert b"file changes discarded" in guest.command("goal discard").splitlines()
                assert b"cannot open path" in guest.command("cat /work/report.txt").splitlines()
                decision = b"outcome=rejected-by-reviewer"
                report = b"outcome=discarded renames=0 creations=1 reviewer=none"
            monitored = guest.command("goal observe --collect")
            assert report in monitored, monitored
            audit = guest.command("goal audit --publication-digest").splitlines()
            rows = [
                row for row in audit if decision in row and b" reviewer=" + reviewer[1] in row
                and row.endswith(b" staged_by=" + child[1] + b" batch_sha256=" + digest)
            ]
            assert len(rows) == 1, audit
            assert b"goal closed" in guest.command("goal close").splitlines()
            assert rows[0] in guest.command("goal audit --last-closed --publication-digest").splitlines()

        guest.command("write /work/source.txt approved source")
        for original, changed, approved in (
            ("final result", None, False),
            ("draft result", "draft newer", False),
            ("draft result", None, True),
        ):
            guest.command(f"write /work/edit.txt {original}")
            options = " --agent-sha256 " + stager_digest + " --publish-limit 2"
            assert b"goal created 0x" in guest.command(create + reviewer_digest + options)
            grant = guest.command("goal grant-file --stage-rename --destination final.txt /work/source.txt")
            assert b"file granted" in grant, grant
            grant = guest.command('goal grant-file --stage-write "approved edit" /work/edit.txt')
            assert b"file granted" in grant, grant
            launch = guest.command("agent run external2 --stage-file-pair rename write")
            assert b"agent=0x" in launch, launch
            assert b"external2 exited 0x0000000000000000" in guest.command("wait external2").splitlines()
            staged = guest.command("goal diff --digest")
            digest = re.search(rb"(?m)^file batch base=\d+ entries=2 sha256=([0-9a-f]{64})\r?$", staged)
            assert digest, staged
            if changed:
                guest.command(f"write /work/edit.txt {changed}")
            review = guest.command("goal diff --via external")
            before = (changed or original).encode()
            assert before in guest.command("cat /work/edit.txt").splitlines()
            assert b"cannot open path" in guest.command("cat /work/final.txt").splitlines()
            if approved:
                assert b"ready to commit" in review, review
                result = guest.command(f"goal commit --digest {digest[1].decode()}")
                assert b"file changes committed" in result, result
                assert b"approved edit" in guest.command("cat /work/edit.txt").splitlines()
                assert b"approved source" in guest.command("cat /work/final.txt").splitlines()
                assert b"cannot open path" in guest.command("cat /work/source.txt").splitlines()
            else:
                assert b"review rejected by supervisor" in review.splitlines(), review
                assert required in guest.command("goal commit").splitlines()
                assert b"replacement discarded" in guest.command("goal discard").splitlines()
                assert before in guest.command("cat /work/edit.txt").splitlines()
                assert b"approved source" in guest.command("cat /work/source.txt").splitlines()
            assert b"goal closed" in guest.command("goal close").splitlines()

        for contents, approved in ((b"final record", False), (b"obsolete record", True)):
            guest.command(f"write /work/obsolete.txt {contents.decode()}")
            assert b"goal created 0x" in guest.command(create + reviewer_digest + " --agent-sha256 " + stager_digest)
            assert b"file granted" in guest.command("goal grant-file --stage-delete /work/obsolete.txt").splitlines()
            assert b"agent=0x" in guest.command("agent run external2 --stage-delete")
            assert b"external2 exited 0x0000000000000000" in guest.command("wait external2").splitlines()
            reviewed = guest.command("goal diff --via external")
            assert b"delete /work/obsolete.txt" in reviewed.splitlines(), reviewed
            assert contents in guest.command("cat /work/obsolete.txt").splitlines()
            if approved:
                assert b"ready to commit" in reviewed, reviewed
                assert b"deletion committed" in guest.command("goal commit")
                assert b"cannot open path" in guest.command("cat /work/obsolete.txt").splitlines()
            else:
                assert b"review rejected by supervisor" in reviewed.splitlines(), reviewed
                assert required in guest.command("goal commit").splitlines()
                assert b"file changes discarded" in guest.command("goal discard").splitlines()
                assert contents in guest.command("cat /work/obsolete.txt").splitlines()
            assert b"goal closed" in guest.command("goal close").splitlines()

        guest.command("write /work/obsolete.txt obsolete record")
        guest.command("write /work/edit.txt draft record")
        policy = create + reviewer_digest + " --agent-sha256 " + stager_digest + " --publish-limit 2"
        assert b"goal created 0x" in guest.command(policy)
        assert b"file granted" in guest.command("goal grant-file --stage-delete /work/obsolete.txt").splitlines()
        assert b"file granted" in guest.command('goal grant-file --stage-write "approved record" /work/edit.txt').splitlines()
        assert b"agent=0x" in guest.command("agent run external2 --stage-file-pair delete write")
        assert b"external2 exited 0x0000000000000000" in guest.command("wait external2").splitlines()
        reviewed = guest.command("goal diff --via external")
        assert b"delete /work/obsolete.txt" in reviewed.splitlines() and b"ready to commit" in reviewed, reviewed
        assert b"obsolete record" in guest.command("cat /work/obsolete.txt").splitlines()
        assert b"draft record" in guest.command("cat /work/edit.txt").splitlines()
        assert b"file changes committed" in guest.command("goal commit")
        assert b"cannot open path" in guest.command("cat /work/obsolete.txt").splitlines()
        assert b"approved record" in guest.command("cat /work/edit.txt").splitlines()
        assert b"goal closed" in guest.command("goal close").splitlines()


def verify_brokered_review(kernel, archive, reviewer_digest, stager_digest, journal, *,
                          model, model_port, mcp_port, calls):
    max_tokens = host_bridge.MAX_TOKENS
    args = (
        "--mode", "combined", "--kernel", kernel, "--initrd", archive, "--journal", journal,
        "--ollama-model", model, "--ollama-port", str(model_port),
        "--mcp-port", str(mcp_port), "--budget-tokens", str(2 * max_tokens), "--budget-calls", "2",
    )
    owners = []
    with closing(QemuShell(broker_args=args)) as guest:
        boot = guest.read_prompt("brokered review boot").splitlines()
        assert b"host bridge ready" in boot, boot
        assert b"User ELF measured program=external sha256=" + reviewer_digest.encode() in boot, boot
        assert b"User ELF measured program=external2 sha256=" + stager_digest.encode() in boot, boot
        assert b"goal created 0x" in guest.command("goal create")
        denied = guest.command("agent run external2 --plan organize-file@4")
        assert b"cannot start agent" in denied.splitlines(), denied
        assert b"goal closed" in guest.command("goal close").splitlines()
        guest.command("mkdir /work")
        for publish in (True, False):
            contents = b"approved Hello from work"
            guest.command(f"write /work/source.txt {contents.decode()}")
            created = guest.command(
                "goal create --children 2 --allow-tool text.search@1 --allow-tool host.text.search@1 "
                "--reply-bytes 1042 --read-under /work --read-bytes 64 --publish-under /work "
                "--preserve-file /work/source.txt --require-rename-review external "
                f"--reviewer-sha256 {reviewer_digest} --agent-sha256 {stager_digest}"
            )
            goal = re.search(rb"(?m)^goal created 0x([0-9a-f]{16})\r?$", created)
            assert goal, created
            observed = guest.command("goal observe --on-publication echo")
            assert b"goal monitor=0x" in observed, observed
            granted = guest.command(
                "goal grant-file --stage-rename --destination final.txt "
                "--delegate-to grep --argument Hello /work/source.txt"
            )
            assert b"file granted" in granted, granted
            denied = guest.command("agent run external --plan organize-file@4")
            assert b"agent program digest mismatch" in denied.splitlines(), denied
            launched = guest.command("agent run external2 --plan organize-file@4")
            worker = re.search(rb"child=0x([0-9a-f]{16})", launched)
            assert worker, launched
            owners.append((goal[1].decode(), worker[1].decode()))
            status = guest.command("agent status")
            assert b"definition=organize-file@4 sha256=" in status, status
            result = guest.command("wait external2")
            assert b"external2 exited 0x0000000000000000" in result.splitlines(), result
            audit = guest.command("goal audit")
            assert b"caller_child=0x" + worker[1] + b" tool=text.search@1" in audit, audit
            assert contents in guest.command("cat /work/source.txt").splitlines()
            assert b"cannot open path" in guest.command("cat /work/final.txt").splitlines()

            staged = guest.command("goal diff --digest")
            digest = re.search(rb"(?m)^file batch base=\d+ entries=1 sha256=([0-9a-f]{64})\r?$", staged)
            assert digest, staged
            reviewed = guest.command("goal diff --via external")
            reviewer = re.search(rb"reviewed by supervisor=0x([0-9a-f]{16}) ", reviewed)
            assert reviewer and reviewer[1] != worker[1] and b"ready to commit" in reviewed, reviewed
            if publish:
                result = guest.command(f"goal commit --digest {digest[1].decode()}")
                assert b"rename committed" in result, result
                assert contents in guest.command("cat /work/final.txt").splitlines()
                assert b"cannot open path" in guest.command("cat /work/source.txt").splitlines()
                outcome = b"published"
            else:
                assert b"rename discarded" in guest.command("goal discard").splitlines()
                assert contents in guest.command("cat /work/source.txt").splitlines()
                assert b"cannot open path" in guest.command("cat /work/final.txt").splitlines()
                outcome = b"discarded"
            monitored = guest.command("goal observe --collect")
            report = b"outcome=" + outcome + b" renames=1 reviewer=0x" + reviewer[1]
            assert report in monitored, monitored
            assert b"goal closed" in guest.command("goal close").splitlines()
            if publish:
                guest.command("rm /work/final.txt")

    with closing(sqlite3.connect(journal)) as db:
        rows = db.execute(
            "SELECT goal_id, launch_id, selector, state, max_units, used_units, session_id, request_id "
            "FROM requests LEFT JOIN request_owners USING (session_id, request_id) ORDER BY request_id"
        ).fetchall()
    assert len(rows) == 4, rows
    expected_calls = []
    for (goal, worker), plan, tool in zip(owners, rows[::2], rows[1::2], strict=True):
        assert plan[:5] == (goal, worker, bridge.ORGANIZER_MCP_PLAN, "settled", max_tokens), plan
        assert 0 < plan[5] <= max_tokens, plan
        assert tool[:6] == (goal, worker, bridge.ORGANIZER_MCP_TOOL, "settled", 1, 1), tool
        assert plan[6] == tool[6] and plan[7] < tool[7], (plan, tool)
        expected_calls.append((f"{tool[6]}/{tool[7]}", {
            "name": "text.search", "arguments": {"pattern": "Hello"},
        }))
    if calls is not None:
        assert calls == expected_calls, calls
    print(f"Brokered publication and discard verified with {model} ({rows[0][5]} and {rows[2][5]} tokens).")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--manifest-sha256", help="pin the exact release checksum manifest")
    parser.add_argument("--revision", help="expected full Git commit ID")
    parser.add_argument("--ollama-model", help="use an installed local Ollama model for the combined run")
    parser.add_argument("--ollama-port", type=int, default=11434, help="Ollama port on 127.0.0.1")
    parser.add_argument("--mcp-port", type=int, help="use a local MCP endpoint for the combined run")
    args = parser.parse_args()
    verify(args.bundle.resolve(), args.revision, args.ollama_model, args.ollama_port, args.mcp_port,
           manifest_sha256=args.manifest_sha256)


if __name__ == "__main__":
    main()
