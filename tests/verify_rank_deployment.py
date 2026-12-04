"""Exercise a signed deployment across separately provisioned Linux runners."""

import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
from shutil import copyfile, which
from struct import pack
from subprocess import TimeoutExpired, check_output, run
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "xtask"))

from rank_experiment import (  # noqa: E402
    PLAN_SIGNATURE_NAMESPACE, linux_boot_pin, parse_plan, read_regular, report_bytes,
)
from boot_bundle import load_publisher_key
from qemu_artifacts import build_wasm_module, newc_archive
from qemu_native import verification_host
from release_qualification import qualification_digest, read_signed_qualification
from ssh_signatures import sign

PROFILES = {"rv64": ("tcg", "qemu-system-riscv64"), "amd64": ("kvm", "qemu-system-x86_64")}
OPEN_SBI = Path("/usr/lib/riscv64-linux-gnu/opensbi/generic/fw_dynamic.bin")
REPORT = "deployment-signed.json"
QUALIFIER = "qualifier.pub"
PUBLISHER = "publisher.pub"
QUALIFIED_FEATURES = slice(3, 8)
FEATURE_ARGUMENTS = ("model.bin", "features.bin", str(QUALIFIED_FEATURES.start),
                     str(QUALIFIED_FEATURES.stop - QUALIFIED_FEATURES.start))
FEATURE_TRIALS = (("rv64", 0, 5), ("amd64", 5, 5), ("rv64", 10, 2))


def feature_batch_inputs():
    """Return the sealed files and an independent score oracle for twelve rows."""
    weights = [0] * (4 * 64)
    weights[0], weights[64], weights[129] = 64, -64, 1
    model = (b"CLVQNN02" + pack("<256b4i12h3i", *weights, 0, 256, 0, -256,
                                 2, -1, 1, 0, 0, 3, -2, 0, -1, 0, 2, 0, 5, -7, 11))
    features = bytearray()
    scores = []
    for row in range(12):
        features.extend(pack("<64h", (row - 3) * 4, row * 256, *([0] * 62)))
        positive = max(0, row - 3)
        negative = max(0, 4 - row)
        scores.append(pack("<3i", 5 + 2 * positive - negative + row,
                           -7 + 3 * negative - 2 * row, 11 - positive + 2 * row))
    archive = newc_archive(((b"model.bin", model), (b"features.bin", features)))
    return archive, scores


def feature_reply(scores):
    return bytes(4) + b"".join(scores)


def feature_window_fixture(directory):
    build_wasm_module(directory, "file_archive", ROOT / "userspace/portable/linear_score.rs",
                      cfg=("network_files", "compact_network"))
    archive, scores = feature_batch_inputs()
    (directory / "files.cpio").write_bytes(archive)
    (directory / "archive-reply.bin").write_bytes(feature_reply(scores[QUALIFIED_FEATURES]))
    (directory / "archive-arguments.txt").write_text("\n".join(FEATURE_ARGUMENTS) + "\n", encoding="ascii")
    (directory / "archive-imports.json").write_bytes(
        b'["args_get","args_sizes_get","fd_read","fd_seek","fd_write","path_open","proc_exit"]\n')


def pin(path):
    with path.open("rb") as source:
        return file_digest(source, "sha256").hexdigest()


def new_key(path):
    run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path], check=True)
    return path.with_name(path.name + ".pub")


def read_json(path):
    return json.loads(read_regular(path, 64 * 1024))


def qualification(directory):
    return read_signed_qualification(directory / REPORT, load_publisher_key(directory / QUALIFIER))


def prepare(source, output, revision):
    report = qualification(source)
    if report["revision"] != revision:
        raise ValueError("deployment archive does not match the selected workflow revision")
    output.mkdir(mode=0o700)
    for name in (REPORT, QUALIFIER, PUBLISHER):
        copyfile(source / name, output / name)
    for arch, name in (("rv64", "riscv64"), ("amd64", "amd64")):
        proof = report["release_archives"][arch]
        matches = [path for path in source.glob(f"clavenar-{name}-{report['core_version']}*.tar.gz")
                   if path.stat().st_size == proof["bytes"] and pin(path) == proof["sha256"]]
        if len(matches) != 1:
            raise ValueError(f"expected one exact signed {arch} release archive")
        copyfile(matches[0], output / f"{arch}.tar.gz")


def enroll(arch, output, private_key, opensbi):
    _, emulator = PROFILES[arch]
    executable = which(emulator)
    if executable is None:
        raise ValueError(f"missing {emulator} on the {arch} executor")
    host = verification_host()
    inventory = {"arch": arch, "public_key": load_publisher_key(new_key(private_key)),
                 "host": host["distribution"] | {"boot_id_sha256": linux_boot_pin()},
                 "qemu_sha256": pin(Path(executable))}
    if arch == "rv64":
        inventory["opensbi_sha256"] = pin(opensbi)
    output.write_bytes(report_bytes(inventory))


def plan(source, inventories, output, feature_windows=False, feature_agreement=False):
    release = qualification(source)
    sample = release["acceptance"]["wasi_command"]
    if sample.get("packaged_command") is not True or sample.get("input_format") != "newc":
        raise ValueError("the selected deployment requires a qualified packaged WASI file command")
    trial_plan = {"version": 6, "resources": True, "module_sha256": sample["module_sha256"],
                  "command": {"expected_result_sha256": sample["result_sha256"],
                              "expected_imports_sha256": sample["runtime_imports_sha256"],
                              "require_import_inspection": True, "arguments": sample["arguments"],
                              "input": {"format": "newc", "sha256": sample["input_sha256"],
                                        "bytes": sample["input_bytes"]}},
                  "executor_keys": {}, "executor_hosts": {}, "trials": []}
    command = trial_plan["command"]
    if "fuel_limit" in sample:
        command["fuel"] = sample["fuel_limit"]
    profiles = {}
    for arch, (accelerator, _) in PROFILES.items():
        inventory = read_json(inventories / arch / "host.json")
        if inventory["arch"] != arch or "boot_id_sha256" not in inventory["host"]:
            raise ValueError(f"the {arch} inventory lacks its Linux boot identity")
        trial_plan["executor_keys"][arch] = inventory["public_key"]
        trial_plan["executor_hosts"][arch] = inventory["host"]
        native, archive = release["native"][arch], release["release_archives"][arch]
        boot = {"kernel_sha256": native["kernel_sha256"], "initrd_sha256": native["initrd_sha256"],
                "qualification_report_sha256": qualification_digest(release),
                "release_archive_sha256": archive["sha256"], "release_archive_bytes": archive["bytes"],
                "release_publisher_key_sha256": native["publisher_key_sha256"],
                "qemu_sha256": inventory["qemu_sha256"]}
        if arch == "rv64":
            boot["opensbi_sha256"] = inventory["opensbi_sha256"]
        profiles[arch] = {"name": f"{arch}-{accelerator}", "executor": arch, "arch": arch,
                          "accel": accelerator, "bundle_sha256": native["manifest_sha256"], "boot": boot}
    if feature_windows or feature_agreement:
        archive, scores = feature_batch_inputs()
        qualified_reply = feature_reply(scores[QUALIFIED_FEATURES])
        if (sample["input_sha256"] != sha256(archive).hexdigest() or sample["input_bytes"] != len(archive)
                or sample["arguments"] != list(FEATURE_ARGUMENTS)
                or sample["result_sha256"] != sha256(qualified_reply).hexdigest()):
            raise ValueError("the selected deployment lacks the qualified classifier feature window")
        trial_plan["version"] = 11 if feature_agreement else 10
        command.pop("expected_result_sha256")
        command.update(arguments=list(FEATURE_ARGUMENTS[:2]), packaged=True)
        assignments = FEATURE_TRIALS
        if feature_agreement:
            assignments = tuple((arch, first, count) for _, first, count in FEATURE_TRIALS for arch in PROFILES)
        else:
            command["expected_batch_sha256"] = sha256(feature_reply(scores)).hexdigest()
        for arch, first, count in assignments:
            window = {"first": first, "count": count}
            if not feature_agreement:
                window["result_sha256"] = sha256(feature_reply(scores[first:first + count])).hexdigest()
            trial_plan["trials"].append(profiles[arch] | {
                "name": f"{arch}-row-{first}", "window": window,
            })
    else:
        trial_plan["trials"] = list(profiles.values())
    encoded = report_bytes(trial_plan)
    parse_plan(encoded)
    output.mkdir(mode=0o700)
    with TemporaryDirectory(prefix="clv-rank-coordinator-") as work:
        key = Path(work) / "coordinator"
        copyfile(new_key(key), output / "coordinator.pub")
        (output / "plan.json").write_bytes(encoded)
        (output / "plan.json.sig").write_bytes(sign(encoded, key, PLAN_SIGNATURE_NAMESPACE))


def rank(approval, *args):
    return json.loads(check_output([sys.executable, "-Bu", ROOT / "xtask/rank_experiment.py",
                                    approval / "plan.json", "--coordinator-key", approval / "coordinator.pub",
                                    *args], cwd=ROOT, timeout=90))


def execute(arch, source, approval, private_key, output, opensbi):
    with TemporaryDirectory(prefix=f"clv-rank-{arch}-") as work:
        directory = Path(work) / "trial"
        selected = ("--executor", arch)
        firmware = ("--opensbi-firmware", opensbi) if arch == "rv64" else ()
        confirmation = rank(approval, *selected, *firmware, "--qualification", source / REPORT,
                            "--qualification-publisher-key", source / QUALIFIER,
                            "--bundle-publisher-key", source / PUBLISHER,
                            f"--{arch}-bundle", source / f"{arch}.tar.gz", "--output", directory)
        rank(approval, *selected, "--verify-report", directory / "report.json", "--report-sha256",
             confirmation["report_sha256"], "--verify-records", directory,
             "--export-shard", output, "--signing-key", private_key)


def verify(approval, shards, output):
    merged = []
    for arch in PROFILES:
        path = shards / f"{arch}.json"
        merged.extend(("--merge-shard", path, pin(path)))
    report = rank(approval, *merged, "--merge-output", output)
    reply = output / "reply.bin"
    rank(approval, "--verify-report", output / "report.json", "--report-sha256", report["report_sha256"],
         "--verify-packages", "--export-wasi-result", reply)
    signed_plan = read_json(approval / "plan.json")
    command = signed_plan["command"]
    result_digest = command.get("expected_batch_sha256", command.get("expected_result_sha256"))
    if signed_plan["version"] == 11:
        archive, scores = feature_batch_inputs()
        if sha256(archive).hexdigest() != command["input"]["sha256"]:
            raise ValueError("the agreement plan's input differs from the qualified classifier archive")
        result_digest = sha256(feature_reply(scores)).hexdigest()
    hosts = report["executor_verification_hosts"]
    if (set(hosts) != PROFILES.keys() or len({host["boot_id_sha256"] for host in hosts.values()}) != len(PROFILES)
            or pin(reply) != result_digest):
        raise ValueError("the executor boots or WASI result differ from the signed experiment")
    print(f"Verified both Linux boots and the approved WASI reply {pin(reply)}")


def fetch_artifact(name, destination):
    run_id = os.environ["GITHUB_RUN_ID"]
    repository = os.environ["GITHUB_REPOSITORY"]
    deadline = monotonic() + 300
    while monotonic() < deadline:
        with TemporaryDirectory(prefix="clv-rank-download-", dir=destination.parent) as work:
            staging = Path(work) / "artifact"
            try:
                status = run(["gh", "run", "download", run_id, "--repo", repository,
                              "--name", name, "--dir", staging], capture_output=True, timeout=25)
                if status.returncode == 0:
                    staging.rename(destination)
                    return
            except TimeoutExpired:
                pass
        sleep(5)
    raise ValueError(f"timed out waiting for {name} in workflow run {run_id}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    for operation, paths in (
        (prepare, ("source", "output")), (enroll, ("output", "private_key")),
        (plan, ("source", "inventories", "output")),
        (execute, ("source", "approval", "private_key", "output")),
        (verify, ("approval", "shards", "output")), (fetch_artifact, ("destination",)),
    ):
        name = operation.__name__
        command = commands.add_parser(name)
        command.set_defaults(operation=operation)
        if name in ("enroll", "execute"):
            command.add_argument("arch", choices=PROFILES)
            command.add_argument("--opensbi", type=Path, default=OPEN_SBI)
        if name == "fetch_artifact":
            command.add_argument("name")
        for path in paths:
            command.add_argument(path, type=Path)
        if name == "prepare":
            command.add_argument("revision")
        if name == "plan":
            modes = command.add_mutually_exclusive_group()
            modes.add_argument("--feature-windows", action="store_true")
            modes.add_argument("--feature-agreement", action="store_true")
    arguments = vars(parser.parse_args())
    operation = arguments.pop("operation")
    operation(**arguments)


if __name__ == "__main__":
    main()
