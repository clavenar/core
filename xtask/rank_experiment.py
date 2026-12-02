"""Validate a bounded standalone rank experiment against measured native releases."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from hashlib import sha256
from fcntl import LOCK_EX, LOCK_NB, flock
import json
import os
from pathlib import Path
from subprocess import TimeoutExpired, run
import re
import stat
import sys
from tempfile import NamedTemporaryFile
from time import monotonic_ns

ROOT = Path(__file__).resolve().parents[1]
PLATFORM = ROOT / "platforms/qemu-riscv64-virt"
sys.path.insert(0, str(PLATFORM))

from boot_bundle import boot_bundle
from host_json import decode_json
from machine_artifact import approved_tree_seed
from machine_goal import public_rank_result
from machine_record import read_status, sync_directory

MAX_PLAN_BYTES = 8192
MAX_TRIALS = 8
HOST_LIMITS = {"pids_max": 32, "memory_bytes": 384 * 1024**2, "swap_bytes": 0, "cpu_percent": 100}
DIGEST = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")


@dataclass(frozen=True)
class Trial:
    name: str
    arch: str
    accel: str
    counts: tuple[int, int] | None
    bundle_sha256: str
    boot: dict[str, str] | None = None

    @classmethod
    def from_json(cls, value, *, file_input=False, pinned_boot=False):
        fields = {"name", "arch", "accel", "bundle_sha256"}
        if not file_input:
            fields.add("counts")
        if pinned_boot:
            fields.add("boot")
        if not isinstance(value, dict) or set(value) != fields:
            raise ValueError("unexpected rank trial fields")
        name, arch, accel, counts, digest = (
            value["name"], value["arch"], value["accel"], value.get("counts"), value["bundle_sha256"],
        )
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise ValueError("invalid rank trial name")
        if (arch, accel) not in (("rv64", "tcg"), ("amd64", "tcg"), ("amd64", "kvm")):
            raise ValueError("unsupported rank trial platform")
        if not file_input and (not isinstance(counts, list) or len(counts) != 2
                               or any(type(count) is not int or not 0 <= count <= 127 for count in counts)):
            raise ValueError("two integer counts from zero through 127 are required")
        if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
            raise ValueError("a lowercase native manifest SHA-256 is required")
        boot = value.get("boot")
        if pinned_boot and (not isinstance(boot, dict) or set(boot) != {"kernel_sha256", "initrd_sha256"}
                            or any(not isinstance(pin, str) or not DIGEST.fullmatch(pin) for pin in boot.values())):
            raise ValueError("a measured trial requires kernel and initrd SHA-256 pins")
        return cls(name, arch, accel, tuple(counts) if counts is not None else None, digest, boot)


def read_regular(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
            raise ValueError("expected a regular rank record")
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError("rank record exceeds its byte limit")
    return data


def read_plan(path):
    data = read_regular(path, MAX_PLAN_BYTES)
    value = decode_json(data)
    version = value.get("version") if isinstance(value, dict) else None
    if type(version) is not int or version not in (1, 2, 3):
        raise ValueError("expected a version 1, 2 or 3 rank experiment plan")
    file_input = version >= 2
    measured = version == 3
    fields = {"version", "trials", "module_sha256", "input"} if file_input else {"version", "trials"}
    keys = set(value) if file_input else set(value) - {"module_sha256"}
    if measured:
        fields.add("resources")
        if value.get("resources") is not True:
            raise ValueError("a measured plan requires delegated resources")
    if keys != fields or not isinstance(value["trials"], list) or not 2 <= len(value["trials"]) <= MAX_TRIALS:
        raise ValueError("expected a rank plan with two to eight trials")
    selected = value.get("input") if file_input else None
    if file_input:
        if (not isinstance(selected, dict)
                or set(selected) - {"backup_sha256"} != {"guest_path", "tree_sha256", "sha256"}
                or not isinstance(selected["guest_path"], str)
                or not re.fullmatch(r"/work/[A-Za-z0-9][A-Za-z0-9_.-]{0,31}", selected["guest_path"])
                or any(not isinstance(selected[key], str) or not DIGEST.fullmatch(selected[key])
                       for key in ("tree_sha256", "sha256"))
                or "backup_sha256" in selected and (not isinstance(selected["backup_sha256"], str)
                                                    or not DIGEST.fullmatch(selected["backup_sha256"]))):
            raise ValueError("the rank input requires a pinned native tree and a scoped file")
        if measured and "backup_sha256" not in selected:
            raise ValueError("a measured plan requires a pinned native archive")
    declared = value.get("module_sha256")
    if "module_sha256" in value and (not isinstance(declared, str) or not DIGEST.fullmatch(declared)):
        raise ValueError("the rank plan module SHA-256 must be lowercase hexadecimal")
    trials = [Trial.from_json(item, file_input=file_input, pinned_boot=measured) for item in value["trials"]]
    if len({trial.name for trial in trials}) != len(trials):
        raise ValueError("rank trial names must be distinct")
    if measured:
        for arch in {trial.arch for trial in trials}:
            inputs = {(trial.bundle_sha256, trial.boot["kernel_sha256"], trial.boot["initrd_sha256"]) for trial in trials if trial.arch == arch}
            if len(inputs) != 1:
                raise ValueError("measured trials on one architecture require identical boot pins")
    return sha256(data).hexdigest(), trials, declared, selected, measured


def approve(trials, bundles):
    checked = {}
    modules = set()
    for trial in trials:
        bundle = bundles.get(trial.arch)
        if bundle is None:
            raise ValueError(f"{trial.arch} trials require a native bundle")
        if trial.arch not in checked:
            native = boot_bundle(bundle, trial.bundle_sha256, verify_files=True)
            if native.arch != trial.arch:
                raise ValueError("trial bundle architecture differs")
            workload = "text_words" if trial.counts is None else "local_rank"
            model = native.identity.get(workload)
            if model is None:
                raise ValueError(f"{native.arch} release lacks the measured {workload} module")
            checked[native.arch] = native.identity | {"kernel_sha256": native.kernel_sha256,
                                                     "initrd_sha256": native.initrd_sha256}
            modules.add(model["sha256"])
        approved = checked[trial.arch]
        if trial.bundle_sha256 != approved["manifest_sha256"]:
            raise ValueError("trials on one platform must use the approved release")
        if trial.boot is not None and (approved.get("offline_goal_policy") != 1
                                      or any(approved[key] != value for key, value in trial.boot.items())):
            raise ValueError("the trial boot pins or offline policy differ from its release")
    if len(modules) != 1:
        raise ValueError("rank trials must use identical portable module bytes")
    module, = modules
    return module, checked


def admit_file(directory, selected):
    if directory is None:
        raise ValueError("executing a file experiment requires --tree-from-machine")
    base, approval = approved_tree_seed(directory, selected["tree_sha256"])
    if "backup_sha256" in selected and approval.get("backup_sha256") != selected["backup_sha256"]:
        raise ValueError("the approved rank input differs from its pinned archive")
    data = base.files.get(selected["guest_path"].encode("ascii"))
    if data is None or len(data) > 40 or sha256(data).hexdigest() != selected["sha256"]:
        raise ValueError("the approved rank input differs from its file pin or 40-byte limit")
    return {"directory": directory, "input": selected, "bytes": len(data),
            "words": len(re.findall(rb"[\x21-\xff]+", data)), "approval": approval}


def measure(trial, bundle, module, directory, resources, boot, source):
    record = directory / trial.name
    command = [sys.executable, "-B", PLATFORM / "host_bridge.py",
               "--arch", trial.arch, "--accel", trial.accel, "--standalone",
               "--bundle", bundle, "--bundle-sha256", trial.bundle_sha256,
               "--lease-ms", "12000", "--machine-dir", record]
    if source is None:
        command.extend(["--run-goal", "local-rank", "--rank-result", "--rank-counts", *map(str, trial.counts)])
    else:
        selected = source["input"]
        command.extend(["--run-goal", "measure-input", "--input-metric", "words",
                        "--tree-from-machine", source["directory"], "--tree-sha256", selected["tree_sha256"],
                        "--tree-file", selected["guest_path"]])
    if resources:
        command.extend(["--systemd-resources", "--max-tasks", str(HOST_LIMITS["pids_max"]),
                        "--memory-mib", str(HOST_LIMITS["memory_bytes"] // 1024**2),
                        "--cpu-percent", str(HOST_LIMITS["cpu_percent"])])
    started = monotonic_ns()
    result = run(command, capture_output=True, timeout=16, check=False)
    elapsed = monotonic_ns() - started
    if result.returncode:
        raise ValueError(f"rank trial {trial.name} ended with status {result.returncode}")
    return confirm_record(trial, record, module, resources, elapsed, boot, source, result.stdout)


def confirm_record(trial, directory, module, resources, elapsed, boot, source, stdout=None):
    data = read_regular(directory / "machine.json", 16384)
    receipt = decode_json(data)
    observed = confirm(trial, receipt, module, resources, elapsed, boot, source, stdout)
    return observed | {"machine_record_sha256": sha256(data).hexdigest()}


def valid_host_usage(usage):
    required = {"cpu_usec", "throttled_usec", "memory_limit_events", "oom_kills", "task_limit_events"}
    optional = {"peak_memory_bytes", "peak_tasks"}
    return (isinstance(usage, dict) and required <= usage.keys() <= required | optional
            and all(type(value) is int and value >= 0 for value in usage.values())
            and usage["cpu_usec"] > 0)


def confirm_input_approval(observed, expected):
    if observed == expected:
        return observed
    # Earlier machine records carry the approval identity and tree fields.
    legacy = {key: value for key, value in expected.items() if key not in ("source_machine_id", "backup_sha256")}
    if observed == legacy:
        return expected
    if observed.get("backup_sha256") is not None and observed | {"machine_id": expected["machine_id"]} == expected:
        return observed
    raise ValueError("the file trial's tree approval differs from the admitted input")


def confirm(trial, receipt, module, resources, elapsed, boot, source, stdout=None):
    goal = receipt["goal"]
    if source is None:
        output = public_rank_result(receipt)
        if goal["counts"] != list(trial.counts) or goal["read_bytes"] != goal["module_bytes"]:
            raise ValueError(f"rank trial {trial.name} differs from the admitted counts")
        workload = {"counts": goal["counts"], "score": goal["score"]}
    else:
        output = b""
        selected = source["input"]
        words = source["words"]
        approval = confirm_input_approval(receipt["input_tree"], source["approval"])
        if (receipt["state"] != "finished" or receipt["exit_status"] != 0
                or receipt["transport"] != "standalone" or receipt["broker_session"] is not None
                or receipt["storage"]["state"] != "unchanged"
                or goal["definition"] != "measure-input" or goal["state"] != "completed"
                or goal["metric"] != "words" or goal["private"] is not False
                or goal["tree_sha256"] != selected["tree_sha256"] or goal["input_sha256"] != selected["sha256"]
                or receipt["input_artifact"]["guest_path"] != selected["guest_path"]
                or goal["input_bytes"] != source["bytes"] or goal["measured_words"] != words
                or goal["read_bytes"] != goal["module_bytes"] + source["bytes"]
                or goal["result_sha256"] != sha256(words.to_bytes(4, "little")).hexdigest()):
            raise ValueError(f"rank trial {trial.name} differs from the approved word measurement")
        workload = {"input": selected, "word_count": words, "input_bytes": source["bytes"],
                    "approved_machine_id": approval["machine_id"], "source_machine_id": approval["source_machine_id"]}
        if "backup_sha256" in approval:
            workload["backup_sha256"] = approval["backup_sha256"]

    if trial.boot is not None:
        saved = receipt["input_tree"]
        if (saved.get("source_machine_id") != source["approval"]["source_machine_id"]
                or saved.get("backup_sha256") != source["input"]["backup_sha256"]):
            raise ValueError("measured machine receipt lacks its original archive identity")
    if boot.get("offline_goal_policy") == 1 and goal.get("egress_policy") != "offline":
        raise ValueError(f"rank trial {trial.name} lacks an offline goal confirmation")
    if (receipt["architecture"] != trial.arch or receipt["accelerator"] != trial.accel
            or receipt["release"]["manifest_sha256"] != trial.bundle_sha256
            or receipt["kernel_sha256"] != boot["kernel_sha256"]
            or receipt["initrd_sha256"] != boot["initrd_sha256"]
            or goal["module_sha256"] != module or goal["cpu_ns"] <= 0
            or stdout is not None and stdout != output):
        raise ValueError(f"rank trial {trial.name} differs from the admitted plan")
    host_usage = receipt.get("resource_usage") if resources else None
    if resources and (not valid_host_usage(host_usage) or receipt["cgroup"]["state"] != "released"):
        raise ValueError(f"rank trial {trial.name} did not finish its delegated accounting")
    if resources and receipt.get("resources") != HOST_LIMITS:
        raise ValueError(f"rank trial {trial.name} used different cgroup limits")
    lease_elapsed = receipt.get("lease_elapsed_ns")
    if lease_elapsed is not None and (type(lease_elapsed) is not int or lease_elapsed <= 0):
        raise ValueError("invalid measured machine lease duration")
    duration = {} if lease_elapsed is None else {"lease_elapsed_ns": lease_elapsed}
    policy = {"egress": "offline"} if boot.get("offline_goal_policy") == 1 else {}
    limits = {"host_limits": HOST_LIMITS} if resources else {}
    return {"name": trial.name, "architecture": trial.arch, "accelerator": trial.accel, **duration, **policy, **limits,
            **workload, "machine_id": receipt["machine_id"],
            "bundle_sha256": trial.bundle_sha256, "kernel_sha256": receipt["kernel_sha256"],
            "initrd_sha256": receipt["initrd_sha256"],
            "guest_cpu_ns": goal["cpu_ns"], "elapsed_ns": elapsed, "host_usage": host_usage,
            "result_sha256": goal["result_sha256"]}


def compare(results):
    groups = {}
    for trial in results:
        key = ("counts", tuple(trial["counts"])) if "counts" in trial else ("input_sha256", trial["input"]["sha256"])
        groups.setdefault(key, []).append(trial)
    comparisons = []
    for (field, value), trials in groups.items():
        digests = {trial["result_sha256"] for trial in trials}
        if len(digests) != 1:
            raise ValueError(f"rank result differs for admitted {field} {value}")
        if len(trials) > 1:
            comparisons.append({field: list(value) if field == "counts" else value,
                                "result_sha256": trials[0]["result_sha256"],
                                "trials": [trial["name"] for trial in trials]})
    return comparisons


def repeated_measurements(entries):
    platforms = {}
    for entry in entries:
        key = (entry["architecture"], entry["accelerator"])
        platforms.setdefault(key, []).append(entry)
    results = []
    for (arch, accel), trials in platforms.items():
        if len(trials) < 2:
            continue
        guest = [trial["guest_cpu_ns"] for trial in trials]
        lease = [trial["lease_elapsed_ns"] for trial in trials]
        host = [trial["host_usage"]["cpu_usec"] for trial in trials]
        results.append({"architecture": arch, "accelerator": accel, "trials": [trial["name"] for trial in trials],
                        "guest_cpu_ns": [min(guest), max(guest)], "lease_elapsed_ns": [min(lease), max(lease)],
                        "host_cpu_usec": [min(host), max(host)]})
    return results


def complete_trial(trial, bundles, module, directory, resources, boots, source):
    record = directory / trial.name
    if record.exists():
        read_status(record)
        return confirm_record(trial, record, module, resources, None, boots[trial.arch], source)
    return measure(trial, bundles[trial.arch], module, directory, resources, boots[trial.arch], source)


def execute(trials, bundles, module, directory, workers, resources, boots, source):
    def launch(trial):
        return complete_trial(trial, bundles, module, directory, resources, boots, source)

    started = monotonic_ns()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(launch, trials))
    return {"workers": workers, "elapsed_ns": monotonic_ns() - started,
            "trials": results, "comparisons": compare(results)}


def write_record(directory, name, data):
    output = directory / name
    with NamedTemporaryFile(dir=directory, delete=False) as pending:
        temporary = Path(pending.name)
        try:
            pending.write(data)
            pending.flush()
            os.fsync(pending.fileno())
            os.replace(temporary, output)
            sync_directory(directory)
        finally:
            temporary.unlink(missing_ok=True)


def report_bytes(report):
    return json.dumps(report, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def private_directory(directory):
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("expected a private, owner-controlled experiment directory")


def run_experiment(options, report, trials, bundles, module, boots, source):
    directory = options.output.absolute()
    if options.resume:
        private_directory(directory)
    else:
        directory.mkdir(mode=0o700)
        sync_directory(directory.parent)
    lock = directory / "experiment.lock"
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
    if not options.resume:
        flags |= os.O_CREAT | os.O_EXCL
    with os.fdopen(os.open(lock, flags, 0o600), "rb") as owner:
        if not stat.S_ISREG(os.fstat(owner.fileno()).st_mode):
            raise ValueError("expected a regular experiment lock")
        flock(owner, LOCK_EX | LOCK_NB)
        identity = {"version": 1, **report, "resources": options.resources}
        if options.resume:
            if decode_json(read_regular(directory / "plan.json", MAX_PLAN_BYTES)) != identity:
                raise ValueError("experiment plan or resource mode differs")
            if (directory / "report.json").exists():
                raise ValueError("the experiment already has a completed report")
        else:
            write_record(directory, "plan.json", json.dumps(identity, sort_keys=True).encode())
        approved = report.copy()
        report.update(execute(trials, bundles, module, directory, options.workers, options.resources, boots, source))
        if report.get("measured_resources") is True:
            report["repeated_measurements"] = repeated_measurements(report["trials"])
        encoded = report_bytes(report)
        report_pin = sha256(encoded).hexdigest()
        verify_report(report, report_pin, approved, trials, boots, source)
        write_record(directory, "report.json", encoded)
        report["report_sha256"] = report_pin


def load_report(path, expected):
    data = read_regular(path, 16384)
    if sha256(data).hexdigest() != expected:
        raise ValueError("rank report SHA-256 differs")
    record = decode_json(data)
    if not isinstance(record, dict):
        raise ValueError("expected a rank report object")
    return record


def verify_report(confirmed, expected, report, trials, boots=None, source=None):
    if ("measured_resources" in confirmed and confirmed["measured_resources"] is not True
            or confirmed.get("shard") != report.get("shard")
            or any(confirmed.get(field) != value for field, value in report.items())):
        raise ValueError("rank report differs from the approved experiment")
    if "source_reports" in confirmed:
        sources = confirmed["source_reports"]
        if (not isinstance(sources, list) or not 2 <= len(sources) <= len(trials)
                or any(not isinstance(pin, str) or not DIGEST.fullmatch(pin) for pin in sources)
                or len(set(sources)) != len(sources) or "shard" in confirmed
                or {"workers", "elapsed_ns"} & confirmed.keys()):
            raise ValueError("invalid pinned rank shard sources")
    else:
        workers, elapsed = confirmed.get("workers"), confirmed.get("elapsed_ns")
        if type(workers) is not int or workers not in (1, 2) or type(elapsed) is not int or elapsed <= 0:
            raise ValueError("invalid rank report execution measurements")
    entries = confirmed["trials"]
    if not isinstance(entries, list) or len(entries) != len(trials):
        raise ValueError("rank report has missing or extra trials")
    machines = set()
    for trial, receipt in zip(trials, entries, strict=True):
        selected = report.get("input")
        if selected is None:
            value = receipt["score"]
            workload_matches = receipt["counts"] == list(trial.counts)
            minimum, maximum = -(2**31), 2**31 - 1
        else:
            value = receipt["word_count"]
            workload_matches = receipt["input"] == selected
            minimum, maximum = 0, 20
            if "approved_machine_id" in receipt:
                identifier = receipt["approved_machine_id"]
                length = receipt["input_bytes"]
                workload_matches &= (isinstance(identifier, str) and re.fullmatch(r"[a-f0-9]{32}", identifier)
                                     is not None and type(length) is int and 0 <= length <= 40)
                if type(length) is int:
                    maximum = min(maximum, (length + 1) // 2)
            if "source_machine_id" in receipt:
                origin = receipt["source_machine_id"]
                workload_matches &= isinstance(origin, str) and re.fullmatch(r"[a-f0-9]{32}", origin) is not None
            if "backup_sha256" in receipt:
                backup = receipt["backup_sha256"]
                workload_matches &= (isinstance(backup, str) and DIGEST.fullmatch(backup) is not None
                                     and "source_machine_id" in receipt and "approved_machine_id" in receipt)
            if "backup_sha256" in selected:
                workload_matches &= receipt.get("backup_sha256") == selected["backup_sha256"]
            if source is not None:
                approval = source["approval"]
                workload_matches &= (value == source["words"]
                                     and receipt.get("input_bytes", source["bytes"]) == source["bytes"])
                if "source_machine_id" in receipt:
                    workload_matches &= (receipt["source_machine_id"] == approval["source_machine_id"]
                                         and receipt.get("backup_sha256") == approval.get("backup_sha256"))
        machine = receipt["machine_id"]
        host_usage = receipt.get("host_usage")
        elapsed = receipt.get("elapsed_ns")
        lease = receipt.get("lease_elapsed_ns")
        if trial.boot is not None and (
                receipt.get("egress") != "offline" or lease is None or host_usage is None
                or receipt.get("host_limits") != HOST_LIMITS or receipt.get("machine_record_sha256") is None):
            raise ValueError("the pinned trial is missing measured lease, resource or policy evidence")
        if "host_limits" in receipt and (receipt["host_limits"] != HOST_LIMITS or host_usage is None):
            raise ValueError("the rank report does not match the delegated resource limits")
        if ((host_usage is not None and not valid_host_usage(host_usage))
                or (elapsed is not None and (type(elapsed) is not int or elapsed <= 0))
                or (lease is not None and (type(lease) is not int or lease <= 0))):
            raise ValueError("the rank trial has invalid resource measurements")
        record_pin = receipt.get("machine_record_sha256")
        if "machine_record_sha256" in receipt and (not isinstance(record_pin, str) or not DIGEST.fullmatch(record_pin)):
            raise ValueError("invalid machine receipt measurement")
        boot = (boots or {}).get(trial.arch)
        initrd = receipt.get("initrd_sha256")
        if trial.boot is not None and any(receipt.get(key) != value for key, value in trial.boot.items()):
            raise ValueError("the pinned trial boot differs from the measured report")
        if "egress" in receipt and receipt["egress"] != "offline":
            raise ValueError("rank report lacks the approved offline policy")
        if (("initrd_sha256" in receipt and (not isinstance(initrd, str) or not DIGEST.fullmatch(initrd)))
                or boot is not None and (receipt.get("kernel_sha256") != boot["kernel_sha256"]
                                         or initrd is not None and initrd != boot["initrd_sha256"])):
            raise ValueError("rank report boot inputs differ from the approved release")
        if (type(value) is not int or not minimum <= value <= maximum or not workload_matches
                or not isinstance(machine, str) or not re.fullmatch(r"[a-f0-9]{32}", machine) or machine in machines
                or receipt["name"] != trial.name or receipt["bundle_sha256"] != trial.bundle_sha256
                or receipt["architecture"] != trial.arch or receipt["accelerator"] != trial.accel
                or type(receipt["guest_cpu_ns"]) is not int or receipt["guest_cpu_ns"] <= 0
                or not DIGEST.fullmatch(receipt["kernel_sha256"])
                or receipt["result_sha256"] != sha256(value.to_bytes(4, "little", signed=True)).hexdigest()):
            raise ValueError("rank report trial attribution differs")
        machines.add(machine)
    if confirmed["comparisons"] != compare(entries):
        raise ValueError("rank report comparisons differ")
    if "repeated_measurements" in confirmed and (report.get("measured_resources") is not True
            or confirmed["repeated_measurements"] != repeated_measurements(entries)):
        raise ValueError("the repeated platform measurements differ from their trials")
    return confirmed | {"report_sha256": expected}


def verify_machine_records(directories, trials, report, source):
    if len(directories) > len(trials):
        raise ValueError("too many machine receipt directories")
    directories = [directory.absolute() for directory in directories]
    for directory in directories:
        private_directory(directory)
    for trial, receipt in zip(trials, report["trials"], strict=True):
        matches = [directory / trial.name for directory in directories if os.path.lexists(directory / trial.name)]
        if len(matches) != 1:
            raise ValueError(f"expected one local machine receipt for {trial.name}")
        directory, = matches
        private_directory(directory)
        boot = trial.boot | {"offline_goal_policy": 1}
        local = confirm_record(trial, directory, report["module_sha256"], True,
                               receipt.get("elapsed_ns"), boot, source)
        if local != receipt:
            raise ValueError(f"the local machine receipt for {trial.name} differs from the pinned report")


def shard_trials(trials, index, total):
    if not 1 <= total <= len(trials) or not 0 <= index < total:
        raise ValueError("rank shard requires a zero-based index below its shard count")
    return trials[index::total]


def merge_reports(inputs, report, trials):
    total = len(inputs)
    if not 2 <= total <= len(trials):
        raise ValueError("merge requires one report per shard")
    pinned = {}
    seen_machines = set()
    merged = {}
    for path, digest in inputs:
        record = load_report(Path(path), digest)
        shard = record.get("shard")
        if (not isinstance(shard, dict) or set(shard) != {"index", "total"}
                or type(shard["index"]) is not int or type(shard["total"]) is not int
                or shard["total"] != total):
            raise ValueError("rank report shard count differs")
        index = shard["index"]
        subset = shard_trials(trials, index, total)
        if index in pinned:
            raise ValueError("duplicate rank report shard")
        verify_report(record, digest, report | {"shard": shard}, subset)
        pinned[index] = digest
        for result in record["trials"]:
            machine = result["machine_id"]
            if machine in seen_machines:
                raise ValueError("a machine receipt occurs in more than one shard")
            seen_machines.add(machine)
            merged[result["name"]] = result
    entries = [merged[trial.name] for trial in trials]
    result = report | {"source_reports": [pinned[i] for i in range(total)],
                       "trials": entries, "comparisons": compare(entries)}
    if report.get("measured_resources") is True:
        result["repeated_measurements"] = repeated_measurements(entries)
    verify_report(result, sha256(report_bytes(result)).hexdigest(), report, trials)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("--rv64-bundle", type=Path)
    parser.add_argument("--amd64-bundle", type=Path)
    parser.add_argument("--output", type=Path, help="execute into a new private experiment directory")
    parser.add_argument("--tree-from-machine", type=Path, help="use a re-approved native tree in a file experiment")
    parser.add_argument("--workers", type=int, choices=(1, 2), default=1)
    parser.add_argument("--resources", action="store_true", help="measure each delegated machine cgroup")
    parser.add_argument("--resume", action="store_true", help="reuse confirmed runs in the exact incomplete experiment")
    parser.add_argument("--verify-report", type=Path, help="verify a saved result against the approved plan")
    parser.add_argument("--report-sha256")
    parser.add_argument("--verify-records", type=Path, action="append",
                        help="verify the measured machine receipts from this local run directory")
    parser.add_argument("--shard", nargs=2, type=int, metavar=("INDEX", "TOTAL"),
                        help="run one deterministic zero-based partition of the plan")
    parser.add_argument("--merge-report", action="append", nargs=2, metavar=("FILE", "SHA256"),
                        help="verify and merge one report per planned shard")
    parser.add_argument("--merge-output", type=Path, help="retain the merged receipt in a new private directory")
    options = parser.parse_args()
    if options.resume and options.output is None:
        parser.error("--resume requires the existing --output directory")
    if bool(options.verify_report) != bool(options.report_sha256) or options.verify_report and options.output:
        parser.error("verify a saved report with its SHA-256 and without --output")
    if options.verify_records and (options.verify_report is None or options.tree_from_machine is None):
        parser.error("--verify-records requires a pinned report and approved file input")
    if options.merge_output and not options.merge_report:
        parser.error("--merge-output requires --merge-report")
    if options.merge_report and (options.output or options.verify_report or options.shard):
        parser.error("merge reports independently of local execution")
    bundles = {name: path.resolve() for name, path in (
        ("rv64", options.rv64_bundle), ("amd64", options.amd64_bundle),
    ) if path is not None}
    try:
        plan_sha256, trials, declared, selected, measured = read_plan(options.plan)
        if measured:
            options.resources = True
        elif options.verify_records:
            raise ValueError("local machine receipts require a measured file plan")
        if selected is None and options.tree_from_machine is not None:
            raise ValueError("--tree-from-machine requires a file experiment plan")
        source = None
        if selected is not None and (options.output or options.tree_from_machine):
            source = admit_file(options.tree_from_machine, selected)
        if options.merge_report:
            if declared is None:
                raise ValueError("merging shards requires the approved plan module SHA-256")
            root = {"plan_sha256": plan_sha256, "module_sha256": declared}
            if measured:
                root["measured_resources"] = True
            if selected is not None:
                root["input"] = selected
            merged = merge_reports(options.merge_report, root, trials)
            if options.merge_output:
                directory = options.merge_output.absolute()
                directory.mkdir(mode=0o700)
                sync_directory(directory.parent)
                encoded = report_bytes(merged)
                write_record(directory, "report.json", encoded)
                merged["report_sha256"] = sha256(encoded).hexdigest()
            print(json.dumps(merged, sort_keys=True))
            return
        report = {"plan_sha256": plan_sha256}
        if measured:
            report["measured_resources"] = True
        if selected is not None:
            report["input"] = selected
        if options.shard:
            if declared is None:
                raise ValueError("a distributed shard requires an explicit plan module SHA-256")
            index, total = options.shard
            trials = shard_trials(trials, index, total)
            report["shard"] = {"index": index, "total": total}
        boots = {}
        if options.verify_report is not None and declared is not None and not bundles:
            module = declared
        else:
            module, boots = approve(trials, bundles)
        if declared is not None and declared != module:
            raise ValueError("native release module SHA-256 differs from the rank plan")
        report["module_sha256"] = module
        if options.verify_report is not None:
            report = verify_report(load_report(options.verify_report, options.report_sha256),
                                   options.report_sha256, report, trials, boots, source)
            if options.verify_records:
                verify_machine_records(options.verify_records, trials, report, source)
        elif options.output is None:
            report["trials"] = [trial.name for trial in trials]
        else:
            run_experiment(options, report, trials, bundles, module, boots, source)
        print(json.dumps(report, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, RecursionError, TimeoutExpired) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
