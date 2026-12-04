"""Talk to the monitor of a native QEMU guest."""

from contextlib import contextmanager
from hashlib import sha256
import json
import re
import socket

from qemu_native import RV64_VECTOR_WIDTHS


QEMU_CPU_TARGETS = {"rv64": "riscv64", "amd64": "x86_64"}


@contextmanager
def qmp_session(path):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as control:
        control.settimeout(2)
        control.connect(str(path))
        with qmp_connection(control) as command:
            yield command


@contextmanager
def qmp_connection(control):
    control.settimeout(2)
    with control.makefile("rb") as stream:
        def receive():
            return json.loads(stream.readline(65536))

        if "QMP" not in receive():
            raise RuntimeError("the QEMU monitor did not send its greeting")

        def command(name, **arguments):
            request = {"execute": name, "arguments": arguments, "id": name}
            control.sendall(json.dumps(request).encode() + b"\n")
            for _ in range(32):
                reply = receive()
                if reply.get("id") != name:
                    continue
                if "error" in reply:
                    raise RuntimeError(f"QMP {name} failed: {reply['error']}")
                return reply["return"]
            raise RuntimeError(f"QMP {name} did not return")

        command("qmp_capabilities")
        yield command


def approved_qemu_cpu(measurement, arch):
    target = QEMU_CPU_TARGETS.get(arch)
    if (target is None or not isinstance(measurement, dict)
            or set(measurement) - {"rv64_vector_bits"} != {"target", "model", "sha256"}
            or measurement["target"] != target
            or not isinstance(measurement["model"], str)
            or re.fullmatch(r"[a-zA-Z0-9._+-]{1,80}", measurement["model"]) is None
            or not isinstance(measurement["sha256"], str) or re.fullmatch(r"[0-9a-f]{64}", measurement["sha256"]) is None):
        raise ValueError("The snapshot has an invalid QEMU CPU measurement")
    if "rv64_vector_bits" in measurement:
        bits = measurement["rv64_vector_bits"]
        if arch != "rv64" or type(bits) is not int or bits not in RV64_VECTOR_WIDTHS:
            raise ValueError("The snapshot has an invalid RV64 vector width")
    return measurement


def qemu_cpu_measurement(command, arch):
    cpus = command("query-cpus-fast")
    if len(cpus) != 1 or cpus[0].get("cpu-index") != 0 or cpus[0].get("target") != QEMU_CPU_TARGETS[arch]:
        raise ValueError("The QEMU monitor did not identify one CPU of the approved architecture")
    path = cpus[0]["qom-path"]

    def property_value(name):
        return command("qom-get", path=path, property=name)

    model = property_value("type")
    vector_bits = None
    if arch == "amd64":
        identity = {field: property_value(field) for field in ("family", "model", "stepping", "vendor", "level", "xlevel")}
        words = property_value("feature-words")
        if not isinstance(words, list) or not words:
            raise ValueError("The QEMU CPU lacks measured CPUID feature words")
        identity["feature_words"] = sorted(words, key=lambda word: json.dumps(word, sort_keys=True))
    else:
        expanded = command("query-cpu-model-expansion", type="full", model={"name": model.removesuffix("-riscv-cpu")})
        identity = {"expanded": expanded["model"]["props"],
                    "privilege_spec": property_value("priv_spec"),
                    "vector_spec": property_value("vext_spec"),
                    "vector_bits": property_value("vlen"), "element_bits": property_value("elen"),
                    "vendor": property_value("mvendorid"), "architecture": property_value("marchid"),
                    "implementation": property_value("mimpid")}
        if property_value("v") is True:
            identity["vector_enabled"] = True
            vector_bits = identity["vector_bits"]
    payload = json.dumps(identity, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    measurement = {"target": cpus[0]["target"], "model": model, "sha256": sha256(payload).hexdigest()}
    if vector_bits is not None:
        measurement["rv64_vector_bits"] = vector_bits
    return approved_qemu_cpu(measurement, arch)


def block_stats(command, device):
    return next(node["stats"] for node in command("query-blockstats") if node.get("device") == device)
