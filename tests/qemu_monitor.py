"""A local QMP connection for native QEMU acceptance checks."""

from contextlib import contextmanager
import json
import socket


@contextmanager
def qmp_session(path):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as control:
        control.settimeout(2)
        control.connect(str(path))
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


def block_stats(command, device):
    return next(node["stats"] for node in command("query-blockstats") if node.get("device") == device)
