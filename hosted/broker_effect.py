"""Execute one approved Hosted operation with the native provider adapters."""

import json
from pathlib import Path
import re
import sys

# The daemon uses isolated Python mode. Load only the packaged bridge modules.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "platforms" / "qemu-riscv64-virt"))
from mcp_backend import search_fixture
from ollama_backend import GREETING_MESSAGES, choose_action


def plan(workflow, model, port):
    if workflow != "find-greeting@2" or not re.fullmatch(r"[a-zA-Z0-9._:-]{1,128}", model):
        raise ValueError("unapproved workflow or model identifier")
    if not 1 <= port <= 65535:
        raise ValueError("invalid loopback provider port")

    measured = choose_action(model, port, GREETING_MESSAGES)
    if measured is None:
        return {"outcome": "unknown"}

    decision, usage = measured
    result = {"prompt_tokens": usage.prompt_tokens, "generation_tokens": usage.generation_tokens}
    if decision in ("search", "skip"):
        result["action"] = decision
    return {"outcome": "measured", "result": result}


def search(workflow, operation_id, port):
    if workflow != "find-greeting@2" or not re.fullmatch(r"[a-f0-9]{32}/[a-f0-9]{32}", operation_id):
        raise ValueError("unapproved workflow or tool operation ID")
    if not 1 <= port <= 65535:
        raise ValueError("invalid loopback provider port")

    measured = search_fixture(port, operation_id)
    if measured is None:
        return {"outcome": "unknown"}
    result = {"used_calls": measured.used_calls}
    if measured.text is not None:
        result["text"] = measured.text.decode("ascii")
    return {"outcome": "measured", "result": result}


def main():
    operation, workflow, name, raw_port = sys.argv[1:]
    functions = {"plan": plan, "search": search}
    print(json.dumps(functions[operation](workflow, name, int(raw_port))), flush=True)


if __name__ == "__main__":
    main()
