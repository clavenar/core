"""Execute one approved Hosted model operation with the native provider adapter."""

import json
from pathlib import Path
import re
import sys

# The daemon uses isolated Python mode. Load only the packaged bridge modules.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "platforms" / "qemu-riscv64-virt"))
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


def main():
    operation, workflow, name, raw_port = sys.argv[1:]
    if operation != "plan":
        raise ValueError("unsupported broker operation")
    print(json.dumps(plan(workflow, name, int(raw_port))), flush=True)


if __name__ == "__main__":
    main()
