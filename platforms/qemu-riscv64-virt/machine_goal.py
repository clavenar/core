"""Drive one bounded native goal through the boot shell of a leased machine."""

import os
import re
from select import select

PROMPT = b"\x1b[32mclsh> \x1b[0m"
HANDLE = rb"0x[0-9a-f]{16}"
CREATED = rb"(?m)^goal created (?P<goal_id>" + HANDLE + rb")\r?$"
LAUNCHED = rb"(?m)^agent=" + HANDLE + rb" child=(?P<child_id>" + HANDLE + rb")\r?$"


class MachineGoal:
    def __init__(self):
        # The boot shell owns the scope, hello stages the granted bytes, and
        # echo independently reviews the change before the durable commit.
        self.steps = (
            (None, b"durable rename journal ready"),
            ("mkdir /work", rb"(?m)^mkdir /work\r?$"),
            ("goal create --durable --publish-under /work --replacement-bytes 8 --require-rename-review echo", CREATED),
            ("goal grant-create note.txt approved", b"creation granted"),
            ("agent run hello --stage-create", LAUNCHED),
            ("wait hello", b"hello exited 0x0000000000000000"),
            ("goal diff --via echo", b"ready to commit"),
            ("goal commit", b"creation committed"),
            ("goal close", b"goal closed"),
        )
        self.index = 0
        self.buffer = bytearray()
        self.receipt = {"definition": "publish-note", "state": "running", "steps_completed": 0}

    def advance(self, worker, timeout):
        if self.receipt["state"] != "running" or not select([worker.stdout], [], [], timeout)[0]:
            return
        data = os.read(worker.stdout.fileno(), 4096)
        self.buffer.extend(data)
        if not data or len(self.buffer) > 32768:
            raise ValueError("incomplete goal response")
        if PROMPT not in self.buffer:
            return
        response, _, remainder = self.buffer.partition(PROMPT)
        match = re.search(self.steps[self.index][1], response)
        if match is None:
            raise ValueError("guest did not confirm the requested goal step")
        self.receipt.update({key: value.decode("ascii") for key, value in match.groupdict().items()})
        self.index += 1
        self.receipt["steps_completed"] = self.index
        self.buffer = remainder
        if self.index == len(self.steps):
            worker.stdin.write(b"\x01x")  # Exit the private QEMU serial multiplexer.
            self.receipt["state"] = "completed"
        else:
            worker.stdin.write(self.steps[self.index][0].encode("ascii") + b"\n")
        worker.stdin.flush()
