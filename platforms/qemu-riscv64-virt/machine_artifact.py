"""Host representation of the bounded native full-tree journal image."""

from struct import unpack_from
from typing import NamedTuple
from zlib import crc32

# Sector zero is the format header. Two four-sector slots hold successive commits.
EMPTY_TREE = b"CLVRNM07".ljust(9 * 512, b"\0")



class Record(NamedTuple):
    generation: int
    checksum: int
    payload: bytes


def latest_tree(image):
    if len(image) != len(EMPTY_TREE) or image[:512] != EMPTY_TREE[:512]:
        raise ValueError("invalid full-tree journal header")
    slots = []
    for index in range(2):
        slot = image[512 + index * 2048:512 + (index + 1) * 2048]
        if not any(slot):
            continue
        version, length, generation = unpack_from("<IIQ", slot)
        footer, checksum = unpack_from("<QI", slot, 2036)
        end = 16 + length
        if (version != 4 or not generation or generation % 2 == index or end > 2036
                or any(slot[end:2036]) or footer != generation or checksum != crc32(slot[:-4])):
            raise ValueError("unconfirmed full-tree journal slot")
        slots.append(Record(generation, checksum, slot[16:end]))
    slots.sort(key=lambda slot: slot.generation)
    if len(slots) == 2 and slots[0].generation + 1 != slots[1].generation:
        raise ValueError("inconsistent full-tree journal history")
    return slots[-1] if slots else None


def read_tree(path):
    with path.open("rb") as source:
        return latest_tree(source.read(len(EMPTY_TREE) + 1))
