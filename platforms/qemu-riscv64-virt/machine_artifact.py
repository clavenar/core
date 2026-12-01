"""Host representation of the bounded native full-tree journal image."""

# Sector zero is the format header. Two four-sector slots hold successive commits.
EMPTY_TREE = b"CLVRNM07".ljust(9 * 512, b"\0")
