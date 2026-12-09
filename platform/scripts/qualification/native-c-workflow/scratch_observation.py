"""Candidate single traversal for the native C scratch witness."""
from collections import Counter
import os
import re


def find_arguments(root):
    # Two prints identify a regular file. All other objects print once.
    return ["find", os.fspath(root), "-type", "f", "-print", "-print", "-o", "-print"]


def regular_scratch_members(root, output):
    root = os.fspath(root)
    counts = Counter(output.decode("ascii").splitlines())
    if counts.pop(root, 0) != 1 or not counts:
        raise ValueError("missing scratch root or members")
    members = []
    for path, occurrences in counts.items():
        name = path.removeprefix(root + "/")
        if occurrences != 2:
            raise ValueError("scratch entry is not a regular file")
        if re.fullmatch(r"[1-9][0-9]*-[0-9a-f]{8}\.bc\.tmp", name):
            # Allowed by name only: the front end stages bitcode under this name before publishing it.
            continue
        if not re.fullmatch(r"[0-9]+\.(?:bc|o)", name):
            raise ValueError("scratch entry is not an exact compiler member")
        members.append(name)
    if not members:
        raise ValueError("missing a numbered bitcode or object")
    return members
