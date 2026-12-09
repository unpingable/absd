#!/usr/bin/env python3
"""Omit Awk's SIGFPE registration on the ABSD target."""
from pathlib import Path
import sys

path = Path(sys.argv[1])
source = path.read_text()
for anchor in (
    "static noreturn void fpecatch",
    "/* Can this work with recursive calls?",
    "#ifdef SA_SIGINFO\n\t{\n\t\tstruct sigaction",
    "\t/*signal(SIGSEGV",
):
    if source.count(anchor) != 1:
        sys.exit(f"awk: expected exactly one adaptation anchor: {anchor!r}")
    directive = "#endif\n" if anchor.startswith(("/*", "\t/*")) else "#ifndef ABSD_AWK\n"
    source = source.replace(anchor, directive + anchor)
path.write_text(source)
