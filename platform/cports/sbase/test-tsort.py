"""Exercise the pinned sorter against dependency order and invalid input."""
from pathlib import Path
import subprocess
import sys
import tempfile


program = Path(sys.argv[1]).resolve(strict=True)
graph = b"source object\nheader object\nobject program\nsource object\nlonely lonely"


def run(arguments, data=b""):
    return subprocess.run([program, *arguments], input=data, capture_output=True, timeout=5)


def check_order(result):
    assert result.returncode == 0 and not result.stderr, result
    nodes = result.stdout.splitlines()
    assert sorted(nodes) == [b"header", b"lonely", b"object", b"program", b"source"], nodes
    assert nodes.index(b"source") < nodes.index(b"object") < nodes.index(b"program"), nodes
    assert nodes.index(b"header") < nodes.index(b"object"), nodes


check_order(run([], graph))
check_order(run(["-"], graph))
with tempfile.TemporaryDirectory(prefix="sbase-tsort-") as directory:
    graph_file = Path(directory) / "graph"
    graph_file.write_bytes(graph)
    check_order(run([graph_file]))
    missing = run([Path(directory) / "absent"])
    assert missing.returncode == 2 and not missing.stdout and b"fopen" in missing.stderr, missing

empty = run([], b" \n\t")
assert empty.returncode == 0 and not empty.stdout and not empty.stderr, empty
cycle = run([], b"source object\nobject source\n")
assert cycle.returncode == 1 and b"loop detected" in cycle.stderr, cycle
unpaired = run([], b"source object\nprogram\n")
assert unpaired.returncode == 2 and not unpaired.stdout and b"odd number of tokens" in unpaired.stderr, unpaired

print("SBASE TSORT HOST OK: dependency order, duplicate edges, singleton, input sources and refusals")
