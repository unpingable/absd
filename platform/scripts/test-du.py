#!/usr/bin/env python3
"""Host checks for the installed apparent-size walker."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix="absd-du-host-") as temporary:
    work = Path(temporary)
    binary = work / "du"
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", str(root / "src/bin/du.rs"),
                    "-o", str(binary)], check=True)
    tree = work / "-tree"
    (tree / "sub").mkdir(parents=True)
    (tree / "file").write_bytes(b"one")
    (tree / "sub/second").write_bytes(b"12345")
    (tree / "sub/alias").hardlink_to(tree / "file")
    (tree / "sub/loop").symlink_to(tree, target_is_directory=True)

    def run(*args):
        return subprocess.run([binary, *args], cwd=work, capture_output=True, timeout=10)

    result = run("-sb", "--", "-tree")
    assert (result.returncode, result.stdout, result.stderr) == (0, b"8\t-tree\n", b""), result
    result = run("-ab", "--", "-tree")
    assert result.returncode == 0 and b"5\t-tree/sub/second\n" in result.stdout, result
    assert b"loop" not in result.stdout and result.stdout.endswith(b"8\t-tree\n"), result
    result = run("-k", "--", "-tree")
    assert result.returncode == 0 and result.stdout.endswith(b"1\t-tree\n"), result
    (tree / "big").write_bytes(b"x" * 1536)
    assert run("-sh", "--", "-tree").stdout == b"1.5K\t-tree\n"
    assert run("-shb", "--", "-tree").stdout == b"1544\t-tree\n"
    result = run("-sb", "absent", "./-tree")
    assert result.returncode == 1 and b"absent" in result.stderr, result
    assert result.stdout == b"1544\t./-tree\n", result
    assert run("-x").returncode == 2
print("du host controls passed")
