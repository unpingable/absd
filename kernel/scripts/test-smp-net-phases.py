"""Exercise the real platform phase selector without a build or guest."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import runpy
import sys
from tempfile import TemporaryDirectory

root = Path(__file__).resolve().parent
api = runpy.run_path(str(root / "smp-net-matrix.py"))
platform = Path(sys.argv[1]).resolve() / "scripts/net-matrix.py"
p = object.__new__(api["Producer"])
p.platform_script = platform
p.matrix = api["load_net_matrix"](platform)
p.kernel = p.elf = platform.parent
with TemporaryDirectory() as work:
    p.work = work
    seen = []
    p.matrix.run_frames = lambda *a, link_down=False: seen.append("linkdown" if link_down else "frames")
    p.matrix.run_tcp = lambda *a: seen.append("tcp")
    p.matrix.run_dead_nic = lambda *a: seen.append("deadnic")
    for requested in (["frames", "tcp"], ["frames"], ["tcp"]):
        seen.clear()
        with redirect_stdout(StringIO()):
            p.run(set(requested))
        if seen != requested:
            raise SystemExit(f"requested {requested}, dispatched {seen}")
