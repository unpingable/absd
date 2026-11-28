#!/usr/bin/env python3
"""Exercise real build.rs validation against a synthetic source-binding fixture."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

root_source = Path(__file__).resolve().parents[1]
make_db = subprocess.run(["make", "-qp"], cwd=root_source, capture_output=True,
                         text=True, timeout=10)
assert "\n.DEFAULT_GOAL := provenance-check\n" in make_db.stdout, "bare make default goal changed"

binary = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(prefix="absd-headroom-check-") as tmp:
    root = Path(tmp)
    (root / "user/src/bin").mkdir(parents=True)
    (root / "budgets").mkdir()
    source = root / "user/src/bin/init.rs"
    source.write_text("// Synthetic binding fixture; never compiled or measured.\n")
    listing = subprocess.check_output(["sha256sum", "user/src/bin/init.rs"], cwd=root)
    digest = subprocess.check_output(["sha256sum"], input=listing).decode().split()[0]
    budget = root / "budgets/served-init-headroom.toml"
    budget.write_text("""# Synthetic parser fixture, no measured-runtime claim.
ram_mib = 256
admitted_used = 58
startup_peak = 63
steady_peak = 63
life_peak = 63
margin = 10
headroom = 15
evidence = "synthetic host fixture"
evidence_sha256 = "{zeros}"
margin_reason = "synthetic host fixture"
init_sources_sha256 = "{digest}"
""".format(zeros="0"*64, digest=digest))
    def run():
        return subprocess.run([str(binary), "--check-served-init-headroom"],
                              cwd=root, env={"PATH": os.environ["PATH"]},
                              capture_output=True, text=True, timeout=10)
    fresh = run()
    assert fresh.returncode == 0, fresh.stderr
    assert "INIT HEADROOM SOURCE BINDING OK" in fresh.stdout, fresh.stdout
    source.write_text(source.read_text() + "// Changed after fixture binding.\n")
    stale = run()
    assert stale.returncode != 0 and "sources changed since the measurement" in stale.stderr, stale.stderr
    # Restore the exact bound bytes, then test the real numeric guard too.
    source.write_text("// Synthetic binding fixture; never compiled or measured.\n")
    budget.write_text(budget.read_text().replace("headroom = 15", "headroom = 14"))
    wrong = run()
    assert wrong.returncode != 0 and "refused" in wrong.stderr, wrong.stderr
print("INIT HEADROOM CHECK: fresh binding PASS; changed source refused; wrong derivation refused")
