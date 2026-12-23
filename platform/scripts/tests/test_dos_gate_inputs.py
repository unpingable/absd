#!/usr/bin/env python3
"""Exercise the DOS entry points before any archive can be consumed."""
import argparse
import os
import subprocess
from pathlib import Path

DOSBOX = "ABSD_DOSBOX_SOURCE_ARCHIVE"
SDL = "ABSD_SDL_SOURCE_ARCHIVE"
FDOS = "ABSD_FDOS_SOURCE_ARCHIVE"
GATES = {
    "test_dosbox_sdl.py": ("DOSBOX SDL", (DOSBOX, SDL)),
    "test_dosbox_host.py": ("DOSBOX HOST", (DOSBOX, SDL)),
    "test_fdos_media.py": ("FDOS MEDIA", (FDOS,)),
    "test_dos1_memory.py": ("DOS1 MEMORY", (DOSBOX, SDL, FDOS)),
    "test_dos1_host.py": ("DOS1 HOST", (DOSBOX, SDL, FDOS)),
    "test_dos1_build.sh": ("DOS1 BUILD", (DOSBOX, SDL, FDOS)),
}

parser = argparse.ArgumentParser()
parser.add_argument("tree", nargs="?", type=Path, default=Path(__file__).resolve().parents[2])
args = parser.parse_args()
failed = 0
for script, (gate, inputs) in GATES.items():
    path = str(args.tree.resolve() / "scripts" / script)
    cmd = ["sh", path] if script.endswith(".sh") else ["python3", "-B", "-I", path]
    for variable in inputs:
        for value in (None, ""):
            for profile in (None, "core", "full"):
                env = {**os.environ, **dict.fromkeys(inputs, "/missing-r2-test-sentinel")}
                env.pop("ABSD_PROFILE", None)
                if profile:
                    env["ABSD_PROFILE"] = profile
                if value is None:
                    del env[variable]
                else:
                    env[variable] = value
                result = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=5)
                observed = (result.stdout + result.stderr).strip()
                if profile == "full":
                    expected = f"ABSD {gate} FAIL: missing required inputs: {variable}"
                    ok = result.returncode != 0 and observed == expected
                else:
                    expected = f"ABSD {gate} SKIPPED reason=missing-input inputs={variable} outcome=NOT_RUN"
                    ok = result.returncode == 0 and observed == expected
                failed += not ok
                print(f"{'OK' if ok else 'FAIL'} {script} {profile or 'unset'} {variable}={value!r} "
                      f"exit={result.returncode} {observed}")
print(f"failures={failed}")
raise SystemExit(bool(failed))
