#!/usr/bin/env python3
import hashlib
import os
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
missing = [name for name in ("ABSD_DOSBOX_SOURCE_ARCHIVE", "ABSD_SDL_SOURCE_ARCHIVE")
           if not os.environ.get(name)]
if missing:
    inputs = ",".join(missing)
    if os.environ.get("ABSD_PROFILE") == "full":
        raise SystemExit(f"ABSD DOSBOX HOST FAIL: missing required inputs: {inputs}")
    print(f"ABSD DOSBOX HOST SKIPPED reason=missing-input inputs={inputs} outcome=NOT_RUN")
    raise SystemExit(0)

env = dict(os.environ, ABSD_DOSBOX_PROFILE="dos0")
with tempfile.TemporaryDirectory(prefix="dosbox-host-test-") as temporary:
    base = Path(temporary)
    source = base / "source"
    output = base / "out"
    subprocess.run([str(root / "compat/dosbox/stage-dosbox.sh"), str(source)], env=env, check=True)
    log_path = base / "build.log"
    with log_path.open("w") as log:
        build = subprocess.run([
            "make", "-f", str(root / "compat/dosbox/sources.mk"), "-j4",
            f"DOSBOX_SOURCE={source}", f"DOSBOX_OUT={output}", f"DOSBOX_HOST={root / 'compat/dosbox/host'}",
            f"DOSBOX_HOST_TEST_RUNTIME={output / 'host/native_test_runtime.o'}",
            "CXX=g++", "CXXFLAGS=-O1 -std=gnu++17 -Wno-register",
        ], env=dict(env, CPPFLAGS=f"-I{root / 'c/include'} -DABSD_DOSBOX_HOST_TEST"),
           stdout=log, stderr=subprocess.STDOUT)
    if build.returncode != 0:
        raise SystemExit(log_path.read_text()[-16000:])
    home = base / "home"
    home.mkdir()
    run_env = dict(env, HOME=str(home))
    expected = (source / "expected.txt").read_bytes()
    command = [str(output / "dosbox"), "-c", "dos0.com", "-c", "exit"]
    run = subprocess.run(command, input=b"A", capture_output=True, timeout=30, env=run_env)
    if run.returncode != 0:
        raise SystemExit(f"host DOSBox status {run.returncode}\nstdout={run.stdout!r}\nstderr={run.stderr!r}")
    if run.stdout != expected:
        raise SystemExit(f"host DOSBox output mismatch\nstdout={run.stdout!r}\nstderr={run.stderr!r}")
    if run.stderr:
        raise SystemExit(f"host DOSBox diagnostics: {run.stderr!r}")
    print(f"DOSBOX HOST FIXTURE OK bytes={len(run.stdout)} sha256={hashlib.sha256(run.stdout).hexdigest()}")
    failure = subprocess.run(command, input=b"A", capture_output=True, timeout=30,
                             env=dict(run_env, ABSD_DOSBOX_FAIL_VIDEO="1"))
    if failure.returncode != 70:
        raise SystemExit(f"host fatal status {failure.returncode}, expected 70\nstdout={failure.stdout!r}\nstderr={failure.stderr!r}")
    if b"Could not initialize video" not in failure.stdout + failure.stderr:
        raise SystemExit(f"host fatal diagnostics missing\nstdout={failure.stdout!r}\nstderr={failure.stderr!r}")
    print("DOSBOX HOST FATAL STATUS OK status=70")
