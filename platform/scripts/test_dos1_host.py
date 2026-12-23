#!/usr/bin/env python3
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
missing = [name for name in ("ABSD_DOSBOX_SOURCE_ARCHIVE", "ABSD_SDL_SOURCE_ARCHIVE",
                            "ABSD_FDOS_SOURCE_ARCHIVE") if not os.environ.get(name)]
if missing:
    inputs = ",".join(missing)
    if os.environ.get("ABSD_PROFILE") == "full":
        raise SystemExit(f"ABSD DOS1 HOST FAIL: missing required inputs: {inputs}")
    print(f"ABSD DOS1 HOST SKIPPED reason=missing-input inputs={inputs} outcome=NOT_RUN")
    raise SystemExit(0)

env = dict(os.environ, ABSD_DOSBOX_PROFILE="dos1")
with tempfile.TemporaryDirectory(prefix="dos1-host-test-") as temporary:
    base = Path(temporary)
    lane = Path(os.environ.get("DOS1_TEST_OUT") or str(base / "receipt"))
    lane.mkdir(parents=True, exist_ok=True)
    source = base / "source"
    output = base / "out"
    subprocess.run([str(root / "compat/dosbox/stage-dosbox.sh"), str(source)], env=env, check=True)
    media = json.loads((source / "fdos-media/MEDIA.json").read_text())
    with (lane / "build.log").open("w") as log:
        build = subprocess.run([
            "make", "-f", str(root / "compat/dosbox/sources.mk"), "-j4",
            f"DOSBOX_SOURCE={source}", f"DOSBOX_OUT={output}", f"DOSBOX_HOST={root / 'compat/dosbox/host'}",
            "DOSBOX_PROFILE=dos1", "DOSBOX_DEFINES=-DABSD_DOS1_FIXTURE",
            f"DOSBOX_HOST_FDOS_IMAGE={output / 'fdos_image.o'}",
            f"DOSBOX_HOST_TEST_RUNTIME={output / 'host/native_test_runtime.o'}",
            "CXX=g++", "CXXFLAGS=-O1 -std=gnu++17 -Wno-register",
        ], env=dict(env, CPPFLAGS=f"-I{root / 'c/include'} -DABSD_DOSBOX_HOST_TEST"),
           stdout=log, stderr=subprocess.STDOUT)
    if build.returncode != 0:
        raise SystemExit((lane / "build.log").read_text()[-16000:])
    home = base / "home"
    home.mkdir()
    command = [str(output / "dosbox")]
    try:
        run = subprocess.run(command, input=b"1ver\r", capture_output=True, timeout=45,
                             env=dict(env, HOME=str(home)))
        status = run.returncode
        stdout = run.stdout
        stderr = run.stderr
    except subprocess.TimeoutExpired as expired:
        status = 124
        stdout = expired.stdout or b""
        stderr = expired.stderr or b""
    (lane / "host.stdout").write_bytes(stdout)
    (lane / "host.stderr").write_bytes(stderr)
    (lane / "native-expected.txt").write_bytes(stdout + stderr)
    (lane / "receipt.json").write_text(json.dumps({
        "source_revision": subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip(),
        "source_status": subprocess.check_output(["git", "-C", str(root), "status", "--porcelain"], text=True),
        "source_diff_sha256": hashlib.sha256(subprocess.check_output(["git", "-C", str(root), "diff", "--binary", "HEAD"])).hexdigest(),
        "host_elf_sha256": hashlib.sha256((output / "dosbox").read_bytes()).hexdigest(),
        "command": command,
        "input_hex": b"1ver\r".hex(),
        "status": status,
        "media": media,
        "stdout_sha256": hashlib.sha256(stdout).hexdigest(),
        "stderr_sha256": hashlib.sha256(stderr).hexdigest(),
        "native_expected_bytes": len(stdout + stderr),
        "native_expected_sha256": hashlib.sha256(stdout + stderr).hexdigest(),
    }, indent=2, sort_keys=True) + "\n")
    expected = (source / "expected.txt").read_bytes()
    if status != 0 or stdout != expected:
        raise SystemExit(f"host FreeDOS status={status} stdout={stdout!r} stderr={stderr[-8000:]!r}")
    marker = b"DOS1 VGA TEXT BEGIN\n"
    if marker not in stderr:
        raise SystemExit(f"guest VGA evidence absent: {stderr[-8000:]!r}")
    guest = stderr.split(marker, 1)[1]
    for text in [b"FreeDOS", b"FreeCom version", b"A:\\>"]:
        if text not in guest:
            raise SystemExit(f"guest VGA evidence missing {text!r}: {guest!r}")
    command = guest.find(b"A:\\>ver")
    response = guest.find(b"FreeCom version", command + 6) if command >= 0 else -1
    prompt = guest.find(b"A:\\>", response + 14) if response >= 0 else -1
    if command < 0 or response < 0 or prompt < 0:
        raise SystemExit(f"guest did not complete ver: {guest!r}")
    print(f"DOS1 HOST BOOT OK output={len(stdout)} guest-bytes={len(guest)} media={media['derived_image_sha256']}")
