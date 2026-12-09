#!/usr/bin/env python3
"""Run the native six-checkpoint MWM session scenario against the Linux host.

The scenario, the frame oracle and the distress markers are the ones in
scripts/mwm-session-run.py, imported unchanged. Only the thing they drive is
swapped: the Linux-hosted session offers the same serial and monitor sockets
QEMU does. A pass here is host behavioural evidence. It says nothing about
native presentation, native input or ABSD enforcement.
"""
import argparse
import contextlib
import importlib.util
import io
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]

# Terminal frame hashes in the native-08 serial log (ISO built at kernel
# 8cb7a6f7, runner at b004bdeb, TCG). A terminal frame holds no clock, so the
# same text gives the same hash on either target.
NATIVE_08_TERMINAL = {
    3485867190871361173: "initial prompt (sequence 1)",
    831423175319643637: "sequence 2",
    6745918328418152085: "sequence 3",
    2450313845068698261: "sequence 4, after hello-b",
    14063045634375825141: "sequence 5",
    14445375516664649541: "sequence 6, after the child fault",
    13865098744024818117: "sequence 7",
}
NATIVE_08_INITIAL = 3485867190871361173


def load_native():
    spec = importlib.util.spec_from_file_location(
        "mwm_session_run", ROOT / "scripts" / "mwm-session-run.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def compare_native(serial):
    """Which native-08 terminal frames the host session also produced."""
    hashes = [int(value) for value in re.findall(
        rb"MWM SESSION FRAME session=17 sequence=\d+ hash=(\d+) tick=\d+\n", serial)]
    if not hashes:
        raise SystemExit("MWM LINUX HOST FAILED: no terminal frame in the serial log")
    lines = [f"terminal frames on host: {len(hashes)}"]
    shared = [value for value in hashes if value in NATIVE_08_TERMINAL]
    for value in dict.fromkeys(shared):
        lines.append(f"same as native-08: {value} ({NATIVE_08_TERMINAL[value]})")
    lines.append(f"native-08 terminal frames reproduced: "
                 f"{len(set(shared))} of {len(NATIVE_08_TERMINAL)}")
    return hashes[0] == NATIVE_08_INITIAL, lines


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=pathlib.Path, required=True)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    parser.add_argument("--timeout", type=float, default=120)
    args = parser.parse_args()
    binary = args.binary.resolve()
    # A Unix socket path is limited to 107 bytes. Run from the output's parent
    # so the sockets are named relative to it, whatever the checkout's depth.
    args.output.parent.mkdir(parents=True, exist_ok=True)
    os.chdir(args.output.parent)
    output = pathlib.Path(args.output.name)

    native = load_native()
    native.check_catalog = lambda image: None
    native.qemu_command = lambda iso, out, qemu, accel="kvm": [
        str(binary), "--serial", str(out / "serial.sock"), "--monitor", str(out / "monitor.sock")]
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            native.run_session(binary, output, "unused", args.timeout, "tcg")
    except (native.OracleError, OSError, subprocess.SubprocessError) as error:
        # The shared scenario wrote RESULT.txt in native terms; keep its
        # reason and say what actually ran.
        (output / "RESULT.txt").write_text(
            f"FAIL (Linux host, not a native run): {type(error).__name__}: {error}\n")
        sys.exit(f"MWM LINUX HOST FAILED: {error}")

    initial, lines = compare_native((output / "serial.log").read_bytes())
    if not initial:
        (output / "RESULT.txt").write_text(
            "FAIL (Linux host, not a native run): the first terminal frame "
            "differs from native-08.\n" + "\n".join(lines) + "\n")
        sys.exit("MWM LINUX HOST FAILED: first terminal frame differs from native-08")
    (output / "RESULT.txt").write_text(
        "PASS (Linux host, not a native run): the six native session "
        "checkpoints, checked by the unchanged native oracle against the "
        "Linux-hosted compositor and client processes.\n"
        + "\n".join(lines) + "\n"
        "Host behavioural evidence only: no native presentation, native "
        "input, xHCI, scheduling or ABSD enforcement claim.\n")
    for line in lines:
        print(line)
    print("MWM LINUX HOST SESSION PASS", flush=True)


if __name__ == "__main__":
    main()
