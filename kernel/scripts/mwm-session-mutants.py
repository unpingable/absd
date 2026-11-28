#!/usr/bin/env python3
"""Bounded source mutants for the native session host tests."""

import os as _oracle_os
import sys as _oracle_sys

if not __debug__ or (
    not _oracle_sys.flags.ignore_environment and _oracle_os.environ.get("PYTHONOPTIMIZE")
):
    raise SystemExit("optimized Python refused")

from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MUTANTS = [
    (
        "ignore-decoration-failure",
        "mwm_decorations.rs",
        "output.decoration(client, focused, title)?;",
        "let _ = output.decoration(client, focused, title);",
        "decoration_titles_focus_and_failure_order_are_bounded",
    ),
    (
        "reap-already-retired",
        "mwm_session_policy.rs",
        "!retired && end == Some(End::Orderly) && queued == 0",
        "end == Some(End::Orderly) && queued == 0",
        "orderly_reaping_requires_drained_live_client",
    ),
    (
        "unconditional-cached-redraw",
        "mwm_successor.rs",
        "c.redraw(sink)?;",
        "draw(&c.last_pixels, c.last_sequence.unwrap_or(1), sink).map_err(|_| Fault::Display)?;",
        "terminal_fault_never_returns_and_operator_keeps_presenting",
    ),
    (
        "read-idle-writer",
        "mwm_successor.rs",
        "if available == 0 && writers != 0 {",
        "if false && available == 0 && writers != 0 {",
        "orderly_reaping_requires_drained_live_client",
    ),
    (
        "early-job-prompt",
        "mwm_terminal.rs",
        "        Some(number)",
        "        let _ = self.canvas.write_str(\"> \");\n        Some(number)",
        "first_output_byte_can_precede_the_complete_job_result",
    ),
    (
        "frame-tick-after-send",
        "mwm_frame_record.rs",
        "    send(client, tick)?;\n",
        "    send(client, tick)?;\n    let tick = now();\n",
        "input_during_frame_send_belongs_to_the_next_frame",
    ),
    (
        "operator-redraws-after-send",
        "mwm_frame_record.rs",
        "redraws: state.redraws,",
        "redraws: client.operator_state().map_or(state.redraws, |live| live.redraws),",
        "input_during_frame_send_belongs_to_the_next_frame",
    ),
    (
        "operator-epoch-after-send",
        "mwm_frame_record.rs",
        "epoch: state.epoch,",
        "epoch: client.operator_state().map_or(state.epoch, |live| live.epoch),",
        "input_during_frame_send_belongs_to_the_next_frame",
    ),
    (
        "send-tick-after-send",
        "mwm_frame_record.rs",
        "    send(client, tick)?;\n",
        "    send(client, now())?;\n",
        "input_during_frame_send_belongs_to_the_next_frame",
    ),
]

# Wiring mutants in the real native client source, killed by the host test
# that drives main -> Client::turn -> FrameSender::transmit.
CLIENT_MUTANTS = [
    (
        "trailer-tick-after-send",
        "bin/mwm_session_client.rs",
        "&trailer(self.session, self.generation, sequence, tick),",
        "&trailer(self.session, self.generation, sequence, time().max(tick)),",
        "native_client_attributes_input_during_frame_send_to_the_next_frame",
    ),
    (
        "frame-record-tick-after-send",
        "bin/mwm_session_client.rs",
        "|record| line(console, format_args!(\"{record}\")),",
        "|record| line(console, format_args!(\"{}\", match record { absd_user::mwm_frame_record::Record::Frame { session, sequence, hash, .. } => absd_user::mwm_frame_record::Record::Frame { session, sequence, hash, tick: time() }, other => other })),",
        "native_client_attributes_input_during_frame_send_to_the_next_frame",
    ),
    (
        "operator-record-after-send",
        "bin/mwm_session_client.rs",
        "                |record| line(console, format_args!(\"{record}\")),\n            )?;\n",
        "                |record| match record { absd_user::mwm_frame_record::Record::Operator { .. } => Ok(()), other => line(console, format_args!(\"{other}\")) },\n            )?;\n            if let Self::Operator(client) = self { line(console, format_args!(\"MWM SESSION OPERATOR sequence={} redraw={} epoch={}\\n\", sequence, client.operator.redraws(), client.epoch))?; }\n",
        "native_client_attributes_input_during_frame_send_to_the_next_frame",
    ),
    (
        "start-failure-reported-as-started",
        "bin/mwm_session_client.rs",
        "job={} event=start_failed errno={}",
        "job={} event=started errno={}",
        "native_terminal_reports_a_failed_job_start_on_serial",
    ),
    (
        "frame-sequence-skew",
        "bin/mwm_session_client.rs",
        "let sequence = sender.sequence;",
        "let sequence = sender.sequence + 1;",
        "native_client_attributes_input_during_frame_send_to_the_next_frame",
    ),
]


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def client_command(binary):
    tests = ROOT / "build/mwm-tests"
    return [
        "rustc", "--edition", "2024", "--test", "-O", "-D", "warnings",
        str(ROOT / "user/src/mwm_session_client_tests.rs"),
        "-L", str(tests),
        "--extern", f"absd_abi={tests / 'libabsd_abi.rlib'}",
        "--extern", f"absd_user={tests / 'libabsd_user_host.rlib'}",
        "-o", str(binary),
    ]


def compile_and_run(case, client=False):
    with tempfile.TemporaryDirectory(prefix="mwm-session-mutant-") as tmp:
        binary = Path(tmp) / "session"
        compiled = subprocess.run(
            client_command(binary) if client else [
                "rustc",
                "--edition",
                "2024",
                "--test",
                "-O",
                "-D",
                "warnings",
                str(ROOT / "user/src/mwm_session_tests.rs"),
                "--extern",
                f"absd_abi={ROOT / 'build/mwm-tests/libabsd_abi.rlib'}",
                "--extern",
                f"absd_fbcon={ROOT / 'build/mwm-tests/libabsd_fbcon.rlib'}",
                "-o",
                str(binary),
            ],
            capture_output=True,
            text=True,
        )
        if compiled.returncode != 0:
            return compiled
        command = [str(binary), "--test-threads=1"]
        if case:
            command.extend([case, "--exact"])
        return subprocess.run(command, capture_output=True, text=True)


def run():
    baseline = compile_and_run("")
    print("baseline", "PASS" if baseline.returncode == 0 else "FAIL", flush=True)
    print(baseline.stdout, end="")
    print(baseline.stderr, end="")
    require(baseline.returncode == 0, "baseline")
    client_baseline = compile_and_run("", client=True)
    print("client baseline", "PASS" if client_baseline.returncode == 0 else "FAIL", flush=True)
    print(client_baseline.stdout, end="")
    print(client_baseline.stderr, end="")
    require(client_baseline.returncode == 0, "client baseline")
    for name, filename, before, after, case in MUTANTS + CLIENT_MUTANTS:
        path = ROOT / "user/src" / filename
        original = path.read_bytes()
        try:
            source = original.decode()
            require(before in source, name)
            path.write_text(source.replace(before, after))
            result = compile_and_run(case, client=filename.startswith("bin/"))
        finally:
            path.write_bytes(original)
        print(name, "DIED" if result.returncode else "SURVIVED", flush=True)
        print(result.stdout, end="")
        print(result.stderr, end="")
        require(result.returncode != 0, name)


if __name__ == "__main__":
    run()
