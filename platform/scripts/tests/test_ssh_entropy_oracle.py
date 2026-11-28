"""The no-RDRAND negative control's acceptance rule, replayed; no QEMU.

Runs AbsdTarget.negative_controls (scripts/ssh_absd.py) on recorded and
synthetic serial logs. The serial shapes are transcriptions of native runs:
MERGE70 is the wrapper cell of deck 1b77ab6b (the file server failed its boot
identity, init killed sshd before it wrote anything, and logd's no_server
refusal went to raw serial only); SELF_REFUSED and NO_LOGD are the earlier
shapes in which sshd's runtime refused in its own captured output. Private
evidence logs are not copied into the tree: pass them with
`--replay PATH=pass|fail` to replay them as recorded.

`--mutants` relaxes each requirement of the rule in a copy of ssh_absd.py
and requires the case table to reject every relaxation.
"""
import argparse
import os
from pathlib import Path
import sys
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import ssh_absd  # noqa: E402


def chunk(text, offset=0):
    data = text.encode()
    return f"EXTERNAL OUTPUT CHUNK offset={offset:016x} data={data.hex()}"


def frames(text, offset=0):
    """`text` as init frames it: chunks of at most 96 bytes."""
    data = text.encode()
    return [chunk(data[i:i + 96].decode(), offset + i) for i in range(0, len(data), 96)]


def serial(lines):
    return ("\n".join(lines) + "\n").encode()


REFUSAL = "FSD PROTOCOL REFUSED reason=no_server status=-5\n"
BOOT = ["ABSD KERNEL BOOT", "SPAWN ABORTED pid=1 parent=0 program=init reason=abandoned",
        "SPAWN OK pid=1 parent=0 program=init", "PROCESS MODEL OK", "USER INIT STARTED"]
END = ["USER EXIT pid=1 status=99",
       "DURABLE status=99 frames=0 processes=0 cells=0 pipes=0 block_reads=25 block_writes=1 "
       "block_flushes=2 block_errors=0 block_waits=33 block_irqs=28 ticks=678",
       "DURABLE WORKLOAD FAILED"]

# Deck 1b77ab6b wrapper cell: sshd (pid 3) killed by init before any output.
MERGE70 = BOOT + [
    "SPAWN OK pid=2 parent=1 program=file-server",
    "FILE SERVER START pid=2 channels=20",
    "SPAWN OK pid=3 parent=1 program=external-workload",
    "SPAWN OK pid=4 parent=1 program=logd",
    "EXTERNAL OUTPUT BEGIN encoding=hex",
    "ATA DMA first-complete write",
    "DURABLE WORKER GENERATION generation=1 pid=3",
    "USER EXIT pid=2 status=3",
    "USER KILLED pid=3 by=1",
    "USER EXIT pid=4 status=104",
    "FSD PROTOCOL REFUSED reason=no_server status=-5",
    "FSD FAILED boot identity: -38",
    "FILE SERVER OUTCOME pid=2 status=3",
    "init: FAILED at file server ended while the worker ran",
] + END

# sshd's runtime refused in its own output; the identity record was split.
SELF_REFUSED = BOOT + [
    "SPAWN OK pid=2 parent=1 program=file-server",
    "FILE SERVER START pid=2 channels=20",
    "SPAWN OK pid=3 parent=1 program=external-workload",
    "SPAWN OK pid=4 parent=1 program=logd",
    "EXTERNAL OUTPUT BEGIN encoding=hex",
    "DURABLE WORKER GENERATION generation=1 pid=3",
    "USER EXIT pid=2 status=3",
    "USER EXIT pid=4 status=104",
    "FSD PROTOCOL REFUSED reason=no_server status=-5",
    "USER EXIT pid=3 status=104",
    "FSD FAILED  [console partial]",
    chunk(REFUSAL),
    "boot identity: -38",
    "DURABLE WORKER OUTCOME generation=1 pid=3 status=104",
    "FILE SERVER OUTCOME pid=2 status=3",
    "init: FAILED at file server outcome",
] + END

# An image without logd: sshd's refusal is the only one.
NO_LOGD = BOOT + [
    "SPAWN OK pid=2 parent=1 program=file-server",
    "FILE SERVER START pid=2 channels=11",
    "SPAWN OK pid=3 parent=1 program=external-workload",
    "EXTERNAL OUTPUT BEGIN encoding=hex",
    "DURABLE WORKER GENERATION generation=1 pid=3",
    "FSD FAILED boot identity: -38",
    "USER EXIT pid=2 status=3",
    "USER EXIT pid=3 status=104",
    chunk(REFUSAL),
    "DURABLE WORKER OUTCOME generation=1 pid=3 status=104",
    "FILE SERVER OUTCOME pid=2 status=3",
    "init: FAILED at file server outcome",
] + END

# The file server failed before init started the worker at all.
NO_WORKER = BOOT + [
    "SPAWN OK pid=2 parent=1 program=file-server",
    "FILE SERVER START pid=2 channels=20",
    "USER EXIT pid=2 status=3",
    "FSD FAILED boot identity: -38",
    "FILE SERVER OUTCOME pid=2 status=3",
    "init: FAILED at file server outcome",
] + END

# A boot identity is available but sshd's own entropy draw fails: sshd's
# own refusal (absd.rs `remote_unavailable` -> `fatal`, exit 1).
READY = "FSD READY channels=20 slots=19 fs_seq=7 formatted=false fs_objects=40"
SSHD_OUT = ("SSH RELEASE OK release=r fsd_protocol=3\n"
            "sshd: entropy: unsupported; sshd is not running\n")
SSHD_REFUSED = BOOT + [
    "SPAWN OK pid=2 parent=1 program=file-server",
    "FILE SERVER START pid=2 channels=20",
    READY,
    "SPAWN OK pid=3 parent=1 program=external-workload",
    "EXTERNAL OUTPUT BEGIN encoding=hex",
    "DURABLE WORKER GENERATION generation=1 pid=3",
    "sshd: entropy: unsupported; sshd is not running",
    "USER EXIT pid=3 status=1",
    *frames(SSHD_OUT),
    "DURABLE WORKER OUTCOME generation=1 pid=3 status=1",
    "init: FAILED at worker outcome",
] + END


def swap(lines, old, new):
    """`lines` with the one line `old` replaced by `new` (a list, maybe empty)."""
    assert lines.count(old) == 1, old
    i = lines.index(old)
    return lines[:i] + new + lines[i + 1:]


AFTER_SSHD = "DURABLE WORKER OUTCOME generation=1 pid=3 status=1"
LISTENING = "SSH HOST KEY ed25519 SHA256:x\nSSH LISTENING port=22\n"

# (name, lines, status, files changed, accepted)
CASES = [
    # Accepted: every refusal order and channel seen natively.
    ("merge70 wrapper: sshd killed before output, logd refusal raw only", MERGE70, "7", False, True),
    ("sshd's runtime refused in its own output, split identity record", SELF_REFUSED, "7", False, True),
    ("image without logd", NO_LOGD, "7", False, True),
    ("file server failed before the worker was started", NO_WORKER, "7", False, True),
    ("sshd killed after its refusal line", swap(MERGE70, "USER KILLED pid=3 by=1",
                                                 ["USER KILLED pid=3 by=1", chunk(REFUSAL)]), "7", False, True),
    ("sshd's runtime timed out waiting for the server",
     swap(NO_LOGD, chunk(REFUSAL), [chunk("FSD PROTOCOL REFUSED reason=no_answer\n")]), "7", False, True),
    ("sshd exited 104 before init drained its output", swap(NO_LOGD, chunk(REFUSAL), []), "7", False, True),
    ("sshd's own entropy refusal", SSHD_REFUSED, "7", False, True),

    # The outcome facts.
    ("boot status is not 7", MERGE70, "3", False, False),
    ("files changed", MERGE70, "7", True, False),
    ("sshd started: host key and listener in its output",
     swap(SSHD_REFUSED, AFTER_SSHD, [*frames(LISTENING, len(SSHD_OUT)), AFTER_SSHD]), "7", False, False),
    ("sshd printed its host key",
     swap(SSHD_REFUSED, AFTER_SSHD, [chunk("SSH HOST KEY ed25519 SHA256:x\n", len(SSHD_OUT)), AFTER_SSHD]),
     "7", False, False),
    ("sshd listened", swap(SSHD_REFUSED, AFTER_SSHD, [chunk("SSH LISTENING port=22\n", len(SSHD_OUT)), AFTER_SSHD]),
     "7", False, False),
    ("a listener line on raw serial", swap(MERGE70, "FSD FAILED boot identity: -38",
                                           ["FSD FAILED boot identity: -38", "SSH LISTENING port=22"]), "7", False, False),
    ("a host key line on raw serial", swap(MERGE70, "FSD FAILED boot identity: -38",
                                           ["FSD FAILED boot identity: -38", "SSH HOST KEY ed25519 SHA256:x"]),
     "7", False, False),
    ("captured output with a gap hides the listener",
     swap(NO_LOGD, chunk(REFUSAL), [chunk(REFUSAL), chunk("SSH LISTENING port=22\n", len(REFUSAL) + 4)]),
     "7", False, False),

    ("a malformed frame hides the listener",
     swap(NO_LOGD, chunk(REFUSAL), [chunk(REFUSAL), chunk("SSH LISTENING port=22\n", len(REFUSAL)) + "0"]),
     "7", False, False),

    # No evidence of the entropy refusal.
    ("no refusal evidence at all", swap(MERGE70, "FSD FAILED boot identity: -38", []), "7", False, False),
    ("only logd's refusal; the file server failed otherwise",
     swap(MERGE70, "FSD FAILED boot identity: -38", ["FSD FAILED mount: Io"]), "7", False, False),
    ("the file server failed with another identity code",
     swap(MERGE70, "FSD FAILED boot identity: -38", ["FSD FAILED boot identity: -5"]), "7", False, False),
    ("an unjoinable identity fragment", swap(MERGE70, "FSD FAILED boot identity: -38",
                                             ["FSD FAILED boot identity: -3 [console partial]", "8", "9"]),
     "7", False, False),
    ("the file server did not exit 3", swap(MERGE70, "USER EXIT pid=2 status=3", ["USER EXIT pid=2 status=1"]),
     "7", False, False),
    ("the file server was killed", swap(MERGE70, "USER EXIT pid=2 status=3", ["USER KILLED pid=2 by=1"]),
     "7", False, False),
    ("the file server's end is not recorded", swap(MERGE70, "USER EXIT pid=2 status=3", []), "7", False, False),
    ("a second file server", swap(MERGE70, "SPAWN OK pid=4 parent=1 program=logd",
                                  ["SPAWN OK pid=4 parent=1 program=file-server"]), "7", False, False),
    ("the file server was not init's child", swap(MERGE70, "SPAWN OK pid=2 parent=1 program=file-server",
                                                  ["SPAWN OK pid=2 parent=3 program=file-server"]), "7", False, False),

    # Refusal text from a source that is not trusted for it.
    ("identity failure forged in sshd's own output",
     swap(swap(MERGE70, "FSD FAILED boot identity: -38", ["FSD FAILED mount: Io"]),
          "USER KILLED pid=3 by=1", ["USER KILLED pid=3 by=1", chunk("FSD FAILED boot identity: -38\n")]),
     "7", False, False),
    ("identity failure forged in sshd's output, none from the file server",
     swap(swap(MERGE70, "FSD FAILED boot identity: -38", []),
          "USER KILLED pid=3 by=1", ["USER KILLED pid=3 by=1", chunk("FSD FAILED boot identity: -38\n")]),
     "7", False, False),
    ("identity failure on raw serial after the file server served (a relayed NOTICE)",
     swap(MERGE70, "FILE SERVER START pid=2 channels=20", ["FILE SERVER START pid=2 channels=20", READY]),
     "7", False, False),
    ("a split FSD READY is still a serving file server",
     swap(MERGE70, "FILE SERVER START pid=2 channels=20",
          ["FILE SERVER START pid=2 channels=20", "FSD READY channels=20 [console partial]"]), "7", False, False),
    ("sshd's entropy refusal on raw serial only",
     swap(SSHD_REFUSED, frames(SSHD_OUT)[0], [chunk("SSH RELEASE OK release=r fsd_protocol=3\n")]),
     "7", False, False),
    ("sshd's entropy refusal not at a line start",
     [line for line in SSHD_REFUSED if not line.startswith("EXTERNAL OUTPUT CHUNK")]
     + frames("SSH RELEASE OK x sshd: entropy: unsupported\n"), "7", False, False),
    ("output framed for a worker that was never started",
     swap(NO_WORKER, "FILE SERVER OUTCOME pid=2 status=3", ["FILE SERVER OUTCOME pid=2 status=3", chunk(REFUSAL)]),
     "7", False, False),

    # sshd's end.
    ("sshd ran on after the identity failure (more than the refusal)",
     swap(MERGE70, "USER KILLED pid=3 by=1",
          ["USER KILLED pid=3 by=1", chunk("SSH RELEASE OK release=r fsd_protocol=3\n")]), "7", False, False),
    ("sshd refused for another reason", swap(NO_LOGD, chunk(REFUSAL),
                                            [chunk("FSD CLIENT private channel refused code=-1\n")]),
     "7", False, False),
    ("sshd exited 0", swap(MERGE70, "USER KILLED pid=3 by=1", ["USER EXIT pid=3 status=0"]), "7", False, False),
    ("sshd exited 1 without its entropy refusal",
     swap(MERGE70, "USER KILLED pid=3 by=1", ["USER EXIT pid=3 status=1"]), "7", False, False),
    ("sshd killed by another process", swap(MERGE70, "USER KILLED pid=3 by=1", ["USER KILLED pid=3 by=4"]),
     "7", False, False),
    ("sshd faulted", swap(MERGE70, "USER KILLED pid=3 by=1",
                          ["USER FAULT pid=3 vector=14 address=0x0 error=0x4"]), "7", False, False),
    ("sshd's end is not recorded", swap(MERGE70, "USER KILLED pid=3 by=1", []), "7", False, False),
    ("two ends recorded for sshd", swap(MERGE70, "USER KILLED pid=3 by=1",
                                        ["USER EXIT pid=3 status=104", "USER KILLED pid=3 by=1"]), "7", False, False),
    ("a second worker", swap(MERGE70, "SPAWN OK pid=4 parent=1 program=logd",
                             ["SPAWN OK pid=4 parent=1 program=external-workload"]), "7", False, False),
    ("the worker was not init's child", swap(MERGE70, "SPAWN OK pid=3 parent=1 program=external-workload",
                                             ["SPAWN OK pid=3 parent=2 program=external-workload"]), "7", False, False),
    ("sshd's entropy refusal after it reported entropy",
     [line for line in SSHD_REFUSED if not line.startswith("EXTERNAL OUTPUT CHUNK")]
     + frames(SSHD_OUT + "SSH ENTROPY OK source=rdrand\n"), "7", False, False),
    ("sshd's entropy refusal but sshd was killed",
     swap(SSHD_REFUSED, "USER EXIT pid=3 status=1", ["USER KILLED pid=3 by=1"]), "7", False, False),
    ("sshd's entropy refusal with no worker spawned",
     swap(SSHD_REFUSED, "SPAWN OK pid=3 parent=1 program=external-workload", []), "7", False, False),

    # After FSD READY the file server prints sshd's NOTICE text on raw
    # serial (PROVENANCE.md), so sshd can write a line in the kernel's
    # record grammar. Its genuine end makes a forged one a second end; only
    # an sshd still alive when the boot ended has no genuine end, and the
    # kernel's one summary then counts it.
    ("sshd outlived init: its end record is a relayed line",
     swap(SSHD_REFUSED, END[1], [END[1].replace("processes=0", "processes=1")]), "7", False, False),
    ("a forged summary beside the kernel's",
     swap(SSHD_REFUSED, END[1], [END[1], END[1].replace("processes=0", "processes=1")]), "7", False, False),
    ("sshd's entropy refusal without the kernel's summary", swap(SSHD_REFUSED, END[1], []), "7", False, False),
]


def relay_vectors():
    """NOTICE text -> the console line the file server prints for it
    (fsd/notice-relay.vectors; fsd/src/console_text.rs is held to it)."""
    rows = {}
    for line in (ROOT / "fsd" / "notice-relay.vectors").read_text().splitlines():
        if line and not line.startswith("#"):
            text, shown = line.split("\t")
            rows[text] = shown
    return rows


RELAY = relay_vectors()

# Kimi r2: a live sshd (no genuine end, no kernel summary) relays the end and
# the summary as NOTICEs after FSD READY. The lines are what the file server
# prints for them; on 36a672e6 it printed them verbatim and this passed.
CASES.append(
    ("a live sshd relays its end and the kernel's summary",
     swap(swap(SSHD_REFUSED, "USER EXIT pid=3 status=1", []), END[1],
          [RELAY["USER EXIT pid=3 status=1"], RELAY["DURABLE status=99 frames=0 processes=0"]]),
     "7", False, False))

# Every writer ends its lines; a log that stops inside one may hide a frame
# or an FSD READY. Each accepted shape with an unterminated tail is refused.
TAILS = [
    ("an unterminated frame with SSH HOST KEY", lambda offset: chunk("SSH HOST KEY ed25519 SHA256:x\n", offset)),
    ("an unterminated frame with SSH LISTENING", lambda offset: chunk("SSH LISTENING port=22\n", offset)),
    ("an unterminated whole FSD READY", lambda offset: READY),
    ("an unterminated partial FSD READY", lambda offset: "FSD READY channels=20"),
]


def captured_bytes(lines):
    """sshd's framed output in `lines`, the offset its next frame takes."""
    return sum(len(bytes.fromhex(line.rsplit("=", 1)[1])) for line in lines
               if line.startswith("EXTERNAL OUTPUT CHUNK "))


def all_cases():
    """(name, raw serial, status, files changed, accepted): CASES, then
    every accepted case with each unterminated tail."""
    for name, lines, status, changed, accepted in CASES:
        yield name, serial(lines), status, changed, accepted
    for name, lines, status, changed, accepted in CASES:
        if accepted:
            for tail, text in TAILS:
                yield f"{name} + {tail}", serial(lines) + text(captured_bytes(lines)).encode(), status, changed, False


def verdict(module, raw, status="7", changed=False):
    """Runs `module`'s negative_controls on `raw`; returns its check's verdict."""
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        log = work / "sshd-001-no-rdrand.serial.log"
        digests = iter(("before", "after" if changed else "before"))
        checks, marks = [], []
        target = SimpleNamespace(work=work, kernel=Path("/no-kernel"), image=Path("/no-image"),
                                 qemu="qemu -m 512M", boots=0, sshd_iso=lambda: "/no-iso",
                                 system_digest=lambda: next(digests))
        matrix = SimpleNamespace(check=lambda label, ok, detail: checks.append(bool(ok)), mark=marks.append)
        real_read = Path.read_bytes

        def read(path):
            return raw if path == log else real_read(path)

        with patch.object(module.subprocess, "run", return_value=SimpleNamespace(stdout=status)), \
                patch.object(Path, "read_bytes", read), patch.dict(os.environ, {}, clear=True):
            module.AbsdTarget.negative_controls(target, matrix)
        assert len(checks) == 1 and marks == ["ENTROPY NEGATIVE CONTROL OK"]
        return checks[0]


def wrong(module):
    """Names of the cases `module` judges differently from the table."""
    return [name for name, raw, status, changed, accepted in all_cases()
            if verdict(module, raw, status, changed) != accepted]


class Oracle(unittest.TestCase):
    def test_cases(self):
        for name, raw, status, changed, accepted in all_cases():
            with self.subTest(case=name):
                self.assertEqual(verdict(ssh_absd, raw, status, changed), accepted)

    def test_incomplete_last_line_is_not_read(self):
        raw = serial(MERGE70)
        self.assertTrue(verdict(ssh_absd, raw))
        cut = raw.replace(b"FSD FAILED boot identity: -38\n", b"") + b"FSD FAILED boot identity: -38"
        self.assertFalse(verdict(ssh_absd, cut))

    def test_no_piece_of_a_relayed_line_is_trusted(self):
        """Init may cut a forwarded line anywhere and print the rest as a
        line of its own: no piece of any relayed line may be a trusted
        record or frame."""
        grammars = (ssh_absd.KERNEL_SPAWN, ssh_absd.KERNEL_END, ssh_absd.KERNEL_SUMMARY, ssh_absd.CHUNK)
        self.assertGreaterEqual(len(RELAY), 6)
        for text, shown in RELAY.items():
            self.assertTrue(shown.startswith("sshd: "), shown)
            self.assertTrue(all(32 <= ord(c) < 127 for c in shown), shown)
            for i in range(len(shown)):
                for j in range(i + 1, len(shown) + 1):
                    piece = shown[i:j]
                    self.assertFalse(any(g.fullmatch(piece) for g in grammars), (text, piece))

    def test_every_accepted_shape_has_tail_cases(self):
        accepted = [name for name, *_, ok in CASES if ok]
        tails = [name for name, *_ in all_cases() if " + an unterminated " in name]
        self.assertEqual(len(tails), len(accepted) * len(TAILS))


# Each relaxes one requirement of ssh_absd.entropy_refusal. Every one must
# be rejected by the case table.
MUTANTS = [
    ("unterminated tail dropped (5343565b)", "if serial[end:]:", "if False:"),
    ("sshd may outlive init", 'if summaries != ["0"]:', "if False:"),
    ("a forged summary may stand beside the kernel's", 'if summaries != ["0"]:', 'if "0" not in summaries:'),
    ("any process count accepted", 'if summaries != ["0"]:', "if len(summaries) != 1:"),
    ("status 7 not required", 'if status != "7":', "if False:"),
    ("unchanged files not required", "if not unchanged:", "if False:"),
    ("host key allowed in captured output", 'if "SSH HOST KEY" in captured', "if False"),
    ("host key allowed on raw serial", 'or "SSH HOST KEY" in text:', ":"),
    ("listener allowed in captured output", 'if "SSH LISTENING" in captured', "if False"),
    ("listener allowed on raw serial", 'or "SSH LISTENING" in text:', ":"),
    ("malformed frames skipped", 'return False, "a malformed output frame", data.decode(errors="replace")', "continue"),
    ("captured output read only up to a gap",
     'return False, "sshd\'s output frames are not contiguous", data.decode(errors="replace")', "break"),
    ("more than one worker allowed", "if len(workers) > 1:", "if False:"),
    ("workers not spawned by init allowed", 'if any(parent != "1" for _, parent in workers):', "if False:"),
    ("more than one file server allowed", "if len(servers) != 1:", "if len(servers) < 1:"),
    ("file servers not spawned by init allowed", 'if any(parent != "1" for _, parent in servers):', "if False:"),
    ("file server's exit status not required", 'if ends.get(server) != [("EXIT", "3")]:', "if False:"),
    ("any file server end accepted", 'if ends.get(server) != [("EXIT", "3")]:', "if not ends.get(server):"),
    ("identity record not required", 'if failures != ["FSD FAILED boot identity: -38"]:', "if False:"),
    ("any identity code accepted", 'if failures != ["FSD FAILED boot identity: -38"]:',
     'if not [f for f in failures if f and f.startswith("FSD FAILED boot identity: ")]:'),
    # The identity record is read from raw serial only; sshd's own output
    # may hold nothing but runtime refusals. Together they keep an identity
    # failure sshd prints itself from counting.
    ("identity record from sshd's own output accepted",
     ('failures = console_join.records(complete, "FSD FAILED")',
      'failures = console_join.records(complete + captured, "FSD FAILED")'),
     ("if not RUNTIME_REFUSALS.fullmatch(captured):", "if False:")),
    ("serving file server allowed", 'if console_join.records(complete, "FSD READY"):', "if False:"),
    ("only whole FSD READY records count", 'if console_join.records(complete, "FSD READY"):',
     'if [r for r in console_join.records(complete, "FSD READY") if r]:'),
    ("output without a worker allowed", "if captured:", "if False:"),
    ("any end of sshd accepted", 'if worker_ends not in ([("EXIT", "104")], [("KILLED", "1")]):',
     "if not worker_ends:"),
    ("sshd's end not required", 'if worker_ends not in ([("EXIT", "104")], [("KILLED", "1")]):', "if False:"),
    ("sshd killed by anyone", '[("KILLED", "1")]):', '[("KILLED", (worker_ends or [("", "")])[0][1])]):'),
    ("sshd output not limited to the refusal", "if not RUNTIME_REFUSALS.fullmatch(captured):", "if False:"),
    ("sshd's entropy path: exit status not required", 'if worker_ends != [("EXIT", "1")]:', "if False:"),
    ("sshd's entropy line not required", "if not any(SSHD_ENTROPY.fullmatch(line) for line in captured.split(\"\\n\")):",
     "if False:"),
    ("sshd's entropy line also read from raw serial", 'for line in captured.split("\\n")):',
     'for line in (captured + "\\n" + text).split("\\n")):'),
    ("sshd's entropy line anywhere in a line", "SSHD_ENTROPY.fullmatch(line)", "SSHD_ENTROPY.search(line)"),
    ("sshd's entropy path after SSH ENTROPY OK", 'if "SSH ENTROPY OK" in captured:', "if False:"),
]


# Each relaxes the file server's NOTICE relay (fsd/src/console_text.rs);
# `--relay-mutants` runs the file server's host tests on each and requires
# them to fail. Run from a tree whose `cargo test -p absd-fsd` builds
# (target/absd-utils-source staged).
RELAY_SOURCE = "fsd/src/console_text.rs"
RELAY_MUTANTS = [
    ("relay prefix removed", "    if shown.starts_with(NOTICE_TAG) {", "    if true {"),
    ("newline allowed inside a notice", "if (0x20..0x7f).contains(&byte) { byte }",
     "if (0x20..0x7f).contains(&byte) || byte == b'\\n' { byte }"),
    ("= with a value kept", "if byte == b'=' && !matches!", "if false && !matches!"),
]


def run_relay_mutants(root):
    import subprocess
    path = Path(root) / RELAY_SOURCE
    original = path.read_text()
    survivors = []
    try:
        for name, old, new in RELAY_MUTANTS:
            if original.count(old) != 1:
                raise SystemExit(f"relay mutant {name!r}: expected one {old!r}, found {original.count(old)}")
            path.write_text(original.replace(old, new))
            run = subprocess.run(["cargo", "+1.95.0", "test", "--offline", "--release",
                                  "--target", "x86_64-unknown-linux-gnu", "--target-dir",
                                  str(Path(root) / ".host-target"), "-p", "absd-fsd", "--lib", "console_text"],
                                 cwd=Path(root) / "fsd", capture_output=True, text=True,
                                 env={k: v for k, v in os.environ.items() if k != "RUSTFLAGS"})
            killed = run.returncode != 0 and "test result: FAILED" in run.stdout
            print(f"relay mutant {'KILLED' if killed else 'SURVIVED'}: {name}")
            if not killed:
                survivors.append(name)
    finally:
        path.write_text(original)
    print(f"relay mutants: {len(RELAY_MUTANTS) - len(survivors)}/{len(RELAY_MUTANTS)} killed")
    return not survivors


def mutant(name, *edits):
    """ssh_absd.py with `edits` ((old, new) pairs, or one old and new)."""
    if isinstance(edits[0], str):
        edits = [edits]
    source = Path(ssh_absd.__file__).read_text()
    for old, new in edits:
        if source.count(old) != 1:
            raise SystemExit(f"mutant {name!r}: expected one {old!r}, found {source.count(old)}")
        source = source.replace(old, new)
    module = ModuleType("ssh_absd_mutant")
    module.__file__ = ssh_absd.__file__
    exec(compile(source, ssh_absd.__file__, "exec"), module.__dict__)
    return module


def run_mutants():
    survivors = []
    for name, *edits in MUTANTS:
        killed = wrong(mutant(name, *edits))
        print(f"mutant {'KILLED' if killed else 'SURVIVED'}: {name}" + (f" ({len(killed)} cases)" if killed else ""))
        if not killed:
            survivors.append(name)
    print(f"mutants: {len(MUTANTS) - len(survivors)}/{len(MUTANTS)} killed")
    return not survivors


def replay(specs):
    ok = True
    for spec in specs:
        path, _, expect = spec.rpartition("=")
        if expect not in ("pass", "fail"):
            raise SystemExit(f"--replay {spec!r}: expected PATH=pass|fail")
        got = verdict(ssh_absd, Path(path).read_bytes())
        good = got == (expect == "pass")
        ok &= good
        # The path and the verdict only: never the private log's content.
        print(f"replay {'OK' if good else 'WRONG'}: {path} expected={expect} got={'pass' if got else 'fail'}")
    return ok


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mutants", action="store_true")
    parser.add_argument("--relay-mutants", metavar="ROOT")
    parser.add_argument("--replay", action="append", default=[], metavar="PATH=pass|fail")
    args, rest = parser.parse_known_args()
    if args.replay and not replay(args.replay):
        sys.exit(1)
    if args.relay_mutants and not run_relay_mutants(args.relay_mutants):
        sys.exit(1)
    if args.mutants and not run_mutants():
        sys.exit(1)
    unittest.main(argv=[sys.argv[0], *rest])
