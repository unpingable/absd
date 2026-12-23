#!/usr/bin/env python3
"""Operator service control (absd-coord #134), the platform's half: host
tests of served-core/src/service_request.rs (the svc words, the frame sshd relays to
init, the reply sshd reads back, the outcome the shell waits for) against the
kernel's shared golden, plus mutants for each guarantee (incarnation always
named, sshd stamps identity, late answers discarded, no answer is unknown,
outcomes read for one request). Host only; init's side is the kernel's
scripts/test-service-control.py."""
import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "served-core/src/service_request.rs"
GOLDEN = ROOT / "tests/fixtures/service-control-v1.hex"

MUTANTS = [
    ("incarnation: implied generation", "let Some((name, named)) = word.split_once('@') else {",
     "let Some((name, named)) = word.split_once('@').or(Some((word, \"1\"))) else {"),
    ("incarnation: pid zero accepted", ".filter(|pid| *pid != 0)\n                .ok_or_else", ".filter(|_| true)\n                .ok_or_else"),
    ("pid: another generation's pid", ".filter(|line| field(line, \"generation\").and_then(|g| g.parse::<u64>().ok()) == Some(generation))\n", ""),
    ("pid: zero accepted from status", "        .find_map(|line| field(line, \"pid\")?.parse::<u64>().ok())\n        .filter(|pid| *pid != 0)", "        .find_map(|line| field(line, \"pid\")?.parse::<u64>().ok())"),
    ("pid: another service's pid", ".filter(|line| field(line, \"service\") == Some(name))\n", ""),
    ("incarnation: generation zero accepted", ".filter(|generation| *generation != 0)", ".filter(|_| true)"),
    ("identity: shell id trusted", "        Ok(Self {\n            id: 0,", "        Ok(Self {\n            id: u32::from_le_bytes(bytes[8..12].try_into().unwrap()),"),
    ("identity: shell session trusted", "            session: 0,\n            generation: word(16),",
     "            session: u16::from_le_bytes([bytes[14], bytes[15]]),\n            generation: word(16),"),
    ("frame: unknown action relayed", "|| !(STATUS..=START).contains(&bytes[12])", "|| bytes[12] == 0"),
    ("frame: short frame relayed", ".try_into()\n            .map_err(|_| \"svc: malformed request (length)\\n\".to_string())?;",
     ".get(..REQUEST_BYTES).and_then(|b| b.try_into().ok())\n            .ok_or_else(|| \"svc: malformed request (length)\\n\".to_string())?;"),
    ("stamp: session truncated", "        let session = u16::try_from(session).map_err(|_| {",
     "        let session = Ok::<u16, ()>(session as u16).map_err(|_| {"),
    ("stamp: ids wrap", "        self.next = id.checked_add(1);", "        self.next = Some(id.wrapping_add(1).max(1));"),
    ("stamp: id reused", "        self.next = id.checked_add(1);", "        self.next = Some(id);"),
    ("late: stale reply accepted", "        if header.id != request.id {\n            continue;\n        }\n", ""),
    ("unknown: no answer as success", "            Ok(false) => return Exchange::NoAnswer,", "            Ok(false) => return Exchange::Reply { verdict: Verdict::Answered, text: String::new() },"),
    ("unknown: refused as success", "        Exchange::Reply { verdict: Verdict::Refused, text } => (1, text.clone()),", ""),
    ("unknown: no answer as refusal", "        Exchange::NoAnswer => (\n            3,", "        Exchange::NoAnswer => (\n            1,"),
    ("unknown: cut-off text accepted", "            Ok(false) => return Exchange::Broken(\"reply text did not arrive\".into()),",
     "            Ok(false) => {}"),
    ("reply: reason without refusal", "if (verdict == Verdict::Refused) != (bytes[13] != 0) {", "if false {"),
    ("outcome: reap marker not required", "let reaped = field(line, \"reaped\") == Some(\"yes\") && field(line, \"settlement\") == Some(\"unknown\");",
     "let reaped = true;"),
    ("outcome: settlement not required", "let reaped = field(line, \"reaped\") == Some(\"yes\") && field(line, \"settlement\") == Some(\"unknown\");",
     "let reaped = field(line, \"reaped\") == Some(\"yes\");"),
    ("outcome: generation not checked", "if mine && reaped && field(line, \"generation\") == Some(generation.as_str()) {",
     "if mine && reaped {"),
    ("outcome: identity not checked", "if mine && reaped && field(line, \"generation\") == Some(generation.as_str()) {",
     "if reaped && field(line, \"generation\") == Some(generation.as_str()) {"),
    ("outcome: replaces not checked", "if mine && field(line, \"replaces\") == Some(generation.as_str()) {",
     "if mine {"),
    ("outcome: unverified as done", "                } else if result != Some(Final::Done) {\n                    result = Some(Final::Unverified);\n                }\n            }\n            Some(\"started\") if start => {",
     "                } else {\n                    result = Some(Final::Done);\n                }\n            }\n            Some(\"started\") if start => {"),
    ("pid: refusal names nothing", "        \"svc: init reports no {name}@{generation} (see svc status {name}); nothing sent (name its pid, as {name}@{generation}:PID, to send the request to init anyway)\\n\",",
     "        \"svc: refused {name}@{}\\n\","),
    ("outcome: another request's end", "if field(line, \"id\").and_then(|value| value.parse::<u32>().ok()) != Some(id) {",
     "if field(line, \"id\").is_none() {"),
    ("outcome: unknown as done", "                result.get_or_insert(Final::OutcomeUnknown);", "                result.get_or_insert(Final::Done);"),
]


class BuildFailed(Exception):
    pass


def run(directory: Path, log: Path, lenient: bool = False) -> int:
    """Test status; a mutant that does not build raises BuildFailed (not a kill)."""
    binary = directory / "test"
    flags = ["-A", "warnings"] if lenient else ["-D", "warnings"]
    compiled = subprocess.run(
        ["rustc", "+1.95.0", "--edition", "2024", "--test", *flags, "-C", "debuginfo=0",
         str(directory / "served-core/src/service_request.rs"), "-o", str(binary)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
    if compiled.returncode:
        log.write_bytes(compiled.stdout)
        if lenient:
            raise BuildFailed(log)
        return compiled.returncode
    tested = subprocess.run([str(binary)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    log.write_bytes(compiled.stdout + tested.stdout)
    return tested.returncode


def stage(directory: Path, text: str) -> None:
    (directory / "served-core/src").mkdir(parents=True)
    (directory / "tests/fixtures").mkdir(parents=True)
    (directory / "served-core/src/service_request.rs").write_text(text)
    shutil.copyfile(GOLDEN, directory / "tests/fixtures" / GOLDEN.name)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path)
    parser.add_argument("--mutants", action="store_true")
    args = parser.parse_args()
    if args.work is None:
        with tempfile.TemporaryDirectory(prefix="absd-service-request-") as temp:
            sys.exit(subprocess.run([sys.executable, "-B", "-I", __file__, "--work", str(Path(temp) / "run"),
                                     *(["--mutants"] if args.mutants else [])]).returncode)
    work = args.work.resolve()
    # A rerun replaces this script's own earlier evidence directory.
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    source = SOURCE.read_text()
    stage(work / "baseline", source)
    if run(work / "baseline", work / "baseline.log"):
        print((work / "baseline.log").read_text(), end="")
        sys.exit("service request host tests failed")
    print("SERVICE REQUEST HOST TESTS OK")
    if not args.mutants:
        return
    survivors = []
    for index, (name, original, replacement) in enumerate(MUTANTS):
        if source.count(original) != 1:
            sys.exit(f"mutant {name!r}: anchor found {source.count(original)} times")
        directory = work / f"mutant-{index:02d}"
        stage(directory, source.replace(original, replacement, 1))
        try:
            status = run(directory, work / f"mutant-{index:02d}.log", lenient=True)
        except BuildFailed:
            sys.exit(f"mutant {name!r} did not build: not evidence; fix the mutant")
        print(f"mutant {index:02d} {'killed' if status else 'SURVIVED'}: {name}")
        if status:
            shutil.rmtree(directory)
        else:
            survivors.append(name)
    if survivors:
        sys.exit(f"surviving mutants: {survivors}")
    print(f"SERVICE REQUEST MUTANTS OK ({len(MUTANTS)} killed)")


if __name__ == "__main__":
    main()
