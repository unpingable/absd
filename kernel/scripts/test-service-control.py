#!/usr/bin/env python3
"""Operator service control (absd-coord #134): host tests of init's pure
controller and the logger policy it drives, plus mutants for each guarantee
(stale-incarnation refusal, no ambient authority, graceful versus forced,
every transition recorded, operator ends outside the crash budget). Host
only: no guest, no syscall claim."""
import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCES = {
    "service_control_tests.rs": ROOT / "user/src/service_control_tests.rs",
    "service_control.rs": ROOT / "user/src/service_control.rs",
    "logd_policy.rs": ROOT / "user/src/logd_policy.rs",
}
FIXTURES = [ROOT / "tests/fixtures/service-control-v1.hex", ROOT / "tests/fixtures/logd-lifecycle-v1.txt"]

# (name, file, original, replacement). Each must make the tests fail.
MUTANTS = [
    # Rule 3: a request names its incarnation.
    ("stale: generation ignored", "service_control.rs",
     "self.generation == generation && (self.pid == 0 || self.pid == pid)",
     "(self.pid == 0 || self.pid == pid)"),
    ("stale: pid ignored", "service_control.rs",
     "self.generation == generation && (self.pid == 0 || self.pid == pid)",
     "self.generation == generation"),
    ("stale: live check dropped", "service_control.rs",
     "                if !request.names(generation, pid) {\n                    Refuse(Reason::Stale)\n                } else if request.action == Action::Stop {",
     "                if false {\n                    Refuse(Reason::Stale)\n                } else if request.action == Action::Stop {"),
    ("stale: start of any held generation", "service_control.rs",
     "(Action::Start, Logd::Held | Logd::Exhausted) if named_last => Decision::Start,",
     "(Action::Start, Logd::Held | Logd::Exhausted) => Decision::Start,"),
    ("stale: generation zero accepted", "service_control.rs",
     "        if request.generation == 0 {\n            return Refuse(Reason::NoIncarnation);\n        }\n",
     ""),
    # Rule 2: no ambient authority, no action without custody.
    ("authority: essential services stoppable", "service_control.rs",
     "SERVICE_FSD => return Refuse(Reason::Essential),",
     "SERVICE_FSD => {}"),
    ("authority: unknown service accepted", "service_control.rs",
     "            _ => return Refuse(Reason::UnknownService),\n        }\n        if request.generation",
     "            _ => {}\n        }\n        if request.generation"),
    ("authority: unconfirmed custody acted on", "service_control.rs",
     "            (_, Logd::Unconfirmed) => Refuse(Reason::CustodyUnknown),\n", ""),
    ("authority: retired logger revived", "service_control.rs",
     "(Action::Start, Logd::Held | Logd::Exhausted) if named_last => Decision::Start,",
     "(Action::Start, Logd::Held | Logd::Exhausted | Logd::Retired) if named_last => Decision::Start,"),
    ("authority: malformed id accepted", "service_control.rs",
     "        if id == 0 {\n            return Err(Reason::Malformed);\n        }\n", ""),
    ("authority: remote mutation", "service_control.rs",
     "if request.session != 0 {", "if false {"),
    # Rule 4: graceful and forced are distinct, with a deadline.
    ("graceful: stop kills", "service_control.rs",
     "                } else if request.action == Action::Stop {\n                    Decision::Graceful",
     "                } else if request.action == Action::Stop {\n                    Decision::Force"),
    ("graceful: kill closes input", "service_control.rs",
     "                } else {\n                    Decision::Force\n                }\n            }\n            (Action::Stop | Action::Kill, Logd::Stopping",
     "                } else {\n                    Decision::Graceful\n                }\n            }\n            (Action::Stop | Action::Kill, Logd::Stopping"),
    ("graceful: escalation early", "service_control.rs",
     "None if now >= stop.deadline =>", "None if now + 1 >= stop.deadline =>"),
    ("graceful: no escalation", "service_control.rs",
     "None if now >= stop.deadline =>", "None if false =>"),
    ("graceful: repeated forced kill", "service_control.rs",
     "} else if request.action == Action::Kill && !forced {",
     "} else if request.action == Action::Kill {"),
    # Rule 5: every transition observable, none collapsed.
    ("record: authorized dropped", "service_control.rs",
     "            self.emit(host, key, named, Kind::Authorized, None);\n        }\n        match decision {", "        }\n        match decision {"),
    ("record: authorized before refusal", "service_control.rs",
     "        if !matches!(decision, Decision::Refuse(_)) {", "        if true {"),
    ("record: end without settlement", "service_control.rs",
     'write!(f, "ended status={status} reaped=yes settlement=unknown")', 'write!(f, "ended status={status}")'),
    ("record: reap as retroactive start", "service_control.rs",
     "            let kind = Kind::OutcomeUnknown(Unknown::ReplacementUnobserved);",
     "            let kind = Kind::Started(start.generation);"),
    ("start: no deadline", "service_control.rs",
     "            && now >= start.deadline", "            && false"),
    ("start: deadline early", "service_control.rs",
     "            && now >= start.deadline", "            && now + 1 >= start.deadline"),
    ("malformed: identity dropped", "service_control.rs",
     "            id = u32::from_le_bytes([frame[8], frame[9], frame[10], frame[11]]);", "            id = 0;"),
    ("malformed: silent", "service_control.rs",
     "        host.record(service, line.as_str());\n        let _ = writeln!(reply, \"{}\", line.as_str());\n        (id, Reason::Malformed)",
     "        let _ = writeln!(reply, \"{}\", line.as_str());\n        (id, Reason::Malformed)"),
    ("scan: mid-table error is a short list", "service_control.rs",
     "        let raw = query(position, &mut record);\n        if raw < 0 {\n            return Err(raw);\n        }",
     "        let raw = query(position, &mut record);\n        if raw < 0 {\n            break;\n        }"),
    ("scan: oversized table truncated", "service_control.rs",
     "bound == 0 || bound > MAX_PROCESSES as u64", "bound == 0"),
    ("reply: deadline only on timeout", "service_control.rs",
     "            if now() >= deadline {\n                return false;\n            }\n            match write(rest) {\n                Ok(0) => return false,\n                Ok(written) => rest = &rest[written.min(rest.len())..],\n                Err(TIMEOUT) => {}",
     "            match write(rest) {\n                Ok(0) => return false,\n                Ok(written) => rest = &rest[written.min(rest.len())..],\n                Err(TIMEOUT) if now() < deadline => {}"),
    ("record: killed reported as exited", "service_control.rs",
     "            End::Killed => Kind::Killed,\n        };", "            End::Killed => Kind::Exited(-1),\n        };"),
    ("record: refused kill reported as nothing", "service_control.rs",
     "                        let kind = Kind::OutcomeUnknown(Unknown::KillRefused(code));\n                        self.emit(host, key, (generation, pid), kind, Some(reply));\n",
     ""),
    ("record: unconfirmed kill not reported", "service_control.rs",
     "Some(at) if !stop.unknown && now >= at.saturating_add(FORCED_REAP_TICKS) =>",
     "Some(at) if false && now >= at.saturating_add(FORCED_REAP_TICKS) =>"),
    ("record: no-reap reported twice", "service_control.rs",
     "Some(at) if !stop.unknown && now >= at.saturating_add(FORCED_REAP_TICKS) =>",
     "Some(at) if now >= at.saturating_add(FORCED_REAP_TICKS) =>"),
    ("record: started missing", "service_control.rs",
     "                Kind::Started(start.generation),", "                Kind::Spawned,"),
    ("record: one request learns the outcome", "service_control.rs",
     "        for &(id, session, action) in &stop.ids[..stop.count] {\n            let key = (id, session, action, SERVICE_LOGD);\n            self.emit(host, key, (generation, pid), kind, None);",
     "        for &(id, session, action) in &stop.ids[stop.count - 1..stop.count] {\n            let key = (id, session, action, SERVICE_LOGD);\n            self.emit(host, key, (generation, pid), kind, None);"),
    ("record: custody loss silent", "service_control.rs",
     "                    let kind = Kind::OutcomeUnknown(Unknown::CustodyLost);\n                    self.emit(host, key, (stop.generation, stop.pid), kind, None);\n",
     ""),
    ("record: polling fills the ring", "service_control.rs",
     "        if !request.action.mutating() {\n            return match",
     "        if !request.action.mutating() {\n            self.emit(host, (request.id, request.session, request.action, request.service), (0, 0), Kind::Requested, None);\n            return match"),
    ("record: history unbounded order", "service_control.rs",
     "let slot = (self.next + index) % HISTORY;", "let slot = index;"),
    # The operator's end stays outside the crash budget and auto-restart.
    ("budget: operator start charged", "logd_policy.rs",
     "        self.crash_replacement = false;\n        self.state = State::Backoff;\n        self.due = now;",
     "        self.state = State::Backoff;\n        self.due = now;"),
    ("budget: operator end auto-restarts", "logd_policy.rs",
     "            self.state = State::Held;\n            return;",
     "            self.backoff(now);\n            return;"),
    ("budget: operator start refunds", "logd_policy.rs",
     "        self.crash_replacement = false;\n        self.state = State::Backoff;\n        self.due = now;",
     "        self.crash_replacement = false;\n        self.restarts = 0;\n        self.state = State::Backoff;\n        self.due = now;"),
    ("budget: operator start from backoff", "logd_policy.rs",
     "if !matches!(self.state, State::Held | State::Exhausted) {",
     "if !matches!(self.state, State::Held | State::Exhausted | State::Backoff) {"),
    ("custody: ended rows counted", "service_control.rs",
     "let live = matches!(state, 1..=4 | 8);", "let live = state != 0;"),
    ("custody: terminating row hidden", "service_control.rs",
     "let live = matches!(state, 1..=4 | 8);", "let live = matches!(state, 1..=4);"),
    ("custody: held pids reported", "service_control.rs",
     "if !live || pid == 0 || parent != init_pid || held.contains(&pid) {",
     "if !live || pid == 0 || parent != init_pid {"),
    ("custody: other parents reported", "service_control.rs",
     "if !live || pid == 0 || parent != init_pid || held.contains(&pid) {",
     "if !live || pid == 0 || held.contains(&pid) {"),
    ("custody: adopted rows silent", "service_control.rs",
     "            host.record(SERVICE_SSHD, line.as_str());\n        }\n        self.reported = kept;",
     "        }\n        self.reported = kept;"),
    ("custody: repeated reports", "service_control.rs",
     "            if kept[..used].contains(&row.pid) || used == MAX_PROCESSES {",
     "            if used == MAX_PROCESSES {"),
    ("custody: unavailable scan silent", "service_control.rs",
     "                if !self.scan_failed {", "                if false {"),
    ("custody: status hides unknown", "service_control.rs",
     "\"process custody=unknown reason=observation_unavailable code={code}\"",
     "\"{code}\""),
    ("settlement: killed claims settlement", "service_control.rs",
     'Kind::Killed => f.write_str("killed reaped=yes settlement=unknown"),',
     'Kind::Killed => f.write_str("killed reaped=yes"),'),
    ("settlement: exit claims settlement", "service_control.rs",
     'write!(f, "exited status={status} reaped=yes settlement=unknown")',
     'write!(f, "exited status={status} reaped=yes settlement=complete")'),
    ("custody: reaping claimed as supervision", "service_control.rs",
     '"service-custody pid={} parent=init program={} state={} custody=reap-only supervisory=none reason=no_kill_handle",',
     '"service-custody pid={} parent=init program={} state={} custody=held",'),
    ("custody: stopped child acted on", "service_control.rs",
     "        (_, State::Stopped) => Logd::Retired,", "        (false, State::Stopped) => Logd::Retired,"),
]


def build_and_run(directory: Path, log: Path, lenient: bool = False, selection: tuple[str, ...] = ()) -> tuple[str, int]:
    """("compile", rc) when the source does not build, else ("test", rc).
    Mutants build with warnings allowed (a mutant may leave dead code); a
    mutant that does not build is not counted as killed."""
    binary = directory / "test"
    flags = ["-A", "warnings"] if lenient else ["-D", "warnings"]
    compile_ = subprocess.run(
        ["rustc", "+1.95.0", "--edition", "2024", "--test", *flags, *selection,
         "-C", "debuginfo=0", str(directory / "service_control_tests.rs"), "-o", str(binary)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600)
    if compile_.returncode:
        log.write_bytes(compile_.stdout)
        return "compile", compile_.returncode
    run = subprocess.run([str(binary)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    log.write_bytes(compile_.stdout + run.stdout)
    return "test", run.returncode


def stage(directory: Path) -> None:
    (directory / "user/src").mkdir(parents=True)
    (directory / "tests/fixtures").mkdir(parents=True)
    for name, source in SOURCES.items():
        shutil.copyfile(source, directory / "user/src" / name)
    (directory / "abi/src").mkdir(parents=True)
    shutil.copyfile(ROOT / "abi/src/restart_budget.rs", directory / "abi/src/restart_budget.rs")
    for fixture in FIXTURES:
        shutil.copyfile(fixture, directory / "tests/fixtures" / fixture.name)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path)
    parser.add_argument("--mutants", action="store_true")
    args = parser.parse_args()
    if args.work is None:
        with tempfile.TemporaryDirectory(prefix="absd-service-control-") as temp:
            sys.exit(subprocess.run([sys.executable, "-B", "-I", __file__, "--work", str(Path(temp) / "run"),
                                     *(["--mutants"] if args.mutants else [])]).returncode)
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=False)
    baseline = work / "baseline"
    stage(baseline)
    stage_, status = build_and_run(baseline / "user/src", work / "baseline.log")
    print((work / "baseline.log").read_text(), end="")
    if status:
        sys.exit(f"service control host tests failed (status {status})")
    print("SERVICE CONTROL HOST TESTS OK")
    # The same controller as a no-SSH image's init builds it: the worker is
    # `served` in every line it writes (user/src/service_control.rs).
    neutral = work / "no-ssh"
    stage(neutral)
    stage_, status = build_and_run(neutral / "user/src", work / "no-ssh.log", selection=("--cfg", 'feature="no-ssh"'))
    print((work / "no-ssh.log").read_text(), end="")
    if status:
        sys.exit(f"service control host tests failed in the no-ssh selection (status {status})")
    print("SERVICE CONTROL NO-SSH HOST TESTS OK")
    if not args.mutants:
        return
    survivors = []
    unbuilt = []
    for index, (name, file, original, replacement) in enumerate(MUTANTS):
        directory = work / f"mutant-{index:02d}"
        stage(directory)
        path = directory / "user/src" / file
        text = path.read_text()
        if text.count(original) != 1:
            sys.exit(f"mutant {name!r}: anchor found {text.count(original)} times in {file}")
        path.write_text(text.replace(original, replacement, 1))
        stage_, status = build_and_run(directory / "user/src", work / f"mutant-{index:02d}.log", lenient=True)
        if stage_ == "compile":
            print(f"mutant {index:02d} DID-NOT-BUILD: {name}")
            unbuilt.append(name)
            continue
        verdict = "killed" if status else "SURVIVED"
        print(f"mutant {index:02d} {verdict}: {name}")
        if not status:
            survivors.append(name)
        else:
            shutil.rmtree(directory)
    if survivors or unbuilt:
        sys.exit(f"surviving mutants: {survivors}; mutants that did not build (not evidence): {unbuilt}")
    print(f"SERVICE CONTROL MUTANTS OK ({len(MUTANTS)} killed)")


if __name__ == "__main__":
    main()
