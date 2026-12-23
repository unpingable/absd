//! Record contract 2: each SPAWN/USER/BOUND record is one whole line, with
//! the exact text consumers already full-match.
use super::*;
use crate::process::{EndCause, Identity};
use std::borrow::ToOwned;
use std::format;
use std::vec::Vec;

fn one_line(line: &Line) -> &str {
    let text = line.as_str();
    assert!(text.ends_with('\n'), "record not terminated: {text:?}");
    assert_eq!(
        text.matches('\n').count(),
        1,
        "record spans lines: {text:?}"
    );
    text
}

#[test]
fn every_lifecycle_record_is_exactly_one_line_with_its_documented_text() {
    let cases = [
        (
            spawn_ok(916, 872, "cc1-fe-o0"),
            "SPAWN OK pid=916 parent=872 program=cc1-fe-o0\n",
        ),
        (
            spawn_aborted(916, 872, "image", SpawnAbort::BoundEnd),
            "SPAWN ABORTED pid=916 parent=872 program=image reason=bound-end\n",
        ),
        (user_exit(9, 0), "USER EXIT pid=9 status=0\n"),
        (user_exit(9, -22), "USER EXIT pid=9 status=-22\n"),
        (
            user_exit(9, i32::MIN),
            "USER EXIT pid=9 status=-2147483648\n",
        ),
        (user_killed(872, 869), "USER KILLED pid=872 by=869\n"),
        (
            user_fault(12, 14, 0x0080_11ff_f000, 4),
            "USER FAULT pid=12 vector=14 address=0x0000008011fff000 error=0x0000000000000004\n",
        ),
        (
            user_fault_pc(12, u64::MAX),
            "USER FAULT PC pid=12 pc=0xffffffffffffffff\n",
        ),
        (
            bound_end_terminal(872, Outcome::Killed),
            "BOUND END TERMINAL pid=872 outcome=killed\n",
        ),
        (
            bound_end_terminal(5, Outcome::Exited(3)),
            "BOUND END TERMINAL pid=5 outcome=exited\n",
        ),
        (
            bound_end_terminal(
                5,
                Outcome::Faulted {
                    vector: 14,
                    address: 0,
                    error: 0,
                },
            ),
            "BOUND END TERMINAL pid=5 outcome=faulted\n",
        ),
        (
            spawn_ok(u64::MAX, 0, "x"),
            "SPAWN OK pid=18446744073709551615 parent=0 program=x\n",
        ),
    ];
    for (line, expected) in &cases {
        assert_eq!(one_line(line), *expected);
    }
}

#[test]
fn a_program_name_never_splits_or_overruns_a_record() {
    // A line break or other non-printing byte is written as `?`.
    let line = spawn_ok(1, 0, "two\nlines\r\t");
    assert_eq!(
        one_line(&line),
        "SPAWN OK pid=1 parent=0 program=two?lines??\n"
    );
    // A name is cut at PROGRAM_BYTES, so even the longest record fits.
    let long = "p".repeat(4 * LINE_BYTES);
    let line = spawn_aborted(u64::MAX, u64::MAX, &long, SpawnAbort::BoundEnd);
    let text = one_line(&line);
    assert!(text.contains(&format!(
        " program={} reason=bound-end\n",
        "p".repeat(PROGRAM_BYTES)
    )));
    assert!(text.len() <= LINE_BYTES);
}

#[test]
fn bound_end_records_put_the_kill_before_the_terminal() {
    let cause = || bound_end_cause(id(7, 12), Some(EndCause::Own));
    let killed: Vec<_> = bound_end_records(7, 3, Outcome::Killed, cause())
        .into_iter()
        .flatten()
        .map(|line| line.as_str().to_owned())
        .collect();
    assert_eq!(
        killed.first().map(|s| s.as_str()),
        Some("USER KILLED pid=7 by=3\n")
    );
    assert_eq!(
        killed.last().map(|s| s.as_str()),
        Some("BOUND END TERMINAL pid=7 outcome=killed\n")
    );
    let exited: Vec<_> = bound_end_records(7, 3, Outcome::Exited(0), cause())
        .into_iter()
        .flatten()
        .map(|line| line.as_str().to_owned())
        .collect();
    assert_eq!(
        exited,
        [
            "BOUND END CAUSE pid=7 incarnation=12 cause=self\n",
            "BOUND END TERMINAL pid=7 outcome=exited\n"
        ]
    );
}

#[test]
#[should_panic(expected = "record field holds a line break")]
fn a_fixed_record_word_cannot_hold_a_line_break() {
    let _ = Line::new().text("BAD\n");
}

/// The kernel's own emission path (`KernelEffects::terminal_ready` calls
/// exactly this with the serial writer): a killed member's kill line reaches
/// the sink before its terminal line, each in one call.
#[test]
fn the_bound_end_writer_emits_the_kill_then_the_cause_then_the_terminal() {
    let mut member = crate::process::Process::EMPTY;
    member.pid = 7;
    member.parent = 3;
    member.incarnation = 12;
    member.bound_account = 3;
    member.bound_incarnation = 4;
    member.end_cause = Some(EndCause::Subtree(id(3, 4)));
    let mut written = Vec::new();
    write_bound_end(&member, Outcome::Killed, |text| {
        written.push(text.to_owned())
    });
    assert_eq!(
        written,
        [
            "USER KILLED pid=7 by=3\n",
            "BOUND END CAUSE pid=7 incarnation=12 cause=subtree origin=3 origin_incarnation=4\n",
            "BOUND END TERMINAL pid=7 outcome=killed\n"
        ]
    );
    written.clear();
    member.end_cause = Some(EndCause::Own);
    write_bound_end(&member, Outcome::Exited(1), |text| {
        written.push(text.to_owned())
    });
    assert_eq!(
        written,
        [
            "BOUND END CAUSE pid=7 incarnation=12 cause=self\n",
            "BOUND END TERMINAL pid=7 outcome=exited\n"
        ]
    );
}

fn id(pid: u64, incarnation: u64) -> Identity {
    Identity { pid, incarnation }
}

/// binding-observe: `SPAWN BINDING` names the process's incarnation and its
/// bound root's (or `none`); `BOUND END CAUSE` names the actual cause of a
/// bound end. Incarnation 0 is never issued and reads as "not known".
#[test]
fn binding_and_cause_records_are_one_line_with_their_documented_text() {
    let cases = [
        (
            spawn_binding(id(3, 4), None),
            "SPAWN BINDING pid=3 incarnation=4 root=none\n",
        ),
        (
            spawn_binding(id(7, 12), Some(id(5, 9))),
            "SPAWN BINDING pid=7 incarnation=12 root=5 root_incarnation=9\n",
        ),
        (
            spawn_binding(id(5, 9), Some(id(5, 9))),
            "SPAWN BINDING pid=5 incarnation=9 root=5 root_incarnation=9\n",
        ),
        (
            bound_end_cause(id(7, 12), Some(EndCause::Own)),
            "BOUND END CAUSE pid=7 incarnation=12 cause=self\n",
        ),
        (
            bound_end_cause(id(5, 9), Some(EndCause::Kill(id(2, 3)))),
            "BOUND END CAUSE pid=5 incarnation=9 cause=kill by=2 by_incarnation=3\n",
        ),
        (
            bound_end_cause(id(7, 12), Some(EndCause::Subtree(id(5, 9)))),
            "BOUND END CAUSE pid=7 incarnation=12 cause=subtree origin=5 origin_incarnation=9\n",
        ),
        (
            bound_end_cause(id(7, 12), None),
            "BOUND END CAUSE pid=7 incarnation=12 cause=unknown\n",
        ),
    ];
    for (line, expected) in &cases {
        assert_eq!(one_line(line), *expected);
        assert!(lifecycle_kind(expected).is_some(), "{expected:?}");
    }
    // The longest of each still fits one line buffer.
    let max = id(u64::MAX, u64::MAX);
    for line in [
        spawn_binding(max, Some(max)),
        bound_end_cause(max, Some(EndCause::Subtree(max))),
        bound_end_cause(max, Some(EndCause::Kill(max))),
    ] {
        assert!(one_line(&line).len() <= LINE_BYTES);
        assert!(
            lifecycle_kind(line.as_str()).is_some(),
            "{:?}",
            line.as_str()
        );
    }
}

#[test]
fn bound_end_records_put_the_cause_between_the_kill_and_the_terminal() {
    let cause = || bound_end_cause(id(7, 12), Some(EndCause::Kill(id(3, 4))));
    let killed: Vec<_> = bound_end_records(7, 3, Outcome::Killed, cause())
        .into_iter()
        .flatten()
        .map(|line| line.as_str().to_owned())
        .collect();
    assert_eq!(
        killed,
        [
            "USER KILLED pid=7 by=3\n",
            "BOUND END CAUSE pid=7 incarnation=12 cause=kill by=3 by_incarnation=4\n",
            "BOUND END TERMINAL pid=7 outcome=killed\n"
        ]
    );
}

/// U6: one `USER FAULT PC`, only when a PC is given (the builder profile),
/// and written right after its own `USER FAULT`.
#[test]
fn the_fault_writer_gives_one_pc_only_in_the_builder_form_and_right_after_its_fault() {
    let mut written = Vec::new();
    write_user_fault(12, 14, 0x1000, 6, Some(0x40_1000), |text| {
        written.push(text.to_owned())
    });
    assert_eq!(
        written,
        [
            "USER FAULT pid=12 vector=14 address=0x0000000000001000 error=0x0000000000000006\n",
            "USER FAULT PC pid=12 pc=0x0000000000401000\n"
        ]
    );
    written.clear();
    write_user_fault(12, 14, 0x1000, 6, None, |text| {
        written.push(text.to_owned())
    });
    assert_eq!(written.len(), 1);
    assert!(written[0].starts_with("USER FAULT pid=12 "));
}

#[test]
fn the_lifecycle_record_set_is_closed_and_other_kernel_lines_are_outside_it() {
    let records = [
        (spawn_ok(5, 1, "sh"), "SPAWN OK"),
        (
            spawn_aborted(6, 5, "image", SpawnAbort::Drained),
            "SPAWN ABORTED",
        ),
        (user_exit(5, -1), "USER EXIT"),
        (user_killed(5, 1), "USER KILLED"),
        (user_fault(5, 13, 0, 0), "USER FAULT"),
        (user_fault_pc(5, 7), "USER FAULT PC"),
        (bound_end_terminal(5, Outcome::Killed), "BOUND END TERMINAL"),
        (spawn_binding(id(5, 6), None), "SPAWN BINDING"),
        (spawn_binding(id(5, 6), Some(id(5, 6))), "SPAWN BINDING"),
        (
            bound_end_cause(id(5, 6), Some(EndCause::Subtree(id(1, 2)))),
            "BOUND END CAUSE",
        ),
    ];
    for (line, kind) in &records {
        assert_eq!(
            lifecycle_kind(line.as_str()),
            Some(*kind),
            "{:?}",
            line.as_str()
        );
    }
    // Kernel self-test and diagnostic lines that share the words.
    for other in [
        "SPAWN OK\n",
        "SPAWN BOUNDED OK\n",
        "SPAWN EXHAUSTION OK\n",
        "SPAWN EXHAUSTION FAILED: never succeeded\n",
        "SPAWN EXHAUSTION frames_per_process=12\n",
        "USER SCHEDULER OK\n",
        "USER PROCESSES OK\n",
        "USER PREEMPTION OK\n",
        "USER MEMORY VALIDATION OK\n",
        "USER PROCESS SUITE FAILED\n",
        "USER PREEMPT pid=4 ticks=9\n",
        "USER EXIT pid=4 status=0 extra\n",
        "BOUND END TERMINAL pid=4 outcome=stopped\n",
        "SPAWN BINDING pid=4 incarnation=5 root=none extra\n",
        "SPAWN BINDING pid=4 incarnation=5 root=6\n",
        "SPAWN BINDING pid=4 incarnation=5 root=none root_incarnation=6\n",
        "SPAWN BINDING pid=4 root=none\n",
        "BOUND END CAUSE pid=4 incarnation=5 cause=stopped\n",
        "BOUND END CAUSE pid=4 incarnation=5 cause=kill by=2\n",
        "BOUND END CAUSE pid=4 incarnation=5 cause=self by=2 by_incarnation=3\n",
        "BOUND END CAUSE pid=4 incarnation=5 cause=subtree origin=2\n",
    ] {
        assert_eq!(lifecycle_kind(other), None, "{other:?}");
    }
}

/// U5 (Kimi, 0c8a2a7f): in the kernel log, a lifecycle record is an entry the
/// kernel's own serial writer made (flag `INFERRED`), not truncated, partial
/// or damaged, whose source is the record's first word and whose text is the
/// whole record line without its `\n`. A service entry can carry the same
/// text but never that identity. How `dmesg`/`logs` frame an entry around
/// that text is presentation and not promised.
#[test]
fn a_record_is_one_whole_inferred_kernel_log_entry_and_services_cannot_forge_one() {
    use crate::kernel_log::Log;
    let log = Log::new();
    let lines = [
        spawn_ok(3, 1, "sh"),
        spawn_aborted(4, 3, "image", SpawnAbort::BoundEnd),
        user_exit(3, 0),
        user_killed(3, 1),
        user_fault(3, 14, 0x1000, 4),
        user_fault_pc(3, 0x40_1000),
        bound_end_terminal(3, Outcome::Killed),
        spawn_binding(id(3, 7), Some(id(1, 2))),
        bound_end_cause(id(3, 7), Some(EndCause::Kill(id(1, 2)))),
    ];
    for line in &lines {
        for byte in line.as_str().bytes() {
            log.byte(byte, Some(9));
        }
    }
    let forged = b"stream=stderr USER EXIT pid=3 status=0";
    assert!(log.emit(b"service.fsd", 6, Some(9), forged, 0));
    let mut cursor = 0;
    let mut kinds = Vec::new();
    while let Ok(read) = log.read(cursor) {
        let Some(record) = read.record else { break };
        kinds.push(lifecycle_entry(
            record.flags,
            record.source(),
            record.text(),
        ));
        cursor = read.next;
    }
    let expected: Vec<_> = lines
        .iter()
        .map(|line| lifecycle_kind(line.as_str()))
        .chain([None])
        .collect();
    assert_eq!(kinds, expected);
}

/// r3: the exact record text, emitted by a service, is still not a record:
/// identity needs the kernel's own writer (`inferred`) and the record's
/// first word as source, not only matching text.
#[test]
fn a_service_entry_with_the_exact_record_text_is_not_a_record() {
    let log = crate::kernel_log::Log::new();
    let text = b"USER EXIT pid=3 status=0";
    assert!(log.emit(b"service.fsd", 6, Some(9), text, 0));
    assert!(log.emit(b"USER", 6, Some(9), text, 0));
    // Not a production service path (services emit with flags 0); shows the
    // source check stands on its own beside the `inferred` check.
    assert!(log.emit(
        b"service.fsd",
        6,
        Some(9),
        text,
        crate::kernel_log::INFERRED
    ));
    for byte in user_exit(3, 0).as_str().bytes() {
        log.byte(byte, Some(9));
    }
    let mut cursor = 0;
    let mut seen = Vec::new();
    while let Ok(read) = log.read(cursor) {
        let Some(record) = read.record else { break };
        assert_eq!(record.text(), text);
        seen.push(lifecycle_entry(
            record.flags,
            record.source(),
            record.text(),
        ));
        cursor = read.next;
    }
    assert_eq!(seen, [None, None, None, Some("USER EXIT")]);
}

#[test]
fn record_identity_reads_the_kernel_logs_own_flag_bits() {
    use crate::kernel_log::{INFERRED, LOSS, PARTIAL, TRUNCATED};
    assert_eq!(LOG_INFERRED, INFERRED);
    assert_eq!(LOG_DAMAGED, TRUNCATED | PARTIAL | LOSS);
}

/// #134 evidence: an unbound end has an incarnation-bearing cause record too:
/// `self` after its own `USER EXIT`/`USER FAULT`, or the kill by its parent's
/// incarnation right after `USER KILLED`.
#[test]
fn unbound_end_causes_name_the_incarnation_and_the_killer() {
    assert_eq!(
        one_line(&user_end_cause(id(9, 14), EndCause::Own)),
        "USER END CAUSE pid=9 incarnation=14 cause=self\n"
    );
    let mut written = Vec::new();
    write_unbound_kill(id(9, 14), id(3, 4), |text| written.push(text.to_owned()));
    assert_eq!(
        written,
        [
            "USER KILLED pid=9 by=3\n",
            "USER END CAUSE pid=9 incarnation=14 cause=kill by=3 by_incarnation=4\n"
        ]
    );
    for line in &written {
        assert!(lifecycle_kind(line).is_some(), "{line:?}");
    }
    assert_eq!(lifecycle_kind(&written[1]), Some("USER END CAUSE"));
    // An unbound end has no subtree or unknown cause.
    for other in [
        "USER END CAUSE pid=9 incarnation=14 cause=subtree origin=3 origin_incarnation=4\n",
        "USER END CAUSE pid=9 incarnation=14 cause=unknown\n",
        "USER END CAUSE pid=9 incarnation=14 cause=kill by=3\n",
        "USER END CAUSE pid=9 cause=self\n",
    ] {
        assert_eq!(lifecycle_kind(other), None, "{other:?}");
    }
    let max = id(u64::MAX, u64::MAX);
    assert!(one_line(&user_end_cause(max, EndCause::Kill(max))).len() <= LINE_BYTES);
}

/// N1 review (kimi-n1-c2f8832a): the kernel's normalized fault line is a
/// defined record, `FAULT1`, written as one whole line right before its
/// `USER FAULT`, with the text `scripts/fault-equivalence.py` reads.
#[test]
fn the_normalized_fault_record_is_one_line_in_the_closed_set() {
    use crate::arch::{Access, FaultClass, UserFault};
    let fault = UserFault {
        class: FaultClass::Permission,
        access: Some(Access::Write),
        from_user: true,
        address: 0,
    };
    assert_eq!(
        one_line(&user_fault_kind(484, fault)),
        "FAULT1 pid=484 kind=permission access=write user=1 address=0x0000000000000000\n"
    );
    let undefined = UserFault {
        class: FaultClass::FloatingPoint,
        access: None,
        from_user: true,
        address: 0x40_1000,
    };
    let line = user_fault_kind(u64::MAX, undefined);
    assert_eq!(
        one_line(&line),
        "FAULT1 pid=18446744073709551615 kind=floating-point access=none user=1 address=0x0000000000401000\n"
    );
    assert_eq!(lifecycle_kind(line.as_str()), Some("FAULT1"));
    for class in [
        FaultClass::Translation,
        FaultClass::Permission,
        FaultClass::Alignment,
        FaultClass::Undefined,
        FaultClass::FloatingPoint,
        FaultClass::Other,
    ] {
        for access in [
            None,
            Some(Access::Read),
            Some(Access::Write),
            Some(Access::Execute),
        ] {
            let line = user_fault_kind(
                5,
                UserFault {
                    class,
                    access,
                    from_user: true,
                    address: 7,
                },
            );
            assert_eq!(
                lifecycle_kind(line.as_str()),
                Some("FAULT1"),
                "{:?}",
                line.as_str()
            );
        }
    }
    for other in [
        "FAULT1 pid=4 kind=bogus access=write user=1 address=0x0000000000000000\n",
        "FAULT1 pid=4 kind=permission access=write user=0 address=0x0000000000000000\n",
        "FAULT1 pid=4 kind=permission access=sideways user=1 address=0x0000000000000000\n",
        "FAULT1 pid=4 kind=permission access=write user=1 address=0x0\n",
        "FAULT1 pid=4 kind=permission access=write user=1 address=0x0000000000000000 x\n",
    ] {
        assert_eq!(lifecycle_kind(other), None, "{other:?}");
    }
    let log = crate::kernel_log::Log::new();
    for byte in user_fault_kind(484, fault).as_str().bytes() {
        log.byte(byte, Some(9));
    }
    let record = log.read(0).unwrap().record.unwrap();
    assert_eq!(
        lifecycle_entry(record.flags, record.source(), record.text()),
        Some("FAULT1")
    );
}

/// Only the classifier array and the trace fixture consume these literals.
/// Match at the opening quote, including context, so an emission with the
/// same text elsewhere in kernel_log.rs remains subject to the scan.
fn log_input(before: &str, after: &str) -> bool {
    (before.ends_with("b\"Safe mode:\",\n        b")
        && after.starts_with("\"USER INIT STARTED\",\n        b\"PROCESS RECORDS READY\","))
        || (before.ends_with("\n        line(b")
            && after
                .starts_with(r#""SPAWN OK pid=4\nSMP OPERATOR TRAP cpu=2\nUSER EXIT pid=4\n");"#))
}

#[test]
fn log_inputs_do_not_exempt_output() {
    assert!(!log_input("serial_write(", r#""USER INIT STARTED");"#));
    assert!(!log_input(
        "\n        emit_line(b",
        r#""SPAWN OK pid=4\nSMP OPERATOR TRAP cpu=2\nUSER EXIT pid=4\n");"#
    ));
}

/// Mechanical prevention (N1 review): every kernel source string that opens
/// with a record word (`SPAWN`, `USER`, `BOUND`, `FAULT1`) is either a record
/// opening inside this formatter module or one of the listed non-record
/// lines or log inputs. The contract names the non-record lines. A new
/// per-process line in these words fails here until it is a defined record
/// or listed (and documented) as not one.
#[test]
fn every_kernel_line_in_the_record_namespace_is_a_record_form_or_listed() {
    /// (literal, files) for non-record lines: boot self-test results,
    /// a scheduler diagnostic and assertion/panic text.
    const NON_RECORD: &[&str] = &[
        "SPAWN",
        "SPAWN ABORTED before its parent's SPAWN OK",
        "SPAWN ABORTED with live handles",
        "SPAWN ABORTED with owned frames",
        "SPAWN BOUNDED OK\\n",
        "SPAWN EXHAUSTION FAILED at quota +",
        "SPAWN EXHAUSTION FAILED: never succeeded\\n",
        "SPAWN EXHAUSTION FAILED: success not reclaimed\\n",
        "SPAWN EXHAUSTION OK\\n",
        "SPAWN EXHAUSTION frames_per_process=",
        "SPAWN OK\\n",
        "USER MEMORY VALIDATION OK\\n",
        "USER PREEMPT pid=",
        "USER PREEMPTION OK\\n",
        "USER PROCESS SUITE FAILED\\n",
        "USER PROCESSES OK\\n",
        "USER SCHEDULER OK\\n",
    ];
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    let mut stack = std::vec![root.clone()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs")
                && !path.to_string_lossy().ends_with("_tests.rs")
            {
                files.push(path);
            }
        }
    }
    assert!(files.len() > 50, "the scan saw too few kernel sources");
    // The closed set (record contract 6): kind names; each opens as
    // `KIND pid=`.
    const FORMS: &[&str] = &[
        "SPAWN OK",
        "SPAWN ABORTED",
        "SPAWN BINDING",
        "FAULT1",
        "USER EXIT",
        "USER KILLED",
        "USER FAULT",
        "USER FAULT PC",
        "USER END CAUSE",
        "BOUND END CAUSE",
        "BOUND END TERMINAL",
    ];
    let mut unlisted = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for path in &files {
        let text = std::fs::read_to_string(path).unwrap();
        let formatter = path.ends_with("kernel_record.rs");
        for (at, _) in text.match_indices('"') {
            let rest = &text[at + 1..];
            if !["SPAWN", "USER", "BOUND", "FAULT1"].iter().any(|w| {
                rest.starts_with(w)
                    && !rest[w.len()..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
            }) {
                continue;
            }
            let Some(end) = rest.find('"') else { continue };
            let literal = &rest[..end];
            if formatter {
                // A builder or the parser: only the closed set's openings and
                // kind names. A new form built here fails until it is added
                // to the set (and so to the parser and the contract).
                if !FORMS.contains(&literal)
                    && !FORMS
                        .iter()
                        .any(|form| literal == std::format!("{form} pid="))
                {
                    unlisted.push(std::format!("{}: {literal:?}", path.display()));
                }
                continue;
            }
            if *path == root.join("kernel_log.rs") && log_input(&text[..at], &text[at..]) {
                continue;
            }
            seen.insert(literal.to_owned());
            if !NON_RECORD.contains(&literal) {
                unlisted.push(std::format!("{}: {literal:?}", path.display()));
            }
        }
    }
    assert!(
        unlisted.is_empty(),
        "record-namespace lines outside the closed set: {unlisted:?}"
    );
    for listed in NON_RECORD {
        assert!(
            seen.contains(*listed),
            "listed line {listed:?} no longer exists; drop it"
        );
        let line = std::format!("{}\n", listed.trim_end_matches("\\n"));
        assert_eq!(lifecycle_kind(&line), None, "{listed:?} is a record form");
    }
    // The contract's list is exactly this one, entry for entry: each listed
    // literal appears in it as `<literal>` (without a trailing `\n`), and it
    // lists nothing else in that block.
    let doc = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/OPERATOR-OBSERVATIONS.md"),
    )
    .unwrap();
    let start = doc
        .find("<!-- non-record-lines -->")
        .expect("contract list marker");
    let end = doc[start..]
        .find("<!-- /non-record-lines -->")
        .expect("list end")
        + start;
    let mut documented: Vec<&str> = doc[start..end]
        .lines()
        .filter_map(|l| l.trim().strip_prefix("- `"))
        .filter_map(|l| l.split_once('`').map(|(literal, _)| literal))
        .collect();
    documented.sort_unstable();
    let mut listed: Vec<&str> = NON_RECORD
        .iter()
        .map(|l| l.trim_end_matches("\\n"))
        .collect();
    listed.sort_unstable();
    assert_eq!(
        documented, listed,
        "the contract's non-record list differs from NON_RECORD"
    );
}
