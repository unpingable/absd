use super::*;
use crate::handle::{Object, RIGHT_WRITE};
use crate::observation;
use crate::process::{Process, ProcessState, WaitKind};

fn word(record: &[u8; BYTES], at: usize) -> u64 {
    u64::from_le_bytes(record[at * 8..at * 8 + 8].try_into().unwrap())
}

#[test]
fn readable_wait_adds_code_nine_without_renumbering_existing_waits() {
    for (kind, code) in [
        (WaitKind::None, 0),
        (WaitKind::Child, 1),
        (WaitKind::Cell, 2),
        (WaitKind::Pipe, 3),
        (WaitKind::Console, 4),
        (WaitKind::Sleep, 5),
        (WaitKind::RtRelease, 6),
        (WaitKind::Nic, 7),
        (
            WaitKind::NicObservation {
                handle: 3,
                address: 0x1000,
                query: QUERY_NIC,
            },
            7,
        ),
        (WaitKind::StopFence, 8),
        (WaitKind::Readable, 9),
    ] {
        let process = Process {
            wait_kind: kind,
            ..Process::EMPTY
        };
        assert_eq!(word(&process_record(&process, 0, 0), 8), code);
    }
}

#[test]
fn current_process_state_is_observed_without_exporting_fault_addresses_or_pc() {
    let mut process = Process::EMPTY;
    process.pid = 47;
    process.parent = 2;
    process.state = ProcessState::Waiting;
    process.wait_kind = WaitKind::Pipe;
    process.program = 30;
    process.fault_address = 0xdeadbeef;
    // #231: the faulting PC goes to the wait-right holder only.
    process.fault_pc = 0xfeedface;
    // #231: crash registers go to the original parent's wait only.
    process.crash_record = true;
    process.crash_regs = crate::syscall::CrashRegs::new(
        crate::syscall::CRASH_ARCH_X86_64,
        &core::array::from_fn::<u64, 20, _>(|i| 0xc0ffee00 + i as u64),
    )
    .unwrap();
    process
        .handles
        .insert(Object::Console, RIGHT_WRITE)
        .unwrap();
    let record = observation::process_record(&process, 900, 3);
    assert_eq!(word(&record, 0), 1);
    assert_eq!(word(&record, 1), 1);
    assert_eq!(word(&record, 2), 900);
    assert_eq!(word(&record, 3), 3);
    assert_eq!(word(&record, 4), 47);
    assert_eq!(word(&record, 5), 2);
    assert_eq!(word(&record, 7), 4);
    assert_eq!(word(&record, 8), 3);
    assert_eq!(word(&record, 9), 1);
    let registers = (0..20).map(|i| 0xc0ffee00 + i);
    for secret in [0xdeadbeefu64, 0xfeedface].into_iter().chain(registers) {
        assert!(!record.windows(8).any(|bytes| bytes == secret.to_le_bytes()));
    }
}

#[test]
fn terminal_process_outcomes_are_distinct_from_a_running_process() {
    let mut process = Process::EMPTY;
    process.pid = 48;
    process.state = ProcessState::Exited;
    process.exit_status = -4;
    let record = observation::process_record(&process, 901, 5);
    assert_eq!(word(&record, 7), 5);
    assert_eq!(word(&record, 10) as i64, -4);
    process.state = ProcessState::Faulted;
    process.fault_vector = 14;
    let record = observation::process_record(&process, 902, 5);
    assert_eq!(word(&record, 7), 6);
    assert_eq!(word(&record, 11), 14);
}

#[test]
fn no_cpu_claim_is_explicitly_unknown() {
    let record = observation::process_record(&Process::EMPTY, 0, 0);
    assert_eq!(word(&record, 12), u64::MAX);
    assert!(record[15 * 8..].iter().all(|byte| *byte == 0));
}

fn golden(text: &str) -> [u8; BYTES] {
    let text = text.trim();
    assert_eq!(text.len(), BYTES * 2);
    core::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
}

#[test]
fn process_encoder_matches_platform_shared_vector() {
    let mut process = Process::EMPTY;
    process.pid = 47;
    process.parent = 2;
    process.program = 30;
    process.state = ProcessState::Waiting;
    process.wait_kind = WaitKind::Pipe;
    process.may_spawn = false;
    process
        .handles
        .insert(Object::Console, RIGHT_WRITE)
        .unwrap();
    assert_eq!(
        process_record(&process, 900, 3),
        golden(include_str!("../tests/fixtures/observation-process-v1.hex"))
    );
}

#[test]
fn nic_encoder_matches_platform_shared_vectors() {
    let info = crate::nic::NicInfo {
        mac: [2, 0, 0, 0x12, 0x34, 0x56],
        flags: crate::nic::NIC_FLAG_LINK_UP,
        rx_frames: 11,
        rx_refused: 12,
        rx_missed: 13,
        tx_frames: 14,
        tx_refused: 15,
        tx_errors: 16,
        backend: crate::nic::NIC_BACKEND_RTL8125,
    };
    let identity = Some((0x219, info.mac));
    assert_eq!(
        nic_record(3, true, identity, Some(info), 900, 901),
        golden(include_str!("../tests/fixtures/observation-nic-v1.hex"))
    );
    assert_eq!(
        nic_record(3, false, None, None, 900, 901),
        golden(include_str!(
            "../tests/fixtures/observation-nic-unavailable-v1.hex"
        ))
    );
    let disabled = crate::nic::NicInfo {
        flags: info.flags | crate::nic::NIC_FLAG_DISABLED,
        ..info
    };
    let record = nic_record(3, true, identity, Some(disabled), 900, 901);
    assert_eq!(word(&record, 5), 1);
    assert_eq!(
        word(&record, 6),
        u64::MAX,
        "disabled never reports a stale UP state"
    );
    assert_eq!(word(&record, 11), 11);
}

#[test]
fn candidate_encoder_matches_platform_shared_vector() {
    assert_eq!(
        candidate_record(0, 0x219, 0x10ec, 0x8125, true, 7, 902),
        golden(include_str!(
            "../tests/fixtures/observation-candidate-v1.hex"
        ))
    );
    assert_eq!(
        candidate_record(0, 0x219, 0x10ec, 0x8125, false, 7, 902),
        golden(include_str!(
            "../tests/fixtures/observation-candidate-inactive-v1.hex"
        ))
    );
}

#[test]
fn capacity_record_reports_actual_tables_without_changing_the_spawn_vector() {
    let record = capacity_record(7);
    assert_eq!(
        (word(&record, 0), word(&record, 1), word(&record, 2)),
        (1, 4, 7)
    );
    assert_eq!(
        (
            word(&record, 3),
            word(&record, 4),
            word(&record, 5),
            word(&record, 6),
            word(&record, 7)
        ),
        (64, 128, 64, 512, 32)
    );
    assert!(record[64..].iter().all(|b| *b == 0));
    let hex = include_str!("../tests/fixtures/capacity-v1-512.hex").trim();
    let bytes: std::vec::Vec<_> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect();
    assert_eq!(capacity_record(0).as_slice(), bytes);
}

#[test]
fn terminating_process_matches_the_shared_v1_wire_vector() {
    let process = Process {
        pid: 47,
        parent: 2,
        program: 30,
        state: ProcessState::Terminating,
        cpu_owner: Some(crate::process::CpuClaim { cpu: 1, epoch: 9 }),
        claim_epoch: 9,
        ..Process::EMPTY
    };
    assert!(!process.is_terminal());
    assert_eq!(
        &process_record(&process, 900, 3),
        include_bytes!("../conformance/session-bound-v1/terminating-process-v1.bin")
    );
}

#[test]
fn frame_peak_is_separate_versioned_output() {
    let record = observation::frame_peak_record(900, 1234);
    assert_eq!(
        record,
        golden(include_str!("../tests/fixtures/frame-peak-v1.hex"))
    );
    assert_eq!(word(&record, 0), 1);
    assert_eq!(word(&record, 1), 5);
    assert_eq!(word(&record, 2), 900);
    assert_eq!(word(&record, 3), 1234);
    assert_eq!(word(&record, 4), 4096);
    assert!(record[40..].iter().all(|byte| *byte == 0));
}

#[test]
fn frame_peak_requires_diagnostics_without_root_console_fallback() {
    let mut handles = crate::handle::HandleTable::new(1);
    assert!(observation::authorize_reader(&handles, 0, true, 258).is_err());
    let console = handles.insert(Object::Console, RIGHT_WRITE).unwrap();
    assert!(observation::authorize_reader(&handles, console, true, 258).is_err());
    assert!(observation::authorize_reader(&handles, 0, true, 258).is_err());
    assert!(observation::authorize_reader(&handles, 0, true, observation::QUERY_CAPACITY).is_ok());
    let wrong_right = handles.insert(Object::Diagnostics, 0).unwrap();
    assert!(observation::authorize_reader(&handles, wrong_right, false, 258).is_err());
    let diagnostic = handles
        .insert(Object::Diagnostics, crate::handle::RIGHT_READ)
        .unwrap();
    assert!(observation::authorize_reader(&handles, diagnostic, false, 258).is_ok());
    assert!(observation::authorize_reader(&handles, 0, false, 258).is_ok());
}

fn label(text: &[u8]) -> absd_abi::syscall::DisplayLabel {
    let mut raw = [0u8; absd_abi::syscall::SPAWN_DISPLAY_LABEL_RECORD_BYTES];
    raw[..8].copy_from_slice(&(text.len() as u64).to_le_bytes());
    raw[8..8 + text.len()].copy_from_slice(text);
    absd_abi::syscall::DisplayLabel::parse(&raw).unwrap()
}

#[test]
fn display_label_extends_the_zero_tail_without_a_version_change() {
    let mut process = Process::EMPTY;
    process.pid = 12;
    process.parent = 11;
    process.program = absd_abi::program::IMAGE as usize;
    process.state = ProcessState::Running;
    let unlabelled = process_record(&process, 5, 4);
    assert!(unlabelled[15 * 8..].iter().all(|&b| b == 0));
    // A filesystem image that declares the catalog name "init" keeps its
    // kernel-observed image index; the label sits only in words 15..=19.
    process.display_label = label(b"init");
    assert!(
        process_record_with_label(&process, 5, 4, false) == unlabelled,
        "hidden label must leave the entire record as it was before labeling"
    );
    let record = process_record(&process, 5, 4);
    assert_eq!(word(&record, 0), 1, "version unchanged");
    assert_eq!(word(&record, 6), absd_abi::program::IMAGE);
    assert_eq!(&record[..15 * 8], &unlabelled[..15 * 8]);
    assert_eq!(word(&record, 15), 4);
    assert_eq!(&record[16 * 8..16 * 8 + 4], b"init");
    assert!(record[16 * 8 + 4..].iter().all(|&b| b == 0));
    assert_eq!(
        record,
        golden(include_str!(
            "../tests/fixtures/observation-process-v1-label.hex"
        ))
    );
}

/// Owner bound 2026-11-16: the declared label is untrusted display metadata.
/// Only the ABI, the process slot, staging, the spawn handlers and the
/// observation record may name it; no serial output carries it, and no
/// policy reads it.
#[test]
fn display_label_has_no_consumer_beyond_observation_and_no_serial_output() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let listed = std::process::Command::new("git")
        .args([
            "-C",
            root.to_str().unwrap(),
            "grep",
            "-l",
            "-I",
            "-E",
            "display_label|DisplayLabel|DISPLAY_LABEL",
        ])
        .output()
        .expect("git grep");
    let listed = std::string::String::from_utf8(listed.stdout).unwrap();
    let allowed = [
        "abi/src/syscall.rs",
        "src/process.rs",
        "src/sched_staged.rs",
        "src/observation.rs",
        "src/observation_tests.rs",
        "src/syscalls/staged_spawn.rs",
        "tests/staged-construct-dispatch.rs.in",
        "tests/staged-spawn-host.rs.in",
    ];
    let unexpected: std::vec::Vec<&str> = listed
        .lines()
        .filter(|path| !path.ends_with(".md") && !allowed.contains(path))
        .collect();
    assert!(
        unexpected.is_empty(),
        "declared-label consumers outside observation: {unexpected:?}"
    );
    for path in allowed
        .iter()
        .filter(|path| path.starts_with("src/") || path.starts_with("abi/"))
    {
        let text = std::fs::read_to_string(root.join(path)).unwrap();
        for line in text.lines().filter(|line| line.contains("serial::")) {
            assert!(
                !line.to_ascii_lowercase().contains("label"),
                "{path}: serial output names the label: {line}"
            );
        }
    }
}

/// binding-observe: the process record carries the row's incarnation (word
/// 20) and its bound root's pid and incarnation (words 21 and 22, zero for
/// an unbound process). Word 20 is zero only for an empty slot; incarnation
/// 0 is never issued.
#[test]
fn a_process_row_carries_its_incarnation_and_bound_root() {
    let mut process = Process::EMPTY;
    process.pid = 47;
    process.parent = 2;
    process.state = ProcessState::Runnable;
    process.incarnation = 61;
    let record = process_record(&process, 900, 3);
    assert_eq!(word(&record, INCARNATION_WORD), 61);
    assert_eq!(word(&record, INCARNATION_WORD + 1), 0);
    assert_eq!(word(&record, INCARNATION_WORD + 2), 0);
    process.bound_account = 40;
    process.bound_incarnation = 55;
    let record = process_record(&process, 900, 3);
    assert_eq!(word(&record, INCARNATION_WORD), 61);
    assert_eq!(word(&record, INCARNATION_WORD + 1), 40);
    assert_eq!(word(&record, INCARNATION_WORD + 2), 55);
    // The words after the label; the label's own words are untouched.
    assert_eq!(INCARNATION_WORD, DISPLAY_LABEL_WORD + 5);
    assert!(record[(INCARNATION_WORD + 3) * 8..].iter().all(|b| *b == 0));
}

#[test]
fn process_row_reports_execute_memory_in_allocated_attribute_bits() {
    let mut process = Process::EMPTY;
    assert_eq!(PROCESS_ATTRIBUTES_WORD, 31);
    assert_eq!(PROCESS_ATTRIBUTE_EXECUTE_MEMORY, 1 << 0);
    assert_eq!(
        word(&process_record(&process, 0, 0), PROCESS_ATTRIBUTES_WORD),
        0
    );
    process.execute_memory = true;
    let record = process_record(&process, 0, 0);
    assert_eq!(word(&record, PROCESS_ATTRIBUTES_WORD), 1);
    for at in 23..PROCESS_ATTRIBUTES_WORD {
        assert_eq!(word(&record, at), 0, "word {at}");
    }
    assert!(
        record[(PROCESS_ATTRIBUTES_WORD + 1) * 8..]
            .iter()
            .all(|b| *b == 0)
    );
}

#[test]
fn bound_process_encoder_matches_platform_shared_vector() {
    let mut process = Process::EMPTY;
    process.pid = 47;
    process.parent = 2;
    process.program = 30;
    process.state = ProcessState::Terminating;
    process.incarnation = 61;
    process.bound_account = 40;
    process.bound_incarnation = 55;
    assert_eq!(
        process_record(&process, 900, 3),
        golden(include_str!(
            "../tests/fixtures/observation-process-v1-binding.hex"
        ))
    );
}
