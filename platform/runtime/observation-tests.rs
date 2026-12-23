//! Host readout of the shared kernel-produced process frame.
#![allow(dead_code)]
#[path = "src/observation.rs"]
mod observation;
static RESULT: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(-38);
static LAST_QUERY: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn peak_golden() -> [u8; 256] {
    let text = include_str!("../tests/fixtures/frame-peak-v1.hex").trim();
    core::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
}
unsafe fn syscall3(number: u64, handle: u64, address: u64, query: u64) -> i64 {
    if number == 0x7fc8 {
        return ACCOUNTING.with(|fixture| {
            let fixture = fixture.borrow();
            let (expected_handle, request, response) = fixture.as_ref().unwrap();
            assert_eq!(handle, *expected_handle);
            assert!(query >= response.len() as u64);
            // The runtime owns this output span and encoded a complete request.
            let actual = unsafe { std::slice::from_raw_parts(address as *const u8, 32) };
            assert_eq!(actual, request);
            unsafe {
                core::ptr::copy_nonoverlapping(
                    response.as_ptr(),
                    address as *mut u8,
                    response.len(),
                )
            };
            response.len() as i64
        });
    }
    assert_eq!((number, handle), (0x7fc1, 0));
    LAST_QUERY.store(query, std::sync::atomic::Ordering::Relaxed);
    let result = RESULT.load(std::sync::atomic::Ordering::Relaxed);
    if result == 0 {
        unsafe {
            core::ptr::copy_nonoverlapping(peak_golden().as_ptr(), address as *mut u8, 256);
        }
    }
    result
}
#[test]
fn terminating_wire_state_remains_distinct_from_terminal_and_unknown() {
    let frame = include_bytes!("../conformance/session-bound-v1/terminating-process-v1.bin");
    assert_eq!(observation::word(frame, 0), 1);
    assert_eq!(observation::word(frame, 4), 47);
    assert_eq!(
        observation::state(observation::word(frame, 7)),
        "terminating"
    );
    assert_eq!(observation::state(5), "exited");
    assert_eq!(observation::state(6), "faulted");
    assert_eq!(observation::state(7), "killed");
    assert_eq!(observation::state(9), "unknown");
    assert_eq!(observation::word(frame, 12), 1);
    assert_eq!(observation::word(frame, 13), 9);
}

#[test]
fn frame_peak_decodes_its_own_version_and_allows_unknown_fields() {
    let frame = peak_golden();
    let peak = observation::FramePeak::decode(&frame).unwrap();
    assert_eq!(
        (peak.ticks, peak.peak_frames, peak.frame_bytes),
        (900, 1234, 4096)
    );
    let mut extended = frame;
    extended[255] = 99;
    assert_eq!(observation::FramePeak::decode(&extended), Ok(peak));
    for (word, wrong) in [(0, 2u64), (1, 4), (4, 8192)] {
        let mut invalid = frame;
        invalid[word * 8..word * 8 + 8].copy_from_slice(&wrong.to_le_bytes());
        assert_eq!(observation::FramePeak::decode(&invalid), Err(-22));
    }
}
#[test]
fn frame_peak_query_preserves_refusal_and_unsupported_results() {
    use std::sync::atomic::Ordering;
    for code in [-1, -38, -22] {
        RESULT.store(code, Ordering::Relaxed);
        assert_eq!(observation::frame_peak(), Err(code));
        assert_eq!(LAST_QUERY.load(Ordering::Relaxed), 258);
    }
    RESULT.store(0, Ordering::Relaxed);
    assert_eq!(observation::frame_peak().unwrap().peak_frames, 1234);
}

#[test]
fn display_label_record_is_the_sanitized_basename_and_round_trips() {
    use observation::display_label::{decode, record_for_path, RECORD_WORD};
    let embed = |record: [u8; 40]| {
        let mut frame = [0u8; 256];
        frame[RECORD_WORD * 8..RECORD_WORD * 8 + 40].copy_from_slice(&record);
        frame
    };
    let cc1 = record_for_path(b"/share/absd-clang/bin/cc1-fe-o0").unwrap();
    assert_eq!(u64::from_le_bytes(cc1[..8].try_into().unwrap()), 9);
    assert_eq!(decode(&embed(cc1)), Ok(Some("cc1-fe-o0")));
    assert_eq!(decode(&embed(record_for_path(b"/bin/test").unwrap())), Ok(Some("test")));
    assert_eq!(decode(&embed(record_for_path(b"./native-make").unwrap())), Ok(Some("native-make")));
    // Invalid names get no label: never truncated or rewritten.
    for bad in [b"/tmp/a b".as_slice(), b"/bin/cc -c", b"/x/a=b", b"/x/a\nb", b"/x/\x1b[2J", b"/x/\xff"] {
        assert_eq!(record_for_path(bad), None, "{bad:?}");
    }
    assert_eq!(record_for_path(&[b'x'; 33]), None);
    assert_eq!(decode(&embed(record_for_path(&[b'x'; 32]).unwrap())), Ok(Some(&"x".repeat(32)[..])));
    // Nothing to name: no record (the kernel refuses length 0).
    assert_eq!(record_for_path(b"/bin/"), None);
    assert_eq!(record_for_path(b""), None);
    // An all-zero tail is an older kernel's record: no label.
    assert_eq!(decode(&[0u8; 256]), Ok(None));
}

#[test]
fn display_label_negotiation_latches_an_older_kernels_refusal() {
    use observation::display_label::{negotiate, V1};
    use std::sync::atomic::AtomicU8;
    let old = AtomicU8::new(0);
    assert!(!negotiate(&old, || -22));
    assert!(!negotiate(&old, || panic!("asked again after a refusal")));
    let new = AtomicU8::new(0);
    assert!(negotiate(&new, || V1));
    assert!(negotiate(&new, || panic!("asked again after support")));
    // The older V1 construct probe value is not the label capability.
    assert!(!negotiate(&AtomicU8::new(0), || 0x535047330001));
}

type AccountingExchange = (u64, [u8; 32], Vec<u8>);

thread_local! {
    static ACCOUNTING: std::cell::RefCell<Option<AccountingExchange>> =
        const { std::cell::RefCell::new(None) };
}

const BOOT: [u8; 16] = [0x19; 16];

fn wire<const N: usize>(words: &[(usize, u64)]) -> [u8; N] {
    let mut out = [0; N];
    for &(index, value) in words {
        out[index * 8..index * 8 + 8].copy_from_slice(&value.to_le_bytes());
    }
    out
}

fn accounting<const N: usize>(version: u64, incarnation: u64, rows: &[[u8; N]]) {
    let mut request = wire(&[(0, version), (1, incarnation)]);
    request[16..].copy_from_slice(&BOOT);
    let mut header = wire::<N>(&[
        (0, version),
        (1, 6),
        (3, rows.len() as u64),
        (4, 1),
        (5, 4096),
        (13, incarnation),
    ]);
    header[64..80].copy_from_slice(&BOOT);
    let mut response = header.to_vec();
    response.extend(rows.iter().flatten());
    ACCOUNTING.with(|fixture| *fixture.borrow_mut() = Some((0, request, response)));
}

fn key() -> observation::item::ItemKey {
    use observation::{Incarnation, item::*};
    ItemKey {
        incarnation: Incarnation {
            boot: BOOT,
            number: 13,
        },
        kind: ItemKind::Process,
    }
}

#[test]
fn v3_item_selection_rejects_pid_keyed_and_successor_evidence() {
    use observation::item::*;
    let expected = key();
    let other = ItemKey {
        incarnation: observation::Incarnation {
            number: 14,
            ..expected.incarnation
        },
        ..expected
    };
    assert!(
        !expected.accepts_evidence(None),
        "PID-keyed evidence attached"
    );
    assert!(
        !expected.accepts_evidence(Some(other)),
        "successor evidence attached"
    );
    assert!(expected.accepts_evidence(Some(expected)));
    let mut scratch = [[0; observation::ACCOUNTING_V3_BYTES]; 2];
    let mut wrong = wire::<{ observation::ACCOUNTING_V3_BYTES }>(&[
        (0, 3),
        (1, 1),
        (3, 5),
        (4, 99),
        (7, 4),
        (20, 14),
        (28, 1),
    ]);
    accounting(3, 13, &[wrong]);
    assert_eq!(query(0, expected, Question::Why, &mut scratch), Err(-22));
    wrong[160..168].copy_from_slice(&13u64.to_le_bytes());
    accounting(3, 13, &[wrong]);
    assert_eq!(
        query(0, expected, Question::Alibi, &mut scratch)
            .unwrap()
            .finding,
        Finding::Alibi(Exclusion::NotExcluded)
    );
    accounting(3, 13, &[] as &[[u8; observation::ACCOUNTING_V3_BYTES]]);
    for question in [Question::Why, Question::Owe, Question::Alibi, Question::Who] {
        let result = query(0, expected, question, &mut scratch).unwrap();
        assert_eq!(
            (result.key, result.finding),
            (expected, Finding::Unavailable)
        );
    }
}

#[test]
fn v3_escrow_issue_and_authority_are_checked_independently_of_payer() {
    use observation::item::*;
    let row = wire::<{ observation::ACCOUNTING_V3_BYTES }>(&[
        (0, 3),
        (1, 8),
        (4, 99),
        (5, 81),
        (6, 104),
        (20, 13),
        (23, u64::MAX),
        (24, u64::MAX),
        (25, u64::MAX),
        (26, u64::MAX),
        (27, u64::MAX),
        (28, 3),
        (29, 2),
        (30, 110),
        (31, 1),
        (33, u64::MAX),
        (37, 4),
        (38, 110),
        (39, 8),
        (41, 101),
        (42, 3),
        (43, 102),
        (44, 1),
        (45, 77),
    ]);
    accounting(3, 13, &[row]);
    let mut scratch = [[0; observation::ACCOUNTING_V3_BYTES]; 2];
    let selected = ItemKey {
        kind: ItemKind::FsdEscrow(110),
        ..key()
    };
    let other_issue = ItemKey {
        kind: ItemKind::FsdEscrow(111),
        ..key()
    };
    assert_eq!(
        query(0, other_issue, Question::Who, &mut scratch)
            .unwrap()
            .finding,
        Finding::Unavailable
    );
    assert_eq!(
        query(0, selected, Question::Who, &mut scratch)
            .unwrap()
            .finding,
        Finding::Who {
            payer: ItemPayer::Provider(observation::Payer::FsdAccount {
                root_pid: 81,
                slot: 0,
                issue: 104
            }),
            authority: Some(Authority::FsdEscrow {
                issue: 110,
                issuer_pid: 8,
                issuer_issue: 101,
                source_pid: 77,
                source: EscrowSource::Lease {
                    slot: 1,
                    issue: 102
                }
            }),
        }
    );
}

#[test]
fn monitor_reads_accounting_with_unreadable_authority() {
    use observation::item::*;
    let mut scratch = [[0; observation::ACCOUNTING_V3_BYTES]; 2];
    for (kind, issue) in [(99, 13), (1, 14)] {
        let row = wire::<{ observation::ACCOUNTING_V3_BYTES }>(&[
            (0, 3),
            (1, 1),
            (4, 99),
            (7, 4),
            (20, 13),
            (28, 1),
            (37, kind),
            (38, issue),
        ]);
        accounting(3, 13, &[row]);
        let snapshot = observation::accounting_snapshot_v3_for_monitor(
            0,
            Some(key().incarnation),
            &mut scratch,
        )
        .unwrap();
        let record = snapshot.processes().next().unwrap();
        assert_eq!(observation::word(record, 20), 13);
        assert_eq!(recorded_authority(record), None);

        accounting(3, 13, &[row]);
        assert_eq!(query(0, key(), Question::Who, &mut scratch), Err(-22));

        let mut foreign = row;
        foreign[160..168].copy_from_slice(&14u64.to_le_bytes());
        accounting(3, 13, &[foreign]);
        assert!(matches!(
            observation::accounting_snapshot_v3_for_monitor(
                0,
                Some(key().incarnation),
                &mut scratch,
            ),
            Err(-22)
        ));
    }
}

#[test]
fn v2_exact_consumer_keeps_its_wire_request_and_stride() {
    let row = wire::<256>(&[(0, 2), (1, 1), (3, 5), (4, 99), (7, 4), (20, 13), (28, 1)]);
    accounting(2, 13, &[row]);
    let mut scratch = [[0; 256]; 2];
    let result =
        observation::accounting_snapshot(0, Some(key().incarnation), &mut scratch).unwrap();
    assert_eq!(result.version, 2);
    assert_eq!(result.rows, &[row]);
}
