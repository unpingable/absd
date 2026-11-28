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
