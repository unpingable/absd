#![allow(dead_code)]
extern crate alloc;
use staged_image::{Reader, Staging};
use std::cell::RefCell;
// PRODUCTION_MODULE
#[derive(Default)]
struct State {
    remote: bool,
    fs: bool,
    open_result: i64,
    stat_result: i64,
    read_result: isize,
    kind: u32,
    size: u64,
    closes: usize,
    calls: Vec<(u64, u64, u64, u64, Vec<u64>)>,
    syscall_result: i64,
    /// Per-syscall results that override `syscall_result`.
    by_number: Vec<(u64, i64)>,
    construct_version: i64,
    attach_rights_query: i64,
    /// What the own-account occupancy read (call 58 with the usage
    /// selector) returns and writes: `None` answers 0, no association.
    usage: Option<[u64; 10]>,
    usage_result: Option<i64>,
}
thread_local! { static STATE: RefCell<State> = RefCell::new(State::default()); }
mod construction {
    // PRODUCTION_ACCOUNT_USAGE
}
mod fsd {
    pub struct EscrowSpawn;
    pub fn publish_loaded(_:u64,_:&EscrowSpawn)->Result<u64,i64>{panic!("legacy staging adapter has no escrow selection")}
    pub fn active() -> bool {
        super::STATE.with(|s| s.borrow().remote)
    }
}
mod storage {
    use super::STATE;
    #[derive(Default)]
    struct RawAttr {
        kind: u32,
        size: u64,
    }
    enum Backend {
        Fs(()),
        None,
    }
    fn backend() -> Backend {
        if STATE.with(|s| s.borrow().fs) {
            Backend::Fs(())
        } else {
            Backend::None
        }
    }
    unsafe fn __absd_std_fs_open(path: *const u8, length: usize, flags: u32) -> i64 {
        assert_eq!(
            unsafe { std::slice::from_raw_parts(path, length) },
            b"/bin/test"
        );
        assert_eq!(flags, 1);
        STATE.with(|s| s.borrow().open_result)
    }
    unsafe fn __absd_std_fs_fstat(handle: u64, out: *mut RawAttr) -> i64 {
        assert_eq!(handle, 17);
        STATE.with(|s| {
            let s = s.borrow();
            unsafe {
                *out = RawAttr {
                    kind: s.kind,
                    size: s.size,
                }
            };
            s.stat_result
        })
    }
    unsafe fn __absd_std_fs_read_at(
        handle: u64,
        offset: u64,
        out: *mut u8,
        length: usize,
    ) -> isize {
        assert_eq!(handle, 17);
        assert_eq!(offset, 123);
        assert_eq!(length, 11);
        unsafe { *out = 91 };
        STATE.with(|s| s.borrow().read_result)
    }
    fn __absd_std_fs_close(handle: u64) -> i64 {
        assert_eq!(handle, 17);
        STATE.with(|s| s.borrow_mut().closes += 1);
        0
    }
    // PRODUCTION_IMAGE_FILE
}
fn result(raw: i64) -> Result<u64, i64> {
    if raw < 0 { Err(raw) } else { Ok(raw as u64) }
}
unsafe fn syscall3(number: u64, arg0: u64, arg1: u64, arg2: u64) -> i64 {
    let (pointer, pointer_words) = match number {
        48 => (arg0, 5),
        49 => (arg1, 3),
        52 if arg0 != 0 => (arg0, 4),
        53 => (arg1, 2),
        _ => (0, 0),
    };
    let words = if pointer_words == 0 {
        Vec::new()
    } else {
        assert_ne!(pointer, 0);
        unsafe { std::slice::from_raw_parts(pointer as *const u64, pointer_words).to_vec() }
    };
    if number == 58 && arg1 == 0x465341550001 {
        return STATE.with(|s| {
            let mut s = s.borrow_mut();
            s.calls.push((number, 0, arg1, arg2, Vec::new()));
            if let Some(result) = s.usage_result { return result; }
            let Some(words) = s.usage else { return 0 };
            for (index, word) in words.iter().enumerate() {
                unsafe { ((arg0 as *mut u8).add(index * 8) as *mut [u8; 8]).write_unaligned(word.to_le_bytes()) };
            }
            0x465344410001
        });
    }
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.calls.push((number, arg0, arg1, arg2, words));
        match (number, arg0) {
            (52, 0) => s.construct_version,
            (53, 0) => s.attach_rights_query,
            _ => s.by_number.iter().find(|(n, _)| *n == number).map_or(s.syscall_result, |&(_, r)| r),
        }
    })
}
// PRODUCTION_KERNEL_ADAPTER
fn setup(remote: bool) {
    STATE.with(|s| {
        *s.borrow_mut() = State {
            remote,
            fs: !remote,
            open_result: 17,
            kind: 1,
            size: 123456,
            read_result: 11,
            ..State::default()
        }
    });
}
#[test]
fn direct_and_fsd_files_hold_one_open_object_and_close_after_read() {
    for remote in [false, true] {
        setup(remote);
        let mut file = storage::ImageFile::open(b"/bin/test").unwrap();
        assert_eq!(file.length(), 123456);
        let mut out = [0; 11];
        assert_eq!(file.read_at(123, &mut out), Ok(11));
        assert_eq!(out[0], 91);
        assert_eq!(STATE.with(|s| s.borrow().closes), 0);
        drop(file);
        assert_eq!(STATE.with(|s| s.borrow().closes), 1);
    }
}
#[test]
fn metadata_refusals_close_the_open_file() {
    for case in [0, 1, 2] {
        setup(true);
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            match case {
                0 => s.stat_result = -5,
                1 => s.kind = 2,
                _ => s.size = staged_image::MAX_IMAGE_BYTES + 1,
            }
        });
        assert_eq!(
            storage::ImageFile::open(b"/bin/test").err(),
            Some(match case {
                0 => -5,
                1 => -21,
                _ => -27,
            })
        );
        assert_eq!(STATE.with(|s| s.borrow().closes), 1);
    }
}
#[test]
fn open_refusal_does_not_close_an_unowned_handle() {
    setup(true);
    STATE.with(|s| s.borrow_mut().open_result = -9);
    assert_eq!(storage::ImageFile::open(b"/bin/test").err(), Some(-9));
    assert_eq!(STATE.with(|s| s.borrow().closes), 0);
}
#[test]
fn read_refusal_is_propagated_and_file_still_closes() {
    setup(false);
    STATE.with(|s| s.borrow_mut().read_result = -5);
    let mut file = storage::ImageFile::open(b"/bin/test").unwrap();
    assert_eq!(file.read_at(123, &mut [0; 11]), Err(-5));
    drop(file);
    assert_eq!(STATE.with(|s| s.borrow().closes), 1);
}
#[test]
fn actual_syscall_adapter_encodes_fixed_records() {
    setup(true);
    STATE.with(|s| s.borrow_mut().syscall_result = 99);
    let copies = [[7, 1, 0], [8, 2, 1]];
    let mut staging = KernelStaging {
        constructed: None,
        escrow:None,
        copies: &copies,
        flags: 1 << 33,

        label: 0,
    };
    let header = [1u8; 64];
    assert_eq!(staging.begin(&header, 123456), Ok(99));
    assert_eq!(staging.load(99, 64, &header), Ok(()));
    assert_eq!(staging.commit(99), Ok(99));
    staging.abort(99);
    STATE.with(|s| {
        let s = s.borrow();
        assert_eq!(s.calls.len(), 4);
        assert_eq!(s.calls[0].0, 48);
        assert_eq!(s.calls[0].2, 1 << 33);
        assert_eq!(s.calls[0].3, 0);
        assert_eq!(
            s.calls[0].4,
            [
                header.as_ptr() as u64,
                64,
                123456,
                copies.as_ptr() as u64,
                2
            ]
        );
        assert_eq!(s.calls[1].0, 49);
        assert_eq!(s.calls[1].1, 99);
        assert_eq!(s.calls[1].3, 0);
        assert_eq!(s.calls[1].4, vec![64, header.as_ptr() as u64, 64]);
        assert_eq!(s.calls[2], (50, 99, 0, 0, vec![]));
        assert_eq!(s.calls[3], (51, 99, 0, 0, vec![]));
    });
}

#[test]
fn syscall_refusals_propagate_as_errors() {
    setup(true);
    STATE.with(|s| s.borrow_mut().syscall_result = -1);
    let mut staging = KernelStaging {
        constructed: None,
        escrow:None,
        copies: &[],
        flags: 0,

        label: 0,
    };
    // Every call refusing -1 includes the spawn-right probe: begin's -1 is
    // the missing spawn right. Load and commit are never translated.
    assert_eq!(staging.begin(&[0; 64], 64), Err(SPAWN_NOT_PERMITTED));
    assert_eq!(staging.load(99, 0, &[0; 64]), Err(-1));
    assert_eq!(staging.commit(99), Err(-1));
}

fn legacy_begin(begin: i64, probe: Option<i64>, copies: &[[u64; 3]]) -> (Result<u64, i64>, Vec<(u64, u64, u64, u64, Vec<u64>)>) {
    setup(true);
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.syscall_result = i64::MIN; // any unexpected call fails the comparison below
        s.by_number = vec![(48, begin)];
        if let Some(probe) = probe { s.by_number.push((50, probe)); }
    });
    let mut staging = KernelStaging { constructed: None, escrow: None, copies, flags: 0, label: 0 };
    let got = staging.begin(&[0; 64], 64);
    (got, STATE.with(|s| s.borrow().calls.clone()))
}

#[test]
fn begin_without_the_spawn_right_is_named() {
    // The kernel's begin -1, and the probe confirms the right is absent.
    for copies in [&[][..], &[[7, 1, 0], [8, 2, 1]][..]] {
        let (got, calls) = legacy_begin(-1, Some(-1), copies);
        assert_eq!(got, Err(SPAWN_NOT_PERMITTED));
        assert_eq!(SPAWN_NOT_PERMITTED, -2015);
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, 48);
        // The probe: spawn_commit with no token and a nonzero reserved word.
        assert_eq!(calls[1], (50, 0, 1, 0, vec![]));
    }
}

#[test]
fn other_begin_minus_one_causes_stay_minus_one() {
    // The process holds the spawn right (probe -22: the kernel got past the
    // right and refused the reserved word), so begin's -1 was a copy
    // record's rights, the console record or the escrow route: unchanged.
    for copies in [&[][..], &[[7, 1, 0]][..]] {
        let (got, calls) = legacy_begin(-1, Some(-22), copies);
        assert_eq!(got, Err(-1));
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1], (50, 0, 1, 0, vec![]));
    }
    // A probe answering anything but -1 never names the spawn right.
    for probe in [-22, -14, -9, 0, 5] {
        assert_eq!(legacy_begin(-1, Some(probe), &[]).0, Err(-1));
    }
}

#[test]
fn other_begin_refusals_are_untouched_and_not_probed() {
    for code in [-8, -9, -11, -12, -14, -22, -24, -75, -2] {
        let (got, calls) = legacy_begin(code, None, &[]);
        assert_eq!(got, Err(code));
        assert_eq!(calls.len(), 1, "code {code} must not probe");
    }
    let (got, calls) = legacy_begin(42, None, &[]);
    assert_eq!(got, Ok(42));
    assert_eq!(calls.len(), 1);
}

fn check_accounted_begin_refusal(attach: bool) {
    for (refusal, query, expected) in [
        (-1, -1, SPAWN_NOT_PERMITTED),
        (-1, -22, -1),
        (-1, -38, -1),
        (-14, i64::MIN, -14),
    ] {
        setup(true);
        STATE.with(|s| {
            let mut s = s.borrow_mut();
            s.construct_version = 0x535047330001;
            s.attach_rights_query = query;
            s.by_number = vec![(52, if attach { 42 } else { refusal }), (53, refusal)];
        });
        let header = [0; 64];
        let got = Created::begin(&header, 64, 1, 0, 0, 0).and_then(|created| {
            let mut staging = KernelStaging {
                constructed: Some(created),
                escrow: None,
                copies: &[[7, 1, 0]],
                flags: 0,
                label: 0,
            };
            staging.begin(&header, 64)
        });
        assert_eq!(got, Err(expected), "attach={attach}, refusal={refusal}, query={query}");
        STATE.with(|s| {
            let s = s.borrow();
            let calls = &s.calls;
            assert_eq!(calls[0], (52, 0, 0, 0, vec![]));
            assert_eq!(calls[1].0, 52);
            let mut next = 2;
            if attach {
                assert_eq!((calls[next].0, calls[next].1), (53, 42));
                next += 1;
            }
            if refusal == -1 {
                let (number, token, request, reserved, words) = &calls[next];
                assert_eq!((*number, *token, *reserved), (53, 0, 0));
                assert_ne!(*request, 0);
                assert_eq!(words, &[0, 0]);
                next += 1;
            }
            if attach {
                assert_eq!(calls[next], (51, 42, 0, 0, vec![]));
                next += 1;
            }
            assert_eq!(calls.len(), next);
        });
    }
}

#[test]
fn construct_refusals_query_only_ambiguous_rights_codes() {
    check_accounted_begin_refusal(false);
}

#[test]
fn attach_refusals_query_only_ambiguous_rights_codes() {
    check_accounted_begin_refusal(true);
}

// An accounted start refused at a fixed session ceiling: the occupancy read
// right after the refusal names the ceiling; anything else keeps its code.
const FULL: [u64; 10] = [8, 8, 8, 8, 24, 24, 16, 16, 1, 1];
fn usage(records: u64, leases: u64, ordinary: u64, startup: u64) -> [u64; 10] {
    [records, 8, leases, 8, ordinary, 24, 0, 16, startup, 1]
}

fn construct(code: i64, words: Option<[u64; 10]>) -> (Result<Created, i64>, Vec<(u64, u64, u64, u64, Vec<u64>)>) {
    setup(true);
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.syscall_result = i64::MIN;
        s.usage = words;
        // The negotiation answers its version and the construction itself
        // refuses. Capacity refusals do not need a spawn-right query.
        s.construct_version = 0x535047330001;
        s.by_number = vec![(52, code)];
    });
    let got = Created::begin(&[0; 64], 64, 5, 0, 0, 0);
    (got, STATE.with(|s| s.borrow().calls.clone()))
}

#[test]
fn capacity_refusals_name_the_ceiling_the_kernel_reports() {
    use construction::AccountUsage;
    let at = |w| Some(AccountUsage::from_words(w));
    assert_eq!(capacity_refusal(-11, at(usage(8, 7, 3, 0)), true, 0), SPAWN_SESSION_PROCESS_LIMIT);
    assert_eq!(capacity_refusal(-11, at(FULL), true, 0), SPAWN_SESSION_PROCESS_LIMIT);
    assert_eq!(capacity_refusal(-11, at(usage(5, 8, 3, 0)), true, 0), SPAWN_SESSION_LEASE_LIMIT);
    assert_eq!(capacity_refusal(-12, at(usage(5, 5, 24, 0)), false, 0), SPAWN_SESSION_PIPE_LIMIT);
    assert_eq!(capacity_refusal(-12, at(usage(5, 5, 3, 1)), false, 1), SPAWN_SESSION_START_BUSY);
    // No ceiling reached: the kernel's own code, never a guess.
    for (code, construct, class) in [(-11, true, 0), (-12, false, 0), (-12, false, 1)] {
        assert_eq!(capacity_refusal(code, at(usage(5, 5, 3, 0)), construct, class), code);
        assert_eq!(capacity_refusal(code, None, construct, class), code);
    }
    // The class that was refused decides: a full Startup quota does not explain
    // an Ordinary pipe refusal, nor records a pipe refusal.
    assert_eq!(capacity_refusal(-12, at(usage(8, 8, 3, 1)), false, 0), -12);
    assert_eq!(capacity_refusal(-11, at(usage(5, 5, 24, 1)), true, 0), -11);
    // Other codes are never reinterpreted.
    for code in [-1, -2, -9, -22, -24, -116] {
        assert_eq!(capacity_refusal(code, at(FULL), true, 0), code);
        assert_eq!(capacity_refusal(code, at(FULL), false, 0), code);
    }
    // A limit other than the one the message states is not named.
    let mut other = FULL;
    other[1] = 16;
    assert_eq!(capacity_refusal(-11, at(other), true, 0), SPAWN_SESSION_LEASE_LIMIT);
    other[3] = 16;
    assert_eq!(capacity_refusal(-11, at(other), true, 0), -11);
    assert_eq!((SPAWN_SESSION_PROCESS_LIMIT, SPAWN_SESSION_LEASE_LIMIT, SPAWN_SESSION_PIPE_LIMIT, SPAWN_SESSION_START_BUSY), (-2016, -2017, -2018, -2019));
}

#[test]
fn construction_refusal_reads_own_occupancy_once() {
    for (code, words, expected, reads) in [
        (-11, Some(usage(8, 7, 2, 0)), SPAWN_SESSION_PROCESS_LIMIT, 1),
        (-11, Some(usage(6, 8, 2, 0)), SPAWN_SESSION_LEASE_LIMIT, 1),
        (-11, Some(usage(6, 6, 2, 0)), -11, 1),
        (-11, None, -11, 1),
        (-12, Some(FULL), -12, 0),
        (-22, Some(FULL), -22, 0),
    ] {
        let (got, calls) = construct(code, words);
        assert_eq!(got.err(), Some(expected), "code {code}");
        let usage_reads = calls.iter().filter(|c| c.0 == 58).count();
        assert_eq!(usage_reads, reads, "code {code}");
        assert!(calls.iter().all(|c| c.0 != 51), "nothing to abort: no token was issued");
    }
    // An older kernel refuses the selector: the code stays.
    setup(true);
    STATE.with(|s| { let mut s = s.borrow_mut(); s.syscall_result = i64::MIN; s.usage_result = Some(-22); s.construct_version = 0x535047330001; s.by_number = vec![(52, -11)]; });
    assert_eq!(Created::begin(&[0; 64], 64, 5, 0, 0, 0).err(), Some(-11));
}
