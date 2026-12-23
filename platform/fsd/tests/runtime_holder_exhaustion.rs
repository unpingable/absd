//! Exercises the production runtime FSD bookkeeping with bounded syscall
//! substitution. No guest/device effect is simulated: reaching SYS_WRITE is
//! the parent-admission observation, and its complete framed reply returns IO.

extern crate alloc;

// fsd.rs reads wire kinds through the runtime's decoder (R12); this test crate
// is its own root, so the decoder module is included beside it.
#[allow(dead_code)]
#[path = "../../runtime/src/wire_kind.rs"]
mod wire_kind;

#[allow(dead_code)]
#[path = "../../runtime/src/fsd.rs"]
mod runtime_fsd;
#[allow(dead_code)]
#[path = "../../runtime/src/fsd_escrow.rs"]
mod fsd_escrow;


use std::sync::{Mutex, atomic::Ordering};

use absd_fsd::proto::status;

const OWN_REQUEST: u64 = 17;
const OWN_REPLY: u64 = 18;
const SPARE_REQUEST: u64 = 19;
const SPARE_REPLY: u64 = 20;
const CHILD: u64 = 41;
const SPARE_CHILD: u64 = 43;
const WAIT_COPY: u64 = 42;
const RIGHT_WAIT: u64 = 1 << 1;
const TOO_MANY_HANDLES: i64 = -24;

struct Substitution {
    duplicate_result: i64,
    child_live: bool,
    info_result: i64,
    pipe_info_result: i64,
    derive_result: i64,
    duplicates: usize,
    live_info: usize,
    closes: usize,
    writes: usize,
}

static SUBSTITUTION: Mutex<Substitution> = Mutex::new(Substitution {
    duplicate_result: WAIT_COPY as i64,
    child_live: true,
    info_result: 0,
    pipe_info_result: 0,
    derive_result: status::IO,
    duplicates: 0,
    live_info: 0,
    closes: 0,
    writes: 0,
});

unsafe fn syscall3(number: u64, a0: u64, a1: u64, _a2: u64) -> i64 {
    let mut sample = SUBSTITUTION.lock().unwrap();
    match number {
        4 => 7, // Parent PID used solely for framing.
        13 => {
            assert!([CHILD, SPARE_CHILD].contains(&a0));
            assert_eq!(a1, RIGHT_WAIT);
            sample.duplicates += 1;
            sample.duplicate_result
        }
        19 => {
            assert_eq!(a0, WAIT_COPY);
            // A valid wait copy still names a live child. The production
            // runtime interprets state word 2 as terminal; 1 is nonterminal.
            let info = unsafe { &mut *(a1 as *mut [u64; 4]) };
            *info = [CHILD, 7, 0, if sample.child_live { 1 } else { 2 }];
            sample.live_info += 1;
            sample.info_result
        }
        9 => {
            assert_eq!(a0, WAIT_COPY);
            assert!(!sample.child_live);
            sample.closes += 1;
            0
        }
        36 => {
            assert_eq!(a0, SPARE_REPLY);
            let info = unsafe { &mut *(a1 as *mut [u64; 4]) };
            *info = [0, 4096, 2, 2];
            sample.pipe_info_result
        }
        1 => {
            assert_eq!(a0, OWN_REQUEST);
            sample.writes += 1;
            status::IO
        }
        21 => {
            drop(sample);
            let [address, length, budget] = unsafe { core::ptr::read(a1 as *const [u64; 3]) };
            let result = if _a2 == 1 {
                let bytes = unsafe { core::slice::from_raw_parts(address as *const u8, length as usize) };
                write_within(a0, bytes, budget)
            } else {
                let bytes = unsafe { core::slice::from_raw_parts_mut(address as *mut u8, length as usize) };
                read_within(a0, bytes, budget)
            };
            match result { Ok(count) => count as i64, Err(error) => error }
        }
        other => panic!("unexpected syscall in bounded holder witness: {other}"),
    }
}

// The real CRT negotiates before ordinary clients enter main. Exercise
// that real VERSION path once, without affecting the holder fault counters.
static LAST_VERSION: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
static VERSION_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
fn ticks() -> u64 { 0 }
fn write_within(handle: u64, bytes: &[u8], budget: u64) -> Result<usize, i64> {
    assert_eq!(handle, OWN_REQUEST);
    assert!(budget > 0 && budget <= 60000);
    let version = bytes[absd_fsd::proto::HEADER] == absd_fsd::proto::op::VERSION;
    LAST_VERSION.store(version, Ordering::Relaxed);
    if !version { SUBSTITUTION.lock().unwrap().writes += 1; }
    VERSION_SEQ.store(u64::from_le_bytes(bytes[8..16].try_into().unwrap()), std::sync::atomic::Ordering::Relaxed);
    Ok(bytes.len())
}
fn read_within(handle: u64, bytes: &mut [u8], budget: u64) -> Result<usize, i64> {
    assert_eq!(handle, OWN_REPLY);
    assert!(budget > 0 && budget <= 10);
    let version = LAST_VERSION.load(Ordering::Relaxed);
    let mut reply=absd_fsd::proto::Frame::reply(if version { 0 } else { SUBSTITUTION.lock().unwrap().derive_result });
    if version { reply.0.extend(absd_fsd::version::encode(&absd_fsd::version::compiled())); }
    let reply=reply.finish_seq(VERSION_SEQ.load(std::sync::atomic::Ordering::Relaxed));
    bytes[..reply.len()].copy_from_slice(&reply);
    Ok(reply.len())
}

unsafe fn __absd_std_stderr_write(_bytes: *const u8, _length: usize) -> i64 {
    panic!("server-version refusal is outside this holder witness")
}

fn __absd_std_exit(_code: i32) -> ! {
    panic!("process exit is outside this holder witness")
}

#[test]
fn parent_request_stays_refused_after_lent_holder_duplicate_exhaustion() {
    // One test serializes the production runtime's single-process globals.
    runtime_fsd::install(&[(OWN_REQUEST, OWN_REPLY), (SPARE_REQUEST, SPARE_REPLY)]);
    runtime_fsd::check_server(0, false).unwrap();
    runtime_fsd::set_default_child(runtime_fsd::ChildFs::SpareOnly);

    // Bookkeeping for an already-derived spare: live tracking prevents
    // reuse, while terminal tracking closes its handle and permits the
    // parent to attempt DERIVE again. The complete server reply deliberately returns
    // IO; this witness does not pretend to bind an actual file server.
    let spare = runtime_fsd::Plan::Spare(0);
    runtime_fsd::child_started(&spare, CHILD);
    assert!(matches!(runtime_fsd::plan_child(), Err(status::AGAIN)));
    assert_eq!(SUBSTITUTION.lock().unwrap().writes, 0);
    // An INFO error is unknown, even if the record bytes look terminal.
    // The channel must remain occupied until a positive terminal/reap proof.
    {
        let mut sample = SUBSTITUTION.lock().unwrap();
        sample.info_result = -9;
    }
    assert!(matches!(runtime_fsd::plan_child(), Err(status::AGAIN)));
    assert_eq!(SUBSTITUTION.lock().unwrap().writes, 0);
    SUBSTITUTION.lock().unwrap().info_result = 0;
    SUBSTITUTION.lock().unwrap().child_live = false;
    assert!(matches!(runtime_fsd::plan_child(), Err(status::IO)));
    {
        let sample = SUBSTITUTION.lock().unwrap();
        assert_eq!(sample.closes, 1);
        assert_eq!(sample.writes, 1);
    }

    // Failed tracking of a newly started spare remains occupied, even
    // after time/liveness assumptions change. No nonexistent handle is
    // queried as though it could prove that child gone.
    {
        let mut sample = SUBSTITUTION.lock().unwrap();
        sample.duplicate_result = TOO_MANY_HANDLES;
        sample.child_live = true;
        sample.duplicates = 0;
        sample.live_info = 0;
        sample.closes = 0;
        sample.writes = 0;
    }
    runtime_fsd::child_started(&spare, SPARE_CHILD);
    assert!(matches!(runtime_fsd::plan_child(), Err(status::AGAIN)));
    {
        let mut sample = SUBSTITUTION.lock().unwrap();
        sample.child_live = false;
        // A stale tracking observation must never clear Untracked: there
        // is no valid tracking handle to query in this state.
        sample.info_result = -9;
    }
    for _ in 0..3 {
        assert!(matches!(runtime_fsd::plan_child(), Err(status::AGAIN)));
    }
    {
        let sample = SUBSTITUTION.lock().unwrap();
        assert_eq!(sample.duplicates, 1);
        assert_eq!(sample.live_info, 0);
        assert_eq!(sample.closes, 0);
        assert_eq!(sample.writes, 0);
    }
    // Only the spare is quarantined: ordinary own-channel filesystem
    // work still reaches transport. IO is the intentional framed server result,
    // not a real file effect or successful server operation.
    assert_eq!(runtime_fsd::open(b"/home/operator/notes", 1), status::IO);
    assert_eq!(SUBSTITUTION.lock().unwrap().writes, 1);

    // The unavailable spare does not prevent ordinary inheritance from
    // choosing the parent's own channel. A successful WAIT copy protects
    // this lend independently of the unavailable spare.
    {
        let mut sample = SUBSTITUTION.lock().unwrap();
        sample.duplicate_result = WAIT_COPY as i64;
        sample.child_live = true;
        sample.info_result = 0;
        sample.duplicates = 0;
        sample.live_info = 0;
        sample.closes = 0;
        sample.writes = 0;
    }
    runtime_fsd::set_default_child(runtime_fsd::ChildFs::Inherit);
    let plan = runtime_fsd::plan_child().unwrap();
    assert!(matches!(
        plan,
        runtime_fsd::Plan::Lend((OWN_REQUEST, OWN_REPLY))
    ));

    // Positive control: recording a valid live borrower must prevent the
    // parent from even attempting transport on that borrowed channel.
    runtime_fsd::child_started(&plan, CHILD);
    assert_eq!(runtime_fsd::open(b"/home/operator/notes", 1), status::AGAIN);
    {
        let sample = SUBSTITUTION.lock().unwrap();
        assert_eq!(sample.duplicates, 1);
        assert_eq!(sample.live_info, 1);
        assert_eq!(sample.writes, 0);
    }

    // Finish the positive borrow before obtaining a fresh lend plan.
    // This avoids overwriting an already live registration in the fixture.
    SUBSTITUTION.lock().unwrap().child_live = false;
    let plan = runtime_fsd::plan_child().unwrap();
    assert!(matches!(
        plan,
        runtime_fsd::Plan::Lend((OWN_REQUEST, OWN_REPLY))
    ));
    assert_eq!(SUBSTITUTION.lock().unwrap().closes, 1);

    // Model the next successful spawn's post-spawn registration with the
    // permitted Full refusal. The new child/channel remain live; only the
    // optional WAIT duplicate failed. This deliberately does not model a
    // foreign mount grant or a second process taking an unauthorized path.
    {
        let mut sample = SUBSTITUTION.lock().unwrap();
        sample.duplicate_result = TOO_MANY_HANDLES;
        sample.child_live = true;
        sample.duplicates = 0;
        sample.live_info = 0;
        sample.closes = 0;
        sample.writes = 0;
    }
    runtime_fsd::child_started(&plan, CHILD);
    let result = runtime_fsd::open(b"/home/operator/notes", 1);
    {
        let sample = SUBSTITUTION.lock().unwrap();
        assert_eq!(sample.duplicates, 1);
        eprintln!(
            "FSD HOLDER WITNESS duplicate={} parent_result={} parent_writes={} child_info_calls={}",
            sample.duplicate_result, result, sample.writes, sample.live_info,
        );
        assert_eq!(
            sample.writes, 0,
            "parent transport admitted while a live borrower holds the channel after WAIT-copy exhaustion"
        );
    }
    assert_eq!(result, status::AGAIN);
    assert!(matches!(runtime_fsd::plan_child(), Err(status::AGAIN)));
    {
        let mut sample = SUBSTITUTION.lock().unwrap();
        sample.child_live = false;
        // A stale tracking observation must never clear Untracked: there
        // is no valid tracking handle to query in this state.
        sample.info_result = -9;
    }
    for _ in 0..3 {
        assert_eq!(runtime_fsd::open(b"/home/operator/notes", 1), status::AGAIN);
        assert!(matches!(runtime_fsd::plan_child(), Err(status::AGAIN)));
    }
    let sample = SUBSTITUTION.lock().unwrap();
    assert_eq!(sample.live_info, 0);
    assert_eq!(sample.closes, 0);
    assert_eq!(sample.writes, 0);
    drop(sample);
    // Only the exact successful wait may retire an untracked borrower.
    // A different child's reap cannot clear either held channel.
    runtime_fsd::child_reaped(CHILD + 100);
    assert_eq!(runtime_fsd::open(b"/home/operator/notes", 1), status::AGAIN);
    runtime_fsd::child_reaped(CHILD);
    assert_eq!(runtime_fsd::open(b"/home/operator/notes", 1), status::IO);
    assert_eq!(SUBSTITUTION.lock().unwrap().writes, 1);
    // The distinct untracked spare remains unavailable.
    runtime_fsd::set_default_child(runtime_fsd::ChildFs::SpareOnly);
    assert!(matches!(runtime_fsd::plan_child(), Err(status::AGAIN)));
    runtime_fsd::child_reaped(SPARE_CHILD);
    {
        let mut sample = SUBSTITUTION.lock().unwrap();
        sample.writes = 0;
        sample.pipe_info_result = status::IO;
    }
    // Unknown reply-drain state must stop before DERIVE is issued.
    assert!(matches!(runtime_fsd::plan_child(), Err(status::IO)));
    assert_eq!(SUBSTITUTION.lock().unwrap().writes, 0);
    {
        let mut sample = SUBSTITUTION.lock().unwrap();
        sample.pipe_info_result = 0;
        sample.derive_result = status::DENIED;
    }
    runtime_fsd::set_default_child(runtime_fsd::ChildFs::Inherit);
    let plan = runtime_fsd::plan_child().unwrap();
    assert!(matches!(plan, runtime_fsd::Plan::Lend((OWN_REQUEST, OWN_REPLY))));
}
