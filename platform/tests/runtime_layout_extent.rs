// Host test of the runtime's extent read request (runtime/src/layout.rs)
// over a scripted kernel whose backend takes reads up to a bound: the
// runtime finds the bound by halving after a refusal (-22, or -38 from a
// kernel without the request), uses it from then on, and once nothing
// longer than a run is taken issues no long request again in the process.
use std::cell::{Cell, RefCell};

const SYS_BLOCK_INFO: u64 = 24;
const SYS_BLOCK_READ: u64 = 25;
const SYS_BLOCK_WRITE: u64 = 26;
const SYS_BLOCK_FLUSH: u64 = 27;
const SYS_BLOCK_READ_MANY: u64 = 43;
const SYS_BLOCK_WRITE_MANY: u64 = 44;

thread_local! {
    /// The longest read the scripted backend takes; longer ones get `REFUSAL`.
    static BOUND: Cell<u64> = const { Cell::new(128) };
    static REFUSAL: Cell<i64> = const { Cell::new(-22) };
    /// When set: after this many more reads longer than a run are taken,
    /// the backend takes runs only (a driver falling back mid-boot).
    static DEGRADE_AFTER: Cell<Option<u32>> = const { Cell::new(None) };
    /// What a read the backend takes answers (0, or a device error).
    static ANSWER: Cell<i64> = const { Cell::new(0) };
    /// Every `block_read_many` issued: (lba, sectors, taken).
    static CALLS: RefCell<Vec<(u64, u64, bool)>> = const { RefCell::new(Vec::new()) };
}

unsafe fn syscall3(number: u64, handle: u64, record: u64, buffer: u64) -> i64 {
    assert_eq!((number, handle), (SYS_BLOCK_READ_MANY, 7));
    let record = unsafe { std::slice::from_raw_parts(record as *const u8, 16) };
    let lba = u64::from_le_bytes(record[..8].try_into().unwrap());
    let sectors = u64::from_le_bytes(record[8..].try_into().unwrap());
    let taken = sectors <= BOUND.with(Cell::get);
    CALLS.with(|calls| calls.borrow_mut().push((lba, sectors, taken)));
    if !taken {
        return REFUSAL.with(Cell::get);
    }
    if sectors > 8 {
        match DEGRADE_AFTER.with(Cell::get) {
            Some(1) => {
                DEGRADE_AFTER.with(|cell| cell.set(None));
                BOUND.with(|cell| cell.set(8));
            }
            Some(left) => DEGRADE_AFTER.with(|cell| cell.set(Some(left - 1))),
            None => {}
        }
    }
    let answer = ANSWER.with(Cell::get);
    if answer == 0 {
        let bytes = unsafe { std::slice::from_raw_parts_mut(buffer as *mut u8, sectors as usize * 512) };
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = pattern(lba as usize * 512 + index);
        }
    }
    answer
}

/// No period of a sector or less: a chunk put at the wrong place shows.
fn pattern(position: usize) -> u8 {
    (position.wrapping_mul(2_654_435_761) >> 13) as u8 | 1
}

fn calls() -> Vec<(u64, u64, bool)> {
    CALLS.with(|calls| core::mem::take(&mut *calls.borrow_mut()))
}

fn holds(lba: u64, bytes: &[u8]) -> bool {
    bytes.iter().enumerate().all(|(index, byte)| *byte == pattern(lba as usize * 512 + index))
}

// Copies of the module: each has its own process-wide state.
#[path = "../runtime/src/layout.rs"]
#[allow(dead_code)]
mod whole;
#[path = "../runtime/src/layout.rs"]
#[allow(dead_code)]
mod partial;
#[path = "../runtime/src/layout.rs"]
#[allow(dead_code)]
mod runs_only;
#[path = "../runtime/src/layout.rs"]
#[allow(dead_code)]
mod old_kernel;
#[path = "../runtime/src/layout.rs"]
#[allow(dead_code)]
mod degrading;

fn script(bound: u64, refusal: i64) {
    BOUND.with(|cell| cell.set(bound));
    REFUSAL.with(|cell| cell.set(refusal));
    ANSWER.with(|cell| cell.set(0));
    DEGRADE_AFTER.with(|cell| cell.set(None));
    calls();
}

#[test]
fn a_backend_that_takes_the_whole_extent_gets_one_request() {
    script(128, -22);
    let mut buffer = vec![0u8; 128 * 512];
    // Requests that are not extents are refused before any syscall.
    for bytes in [0usize, 512, 8 * 512, 9 * 512 + 1] {
        assert_eq!(whole::read_extent_raw(7, 100, &mut buffer[..bytes]), Err(whole::MALFORMED));
    }
    let mut over = vec![0u8; 129 * 512];
    assert_eq!(whole::read_extent_raw(7, 100, &mut over), Err(whole::MALFORMED));
    assert!(calls().is_empty());
    assert_eq!(whole::read_extent_raw(7, 100, &mut buffer), Ok(true));
    assert_eq!(calls(), vec![(100, 128, true)]);
    assert!(holds(100, &buffer));
    assert_eq!(whole::read_extent_raw(7, 300, &mut buffer[..9 * 512]), Ok(true));
    assert_eq!(calls(), vec![(300, 9, true)]);
    assert!(holds(300, &buffer[..9 * 512]));
    // A device error is an error, not a refusal: the bound stays.
    ANSWER.with(|cell| cell.set(-5));
    assert_eq!(whole::read_extent_raw(7, 100, &mut buffer), Err(-5));
    ANSWER.with(|cell| cell.set(0));
    assert_eq!(whole::read_extent_raw(7, 100, &mut buffer), Ok(true));
    assert_eq!(calls(), vec![(100, 128, true), (100, 128, true)]);
    assert_eq!(whole::long_read_sectors(), 128);
}

#[test]
fn a_shorter_bound_is_found_by_halving_and_then_used() {
    script(32, -22);
    let mut buffer = vec![0u8; 128 * 512];
    assert_eq!(partial::read_extent_raw(7, 1000, &mut buffer), Ok(true));
    assert_eq!(
        calls(),
        vec![(1000, 128, false), (1000, 64, false), (1000, 32, true), (1032, 32, true), (1064, 32, true), (1096, 32, true)]
    );
    assert!(holds(1000, &buffer));
    assert_eq!(partial::long_read_sectors(), 32);
    // From now on: no refused request, and a short tail goes as a run.
    buffer.fill(0);
    assert_eq!(partial::read_extent_raw(7, 2000, &mut buffer[..72 * 512]), Ok(true));
    assert_eq!(calls(), vec![(2000, 32, true), (2032, 32, true), (2064, 8, true)]);
    assert!(holds(2000, &buffer[..72 * 512]));
    assert_eq!(partial::read_extent_raw(7, 3000, &mut buffer[..24 * 512]), Ok(true));
    assert_eq!(calls(), vec![(3000, 24, true)]);
    assert!(holds(3000, &buffer[..24 * 512]));
}

#[test]
fn a_backend_of_runs_only_is_asked_four_times_and_never_again() {
    script(8, -22);
    let mut buffer = vec![0u8; 128 * 512];
    assert_eq!(runs_only::read_extent_raw(7, 100, &mut buffer), Ok(false));
    assert_eq!(calls(), vec![(100, 128, false), (100, 64, false), (100, 32, false), (100, 16, false)]);
    assert_eq!(runs_only::long_read_sectors(), 8);
    // Whatever the kernel would answer now.
    script(128, -22);
    for _ in 0..3 {
        assert_eq!(runs_only::read_extent_raw(7, 100, &mut buffer), Ok(false));
        assert_eq!(runs_only::read_extent_raw(7, 500, &mut buffer[..16 * 512]), Ok(false));
    }
    assert!(calls().is_empty());
    // Runs are unaffected.
    assert_eq!(runs_only::read_run_raw(7, 100, &mut buffer[..8 * 512]), Ok(()));
    assert_eq!(calls(), vec![(100, 8, true)]);
    assert!(holds(100, &buffer[..8 * 512]));
    assert!(!runs_only::single_sector_only());
}

#[test]
fn a_kernel_without_the_request_refuses_once() {
    script(8, -38);
    let mut buffer = vec![0u8; 128 * 512];
    assert_eq!(old_kernel::read_extent_raw(7, 100, &mut buffer), Ok(false));
    assert_eq!(calls(), vec![(100, 128, false)]);
    assert_eq!(old_kernel::read_extent_raw(7, 100, &mut buffer), Ok(false));
    assert!(calls().is_empty());
}

#[test]
fn a_backend_that_stops_taking_long_reads_finishes_the_extent_in_runs() {
    script(64, -22);
    let mut buffer = vec![0u8; 128 * 512];
    assert_eq!(degrading::read_extent_raw(7, 100, &mut buffer), Ok(true));
    assert_eq!(calls(), vec![(100, 128, false), (100, 64, true), (164, 64, true)]);
    // The backend falls back to eight sectors after the first chunk of the
    // next extent: the rest of that extent is read in runs, in place.
    buffer.fill(0);
    DEGRADE_AFTER.with(|cell| cell.set(Some(1)));
    assert_eq!(degrading::read_extent_raw(7, 400, &mut buffer), Ok(true));
    let mut expected = vec![(400, 64, true), (464, 64, false), (464, 32, false), (464, 16, false)];
    expected.extend((0..8).map(|index| (464 + 8 * index, 8, true)));
    assert_eq!(calls(), expected);
    assert!(holds(400, &buffer));
    assert_eq!(degrading::read_extent_raw(7, 400, &mut buffer), Ok(false));
    assert!(calls().is_empty());
    assert_eq!(degrading::long_read_sectors(), 8);
}
