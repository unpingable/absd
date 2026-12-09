//! Actual syscall routing/grant helpers with controlled CPU, memory and devices.
//! This does not exercise page-table validation, hardware, or the scheduler.
//! The table is narrowed to one process; process/capacity bytes are controlled here.
//! The runner binds actual authorization and peak encoding; allocator input is controlled.
//! Actual capacity encoding is tested against its shared golden separately.
#![allow(dead_code)]
extern crate self as absd_kernel;
pub use absd_abi::{program, syscall};
#[path = "SOURCE_ROOT/src/keyboard.rs"] pub mod keyboard;
#[path = "SOURCE_ROOT/src/keyboard_control_types.rs"] pub mod keyboard_control;
#[path = "SOURCE_ROOT/src/usb_keyboard.rs"] pub mod usb_keyboard;
#[path = "SOURCE_ROOT/src/xhci_ring.rs"] pub mod xhci_ring;
#[path = "SOURCE_ROOT/src/handle.rs"] pub mod handle;
#[path = "SOURCE_ROOT/src/object.rs"] pub mod object;
#[path = "SOURCE_ROOT/src/fsd_escrow.rs"] pub mod fsd_escrow;
#[path = "SOURCE_ROOT/src/kernel_log.rs"] pub mod kernel_log;
#[path = "SOURCE_ROOT/src/syscalls/observation.rs"] mod observation_call;
#[path = "SOURCE_ROOT/src/authority_trace.rs"] pub mod authority_trace;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

fn boot_identity() -> Option<[u8; 16]> { Some([7; 16]) }

static CPU: AtomicU8 = AtomicU8::new(0);
static DEVICES: AtomicUsize = AtomicUsize::new(0);
static MEMORY: AtomicUsize = AtomicUsize::new(0);
static FRAME_READS: AtomicUsize = AtomicUsize::new(0);
mod cpu { pub fn id() -> u8 { super::CPU.load(super::Ordering::Relaxed) } }
mod kernel_lock {
    pub const BSP: u8 = 0;
    pub fn assert_bsp_device_access() { assert_eq!(crate::cpu::id(), BSP, "BSP-only device path reached from AP"); }
}
mod process {
    pub const KERNEL_PARENT: u64 = 0;
    pub const MAX_PROCESSES: usize = crate::syscall::MAX_PROCESS_SLOTS;
    #[derive(PartialEq)]
    pub enum ProcessState { Empty, Running }
    pub type ProcessTable = super::Table;
    pub type Process = super::Process;
}
mod sched { pub fn now() -> u64 { 900 } }
pub mod observation {
    // ACTUAL_OBSERVATION_WIRE
    pub fn capacity_record(_: u64) -> [u8; BYTES] { frame(4) }
    pub fn process_record<T>(_: &T, _: u64, _: usize) -> [u8; BYTES] { frame(1) }
    pub fn frame(kind: u64) -> [u8; BYTES] {
        let mut out = [0; BYTES]; out[..8].copy_from_slice(&1u64.to_le_bytes());
        out[8..16].copy_from_slice(&kind.to_le_bytes()); out
    }
}
// Controlled allocator input, not a replacement for escrow or authorization.
mod memory { // ACTUAL_PAGE_SIZE
}
mod vm {
    pub struct Frames;
    impl Frames { pub fn peak_allocated(&self) -> usize { 42 } }
    static mut FRAMES: Frames = Frames;
    pub unsafe fn frames() -> &'static mut Frames {
        crate::FRAME_READS.fetch_add(1, crate::Ordering::Relaxed);
        unsafe { &mut *core::ptr::addr_of_mut!(FRAMES) }
    }
}
mod nic_device {
    pub fn observation() -> [u8; crate::observation::BYTES] {
        crate::kernel_lock::assert_bsp_device_access();
        crate::DEVICES.fetch_add(1, crate::Ordering::Relaxed);
        crate::observation::frame(2)
    }
    pub fn candidate_observation(_: usize) -> Option<[u8; crate::observation::BYTES]> {
        crate::kernel_lock::assert_bsp_device_access();
        crate::DEVICES.fetch_add(1, crate::Ordering::Relaxed);
        Some(crate::observation::frame(3))
    }
}
pub mod user_memory {
    pub unsafe fn check_user_range(_: &(), _: u64, bytes: usize, write: bool) -> Result<(), ()> {
        assert_eq!(bytes, 256); assert!(write);
        crate::MEMORY.fetch_add(1, crate::Ordering::Relaxed); Ok(())
    }
    pub unsafe fn copy_to_user(_: &(), address: u64, bytes: &[u8]) -> Result<(), ()> {
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len()); }
        Ok(())
    }
}
pub struct Process {
    pid: u64, incarnation: u64, trace_floor: u64, parent: u64, program: usize, address_space: (), handles: handle::HandleTable,
    state: process::ProcessState,
}
impl Process {
    fn is_terminal(&self) -> bool { false }
}
pub struct Table { entries: [Process; process::MAX_PROCESSES] }
impl Table {
    fn slot_of(&self, pid: u64) -> Option<usize> {
        self.entries.iter().position(|entry| entry.state != process::ProcessState::Empty && entry.pid == pid)
    }
}
struct Stats { pointer_refusals: u64 }
static mut TABLE: Option<Table> = None;
static mut STATS: Stats = Stats { pointer_refusals: 0 };
unsafe fn table() -> &'static mut Table {
    unsafe { (&mut *core::ptr::addr_of_mut!(TABLE)).as_mut().unwrap() }
}
unsafe fn stats() -> &'static mut Stats { unsafe { &mut *core::ptr::addr_of_mut!(STATS) } }
unsafe fn handle_error(error: handle::HandleError) -> i64 {
    match error { handle::HandleError::Rights => syscall::ERROR_RIGHTS, _ => syscall::ERROR_INVALID }
}

fn main() {
    let mut handles = handle::HandleTable::new(9);
    let grant = handles.insert(handle::Object::Diagnostics, handle::RIGHT_READ).unwrap();
    assert!(!handles.has_bsp_authority(), "read-only grant must not pin every operator child");
    unsafe { TABLE = Some(Table { entries: std::array::from_fn(|_| Process {
        pid: 9, incarnation: 3, trace_floor: 5, parent: 1, program: program::IMAGE as usize, address_space: (), handles,
        state: process::ProcessState::Running,
    }) }); }
    let mut out = [0u8; 256];
    CPU.store(1, Ordering::Relaxed);
    for query in [256, 512, 767] {
        let rc = unsafe { observation_call::read(0, 0, out.as_mut_ptr() as u64, query) };
        assert_eq!(rc, syscall::ERROR_NOT_IMPLEMENTED, "AP device query {query}");
    }
    assert_eq!(DEVICES.load(Ordering::Relaxed), 0);
    assert_eq!(MEMORY.load(Ordering::Relaxed), 0);
    assert_eq!(unsafe { observation_call::read(0, 0, out.as_mut_ptr() as u64, 0) }, 0);
    assert_eq!(unsafe { observation_call::read(0, 0, out.as_mut_ptr() as u64, 257) }, 0);
    assert_eq!(u64::from_le_bytes(out[8..16].try_into().unwrap()), 4);
    assert_eq!(DEVICES.load(Ordering::Relaxed), 0);
    let last = process::MAX_PROCESSES as u64 - 1;
    assert_eq!(unsafe { observation_call::read(0, 0, out.as_mut_ptr() as u64, last) }, 0);
    assert_eq!(u64::from_le_bytes(out[8..16].try_into().unwrap()), 1);
    assert_eq!(unsafe { observation_call::read(0, 0, out.as_mut_ptr() as u64, last + 1) }, syscall::ERROR_INVALID);
    assert_eq!(DEVICES.load(Ordering::Relaxed), 0);
    CPU.store(0, Ordering::Relaxed);
    for query in [256, 512] {
        assert_eq!(unsafe { observation_call::read(0, 0, out.as_mut_ptr() as u64, query) }, 0);
    }
    assert_eq!(DEVICES.load(Ordering::Relaxed), 2);
    // The actual peak authorization/encoding is used on both CPUs.
    for cpu in [0, 1] {
        CPU.store(cpu, Ordering::Relaxed);
        assert_eq!(unsafe { observation_call::read(0, 0, out.as_mut_ptr() as u64, observation::QUERY_FRAME_PEAK) }, 0);
        assert_eq!(u64::from_le_bytes(out[8..16].try_into().unwrap()), 5);
        assert_eq!(u64::from_le_bytes(out[24..32].try_into().unwrap()), 42);
        assert_eq!(u64::from_le_bytes(out[32..40].try_into().unwrap()), memory::PAGE_SIZE);
    }
    assert_eq!(FRAME_READS.load(Ordering::Relaxed), 2);
    let narrowed = unsafe { table().entries[0].handles.duplicate(grant, 0).unwrap().0 };
    let before = authority_trace::Summary::decode(&authority_trace::query_authorized(unsafe { table() }, 0, 9, 0, 0).unwrap()).unwrap().latest_sequence;
    assert_eq!(unsafe { observation_call::read(0, narrowed, out.as_mut_ptr() as u64, 257) }, syscall::ERROR_RIGHTS);
    let after = authority_trace::Summary::decode(&authority_trace::query_authorized(unsafe { table() }, 0, 9, 0, 0).unwrap()).unwrap().latest_sequence;
    assert!(after > before);
    let mut denied = false;
    for ordinal in 1..=authority_trace::MAX_EVENTS as u64 {
        if let Ok(frame) = authority_trace::query_authorized(unsafe { table() }, 0, 9, 0, ordinal) {
            let event = authority_trace::Event::decode(&frame).unwrap();
            if event.operation == authority_trace::OP_OBSERVE
                && event.decision == authority_trace::DECISION_DENIED
                && event.reason == authority_trace::REASON_RIGHTS
                && event.effective_handle == narrowed
                && event.subject_pid == 9
            {
                denied = true;
            }
        }
    }
    assert!(denied, "narrowed handle must produce a denied observation event");
    let second_narrowed = unsafe { table().entries[0].handles.duplicate(grant, 0).unwrap().0 };
    let replacement = unsafe { table().entries[0].handles.duplicate(grant, handle::RIGHT_READ).unwrap().0 };
    unsafe { table().entries[0].handles.close(second_narrowed).unwrap(); }
    let _ = unsafe { observation_call::read(0, second_narrowed, out.as_mut_ptr() as u64, 257) };
    unsafe { table().entries[0].handles.close(replacement).unwrap(); }
    let mut stale = false;
    for ordinal in 1..=authority_trace::MAX_EVENTS as u64 {
        if let Ok(frame) = authority_trace::query_authorized(unsafe { table() }, 0, 9, 0, ordinal) {
            let event = authority_trace::Event::decode(&frame).unwrap();
            if event.operation == authority_trace::OP_OBSERVE
                && event.decision == authority_trace::DECISION_INVALID
                && event.reason == authority_trace::REASON_BAD_HANDLE
                && event.effective_handle == second_narrowed
                && event.subject_pid == 9
            {
                stale = true;
            }
        }
    }
    assert!(stale, "a closed handle must produce an invalid-or-stale-handle event");
    // #161: paged authority queries through the real syscall decode. PID 9
    // reads its own answer. A decoded authority query is never itself
    // recorded; any other encoding is an ordinary, recorded read.
    let own = authority_trace::QUERY_BASE + authority_trace::QUERY_STRIDE * 9;
    let page = |page: u64| page << authority_trace::QUERY_PAGE_SHIFT;
    let latest = || authority_trace::Summary::decode(&authority_trace::query_authorized(unsafe { table() }, 0, 9, 0, 0).unwrap()).unwrap().latest_sequence;
    let settled = latest();
    assert_eq!(unsafe { observation_call::read(0, 0, out.as_mut_ptr() as u64, own) }, 0);
    assert_eq!(authority_trace::Summary::decode(&out).unwrap().latest_sequence, settled);
    // authpath-child-settlement / authpath-answer-start: the summary read
    // through the syscall carries the entry's floor and its live state.
    let own_summary = authority_trace::Summary::decode(&out).unwrap();
    assert_eq!((own_summary.answer_floor, own_summary.ended), (5, false));
    assert_eq!(unsafe { observation_call::read(0, 0, out.as_mut_ptr() as u64, own + 1) }, 0);
    assert_eq!(authority_trace::Event::decode(&out).unwrap().subject_pid, 9);
    let far = page(authority_trace::MAX_PAGES as u64 - 1) | (own + 1);
    assert_eq!(unsafe { observation_call::read(0, 0, out.as_mut_ptr() as u64, far) }, syscall::ERROR_INVALID);
    assert_eq!(latest(), settled, "an authority query, paged or exhausted, is not itself recorded");
    for other in [page(1) | own, page(authority_trace::MAX_PAGES as u64) | (own + 1), own + 17] {
        let before = latest();
        assert_eq!(unsafe { observation_call::read(0, 0, out.as_mut_ptr() as u64, other) }, syscall::ERROR_INVALID);
        assert_eq!(latest(), before + 1, "query {other:#x} is not an authority query");
    }
    unsafe { table().entries[0].handles.close(grant).unwrap(); }
    CPU.store(1, Ordering::Relaxed);
    assert_eq!(unsafe { observation_call::read(0, 0, out.as_mut_ptr() as u64, 256) }, syscall::ERROR_RIGHTS);
    // An explicit root Console still authorizes the old queries, but cannot
    // authorize the new peak query; refusal precedes memory/allocator effects.
    let process = unsafe { &mut table().entries[0] };
    process.pid = 1; process.parent = process::KERNEL_PARENT;
    process.program = program::INIT as usize; process.handles = handle::HandleTable::new(1);
    process.handles.insert(handle::Object::Console, handle::RIGHT_WRITE).unwrap();
    assert_eq!(unsafe { observation_call::read(0, 0, out.as_mut_ptr() as u64, 0) }, 0);
    let memory_before = MEMORY.load(Ordering::Relaxed);
    assert_eq!(unsafe { observation_call::read(0, 0, out.as_mut_ptr() as u64, observation::QUERY_FRAME_PEAK) }, syscall::ERROR_RIGHTS);
    assert_eq!(MEMORY.load(Ordering::Relaxed), memory_before);
    assert_eq!(FRAME_READS.load(Ordering::Relaxed), 2);
    println!("FRAME PEAK REAL AUTHORIZATION/ENCODING HOST OK AP/BSP and Console refusal");
    println!("DIAGNOSTIC DEVICE ROUTING HOST OK checks=11");
}
