// Hardware-boundary fixture for scripts/test-smp-startup-drain.py.
// Scheduler function bodies below are supplied from their owning source files.
#![allow(dead_code, unused_imports)]
extern crate self as absd_kernel;
// REGIONS_BINDING
#[path = "SOURCE_ROOT/src/keyboard.rs"]
pub mod keyboard;
#[path = "SOURCE_ROOT/src/keyboard_control_types.rs"]
mod keyboard_control_types;
#[path = "SOURCE_ROOT/src/syscalls/keyboard.rs"]
pub mod keyboard_control;
#[path = "SOURCE_ROOT/src/usb_keyboard.rs"]
pub mod usb_keyboard;
#[path = "SOURCE_ROOT/src/xhci_ring.rs"]
pub mod xhci_ring;
#[path = "SOURCE_ROOT/src/arch.rs"]
pub mod arch;
#[path = "SOURCE_ROOT/src/elf.rs"]
pub mod elf;
#[path = "SOURCE_ROOT/src/frame_geometry.rs"]
pub mod frame_geometry;
#[path = "SOURCE_ROOT/src/foreign.rs"]
pub mod foreign;
#[path = "SOURCE_ROOT/src/handle.rs"]
pub mod handle;
#[path = "SOURCE_ROOT/abi/src/layout.rs"]
pub mod layout;
#[path = "SOURCE_ROOT/src/memory.rs"]
pub mod memory;
#[path = "SOURCE_ROOT/src/object.rs"]
pub mod object;
#[path = "SOURCE_ROOT/src/fsd_escrow.rs"]
pub mod fsd_escrow;
#[path = "SOURCE_ROOT/src/owner_lock.rs"]
pub mod owner_lock;
#[path = "SOURCE_ROOT/src/accounting.rs"]
pub mod accounting;
#[path = PROCESS_BINDING]
pub mod process;
// ProcessTable::claim records the authority trace ring's next sequence (answer floor).
#[path = "SOURCE_ROOT/src/authority_trace.rs"]
pub mod authority_trace;
// The authority trace reports an index latch to the kernel log.
#[path = "SOURCE_ROOT/src/kernel_log.rs"]
pub mod kernel_log;
#[path = "SOURCE_ROOT/abi/src/program.rs"]
pub mod program;
// Lifecycle record lines (record contract), which ProcessTable::exit returns.
#[path = "SOURCE_ROOT/src/kernel_record.rs"]
pub mod kernel_record;
#[path = "SOURCE_ROOT/src/readable_wait.rs"]
pub mod readable_wait;
#[path = "SOURCE_ROOT/src/rt.rs"]
pub mod rt;
#[path = "SOURCE_ROOT/src/run_queue.rs"]
pub mod run_queue;
#[path = "SOURCE_ROOT/abi/src/syscall.rs"]
pub mod syscall;
use process::{CpuClaim, MAX_PROCESSES, Process, ProcessState, ProcessTable, StopState, WaitKind};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};


use crate::arch::ExecutionState;
use crate::object::PipeTable;
static mut TABLE: ProcessTable = ProcessTable::new();
static mut PIPES: PipeTable = PipeTable::new();
unsafe fn table() -> &'static mut ProcessTable { unsafe { &mut *core::ptr::addr_of_mut!(TABLE) } }
unsafe fn pipes() -> &'static mut PipeTable { unsafe { &mut *core::ptr::addr_of_mut!(PIPES) } }
mod kernel_lock { pub fn assert_current_owner() {} }
mod serial { pub fn input_readable() -> bool { true } }
mod keyboard_io {
    // False is the native flush result on an AP with a pending BSP purge.
    pub fn flush() -> bool { false }
    pub fn ready() -> crate::keyboard::KeyboardReady { crate::keyboard::KeyboardReady::NONE }
}
mod sched {
    pub fn make_runnable(p: &mut crate::Process) {
        assert_eq!(p.wait_kind, crate::WaitKind::None);
        p.state = crate::ProcessState::Runnable;
    }
}
// WAKE_READABLE
fn main() {
    let t = unsafe { table() };
    let pipes = unsafe { pipes() };
    let data = pipes.create(handle::RIGHT_READ | handle::RIGHT_WRITE).unwrap();
    pipes.write(data, b"x").unwrap();
    let eof = pipes.create(handle::RIGHT_READ).unwrap();
    let closed = pipes.create(handle::RIGHT_READ).unwrap();
    let objects = [handle::Object::Pipe(data), handle::Object::Pipe(eof),
                   handle::Object::Pipe(closed), handle::Object::Console];
    for (i, object) in objects.into_iter().enumerate() {
        let slot = t.claim(0, 0).unwrap();
        assert_eq!(slot, i);
        let p = &mut t.entries[slot];
        let h = p.handles.insert(object, handle::RIGHT_READ).unwrap();
        p.wait_readable = Some(readable_wait::ReadWait::capture(&[h], 0, 0).unwrap());
        p.wait_kind = WaitKind::Readable;
        p.state = ProcessState::Waiting;
        p.task.context.set_result(99);
    }
    pipes.release(closed, true, false).unwrap();
    unsafe { wake_readable_waiters() };
    for (i, expected) in [1, 1, -9].into_iter().enumerate() {
        let p = &t.entries[i];
        assert_eq!(p.state, ProcessState::Runnable, "pipe waiter {i} stranded by Console purge");
        assert_eq!(p.task.context[syscall::FRAME_RAX] as i64, expected);
        assert!(p.wait_readable.is_none());
    }
    assert_eq!(t.entries[3].state, ProcessState::Waiting, "stale Console level published");
    assert_eq!(t.entries[3].task.context[syscall::FRAME_RAX], 99);
    println!("AP pending-purge native wake body: PASS data, EOF, stale pipe, Console suppression");
}
