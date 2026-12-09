//! Stopped-pipe-wake qualification control; explicit test-init only.
use super::STOPPED_WAKE_REFUSED;
use crate::{kernel_lock, sched, syscalls, vm};
use absd_kernel::handle::{RIGHT_READ, RIGHT_WRITE};
use absd_kernel::layout::USER_STACK_TOP;
use absd_kernel::process::{ProcessState, StopState, TransferWait, WaitKind};
use absd_kernel::syscall::FRAME_RAX;
use core::sync::atomic::Ordering;

/// An actual pipe waker sees a real stopped waiting address space. A queued
/// byte and mapped user-memory sentinel would both change if it retried a
/// transfer after Requested; the process must remain non-runnable instead.
pub(crate) unsafe fn stopped_pipe_wake_control(creator: &absd_kernel::process::KernelCreator) {
    kernel_lock::assert_held(kernel_lock::BSP);
    let pid = unsafe {
        sched::spawn_with_arg(
            absd_kernel::program::SLEEPER as usize,
            creator.child_right(),
            1000,
            absd_kernel::init_entry::RootGrants::Withheld,
        )
    }
    .expect("stopped-wake fixture spawn failed");
    let index = unsafe { sched::table() }
        .slot_of(pid)
        .expect("fixture slot absent");
    let pipe = unsafe { sched::pipes() }
        .create(RIGHT_READ | RIGHT_WRITE)
        .expect("fixture pipe absent");
    assert_eq!(unsafe { sched::pipes() }.write(pipe, &[0x33]), Ok(1));
    let address = USER_STACK_TOP - 8;
    let physical = unsafe { vm::translate(&sched::table().entries[index].address_space, address) }
        .expect("fixture user stack not mapped");
    unsafe { core::ptr::write_volatile(physical as *mut u8, 0x5a) };
    {
        let process = &mut unsafe { sched::table() }.entries[index];
        assert_eq!(process.state, ProcessState::Runnable);
        assert!(process.cpu_owner.is_none());
        process.state = ProcessState::Waiting;
        process.stop = StopState::Requested;
        process.wait_kind = WaitKind::Pipe;
        process.wait_pipe = Some(pipe);
        process.wait_transfer = Some(TransferWait {
            address,
            length: 1,
            write: false,
        });
        process.task.context[FRAME_RAX] = 0x5a5a_55aa;
    }
    let status = unsafe { sched::pipes() }.status(pipe).unwrap();
    unsafe { syscalls::wake_pipe_waiters(pipe, status) };
    let process = &unsafe { sched::table() }.entries[index];
    assert_eq!(process.state, ProcessState::Waiting);
    assert_eq!(process.stop, StopState::Requested);
    assert_eq!(process.wait_kind, WaitKind::Pipe);
    assert_eq!(process.task.context[FRAME_RAX], 0x5a5a_55aa);
    assert_eq!(
        unsafe { core::ptr::read_volatile(physical as *const u8) },
        0x5a
    );
    assert_eq!(unsafe { sched::pipes() }.status(pipe).unwrap().available, 1);
    {
        let process = &mut unsafe { sched::table() }.entries[index];
        process.stop = StopState::Departed; // locally unowned stop
        process.clear_wait();
        process.state = ProcessState::Killed;
    }
    assert_eq!(
        unsafe { sched::pipes() }.release(pipe, true, true),
        Ok(None)
    );
    unsafe { sched::terminate(index) };
    STOPPED_WAKE_REFUSED.fetch_add(1, Ordering::AcqRel);
}
