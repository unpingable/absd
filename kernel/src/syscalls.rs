//! The `int 0x80` handlers: dispatch, handle and object operations, memory,
//! pipes, console I/O, cells, and waits. Every handler runs on the calling
//! process's kernel stack with interrupts disabled and either returns a
//! result for `RAX` or blocks the process with the state needed to finish
//! the operation later.

#[cfg(any(target_arch = "x86_64", feature = "mwm-experiment"))]
#[path = "syscalls/display.rs"]
pub(crate) mod display;
#[cfg(feature = "memory-object-experiment")]
#[path = "syscalls/memory_object.rs"]
pub(crate) mod memory_object;
#[cfg(target_arch = "x86_64")]
#[path = "syscalls/pcm.rs"]
pub(crate) mod pcm;
#[cfg(feature = "udev-experiment")]
#[path = "syscalls/udev.rs"]
pub(crate) mod udev;
use crate::sched::{
    Transfer, UserImage, activate_spawn, cells, deadline, deliver_outcome, discard_unpublished,
    enter_kernel_context_and_reap, now, pipes, spawn_image, spawn_many_copy, spawn_with, stats,
    switch_from_frame, table, terminate,
};
use crate::serial;
use crate::vm;
use crate::{block, kernel_lock};
use absd_kernel::arch::ExecutionState;
use absd_kernel::authority_trace;
use absd_kernel::handle::{
    HandleError, Object, RIGHT_FOREIGN, RIGHT_KILL, RIGHT_READ, RIGHT_WAIT, RIGHT_WRITE,
};
use absd_kernel::init_entry::RootGrants;
use absd_kernel::layout::{USER_HEAP_BASE, USER_HEAP_END};
use absd_kernel::memory::PAGE_SIZE;
use absd_kernel::object::{CellError, CellId, PipeId, PipeStatus};
use absd_kernel::process::{MAX_PROCESSES, ProcessState, SpawnBinding, TransferWait, WaitKind};
#[cfg(target_arch = "x86_64")]
use absd_kernel::syscall::ERROR_BLOCK_WRITE_UNCERTAIN;
use absd_kernel::syscall::{
    BLOCK_INFO_BYTES, BLOCK_MAX_READ_SECTORS, BLOCK_MAX_TRANSFER_SECTORS, BLOCK_SECTOR_BYTES,
    BLOCK_TRANSFER_BYTES, BOOT_ID_BYTES, BlockTransfer, ERROR_IO, MACHINE_RIGHT_RECOVER,
    MACHINE_RIGHT_RESTART, MACHINE_RIGHT_STOP, MAINTENANCE_INFO_BYTES, RESOURCE_CENSUS_BYTES,
    ResourceCensus, STOP_CODE_MAX, STOP_CODE_MIN, SYS_ABI_VERSION, SYS_BLOCK_FLUSH, SYS_BLOCK_INFO,
    SYS_BLOCK_MAINTENANCE_INFO, SYS_BLOCK_READ, SYS_BLOCK_READ_MANY, SYS_BLOCK_WRITE,
    SYS_BLOCK_WRITE_MANY, SYS_BOOT_ID, SYS_MACHINE_RECOVER, SYS_MACHINE_RESTART, SYS_MACHINE_STOP,
    SYS_RESOURCE_CENSUS, SYS_WALL_CLOCK,
};
use absd_kernel::syscall::{
    CELL_RECORD_BYTES, ERROR_BAD_HANDLE, ERROR_FAULT, ERROR_INVALID, ERROR_NO_CHILD,
    ERROR_NO_MEMORY, ERROR_NOT_IMPLEMENTED, ERROR_PIPE, ERROR_RIGHTS, ERROR_STALE, ERROR_TIMEOUT,
    ERROR_TOO_MANY_HANDLES, MAX_MAP_PAGES, MAX_TRANSFER, OUTCOME_BYTES, SYS_CELL_CREATE,
    SYS_CELL_READ, SYS_CELL_TRANSITION, SYS_CELL_WAIT, SYS_CLOSE, SYS_DUPLICATE, SYS_EXIT,
    SYS_GETPID, SYS_MAP, SYS_PIPE_CREATE, SYS_PROTECT, SYS_READ, SYS_SLEEP, SYS_SPAWN, SYS_TIME,
    SYS_UNMAP, SYS_WAIT, SYS_WRITE, SYS_YIELD,
};
use absd_kernel::syscall::{
    ERROR_NOT_EXECUTABLE, MAX_SPAWN_IMAGE_BYTES, PIPE_INFO_BYTES, PipeInfo,
    SPAWN_IMAGE_REQUEST_BYTES, SYS_PIPE_INFO, SYS_SPAWN_IMAGE, SpawnImageRequest,
};
use absd_kernel::syscall::{FRAME_LIMIT_NONE, FRAME_STATS_BYTES, FrameStats, SYS_FRAME_STATS};
use absd_kernel::syscall::{
    INFO_BYTES, INFO_STATE_LIVE, INFO_STATE_TERMINAL, INFO_STATE_WAITING, MAX_SPAWN_HANDLES,
    ProcessInfo, SPAWN_CONSOLE, SPAWN_HANDLE_COPY_BYTES, SPAWN_NO_SPAWN, SPAWN_PROGRAM_MASK,
    SYS_INFO, SYS_KILL, SYS_SPAWN_MANY_COPY, SYS_TRANSFER, TRANSFER_BYTES, TRANSFER_READ,
    TRANSFER_WRITE,
};
use absd_kernel::user_memory::{check_user_range, copy_from_user, copy_to_user};

const MAX_USER_WRITE: usize = 256;
/// Qualification-time stop observation deadline in BSP PIT ticks. Expiry
/// fails closed; it never presents an unfenced termination as completed.
pub(crate) const STOP_OBSERVE_TICKS: u64 = 1_000;

#[path = "syscalls/nic.rs"]
mod nic;
#[path = "syscalls/observation.rs"]
mod observation;
#[cfg(target_arch = "x86_64")]
#[path = "arch/x86_64/syscall_platform.rs"]
mod platform;
#[cfg(target_arch = "aarch64")]
#[path = "arch/aarch64/syscall_platform.rs"]
mod platform;
#[path = "syscalls/status.rs"]
pub(crate) mod status;
pub(crate) use nic::wake_nic_receivers;

/// Called only in the serialized BSP scheduler pass after timeout handling.
/// Complete at most one observation per pass. A census may walk PCI, so
/// rotate among ready callers rather than draining a burst in one pass.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn wake_nic_observer() {
    crate::kernel_lock::assert_bsp_device_access();
    use core::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let start = NEXT.load(Ordering::Relaxed);
    for offset in 0..MAX_PROCESSES {
        let slot = (start + offset) % MAX_PROCESSES;
        let task = &unsafe { table() }.entries[slot];
        let WaitKind::NicObservation {
            handle,
            address,
            query,
        } = task.wait_kind
        else {
            continue;
        };
        if !task.can_wake() {
            continue;
        }
        NEXT.store((slot + 1) % MAX_PROCESSES, Ordering::Relaxed);
        // No table reference spans the direct read. Same authorization,
        // range check, current owner sample and copy as for BSP callers.
        let result = unsafe { observation::read(slot, handle, address, query) };
        let task = &mut unsafe { table() }.entries[slot];
        task.clear_wait();
        task.task.context.set_result(result);
        crate::sched::make_runnable(task);
        break;
    }
}
#[path = "syscalls/foreign.rs"]
mod foreign;
#[path = "syscalls/fsd_escrow.rs"]
mod fsd_escrow;
#[path = "syscalls/keyboard_io.rs"]
pub(crate) mod keyboard;
#[cfg(target_arch = "x86_64")]
#[path = "syscalls/protect.rs"]
mod protect;
#[path = "syscalls/readable.rs"]
mod readable;
#[path = "syscalls/staged_spawn.rs"]
mod staged_spawn;
// The private Linux L2 ABI (calls 70-77) is compiled only into a kernel that
// opted into `linux-l1`; everywhere else those numbers are unknown calls. The
// thread-pointer and supervision calls are also implemented for x86_64 only.
#[cfg(all(feature = "linux-l1", target_arch = "x86_64"))]
#[path = "syscalls/supervision.rs"]
mod supervision;
use crate::sched::staged::SpawnAccounting;
use absd_kernel::syscall::{SYS_SPAWN_ABORT, SYS_SPAWN_BEGIN, SYS_SPAWN_COMMIT, SYS_SPAWN_LOAD};
pub(crate) use readable::wake_readable_waiters;

#[unsafe(no_mangle)]
pub extern "C" fn user_syscall_dispatch(frame: *mut u64) -> u64 {
    crate::debug_assert_interrupts_disabled();
    #[cfg(all(feature = "entry-ac-check", target_arch = "x86_64"))]
    crate::entry_ac::observe(
        crate::entry_ac::Path::Int80,
        unsafe { *frame.add(17) },
        true,
    );
    unsafe {
        let number = crate::arch_runtime::syscall_number(frame);
        crate::smp_measure::syscall(number);
        // USB discovery can drop the lock. Hold no table references and
        // check for a newly requested stop after the device continuation.
        #[cfg(target_arch = "x86_64")]
        crate::xhci::service_installed_keyboards();
        // Take what the arms need up front so no table borrow is held across
        // the calls below, each of which re-derives its own.
        let (current, pid, root, program, personality) = {
            let table = table();
            let current = crate::cpu::current();
            let process = &table.entries[current];
            (
                current,
                process.pid,
                process.address_space.root,
                process.program,
                process.foreign.personality,
            )
        };
        if table().entries[current].stop != absd_kernel::process::StopState::Active {
            switch_from_frame(frame, false);
        }
        if !absd_kernel::foreign::native_trap_allowed(personality) {
            crate::arch_runtime::set_frame_result(frame, ERROR_NOT_IMPLEMENTED);
            return root;
        }
        crate::smp_user::syscall_entry(frame, number);
        crate::smp_app_pressure::refusal_entry(pid, program, number);
        #[cfg(feature = "test-init")]
        crate::sched::kernel_stack_overflow_fixture(current);
        let [arg0, arg1, arg2] = crate::arch_runtime::frame_arguments(frame);
        let console_deadline = table().entries[current].console_write_deadline.take();
        // The one legacy-spawn enforcement point: every process-creating
        // number (fsd_enrollment::SPAWN_ENTRIES) passes here before routing.
        let gated = fsd_escrow::spawn_gate(current, number).err();
        #[cfg(all(feature = "console-retry-fixture", target_arch = "x86_64"))]
        crate::console_retry_fixture::entered([number, arg0, arg1, arg2]);
        #[cfg(feature = "frame-admission-v0")]
        let supported = gated.or_else(|| {
            absd_kernel::frame_admission::dispatch(
                number,
                || supported_admit_self(current, arg0, arg1, arg2),
                || supported_spawn_reserved(current, arg0, arg1, arg2),
            )
        });
        #[cfg(not(feature = "frame-admission-v0"))]
        let supported: Option<i64> = gated;
        let result = if let Some(result) = supported {
            result
        } else if let Some(result) = absd_kernel::syscall::reserved_syscall_result(number) {
            stats().unknown_refusals += 1;
            result
        } else {
            match number {
                absd_kernel::syscall::SYS_KEYBOARD_CONTROL => {
                    let result = {
                        let table = table();
                        absd_kernel::keyboard_control::call(table, current, arg0, arg1, arg2)
                    };
                    wake_readable_waiters();
                    result
                }
                absd_kernel::syscall::SYS_FSD_ISSUER_MINT => {
                    fsd_escrow::mint(current, arg0, arg1, arg2)
                }
                absd_kernel::syscall::SYS_FSD_ISSUER_HELLO => {
                    fsd_escrow::hello(current, arg0, arg1, arg2)
                }
                absd_kernel::syscall::SYS_FSD_CONSTRUCTOR_ENROLL => {
                    fsd_escrow::enroll_constructor(current, arg0, arg1, arg2)
                }
                absd_kernel::syscall::SYS_FSD_TARGET => {
                    fsd_escrow::target(current, arg0, arg1, arg2)
                }
                absd_kernel::syscall::SYS_FSD_ACCOUNT_MODE => {
                    fsd_escrow::account_mode(current, arg0, arg1, arg2)
                }
                absd_kernel::syscall::SYS_FSD_PREPARE => {
                    fsd_escrow::prepare(current, arg0, arg1, arg2)
                }
                absd_kernel::syscall::SYS_FSD_CANCEL => {
                    fsd_escrow::cancel(current, arg0, arg1, arg2)
                }
                absd_kernel::syscall::SYS_FSD_FENCE => fsd_escrow::fence(current, arg0, arg1, arg2),
                absd_kernel::syscall::SYS_FSD_RETIRE => {
                    fsd_escrow::retire(current, arg0, arg1, arg2)
                }
                absd_kernel::syscall::SYS_FSD_STATUS => {
                    fsd_escrow::status(current, arg0, arg1, arg2)
                }
                absd_kernel::syscall::SYS_SPAWN_COMMIT_R => {
                    fsd_escrow::commit_r(current, arg0, arg1, arg2)
                }
                absd_kernel::syscall::SYS_FSD_FINISH => {
                    fsd_escrow::finish(current, arg0, arg1, arg2)
                }
                absd_kernel::syscall::SYS_FSD_PIPE => fsd_escrow::pipe(current, arg0, arg1, arg2),
                0x7fb0 => civil_info(current, arg0, arg1, arg2),
                0x7fb1 => civil_update(current, arg0, arg1, arg2),
                0x7fb2 => civil_mint(current, arg0, arg1, arg2),
                0x7fc0 => syscall_log_read(current, arg0, arg1, arg2, false),
                0x7fca => syscall_log_read(current, arg0, arg1, arg2, true),
                0x7fc2 => syscall_service_append(current, arg0, arg1, arg2),
                0x7fc3 => syscall_diagnostics_mint(current, arg0, arg1, arg2),
                absd_kernel::console_presentation::SYS_PRESENTATION => {
                    syscall_console_presentation(current, arg0, arg1, arg2)
                }
                absd_kernel::syscall::SYS_WAIT_OUTCOME_PC
                | absd_kernel::syscall::SYS_WAIT_CRASH_RECORD => {
                    let bytes = if number == absd_kernel::syscall::SYS_WAIT_CRASH_RECORD {
                        absd_kernel::syscall::CRASH_RECORD_BYTES
                    } else {
                        absd_kernel::syscall::OUTCOME_PC_BYTES
                    };
                    match syscall_wait(current, arg0, arg1, arg2, bytes) {
                        WaitOutcome::Done(result) => result,
                        WaitOutcome::Blocked => {
                            crate::arch_runtime::set_frame_result(frame, 0);
                            switch_from_frame(frame, false);
                        }
                        WaitOutcome::Retry => unreachable!("only a console write is retried"),
                    }
                }
                absd_kernel::syscall::SYS_WAIT_READABLE => {
                    match readable::call(current, arg0, arg1, arg2) {
                        WaitOutcome::Done(result) => result,
                        WaitOutcome::Blocked => {
                            crate::arch_runtime::set_frame_result(frame, 0);
                            switch_from_frame(frame, false);
                        }
                        WaitOutcome::Retry => unreachable!("only a console write is retried"),
                    }
                }
                #[cfg(any(target_arch = "x86_64", feature = "mwm-experiment"))]
                0x7fd1 | 0x7fd2 | 0x7fd5 | 0x7fd6 | absd_kernel::syscall::SYS_CONSOLE_CELL_SIZE => {
                    display::call(current, number, arg0, arg1, arg2)
                }
                #[cfg(feature = "mwm-experiment")]
                0x7fd0 | 0x7fd3 | 0x7fd4 | 0x7fdf => {
                    display::call(current, number, arg0, arg1, arg2)
                }
                #[cfg(target_arch = "x86_64")]
                absd_kernel::syscall::SYS_PCM_SUBMIT | absd_kernel::syscall::SYS_PCM_READY => {
                    pcm::call(current, number, arg0, arg1, arg2)
                }
                #[cfg(all(target_arch = "x86_64", feature = "native-pcm-experiment"))]
                0x7fe0 | 0x7fe3 => pcm::call(current, number, arg0, arg1, arg2),
                #[cfg(feature = "udev-experiment")]
                0x7fe4..=0x7fe7 => udev::call(current, number, arg0, arg1, arg2),
                #[cfg(feature = "memory-object-experiment")]
                0x7f90..=0x7f98 | 0x7f9a => memory_object::call(current, number, arg0, arg1, arg2),
                #[cfg(feature = "udev-experiment")]
                udev::IRQ => match udev::irq_call(current, arg0, arg1, arg2) {
                    WaitOutcome::Done(result) => result,
                    WaitOutcome::Blocked => {
                        crate::arch_runtime::set_frame_result(frame, 0);
                        switch_from_frame(frame, false);
                    }
                    WaitOutcome::Retry => unreachable!("only a console write is retried"),
                },
                0x7fff => crate::smp_user::test_call(arg0, arg1, arg2),
                #[cfg(all(feature = "console-retry-fixture", target_arch = "x86_64"))]
                0x7ffd => crate::console_retry_fixture::control(arg0, arg1, arg2),
                // test_init probes this number in every suite boot to find the
                // fixture (user/src/test_init/console_retry.rs); without it the
                // number is absent, not unknown, so the suite's exact unknown
                // count stays its own two calls.
                #[cfg(all(
                    feature = "test-init",
                    not(all(feature = "console-retry-fixture", target_arch = "x86_64"))
                ))]
                0x7ffd => ERROR_NOT_IMPLEMENTED,
                #[cfg(feature = "frame-reservation-experiment")]
                0x7ff0 => {
                    if arg1 != 0 || arg2 != 0 {
                        ERROR_INVALID
                    } else {
                        match vm::frames().admit(pid as u32, arg0 as usize) {
                            Ok(()) => 0,
                            Err(
                                absd_kernel::memory::AdmissionError::NoCapacity
                                | absd_kernel::memory::AdmissionError::NoRecord,
                            ) => ERROR_NO_MEMORY,
                            Err(_) => ERROR_INVALID,
                        }
                    }
                }
                #[cfg(feature = "frame-reservation-experiment")]
                0x7ff1 => experimental_spawn(current, arg0, arg1, arg2),
                #[cfg(feature = "frame-reservation-experiment")]
                0x7ff2 => {
                    if arg1 != 0 || arg2 != 0 {
                        ERROR_INVALID
                    } else {
                        let frames = vm::frames();
                        match arg0 {
                            0 => frames.frames_owned_by(pid as u32) as i64,
                            1 => frames.idle_reserved_frames() as i64,
                            2 => frames.reservation(pid as u32).map_or(0, |r| r.0 as i64),
                            3 => {
                                1 | if cfg!(feature = "frame-admission-qualification") {
                                    2
                                } else {
                                    0
                                }
                            }
                            _ => ERROR_INVALID,
                        }
                    }
                }

                #[cfg(feature = "frame-reservation-experiment")]
                0x7ff3 => {
                    syscall_spawn_image_inner(current, arg0, arg1, 0, Some(arg2 as usize), false)
                }
                #[cfg(feature = "frame-admission-qualification")]
                0x7ff4 => {
                    syscall_spawn_image_inner(current, arg0, arg1, 0, Some(arg2 as usize), true)
                }
                SYS_WRITE => match syscall_write(current, arg0, arg1, arg2, 0, console_deadline) {
                    WaitOutcome::Done(result) => result,
                    WaitOutcome::Blocked => {
                        crate::arch_runtime::set_frame_result(frame, 0);
                        switch_from_frame(frame, false);
                    }
                    WaitOutcome::Retry => console_write_retry(frame, current),
                },
                absd_abi::syscall::SYS_CONSOLE_DIAGNOSTIC => {
                    let process = &table().entries[current];
                    if !absd_kernel::kernel_log::root_init_role(
                        process.pid,
                        process.parent,
                        process.program,
                    ) {
                        ERROR_RIGHTS
                    } else if let Err(error) = process.handles.console(arg0, RIGHT_WRITE) {
                        handle_error(error)
                    } else {
                        match console_write(current, arg1, arg2, u64::MAX, None, true) {
                            WaitOutcome::Done(result) => result,
                            WaitOutcome::Retry => console_write_retry(frame, current),
                            WaitOutcome::Blocked => unreachable!("console writes retry"),
                        }
                    }
                }
                SYS_YIELD => {
                    crate::arch_runtime::set_frame_result(frame, 0);
                    switch_from_frame(frame, false);
                }
                SYS_EXIT => exit_current(current, arg0 as i32),
                SYS_GETPID => pid as i64,
                SYS_SPAWN => syscall_spawn(current, arg0, arg1, arg2),
                SYS_SPAWN_MANY_COPY => syscall_spawn_many_copy(current, arg0, arg1, arg2),
                SYS_SPAWN_IMAGE => syscall_spawn_image(current, arg0, arg1, arg2),
                SYS_SPAWN_BEGIN | SYS_SPAWN_LOAD | SYS_SPAWN_COMMIT | SYS_SPAWN_ABORT => {
                    staged_spawn::call(current, number, arg0, arg1, arg2)
                }
                #[cfg(all(feature = "linux-l1", target_arch = "x86_64"))]
                absd_kernel::syscall::SYS_SPAWN_DECLARED_BEGIN
                | absd_kernel::syscall::SYS_SPAWN_DECLARED_LOAD
                | absd_kernel::syscall::SYS_SPAWN_DECLARED_COMMIT
                | absd_kernel::syscall::SYS_SPAWN_DECLARED_ABORT => {
                    staged_spawn::declared_call(current, number, arg0, arg1, arg2)
                }
                #[cfg(all(feature = "linux-l1", target_arch = "x86_64"))]
                absd_kernel::syscall::SYS_THREAD_POINTER => {
                    supervision::thread_pointer(current, arg0, arg1, arg2)
                }
                #[cfg(all(feature = "linux-l1", target_arch = "x86_64"))]
                absd_kernel::syscall::SYS_SUPERVISED_THREAD_POINTER => {
                    supervision::supervised_thread_pointer(current, arg0, arg1, arg2)
                }
                #[cfg(all(feature = "linux-l1", target_arch = "x86_64"))]
                absd_kernel::syscall::SYS_REGION_MUTATION => {
                    supervision::region_mutation(current, arg0, arg1, arg2)
                }
                #[cfg(all(feature = "linux-l1", target_arch = "x86_64"))]
                absd_kernel::syscall::SYS_SUPERVISED_MEMORY => {
                    supervision::supervised_memory(current, arg0, arg1, arg2)
                }
                absd_kernel::syscall::SYS_FOREIGN_READ => foreign::read(current, arg0, arg1, arg2),
                absd_kernel::syscall::SYS_FOREIGN_REPLY => {
                    foreign::reply(current, arg0, arg1, arg2)
                }
                absd_kernel::syscall::SYS_SPAWN_CONSTRUCT
                | absd_kernel::syscall::SYS_SPAWN_ATTACH => {
                    staged_spawn::construct_call(current, number, arg0, arg1, arg2)
                }
                SYS_MAP => syscall_map(current, arg0),
                SYS_UNMAP => syscall_unmap(current, arg0, arg1),
                #[cfg(target_arch = "x86_64")]
                SYS_PROTECT => syscall_protect(current, arg0, arg1, arg2),
                #[cfg(not(target_arch = "x86_64"))]
                SYS_PROTECT => ERROR_NOT_IMPLEMENTED,
                SYS_CLOSE => syscall_close(current, arg0),
                SYS_DUPLICATE => syscall_duplicate(current, arg0, arg1),
                SYS_PIPE_CREATE => {
                    if arg0 == 0 && arg1 == 0 && arg2 == 0 {
                        syscall_pipe_create(current)
                    } else {
                        fsd_escrow::bootstrap_pipe(current, arg0, arg1, arg2)
                    }
                }
                absd_kernel::syscall::SYS_CONSTRUCTION_PIPE => {
                    fsd_escrow::construction_pipe(current, arg0, arg1, arg2)
                }
                SYS_PIPE_INFO => syscall_pipe_info(current, arg0, arg1),
                SYS_CELL_CREATE => syscall_cell_create(current, arg0),
                SYS_READ => match syscall_read(current, arg0, arg1, arg2, 0) {
                    WaitOutcome::Done(result) => result,
                    WaitOutcome::Blocked => {
                        crate::arch_runtime::set_frame_result(frame, 0);
                        switch_from_frame(frame, false);
                    }
                    WaitOutcome::Retry => unreachable!("only a console write is retried"),
                },
                SYS_CELL_READ => syscall_cell_read(current, arg0, arg1),
                SYS_CELL_TRANSITION => syscall_cell_transition(current, arg0, arg1, arg2),
                SYS_WAIT => match syscall_wait(current, arg0, arg1, arg2, OUTCOME_BYTES) {
                    WaitOutcome::Done(result) => result,
                    WaitOutcome::Blocked => {
                        crate::arch_runtime::set_frame_result(frame, 0);
                        switch_from_frame(frame, false);
                    }
                    WaitOutcome::Retry => unreachable!("only a console write is retried"),
                },
                SYS_TIME => now() as i64,
                SYS_BLOCK_INFO => syscall_block_info(current, arg0, arg1),
                SYS_BLOCK_READ => syscall_block_read(current, arg0, arg1, arg2),
                SYS_BLOCK_WRITE => syscall_block_write(current, arg0, arg1, arg2),
                SYS_BLOCK_FLUSH => syscall_block_flush(current, arg0),
                SYS_BLOCK_READ_MANY => syscall_block_read_many(current, arg0, arg1, arg2),
                SYS_BLOCK_WRITE_MANY => syscall_block_write_many(current, arg0, arg1, arg2),
                SYS_BLOCK_MAINTENANCE_INFO => syscall_maintenance_info(current, arg0, arg1),
                SYS_MACHINE_STOP => syscall_machine_stop(current, pid, arg0, arg1),
                SYS_MACHINE_RESTART => syscall_machine_restart(current, pid, arg0),
                SYS_MACHINE_RECOVER => syscall_machine_recover(current, pid, arg0),
                0x7fc1 => {
                    let result = observation::read(current, arg0, arg1, arg2);
                    #[cfg(target_arch = "x86_64")]
                    if result == absd_kernel::syscall::ERROR_NOT_IMPLEMENTED
                        && !crate::cpu::is_bootstrap_processor()
                        && observation::device_query(arg2)
                    {
                        // The direct path checked Diagnostics before declining
                        // AP device access. Keep the request in this task, not
                        // a detached queue that can outlive cancellation.
                        let waiter = &mut table().entries[current];
                        waiter.wait_kind = WaitKind::NicObservation {
                            handle: arg0,
                            address: arg1,
                            query: arg2,
                        };
                        waiter.wake_at = deadline(1000);
                        waiter.state = ProcessState::Waiting;
                        crate::arch_runtime::set_frame_result(frame, 0);
                        switch_from_frame(frame, false);
                    }
                    result
                }
                absd_abi::status::SYS_ACCOUNTING => {
                    status::read_accounting(current, arg0, arg1, arg2)
                }
                absd_abi::status::SYS_ACCOUNTING_V2 => {
                    status::read_accounting_v2(current, arg0, arg1, arg2)
                }
                absd_abi::status::SYS_INIT_STATUS => status::read_init(current, arg0, arg1, arg2),
                absd_abi::status::SYS_PUBLISH_INIT_STATUS => {
                    status::publish_init(current, arg0, arg1, arg2)
                }
                SYS_BOOT_ID => syscall_boot_id(current, arg0),
                SYS_WALL_CLOCK => rtc_wall_clock(),
                SYS_FRAME_STATS => syscall_frame_stats(current, arg0),
                SYS_RESOURCE_CENSUS => syscall_resource_census(current, arg0),
                SYS_ABI_VERSION => absd_abi::KERNEL_ABI as i64,
                absd_kernel::nic::SYS_NIC_INFO => nic::syscall_nic_info(current, arg0, arg1),
                absd_kernel::nic::SYS_NIC_SEND => nic::syscall_nic_send(current, arg0, arg1, arg2),
                absd_kernel::nic::SYS_NIC_RECEIVE => {
                    match nic::syscall_nic_receive(current, arg0, arg1, arg2) {
                        WaitOutcome::Done(result) => result,
                        WaitOutcome::Blocked => {
                            crate::arch_runtime::set_frame_result(frame, 0);
                            switch_from_frame(frame, false);
                        }
                        WaitOutcome::Retry => unreachable!("only a console write is retried"),
                    }
                }
                SYS_INFO => syscall_info(current, arg0, arg1),
                SYS_KILL => match syscall_kill(current, arg0, arg1, arg2) {
                    WaitOutcome::Done(result) => result,
                    WaitOutcome::Blocked => {
                        crate::arch_runtime::set_frame_result(frame, 0);
                        switch_from_frame(frame, false);
                    }
                    WaitOutcome::Retry => unreachable!("only a console write is retried"),
                },
                SYS_TRANSFER => match syscall_transfer(current, arg0, arg1, arg2, console_deadline)
                {
                    WaitOutcome::Done(result) => result,
                    WaitOutcome::Blocked => {
                        crate::arch_runtime::set_frame_result(frame, 0);
                        switch_from_frame(frame, false);
                    }
                    WaitOutcome::Retry => console_write_retry(frame, current),
                },
                absd_kernel::syscall::SYS_RT_NEXT => {
                    if arg0 != 0
                        || arg1 != 0
                        || arg2 != 0
                        || table().entries[current].class.rt().is_none()
                    {
                        ERROR_INVALID
                    } else {
                        crate::sched::rt_complete(&mut table().entries[current]);
                        crate::arch_runtime::set_frame_result(frame, 0);
                        switch_from_frame(frame, false);
                    }
                }
                SYS_SLEEP => {
                    if arg0 == 0 {
                        crate::arch_runtime::set_frame_result(frame, 0);
                        switch_from_frame(frame, false);
                    }
                    let waiter = &mut table().entries[current];
                    waiter.state = ProcessState::Waiting;
                    waiter.wait_kind = WaitKind::Sleep;
                    waiter.wake_at = deadline(arg0);
                    #[cfg(feature = "test-init")]
                    crate::sched::rt_arm_fixture(table(), current);
                    stats().sleeps += 1;
                    crate::arch_runtime::set_frame_result(frame, 0);
                    switch_from_frame(frame, false);
                }
                SYS_CELL_WAIT => match syscall_cell_wait(current, arg0, arg1, arg2) {
                    WaitOutcome::Done(result) => result,
                    WaitOutcome::Blocked => {
                        crate::arch_runtime::set_frame_result(frame, 0);
                        switch_from_frame(frame, false);
                    }
                    WaitOutcome::Retry => unreachable!("only a console write is retried"),
                },
                _ => {
                    stats().unknown_refusals += 1;
                    ERROR_NOT_IMPLEMENTED
                }
            }
        };
        crate::smp_user::commit_gap(number);
        #[cfg(feature = "e24-headroom")]
        report_reservation_exhaustion(vm::frames());
        #[cfg(feature = "e24-init-census")]
        census_line(
            vm::frames(),
            if number == absd_kernel::syscall::SYS_SPAWN_RESERVED_COPY && result > 0 {
                Some("SPAWN")
            } else {
                None
            },
        );
        // A stop committed while a bounded handler yielded serialization
        // retires the handler and pivots off its task resources. No result
        // (including a spawn publication) reaches user mode afterward.
        if table().entries[current].stop != absd_kernel::process::StopState::Active {
            crate::arch_runtime::set_frame_result(frame, 0);
            switch_from_frame(frame, false);
        }
        crate::arch_runtime::set_frame_result(frame, (result as u64) as i64);
        // Before anything this syscall did reaches user mode.
        crate::sched::check_kernel_stack(current, "syscall-return");
        root
    }
}

pub(crate) fn exit_current(current: usize, status: i32) -> ! {
    unsafe {
        {
            let process = &table().entries[current];
            serial::presenter_ended(process.pid, process.parent, process.program);
        }
        if !crate::sched::begin_bound_end(current, absd_kernel::syscall::Outcome::Exited(status))
            && table().entries[current].end_outcome().is_none()
        {
            fence_fsd_process(current);
        }
        apply_process_exit(current, status);
        enter_kernel_context_and_reap()
    }
}

/// Apply the latched exit outcome and write any records due for it.
/// The caller settles the process after this returns.
unsafe fn apply_process_exit(index: usize, status: i32) {
    unsafe {
        let exit = table().exit(index, status);
        if exit.fixed {
            stats().exits += 1;
        }
        if let Some(line) = exit.record {
            serial::write(line.as_str());
        }
        if let Some(line) = exit.cause {
            serial::write(line.as_str());
        }
    }
}

/// Keep the production counter identical; closed BSP tests also attribute
/// each original increment to immutable, CPU-local syscall entry identity.
unsafe fn count_handle_refusal(site: u64) {
    if crate::smp_app_pressure::omit_refusal(site) {
        return;
    }
    unsafe { stats().handle_refusals += 1 };
    crate::smp_app_pressure::refusal(site);
}

/// Maps a handle-table failure onto the ABI, counting the refusal.
unsafe fn handle_error(error: HandleError) -> i64 {
    unsafe {
        count_handle_refusal(0);
    }
    match error {
        HandleError::Rights => ERROR_RIGHTS,
        HandleError::Invalid => ERROR_BAD_HANDLE,
        HandleError::Full => ERROR_TOO_MANY_HANDLES,
    }
}

/// `spawn(program | flags, handle, arg)`: starts a child and returns a
/// wait-and-kill-capable handle to it in the caller's table. `handle` (zero for
/// none) is duplicated into the child with the same rights; with
/// `SPAWN_CONSOLE` it must be a writable console or pipe and becomes the
/// child's console. `arg` is passed through. Everything is validated
/// before the process is created, so a refusal has no side effects.
unsafe fn syscall_spawn(current: usize, program: u64, handle: u64, arg: u64) -> i64 {
    // The creation right is the legacy-spawn decision; without it nothing
    // can be claimed (spawn_gate refused this already, as defence in depth).
    let Some(right) = (unsafe { fsd_legacy_creation(current) }) else {
        return ERROR_RIGHTS;
    };
    // SPAWN_CRASH_RECORD and _INHERIT are accepted here and resolved on the
    // child before publication, in this one kernel turn; the binding parser
    // stays strict for every other bit.
    let (flags, crash) =
        match absd_kernel::syscall::CrashRequest::split(program & !SPAWN_PROGRAM_MASK) {
            Ok(split) => split,
            Err(code) => return code,
        };
    let binding = match SpawnBinding::from_flags(flags) {
        Ok(binding) => binding,
        Err(code) => return code,
    };
    let as_console = flags & SPAWN_CONSOLE != 0;
    let no_spawn = flags & SPAWN_NO_SPAWN != 0;
    let program = (program & SPAWN_PROGRAM_MASK) as usize;
    let table = unsafe { table() };
    if !table.entries[current].may_spawn {
        return unsafe { handle_error(HandleError::Rights) };
    }
    if !table.entries[current].handles.has_free_slot() {
        unsafe {
            count_handle_refusal(1);
        }
        return ERROR_TOO_MANY_HANDLES;
    }
    let transfer = match table.entries[current]
        .handles
        .legacy_spawn_transfer(handle, as_console)
    {
        Ok(transfer) => transfer,
        Err(code) => {
            unsafe { count_handle_refusal(0) };
            return code;
        }
    };
    let child =
        match unsafe { spawn_with(program, right, transfer, arg, RootGrants::Withheld, binding) } {
            Ok(child) => child,
            Err(error) => return error.code(),
        };
    {
        let entries = unsafe { crate::sched::table() };
        let index = entries.slot_of(child).expect("spawned child has a slot");
        let caller_live = entries.entries[current].crash_record;
        entries.entries[index].crash_record = crash.resolve(caller_live);
        #[cfg(all(feature = "console-retry-fixture", target_arch = "x86_64"))]
        crate::console_retry_fixture::spawned(child, index, &entries.entries[index]);
    }
    unsafe { publish_child(current, child, no_spawn, SpawnAccounting::Legacy) }
}

#[cfg(feature = "frame-reservation-experiment")]
unsafe fn experimental_spawn(current: usize, program: u64, total: u64, cell: u64) -> i64 {
    // As every legacy body: no right, no process (spawn_gate also refuses).
    let Some(right) = (unsafe { fsd_legacy_creation(current) }) else {
        return ERROR_RIGHTS;
    };
    let flags = program & !SPAWN_PROGRAM_MASK;
    let binding = match SpawnBinding::from_flags(flags) {
        Ok(binding) => binding,
        Err(code) => return code,
    };
    if flags & SPAWN_CONSOLE != 0 {
        return ERROR_INVALID;
    }
    let parent = unsafe { table() };
    if !parent.entries[current].may_spawn {
        return ERROR_RIGHTS;
    }
    if !parent.entries[current].handles.has_free_slot() {
        return ERROR_TOO_MANY_HANDLES;
    }
    let transfer = if cell == 0 {
        None
    } else {
        match parent.entries[current].handles.lookup(cell) {
            Ok(found) if matches!(found.object, Object::Cell(_)) => Some(Transfer {
                object: found.object,
                rights: found.rights,
                as_console: false,
                source_handle: cell,
            }),
            Ok(_) => return ERROR_INVALID,
            Err(error) => return unsafe { handle_error(error) },
        }
    };
    match unsafe {
        crate::sched::spawn_reserved(
            (program & SPAWN_PROGRAM_MASK) as usize,
            right,
            total as usize,
            transfer,
            RootGrants::Withheld,
            binding,
        )
    } {
        Ok(child) => unsafe {
            publish_child(
                current,
                child,
                program & SPAWN_NO_SPAWN != 0,
                SpawnAccounting::Legacy,
            )
        },
        Err(error) => error.code(),
    }
}

#[cfg(feature = "frame-admission-v0")]
static mut FRAME_BOOTSTRAP: absd_kernel::frame_admission::BootstrapAdmission =
    absd_kernel::frame_admission::BootstrapAdmission::new();

#[cfg(feature = "frame-admission-v0")]
pub(crate) unsafe fn designate_frame_bootstrap(pid: u64) {
    unsafe { (*core::ptr::addr_of_mut!(FRAME_BOOTSTRAP)).designate(pid) };
    let index = unsafe { table() }.slot_of(pid).unwrap();
    unsafe { table() }.entries[index].grant_bootstrap_frame_admission();
}
#[cfg(feature = "frame-admission-v0")]
pub(crate) unsafe fn retire_frame_bootstrap(pid: u64) {
    unsafe { (*core::ptr::addr_of_mut!(FRAME_BOOTSTRAP)).retire(pid) };
}
#[cfg(feature = "frame-admission-v0")]
unsafe fn frame_admission_allowed(current: usize) -> bool {
    let p = &unsafe { table() }.entries[current];
    unsafe { (*core::ptr::addr_of!(FRAME_BOOTSTRAP)).allowed(p.pid, p.may_admit_frames) }
}
/// Bootstrap admission, or an outstanding exact replacement grant for a
/// settled, reaped served transport: whether a reserved-spawn request may be
/// read at all.
#[cfg(feature = "frame-admission-v0")]
unsafe fn frame_spawn_request_allowed(current: usize) -> bool {
    let p = &unsafe { table() }.entries[current];
    unsafe { (*core::ptr::addr_of!(FRAME_BOOTSTRAP)).may_request(p.pid, p.may_admit_frames) }
}
/// Whether this exact reserved spawn is admitted (`program` without flags).
#[cfg(feature = "frame-admission-v0")]
unsafe fn frame_spawn_allowed(current: usize, program: u64, frames: u64) -> bool {
    let p = &unsafe { table() }.entries[current];
    unsafe {
        (*core::ptr::addr_of!(FRAME_BOOTSTRAP)).spawn_allowed(
            p.pid,
            p.may_admit_frames,
            program,
            frames,
        )
    }
}
/// The publication gate for `child`, a Created child of `current`: the
/// same admission as its request, so a granted transport replacement
/// publishes and no other reservation does after bootstrap.
#[cfg(feature = "frame-admission-v0")]
unsafe fn frame_publish_allowed(current: usize, child: u64, declared: bool) -> bool {
    let table = unsafe { table() };
    let p = &table.entries[current];
    let program = table
        .slot_of(child)
        .map_or(u64::MAX, |slot| table.entries[slot].program as u64);
    let reserved = unsafe { vm::frames() }
        .reservation(child as u32)
        .map(|(total, _)| total as u64);
    unsafe {
        (*core::ptr::addr_of!(FRAME_BOOTSTRAP)).publish_allowed(
            p.pid,
            p.may_admit_frames,
            declared,
            program,
            reserved,
        )
    }
}
/// Init's exact wait consumed `child`, whose frames and reservation the
/// kernel reclaimed at its terminal disposition. Only a released
/// reservation can become a replacement grant.
#[cfg(feature = "frame-admission-v0")]
pub(crate) unsafe fn served_child_reaped(parent: u64, child: u64) {
    let released = unsafe { vm::frames() }.reservation(child as u32).is_none();
    unsafe { (*core::ptr::addr_of_mut!(FRAME_BOOTSTRAP)).reaped(parent, child, released) };
}
/// Whether user processes may run on an application processor. One answer
/// for both routes that create a LINUX child, which must refuse when it is so.
pub(crate) fn user_smp_enabled() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        crate::smp_user::enabled() || crate::smp_operator::enabled()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        crate::smp_user::enabled()
    }
}
/// Whether `current` may reserve frames for a child it constructs. Supported
/// frame admission is the only build with such an authority to hold; in every
/// other build, the private reservation core included, nobody does.
#[cfg(feature = "linux-l1")]
pub(crate) unsafe fn frame_reservation_authority(current: usize) -> bool {
    #[cfg(feature = "frame-admission-v0")]
    {
        unsafe { frame_admission_allowed(current) }
    }
    #[cfg(not(feature = "frame-admission-v0"))]
    {
        let _ = current;
        false
    }
}
#[cfg(feature = "frame-admission-v0")]
unsafe fn supported_admit_self(current: usize, total: u64, reserved1: u64, reserved2: u64) -> i64 {
    let allowed = unsafe { frame_admission_allowed(current) };
    let pid = unsafe { table() }.entries[current].pid;
    let result = absd_kernel::frame_admission::admit_self(
        unsafe { vm::frames() },
        pid as u32,
        allowed,
        total,
        reserved1,
        reserved2,
    );
    #[cfg(feature = "e24-init-census")]
    if result >= 0 {
        let frames = unsafe { vm::frames() };
        frames.census_begin(pid as u32);
        census_line(frames, Some("ADMIT"));
    }
    result
}

/// E24: names a reserved process's refusal at its own reservation, once, so
/// an exhausted headroom budget is intelligible rather than a bare fault.
#[cfg(feature = "e24-headroom")]
pub(crate) fn report_reservation_exhaustion(frames: &mut absd_kernel::memory::FrameAllocator) {
    let Some((pid, need, have)) = frames.take_reservation_exhaustion() else {
        return;
    };
    let total = frames.reservation(pid).map_or(0, |(total, _)| total);
    let mut line = CensusLine([0; 256], 0);
    let _ = core::fmt::Write::write_fmt(
        &mut line,
        format_args!(
            "FRAME RESERVATION EXHAUSTED pid={pid} need={need} have={have} total={total}\n"
        ),
    );
    serial::com1_write(
        core::str::from_utf8(&line.0[..line.1]).unwrap_or("FRAME RESERVATION EXHAUSTED\n"),
    );
}

/// E24 measurement only (`e24-init-census`): the watched reservation's
/// ownership. `tag` forces a line; otherwise one is written for each new peak.
#[cfg(feature = "e24-init-census")]
pub(crate) fn census_line(frames: &mut absd_kernel::memory::FrameAllocator, tag: Option<&str>) {
    let census = frames.census();
    if census.pid == 0 || (tag.is_none() && census.peak <= census.reported) {
        return;
    }
    let used = frames
        .reservation(census.pid)
        .map_or(0, |(_, used)| used as u64);
    let mut line = CensusLine([0; 256], 0);
    let _ = core::fmt::Write::write_fmt(
        &mut line,
        format_args!("E24 CENSUS {}", tag.unwrap_or("PEAK")),
    );
    for (name, value) in [
        (" pid=", u64::from(census.pid)),
        (" total=", u64::from(census.total)),
        (" admitted_used=", u64::from(census.admitted_used)),
        (" used=", used),
        (" peak=", u64::from(census.peak)),
        (" idle_own=", u64::from(census.total) - used),
        (" idle_all=", frames.idle_reserved_frames() as u64),
        (" free=", frames.free_frames() as u64),
        (" allocated=", frames.allocated_frames() as u64),
    ] {
        let _ = core::fmt::Write::write_fmt(&mut line, format_args!("{name}{value}"));
    }
    let _ = core::fmt::Write::write_str(&mut line, "\n");
    // The line is ASCII built above; it fits 256 bytes.
    serial::com1_write(core::str::from_utf8(&line.0[..line.1]).unwrap_or("E24 CENSUS INVALID\n"));
    frames.census_reported(census.peak);
}

#[cfg(any(feature = "e24-init-census", feature = "e24-headroom"))]
struct CensusLine([u8; 256], usize);

#[cfg(any(feature = "e24-init-census", feature = "e24-headroom"))]
impl core::fmt::Write for CensusLine {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.1 + s.len();
        if end > self.0.len() {
            return Err(core::fmt::Error);
        }
        self.0[self.1..end].copy_from_slice(s.as_bytes());
        self.1 = end;
        Ok(())
    }
}
#[cfg(feature = "frame-admission-v0")]
unsafe fn supported_spawn_reserved(
    current: usize,
    request: u64,
    reserved1: u64,
    reserved2: u64,
) -> i64 {
    let allowed = unsafe { frame_spawn_request_allowed(current) };
    let request =
        match absd_kernel::frame_admission::read_request(allowed, reserved1, reserved2, |raw| {
            let space = unsafe { table() }.entries[current].address_space;
            let copied = unsafe { copy_from_user(&space, request, raw) }.is_ok();
            if !copied {
                unsafe {
                    stats().pointer_refusals += 1;
                }
            }
            copied
        }) {
            Ok(request) => request,
            Err(code) => return code,
        };
    // After bootstrap, only the granted transport replacement passes.
    if !unsafe {
        frame_spawn_allowed(
            current,
            request.program_and_flags & SPAWN_PROGRAM_MASK,
            request.total_frames,
        )
    } {
        return ERROR_RIGHTS;
    }
    unsafe {
        syscall_spawn_many_copy_inner(
            current,
            request.program_and_flags,
            request.copies_address,
            request.copies_count,
            Some(request.total_frames as usize),
        )
    }
}

/// `spawn_many_copy(program, records, count)`: atomically creates a child
/// and copies an ordered array of narrowed handles into it. The parent keeps
/// every source. The child receives the ordered child-handle vector through
/// its multi-start ABI (`RSI` pointer, `RDX` count); one flagged record may
/// also replace its console (`RDI`). Duplicate sources are explicitly valid.
unsafe fn syscall_spawn_many_copy(current: usize, program: u64, records: u64, count: u64) -> i64 {
    unsafe { syscall_spawn_many_copy_inner(current, program, records, count, None) }
}
unsafe fn syscall_spawn_many_copy_inner(
    current: usize,
    program: u64,
    records: u64,
    count: u64,
    reservation: Option<usize>,
) -> i64 {
    // The creation right is the legacy-spawn decision; without it nothing
    // can be claimed (spawn_gate refused this already, as defence in depth).
    let Some(right) = (unsafe { fsd_legacy_creation(current) }) else {
        return ERROR_RIGHTS;
    };
    #[cfg(not(feature = "frame-admission-v0"))]
    let _ = reservation;

    let flags = program & !SPAWN_PROGRAM_MASK;
    // B2-F3: this call alone (and spawn_reserved_copy through it) takes
    // SPAWN_ACCOUNTED_ONLY; the binding parser stays strict for every other bit.
    let accounted_only = flags & absd_kernel::syscall::SPAWN_ACCOUNTED_ONLY != 0;
    let binding =
        match SpawnBinding::from_flags(flags & !absd_kernel::syscall::SPAWN_ACCOUNTED_ONLY) {
            Ok(binding) => binding,
            Err(code) => return code,
        };
    if flags & SPAWN_CONSOLE != 0 || count > MAX_SPAWN_HANDLES as u64 {
        return ERROR_INVALID;
    }
    let no_spawn = program & SPAWN_NO_SPAWN != 0;
    let program = program & SPAWN_PROGRAM_MASK;
    let count = count as usize;
    let table = unsafe { table() };
    if !table.entries[current].may_spawn {
        return unsafe { handle_error(HandleError::Rights) };
    }
    if !table.entries[current].handles.has_free_slot() {
        unsafe { count_handle_refusal(2) };
        return ERROR_TOO_MANY_HANDLES;
    }
    let mut transfers = [Transfer::EMPTY; MAX_SPAWN_HANDLES];
    let request = match unsafe { read_transfers(current, records, &mut transfers[..count]) } {
        Ok(request) => request,
        Err(code) => return code,
    };
    let count = request.handle_count;
    #[cfg(feature = "frame-admission-v0")]
    let parent = table.entries[current].pid;
    #[cfg(feature = "frame-admission-v0")]
    let result = match reservation {
        Some(total) => unsafe {
            crate::sched::spawn_many_copy_reserved(
                program as usize,
                right,
                &transfers[..count],
                total,
                RootGrants::Withheld,
                binding,
            )
        },
        None => unsafe {
            spawn_many_copy(
                program as usize,
                right,
                &transfers[..count],
                RootGrants::Withheld,
                binding,
            )
        },
    };
    #[cfg(not(feature = "frame-admission-v0"))]
    let result = unsafe {
        spawn_many_copy(
            program as usize,
            right,
            &transfers[..count],
            RootGrants::Withheld,
            binding,
        )
    };
    let child = match result {
        Ok(child) => child,
        Err(crate::sched::SpawnError::NoHandles) => {
            unsafe { count_handle_refusal(3) };
            return ERROR_TOO_MANY_HANDLES;
        }
        Err(error) => return error.code(),
    };
    #[cfg(feature = "frame-admission-v0")]
    if let Some(total) = reservation
        && !unsafe { frame_spawn_allowed(current, program, total as u64) }
    {
        unsafe { discard_unpublished(child) };
        return ERROR_RIGHTS;
    }
    // The child is still Created: all spawn-time choices are fixed before it runs.
    unsafe {
        let table = self::table();
        let index = table.slot_of(child).expect("constructed child missing");
        table.entries[index].set_execute_memory(request.execute_memory);
    }
    if accounted_only {
        let narrowed = unsafe { self::table() }.restrict_created_child(child);
        if !narrowed {
            unsafe { discard_unpublished(child) };
            return ERROR_INVALID;
        }
    }
    let result = unsafe { publish_child(current, child, no_spawn, SpawnAccounting::Legacy) };
    #[cfg(feature = "frame-admission-v0")]
    if result > 0
        && let Some(total) = reservation
    {
        // Records the served transport (consuming any replacement grant).
        unsafe {
            (*core::ptr::addr_of_mut!(FRAME_BOOTSTRAP)).constructed(
                parent,
                child,
                program,
                total as u64,
            )
        };
    }
    #[cfg(feature = "frame-admission-v0")]
    if result > 0 && program == absd_kernel::program::EXTERNAL_WORKLOAD {
        // Fixed served catalog policy: only the designated init can bind,
        // and the first successful worker construction owns this generation.
        if let Some(Transfer {
            object: Object::Pipe(id),
            ..
        }) = transfers[..count].iter().find(|t| t.as_console)
        {
            unsafe { (*core::ptr::addr_of_mut!(FRAME_BOOTSTRAP)).bind(parent, *id) };
        }
    }
    result
}

/// `spawn_image(request, flags, 0)`: `spawn_many_copy` for a static ELF64
/// image in the caller's own memory. The request record names the image
/// and the descriptor array; everything is validated (spawn right, flags,
/// pointers, image bound, descriptors) before a process slot is claimed,
/// the image is copied by the ordinary loader, and every later failure
/// rolls the child back completely. ELF refusals are `ERROR_NOT_EXECUTABLE`.
unsafe fn syscall_spawn_image(current: usize, request: u64, flags: u64, reserved: u64) -> i64 {
    unsafe { syscall_spawn_image_inner(current, request, flags, reserved, None, false) }
}

unsafe fn syscall_spawn_image_inner(
    current: usize,
    request: u64,
    flags: u64,
    reserved: u64,
    reservation: Option<usize>,
    qualification_abort: bool,
) -> i64 {
    // The creation right is the legacy-spawn decision; without it nothing
    // can be claimed (spawn_gate refused this already, as defence in depth).
    let Some(right) = (unsafe { fsd_legacy_creation(current) }) else {
        return ERROR_RIGHTS;
    };
    #[cfg(not(feature = "frame-reservation-experiment"))]
    let _ = reservation;
    let foreign_state = match absd_kernel::foreign::spawn_state(flags, user_smp_enabled()) {
        Ok(state) => state,
        Err(code) => return code,
    };
    let binding = match SpawnBinding::from_flags(flags & !absd_kernel::syscall::SPAWN_LINUX) {
        Ok(binding) => binding,
        Err(code) => return code,
    };
    if flags & SPAWN_CONSOLE != 0 || reserved != 0 && !cfg!(feature = "spawn-image-rollback-test") {
        return ERROR_INVALID;
    }
    // The qualification build accepts a bounded per-call frame allowance in
    // the otherwise reserved word. All validation below runs before the quota
    // is installed; the BKL keeps other allocations out until it is removed.
    #[cfg(feature = "spawn-image-rollback-test")]
    if reserved > 64 {
        return ERROR_INVALID;
    }
    let no_spawn = flags & SPAWN_NO_SPAWN != 0;
    let table = unsafe { table() };
    if !table.entries[current].may_spawn {
        return unsafe { handle_error(HandleError::Rights) };
    }
    if !table.entries[current].handles.has_free_slot() {
        unsafe { count_handle_refusal(4) };
        return ERROR_TOO_MANY_HANDLES;
    }
    let space = table.entries[current].address_space;
    let mut raw = [0u8; SPAWN_IMAGE_REQUEST_BYTES];
    if unsafe { copy_from_user(&space, request, &mut raw) }.is_err() {
        unsafe { stats().pointer_refusals += 1 };
        return ERROR_FAULT;
    }
    let mut words = [0u64; 4];
    for (index, word) in words.iter_mut().enumerate() {
        let mut encoded = [0u8; 8];
        encoded.copy_from_slice(&raw[index * 8..index * 8 + 8]);
        *word = u64::from_le_bytes(encoded);
    }
    let request = SpawnImageRequest::from_words(words);
    if request.image_bytes == 0
        || request.image_bytes > MAX_SPAWN_IMAGE_BYTES
        || request.handle_count > MAX_SPAWN_HANDLES as u64
    {
        return ERROR_INVALID;
    }
    let length = request.image_bytes as usize;
    if unsafe { check_user_range(&space, request.image, length, false) }.is_err() {
        unsafe { stats().pointer_refusals += 1 };
        return ERROR_FAULT;
    }
    let count = request.handle_count as usize;
    let mut transfers = [Transfer::EMPTY; MAX_SPAWN_HANDLES];
    let spawn_request =
        match unsafe { read_transfers(current, request.handles, &mut transfers[..count]) } {
            Ok(request) => request,
            Err(code) => return code,
        };
    let count = spawn_request.handle_count;
    let image = UserImage {
        space,
        address: request.image,
        length,
    };
    #[cfg(feature = "spawn-image-rollback-test")]
    if reserved != 0 {
        let frames = unsafe { vm::frames() };
        assert!(frames.quota().is_none());
        // The legacy failure-injection ceiling cannot withdraw other PIDs'
        // admitted backing. Refuse this test configuration before mutation.
        #[cfg(feature = "frame-reservation-experiment")]
        if frames.idle_reserved_frames() != 0 {
            return ERROR_INVALID;
        }
        frames.set_quota(Some(frames.allocated_frames() + reserved as usize));
    }
    #[cfg(feature = "frame-reservation-experiment")]
    let result = if let Some(total) = reservation {
        unsafe {
            crate::sched::spawn_image_reserved(
                &image,
                right,
                &transfers[..count],
                total,
                RootGrants::Withheld,
                binding,
            )
        }
    } else {
        unsafe {
            spawn_image(
                &image,
                right,
                &transfers[..count],
                RootGrants::Withheld,
                binding,
            )
        }
    };
    #[cfg(not(feature = "frame-reservation-experiment"))]
    let result = unsafe {
        spawn_image(
            &image,
            right,
            &transfers[..count],
            RootGrants::Withheld,
            binding,
        )
    };
    #[cfg(feature = "spawn-image-rollback-test")]
    if reserved != 0 {
        unsafe { vm::frames() }.set_quota(None);
    }
    let child = match result {
        Ok(child) => child,
        Err(crate::sched::SpawnError::NoHandles) => {
            unsafe { count_handle_refusal(5) };
            return ERROR_TOO_MANY_HANDLES;
        }
        Err(crate::sched::SpawnError::BadImage) => return ERROR_NOT_EXECUTABLE,
        Err(error) => return error.code(),
    };
    {
        let table = unsafe { self::table() };
        let index = table.slot_of(child).expect("constructed child missing");
        table.entries[index].foreign = *foreign_state;
        table.entries[index].set_execute_memory(spawn_request.execute_memory);
    }
    unsafe {
        publish_child_inner(
            current,
            child,
            no_spawn,
            SpawnAccounting::Legacy,
            qualification_abort,
        )
    }
}

/// Copies and validates `transfers.len()` `SpawnHandleCopy` records from
/// the caller: each names a non-process handle the caller holds with at
/// least the requested rights; at most one replaces the console, and it
/// must be a writable console or a write-only pipe end.
unsafe fn read_transfers(
    current: usize,
    records: u64,
    transfers: &mut [Transfer],
) -> Result<absd_kernel::handle::SpawnCopy, i64> {
    let table = unsafe { table() };
    let count = transfers.len();
    let mut bytes = [0u8; MAX_SPAWN_HANDLES * SPAWN_HANDLE_COPY_BYTES];
    let byte_count = count * SPAWN_HANDLE_COPY_BYTES;
    if count != 0
        && unsafe {
            check_user_range(
                &table.entries[current].address_space,
                records,
                byte_count,
                false,
            )
        }
        .is_err()
    {
        unsafe { stats().pointer_refusals += 1 };
        return Err(ERROR_FAULT);
    }
    if count != 0
        && unsafe {
            copy_from_user(
                &table.entries[current].address_space,
                records,
                &mut bytes[..byte_count],
            )
        }
        .is_err()
    {
        unsafe { stats().pointer_refusals += 1 };
        return Err(ERROR_FAULT);
    }

    let request = table.entries[current]
        .handles
        .spawn_copy_transfers(&bytes[..byte_count], transfers)
        .inspect_err(|code| {
            if *code == ERROR_BAD_HANDLE || *code == ERROR_RIGHTS {
                unsafe { count_handle_refusal(0) };
            }
        })?;
    let rights = if request.execute_memory {
        absd_kernel::syscall::RIGHT_EXECUTE_MEMORY
    } else {
        0
    };
    table.entries[current]
        .execute_memory_request(rights)
        .inspect_err(|code| {
            if *code == ERROR_RIGHTS {
                unsafe { count_handle_refusal(0) };
            }
        })?;
    Ok(request)
}

/// Installs the parent's wait-and-kill handle to a fully built child and
/// only then makes the child runnable; if the handle cannot be installed
/// the child is abandoned whole.
///
/// Every spawn entry point ends here and must say which FSD accounting rule
/// admits it; the rule is applied here, so a new entry point cannot skip it.
unsafe fn publish_child(
    current: usize,
    child: u64,
    no_spawn: bool,
    accounting: SpawnAccounting,
) -> i64 {
    unsafe { publish_child_inner(current, child, no_spawn, accounting, false) }
}

unsafe fn publish_child_inner(
    current: usize,
    child: u64,
    no_spawn: bool,
    accounting: SpawnAccounting,
    qualification_abort: bool,
) -> i64 {
    #[cfg(not(feature = "frame-admission-qualification"))]
    let _ = qualification_abort;
    let stopped = {
        let table = unsafe { self::table() };
        table.entries[current].stop != absd_kernel::process::StopState::Active
            || !table.can_publish(child)
    };
    if stopped {
        unsafe { discard_unpublished(child) };
        return ERROR_INVALID;
    }
    if let Err(code) = unsafe { accounting.admit(current) } {
        unsafe { discard_unpublished(child) };
        return code;
    }
    if no_spawn {
        let table = unsafe { self::table() };
        if let Some(index) = table.slot_of(child) {
            table.entries[index].may_spawn = false;
        }
    }
    let (rights, declared) = {
        let table = unsafe { self::table() };
        let index = table.slot_of(child).expect("constructed child missing");
        if absd_kernel::foreign::supervised(&table.entries[index]) {
            (
                absd_kernel::foreign::declared_parent_rights(&table.entries[index].foreign),
                true,
            )
        } else {
            (
                absd_kernel::foreign::parent_rights(table.entries[index].foreign.personality),
                false,
            )
        }
    };
    let inserted = if declared {
        unsafe { self::table() }.entries[current]
            .handles
            .insert(Object::Process(child), rights)
    } else {
        unsafe { self::table() }.entries[current]
            .handles
            .insert_legacy_foreign(Object::Process(child), rights)
    };
    match inserted {
        Ok(handle) => {
            // Private deterministic control: fully constructed child, copied
            // object references and parent handle exist, but no activation.
            #[cfg(feature = "frame-admission-qualification")]
            if qualification_abort {
                unsafe { discard_unpublished_child(current, child, handle) };
                return absd_kernel::syscall::ERROR_AGAIN;
            }
            // A controlled qualification gap may yield serialization here.
            // The Created child remains invisible until the exact commit.
            #[cfg(feature = "test-init")]
            unsafe {
                prepublication_fixture_gap(current, child, handle)
            };
            crate::smp_user::created_gap();
            // Either qualification gap can change accounting policy or close
            // a construction's account. Admission must hold in this BKL turn.
            if let Err(code) = unsafe { accounting.admit(current) } {
                unsafe { discard_unpublished_child(current, child, handle) };
                return code;
            }
            #[cfg(feature = "frame-admission-v0")]
            if !unsafe {
                frame_publish_allowed(current, child, accounting.owns_declared_reservation())
            } {
                unsafe { discard_unpublished_child(current, child, handle) };
                return ERROR_RIGHTS;
            }
            if unsafe { self::table() }.entries[current].stop
                != absd_kernel::process::StopState::Active
                || !unsafe { self::table() }.can_publish(child)
            {
                unsafe { discard_unpublished_child(current, child, handle) };
                return ERROR_INVALID;
            }
            unsafe { activate_spawn(child) };
            #[cfg(feature = "test-init")]
            if crate::sched::boot_mode() == crate::sched::BootMode::SmpLifecycle {
                crate::smp_fixture::after_publication(current, child);
            }
            handle as i64
        }
        Err(error) => {
            unsafe { discard_unpublished(child) };
            unsafe { handle_error(error) }
        }
    }
}

/// Shared by real stopped-parent refusal and the private abort control.
unsafe fn discard_unpublished_child(current: usize, child: u64, handle: u64) {
    let closed = unsafe { self::table() }.entries[current]
        .handles
        .close(handle)
        .expect("new child handle vanished before publication");
    unsafe { release_object(closed.object, closed.rights) };
    unsafe { discard_unpublished(child) };
}

/// No scheduling gap is admitted on the ordinary path. The kernel-only AP
/// fixture replaces this hook with a bounded, exact stop/publication race.
#[cfg(feature = "test-init")]
unsafe fn prepublication_fixture_gap(current: usize, child: u64, handle: u64) {
    if crate::sched::boot_mode() == crate::sched::BootMode::SmpCreatedStop {
        crate::smp_fixture::prepublication_gap(current, child, handle);
    }
}

/// `info(handle, record)`: metadata about the caller (`handle` zero) or a
/// child named by a process handle: PID, parent, program index, and whether
/// it is live or terminal. The record is validated before anything is
/// written.
unsafe fn syscall_info(current: usize, handle: u64, record: u64) -> i64 {
    let table = unsafe { table() };
    let index = if handle == 0 {
        current
    } else {
        let pid = match table.entries[current].handles.process(handle, RIGHT_WAIT) {
            Ok(pid) => pid,
            Err(error) => return unsafe { handle_error(error) },
        };
        match table.slot_of(pid) {
            Some(index) => index,
            None => return unsafe { handle_error(HandleError::Invalid) },
        }
    };
    let subject = &table.entries[index];
    let info = ProcessInfo {
        pid: subject.pid,
        parent: subject.parent,
        program: subject.program as u64,
        state: if subject.is_terminal() {
            INFO_STATE_TERMINAL
        } else if subject.state == ProcessState::Waiting {
            INFO_STATE_WAITING
        } else {
            INFO_STATE_LIVE
        },
    };
    let space = table.entries[current].address_space;
    if unsafe { check_user_range(&space, record, INFO_BYTES, true) }.is_err()
        || unsafe { copy_to_user(&space, record, &info.to_bytes()) }.is_err()
    {
        unsafe {
            stats().pointer_refusals += 1;
        }
        return ERROR_FAULT;
    }
    0
}

/// `transfer(handle, record, direction)`: `read` (direction 0) or `write`
/// (1) whose address, length, and timeout in ticks come from a 24-byte user
/// record, so a pipe or console transfer can be bounded; `-110` when the
/// timeout passes first. Zero timeout means none.
unsafe fn syscall_transfer(
    current: usize,
    handle: u64,
    record: u64,
    direction: u64,
    console_deadline: Option<u64>,
) -> WaitOutcome {
    if direction == absd_kernel::syscall::TRANSFER_POLL_QUERY {
        return WaitOutcome::Done(if handle == 0 && record == 0 {
            absd_kernel::syscall::TRANSFER_POLL_V1
        } else {
            ERROR_INVALID
        });
    }
    let space = unsafe { table() }.entries[current].address_space;
    let mut bytes = [0u8; TRANSFER_BYTES];
    if unsafe { copy_from_user(&space, record, &mut bytes) }.is_err() {
        unsafe {
            stats().pointer_refusals += 1;
        }
        return WaitOutcome::Done(ERROR_FAULT);
    }
    let word = |index: usize| {
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&bytes[index * 8..index * 8 + 8]);
        u64::from_le_bytes(raw)
    };
    let (address, length, timeout) = (word(0), word(1), word(2));
    match direction {
        TRANSFER_READ => unsafe { syscall_read(current, handle, address, length, timeout) },
        TRANSFER_WRITE => unsafe {
            syscall_write(current, handle, address, length, timeout, console_deadline)
        },
        absd_kernel::syscall::TRANSFER_READ_POLL | absd_kernel::syscall::TRANSFER_WRITE_POLL => {
            if timeout != 0 {
                return WaitOutcome::Done(ERROR_INVALID);
            }
            unsafe {
                pipe_poll(
                    current,
                    handle,
                    address,
                    length,
                    direction == absd_kernel::syscall::TRANSFER_WRITE_POLL,
                )
            }
        }
        _ => WaitOutcome::Done(ERROR_INVALID),
    }
}

/// `kill(handle)`: ends a child now, wherever it is blocked, and releases
/// everything it owned; its outcome becomes `Killed` for a later `wait`.
/// A child that has already ended is left as it is and the call succeeds.
unsafe fn syscall_kill(current: usize, handle: u64, mode: u64, reserved: u64) -> WaitOutcome {
    use absd_kernel::syscall::{KILL_END_INTENT_V1, KillMode};
    let mode = match KillMode::decode(mode, reserved) {
        Ok(mode) => mode,
        Err(code) => return WaitOutcome::Done(code),
    };
    if mode == KillMode::Query {
        return WaitOutcome::Done(if handle == 0 {
            KILL_END_INTENT_V1
        } else {
            ERROR_INVALID
        });
    }
    let (caller, pid, index) = {
        let table = unsafe { table() };
        let caller = table.entries[current].pid;
        let pid = match table.entries[current].handles.process(handle, RIGHT_KILL) {
            Ok(pid) => pid,
            Err(error) => return WaitOutcome::Done(unsafe { handle_error(error) }),
        };
        let Some(index) = table.slot_of(pid) else {
            return WaitOutcome::Done(unsafe { handle_error(HandleError::Invalid) });
        };
        if !table.has_child(caller, pid) {
            unsafe {
                stats().wait_refusals += 1;
            }
            return WaitOutcome::Done(ERROR_NO_CHILD);
        }
        if mode == KillMode::EndIntent && !table.has_bound_end_scope(pid) {
            return WaitOutcome::Done(ERROR_INVALID);
        }
        if table.entries[index].is_terminal() {
            return WaitOutcome::Done(0);
        }
        #[cfg(all(feature = "console-retry-fixture", target_arch = "x86_64"))]
        crate::console_retry_fixture::killing(pid, index, &table.entries[index]);
        (caller, pid, index)
    };
    if mode == KillMode::EndIntent {
        // Only latch/fence and signal; do not drain or wait before the caller
        // can submit intents for its remaining children.
        return WaitOutcome::Done(
            if unsafe {
                crate::sched::begin_bound_end(index, absd_kernel::syscall::Outcome::Killed)
            } {
                0
            } else {
                ERROR_INVALID
            },
        );
    }
    if unsafe { crate::sched::begin_bound_end(index, absd_kernel::syscall::Outcome::Killed) } {
        unsafe { crate::sched::progress_bound_ends() };
        let table = unsafe { table() };
        let index = table
            .slot_of(pid)
            .expect("bound kill lost its unreaped child");
        if table.entries[index].is_terminal() {
            return WaitOutcome::Done(0);
        }
        let until = table.entries[index]
            .pending_end
            .expect("bound kill lost continuation")
            .deadline;
        let waiter = &mut table.entries[current];
        waiter.state = ProcessState::Waiting;
        waiter.wait_kind = WaitKind::StopFence;
        waiter.wait_target = pid;
        waiter.wake_at = Some(until);
        return WaitOutcome::Blocked;
    }
    let (owner, first_request) = {
        let table = unsafe { table() };
        let child = &mut table.entries[index];
        // A refused closed-fixture request must not fence a live role.
        #[cfg(any(feature = "smp-scheduler-test", feature = "arm64-smp-qualification"))]
        if child.cpu_owner.is_none() && crate::smp_nway::requires_running_stop(current, index) {
            return WaitOutcome::Done(absd_kernel::syscall::ERROR_AGAIN);
        }
        let owner = child.cpu_owner;
        if owner.is_some() {
            crate::modern_smp::before_stop(child);
        }
        let first_request =
            owner.is_some() && child.stop == absd_kernel::process::StopState::Active;
        if first_request {
            child.stop = absd_kernel::process::StopState::Requested;
        }
        (owner, first_request)
    };
    // No ProcessTable borrow may span pending endpoint release/wakeup.
    unsafe { fence_fsd_process(index) };
    if let Some(owner) = owner {
        let table = unsafe { table() };
        let waiter = &mut table.entries[current];
        waiter.state = ProcessState::Waiting;
        waiter.wait_kind = WaitKind::StopFence;
        waiter.wait_target = pid;
        waiter.wake_at = deadline(STOP_OBSERVE_TICKS);
        if first_request {
            #[cfg(feature = "test-init")]
            if crate::sched::boot_mode() == crate::sched::BootMode::SmpLifecycle {
                crate::smp_fixture::record_remote_request(crate::ap::StopToken {
                    slot: index,
                    pid,
                    claim: owner,
                });
            }
            crate::kernel_lock::signal_remote_stop(index, pid, owner);
        }
        return WaitOutcome::Blocked;
    }
    // The caller is the running process, so the child is runnable or
    // blocked: its stack and page tables are not in use.
    let child = &mut unsafe { table() }.entries[index];
    child.clear_wait();
    child.state = ProcessState::Killed;
    unsafe {
        stats().kills += 1;
    }
    let victim = child.identity();
    let killer = unsafe { table() }.identity_of(caller);
    absd_kernel::kernel_record::write_unbound_kill(victim, killer, serial::write);
    unsafe { terminate(index) };
    WaitOutcome::Done(0)
}

/// Ends a parked version 3 child on its supervisor's verdict, as the child's
/// own exit with `status`: the same latch, records and reclamation as
/// `exit_current`, for a process that is not running. The caller has
/// validated the reply against the child's pending request.
#[cfg(target_arch = "x86_64")]
pub(super) unsafe fn end_foreign_exit(index: usize, status: i32) {
    unsafe {
        {
            let process = &table().entries[index];
            assert!(process.cpu_owner.is_none(), "parked child owns a CPU");
            serial::presenter_ended(process.pid, process.parent, process.program);
        }
        let bound =
            crate::sched::begin_bound_end(index, absd_kernel::syscall::Outcome::Exited(status));
        if !bound {
            let child = &mut table().entries[index];
            child.foreign.pending_v3 = None;
            child.clear_wait();
        }
        apply_process_exit(index, status);
        terminate(index);
    }
}

#[cfg(feature = "linux-l1")]
pub(crate) unsafe fn reconcile_foreign_losses() {
    // Each end takes its child out of the parked set, so this stops.
    for _ in 0..MAX_PROCESSES {
        let Some((index, doom)) = absd_kernel::foreign::doomed_foreign(unsafe { table() }) else {
            break;
        };
        unsafe { end_foreign_doomed(index, doom) };
    }
}

/// Ends a parked version 2 or 3 child the kernel cannot serve (`Doom`), as
/// a kill attributed to its parent, after a record naming the real cause.
#[cfg(feature = "linux-l1")]
pub(crate) unsafe fn end_foreign_doomed(index: usize, doom: absd_kernel::foreign::Doom) {
    unsafe {
        let (victim, parent) = {
            let process = &table().entries[index];
            assert!(process.cpu_owner.is_none(), "doomed child owns a CPU");
            (process.identity(), process.parent)
        };
        serial::write(absd_kernel::kernel_record::foreign_end(victim, doom.word()).as_str());
        if crate::sched::begin_bound_end(index, absd_kernel::syscall::Outcome::Killed) {
            // The caller's `progress_bound_ends` drains it.
            return;
        }
        let child = &mut table().entries[index];
        child.foreign.pending_v2 = None;
        child.foreign.pending_v3 = None;
        child.clear_wait();
        child.state = ProcessState::Killed;
        stats().kills += 1;
        let killer = table().identity_of(parent);
        absd_kernel::kernel_record::write_unbound_kill(victim, killer, serial::write);
        terminate(index);
    }
}

pub(crate) unsafe fn fsd_legacy_spawn_allowed(current: usize) -> bool {
    unsafe { fsd_escrow::legacy_spawn_allowed(current) }
}
pub(crate) unsafe fn fsd_construction_live(
    target: absd_kernel::fsd_escrow::TargetIdentity,
) -> Result<(), i64> {
    unsafe { fsd_escrow::construction_live(target) }
}
/// The legacy [`CreationRight`] for `current`, or `None` (ERROR_RIGHTS).
pub(crate) unsafe fn fsd_legacy_creation(
    current: usize,
) -> Option<absd_kernel::process::CreationRight> {
    unsafe { fsd_escrow::legacy_creation(current) }
}
pub(crate) unsafe fn fsd_construction_preflight(
    current: usize,
    flags: u64,
) -> Result<absd_kernel::process::CreationRight, i64> {
    unsafe { fsd_escrow::construction_preflight(current, flags) }
}
pub(crate) unsafe fn fsd_construction_created(
    current: usize,
    pid: u64,
    flags: u64,
    token: u64,
) -> Result<Option<absd_kernel::fsd_escrow::ConstructionReservation>, i64> {
    unsafe { fsd_escrow::construction_created(current, pid, flags, token) }
}
pub(crate) unsafe fn fsd_construction_discard(target: absd_kernel::fsd_escrow::TargetIdentity) {
    unsafe { fsd_escrow::construction_discard(target) };
}

/// No ProcessTable borrow may span escrow endpoint release/wakeup callbacks.
pub(crate) unsafe fn fence_fsd_process(current: usize) {
    unsafe { fsd_escrow::process_ending(current) };
}

pub(crate) unsafe fn retire_fsd_accounts() -> usize {
    unsafe { fsd_escrow::retire_accounts() }
}

pub(crate) unsafe fn fsd_escrow_empty() -> bool {
    unsafe {
        fsd_escrow::retire_accounts();
        !fsd_escrow::state().has_live_state()
    }
}

/// `close(handle)`: releases a handle; the value is never valid again.
/// Closing a process handle does not affect the child, which `wait(0)` can
/// still reap. Closing the last handle to a cell frees the cell.
unsafe fn syscall_close(current: usize, handle: u64) -> i64 {
    let closed = {
        let table = unsafe { table() };
        table.entries[current].handles.close(handle)
    };
    match closed {
        Ok(closed) => {
            let table = unsafe { table() };
            let process = &table.entries[current];
            let (object_kind, generation) = authority_trace::object_identity(closed.object);
            authority_trace::revocation(
                authority_trace::make_revocation(
                    process.pid,
                    process.parent,
                    handle,
                    object_kind,
                    generation,
                ),
                process.incarnation,
                closed,
                boot_identity().unwrap_or([0; 16]),
                now(),
            );
            unsafe { release_object(closed.object, closed.rights) };
            unsafe { retire_fsd_accounts() };
            0
        }
        Err(error) => unsafe { handle_error(error) },
    }
}

#[allow(clippy::too_many_arguments)]
fn trace_check(
    current: usize,
    handle: u64,
    object: Object,
    operation: u8,
    required: u32,
    effective: u32,
    decision: u8,
    reason: u8,
    outcome: u8,
) {
    let table = unsafe { table() };
    let process = &table.entries[current];
    let (object_kind, generation) = authority_trace::object_identity(object);
    authority_trace::authority_check(
        authority_trace::make_authority_check(
            process.pid,
            process.parent,
            operation,
            object_kind,
            generation,
            handle,
            required,
            effective,
            decision,
            reason,
            outcome,
        ),
        authority_trace::Incarnations {
            subject: process.incarnation,
            related: 0,
        },
        boot_identity().unwrap_or([0; 16]),
        now(),
    );
}

fn trace_outcome(outcome: &WaitOutcome) -> u8 {
    match outcome {
        WaitOutcome::Done(code) if *code >= 0 => authority_trace::OUTCOME_DONE,
        WaitOutcome::Done(_) => authority_trace::OUTCOME_ERROR,
        WaitOutcome::Blocked | WaitOutcome::Retry => authority_trace::OUTCOME_BLOCKED,
    }
}

/// `duplicate(handle, rights)`: a second handle to the same object holding
/// only `rights`, which may not exceed the original's. Rights can only
/// narrow along a chain of duplicates.
unsafe fn syscall_duplicate(current: usize, handle: u64, rights: u64) -> i64 {
    let rights = match absd_kernel::handle::rights_from_wire(rights) {
        Ok(rights) => rights,
        Err(error) => return unsafe { handle_error(error) },
    };
    let table = unsafe { table() };
    if table.entries[current]
        .handles
        .lookup(handle)
        .is_ok_and(|h| {
            matches!(
                h.object,
                Object::KeyboardControl(_) | Object::KeyboardRead(_)
            )
        })
    {
        let process = &mut table.entries[current];
        return match table.keyboard.as_mut() {
            Some(a) => a
                .duplicate(process.pid, &mut process.handles, handle, rights)
                .map_or_else(|e| e, |h| h as i64),
            None => ERROR_BAD_HANDLE,
        };
    }
    let source = table.entries[current].handles.lookup(handle);
    match table.entries[current].handles.duplicate(handle, rights) {
        Ok((issued, object)) => {
            if let Ok(source) = source {
                let (object_kind, generation) = authority_trace::object_identity(object);
                let process = &table.entries[current];
                let retained = authority_trace::attenuation(
                    authority_trace::make_attenuation(
                        process.pid,
                        process.parent,
                        handle,
                        issued,
                        object_kind,
                        generation,
                        source.rights,
                        rights,
                    ),
                    authority_trace::Incarnations {
                        subject: process.incarnation,
                        related: process.incarnation,
                    },
                    boot_identity().unwrap_or([0; 16]),
                    now(),
                );
                if retained {
                    table.entries[current].handles.mark_traced(issued);
                }
            }
            unsafe { retain_object(object, rights) };
            issued as i64
        }
        Err(error) => unsafe { handle_error(error) },
    }
}

/// Takes the reference a new handle with `rights` holds on a kernel object.
pub(crate) unsafe fn retain_object(object: Object, rights: u32) {
    match object {
        Object::FsdEscrowIssuer(_) => panic!("FSD issuer authority cannot be retained or copied"),
        Object::KeyboardControl(_) | Object::KeyboardRead(_) => {
            panic!("keyboard references require checked process-local enrollment or duplication");
        }
        #[cfg(feature = "native-pcm-experiment")]
        Object::Playback => unsafe { pcm::retain(rights) },
        Object::Cell(id) => {
            if let Err(error) = unsafe { cells() }.retain(id) {
                panic!("cell retain failed: {error:?}");
            }
        }
        Object::Pipe(id) => {
            let reads = rights & RIGHT_READ != 0;
            let writes = rights & RIGHT_WRITE != 0;
            if let Err(error) = unsafe { pipes() }.retain(id, reads, writes) {
                panic!("pipe retain failed: {error:?}");
            }
        }
        #[cfg(any(target_arch = "x86_64", feature = "mwm-experiment"))]
        Object::Display(generation) => unsafe {
            display::state().retain_writer(generation, rights)
        },
        #[cfg(any(target_arch = "x86_64", feature = "mwm-experiment"))]
        Object::DisplayPermit => {}
        #[cfg(any(target_arch = "x86_64", feature = "mwm-experiment"))]
        Object::DisplayController(_) => panic!("display controller cannot be copied"),
        #[cfg(feature = "udev-experiment")]
        Object::Udev(generation) => udev::retain(generation),
        #[cfg(feature = "memory-object-experiment")]
        Object::Memory(id) => memory_object::retain(id),
        Object::None
        | Object::Console
        | Object::Process(_)
        | Object::Block(_)
        | Object::Nic
        | Object::Machine
        | Object::Diagnostics
        | Object::Clock => {}
    }
}

/// Drops the reference a handle with `rights` held on a kernel object.
/// Losing the last reader or writer of a pipe wakes the other side.
pub(crate) unsafe fn release_object(object: Object, rights: u32) {
    match object {
        Object::FsdEscrowIssuer(identity) => unsafe { fsd_escrow::close(identity) },
        Object::KeyboardControl(_) | Object::KeyboardRead(_) => {
            {
                let table = unsafe { table() };
                if let Some(a) = &mut table.keyboard {
                    a.release(object, rights);
                }
            }
            unsafe {
                wake_readable_waiters();
            }
        }
        #[cfg(feature = "native-pcm-experiment")]
        Object::Playback => unsafe { pcm::release(rights) },
        Object::Cell(id) => {
            if cfg!(absd_mutant_cell_skip_release) {
                return;
            }
            if let Err(error) = unsafe { cells() }.release(id) {
                panic!("cell release failed: {error:?}");
            }
        }
        Object::Pipe(id) => {
            let reads = rights & RIGHT_READ != 0;
            let writes = rights & RIGHT_WRITE != 0;
            match unsafe { pipes() }.release(id, reads, writes) {
                Ok(Some(status)) => unsafe { wake_pipe_waiters(id, status) },
                Ok(None) => {}
                Err(error) => panic!("pipe release failed: {error:?}"),
            }
        }
        #[cfg(any(target_arch = "x86_64", feature = "mwm-experiment"))]
        Object::Display(generation) => unsafe {
            if display::state().release_writer(generation, rights) {
                crate::framebuffer::clear_display();
            }
        },
        #[cfg(any(target_arch = "x86_64", feature = "mwm-experiment"))]
        Object::DisplayPermit => {}
        #[cfg(any(target_arch = "x86_64", feature = "mwm-experiment"))]
        Object::DisplayController(generation) => unsafe { display::retire(generation, false) },
        // A released maintenance-target handle may be the last one.
        Object::Block(id) => block::released(id),
        #[cfg(feature = "udev-experiment")]
        Object::Udev(generation) => udev::release(generation),
        Object::Process(pid) if rights & RIGHT_FOREIGN != 0 => {
            let _ = pid;
            #[cfg(feature = "linux-l1")]
            unsafe {
                reconcile_foreign_losses()
            };
        }
        #[cfg(feature = "memory-object-experiment")]
        Object::Memory(id) => unsafe { memory_object::release(id) },
        Object::None
        | Object::Console
        | Object::Process(_)
        | Object::Nic
        | Object::Machine
        | Object::Diagnostics
        | Object::Clock => {}
    }
}

/// `pipe_create()`: an empty pipe, returned as a handle with read and write
/// rights. Split the ends with `duplicate` and close the original.
unsafe fn syscall_pipe_create(current: usize) -> i64 {
    let table = unsafe { table() };
    if !table.entries[current].handles.has_free_slot() {
        unsafe {
            count_handle_refusal(6);
        }
        return ERROR_TOO_MANY_HANDLES;
    }
    let rights = RIGHT_READ | RIGHT_WRITE;
    let id = match unsafe { pipes() }.create(rights) {
        Ok(id) => id,
        Err(_) => {
            unsafe {
                stats().pipe_refusals += 1;
            }
            return ERROR_NO_MEMORY;
        }
    };
    match table.entries[current]
        .handles
        .insert(Object::Pipe(id), rights)
    {
        Ok(handle) => handle as i64,
        Err(error) => {
            unsafe { release_object(Object::Pipe(id), rights) };
            unsafe { handle_error(error) }
        }
    }
}

/// `pipe_info(handle, record)`: the pipe's fill level and how many handles
/// can read and write it. Needs no right beyond holding a handle to the
/// pipe; never blocks and moves no byte.
unsafe fn syscall_pipe_info(current: usize, handle: u64, record: u64) -> i64 {
    let table = unsafe { table() };
    let found = match table.entries[current].handles.lookup(handle) {
        Ok(found) => found,
        Err(error) => return unsafe { handle_error(error) },
    };
    let Object::Pipe(id) = found.object else {
        return ERROR_BAD_HANDLE;
    };
    let Ok(status) = (unsafe { pipes() }).status(id) else {
        return ERROR_BAD_HANDLE;
    };
    let info = PipeInfo {
        available: status.available as u64,
        space: status.space as u64,
        readers: u64::from(status.readers),
        writers: u64::from(status.writers),
    };
    let space = &table.entries[current].address_space;
    if unsafe { check_user_range(space, record, PIPE_INFO_BYTES, true) }.is_err()
        || unsafe { copy_to_user(space, record, &info.to_bytes()) }.is_err()
    {
        unsafe {
            stats().pointer_refusals += 1;
        }
        return ERROR_FAULT;
    }
    0
}

/// Tries a pipe transfer against `space`. `Ok(Some(n))` moved `n` bytes,
/// `Ok(None)` means the pipe cannot proceed yet, and `Err` is final.
unsafe fn try_pipe_transfer(
    current: usize,
    space: &absd_kernel::process::AddressSpace,
    id: PipeId,
    address: u64,
    length: usize,
    write: bool,
) -> Result<Option<usize>, i64> {
    #[cfg(not(feature = "frame-admission-v0"))]
    let _ = current;
    let pipes = unsafe { pipes() };
    let scope = crate::smp_leaf_measure::Scope::begin(crate::smp_leaf_measure::STATUS);
    let status = pipes.status(id);
    scope.finish(0);
    let status = status.map_err(|_| ERROR_BAD_HANDLE)?;
    let mut bytes = [0u8; MAX_TRANSFER as usize];
    if write {
        if status.readers == 0 {
            return Err(ERROR_PIPE);
        }
        let count = length.min(status.space);
        if count == 0 {
            return Ok(None);
        }
        let scope = crate::smp_leaf_measure::Scope::begin(crate::smp_leaf_measure::FROM_USER);
        let copied = unsafe { copy_from_user(space, address, &mut bytes[..count]) };
        scope.finish(if copied.is_ok() { count } else { 0 });
        if copied.is_err() {
            return Err(ERROR_FAULT);
        }
        let scope = crate::smp_leaf_measure::Scope::begin(crate::smp_leaf_measure::WRITE);
        let written = pipes.write(id, &bytes[..count]);
        scope.finish(written.as_ref().copied().unwrap_or(0));
        let written = written.map_err(|_| ERROR_BAD_HANDLE)?;
        unsafe {
            stats().pipe_writes += 1;
        }
        Ok(Some(written))
    } else {
        let count = length.min(status.available);
        if count == 0 {
            // Nothing to read: end of file once no writer remains.
            return if status.writers == 0 {
                Ok(Some(0))
            } else {
                Ok(None)
            };
        }
        let scope = crate::smp_leaf_measure::Scope::begin(crate::smp_leaf_measure::READ);
        let read = pipes.read(id, &mut bytes[..count]);
        scope.finish(read.as_ref().copied().unwrap_or(0));
        let read = read.map_err(|_| ERROR_BAD_HANDLE)?;
        let scope = crate::smp_leaf_measure::Scope::begin(crate::smp_leaf_measure::TO_USER);
        let copied = unsafe { copy_to_user(space, address, &bytes[..read]) };
        scope.finish(if copied.is_ok() { read } else { 0 });
        if copied.is_err() {
            // The bytes are consumed; a bad buffer loses them, as the
            // caller was told to validate its own memory.
            return Err(ERROR_FAULT);
        }
        unsafe {
            #[cfg(feature = "frame-admission-v0")]
            {
                let process = &mut table().entries[current];
                if (*core::ptr::addr_of_mut!(FRAME_BOOTSTRAP)).delivered(
                    process.pid,
                    id,
                    &bytes[..read],
                ) {
                    process.may_admit_frames = false;
                }
            }
            stats().pipe_reads += 1;
        }
        Ok(Some(read))
    }
}

/// Atomic pipe-only attempt. Refuses before changing any wait state.
unsafe fn pipe_poll(
    current: usize,
    handle: u64,
    address: u64,
    length: u64,
    write: bool,
) -> WaitOutcome {
    let found = match unsafe { table() }.entries[current].handles.lookup(handle) {
        Ok(found) => found,
        Err(error) => return WaitOutcome::Done(unsafe { handle_error(error) }),
    };
    if let Err(error) = found.require(if write { RIGHT_WRITE } else { RIGHT_READ }) {
        return WaitOutcome::Done(unsafe { handle_error(error) });
    }
    let Object::Pipe(id) = found.object else {
        return WaitOutcome::Done(ERROR_BAD_HANDLE);
    };
    let outcome = unsafe { pipe_operation(current, id, address, length, write, 0, true) };
    if let WaitOutcome::Done(count) = outcome
        && count > 0
        && let Ok(status) = unsafe { pipes() }.status(id)
    {
        unsafe { wake_pipe_waiters(id, status) };
    }
    outcome
}

/// Shared entry for `read` and `write` on a pipe: validate the buffer, try
/// once, and otherwise block with the transfer recorded for retry.
unsafe fn pipe_operation(
    current: usize,
    id: PipeId,
    address: u64,
    length: u64,
    write: bool,
    timeout: u64,
    poll: bool,
) -> WaitOutcome {
    let Ok(length) = usize::try_from(length) else {
        return WaitOutcome::Done(ERROR_INVALID);
    };
    if length == 0 || length > MAX_TRANSFER as usize {
        return WaitOutcome::Done(ERROR_INVALID);
    }
    let table = unsafe { table() };
    let space = table.entries[current].address_space;
    if unsafe { check_user_range(&space, address, length, !write) }.is_err() {
        unsafe {
            stats().pointer_refusals += 1;
        }
        return WaitOutcome::Done(ERROR_FAULT);
    }
    match unsafe { try_pipe_transfer(current, &space, id, address, length, write) } {
        Ok(Some(count)) => WaitOutcome::Done(count as i64),
        Err(error) => WaitOutcome::Done(error),
        Ok(None) if poll => WaitOutcome::Done(absd_kernel::syscall::ERROR_AGAIN),
        Ok(None) => {
            let waiter = &mut table.entries[current];
            waiter.state = ProcessState::Waiting;
            waiter.wait_kind = WaitKind::Pipe;
            waiter.wake_at = deadline(timeout);
            waiter.wait_pipe = Some(id);
            waiter.wait_transfer = Some(TransferWait {
                address,
                length,
                write,
            });
            unsafe {
                stats().pipe_waits += 1;
            }
            WaitOutcome::Blocked
        }
    }
}

/// Retries every transfer blocked on `id` that can now proceed, completing
/// it against the waiter's own memory and making the waiter runnable.
pub(crate) unsafe fn wake_pipe_waiters(id: PipeId, _status: PipeStatus) {
    let scope = crate::smp_leaf_measure::Scope::begin(crate::smp_leaf_measure::WAKE);
    let table = unsafe { table() };
    for index in 0..MAX_PROCESSES {
        let entry = &table.entries[index];
        if !entry.can_wake() {
            continue;
        }
        if entry.wait_pipe != Some(id) {
            continue;
        }
        let Some(wait) = entry.wait_transfer else {
            continue;
        };
        let space = entry.address_space;
        let result = match unsafe {
            try_pipe_transfer(index, &space, id, wait.address, wait.length, wait.write)
        } {
            Ok(Some(count)) => count as i64,
            Err(error) => error,
            Ok(None) => continue,
        };
        let entry = &mut table.entries[index];
        entry.clear_wait();
        entry.task.context.set_result((result as u64) as i64);
        crate::sched::make_runnable(entry);
        unsafe {
            stats().pipe_wakeups += 1;
        }
    }
    scope.finish(0);
    unsafe {
        wake_readable_waiters();
    }
}

/// `read(handle, buffer, length)`: from the console (serial input) or a
/// pipe, decided by the handle's object; requires the read right. Returns
/// the bytes moved (at most 1,024). A pipe read blocks while the pipe is empty
/// and a writer remains and returns 0 once it is empty with no writer left;
/// a console read blocks until at least one byte has arrived.
unsafe fn syscall_read(
    current: usize,
    handle: u64,
    address: u64,
    length: u64,
    timeout: u64,
) -> WaitOutcome {
    let (pid, lookup) = {
        let table = unsafe { table() };
        (
            table.entries[current].pid,
            table.entries[current].handles.lookup(handle),
        )
    };
    let found = match lookup {
        Ok(found) => found,
        Err(error) => {
            trace_check(
                current,
                handle,
                Object::None,
                authority_trace::OP_PIPE_READ,
                RIGHT_READ,
                0,
                authority_trace::DECISION_INVALID,
                authority_trace::REASON_BAD_HANDLE,
                authority_trace::OUTCOME_ERROR,
            );
            return WaitOutcome::Done(unsafe { handle_error(error) });
        }
    };
    if let Err(error) = found.require(RIGHT_READ) {
        trace_check(
            current,
            handle,
            found.object,
            authority_trace::OP_PIPE_READ,
            RIGHT_READ,
            found.rights,
            authority_trace::DECISION_DENIED,
            authority_trace::REASON_RIGHTS,
            authority_trace::OUTCOME_ERROR,
        );
        return WaitOutcome::Done(unsafe { handle_error(error) });
    }
    let id = match found.object {
        Object::Pipe(id) => id,
        Object::Console => return unsafe { console_read(current, address, length, timeout) },
        Object::KeyboardRead(_) => {
            if let Err(error) = absd_kernel::keyboard_control::read_shape(length, timeout) {
                return WaitOutcome::Done(error);
            }
            return WaitOutcome::Done(keyboard::read(pid, handle, address, length));
        }
        _ => return WaitOutcome::Done(unsafe { handle_error(HandleError::Invalid) }),
    };
    let outcome = unsafe { pipe_operation(current, id, address, length, false, timeout, false) };
    trace_check(
        current,
        handle,
        Object::Pipe(id),
        authority_trace::OP_PIPE_READ,
        RIGHT_READ,
        found.rights,
        authority_trace::DECISION_ALLOWED,
        authority_trace::REASON_NONE,
        trace_outcome(&outcome),
    );
    if let WaitOutcome::Done(count) = outcome
        && count > 0
        && let Ok(status) = unsafe { pipes() }.status(id)
    {
        unsafe { wake_pipe_waiters(id, status) };
    }
    outcome
}

// The dedicated importer boot's immutable source and one-way read position.
#[cfg(target_arch = "x86_64")]
static mut BATCH_INPUT: Option<&'static [u8]> = None;

#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn install_batch_input(bytes: &'static [u8]) {
    unsafe { *core::ptr::addr_of_mut!(BATCH_INPUT) = Some(bytes) };
}

/// Console input: hand over whatever has arrived, or block until a byte
/// does. The interrupt only banks bytes; the wake-up happens here and in
/// `wake_console_readers`.
unsafe fn console_read(current: usize, address: u64, requested: u64, timeout: u64) -> WaitOutcome {
    let Ok(length) = usize::try_from(requested) else {
        return WaitOutcome::Done(ERROR_INVALID);
    };
    if length == 0 || length > MAX_TRANSFER as usize {
        return WaitOutcome::Done(ERROR_INVALID);
    }
    let table = unsafe { table() };
    let space = table.entries[current].address_space;
    if unsafe { check_user_range(&space, address, length, true) }.is_err() {
        unsafe {
            stats().pointer_refusals += 1;
        }
        return WaitOutcome::Done(ERROR_FAULT);
    }
    #[cfg(target_arch = "x86_64")]
    {
        let caller = &table.entries[current];
        if absd_kernel::kernel_log::root_init_role(caller.pid, caller.parent, caller.program) {
            let source = unsafe { &mut *core::ptr::addr_of_mut!(BATCH_INPUT) };
            if let Some(unread) = source {
                let count = length.min(unread.len());
                if count != 0 {
                    if unsafe { copy_to_user(&space, address, &unread[..count]) }.is_err() {
                        return WaitOutcome::Done(ERROR_FAULT);
                    }
                    *unread = &unread[count..];
                }
                // EOF is sticky and never falls through to serial input.
                return WaitOutcome::Done(count as i64);
            }
        }
    }
    if serial::input_available() != 0 {
        return WaitOutcome::Done(unsafe { deliver_console_input(&space, address, length) });
    }
    let waiter = &mut table.entries[current];
    waiter.state = ProcessState::Waiting;
    waiter.wait_kind = WaitKind::Console;
    waiter.wake_at = deadline(timeout);
    waiter.wait_transfer = Some(TransferWait {
        address,
        length,
        write: false,
    });
    unsafe {
        stats().console_waits += 1;
        // Shell is a qualification boot mode. Its host may inject an entire
        // line at once, so a printed prompt is not a blocked-read receipt.
        // State and transfer registration are complete; this path now
        // unconditionally returns Blocked before input can be delivered.
        if stats().console_waits == 1 && crate::sched::boot_mode() == crate::sched::BootMode::Shell
        {
            serial::write("\nSHELL CONSOLE BLOCKED\n");
        }
    }
    WaitOutcome::Blocked
}

unsafe fn deliver_console_input(
    space: &absd_kernel::process::AddressSpace,
    address: u64,
    length: usize,
) -> i64 {
    let mut bytes = [0u8; MAX_TRANSFER as usize];
    let count = serial::take_input(&mut bytes[..length]);
    if unsafe { copy_to_user(space, address, &bytes[..count]) }.is_err() {
        return ERROR_FAULT;
    }
    unsafe {
        stats().console_reads += 1;
    }
    count as i64
}

/// Read-only qualification observation for the explicit USB Console race
/// fixture. No table borrow escapes into the driver or ISR.
#[cfg(target_arch = "x86_64")]
pub(crate) fn usb_keyboard_test_deadline() -> Option<u64> {
    crate::debug_assert_interrupts_disabled();
    crate::kernel_lock::assert_held(crate::kernel_lock::BSP);
    let now = now();
    unsafe { table() }
        .entries
        .iter()
        .filter_map(|entry| {
            if entry.state != ProcessState::Waiting || entry.wait_kind != WaitKind::Console {
                return None;
            }
            entry
                .wake_at
                .filter(|&deadline| deadline > now && deadline - now <= 1000)
        })
        .min()
}

/// Completes the console read of the first blocked reader. The byte stream
/// is not split between multiple waiters in one scan.
pub(crate) unsafe fn wake_console_readers() {
    if serial::input_available() == 0 {
        return;
    }
    let table = unsafe { table() };
    for index in 0..MAX_PROCESSES {
        let entry = &table.entries[index];
        if !entry.can_wake() || entry.wait_kind != WaitKind::Console {
            continue;
        }
        let Some(wait) = entry.wait_transfer else {
            continue;
        };
        let space = entry.address_space;
        let result = unsafe { deliver_console_input(&space, wait.address, wait.length) };
        let entry = &mut table.entries[index];
        entry.clear_wait();
        entry.task.context.set_result((result as u64) as i64);
        crate::sched::make_runnable(entry);
        return;
    }
}

/// `cell_create(value)`: a new cell at version 0 holding `value`, returned
/// as a handle with read and write rights.
unsafe fn syscall_cell_create(current: usize, value: u64) -> i64 {
    let table = unsafe { table() };
    if !table.entries[current].handles.has_free_slot() {
        unsafe {
            count_handle_refusal(7);
        }
        return ERROR_TOO_MANY_HANDLES;
    }
    let rights = RIGHT_READ | RIGHT_WRITE;
    let id = match unsafe { cells() }.create(value, rights) {
        Ok(id) => id,
        Err(_) => {
            unsafe {
                stats().cell_refusals += 1;
            }
            return ERROR_NO_MEMORY;
        }
    };
    match table.entries[current]
        .handles
        .insert(Object::Cell(id), rights)
    {
        Ok(handle) => handle as i64,
        Err(error) => {
            unsafe { release_object(Object::Cell(id), rights) };
            unsafe { handle_error(error) }
        }
    }
}

/// `cell_read(handle, record)`: stores `{version, value}` at `record`.
unsafe fn syscall_cell_read(current: usize, handle: u64, record: u64) -> i64 {
    let table = unsafe { table() };
    let process = &table.entries[current];
    let id = match process.handles.cell(handle, RIGHT_READ) {
        Ok(id) => id,
        Err(error) => return unsafe { handle_error(error) },
    };
    let (version, value) = match unsafe { cells() }.read(id) {
        Ok(state) => state,
        Err(_) => return unsafe { handle_error(HandleError::Invalid) },
    };
    let mut bytes = [0u8; CELL_RECORD_BYTES];
    bytes[..8].copy_from_slice(&version.to_le_bytes());
    bytes[8..].copy_from_slice(&value.to_le_bytes());
    // Check the whole record first so a refusal writes nothing.
    if unsafe { check_user_range(&process.address_space, record, CELL_RECORD_BYTES, true) }.is_err()
        || unsafe { copy_to_user(&process.address_space, record, &bytes) }.is_err()
    {
        unsafe {
            stats().pointer_refusals += 1;
        }
        return ERROR_FAULT;
    }
    0
}

/// `cell_transition(handle, expected, value)`: stores `value` only if the
/// cell is still at version `expected`, returning the new version. A stale
/// expectation changes nothing.
unsafe fn syscall_cell_transition(current: usize, handle: u64, expected: u64, value: u64) -> i64 {
    let table = unsafe { table() };
    let id = match table.entries[current].handles.cell(handle, RIGHT_WRITE) {
        Ok(id) => id,
        Err(error) => {
            #[cfg(absd_mutant_denied_cell_effect)]
            if error == HandleError::Rights {
                if let Ok(id) = table.entries[current].handles.cell(handle, 0) {
                    let _ = unsafe { cells() }.transition(id, expected, value);
                }
            }
            return unsafe { handle_error(error) };
        }
    };
    match unsafe { cells() }.transition(id, expected, value) {
        Ok(version) => {
            unsafe {
                stats().transitions += 1;
                wake_cell_waiters(id, version);
            }
            version as i64
        }
        Err(CellError::Stale { .. }) => {
            unsafe {
                stats().stale_transitions += 1;
            }
            ERROR_STALE
        }
        Err(_) => unsafe { handle_error(HandleError::Invalid) },
    }
}

/// `write(handle, buffer, length)`: to the console (serial) or a pipe,
/// decided by the handle's object. Pipe writes may be partial, block while
/// the pipe is full and a reader remains, and fail with `-32` once no
/// reader is left.
unsafe fn syscall_write(
    current: usize,
    handle: u64,
    address: u64,
    length: u64,
    timeout: u64,
    console_deadline: Option<u64>,
) -> WaitOutcome {
    let table = unsafe { table() };
    let found = match table.entries[current].handles.lookup(handle) {
        Ok(found) => found,
        Err(error) => {
            trace_check(
                current,
                handle,
                Object::None,
                authority_trace::OP_PIPE_WRITE,
                RIGHT_WRITE,
                0,
                authority_trace::DECISION_INVALID,
                authority_trace::REASON_BAD_HANDLE,
                authority_trace::OUTCOME_ERROR,
            );
            return WaitOutcome::Done(unsafe { handle_error(error) });
        }
    };
    if let Err(error) = found.require(RIGHT_WRITE) {
        trace_check(
            current,
            handle,
            found.object,
            authority_trace::OP_PIPE_WRITE,
            RIGHT_WRITE,
            found.rights,
            authority_trace::DECISION_DENIED,
            authority_trace::REASON_RIGHTS,
            authority_trace::OUTCOME_ERROR,
        );
        return WaitOutcome::Done(unsafe { handle_error(error) });
    }
    match found.object {
        Object::Console => unsafe {
            console_write(current, address, length, timeout, console_deadline, false)
        },
        Object::Pipe(id) => {
            let outcome =
                unsafe { pipe_operation(current, id, address, length, true, timeout, false) };
            trace_check(
                current,
                handle,
                Object::Pipe(id),
                authority_trace::OP_PIPE_WRITE,
                RIGHT_WRITE,
                found.rights,
                authority_trace::DECISION_ALLOWED,
                authority_trace::REASON_NONE,
                trace_outcome(&outcome),
            );
            if let WaitOutcome::Done(count) = outcome
                && count > 0
                && let Ok(status) = unsafe { pipes() }.status(id)
            {
                unsafe { wake_pipe_waiters(id, status) };
            }
            outcome
        }
        _ => WaitOutcome::Done(unsafe { handle_error(HandleError::Invalid) }),
    }
}

unsafe fn console_write(
    current: usize,
    address: u64,
    length: u64,
    timeout: u64,
    pending: Option<u64>,
    diagnostic: bool,
) -> WaitOutcome {
    let now = crate::sched::now();
    let deadline = absd_kernel::serial_pace::write_deadline(now, timeout, pending);
    if now >= deadline {
        return WaitOutcome::Done(ERROR_TIMEOUT);
    }
    let process = unsafe { &mut table().entries[current] };
    let Ok(length) = usize::try_from(length) else {
        return WaitOutcome::Done(ERROR_INVALID);
    };
    if length == 0 || length > MAX_USER_WRITE {
        return WaitOutcome::Done(ERROR_INVALID);
    }
    let mut bytes = [0u8; MAX_USER_WRITE];
    if unsafe { copy_from_user(&process.address_space, address, &mut bytes[..length]) }.is_err() {
        unsafe {
            stats().pointer_refusals += 1;
        }
        return WaitOutcome::Done(ERROR_FAULT);
    }
    #[cfg(all(feature = "console-retry-fixture", target_arch = "x86_64"))]
    if crate::console_retry_fixture::force(process.pid) {
        process.console_write_deadline = Some(deadline);
        return WaitOutcome::Retry;
    }
    let Some(written) = serial::console_write(&bytes[..length], diagnostic) else {
        // The serial queue is full and COM1 is still taking bytes: nothing
        // of this write was queued; it is issued again after a tick.
        process.console_write_deadline = Some(deadline);
        return WaitOutcome::Retry;
    };
    #[cfg(all(feature = "console-retry-fixture", target_arch = "x86_64"))]
    crate::console_retry_fixture::completed(unsafe { table() }.entries[current].pid);
    unsafe {
        stats().writes += 1;
    }
    WaitOutcome::Done(written as i64)
}

/// A console write refused for serial queue room (`WaitOutcome::Retry`,
/// from `SYS_WRITE` or a `SYS_TRANSFER` write): the caller sleeps one tick in
/// a `ConsoleWrite` wait, which wakes writing no result, and resumes at its
/// own trap with every register as it trapped, so the same write is issued
/// again. The rewind is made only when the saved frame came from user mode
/// and the instruction before its resume address is the native trap
/// (`arch_runtime::SYSCALL_TRAP`); otherwise the write fails with `-22`,
/// which the caller sees as an error instead of a silent repeat.
unsafe fn console_write_retry(frame: *mut u64, current: usize) -> i64 {
    let table = unsafe { table() };
    let process = &mut table.entries[current];
    let trap = crate::arch_runtime::SYSCALL_TRAP;
    let (resume, user) = unsafe { crate::arch_runtime::trap_return(frame) };
    let mut found = [0u8; 4];
    let verified = user
        && resume >= trap.len() as u64
        && unsafe {
            copy_from_user(
                &process.address_space,
                resume - trap.len() as u64,
                &mut found[..trap.len()],
            )
        }
        .is_ok()
        && found[..trap.len()] == *trap;
    if !verified {
        process.console_write_deadline = None;
        return ERROR_INVALID;
    }
    let limit = process
        .console_write_deadline
        .expect("console retry deadline");
    let now = crate::sched::now();
    if now >= limit {
        process.console_write_deadline = None;
        return ERROR_TIMEOUT;
    }
    #[cfg(all(feature = "console-retry-fixture", target_arch = "x86_64"))]
    crate::console_retry_fixture::refused(process.pid);
    process.state = ProcessState::Waiting;
    process.wait_kind = WaitKind::ConsoleWrite;
    process.wake_at = Some(now.saturating_add(2).min(limit));
    unsafe {
        crate::arch_runtime::restart_syscall(frame);
        switch_from_frame(frame, false);
    }
}

/// `map(pages)`: maps `pages` zeroed, writable, non-executable anonymous
/// pages at the lowest free run of the caller's heap window and returns
/// their address. Fails closed without mapping anything on a bad count or
/// a full window; frames already mapped are unmapped again if the frame
/// pool runs out part way.
#[rustfmt::skip] unsafe fn syscall_map(current: usize, pages: u64) -> i64 {
    if pages == 0 || pages > MAX_MAP_PAGES {
        unsafe {
            stats().map_refusals += 1;
        }
        return ERROR_INVALID;
    }
    let table = unsafe { table() };
    let process = &mut table.entries[current];
    let pid = process.pid as u32;
    // Every heap page below the hint is mapped, so the lowest free run starts
    // at or above it; searching from there returns the same address.
    let start = process.address_space.heap_hint.max(USER_HEAP_BASE);
    #[cfg(feature = "frame-admission-core")]
    let reserved = unsafe { vm::frames() }.reservation(pid).is_some();
    #[cfg(not(feature = "frame-admission-core"))]
    let reserved = false;
    let end = crate::heap_search_end!(current, pid, reserved);
    let Some(base) = (unsafe { vm::find_unmapped_run(&process.address_space, start, end, pages) })
    else {
        unsafe {
            stats().map_refusals += 1;
        }
        #[cfg(all(feature = "regions-measurement", target_arch = "x86_64"))] crate::region_measurement::checkpoint(unsafe { vm::frames() }, process);
        #[cfg(feature = "builder-class-heap")] crate::builder_heap::refused(current, pid, true); return ERROR_NO_MEMORY;
    };
    if !(0..pages).all(|index| process.region_allows(process.identity(), base + index * PAGE_SIZE, true, false)) {
        return ERROR_INVALID;
    }
    let frames = unsafe { vm::frames() };
    let Ok(needed) = (unsafe { vm::mapping_frames(&process.address_space, base, pages) }) else { return ERROR_INVALID; };
    if !frames.can_allocate_pages(absd_kernel::memory::FrameOwner::UserPage(pid), needed) {
        unsafe { stats().map_refusals += 1; }
        #[cfg(all(feature = "regions-measurement", target_arch = "x86_64"))] crate::region_measurement::checkpoint(frames, process);
        #[cfg(feature = "builder-class-heap")] crate::builder_heap::refused(current, pid, false);
        return ERROR_NO_MEMORY;
    }
    for index in 0..pages {
        let address = base + index * PAGE_SIZE;
        let mapped = unsafe {
            vm::map_anonymous_user_page(
                frames,
                &mut process.address_space,
                pid,
                address,
                true,
                false,
            )
        };
        if mapped.is_err() {
            for undo in 0..index {
                let address = base + undo * PAGE_SIZE;
                if let Err(error) =
                    unsafe { vm::unmap_user_page_fenced(frames, &mut process.address_space, pid, address, |_, page| crate::invalidate_page(page)) }
                {
                    panic!("map rollback for pid {pid} failed: {error:?}");
                }
            }
            unsafe {
                stats().map_refusals += 1;
            }
            #[cfg(all(feature = "regions-measurement", target_arch = "x86_64"))] crate::region_measurement::checkpoint(frames, process);
            #[cfg(feature = "builder-class-heap")] crate::builder_heap::refused(current, pid, false); return ERROR_NO_MEMORY;
        }
    }
    if base == start {
        process.address_space.heap_hint = base + pages * PAGE_SIZE;
    }
    unsafe {
        stats().maps += 1;
    }
    #[cfg(all(feature = "regions-measurement", target_arch = "x86_64"))] crate::region_measurement::checkpoint(frames, process);
    #[cfg(feature = "builder-class-heap")] crate::builder_heap::mapped(frames, current, pid, base, pages); base as i64
}

/// `protect(address, pages, protection)` for the caller's runtime anonymous heap.
#[cfg(target_arch = "x86_64")]
unsafe fn syscall_protect(current: usize, address: u64, pages: u64, protection: u64) -> i64 {
    let process = &mut unsafe { table() }.entries[current];
    let pid = process.pid as u32;
    // The PID is used by the builder-class heap window.
    let _ = pid;
    unsafe {
        protect::apply(
            process,
            vm::frames(),
            address,
            pages,
            protection,
            crate::heap_end!(current, pid),
            #[cfg(feature = "executable-memory-experiment")]
            memory_object::single_cpu_boot(),
            crate::invalidate_page,
            || {
                #[cfg(feature = "executable-memory-experiment")]
                crate::synchronize_instructions();
            },
        )
    }
}

/// `unmap(address, pages)`: returns `pages` mapped heap pages starting at
/// `address`. Every page is checked before any is released, so a bad range
/// changes nothing.
#[rustfmt::skip] unsafe fn syscall_unmap(current: usize, address: u64, pages: u64) -> i64 {
    let table = unsafe { table() };
    let process = &mut table.entries[current];
    let pid = process.pid as u32;
    let valid = pages != 0
        && pages <= MAX_MAP_PAGES
        && address.is_multiple_of(PAGE_SIZE)
        && address >= USER_HEAP_BASE
        && address
            .checked_add(pages * PAGE_SIZE)
            .is_some_and(|end| end <= crate::heap_end!(current, pid))
        && (0..pages).all(|index| process.region_allows(process.identity(), address + index * PAGE_SIZE, true, false))
        && (0..pages).all(|index| unsafe {
            vm::is_mapped(&process.address_space, address + index * PAGE_SIZE)
        });
    if !valid {
        unsafe {
            stats().map_refusals += 1;
        }
        return ERROR_INVALID;
    }
    let frames = unsafe { vm::frames() };
    #[cfg(feature = "executable-memory-experiment")]
    let mut executable = false;
    for index in 0..pages {
        let page = address + index * PAGE_SIZE;
        #[cfg(feature = "executable-memory-experiment")]
        {
            executable |= unsafe { vm::page_is_executable(&process.address_space, page) };
        }
        if let Err(error) =
            unsafe { vm::unmap_user_page_fenced(frames, &mut process.address_space, pid, page, |_, address| crate::invalidate_page(address)) }
        {
            panic!("unmap for pid {pid} failed: {error:?}");
        }
    }
    #[cfg(feature = "executable-memory-experiment")]
    if executable {
        crate::synchronize_instructions();
    }
    if address < process.address_space.heap_hint {
        process.address_space.heap_hint = address;
    }
    unsafe {
        stats().unmaps += 1;
    }
    #[cfg(all(feature = "regions-measurement", target_arch = "x86_64"))] crate::region_measurement::checkpoint(frames, process);
    #[cfg(feature = "builder-class-heap")] crate::builder_heap::unmapped(current, pid, pages); 0
}

pub(crate) enum WaitOutcome {
    Done(i64),
    Blocked,
    /// Only from a console write refused for serial queue room: nothing was
    /// queued, and the caller re-issues the same trap after a tick
    /// (`console_write_retry`).
    Retry,
}

/// `cell_wait(handle, seen)`: returns the cell's version as soon as it
/// differs from `seen`, blocking until a transition moves it if necessary.
/// Requires the read right. The blocked process keeps its handle, so the
/// cell cannot be freed underneath it.
unsafe fn syscall_cell_wait(current: usize, handle: u64, seen: u64, timeout: u64) -> WaitOutcome {
    let table = unsafe { table() };
    let id = match table.entries[current].handles.cell(handle, RIGHT_READ) {
        Ok(id) => id,
        Err(error) => return WaitOutcome::Done(unsafe { handle_error(error) }),
    };
    let (version, _) = match unsafe { cells() }.read(id) {
        Ok(state) => state,
        Err(_) => return WaitOutcome::Done(unsafe { handle_error(HandleError::Invalid) }),
    };
    if version != seen {
        return WaitOutcome::Done(version as i64);
    }
    let waiter = &mut table.entries[current];
    waiter.state = ProcessState::Waiting;
    waiter.wait_kind = WaitKind::Cell;
    waiter.wait_cell = Some((id, seen));
    waiter.wake_at = deadline(timeout);
    unsafe {
        stats().cell_waits += 1;
    }
    WaitOutcome::Blocked
}

/// Makes every process blocked on `id` runnable with the new version.
unsafe fn wake_cell_waiters(id: CellId, version: u64) {
    let table = unsafe { table() };
    for entry in table.entries.iter_mut() {
        if entry.can_wake() && entry.wait_cell.is_some_and(|(cell, _)| cell == id) {
            entry.clear_wait();
            entry.task.context.set_result((version) as i64);
            crate::sched::make_runnable(entry);
            unsafe {
                stats().cell_wakeups += 1;
            }
        }
    }
}

/// `wait(handle, record)`: reap one terminal child, writing its outcome
/// record to `record`. `handle` names a child through the caller's table;
/// zero means any child. Blocks while a matching child is still live; fails
/// immediately when there is nothing to wait for.
/// `bytes` is `OUTCOME_BYTES` for `wait`, `OUTCOME_PC_BYTES` for
/// `wait_outcome_pc` and `CRASH_RECORD_BYTES` for `wait_crash_record`,
/// which are otherwise the same call.
unsafe fn syscall_wait(
    current: usize,
    handle: u64,
    record: u64,
    timeout: u64,
    bytes: usize,
) -> WaitOutcome {
    let table = unsafe { table() };
    let caller = table.entries[current].pid;
    let space = table.entries[current].address_space;
    // Validate the record address without writing it: a refused wait must
    // leave the caller's memory untouched, and a later wake-up must not
    // fail on the address.
    if unsafe { check_user_range(&space, record, bytes, true) }.is_err() {
        unsafe {
            stats().pointer_refusals += 1;
        }
        return WaitOutcome::Done(ERROR_FAULT);
    }
    let target = if handle == 0 {
        0
    } else {
        match table.entries[current].handles.process(handle, RIGHT_WAIT) {
            Ok(pid) => pid,
            Err(error) => return WaitOutcome::Done(unsafe { handle_error(error) }),
        }
    };
    if !table.has_child(caller, target) {
        unsafe {
            stats().wait_refusals += 1;
        }
        return WaitOutcome::Done(ERROR_NO_CHILD);
    }
    if let Some(child) = table.terminal_child(caller, target) {
        return WaitOutcome::Done(unsafe { deliver_outcome(child, current, record, bytes) });
    }
    let waiter = &mut table.entries[current];
    waiter.block_for_child(target, record, bytes);
    waiter.wake_at = deadline(timeout);
    WaitOutcome::Blocked
}

fn block_error(error: block::BlockError) -> i64 {
    match error {
        block::BlockError::OutOfRange => ERROR_INVALID,
        #[cfg(target_arch = "x86_64")]
        block::BlockError::ReadTooLong => ERROR_INVALID,
        // Unreachable through a handle: a read-only device is granted
        // without the write right.
        block::BlockError::ReadOnly => ERROR_RIGHTS,
        #[cfg(target_arch = "x86_64")]
        block::BlockError::WriteUncertain => ERROR_BLOCK_WRITE_UNCERTAIN,
        #[cfg(target_arch = "x86_64")]
        block::BlockError::ContainmentLost => ERROR_IO,
        block::BlockError::Absent
        | block::BlockError::Device
        | block::BlockError::Timeout
        | block::BlockError::Retired => ERROR_IO,
    }
}

/// Resolves a block handle carrying `rights` without discarding its device identity.
unsafe fn block_handle(current: usize, handle: u64, rights: u32) -> Result<block::BlockId, i64> {
    let table = unsafe { table() };
    let found = table.entries[current]
        .handles
        .lookup(handle)
        .map_err(|error| unsafe { handle_error(error) })?;
    let Object::Block(id) = found.object else {
        return Err(unsafe { handle_error(HandleError::Invalid) });
    };
    found
        .require(rights)
        .map_err(|error| unsafe { handle_error(error) })?;
    Ok(id)
}

/// `block_info(handle, record)`: stores `{sector_count, sector_bytes}`.
unsafe fn syscall_block_info(current: usize, handle: u64, record: u64) -> i64 {
    let id = match unsafe { block_handle(current, handle, RIGHT_READ) } {
        Ok(id) => id,
        Err(error) => return error,
    };
    let sectors = match block::sector_count_for(id) {
        Ok(sectors) => sectors,
        Err(error) => return block_error(error),
    };
    let mut bytes = [0u8; BLOCK_INFO_BYTES];
    bytes[..8].copy_from_slice(&sectors.to_le_bytes());
    bytes[8..].copy_from_slice(&(BLOCK_SECTOR_BYTES as u64).to_le_bytes());
    let space = unsafe { table() }.entries[current].address_space;
    if unsafe { copy_to_user(&space, record, &bytes) }.is_err() {
        unsafe {
            stats().pointer_refusals += 1;
        }
        return ERROR_FAULT;
    }
    0
}

/// `block_read(handle, lba, buffer)`: one sector into 512 bytes of user
/// memory. The range is validated before the device is touched.
unsafe fn syscall_block_read(current: usize, handle: u64, lba: u64, address: u64) -> i64 {
    let id = match unsafe { block_handle(current, handle, RIGHT_READ) } {
        Ok(id) => id,
        Err(error) => return error,
    };
    let space = unsafe { table() }.entries[current].address_space;
    if unsafe { check_user_range(&space, address, BLOCK_SECTOR_BYTES, true) }.is_err() {
        unsafe {
            stats().pointer_refusals += 1;
        }
        return ERROR_FAULT;
    }
    let mut sector = [0u8; BLOCK_SECTOR_BYTES];
    if let Err(error) = block::read_sector_for(id, lba, &mut sector) {
        return block_error(error);
    }
    if unsafe { table() }.entries[current].stop != absd_kernel::process::StopState::Active {
        // The device command can finish while a remote stop is pending, but
        // no new user-memory transfer is committed after that request.
        return ERROR_IO;
    }
    if unsafe { copy_to_user(&space, address, &sector) }.is_err() {
        return ERROR_FAULT;
    }
    0
}

/// `block_write(handle, lba, buffer)`: 512 user bytes to one sector. Returns
/// only after the device reports the write complete.
unsafe fn syscall_block_write(current: usize, handle: u64, lba: u64, address: u64) -> i64 {
    let id = match unsafe { block_handle(current, handle, RIGHT_WRITE) } {
        Ok(id) => id,
        Err(error) => return error,
    };
    let space = unsafe { table() }.entries[current].address_space;
    let mut sector = [0u8; BLOCK_SECTOR_BYTES];
    if unsafe { copy_from_user(&space, address, &mut sector) }.is_err() {
        unsafe {
            stats().pointer_refusals += 1;
        }
        return ERROR_FAULT;
    }
    match block::write_sector_for(id, lba, &sector) {
        Ok(()) => 0,
        Err(error) => block_error(error),
    }
}

/// Kernel staging for one `block_*_many` request. Device access is BSP-only
/// under the kernel lock and one block command is outstanding at a time
/// (the assumption the NVMe bounce page already makes), so one buffer
/// suffices: the longest read, of which a write uses the first page. The
/// user range is validated before the device is touched.
const BLOCK_TRANSFER_MAX_BYTES: usize = BLOCK_MAX_READ_SECTORS as usize * BLOCK_SECTOR_BYTES;
const _: () = assert!(BLOCK_MAX_TRANSFER_SECTORS <= BLOCK_MAX_READ_SECTORS);
#[repr(C, align(4096))]
struct TransferPage([u8; BLOCK_TRANSFER_MAX_BYTES]);
static mut TRANSFER: TransferPage = TransferPage([0; BLOCK_TRANSFER_MAX_BYTES]);

/// Reads and bounds a [`BlockTransfer`] record and checks the user buffer
/// it describes (`writable` for a read that will fill it; a read is bounded
/// by the longer read limit here and by its device's backend in
/// `block::read_sectors_for`). Returns the request and its byte length.
unsafe fn block_transfer_request(
    current: usize,
    request: u64,
    buffer: u64,
    writable: bool,
) -> Result<(BlockTransfer, usize), i64> {
    let space = unsafe { table() }.entries[current].address_space;
    let mut record = [0u8; BLOCK_TRANSFER_BYTES];
    if unsafe { copy_from_user(&space, request, &mut record) }.is_err() {
        unsafe {
            stats().pointer_refusals += 1;
        }
        return Err(ERROR_FAULT);
    }
    let transfer = BlockTransfer::from_bytes(&record);
    let bound = if writable {
        BLOCK_MAX_READ_SECTORS
    } else {
        BLOCK_MAX_TRANSFER_SECTORS
    };
    if transfer.sectors == 0 || transfer.sectors > bound {
        return Err(ERROR_INVALID);
    }
    let bytes = transfer.sectors as usize * BLOCK_SECTOR_BYTES;
    if unsafe { check_user_range(&space, buffer, bytes, writable) }.is_err() {
        unsafe {
            stats().pointer_refusals += 1;
        }
        return Err(ERROR_FAULT);
    }
    Ok((transfer, bytes))
}

/// `block_read_many(handle, request, buffer)`: up to a page of consecutive
/// sectors (up to 64 KiB where the device's backend takes that) in one
/// device command, copied out only after the whole command completed. The
/// range is validated before the device is touched.
unsafe fn syscall_block_read_many(current: usize, handle: u64, request: u64, buffer: u64) -> i64 {
    let id = match unsafe { block_handle(current, handle, RIGHT_READ) } {
        Ok(id) => id,
        Err(error) => return error,
    };
    let (transfer, bytes) = match unsafe { block_transfer_request(current, request, buffer, true) }
    {
        Ok(found) => found,
        Err(error) => return error,
    };
    let page = unsafe { &mut *core::ptr::addr_of_mut!(TRANSFER) };
    let staging = &mut page.0[..bytes];
    if let Err(error) = block::read_sectors_for(id, transfer.lba, staging) {
        return block_error(error);
    }
    if unsafe { table() }.entries[current].stop != absd_kernel::process::StopState::Active {
        // As for `block_read`: no user-memory transfer after a pending stop.
        return ERROR_IO;
    }
    let space = unsafe { table() }.entries[current].address_space;
    if unsafe { copy_to_user(&space, buffer, staging) }.is_err() {
        return ERROR_FAULT;
    }
    0
}

/// `block_write_many(handle, request, buffer)`: up to a page of consecutive
/// sectors in one device command. Returns only after the device reports the
/// whole command complete; an error leaves zero or more leading sectors on
/// the device, and completion is acceptance, not durability.
unsafe fn syscall_block_write_many(current: usize, handle: u64, request: u64, buffer: u64) -> i64 {
    let id = match unsafe { block_handle(current, handle, RIGHT_WRITE) } {
        Ok(id) => id,
        Err(error) => return error,
    };
    let (transfer, bytes) = match unsafe { block_transfer_request(current, request, buffer, false) }
    {
        Ok(found) => found,
        Err(error) => return error,
    };
    let page = unsafe { &mut *core::ptr::addr_of_mut!(TRANSFER) };
    let staging = &mut page.0[..bytes];
    let space = unsafe { table() }.entries[current].address_space;
    if unsafe { copy_from_user(&space, buffer, staging) }.is_err() {
        unsafe {
            stats().pointer_refusals += 1;
        }
        return ERROR_FAULT;
    }
    match block::write_sectors_for(id, transfer.lba, staging) {
        Ok(()) => 0,
        Err(error) => block_error(error),
    }
}

/// `block_flush(handle)`: the device's own durability barrier.
unsafe fn syscall_block_flush(current: usize, handle: u64) -> i64 {
    let id = match unsafe { block_handle(current, handle, RIGHT_WRITE) } {
        Ok(id) => id,
        Err(error) => return error,
    };
    match block::flush_for(id) {
        Ok(()) => 0,
        Err(error) => block_error(error),
    }
}

/// `block_maintenance_info(handle, record)`: the live target identity and effects.
unsafe fn syscall_maintenance_info(current: usize, handle: u64, record: u64) -> i64 {
    let id = match unsafe { block_handle(current, handle, RIGHT_READ) } {
        Ok(id) => id,
        Err(error) => return error,
    };
    let info = match block::maintenance_info_for(id) {
        Ok(info) => info,
        Err(error) => return block_error(error),
    };
    let bytes: [u8; MAINTENANCE_INFO_BYTES] = info.encode();
    let space = unsafe { table() }.entries[current].address_space;
    if unsafe { copy_to_user(&space, record, &bytes) }.is_err() {
        unsafe {
            stats().pointer_refusals += 1;
        }
        return ERROR_FAULT;
    }
    0
}

/// `stop(code)`: abrupt machine stop for the durable qualification boots.
/// Refused in every other boot mode so no ordinary workload can end a run.
static mut BOOT_ID: Option<[u8; BOOT_ID_BYTES]> = None;

/// One RDRAND draw, retried a bounded number of times as the SDM advises;
/// `None` when the CPU has no RDRAND or it keeps failing.
pub(crate) use platform::rdrand64;

pub(crate) fn boot_identity() -> Option<[u8; BOOT_ID_BYTES]> {
    match unsafe { BOOT_ID } {
        Some(id) => Some(id),
        None => {
            let (Some(high), Some(low)) = (rdrand64(), rdrand64()) else {
                return None;
            };
            let mut id = [0u8; BOOT_ID_BYTES];
            id[..8].copy_from_slice(&high.to_le_bytes());
            id[8..].copy_from_slice(&low.to_le_bytes());
            unsafe { BOOT_ID = Some(id) };
            Some(id)
        }
    }
}

/// `boot_id(address)`: this boot's identity (see the ABI).
unsafe fn syscall_boot_id(current: usize, address: u64) -> i64 {
    let Some(id) = boot_identity() else {
        return ERROR_NOT_IMPLEMENTED;
    };
    let space = unsafe { &table().entries[current].address_space };
    if unsafe { check_user_range(space, address, BOOT_ID_BYTES, true) }.is_err()
        || unsafe { copy_to_user(space, address, &id) }.is_err()
    {
        unsafe { stats().pointer_refusals += 1 };
        return ERROR_FAULT;
    }
    0
}

/// `frame_stats(address)`: the frame allocator's counts (see the ABI).
unsafe fn syscall_frame_stats(current: usize, address: u64) -> i64 {
    let frames = unsafe { vm::frames() };
    let record = FrameStats {
        free_frames: frames.free_frames() as u64,
        allocated_frames: frames.allocated_frames() as u64,
        allocation_limit: frames
            .quota()
            .map_or(FRAME_LIMIT_NONE, |limit| limit as u64),
        frame_bytes: PAGE_SIZE,
    };
    let space = unsafe { &table().entries[current].address_space };
    if unsafe { check_user_range(space, address, FRAME_STATS_BYTES, true) }.is_err()
        || unsafe { copy_to_user(space, address, &record.to_bytes()) }.is_err()
    {
        unsafe { stats().pointer_refusals += 1 };
        return ERROR_FAULT;
    }
    0
}

/// A fixed-size one-instant kernel occupancy record for served churn and
/// named limit qualification. No count is reset or accumulated by reading.
unsafe fn syscall_resource_census(current: usize, address: u64) -> i64 {
    let table = unsafe { table() };
    let record = ResourceCensus {
        processes: table.occupied_count() as u64,
        handles: table
            .entries
            .iter()
            .map(|entry| entry.handles.live_count() as u64)
            .sum(),
        pipes: unsafe { pipes() }.live() as u64,
        cells: unsafe { cells() }.live() as u64,
        frames: unsafe { vm::frames() }.allocated_frames() as u64,
    };
    let space = &table.entries[current].address_space;
    if unsafe { check_user_range(space, address, RESOURCE_CENSUS_BYTES, true) }.is_err()
        || unsafe { copy_to_user(space, address, &record.to_bytes()) }.is_err()
    {
        unsafe { stats().pointer_refusals += 1 };
        return ERROR_FAULT;
    }
    0
}

use platform::syscall_wall_clock as rtc_wall_clock;

#[cfg(target_arch = "x86_64")]
pub(crate) fn installer_rtc() -> i64 {
    rtc_wall_clock()
}

/// Resolves a machine handle carrying `rights`. Every refusal is written to
/// the serial log with the caller's PID, so a host sees an attempt to end
/// the machine that the kernel refused.
unsafe fn machine_handle(current: usize, pid: u64, handle: u64, rights: u64) -> Result<(), i64> {
    let table = unsafe { table() };
    let result = match table.entries[current].handles.lookup(handle) {
        Ok(found) if found.object != Object::Machine => {
            Err(unsafe { handle_error(HandleError::Invalid) })
        }
        Ok(found) => absd_kernel::handle::rights_from_wire(rights)
            .and_then(|rights| found.require(rights))
            .map_err(|error| unsafe { handle_error(error) }),
        Err(error) => Err(unsafe { handle_error(error) }),
    };
    if let Err(code) = result {
        serial::write("MACHINE REQUEST REFUSED pid=");
        serial::decimal(pid);
        serial::write(" error=");
        serial::signed(code as i32);
        serial::write("\n");
    }
    result
}

/// `machine_stop(handle, code)`: the abrupt stop at a named application
/// point. The authority is the machine handle's stop right, which init
/// holds and grants narrowly, never the boot mode.
unsafe fn syscall_machine_stop(current: usize, pid: u64, handle: u64, code: u64) -> i64 {
    if let Err(error) = unsafe { machine_handle(current, pid, handle, MACHINE_RIGHT_STOP) } {
        return error;
    }
    if !(STOP_CODE_MIN..=STOP_CODE_MAX).contains(&code) {
        return ERROR_INVALID;
    }
    serial::write("MACHINE STOP code=");
    serial::decimal(code);
    serial::write("\n");
    crate::exit_qemu(code as u32)
}

/// `machine_restart(handle)`: arms a reset for the end of the boot. The
/// kernel knows nothing of why: whoever holds the right decided.
unsafe fn syscall_machine_restart(current: usize, pid: u64, handle: u64) -> i64 {
    if let Err(error) = unsafe { machine_handle(current, pid, handle, MACHINE_RIGHT_RESTART) } {
        return error;
    }
    crate::suite::arm_restart();
    serial::write("MACHINE RESTART ARMED pid=");
    serial::decimal(pid);
    serial::write("\n");
    0
}

/// `machine_recover(handle)`: an immediate whole-machine reset. The
/// authority is the machine handle's recover right alone, never the PID or
/// the boot mode. Unlike `machine_restart` it skips the end-of-boot
/// accounting and makes no process-drain claim; it prints the census of
/// what the reset abandons.
unsafe fn syscall_machine_recover(current: usize, pid: u64, handle: u64) -> i64 {
    if let Err(error) = unsafe { machine_handle(current, pid, handle, MACHINE_RIGHT_RECOVER) } {
        return error;
    }
    let table = unsafe { table() };
    let handles: usize = table
        .entries
        .iter()
        .map(|entry| entry.handles.live_count())
        .sum();
    serial::write("SERVED RECOVERY CENSUS processes=");
    serial::decimal(table.occupied_count() as u64);
    serial::write(" handles=");
    serial::decimal(handles as u64);
    serial::write(" pipes=");
    serial::decimal(unsafe { pipes() }.live() as u64);
    serial::write(" cells=");
    serial::decimal(unsafe { cells() }.live() as u64);
    serial::write(" frames=");
    serial::decimal(unsafe { vm::frames() }.allocated_frames() as u64);
    serial::write("\n");
    for entry in &table.entries {
        if entry.state == ProcessState::Empty {
            continue;
        }
        serial::write("SERVED RECOVERY PROCESS pid=");
        serial::decimal(entry.pid);
        serial::write(" parent=");
        serial::decimal(entry.parent);
        serial::write(" state=");
        serial::write(match entry.state {
            ProcessState::Empty => "empty",
            ProcessState::Created => "created",
            ProcessState::Runnable => "runnable",
            ProcessState::Running => "running",
            ProcessState::Waiting => "waiting",
            ProcessState::Exited => "exited",
            ProcessState::Faulted => "faulted",
            ProcessState::Killed => "killed",
            ProcessState::Terminating | ProcessState::RuntimeExitPending => "terminating",
        });
        serial::write(" handles=");
        serial::decimal(entry.handles.live_count() as u64);
        serial::write(" cpu=");
        match entry.cpu_owner {
            Some(claim) => serial::decimal(u64::from(claim.cpu)),
            None => serial::write("none"),
        }
        serial::write("\n");
    }
    // Keep BKL and the abandonment census intact; announce reset only after
    // AP hardware departure. A missing ACK must never emit the reset record.
    #[cfg(target_arch = "x86_64")]
    crate::smp_operator::retire();
    serial::write("MACHINE RECOVER RESET pid=");
    serial::decimal(pid);
    serial::write("\n");
    crate::machine_reset()
}

/// Experimental read-only diagnostics: authority is checked before memory.
unsafe fn syscall_log_read(
    current: usize,
    handle: u64,
    address: u64,
    reserved: u64,
    events: bool,
) -> i64 {
    use absd_kernel::kernel_log::{
        FRAME_BYTES, LOG, authorize_reader_for, read_request, root_init_role,
    };
    let process = unsafe { &table().entries[current] };
    if let Err(error) = authorize_reader_for(
        &process.handles,
        handle,
        root_init_role(process.pid, process.parent, process.program),
    ) {
        return unsafe { handle_error(error) };
    }
    if reserved != 0 {
        return ERROR_INVALID;
    }
    let mut bytes = [0u8; FRAME_BYTES];
    if unsafe { copy_from_user(&process.address_space, address, &mut bytes) }.is_err() {
        return ERROR_FAULT;
    }
    let cursor = match read_request(&bytes, reserved) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let result = if events {
        absd_kernel::kernel_log::read_events(cursor)
    } else {
        LOG.read(cursor)
    };
    let read = match result {
        Ok(v) => v,
        Err(e) => return e,
    };
    if unsafe { copy_to_user(&process.address_space, address, &read.encode()) }.is_err() {
        return ERROR_FAULT;
    }
    0
}
unsafe fn syscall_console_presentation(
    current: usize,
    handle: u64,
    mode: u64,
    reserved: u64,
) -> i64 {
    use absd_kernel::console_presentation::RequestError;
    let process = unsafe { &table().entries[current] };
    match serial::presentation_request(
        process.pid,
        process.parent,
        process.program,
        &process.handles,
        handle,
        mode,
        reserved,
    ) {
        Ok(()) => 0,
        Err(RequestError::Rights) => ERROR_RIGHTS,
        Err(RequestError::Invalid) => ERROR_INVALID,
        Err(RequestError::Unsupported) => ERROR_NOT_IMPLEMENTED,
        Err(RequestError::Handle(error)) => unsafe { handle_error(error) },
    }
}

unsafe fn syscall_diagnostics_mint(current: usize, handle: u64, arg1: u64, arg2: u64) -> i64 {
    use absd_kernel::kernel_log::root_init_role;
    let process = unsafe { &mut table().entries[current] };
    if !root_init_role(process.pid, process.parent, process.program) {
        return ERROR_RIGHTS;
    }
    if let Err(error) = process.handles.console(handle, RIGHT_WRITE) {
        return unsafe { handle_error(error) };
    }
    if arg1 != 0 || arg2 != 0 {
        return ERROR_INVALID;
    }
    match process.handles.insert(Object::Diagnostics, RIGHT_READ) {
        Ok(h) => h as i64,
        Err(e) => unsafe { handle_error(e) },
    }
}
unsafe fn syscall_service_append(current: usize, handle: u64, address: u64, reserved: u64) -> i64 {
    use absd_kernel::kernel_log::{LOG, root_init_role, service_request};
    let process = unsafe { &table().entries[current] };
    if !root_init_role(process.pid, process.parent, process.program) {
        return ERROR_RIGHTS;
    }
    if let Err(error) = process.handles.console(handle, RIGHT_WRITE) {
        return unsafe { handle_error(error) };
    }
    if reserved != 0 {
        return ERROR_INVALID;
    }
    let mut bytes = [0u8; 296];
    if unsafe { copy_from_user(&process.address_space, address, &mut bytes) }.is_err() {
        return ERROR_FAULT;
    }
    let record = match service_request(&bytes, reserved) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if LOG.emit(
        record.source,
        record.severity,
        absd_kernel::kernel_log::timestamp(now()),
        &record.message[..record.len],
        0,
    ) {
        0
    } else {
        -11
    }
}

// The existing BKL serializes this boot-local software clock. RTC is sampled
// exactly once after timer reset, before userspace; corrections never touch ticks.
static mut CIVIL_CLOCK: absd_kernel::civil_clock::Clock = absd_kernel::civil_clock::Clock::new();
static mut CLOCK_EVENT_LIMITER: absd_kernel::civil_clock::EventLimiter =
    absd_kernel::civil_clock::EventLimiter::new();
static mut CLOCK_LAST_INFO: Option<absd_kernel::civil_clock::Info> = None;
fn clock_event(
    kind: &str,
    before: absd_kernel::civil_clock::Info,
    after: absd_kernel::civil_clock::Info,
    suppressed: u64,
) {
    use absd_kernel::civil_clock::source_name;
    use core::fmt::Write;
    struct Line {
        bytes: [u8; 480],
        len: usize,
        truncated: bool,
    }
    impl core::fmt::Write for Line {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let n = s.len().min(self.bytes.len() - self.len);
            self.bytes[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
            self.len += n;
            self.truncated |= n != s.len();
            Ok(())
        }
    }
    let mut line = Line {
        bytes: [0; 480],
        len: 0,
        truncated: false,
    };
    let delta = before
        .now_ns
        .zip(after.now_ns)
        .map(|(old, new)| i128::from(new) - i128::from(old));
    let _ = write!(
        line,
        "event={kind} utc_uncertainty=unknown boot_only=yes tick={} old_tick={} generation={} old_source={} new_source={} old_unix_ns={:?} new_unix_ns={:?} delta_ns={:?} flags={}->{} attempt_source={} errno={} peer={:08x}:{} last_success_rtt_ms={} failures_suppressed={suppressed}",
        after.now_tick,
        before.now_tick,
        after.generation,
        source_name(before.source),
        source_name(after.source),
        before.now_ns,
        after.now_ns,
        delta,
        before.flags,
        after.flags,
        source_name(after.attempt_source),
        after.last_error,
        after.attempt_peer,
        after.attempt_peer_port,
        after.rtt_ms
    );
    absd_kernel::kernel_log::LOG.emit(
        b"clock",
        if after.last_error != 0 { 4 } else { 5 },
        Some(after.now_tick),
        &line.bytes[..line.len],
        if line.truncated {
            absd_kernel::kernel_log::TRUNCATED
        } else {
            0
        },
    );
}
fn observe_clock_quality(info: absd_kernel::civil_clock::Info) {
    if let Some(previous) = unsafe { CLOCK_LAST_INFO }
        && previous.flags != info.flags
    {
        let kind = if info.now_ns.is_none() {
            "quality-unknown"
        } else if previous.now_ns.is_none() {
            "quality-known"
        } else if info.flags & 2 != 0 {
            "quality-stale"
        } else {
            "quality-fresh"
        };
        clock_event(kind, previous, info, 0);
    }
    unsafe { CLOCK_LAST_INFO = Some(info) };
}
pub(crate) fn initialize_civil_time() {
    let (before, after) = {
        let clock = unsafe { &mut *core::ptr::addr_of_mut!(CIVIL_CLOCK) };
        if clock.initialized() {
            return;
        }
        let before = clock.info(now());
        let rtc = rtc_wall_clock();
        clock.initialize_rtc_result(if rtc >= 0 { Ok(rtc as u64) } else { Err(rtc) }, now());
        (before, clock.info(now()))
    };
    clock_event(
        if after.now_ns.is_some() {
            "rtc-anchor"
        } else {
            "rtc-unavailable"
        },
        before,
        after,
        0,
    );
    unsafe { CLOCK_LAST_INFO = Some(after) };
}

unsafe fn civil_info(current: usize, address: u64, arg1: u64, arg2: u64) -> i64 {
    if arg1 != 0 || arg2 != 0 {
        return ERROR_INVALID;
    }
    initialize_civil_time();
    let info = unsafe { (&*core::ptr::addr_of!(CIVIL_CLOCK)).info(now()) };
    observe_clock_quality(info);
    let bytes = info.encode();
    let process = unsafe { &table().entries[current] };
    if unsafe { copy_to_user(&process.address_space, address, &bytes) }.is_err() {
        ERROR_FAULT
    } else {
        0
    }
}
unsafe fn civil_update(current: usize, handle: u64, address: u64, reserved: u64) -> i64 {
    let process = unsafe { &table().entries[current] };
    if let Err(e) = absd_kernel::civil_clock::authorize_update(&process.handles, handle) {
        return unsafe { handle_error(e) };
    }
    if reserved != 0 {
        return ERROR_INVALID;
    }
    let mut bytes = [0; absd_kernel::civil_clock::REQUEST_BYTES];
    if unsafe { copy_from_user(&process.address_space, address, &mut bytes) }.is_err() {
        return ERROR_FAULT;
    }
    initialize_civil_time();
    let (before, after, result) = {
        let clock = unsafe { &mut *core::ptr::addr_of_mut!(CIVIL_CLOCK) };
        let before = clock.info(now());
        let result = clock.update(&bytes, now());
        (before, clock.info(now()), result)
    };
    observe_clock_quality(after);
    let limiter = unsafe { &mut *core::ptr::addr_of_mut!(CLOCK_EVENT_LIMITER) };
    match result {
        Ok(()) => {
            if after.last_error != 0 {
                if let Some(n) = limiter.failure(
                    after.attempt_source,
                    after.attempt_peer,
                    after.attempt_peer_port,
                    after.last_error,
                    after.now_tick,
                ) {
                    clock_event("sync-failed", before, after, n);
                }
            } else {
                let n = limiter.recovered();
                clock_event("civil-correction", before, after, n);
            }
            0
        }
        Err(e) => {
            let mut refusal = after;
            refusal.last_error = e;
            refusal.attempt_source = 0;
            refusal.attempt_peer = 0;
            refusal.attempt_peer_port = 0;
            if let Some(n) = limiter.failure(0, 0, 0, e, after.now_tick) {
                clock_event("correction-refused", before, refusal, n);
            }
            e
        }
    }
}
unsafe fn civil_mint(current: usize, console: u64, arg1: u64, arg2: u64) -> i64 {
    let p = unsafe { &mut table().entries[current] };
    if !absd_kernel::kernel_log::root_init_role(p.pid, p.parent, p.program) {
        return ERROR_RIGHTS;
    }
    if let Err(e) = p.handles.console(console, RIGHT_WRITE) {
        return unsafe { handle_error(e) };
    }
    if arg1 != 0 || arg2 != 0 {
        return ERROR_INVALID;
    }
    match p.handles.insert(Object::Clock, RIGHT_WRITE) {
        Ok(h) => h as i64,
        Err(e) => unsafe { handle_error(e) },
    }
}
