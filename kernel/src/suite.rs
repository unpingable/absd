//! How a boot ends. The test-init suite (#188 slice 0: compiled only there)
//! evaluates every runtime counter and
//! the reclamation of frames, cells, and pipes; shell/fuzz policy validates
//! the userspace init that launched and collected the selected child.

#[cfg(feature = "test-init")]
use crate::sched::KERNEL_STACK_BYTES;
use crate::sched::{BootMode, boot_mode, cells, now, object_tables_empty, pipes, stats, table};
use crate::serial;
use crate::vm;
use core::fmt::Write;

#[cfg(feature = "test-init")]
#[path = "suite_fpu.rs"]
mod fpu;
#[cfg(feature = "test-init")]
#[path = "suite_fuzz.rs"]
mod fuzz;
#[cfg(feature = "test-init")]
#[path = "suite_hostile.rs"]
mod hostile;
#[cfg(feature = "test-init")]
use absd_kernel::layout::{USER_HEAP_PAGES, USER_STACK_MAX_PAGES, USER_STACK_PAGES};
#[cfg(feature = "test-init")]
use absd_kernel::process::MAX_PROCESSES;

/// Set by `machine_restart`: a boot that ends well resets the machine
/// instead of halting it.
static mut RESTART_ARMED: bool = false;
pub(crate) fn arm_restart() {
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(RESTART_ARMED), true) };
}

/// The end of a boot whose accounting passed: a restart if one was armed,
/// otherwise the halt (QEMU's debug-exit with the success code). A failed
/// boot never restarts; it halts with its failure code.
fn end_boot() -> ! {
    let restart = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(RESTART_ARMED)) };
    if restart {
        serial::write("MACHINE RESTART\n");
    }
    #[cfg(target_arch = "x86_64")]
    crate::orderly_end(restart);
    #[cfg(not(target_arch = "x86_64"))]
    if restart {
        crate::machine_reset()
    } else {
        crate::exit_qemu(0)
    }
}

fn report_workload_success(label: &str, inspection_shutdown: bool) {
    let report = || {
        serial::write(label);
        serial::write(" WORKLOAD OK\n");
        #[cfg(feature = "test-init")]
        if boot_mode() == BootMode::SmpLifecycle {
            serial::write("SMP STOP max_fence_ticks=");
            serial::decimal(crate::smp_fixture::max_stop_fence_ticks());
            serial::write(" samples=4\n");
        }
        serial::write("ABSD BOOT OK\n");
    };
    if inspection_shutdown {
        serial::record_only(report);
    } else {
        report();
    }
}

/// Generous per-process frame ceiling used only to bound the stress check.
#[cfg(feature = "test-init")]
const FRAMES_PER_PROCESS_BOUND: usize = 24;

// Read by the host oracle from the exact kernel it is judging. These are
// build expectations, independent of the counters observed in the guest.
#[cfg(feature = "test-init")]
#[used]
#[unsafe(link_section = ".absd_bsp_profile")]
static BSP_SUITE_PROFILE: [u64; 8] = [
    u64::from_le_bytes(*b"ABSDBSP2"),
    MAX_PROCESSES as u64,
    crate::smp_app_pressure::BSP_ACTOR_FRAMES as u64,
    FRAMES_PER_PROCESS_BOUND as u64,
    USER_HEAP_PAGES,
    smoke_handle_refusals(0),
    // The two client fill/reap cohorts each lose one refusal per reserved slot.
    smoke_handle_refusals(0) - smoke_handle_refusals(1),
    cfg!(feature = "smp-user-test") as u64,
];

#[cfg(feature = "test-init")] // #188 slice 0: suite verdict only
const MIN_STRESS_SPAWNS: u64 = 200;

/// The boot fails if any kernel stack came within this margin of overflow.
#[cfg(feature = "test-init")]
const KERNEL_STACK_MARGIN: u64 = 2048;

// Exact default-suite refusal ledger. Keep workload terms separate: this is
// independent of the serial counter observed at the end of a boot.
#[cfg(feature = "test-init")]
const fn smoke_handle_refusals(reserve: u64) -> u64 {
    use absd_kernel::syscall::{MAX_PROCESS_SLOTS, MAX_SPAWN_HANDLES};
    let demonstration = 5 + 2 + 1 + 2; // hello-a, cell, bogus spawn, readonly
    let multi = 2 + 2 * 2 + 2; // source/escalation, two ordinary children, composition
    let lifetime = 8 * (1 + 1 + 2 + 1); // escalation, stale close, child rights, holder
    let capture_and_reap = 3 + 1 + 1 + 3; // capture, napper, killed, FPU/closed
    let maximum_vector = 2 * MAX_SPAWN_HANDLES as u64;
    let handle_and_process_rights = 7 + 8;
    let console_supervision_recovery = 2 + 6 * 2 + 8;
    let client_reaps =
        1 + 9 + (MAX_PROCESS_SLOTS as u64 - 2 - reserve) + (MAX_PROCESS_SLOTS as u64 - 3 - reserve);
    let client_rights = 2 + 9 * 2;
    let adoption_input_pipe_info = 2 + 3 + 2 + 2;
    let machine_rights = 10 + 2 * 5;
    demonstration
        + multi
        + lifetime
        + capture_and_reap
        + maximum_vector
        + handle_and_process_rights
        + console_supervision_recovery
        + client_reaps
        + client_rights
        + adoption_input_pipe_info
        + machine_rights
        + smoke_pipe_pressure_handle_refusals()
}

#[cfg(feature = "test-init")] // #188 slice 0: suite verdict only
const fn smoke_pipe_pressure_handle_refusals() -> u64 {
    // All other objects are closed; init retains Console and Machine. The
    // syscall checks handle vacancy before global object-table availability.
    if absd_kernel::syscall::MAX_PROCESS_HANDLES - 2 <= absd_kernel::object::MAX_PIPES {
        3 * 2
    } else {
        0
    }
}

#[cfg(feature = "test-init")] // #188 slice 0: suite verdict only
fn smoke_pipe_pressure_object_refusals() -> u64 {
    3 * 2 - smoke_pipe_pressure_handle_refusals()
}

/// Evaluates the whole boot once no process can run. The kernel-owned init
/// process must have exited cleanly and every process-owned frame must have
/// been returned.
pub unsafe fn finish_process_suite() -> ! {
    if crate::smp_user::enabled() && crate::smp_user::standalone() {
        crate::smp_user::finish();
    }
    crate::smp_user::pressure_finish();

    unsafe {
        crate::sched::flush_rt_trace();
        let stats = stats();
        let frames = vm::frames();
        let table = table();
        let allocated = frames.allocated_frames();
        #[cfg(feature = "frame-admission-v0")]
        {
            let accounting = frames.admission_accounting();
            serial::write("SERVED FRAME ACCOUNTING records=");
            serial::decimal(accounting.records as u64);
            serial::write(" total=");
            serial::decimal(accounting.total);
            serial::write(" used=");
            serial::decimal(accounting.used);
            serial::write(" idle=");
            serial::decimal(accounting.idle);
            serial::write(if accounting.clean() {
                " status=ok\n"
            } else {
                " status=failed\n"
            });
            if !accounting.clean() {
                core::ptr::write_volatile(core::ptr::addr_of_mut!(RESTART_ARMED), false);
                crate::exit_qemu(1);
            }
        }
        #[cfg(feature = "frame-reservation-experiment")]
        {
            assert_eq!(
                frames.idle_reserved_frames(),
                0,
                "terminal reservation leak"
            );
            serial::write("FRAME RESERVATION TERMINAL idle=0\n");
        }

        if match boot_mode() {
            BootMode::External | BootMode::Durable | BootMode::NetProbe => true,
            #[cfg(feature = "test-init")]
            BootMode::SmpLifecycle | BootMode::SmpCreatedStop => true,
            #[cfg(feature = "test-init")]
            BootMode::RtTest | BootMode::RtClass => true,
            _ => false,
        } {
            let inspection_shutdown = boot_mode() == BootMode::Durable
                && stats.init_status == Some(absd_abi::program::INIT_INSPECTION_SHUTDOWN_STATUS);
            let label = match boot_mode() {
                BootMode::Durable => "DURABLE",
                BootMode::NetProbe => "NET",
                #[cfg(feature = "test-init")]
                BootMode::RtTest => "RT",
                #[cfg(feature = "test-init")]
                BootMode::RtClass => "RTC",
                #[cfg(feature = "test-init")]
                BootMode::SmpLifecycle => "SMP-LIFECYCLE",
                #[cfg(feature = "test-init")]
                BootMode::SmpCreatedStop => "SMP-CREATED-STOP",
                _ => "EXTERNAL",
            };
            serial::write(label);
            serial::write(" status=");
            match stats.init_status {
                Some(status) => serial::signed(status),
                None => serial::write("none"),
            }
            serial::write(" frames=");
            serial::decimal(allocated as u64);
            serial::write(" processes=");
            serial::decimal(table.occupied_count() as u64);
            serial::write(" cells=");
            serial::decimal(cells().live() as u64);
            serial::write(" pipes=");
            serial::decimal(pipes().live() as u64);
            if boot_mode() == BootMode::Durable {
                let block = crate::block::stats();
                serial::write(" block_reads=");
                serial::decimal(block.reads);
                serial::write(" block_writes=");
                serial::decimal(block.writes);
                serial::write(" block_flushes=");
                serial::decimal(block.flushes);
                serial::write(" block_errors=");
                serial::decimal(block.errors);
                serial::write(" block_waits=");
                serial::decimal(block.waits);
                serial::write(" block_irqs=");
                serial::decimal(crate::block::interrupts());
                serial::write(" ticks=");
                serial::decimal(now());
            }
            serial::write("\n");
            if boot_mode() == BootMode::Durable {
                let block = crate::block::stats();
                let _ = writeln!(
                    serial::Serial,
                    "BLOCK REQUEST STATS long_read_refusals={} first_error={:?}",
                    block.long_read_refusals,
                    block.first_error,
                );
            }
            if let Some(nic) = crate::nic_device::info() {
                serial::write("NIC STATS rx_frames=");
                serial::decimal(nic.rx_frames);
                serial::write(" rx_refused=");
                serial::decimal(nic.rx_refused);
                serial::write(" rx_missed=");
                serial::decimal(nic.rx_missed);
                serial::write(" tx_frames=");
                serial::decimal(nic.tx_frames);
                serial::write(" tx_refused=");
                serial::decimal(nic.tx_refused);
                serial::write(" tx_errors=");
                serial::decimal(nic.tx_errors);
                serial::write(" flags=");
                serial::decimal(u64::from(nic.flags));
                serial::write("\n");
            }
            if stats.init_status
                != Some(match boot_mode() {
                    #[cfg(feature = "test-init")]
                    BootMode::SmpCreatedStop => -1,
                    _ if inspection_shutdown => absd_abi::program::INIT_INSPECTION_SHUTDOWN_STATUS,
                    _ => 0,
                })
                || allocated != stats.reclamation_frame_target()
                || table.occupied_count() != 0
                || !object_tables_empty()
                || crate::smp_fixture::wait_sites_failed()
                || {
                    #[cfg(feature = "test-init")]
                    {
                        (boot_mode() == BootMode::SmpLifecycle
                            && (crate::smp_fixture::drained() != 4
                                || crate::smp_fixture::stop_trace_count() != 4
                                || crate::smp_fixture::stopped_wake_refused() != 1
                                || crate::smp_fixture::mapping_pin()
                                || crate::ap::failed()))
                            || (boot_mode() == BootMode::SmpCreatedStop
                                && (crate::smp_fixture::created_aborted() != 1
                                    || crate::ap::failed()))
                    }
                    #[cfg(not(feature = "test-init"))]
                    {
                        false
                    }
                }
            {
                serial::write(label);
                serial::write(" WORKLOAD FAILED\n");
                crate::exit_qemu(1);
            }
            #[cfg(target_arch = "x86_64")]
            crate::smp_operator::retire();
            report_workload_success(label, inspection_shutdown);
            if inspection_shutdown {
                crate::exit_after_inspection();
            }
            end_boot();
        }
        #[cfg(feature = "test-init")]
        if boot_mode() == BootMode::Fuzz {
            fuzz::finish(stats, allocated, table);
        }
        #[cfg(feature = "test-init")]
        if boot_mode() == BootMode::Hostile {
            hostile::finish(stats, allocated, table);
        }
        #[cfg(feature = "test-init")]
        if boot_mode() == BootMode::FpuTest {
            fpu::finish(stats, allocated, table);
        }
        if boot_mode() == BootMode::Shell {
            // Init reports success only after shell exits normally and all
            // adopted descendants are collected.
            serial::write("SHELL SESSION status=");
            match stats.init_status {
                Some(status) => serial::signed(status),
                None => serial::write("none"),
            }
            serial::write(" frames=");
            serial::decimal(allocated as u64);
            serial::write(" console_reads=");
            serial::decimal(stats.console_reads);
            serial::write("/");
            serial::decimal(stats.console_waits);
            serial::write(" dropped=");
            serial::decimal(serial::input_dropped());
            serial::write("\n");
            if stats.init_status != Some(0)
                || allocated != stats.reclamation_frame_target()
                || table.occupied_count() != 0
                || !object_tables_empty()
                || stats.console_waits == 0
                || serial::input_dropped() != 0
            {
                serial::write("SHELL SESSION FAILED\n");
                crate::exit_qemu(1);
            }
            serial::write("SHELL SESSION OK\n");
            serial::write("ABSD BOOT OK\n");
            end_boot();
        }
        // #188 slice 0: the mode-0 suite verdict is test-init only. Production
        // cannot select BootMode::Suite since #185; reaching here there means
        // a boot mode without a production verdict, which fails closed.
        #[cfg(not(feature = "test-init"))]
        {
            let _ = frames;
            serial::write("BOOT VERDICT REFUSED no production verdict for boot mode\n");
            crate::exit_qemu(1);
        }
        #[cfg(feature = "test-init")]
        {
            serial::write("FRAMES baseline=");
            serial::decimal(stats.frame_baseline as u64);
            serial::write(" peak=");
            serial::decimal(frames.peak_allocated() as u64);
            serial::write(" final=");
            serial::decimal(allocated as u64);
            serial::write(" spawns=");
            serial::decimal(stats.spawns);
            serial::write(" reaps=");
            serial::decimal(stats.reaps);
            serial::write(" maps=");
            serial::decimal(stats.maps);
            serial::write(" unmaps=");
            serial::decimal(stats.unmaps);
            serial::write(" cells=");
            serial::decimal(cells().live() as u64);
            serial::write(" transitions=");
            serial::decimal(stats.transitions);
            serial::write("/");
            serial::decimal(stats.stale_transitions);
            serial::write(" cell_waits=");
            serial::decimal(stats.cell_waits);
            serial::write("/");
            serial::decimal(stats.cell_wakeups);
            serial::write(" pipes=");
            serial::decimal(pipes().live() as u64);
            serial::write(" pipe_io=");
            serial::decimal(stats.pipe_writes);
            serial::write("/");
            serial::decimal(stats.pipe_reads);
            serial::write(" pipe_waits=");
            serial::decimal(stats.pipe_waits);
            serial::write("/");
            serial::decimal(stats.pipe_wakeups);
            serial::write(" sleeps=");
            serial::decimal(stats.sleeps);
            serial::write(" timeouts=");
            serial::decimal(stats.timeouts);
            serial::write(" idle=");
            serial::decimal(stats.idle_entries);
            serial::write(" ticks=");
            serial::decimal(now());
            serial::write(" kstack_peak=");
            serial::decimal(stats.kernel_stack_peak);
            serial::write("/");
            serial::decimal(KERNEL_STACK_BYTES);
            serial::write("\n");
            serial::write("STACK GROW pages=");
            serial::decimal(stats.stack_grows);
            serial::write("\n");
            serial::write("COUNTERS exits=");
            serial::decimal(stats.exits);
            serial::write(" faults=");
            serial::decimal(stats.faults);
            serial::write(" kills=");
            serial::decimal(stats.kills);
            serial::write(" preempts=");
            serial::decimal(stats.preempts);
            serial::write(" writes=");
            serial::decimal(stats.writes);
            serial::write(" refused unknown=");
            serial::decimal(stats.unknown_refusals);
            serial::write(" pointer=");
            serial::decimal(stats.pointer_refusals);
            serial::write(" handle=");
            serial::decimal(stats.handle_refusals);
            serial::write(" wait=");
            serial::decimal(stats.wait_refusals);
            serial::write(" spawn=");
            serial::decimal(stats.spawn_refusals);
            serial::write(" map=");
            serial::decimal(stats.map_refusals);
            serial::write(" init=");
            match stats.init_status {
                Some(status) => serial::signed(status),
                None => serial::write("none"),
            }
            serial::write("\n");
            // #231: beside the fault counter, how many faults had crash
            // records off and on. Counts only; never register data.
            serial::write("CRASH CAPTURE off=");
            serial::decimal(stats.crash_capture.off);
            serial::write(" on=");
            serial::decimal(stats.crash_capture.on);
            serial::write("\n");
            let reclaimed = allocated == stats.reclamation_frame_target()
                && table.occupied_count() == 0
                && object_tables_empty();
            // The suite has one process fill its whole heap window on purpose.
            let frame_bound = if crate::smp_app_pressure::bsp_mode() {
                // These fixed kernel-owned fixtures consume reserved process
                // slots but carry a separately validated ELF/stack/table budget.
                // Keep the ordinary per-slot allowance and full heap probe intact.
                let reserved = crate::smp_user::pressure_reservation() as usize;
                let actor_frames = crate::smp_app_pressure::reserved_frames();
                let ordinary_slots = MAX_PROCESSES.checked_sub(reserved).unwrap();
                let ordinary_bound =
                    ordinary_slots * FRAMES_PER_PROCESS_BOUND + USER_HEAP_PAGES as usize;
                let total_bound = ordinary_bound + actor_frames;
                serial::write("SMP BSP FRAME BOUND reserved=");
                for (name, value) in [
                    ("", reserved),
                    (" actor-frames=", actor_frames),
                    (" ordinary-slots=", ordinary_slots),
                    (" ordinary-bound=", ordinary_bound),
                    (" total-bound=", total_bound),
                    (" peak=", frames.peak_allocated() - stats.frame_baseline),
                ] {
                    serial::write(name);
                    serial::decimal(value as u64);
                }
                serial::write(" ignored=0\n");
                total_bound
            } else {
                MAX_PROCESSES * FRAMES_PER_PROCESS_BOUND + USER_HEAP_PAGES as usize
            };
            let bounded = frames.peak_allocated() - stats.frame_baseline <= frame_bound
                && stats.kernel_stack_peak + KERNEL_STACK_MARGIN <= KERNEL_STACK_BYTES;
            let lifecycle = stats.init_status == Some(0)
            && stats.spawns >= MIN_STRESS_SPAWNS
            && stats.reaps == stats.spawns
            && stats.exits + stats.faults + stats.kills == stats.spawns
            && stats.kills >= 1
            && stats.faults >= 2
            // The original process-capacity probe and the surviving-client
            // no-headroom replacement each refuse exactly one spawn.
            && stats.spawn_refusals == 2
            && stats.wait_refusals == 1
            && stats.maps >= 100
            && stats.map_refusals == 5
            && stats.transitions >= 100
            && stats.stale_transitions >= 1
            // The cell program refuses once; object-capacity pressure does
            // three fill/free/refill cycles with two boundaries per cycle.
            && stats.cell_refusals == 1 + 3 * 2
            // The watcher blocks only if it runs before init finishes moving
            // the cell; the timed wait is the one guaranteed cell wait.
            && stats.cell_waits >= 1
            && stats.cell_wakeups + stats.timeouts >= stats.cell_waits
            && stats.pipe_reads >= 4
            && stats.pipe_writes >= 4
            && stats.pipe_waits >= 1
            && stats.pipe_wakeups <= stats.pipe_waits
            && stats.pipe_wakeups + stats.timeouts >= stats.pipe_waits
            // Each pipe cycle reaches the first of the handle/object bounds.
            && stats.pipe_refusals == smoke_pipe_pressure_object_refusals()
            && stats.sleeps >= 1
            // The console-retry fixture case adds one timed pipe read that
            // must time out (user/src/test_init/console_retry.rs).
            && stats.timeouts
                == 13 + u64::from(cfg!(all(feature = "console-retry-fixture", target_arch = "x86_64")))
            && stats.idle_entries >= 1;
            // stack-grow crosses nine lazy boundaries from the initial two mapped
            // pages; overflow independently maps every remaining reserved page
            // before faulting on the permanent guard. No ordinary program grows
            // its stack, so the total stays exact (smoke checks the same total).
            // The terminal-derived audit must also conserve every committed page
            // and attribute exactly one of each probe.
            let overflow_pages = (USER_STACK_MAX_PAGES - USER_STACK_PAGES) as u64;
            let stack = stats.stack_grows == 9 + overflow_pages
                && stats
                    .stack_growth_audit
                    .passes(stats.stack_grows, stats.spawns, overflow_pages);
            let abi = stats.writes >= 5
            // The fuzz-free suite's one unknown number, and init's call of
            // the retired `stop` (28).
            && stats.unknown_refusals == 1 + 1
            // Existing supervisor/unmapped/range probes contribute four;
            // hello-a adds three read-only output records (info, wait, cell);
            // the pipe-info check adds two bad record pointers and init's
            // frame-stats probe one.
            && stats.pointer_refusals == 4 + 3 + 2 + 1
            // The ledger expands every workload and derives filler/vector
            // counts from their actual bounds; no observed total is copied.
            && stats.handle_refusals
                == smoke_handle_refusals(crate::smp_user::pressure_reservation())
            && stats.preempts >= 2;
            if !reclaimed || !bounded || !lifecycle || !stack || !abi {
                // Which predicate failed, and the stack audit behind `stack`;
                // printed only on failure so passing serial output is unchanged.
                serial::write("SUITE PREDICATES");
                for (name, passed) in [
                    (" reclaimed=", reclaimed),
                    (" bounded=", bounded),
                    (" lifecycle=", lifecycle),
                    (" stack=", stack),
                    (" abi=", abi),
                ] {
                    serial::write(name);
                    serial::decimal(u64::from(passed));
                }
                serial::write(" stack_observed=");
                serial::decimal(stats.stack_grows);
                serial::write(" stack_accounted=");
                serial::decimal(stats.stack_growth_audit.terminal_pages);
                serial::write("\n");
                serial::write("STACK AUDIT");
                for (name, value) in [
                    (" terminals=", stats.stack_growth_audit.terminals),
                    (" ordinary_pages=", stats.stack_growth_audit.ordinary_pages),
                    (" grow_probes=", stats.stack_growth_audit.grow_probes),
                    (
                        " grow_probe_pages=",
                        stats.stack_growth_audit.grow_probe_pages,
                    ),
                    (
                        " overflow_probes=",
                        stats.stack_growth_audit.overflow_probes,
                    ),
                    (
                        " overflow_probe_pages=",
                        stats.stack_growth_audit.overflow_probe_pages,
                    ),
                    (" invalid=", u64::from(stats.stack_growth_audit.invalid)),
                ] {
                    serial::write(name);
                    serial::decimal(value);
                }
                serial::write("\n");
                serial::write("USER PROCESS SUITE FAILED\n");
                crate::exit_qemu(1);
            }
            serial::write("OBJECT TABLES EMPTY OK\n");
            serial::write("SYSCALL ABI OK\n");
            serial::write("USER MEMORY VALIDATION OK\n");
            serial::write("PROCESS HANDLE ISOLATION OK\n");
            serial::write("PROCESS EXIT OK\n");
            serial::write("PROCESS FAULT ISOLATION OK\n");
            serial::write("USER PREEMPTION OK\n");
            serial::write("SPAWN OK\n");
            serial::write("SPAWN BOUNDED OK\n");
            serial::write("REAP OK\n");
            serial::write("PROCESS RECLAIM OK\n");
            serial::write("PROCESS STRESS OK\n");
            serial::write("USER PROCESSES OK\n");
            crate::user_frames::report();
            #[cfg(all(feature = "test-init", target_arch = "x86_64"))]
            crate::entry_ac::report();
            serial::write("USER SCHEDULER OK\n");
            serial::write("ABSD BOOT OK\n");
            end_boot()
        }
    }
}
