//! Resource/lifecycle battery verdict; explicit test-init profile only.
use crate::sched::{RuntimeStats, object_tables_empty};
use crate::serial;
use absd_kernel::process::ProcessTable;

pub(super) unsafe fn finish(stats: &RuntimeStats, allocated: usize, table: &ProcessTable) -> ! {
    unsafe {
        // Init reports success only after every hostile case was contained
        // and both witnesses finished; the counters pin the boot's exact
        // fault/kill/refusal totals (docs/HOSTILE-USERSPACE.md).
        let expected_kills = (absd_kernel::syscall::MAX_PROCESS_SLOTS
            - absd_kernel::program::HOSTILE_FORK_BOMB_OCCUPANTS
            + absd_kernel::program::HOSTILE_NON_BOMB_KILLS) as u64;
        serial::write("HOSTILE status=");
        match stats.init_status {
            Some(status) => serial::signed(status),
            None => serial::write("none"),
        }
        serial::write(" frames=");
        serial::decimal(allocated as u64);
        serial::write(" faults=");
        serial::decimal(stats.faults);
        serial::write(" kills=");
        serial::decimal(stats.kills);
        serial::write(" preempts=");
        serial::decimal(stats.preempts);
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
        serial::write(" cell=");
        serial::decimal(stats.cell_refusals);
        serial::write(" pipe=");
        serial::decimal(stats.pipe_refusals);
        serial::write(" timeouts=");
        serial::decimal(stats.timeouts);
        serial::write("\n");
        // Twelve fatal cases, thirty-two crash/relaunch cycles, and two
        // mapped-fault cases fault; every free process slot's fork-bomb
        // sleeper plus the flood and lifecycle/kill cases are killed; the battery
        // refuses exactly nineteen bad pointers and a hundred thousand
        // invalid numbers; the state-machine spike pins every remaining
        // refusal class (docs/HOSTILE-USERSPACE.md).
        if stats.init_status != Some(0)
            || allocated != stats.reclamation_frame_target()
            || table.occupied_count() != 0
            || !object_tables_empty()
            || stats.faults != 46
            || stats.kills != expected_kills
            || stats.preempts < 2
            || stats.unknown_refusals < 100_004
            || stats.pointer_refusals != 19
            || stats.handle_refusals != 58
            || stats.wait_refusals != 2
            || stats.spawn_refusals != 1
            || stats.map_refusals != 12
            || stats.cell_refusals != 1
            || stats.pipe_refusals != 0
            || stats.timeouts != 2
        {
            serial::write("HOSTILE FAILED\n");
            crate::exit_qemu(1);
        }
        serial::write("HOSTILE OK\n");
        serial::write("ABSD BOOT OK\n");
        super::end_boot();
    }
}
