//! Kernel Fuzz terminal verdict; explicit test-init profile only.
use crate::sched::{RuntimeStats, object_tables_empty};
use crate::serial;
use absd_kernel::process::ProcessTable;

pub(super) unsafe fn finish(stats: &RuntimeStats, allocated: usize, table: &ProcessTable) -> ! {
    unsafe {
        // Init reports success only after fuzz exits normally and all
        // adopted descendants are collected.
        serial::write("FUZZ status=");
        match stats.init_status {
            Some(status) => serial::signed(status),
            None => serial::write("none"),
        }
        serial::write(" frames=");
        serial::decimal(allocated as u64);
        serial::write(" spawns=");
        serial::decimal(stats.spawns);
        serial::write(" kills=");
        serial::decimal(stats.kills);
        serial::write(" refused handle=");
        serial::decimal(stats.handle_refusals);
        serial::write(" pointer=");
        serial::decimal(stats.pointer_refusals);
        serial::write(" unknown=");
        serial::decimal(stats.unknown_refusals);
        serial::write("\n");
        if stats.init_status != Some(0)
            || allocated != stats.reclamation_frame_target()
            || table.occupied_count() != 0
            || !object_tables_empty()
            || stats.unknown_refusals == 0
            || stats.handle_refusals == 0
            || stats.pointer_refusals == 0
        {
            serial::write("FUZZ FAILED\n");
            crate::exit_qemu(1);
        }
        serial::write("FUZZ OK\n");
        serial::write("ABSD BOOT OK\n");
        super::end_boot();
    }
}
