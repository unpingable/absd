//! FPU qualification verdict. Compiled only with the explicit test-init profile.
use crate::sched::{RuntimeStats, object_tables_empty};
use crate::serial;
use absd_kernel::process::ProcessTable;

pub(super) unsafe fn finish(stats: &RuntimeStats, allocated: usize, table: &ProcessTable) -> ! {
    unsafe {
        // Init reports success only after both isolation tasks kept their
        // own MXCSR/XMM state across every switch, the unmasked SIMD
        // exception case faulted on vector 19, and each post-teardown
        // witness saw the kernel's default control state. The counters
        // pin the boot: exactly one fault (the #XM case) and one kill
        // (the dirty-loop teardown case), with real preemption
        // (docs/HOSTILE-USERSPACE.md).
        serial::write("FPU status=");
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
        serial::write(" peer_preempts=");
        serial::decimal(stats.fpu_peer_preempts);
        serial::write("\n");
        if stats.init_status != Some(0)
            || allocated != stats.reclamation_frame_target()
            || table.occupied_count() != 0
            || !object_tables_empty()
            || stats.faults != 1
            || stats.kills != 1
            || stats.fpu_peer_preempts < 2
        {
            serial::write("FPU FAILED\n");
            crate::exit_qemu(1);
        }
        serial::write("FPU OK\n");
        serial::write("ABSD BOOT OK\n");
        super::end_boot();
    }
}
