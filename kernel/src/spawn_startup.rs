use crate::arch::ExecutionState;
use crate::handle::{HandleError, RIGHT_READ, RIGHT_WRITE, Rights, Transfer};
use crate::process::{Process, ProcessTable};
use crate::syscall::MAX_SPAWN_HANDLES;

/// A kernel-created fixture has no console unless it is the designated
/// init. Userspace children still inherit only the parent's live rights.
pub fn default_console_rights(
    table: &ProcessTable,
    parent: u64,
    root: crate::init_entry::RootGrants,
) -> Rights {
    if parent == 0 {
        return if crate::init_entry::eligible(parent, root) {
            RIGHT_READ | RIGHT_WRITE
        } else {
            0
        };
    }
    table
        .slot_of(parent)
        .map(|index| table.entries[index].handles.console_rights())
        .unwrap_or(0)
}

pub fn install(
    process: &mut Process,
    transfers: &[Transfer],
    issued: &mut [u64],
) -> Result<(), HandleError> {
    if transfers.len() > MAX_SPAWN_HANDLES || issued.len() < transfers.len() {
        return Err(HandleError::Invalid);
    }
    let console = transfers.iter().position(|transfer| transfer.as_console);
    let default_console = process.task.context.argument(0);
    let requested = transfers
        .iter()
        .map(|transfer| (transfer.object, transfer.rights));
    process.handles.install_spawn_transfers_from(
        console.map(|_| default_console),
        requested,
        issued,
    )?;
    if let Some(console) = console {
        process.task.context.set_argument(0, issued[console]);
    }
    #[cfg(feature = "runtime-memory-smp")]
    {
        process.operator_bsp_pin = process.parent == 1
            && process.program == crate::program::EXTERNAL_WORKLOAD as usize
            && transfers.len() == 3
            && transfers[1].as_console
            && !transfers[0].as_console
            && !transfers[2].as_console
            && transfers[0].source_handle != 0
            && transfers[0].source_handle == transfers[2].source_handle
            && transfers[0].object == transfers[2].object
            && transfers[0].rights == transfers[2].rights;
    }
    Ok(())
}
