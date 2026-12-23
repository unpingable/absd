//! Private operator diagnostics, version 1, experimental syscall 0x7fc1.
//! Explicit inherited read-only Diagnostics authority; no mutation or device grant.
use super::syscall3;
pub const BYTES: usize = 256;
#[path = "capacity_wire.rs"]
mod capacity_wire;
pub use capacity_wire::Capacity;
#[path = "frame_peak_wire.rs"]
mod frame_peak_wire;
#[path = "display_label_wire.rs"]
pub mod display_label;
pub use frame_peak_wire::FramePeak;
/// Allocator high-water since its last reset; requires Diagnostics READ.
pub fn frame_peak() -> Result<FramePeak, i64> {
    FramePeak::decode(&read(frame_peak_wire::QUERY)?)
}
/// Unsupported older kernels report unknown rather than a partial16-row census.
pub fn capacity() -> Result<Capacity,i64> {capacity_wire::decode(&read(capacity_wire::QUERY)?)}
pub fn capacity_with_handle(handle: u64) -> Result<Capacity, i64> {
    capacity_wire::decode(&read_with_handle(handle, capacity_wire::QUERY)?)
}

pub fn read(query: u64) -> Result<[u8; BYTES], i64> {
    read_with_handle(0, query)
}

pub fn read_with_handle(handle: u64, query: u64) -> Result<[u8; BYTES], i64> {
    let mut bytes = [0u8; BYTES];
    let result = unsafe { syscall3(0x7fc1, handle, bytes.as_mut_ptr() as u64, query) };
    if result < 0 { return Err(result); }
    if word(&bytes, 0) != 1 { return Err(-22); }
    Ok(bytes)
}

pub fn word<const STRIDE: usize>(record: &[u8; STRIDE], index: usize) -> u64 {
    u64::from_le_bytes(record[index * 8..index * 8 + 8].try_into().expect("fixed diagnostic frame"))
}

pub fn state(value: u64) -> &'static str {
    match value { 0 => "empty", 1 => "starting", 2 => "runnable", 3 => "running", 4 => "waiting", 5 => "exited", 6 => "faulted", 7 => "killed", 8 => "terminating", _ => "unknown" }
}
pub fn wait(value: u64) -> &'static str {
    match value { 0 => "-", 1 => "child", 2 => "cell", 3 => "pipe", 4 => "console", 5 => "sleep", 6 => "rt-release", 7 => "nic", 8 => "stop-fence", 9 => "readable", _ => "unknown" }
}

#[path = "status_wire.rs"]
mod status_wire;
pub use status_wire::{
    ACCOUNTING_V3_BYTES, Incarnation, InitStatus, MAX_ACCOUNTING_ROWS, MAX_ROWS, Memory,
    Obligation, Payer, ProcessMetadata, ServiceCustody, ServiceTopic, Snapshot, UNSUPPORTED,
};

#[path = "item_query.rs"]
pub mod item;

/// Fill the caller's buffer with one coherent account-local (handle 0) or
/// Diagnostics-authorized system view. Reserve MAX_ROWS plus one header.
pub fn process_snapshot(handle: u64, buffer: &mut [[u8; BYTES]]) -> Result<Snapshot<'_>, i64> {
    let capacity = core::mem::size_of_val(buffer);
    let result = unsafe { syscall3(0x7fc5, handle, buffer.as_mut_ptr() as u64, capacity as u64) };
    if result < 0 {
        return Err(result);
    }
    let bytes = result as usize;
    if bytes > capacity || !bytes.is_multiple_of(BYTES) {
        return Err(-22);
    }
    Snapshot::decode(&buffer[..bytes / BYTES])
}

/// One v2 query for processes and provider-backed obligations. A selection
/// is exact for the named boot. An empty selection carries no settlement
/// claim for obligations outside this interface.
pub fn accounting_snapshot(
    handle: u64,
    selected: Option<Incarnation>,
    buffer: &mut [[u8; BYTES]],
) -> Result<Snapshot<'_>, i64> {
    read_accounting(2, handle, selected, buffer, false)
}

/// Explicit opt-in to the extended stride. A v2-only kernel refuses v3.
pub fn accounting_snapshot_v3(
    handle: u64,
    selected: Option<Incarnation>,
    buffer: &mut [[u8; ACCOUNTING_V3_BYTES]],
) -> Result<Snapshot<'_, ACCOUNTING_V3_BYTES>, i64> {
    read_accounting(3, handle, selected, buffer, false)
}

/// Keep rows with unreadable authority payloads for the monitor to display.
/// The accounting identity, scope and all other fields still validate.
pub fn accounting_snapshot_v3_for_monitor(
    handle: u64,
    selected: Option<Incarnation>,
    buffer: &mut [[u8; ACCOUNTING_V3_BYTES]],
) -> Result<Snapshot<'_, ACCOUNTING_V3_BYTES>, i64> {
    read_accounting(3, handle, selected, buffer, true)
}

fn read_accounting<const STRIDE: usize>(
    version: u64,
    handle: u64,
    selected: Option<Incarnation>,
    buffer: &mut [[u8; STRIDE]],
    keep_unreadable_authority: bool,
) -> Result<Snapshot<'_, STRIDE>, i64> {
    let capacity = core::mem::size_of_val(buffer);
    let request = buffer.first_mut().ok_or(-22i64)?;
    request[..32].fill(0);
    request[..8].copy_from_slice(&version.to_le_bytes());
    if let Some(id) = selected {
        if id.number == 0 {
            return Err(-22);
        }
        request[8..16].copy_from_slice(&id.number.to_le_bytes());
        request[16..32].copy_from_slice(&id.boot);
    }
    let result = unsafe { syscall3(0x7fc8, handle, buffer.as_mut_ptr() as u64, capacity as u64) };
    if result < 0 {
        return Err(result);
    }
    let bytes = result as usize;
    if bytes > capacity || !bytes.is_multiple_of(STRIDE) {
        return Err(-22);
    }
    Snapshot::decode_for(
        &buffer[..bytes / STRIDE],
        version,
        handle != 0,
        selected,
        keep_unreadable_authority,
    )
}

/// Init's latest current custody report. Requires explicit Diagnostics READ.
/// Custody does not establish service health, listening or effects settlement.
pub fn init_status(handle: u64) -> Result<InitStatus, i64> {
    let mut buffer = [0; BYTES];
    let result = unsafe { syscall3(0x7fc6, handle, buffer.as_mut_ptr() as u64, BYTES as u64) };
    if result != 0 {
        return Err(if result < 0 { result } else { -22 });
    }
    InitStatus::decode(&buffer)
}
