//! Private operator observation frames. Versioned bytes, never native layout.
//! A PID published after `PROCESS RECORDS READY` is never reused in the boot
//! (record contract 4); the kernel's own self-test processes before that line
//! are rewound before any reader can exist.
//! An unpublished construction child's PID can be rewound and later given to a
//! different process with a new incarnation, so rows are joined by pid and
//! incarnation (word 20, `INCARNATION_WORD`), never by PID alone. Table slot
//! positions are traversal cursors, not identity.
use crate::process::{Process, ProcessState, WaitKind};

pub const BYTES: usize = 256;
pub const SYS_OBSERVATION: u64 = 0x7fc1;
pub const QUERY_NIC: u64 = 256;
pub const QUERY_CAPACITY: u64 = 257;
pub const QUERY_FRAME_PEAK: u64 = 258;

/// A new peak query requires Diagnostics; old queries retain their existing
/// explicit root Console exception.
pub fn authorize_reader(
    handles: &crate::handle::HandleTable,
    handle: u64,
    allow_console: bool,
    query: u64,
) -> Result<(), crate::handle::HandleError> {
    crate::kernel_log::authorize_reader_for(
        handles,
        handle,
        allow_console && query != QUERY_FRAME_PEAK,
    )
}

/// Separate v1/kind5 frame. This is the allocator's existing high-water
/// count since its last reset, excluding frames reserved before tracking.
pub fn frame_peak_record(ticks: u64, peak_frames: u64) -> [u8; BYTES] {
    let mut record = [0; BYTES];
    for (at, value) in [1, 5, ticks, peak_frames, crate::memory::PAGE_SIZE]
        .into_iter()
        .enumerate()
    {
        put(&mut record, at, value);
    }
    record
}

pub fn put(record: &mut [u8; BYTES], at: usize, value: u64) {
    record[at * 8..at * 8 + 8].copy_from_slice(&value.to_le_bytes());
}

/// Words 15..=19 of a process record carry the parent-declared display label
/// (length, then the zero-padded bytes). It is shown to Diagnostics readers,
/// whose sessions may differ from the labelled process's; set this false to
/// withhold it (the words then stay zero, as before).
pub const OBSERVE_DISPLAY_LABELS: bool = true;
pub const DISPLAY_LABEL_WORD: usize = 15;
/// Words 20..=22 of a process record: the row's incarnation, then its bound
/// root's pid and incarnation (both zero for an unbound process). They were
/// zero before; older readers ignore them. Incarnation 0 is never issued, so
/// word 20 is zero only where the kernel does not report it.
pub const INCARNATION_WORD: usize = 20;
/// Word 31 reports process attribute bits. Bit 0 is the spawn-time
/// execute-memory grant; all other attribute bits are zero in this build.
pub const PROCESS_ATTRIBUTES_WORD: usize = 31;
pub const PROCESS_ATTRIBUTE_EXECUTE_MEMORY: u64 = 1 << 0;

pub fn process_record(process: &Process, ticks: u64, slot: usize) -> [u8; BYTES] {
    process_record_with_label(process, ticks, slot, true)
}

/// Accounting readers receive labels only from their own account.
pub fn process_record_with_label(
    process: &Process,
    ticks: u64,
    slot: usize,
    show_label: bool,
) -> [u8; BYTES] {
    let mut record = [0; BYTES];
    let state = match process.state {
        ProcessState::Empty => 0,
        ProcessState::Created => 1,
        ProcessState::Runnable => 2,
        ProcessState::Running => 3,
        ProcessState::Waiting => 4,
        ProcessState::Exited => 5,
        ProcessState::Faulted => 6,
        ProcessState::Killed => 7,
        ProcessState::Terminating | ProcessState::RuntimeExitPending => 8,
    };
    let wait = match process.wait_kind {
        WaitKind::None => 0,
        WaitKind::Child => 1,
        WaitKind::Cell => 2,
        WaitKind::Pipe => 3,
        WaitKind::Console => 4,
        WaitKind::Sleep => 5,
        WaitKind::RtRelease => 6,
        WaitKind::Nic | WaitKind::NicObservation { .. } => 7,
        WaitKind::StopFence => 8,
        WaitKind::Readable => 9,
        WaitKind::ForeignCall => 10,
        WaitKind::ConsoleWrite => 11,
    };
    for (at, value) in [
        1,
        1,
        ticks,
        slot as u64,
        process.pid,
        process.parent,
        process.program as u64,
        state,
        wait,
        process.handles.live_count() as u64,
        process.exit_status as i64 as u64,
        process.fault_vector,
        process
            .cpu_owner
            .map_or(u64::MAX, |claim| u64::from(claim.cpu)),
        process.claim_epoch,
        u64::from(process.may_spawn),
    ]
    .into_iter()
    .enumerate()
    {
        put(&mut record, at, value);
    }
    if OBSERVE_DISPLAY_LABELS && show_label {
        for (at, value) in process.display_label.words().into_iter().enumerate() {
            put(&mut record, DISPLAY_LABEL_WORD + at, value);
        }
    }
    let root = process.bound_root();
    for (at, value) in [
        process.incarnation,
        root.map_or(0, |root| root.pid),
        root.map_or(0, |root| root.incarnation),
    ]
    .into_iter()
    .enumerate()
    {
        put(&mut record, INCARNATION_WORD + at, value);
    }
    put(
        &mut record,
        PROCESS_ATTRIBUTES_WORD,
        u64::from(process.execute_memory) * PROCESS_ATTRIBUTE_EXECUTE_MEMORY,
    );
    record
}

/// Fixed v1 readout bytes; device access stays with the serialized caller.
pub fn nic_record(
    driver: u64,
    initialized: bool,
    identity: Option<(u64, [u8; 6])>,
    info: Option<crate::nic::NicInfo>,
    before: u64,
    after: u64,
) -> [u8; BYTES] {
    let mut record = [0; BYTES];
    for (at, value) in [
        1,
        2,
        before,
        driver,
        u64::from(initialized),
        u64::MAX,
        u64::MAX,
        u64::MAX,
        identity.map_or(u64::MAX, |(pci, _)| pci),
        after,
    ]
    .into_iter()
    .enumerate()
    {
        put(&mut record, at, value);
    }
    if let Some((_, mac)) = identity {
        record[80..86].copy_from_slice(&mac);
    }
    if let Some(info) = info {
        let disabled = info.flags & crate::nic::NIC_FLAG_DISABLED != 0;
        put(&mut record, 5, u64::from(disabled));
        put(
            &mut record,
            6,
            if disabled {
                u64::MAX
            } else {
                u64::from(info.flags & crate::nic::NIC_FLAG_LINK_UP != 0)
            },
        );
        for (index, value) in [
            info.rx_frames,
            info.rx_refused,
            info.rx_missed,
            info.tx_frames,
            info.tx_refused,
            info.tx_errors,
        ]
        .into_iter()
        .enumerate()
        {
            put(&mut record, 11 + index, value);
        }
    }
    // Negotiated speed and duplex are not established by these drivers.
    put(&mut record, 17, u64::MAX);
    put(&mut record, 18, u64::MAX);
    record
}

pub fn candidate_record(
    index: usize,
    pci: u64,
    vendor: u16,
    device: u16,
    selected: bool,
    revision: u8,
    ticks: u64,
) -> [u8; BYTES] {
    let mut record = [0; BYTES];
    for (at, value) in [
        1,
        3,
        ticks,
        index as u64,
        pci,
        u64::from(vendor),
        u64::from(device),
        u64::from(selected),
        u64::from(revision),
    ]
    .into_iter()
    .enumerate()
    {
        put(&mut record, at, value);
    }
    record
}

/// Kind4 is the actual finite kernel table profile; kind3 is PCI candidates.
pub fn capacity_record(ticks: u64) -> [u8; BYTES] {
    let mut record = [0; BYTES];
    for (at, value) in [
        1,
        4,
        ticks,
        crate::process::MAX_PROCESSES as u64,
        crate::handle::MAX_HANDLES as u64,
        crate::syscall::MAX_SPAWN_HANDLES as u64,
        crate::object::MAX_PIPES as u64,
        crate::object::MAX_CELLS as u64,
    ]
    .into_iter()
    .enumerate()
    {
        put(&mut record, at, value);
    }
    record
}

#[cfg(test)]
#[path = "observation_tests.rs"]
mod tests;
