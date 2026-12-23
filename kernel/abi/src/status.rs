//! Versioned accounting and init custody records.
pub const SYS_ACCOUNTING: u64 = 0x7fc5;
pub const SYS_INIT_STATUS: u64 = 0x7fc6;
pub const SYS_PUBLISH_INIT_STATUS: u64 = 0x7fc7;
pub const SYS_ACCOUNTING_V2: u64 = 0x7fc8;

pub const ACCOUNTING_KIND: u64 = 6;
pub const INIT_STATUS_KIND: u64 = 7;
pub const PROCESS_KIND: u64 = 1;
pub const ESCROW_KIND: u64 = 8;
pub const DEVICE_KIND: u64 = 9;
pub const ACCOUNTING_V2: u64 = 2;
pub const ACCOUNTING_V3: u64 = 3;
pub const ACCOUNTING_REQUEST_BYTES: usize = 32;
pub const ACCOUNTING_V3_EXTENSION_BYTES: usize = 128;
pub const AUTH_KERNEL_CREATION: u64 = 1;
pub const AUTH_LEGACY_CREATION: u64 = 2;
pub const AUTH_ACCOUNTED_CREATION: u64 = 3;
pub const AUTH_ESCROW_LEASE: u64 = 4;
pub const AUTH_DEVICE_GRANT: u64 = 5;
pub const BOOT_ID: u64 = 1;
pub const CPU_CLOCK: u64 = 2;
pub const LOAD: u64 = 4;
pub const UNKNOWN_CPU: u64 = u64::MAX;
pub const UNKNOWN_MEMORY: u64 = u64::MAX;
pub const PRODUCTIVE: u64 = 1;
pub const UNSETTLED_CUSTODY: u64 = 3;
pub const RETURN_FRAMES: u64 = 1;
pub const RETIRE_ESCROW: u64 = 2;
pub const REMOVE_MAPPINGS: u64 = 3;
pub const QUIESCE_DEVICE: u64 = 4;
pub const DEVICE_REFUSED: u64 = 5;
pub const FSD_ACCOUNT_PAYER: u64 = 1;
pub const KERNEL_DEVICE_PAYER: u64 = 2;

pub const SERVICE_COUNT: usize = 3;
pub const INIT_REPORT_BYTES: usize = SERVICE_COUNT * 24;
pub const INIT_REFRESH_TICKS: u64 = 250;
pub const INIT_MAX_AGE_TICKS: u64 = 1000;

pub const UNKNOWN: u64 = 0;
pub const RUNNING: u64 = 1;
pub const STOPPING: u64 = 2;
pub const STOPPED: u64 = 3;
pub const NOT_PRESENT: u64 = 4;
pub const PENDING: u64 = 5;
pub const EXHAUSTED: u64 = 6;
pub const RETIRED: u64 = 7;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Service {
    pub state: u64,
    pub pid: u64,
    pub generation: u64,
}

impl Service {
    pub const UNKNOWN: Self = Self {
        state: UNKNOWN,
        pid: 0,
        generation: 0,
    };
}

/// Only current custody fields. The kernel supplies incarnation and boot identity.
pub type InitReport = [Service; SERVICE_COUNT];

pub fn encode_init_report(report: &InitReport) -> [u8; INIT_REPORT_BYTES] {
    let mut bytes = [0; INIT_REPORT_BYTES];
    for (row, service) in bytes.as_chunks_mut::<24>().0.iter_mut().zip(report) {
        for (word, value) in row.as_chunks_mut::<8>().0.iter_mut().zip([
            service.state,
            service.pid,
            service.generation,
        ]) {
            word.copy_from_slice(&value.to_le_bytes());
        }
    }
    bytes
}

pub fn decode_init_report(bytes: &[u8; INIT_REPORT_BYTES]) -> Option<InitReport> {
    let mut report = [Service::UNKNOWN; SERVICE_COUNT];
    for (index, (service, row)) in report.iter_mut().zip(bytes.as_chunks::<24>().0).enumerate() {
        let word = |at: usize| u64::from_le_bytes(row[at * 8..][..8].try_into().unwrap());
        *service = Service {
            state: word(0),
            pid: word(1),
            generation: word(2),
        };
        let live = matches!(service.state, RUNNING | STOPPING);
        let valid = if index < 2 {
            matches!(service.state, UNKNOWN | RUNNING | STOPPED) && service.generation == 0
        } else {
            service.state <= RETIRED && (service.generation != 0) == live
        };
        if !valid || (service.pid != 0) != live {
            return None;
        }
    }
    Some(report)
}
