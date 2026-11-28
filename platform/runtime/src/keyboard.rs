//! Raw keyboard ABI 1 bindings. Wire offsets describe little-endian bytes,
//! never native struct layout. These helpers do not decode or validate records.
use super::{SYS_KEYBOARD_CONTROL, SYS_READ, syscall3};

pub const KEYBOARD_OPEN_ADMIN: u64 = 0;
pub const KEYBOARD_DESIGNATE_SELF: u64 = 1;
// Operation 2 is unused; raw requests remain kernel-validated.
pub const KEYBOARD_CLAIM: u64 = 3;
pub const KEYBOARD_REVOKE: u64 = 4;

pub const RECORD_BYTES: usize = 64;
pub const VERSION: u16 = 1;
pub const PRESS: u16 = 1;
pub const RELEASE: u16 = 2;
pub const SYNC: u16 = 3;
pub const LOST: u16 = 4;
pub const BASELINE_VALID: u32 = 1;
pub const LOSS_MALFORMED: u16 = 1;
pub const LOSS_ROLLOVER: u16 = 2;
pub const LOSS_UNSUPPORTED: u16 = 3;
pub const LOSS_OVERFLOW: u16 = 4;
pub const VERSION_OFFSET: usize = 0;
pub const KIND_OFFSET: usize = 2;
pub const FLAGS_OFFSET: usize = 4;
pub const SEAT_OFFSET: usize = 8;
pub const ATTACHMENT_OFFSET: usize = 16;
pub const LEASE_OFFSET: usize = 24;
pub const SEQUENCE_OFFSET: usize = 32;
pub const TICKS_OFFSET: usize = 40;
pub const USAGE_OFFSET: usize = 48;
pub const EDGE_MODIFIERS_OFFSET: usize = 50;
pub const BASELINE_MODIFIERS_OFFSET: usize = 48;
pub const KEY_COUNT_OFFSET: usize = 49;
pub const KEYS_OFFSET: usize = 50;
pub const REASON_OFFSET: usize = 56;
pub const OMITTED_OFFSET: usize = 60;

/// Issue every request, including invalid operation/reserved values, to the
/// kernel. A kernel without this additive call returns -38; there is no fallback.
/// Successful results of defined handle operations are caller-local.
pub fn keyboard_control(handle: u64, op: u64, arg: u64) -> Result<u64, i64> {
    let result = unsafe { syscall3(SYS_KEYBOARD_CONTROL, handle, op, arg) };
    if result < 0 {
        Err(result)
    } else {
        Ok(result as u64)
    }
}

fn positive_handle(result: Result<u64, i64>) -> Result<u64, i64> {
    match result {
        Ok(0) => Err(-22),
        other => other,
    }
}

/// Open the original init's keyboard admin authority. No implicit close.
/// Typed handle helpers refuse an impossible zero result with -22.
pub fn keyboard_admin_open() -> Result<u64, i64> {
    positive_handle(keyboard_control(0, KEYBOARD_OPEN_ADMIN, 0))
}

/// Return a caller-local claim view; the caller owns its explicit closure.
pub fn keyboard_designate_self(admin: u64) -> Result<u64, i64> {
    positive_handle(keyboard_control(admin, KEYBOARD_DESIGNATE_SELF, 0))
}

/// Claim exclusive events with an observed baseline; returns a caller-owned
/// READ handle. The claim view is not itself readable. No implicit close.
pub fn keyboard_claim(claim: u64) -> Result<u64, i64> {
    positive_handle(keyboard_control(claim, KEYBOARD_CLAIM, 0))
}

pub fn keyboard_revoke(admin: u64) -> Result<(), i64> {
    match keyboard_control(admin, KEYBOARD_REVOKE, 0) {
        Ok(0) => Ok(()),
        Ok(_) => Err(-22),
        Err(error) => Err(error),
    }
}

/// Borrow an existing READ handle without duplication, transfer, or closure.
/// The owner must keep it open during use and explicitly close it afterward.
/// Dropping this wrapper does nothing; constructing it grants no rights.
/// Neither keyboard kind can be copied between processes, even with rights 0.
pub struct KeyboardReader {
    handle: u64,
}

impl KeyboardReader {
    pub const fn borrow(handle: u64) -> Self {
        Self { handle }
    }

    pub const fn handle(&self) -> u64 {
        self.handle
    }

    /// One SYS_READ with zero timeout encoding. Keyboard reads are nonblocking:
    /// an empty live queue returns -11; use wait_readable for an indefinite wait.
    /// Requests exactly 64, 128, 192 or 256 bytes. Returns a whole-record count, propagates
    /// negative kernel errors, and refuses shape or invalid completion with -22.
    /// A refused partial completion may already have changed the output buffer.
    pub fn read_records(&mut self, records: &mut [[u8; RECORD_BYTES]]) -> Result<usize, i64> {
        if !(1..=4).contains(&records.len()) {
            return Err(-22);
        }
        // Bound the record count before multiplication, so it cannot overflow.
        let bytes = records.len() * RECORD_BYTES;
        let result = unsafe {
            syscall3(
                SYS_READ,
                self.handle,
                records.as_mut_ptr() as u64,
                bytes as u64,
            )
        };
        if result < 0 {
            return Err(result);
        }
        if result == 0 || result as u64 > bytes as u64 || !(result as usize).is_multiple_of(RECORD_BYTES) {
            return Err(-22);
        }
        Ok(result as usize / RECORD_BYTES)
    }
}
