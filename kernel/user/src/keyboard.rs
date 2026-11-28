//! Additive ABI 1 keyboard control and nonblocking whole-record READ.
//! Older kernels return `Error::NotImplemented`; no text fallback is synthesized.
use crate::{Error, result, syscall3};
use absd_abi::syscall::{
    KEYBOARD_CLAIM, KEYBOARD_DESIGNATE_SELF, KEYBOARD_OPEN_ADMIN, KEYBOARD_REVOKE,
    SYS_KEYBOARD_CONTROL, SYS_READ,
};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyboardReader(u64);
impl KeyboardReader {
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }
    pub const fn raw(self) -> u64 {
        self.0
    }
    /// One nonblocking READ, one to four complete canonical 64-byte records.
    /// Empty live queues return Again. Continuity belongs to the owning consumer.
    pub fn read_records(self, records: &mut [[u8; 64]]) -> Result<usize, Error> {
        if records.is_empty() || records.len() > 4 {
            return Err(Error::Invalid);
        }
        let bytes = result(unsafe {
            syscall3(
                SYS_READ,
                self.0,
                records.as_mut_ptr() as u64,
                (records.len() * 64) as u64,
            )
        })? as usize;
        if bytes == 0 || bytes > records.len() * 64 || !bytes.is_multiple_of(64) {
            return Err(Error::Invalid);
        }
        Ok(bytes / 64)
    }
}
pub fn keyboard_admin_open() -> Result<u64, Error> {
    control(0, KEYBOARD_OPEN_ADMIN, 0)
}
pub fn keyboard_designate_self(admin: u64) -> Result<u64, Error> {
    control(admin, KEYBOARD_DESIGNATE_SELF, 0)
}
pub fn keyboard_claim(claim: u64) -> Result<KeyboardReader, Error> {
    control(claim, KEYBOARD_CLAIM, 0).map(KeyboardReader)
}
pub fn keyboard_revoke(admin: u64) -> Result<(), Error> {
    control(admin, KEYBOARD_REVOKE, 0).map(|_| ())
}
fn control(handle: u64, op: u64, arg: u64) -> Result<u64, Error> {
    result(unsafe { syscall3(SYS_KEYBOARD_CONTROL, handle, op, arg) })
}

/// Original-init enrollment. Only the initial not-yet-issued CLAIM may be retried.
/// Retiring any issued lease is terminal for this enrollment; callers close it
/// on every success/failure path and never silently designate a successor.
pub struct KeyboardSession {
    admin: u64,
    claim: u64,
    reader: Option<KeyboardReader>,
    retired: bool,
}
impl KeyboardSession {
    pub fn start() -> Result<Self, Error> {
        let admin = keyboard_admin_open()?;
        let claim = match keyboard_designate_self(admin) {
            Ok(c) => c,
            Err(e) => {
                let _ = crate::close(admin);
                return Err(e);
            }
        };
        let mut session = Self {
            admin,
            claim,
            reader: None,
            retired: false,
        };
        if let Err(error) = session.try_initial_claim() {
            session.retire();
            return Err(error);
        }
        Ok(session)
    }
    pub fn reader(&self) -> Option<KeyboardReader> {
        self.reader
    }
    pub fn claim_pending(&self) -> bool {
        !self.retired && self.reader.is_none()
    }
    pub fn try_initial_claim(&mut self) -> Result<(), Error> {
        if self.retired {
            return Err(Error::Invalid);
        }
        if self.reader.is_none() {
            match keyboard_claim(self.claim) {
                Ok(r) => self.reader = Some(r),
                Err(Error::Again) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    pub fn retire(&mut self) {
        if self.retired {
            return;
        }
        self.retired = true;
        let _ = keyboard_revoke(self.admin);
        if let Some(reader) = self.reader.take() {
            let _ = crate::close(reader.raw());
        }
        let _ = crate::close(self.claim);
        let _ = crate::close(self.admin);
    }
}

impl Drop for KeyboardSession {
    fn drop(&mut self) {
        self.retire();
    }
}
