//! Process-local keyboard authority under the existing BKL. This module uses
//! the actual process and handle tables; it adds no PID registry or CPU handoff.
//! Driver observation, routing and wait completion are separate consumers.
//! Native Rust state is internal, not a replacement or downgrade schema.

use crate::handle::{HandleError, HandleTable, Object, RIGHT_READ, RIGHT_WRITE};
use crate::keyboard::{Designation, Error, RetireReason, Seat};
use crate::process::{Process, ProcessState, ProcessTable, StopState};
use crate::syscall::{
    ERROR_AGAIN, ERROR_BAD_HANDLE, ERROR_INVALID, ERROR_RIGHTS, ERROR_TOO_MANY_HANDLES,
    KEYBOARD_CLAIM, KEYBOARD_DESIGNATE_SELF, KEYBOARD_OPEN_ADMIN, KEYBOARD_REVOKE,
};

pub use crate::keyboard_control_types::Control;

/// Unknown usages may accompany valid translated text. Rollover and
/// malformed lengths still discard the report.
pub fn text_eligible(
    report: &Result<crate::usb_keyboard::ObservedReport, crate::usb_keyboard::Error>,
) -> bool {
    use crate::usb_keyboard::Error;
    matches!(
        report,
        Ok(_) | Err(Error::ReportReserved | Error::ReportUsage(_))
    )
}

pub struct Authority {
    pub seat: Seat,
    installed_source: Option<crate::console_input::Source>,
    admin_generation: u64,
    admin_writers: u32,
}

impl Authority {
    /// Called only for the exact successful trusted init construction.
    pub const fn new(init: u64) -> Self {
        Self {
            seat: Seat::new(1, init),
            installed_source: None,
            admin_generation: 0,
            admin_writers: 0,
        }
    }

    /// Installed consoles share text. Only the first active physical report
    /// establishes the raw keyboard, independently of enumeration order.
    /// PS/2 has no hot-unplug signal and remains bound until reboot.
    /// Never splice key transitions from two devices into one baseline.
    pub fn installed_report(
        &mut self,
        source: crate::console_input::Source,
        report: Result<crate::usb_keyboard::ObservedReport, crate::usb_keyboard::Error>,
        tick: u64,
    ) -> bool {
        if self.installed_source.is_none()
            && report
                .as_ref()
                .is_ok_and(|r| r.after.key_count != 0 || r.after.modifiers != 0)
        {
            if !self.seat.source_live() && self.seat.recover_attachment().is_err() {
                return true;
            }
            self.installed_source = Some(source);
        }
        if self.installed_source == Some(source) {
            self.observe(report, tick)
        } else {
            self.seat.readiness().is_none() && text_eligible(&report)
        }
    }

    /// Retired channel tags are unavailable until the ready mask is sampled.
    pub fn reconcile_installed(&mut self, ready: u64) -> bool {
        if self
            .installed_source
            .is_some_and(|s| s.usb_bit() & !ready != 0)
        {
            self.installed_source = None;
            self.seat.retire(RetireReason::SourceFence);
            return true;
        }
        false
    }

    /// Validated driver observation; true selects Console text for this report.
    pub fn observe(
        &mut self,
        observation: Result<crate::usb_keyboard::ObservedReport, crate::usb_keyboard::Error>,
        tick: u64,
    ) -> bool {
        use crate::keyboard::LossReason;
        use crate::usb_keyboard::Error as UsbError;
        let text_route = self.seat.readiness().is_none();
        match observation {
            Ok(report) => {
                self.seat.observe(report, tick).is_ok() && self.seat.readiness().is_none()
            }
            Err(error) => {
                let reason = match error {
                    UsbError::ReportError => LossReason::Rollover,
                    UsbError::ReportUsage(_) => LossReason::Unsupported,
                    _ => LossReason::Malformed,
                };
                let _ = self.seat.report_lost(reason, tick);
                text_route && matches!(error, UsbError::ReportReserved | UsbError::ReportUsage(_))
            }
        }
    }

    fn validate_admin(&self, pid: u64, owner: u64, generation: u64) -> Result<(), i64> {
        if owner != pid
            || generation != self.admin_generation
            || self.admin_writers == 0
            || self.seat.validate_init(pid).is_err()
        {
            Err(ERROR_BAD_HANDLE)
        } else {
            Ok(())
        }
    }

    fn admin(&self, process: &Process, value: u64) -> Result<(), i64> {
        let handle = process.handles.lookup(value).map_err(handle_error)?;
        let Object::KeyboardControl(Control::Admin { owner, generation }) = handle.object else {
            return Err(ERROR_BAD_HANDLE);
        };
        self.validate_admin(process.pid, owner, generation)?;
        handle.require(RIGHT_WRITE).map_err(handle_error)
    }

    fn open(&mut self, pid: u64, handles: &mut HandleTable) -> Result<u64, i64> {
        self.seat.validate_init(pid).map_err(|_| ERROR_RIGHTS)?;
        if !handles.has_free_slot() {
            return Err(ERROR_TOO_MANY_HANDLES);
        }
        let writers = self.admin_writers.checked_add(1).ok_or(ERROR_AGAIN)?;
        let generation = if self.admin_writers == 0 {
            self.admin_generation.checked_add(1).ok_or(ERROR_AGAIN)?
        } else {
            self.admin_generation
        };
        let issued = handles
            .insert(
                Object::KeyboardControl(Control::Admin {
                    owner: pid,
                    generation,
                }),
                RIGHT_WRITE,
            )
            .map_err(handle_error)?;
        self.admin_generation = generation;
        self.admin_writers = writers;
        Ok(issued)
    }

    /// Validate embedded identities before insertion, including zero-right aliases.
    /// Claim-view validation remains valid while a READ lease is active.
    pub fn duplicate(
        &mut self,
        pid: u64,
        handles: &mut HandleTable,
        value: u64,
        rights: u32,
    ) -> Result<u64, i64> {
        let h = handles.lookup(value).map_err(handle_error)?;
        match h.object {
            Object::KeyboardControl(Control::Admin { owner, generation }) => {
                self.validate_admin(pid, owner, generation)?
            }
            Object::KeyboardControl(Control::Claim(d)) => self
                .seat
                .validate_designation(pid, d)
                .map_err(identity_error)?,
            Object::KeyboardRead(lease) => {
                self.seat.ready(pid, lease).map_err(identity_error)?;
            }
            _ => return Err(ERROR_BAD_HANDLE),
        }
        h.require(rights).map_err(handle_error)?;
        if !handles.has_free_slot() {
            return Err(ERROR_TOO_MANY_HANDLES);
        }
        // Retain only after all table/right checks; a stale drop must never
        // decrement a successor. Insertion failure rolls back this retain.
        match h.object {
            Object::KeyboardControl(Control::Admin { .. }) if rights & RIGHT_WRITE != 0 => {
                self.admin_writers = self.admin_writers.checked_add(1).ok_or(ERROR_AGAIN)?;
            }
            Object::KeyboardRead(lease) if rights & RIGHT_READ != 0 => {
                self.seat.add_reader(pid, lease).map_err(identity_error)?;
            }
            _ => {}
        }
        match handles.duplicate(value, rights) {
            Ok((issued, _)) => Ok(issued),
            Err(error) => {
                self.release(h.object, rights);
                Err(handle_error(error))
            }
        }
    }

    pub fn release(&mut self, object: Object, rights: u32) {
        match object {
            Object::KeyboardControl(Control::Admin { owner, generation })
                if rights & RIGHT_WRITE != 0
                    && self.validate_admin(owner, owner, generation).is_ok() =>
            {
                self.admin_writers -= 1;
                if self.admin_writers == 0 {
                    self.seat.retire(RetireReason::Revoke);
                }
            }
            Object::KeyboardRead(lease) if rights & RIGHT_READ != 0 => {
                // Old closes are explicitly nonmutating even after a successor claims.
                let _ = self.seat.drop_reader(lease.designation.owner, lease);
            }
            _ => {}
        }
    }

    pub fn process_exit(&mut self, pid: u64) {
        if self.seat.validate_init(pid).is_ok() {
            self.admin_writers = 0;
        }
        self.seat.process_exit(pid);
    }
}

fn handle_error(e: HandleError) -> i64 {
    match e {
        HandleError::Invalid => ERROR_BAD_HANDLE,
        HandleError::Rights => ERROR_RIGHTS,
        HandleError::Full => ERROR_TOO_MANY_HANDLES,
    }
}
fn identity_error(e: Error) -> i64 {
    match e {
        Error::Stale | Error::Denied => ERROR_BAD_HANDLE,
        Error::NotReady | Error::Busy | Error::Exhausted => ERROR_AGAIN,
        Error::Invalid => ERROR_INVALID,
    }
}
fn eligible(p: &Process) -> Result<(), i64> {
    if !matches!(
        p.state,
        ProcessState::Runnable | ProcessState::Running | ProcessState::Waiting
    ) {
        return Err(ERROR_BAD_HANDLE);
    }
    if p.stop != StopState::Active || p.cpu_owner.is_some_and(|claim| claim.cpu != 0) {
        return Err(ERROR_AGAIN);
    }
    Ok(())
}

/// Tentative insertion owns no reference. Commit revalidates and its failure
/// removes only the tentative view, leaving prior authority intact.
fn install_designation(
    a: &mut Authority,
    target: &mut HandleTable,
    init: u64,
    d: Designation,
) -> Result<u64, i64> {
    let issued = target
        .insert(Object::KeyboardControl(Control::Claim(d)), RIGHT_READ)
        .map_err(handle_error)?;
    if let Err(e) = a.seat.commit_designation(init, d) {
        target.close(issued).expect("tentative keyboard view");
        return Err(identity_error(e));
    }
    Ok(issued)
}

/// Returns only caller-local handles. Child enrollment is not exposed.
/// No mutable table borrow may survive into the caller's future wake scan.
pub fn call(table: &mut ProcessTable, current: usize, handle: u64, op: u64, arg: u64) -> i64 {
    call_inner(table, current, handle, op, arg).map_or_else(|e| e, |h| h as i64)
}
fn call_inner(
    table: &mut ProcessTable,
    current: usize,
    handle: u64,
    op: u64,
    arg: u64,
) -> Result<u64, i64> {
    if !matches!(
        op,
        KEYBOARD_OPEN_ADMIN | KEYBOARD_DESIGNATE_SELF | KEYBOARD_CLAIM | KEYBOARD_REVOKE
    ) || arg != 0
        || (op == KEYBOARD_OPEN_ADMIN && handle != 0)
    {
        return Err(ERROR_INVALID);
    }
    let caller = table.entries.get(current).ok_or(ERROR_BAD_HANDLE)?;
    let pid = caller.pid;
    if op == KEYBOARD_OPEN_ADMIN {
        table
            .keyboard
            .as_ref()
            .ok_or(ERROR_RIGHTS)?
            .seat
            .validate_init(pid)
            .map_err(|_| ERROR_RIGHTS)?;
        eligible(caller)?;
        return table
            .keyboard
            .as_mut()
            .ok_or(ERROR_RIGHTS)?
            .open(pid, &mut table.entries[current].handles);
    }
    eligible(caller)?;
    let a = table.keyboard.as_ref().ok_or(ERROR_BAD_HANDLE)?;
    if op == KEYBOARD_CLAIM {
        let h = caller.handles.lookup(handle).map_err(handle_error)?;
        let Object::KeyboardControl(Control::Claim(d)) = h.object else {
            return Err(ERROR_BAD_HANDLE);
        };
        a.seat
            .validate_designation(pid, d)
            .map_err(identity_error)?;
        h.require(RIGHT_READ).map_err(handle_error)?;
        if !caller.handles.has_free_slot() {
            return Err(ERROR_TOO_MANY_HANDLES);
        }
        let a = table.keyboard.as_mut().unwrap();
        let lease = a.seat.prepare_claim(pid, d).map_err(identity_error)?;
        let target = &mut table.entries[current].handles;
        let issued = target
            .insert(Object::KeyboardRead(lease), RIGHT_READ)
            .map_err(handle_error)?;
        if let Err(e) = a.seat.commit_claim(pid, lease) {
            target.close(issued).expect("tentative keyboard READ");
            return Err(identity_error(e));
        }
        return Ok(issued);
    }
    a.admin(caller, handle)?;
    if op == KEYBOARD_REVOKE {
        table
            .keyboard
            .as_mut()
            .unwrap()
            .seat
            .retire(RetireReason::Revoke);
        return Ok(0);
    }
    let target = current;
    let p = &table.entries[target];
    eligible(p)?;
    if !p.handles.has_free_slot() {
        return Err(ERROR_TOO_MANY_HANDLES);
    }
    let owner = p.pid;
    let a = table.keyboard.as_mut().unwrap();
    let designation = a
        .seat
        .prepare_designation(pid, owner)
        .map_err(identity_error)?;
    install_designation(a, &mut table.entries[target].handles, pid, designation)
}

#[cfg(test)]
#[path = "../keyboard_authority_tests.rs"]
mod tests;

/// Resolve and copy a bounded READ under the caller's BKL. The two closures
/// may touch only the copied address space, never reborrow the process table.
pub fn read_with(
    table: &mut ProcessTable,
    pid: u64,
    value: u64,
    length: u64,
    validate: impl FnOnce(usize) -> Result<(), i64>,
    copy: impl FnOnce(&[u8]) -> Result<(), i64>,
) -> i64 {
    let result = (|| {
        let slot = table.slot_of(pid).ok_or(ERROR_BAD_HANDLE)?;
        let process = &table.entries[slot];
        if !matches!(
            process.state,
            ProcessState::Running | ProcessState::Runnable | ProcessState::Waiting
        ) || process.stop != StopState::Active
        {
            return Err(ERROR_BAD_HANDLE);
        }
        let h = process.handles.lookup(value).map_err(handle_error)?;
        let Object::KeyboardRead(lease) = h.object else {
            return Err(ERROR_BAD_HANDLE);
        };
        let a = table.keyboard.as_mut().ok_or(ERROR_BAD_HANDLE)?;
        a.seat.ready(pid, lease).map_err(identity_error)?;
        h.require(RIGHT_READ).map_err(handle_error)?;
        read_shape(length, 0)?;
        validate(length as usize)?;
        a.seat
            .read_with(pid, lease, length as usize / 64, copy)
            .map(|n| n as i64)
    })();
    result.unwrap_or_else(|e| e)
}

#[cfg(test)]
#[path = "../keyboard_io_tests.rs"]
mod io_tests;

/// Keyboard READ is always nonblocking; waiting is explicit wait_readable.
pub fn read_shape(length: u64, timeout: u64) -> Result<(), i64> {
    if timeout == 0 && matches!(length, 64 | 128 | 192 | 256) {
        Ok(())
    } else {
        Err(ERROR_INVALID)
    }
}
