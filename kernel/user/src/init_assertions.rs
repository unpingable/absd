//! Shared assertions for the two init entry points.
use absd_user::{Child, INFO_STATE_LIVE, INFO_STATE_WAITING, info, time, yield_now};
pub const SUPERVISOR_WAIT_TICKS: u64 = 500;

/// Wait until a child is observably blocked rather than guessing from a
/// scheduling delay. Cell waiters remain blocked until explicitly changed or
/// killed, so this bounded poll makes kill-while-blocked deterministic.
#[cfg_attr(not(test), allow(dead_code))] // test-init only since #185; production init shares the module
pub fn expect_waiting(child: Child, step: &'static str) -> Result<(), &'static str> {
    let deadline = time().saturating_add(SUPERVISOR_WAIT_TICKS);
    loop {
        match info(Some(child)) {
            Ok(record) if record.state == INFO_STATE_WAITING => return Ok(()),
            Ok(record) if record.state == INFO_STATE_LIVE && time() < deadline => yield_now(),
            _ => return Err(step),
        }
    }
}
