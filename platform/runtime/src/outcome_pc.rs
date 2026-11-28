//! #231: `wait_outcome_pc` (kernel 0x7faa) with a latched fallback to `wait`.
//!
//! The call is additive: a kernel that predates it answers -38 without
//! reaping anything, so the same wait is made again as `wait` and every
//! later wait in this process goes straight there. Any other result,
//! errors included, is final: it is never retried as `wait`.

use core::sync::atomic::{AtomicBool, Ordering};

/// Kernel `SYS_WAIT_OUTCOME_PC` (abi/src/syscall.rs); paired by
/// scripts/check-wait-outcome-pc-contract.py.
pub const SYS_WAIT_OUTCOME_PC: u64 = 0x7faa;
/// Kernel `OUTCOME_PC_BYTES`: the 32-byte `wait` record, then the PC.
pub const OUTCOME_PC_BYTES: usize = 40;
const ERROR_NOT_IMPLEMENTED: i64 = -38;

/// Whether this process has found the kernel without `wait_outcome_pc`.
pub struct Latch(AtomicBool);

impl Latch {
    pub const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    /// `pc_wait`, unless an earlier call found it absent; on -38, latch and
    /// make `wait` instead. The result and whether the record has the PC.
    pub fn wait(&self, pc_wait: impl FnOnce() -> i64, wait: impl FnOnce() -> i64) -> (i64, bool) {
        if !self.0.load(Ordering::Relaxed) {
            let result = pc_wait();
            if result != ERROR_NOT_IMPLEMENTED {
                return (result, true);
            }
            self.0.store(true, Ordering::Relaxed);
        }
        (wait(), false)
    }
}

impl Default for Latch {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) static LATCH: Latch = Latch::new();

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn a_kernel_with_the_call_is_never_asked_again_as_wait() {
        let latch = Latch::new();
        for _ in 0..2 {
            assert_eq!(latch.wait(|| 7, || panic!("fell back")), (7, true));
        }
    }

    #[test]
    fn minus_38_falls_back_once_and_stays_latched() {
        let latch = Latch::new();
        let asked = Cell::new(0);
        assert_eq!(latch.wait(|| { asked.set(asked.get() + 1); -38 }, || 7), (7, false));
        assert_eq!(latch.wait(|| { asked.set(asked.get() + 1); 9 }, || 8), (8, false));
        assert_eq!(asked.get(), 1);
    }

    #[test]
    fn any_other_error_is_final() {
        for error in [-14, -10, -110, -9, -22] {
            let latch = Latch::new();
            assert_eq!(latch.wait(|| error, || panic!("retried {error} as wait")), (error, true));
            assert_eq!(latch.wait(|| 5, || panic!("latched by {error}")), (5, true));
        }
    }
}
