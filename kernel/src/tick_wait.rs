//! A device wait needs future ticks, not merely a successful boot probe.

/// Maximum TSC cycles without tick progress. This is not calibrated time.
pub const STALL_CYCLES: u64 = 1 << 32;

/// Poll with an independent cycle source; the runtime supplies a non-halting
/// pause with interrupts enabled. False must never satisfy a minimum delay.
#[inline(always)] // Runtime polls with IF=1; keep the loop in the no-red-zone caller.
pub fn progress(mut sample: impl FnMut() -> (u64, u64), mut pause: impl FnMut()) -> bool {
    let (start, cycles) = sample();
    loop {
        let (tick, now) = sample();
        // A real tick proves progress even after a host pause or deschedule.
        if tick != start {
            return true;
        }
        if now.wrapping_sub(cycles) > STALL_CYCLES {
            return false;
        }
        pause();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn stopped_tick_refuses_even_with_unrelated_wakeups() {
        let cycles = Cell::new(0u64);
        assert!(!progress(
            || {
                let value = cycles.get();
                assert!(value <= STALL_CYCLES * 3, "tick-only wait did not return");
                cycles.set(value + STALL_CYCLES);
                (5, value)
            },
            core::hint::spin_loop,
        ));
    }

    #[test]
    fn stopped_tick_refuses_across_tsc_wrap() {
        tick_wrap_is_progress_within_bound();
        let cycles = Cell::new(u64::MAX - STALL_CYCLES);
        let reads = Cell::new(0);
        assert!(!progress(
            || {
                reads.set(reads.get() + 1);
                assert!(reads.get() <= 4, "wrapped bound did not return");
                let value = cycles.get();
                cycles.set(value.wrapping_add(STALL_CYCLES));
                (7, value)
            },
            core::hint::spin_loop,
        ));
    }

    #[test]
    fn progress_after_cycle_bound_continues() {
        let reads = Cell::new(0);
        assert!(progress(
            || {
                let read = reads.get();
                reads.set(read + 1);
                (
                    if read == 0 { 1 } else { 2 },
                    if read == 0 { 0 } else { STALL_CYCLES + 1 },
                )
            },
            || panic!("tick has progressed despite elapsed cycles"),
        ));
    }

    fn tick_wrap_is_progress_within_bound() {
        let reads = Cell::new(0);
        assert!(progress(
            || {
                let read = reads.get();
                reads.set(read + 1);
                (if read == 0 { u64::MAX } else { 0 }, STALL_CYCLES * read)
            },
            || panic!("tick has progressed"),
        ));
    }
}
