//! A device wait needs future ticks, not merely a successful boot probe.

/// Maximum TSC cycles without tick progress. This is not calibrated time.
pub const STALL_CYCLES: u64 = 1 << 32;

/// Poll with an independent cycle source; the runtime supplies a non-halting
/// pause with interrupts enabled. False must never satisfy a minimum delay.
#[inline(always)] // Runtime polls with IF=1; keep the loop in the no-red-zone caller.
pub fn progress(mut sample: impl FnMut() -> (u64, u64), pause: impl FnMut()) -> bool {
    progress_from(sample(), sample, pause)
}

/// Use a progress witness sampled before interrupts can run.
#[inline(always)]
pub fn progress_from<T: Eq>(
    (start, cycles): (T, u64),
    mut sample: impl FnMut() -> (T, u64),
    mut pause: impl FnMut(),
) -> bool {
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

/// Both witnesses must arrive in one released-lock window. Reserve the last
/// stall interval of the shared AP/BSP budget for lock reentry. Neither a
/// stream of unrelated ticks nor a late probe can renew the budget.
#[inline(always)]
pub fn probe_progress(
    deadline: u64,
    before_ap: u64,
    before_tick: u64,
    mut sample: impl FnMut() -> (u64, u64, u64),
) -> bool {
    let cutoff = deadline.wrapping_sub(STALL_CYCLES);
    loop {
        let (ap, tick, now) = sample();
        if now.wrapping_sub(cutoff) < 1 << 63 {
            return false;
        }
        if ap == before_ap + 1 && tick > before_tick {
            return true;
        }
        core::hint::spin_loop();
    }
}

/// Two adjacent 10–20 ms samples. Use the common 24-bit counter width.
/// Reject backward steps, stalls, implausible TSC rates and unstable samples.
pub fn pm_tsc_per_ms(mut pm: impl FnMut() -> u32, mut tsc: impl FnMut() -> u64) -> Option<u64> {
    const HZ: u64 = 3_579_545;
    let mut previous = pm();
    let mut sample = || {
        let start = tsc();
        let mut elapsed = 0;
        for _ in 0..1_000_000 {
            let now = pm();
            elapsed += u64::from(now.wrapping_sub(previous) & 0xff_ffff);
            previous = now;
            if elapsed > HZ / 50 {
                return None;
            }
            if elapsed >= HZ.div_ceil(100) {
                let cycles = tsc().checked_sub(start)?;
                let rate = cycles.checked_mul(HZ)? / (elapsed * 1000);
                return (10_000..=10_000_000).contains(&rate).then_some(rate);
            }
            core::hint::spin_loop();
        }
        None
    };
    let first = sample()?;
    let second = sample()?;
    (first.abs_diff(second) <= first / 100).then_some(first.max(second))
}

/// The clock a storage command's bound is measured on: the boot's calibrated
/// millisecond clock when it has one (the protected installer always does),
/// otherwise the interrupt-counted ~1 ms tick. Under a hypervisor the tick
/// stalls while interrupts are masked and the missed ticks are delivered
/// later in a burst, so thousands can arrive within a few milliseconds of
/// real time. A burst alone must not expire a command within its bound.
pub fn storage_clock(ms: Option<u64>, tick: u64) -> u64 {
    ms.unwrap_or(tick)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn five_lock_probes_wait_for_both_witnesses_and_reserve_reentry() {
        let deadline = 4 * STALL_CYCLES;
        for probe in 0..5 {
            // Alternate which participant makes progress first.
            let mut samples = [
                (probe, 10, 0),
                if probe % 2 == 0 {
                    (probe + 1, 10, 1)
                } else {
                    (probe, 11, 1)
                },
                (probe + 1, 11, 2),
            ]
            .into_iter();
            assert!(probe_progress(deadline, probe, 10, || samples
                .next()
                .unwrap()));
            assert!(samples.next().is_none());
        }
        for (ap, tick) in [(0, 11), (1, 10), (2, 11), (1, 11)] {
            // Poll cutoff wraps before the absolute lock deadline. Even
            // simultaneous progress at the cutoff cannot consume the reserve.
            let mut times = [u64::MAX - STALL_CYCLES, u64::MAX].into_iter();
            assert!(!probe_progress(STALL_CYCLES - 1, 0, 10, || {
                let t = times.next().unwrap();
                (ap, if t == u64::MAX { tick } else { 10 }, t)
            }));
            assert!(times.next().is_none());
        }
    }

    // R21 (UAT #375): during an install erase a burst of 5001 reinjected
    // ticks arrived within 26 ms of host time while the guest waited on one
    // NVMe write; the 5000-tick bound declared the write timed out.
    #[test]
    fn reinjected_tick_burst_does_not_expire_a_command_on_the_ms_clock() {
        const BOUND: u64 = 5_000;
        let elapsed = |start: (Option<u64>, u64), now: (Option<u64>, u64)| {
            storage_clock(now.0, now.1).wrapping_sub(storage_clock(start.0, start.1))
        };
        let start = (Some(1_000), 45_540);
        assert!(elapsed(start, (Some(1_026), 45_540 + 5_001)) <= BOUND);
        assert!(elapsed(start, (Some(5_999), 45_540 + 20_000)) <= BOUND);
        assert!(elapsed(start, (Some(6_001), 45_540 + 5_001)) > BOUND);
        // A stalled tick cannot hide a real expiry either.
        assert!(elapsed(start, (Some(6_001), 45_540)) > BOUND);
    }

    #[test]
    fn boots_without_a_ms_clock_keep_the_tick_bound() {
        assert_eq!(storage_clock(None, 5_011), 5_011);
    }

    #[test]
    fn device_interrupt_after_arming_is_progress_with_stationary_pit() {
        assert!(progress_from(
            ((5, 14), 0),
            || ((5, 15), 1),
            || panic!("ATA interrupt progress was missed"),
        ));
    }

    #[test]
    fn installer_pm_samples_wrap_and_reject_stopped_or_inconsistent_counters() {
        let rate = |step, second| {
            let mut pm = 0xff_ff00u32;
            let mut cycles = [0, 30_000_000, 30_000_000, second].into_iter();
            pm_tsc_per_ms(
                || {
                    pm = pm.wrapping_add(step) & 0xff_ffff;
                    pm
                },
                || cycles.next().unwrap(),
            )
        };
        assert_eq!(rate(35_796, 60_000_000), Some(2_999_953));
        assert_eq!(rate(35_796, 70_000_000), None);
        assert_eq!(rate(0, 60_000_000), None);
        assert_eq!(rate(0xff_ffff, 60_000_000), None);
    }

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
