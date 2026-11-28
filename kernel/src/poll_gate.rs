//! Once-per-tick gate for device registers polled from the scheduler pass.
//!
//! `sched::prepare_runnable` runs several times per timer tick, and a
//! register read can be expensive (a VM exit under an emulator). A poll
//! whose inputs are sticky or bounded in ticks gains nothing from the
//! extra reads, so its caller asks `due` first.
//!
//! The gate must not make the poll depend on the timer: a tick that stops
//! advancing would otherwise silence it for good. Two fallbacks that do not
//! read the tick make a pass due anyway: `STALL_CYCLES` of the caller's
//! cycle counter since the last read, and every `STALL_PASSES`th pass, for a
//! counter that does not advance either. Neither can help where no pass runs
//! at all: a halted CPU that nothing interrupts polled nothing before this
//! gate and polls nothing with it.

/// Cycles (uncalibrated; the TSC on x86) since the last read after which a
/// pass is due whatever the tick says: a few milliseconds on any machine
/// this runs on, so several tick periods. While ticks arrive it never
/// expires; once they stop, the first pass after it does polls.
pub const STALL_CYCLES: u64 = 1 << 24;

/// Passes on one tick value after which a poll is due regardless of both
/// clocks. An idle served guest was measured at 1 to 43 passes per tick
/// (lane idle-guest-cpu-20261111), so the steady state stays below it.
pub const STALL_PASSES: u32 = 64;

#[derive(Clone, Copy, Debug)]
pub struct PollGate {
    tick: Option<u64>,
    cycles: u64,
    skipped: u32,
}

impl Default for PollGate {
    fn default() -> Self {
        Self::new()
    }
}

impl PollGate {
    pub const fn new() -> Self {
        Self {
            tick: None,
            cycles: 0,
            skipped: 0,
        }
    }

    /// Whether this pass must read the device: the first pass on a tick
    /// value, or a fallback while that value stays put. Any change of `now`
    /// counts, so a wrapped or rewound tick still polls; a cycle counter
    /// that runs backwards reads as a long time and polls too.
    pub fn due(&mut self, now: u64, cycles: u64) -> bool {
        if self.tick == Some(now)
            && cycles.wrapping_sub(self.cycles) <= STALL_CYCLES
            && self.skipped + 1 < STALL_PASSES
        {
            self.skipped += 1;
            return false;
        }
        self.observed(now, cycles);
        true
    }

    /// The device was read at `now` for another reason; that read serves
    /// as this tick's.
    pub fn observed(&mut self, now: u64, cycles: u64) {
        self.tick = Some(now);
        self.cycles = cycles;
        self.skipped = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_poll_per_tick_however_many_passes() {
        let mut gate = PollGate::new();
        let mut polls = 0;
        let mut cycles = 0;
        for tick in 0..100 {
            for _ in 0..STALL_PASSES - 1 {
                // A whole tick's passes fit well inside the cycle bound.
                cycles += STALL_CYCLES / u64::from(STALL_PASSES) / 4;
                polls += u32::from(gate.due(tick, cycles));
            }
        }
        assert_eq!(polls, 100);
    }

    #[test]
    fn a_stalled_tick_polls_on_the_first_pass_after_the_cycle_bound() {
        let mut gate = PollGate::new();
        assert!(gate.due(7, 1000));
        // Passes close together: skipped. One pass much later: due at once.
        assert!(!gate.due(7, 2000));
        assert!(!gate.due(7, 1000 + STALL_CYCLES));
        assert!(gate.due(7, 1001 + STALL_CYCLES));
        // The bound restarts from that read, not from the first.
        assert!(!gate.due(7, 1001 + 2 * STALL_CYCLES));
        assert!(gate.due(7, 1002 + 2 * STALL_CYCLES));
        // A counter that went backwards is not trusted to mean "recent".
        assert!(gate.due(7, 5));
    }

    #[test]
    fn a_stalled_tick_and_cycle_counter_still_poll_every_bounded_number_of_passes() {
        let mut gate = PollGate::new();
        assert!(gate.due(7, 0));
        let mut gaps = std::vec::Vec::new();
        let mut gap = 0;
        for _ in 0..10 * STALL_PASSES {
            gap += 1;
            if gate.due(7, 0) {
                gaps.push(gap);
                gap = 0;
            }
        }
        assert_eq!(gaps, [STALL_PASSES; 10]);
    }

    #[test]
    fn a_tick_that_never_started_is_not_special() {
        // Armed before the timer runs: tick 0 for many passes.
        let mut gate = PollGate::new();
        let polls = (0..3 * STALL_PASSES).filter(|_| gate.due(0, 0)).count();
        assert_eq!(polls, 3);
        let mut gate = PollGate::new();
        let polls = (0..10u64)
            .filter(|pass| gate.due(0, pass * (STALL_CYCLES + 1)))
            .count();
        assert_eq!(polls, 10);
    }

    #[test]
    fn any_tick_change_is_due_including_a_rewind() {
        let mut gate = PollGate::new();
        assert!(gate.due(u64::MAX, 0));
        assert!(!gate.due(u64::MAX, 0));
        assert!(gate.due(0, 0));
        assert!(gate.due(u64::MAX, 0));
    }

    #[test]
    fn an_outside_read_serves_the_tick_and_restarts_both_fallbacks() {
        let mut gate = PollGate::new();
        gate.observed(3, 0);
        assert!(!gate.due(3, 0));
        for _ in 0..STALL_PASSES - 3 {
            assert!(!gate.due(3, 0));
        }
        gate.observed(3, STALL_CYCLES);
        for _ in 0..STALL_PASSES - 1 {
            assert!(!gate.due(3, 2 * STALL_CYCLES));
        }
        assert!(gate.due(3, 2 * STALL_CYCLES));
    }
}
