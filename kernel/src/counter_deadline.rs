/// One deadline sampled against a progress clock and a cycle backstop.
#[derive(Clone, Copy)]
pub struct PollDeadline {
    tick: u64,
    cycle: u64,
}

impl PollDeadline {
    pub fn new(tick: u64, cycle: u64, ticks: u64, cycles: u64) -> Self {
        Self {
            tick: tick.wrapping_add(ticks),
            cycle: cycle.wrapping_add(cycles),
        }
    }

    pub fn expired(self, tick: u64, cycle: u64) -> bool {
        // Both intervals are less than half their respective counter range.
        tick.wrapping_sub(self.tick) < (1 << 63) || cycle.wrapping_sub(self.cycle) < (1 << 63)
    }
}
