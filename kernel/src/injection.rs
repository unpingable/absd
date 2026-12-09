//! One-shot fault injection for test builds, scoped to the process that asked.
//!
//! A probe call arms one injection; only the same process's next call of the
//! probed kind takes it. Arming again replaces the pending value, so a
//! repeated probe is harmless. Each process-table slot has independent storage;
//! the PID check also prevents a reused slot from inheriting an old injection.

#[derive(Debug)]
pub struct OneShot<const N: usize>([Option<(u64, u64)>; N]);

impl<const N: usize> OneShot<N> {
    pub const fn new() -> Self {
        Self([None; N])
    }

    /// Arms `value` for `pid` in its trusted process-table `slot`.
    pub fn arm(&mut self, slot: usize, pid: u64, value: u64) {
        self.0[slot] = Some((pid, value));
    }

    /// The pending value if `pid` armed it; taking it disarms.
    pub fn take(&mut self, slot: usize, pid: u64) -> Option<u64> {
        match self.0[slot] {
            Some((armed, value)) if armed == pid => {
                self.0[slot] = None;
                Some(value)
            }
            _ => None,
        }
    }
}

impl<const N: usize> Default for OneShot<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::OneShot;

    #[test]
    fn a_second_probe_replaces_the_first_and_only_the_arming_process_takes_it() {
        let mut armed = OneShot::<2>::new();
        assert_eq!(armed.take(0, 7), None);
        armed.arm(0, 7, 3);
        armed.arm(0, 7, 5);
        // Another process's call neither sees the injection nor clears it.
        assert_eq!(armed.take(1, 8), None);
        assert_eq!(armed.take(0, 7), Some(5));
        assert_eq!(armed.take(0, 7), None);
        // A different process arming must preserve the first caller's probe.
        armed.arm(0, 7, 1);
        armed.arm(1, 9, 2);
        assert_eq!(armed.take(0, 7), Some(1));
        assert_eq!(armed.take(1, 9), Some(2));
        // Slot reuse cannot consume an exited caller's pending value, and
        // arming in the reused slot does not need a global cleanup pass.
        armed.arm(0, 7, 4);
        assert_eq!(armed.take(0, 10), None);
        armed.arm(0, 10, 6);
        assert_eq!(armed.take(0, 7), None);
        assert_eq!(armed.take(0, 10), Some(6));
    }
}
