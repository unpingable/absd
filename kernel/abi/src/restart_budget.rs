//! Private restart policy, in delivered ticks of the boot timer (~1 kHz).
//! A policy decision is only a limit on a caller's existing authority.

pub struct Spec {
    pub limit: u64,
    pub period: u64,
}

pub const SERVED: Spec = Spec {
    limit: 3,
    period: 600_000,
};
pub const LOGD: Spec = Spec {
    limit: 4,
    period: 600_000,
};
pub const XHCI: Spec = Spec {
    limit: 32,
    period: 3_600_000,
};

pub const fn backoff(attempt: u32) -> u64 {
    match attempt {
        0 | 1 => 1_000,
        2 => 2_000,
        3 => 4_000,
        4 => 8_000,
        5 => 16_000,
        6 => 30_000,
        _ => 60_000,
    }
}

/// The live charges in the half-open window (now - period, now].
/// This is boot-local. A lower sample keeps all live charges and cannot
/// shorten a delay calculated from the last good sample.
pub struct Window<const N: usize> {
    charges: [u64; N],
    used: usize,
    period: u64,
    now: u64,
}

impl<const N: usize> Window<N> {
    pub const fn new(spec: Spec) -> Self {
        assert!(N as u64 == spec.limit && N != 0 && spec.period != 0);
        Self {
            charges: [0; N],
            used: 0,
            period: spec.period,
            now: 0,
        }
    }

    pub fn observe(&mut self, now: u64) -> u64 {
        if now > self.now {
            self.now = now;
            let first = self.charges[..self.used].partition_point(|&at| now - at >= self.period);
            self.charges.copy_within(first..self.used, 0);
            self.used -= first;
        }
        self.now
    }

    pub fn used(&self) -> usize {
        self.used
    }

    pub fn full(&self) -> bool {
        self.used == N
    }

    /// Record the effect (or consume the slot immediately before an
    /// infallible transition). The caller has checked that a slot exists.
    pub fn charge(&mut self, now: u64) {
        self.observe(now);
        self.charges[self.used] = self.now;
        self.used += 1;
    }
}

/// FSD's private stdout receipt, emitted after the canonical ledger update
/// has synced. A partial line, prefix or suffix supplies no proof.
pub struct ServedAge {
    matched: usize,
    aged: bool,
}

impl ServedAge {
    const LINE: &'static [u8] = b"FSD RECOVERY BUDGET AGED";

    pub const fn new() -> Self {
        Self {
            matched: 0,
            aged: false,
        }
    }

    pub fn push(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if self.aged {
                break;
            }
            if byte == b'\n' {
                self.aged = self.matched == Self::LINE.len();
                self.matched = 0;
            } else if Self::LINE.get(self.matched) == Some(&byte) {
                self.matched += 1;
            } else {
                self.matched = Self::LINE.len() + 1;
            }
        }
    }

    pub const fn carried(&self, streak: Option<u64>, now: u64) -> Option<u64> {
        if self.aged && now >= SERVED.period && streak.is_some() {
            Some(0)
        } else {
            streak
        }
    }
}

impl Default for ServedAge {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xhci_burst_exhausts_even_with_the_backoff() {
        let mut window = Window::<32>::new(XHCI);
        let mut now = 0;
        for attempt in 1..=32 {
            now += backoff(attempt);
            assert!(!window.full());
            window.charge(now);
        }
        assert!(window.full());
        window.observe(1_000 + XHCI.period - 1);
        assert!(window.full());
        window.observe(1_000 + XHCI.period);
        assert_eq!(window.used(), 31);
    }

    #[test]
    fn older_charges_age_individually_and_clock_rollback_cannot_refund() {
        let mut window = Window::<4>::new(LOGD);
        for at in [20, 21, 22, 23] {
            window.charge(at);
        }
        assert_eq!(window.observe(0), 23);
        assert!(window.full());
        window.observe(LOGD.period + 20);
        assert_eq!(window.used(), 3);
        window.charge(1);
        window.observe(LOGD.period + 23);
        assert_eq!(window.used(), 1);
        window.observe(2 * LOGD.period + 20);
        assert_eq!(window.used(), 0);
    }

    #[test]
    fn served_requires_a_complete_commit_receipt_known_history_and_uptime() {
        let mut age = ServedAge::new();
        for chunk in [
            b"xFSD RECOVERY BUDGET AGED\n".as_slice(),
            b"FSD RECOVERY BUDGET AGED extra\n",
            b"FSD RECOVERY BUDGET ",
            b"AGED",
        ] {
            age.push(chunk);
            assert_eq!(age.carried(Some(3), SERVED.period), Some(3));
        }
        age.push(b"\n");
        assert_eq!(age.carried(Some(3), SERVED.period - 1), Some(3));
        assert_eq!(age.carried(None, SERVED.period), None);
        assert_eq!(age.carried(Some(3), SERVED.period), Some(0));
    }
}
