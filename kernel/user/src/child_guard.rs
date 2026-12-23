use crate::{Child, Error, Outcome, kill, wait_timeout};

pub struct ChildGuard(Child, u64);

impl ChildGuard {
    pub fn new(child: Child) -> Self {
        Self(child, 200_000)
    }

    pub fn with_cleanup(child: Child, ticks: u64) -> Self {
        Self(child, ticks)
    }

    pub fn set_lifecycle(&mut self, child: Child) {
        self.0 = child;
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = kill(self.0);
        let _ = wait_timeout(Some(self.0), self.1);
    }
}

/// Qualification controllers must publish a verdict even when a child
/// never exits. Attempt exact stop and reap on failure, keeping the
/// original wait error when cleanup has its own terminal witness.
pub fn wait_probe(child: Child, ticks: u64) -> Result<Outcome, Error> {
    let outcome = wait_timeout(Some(child), ticks);
    if outcome.is_err() {
        let _ = kill(child);
        wait_timeout(Some(child), 1_000).map_err(|_| Error::Again)?;
    }
    outcome
}
