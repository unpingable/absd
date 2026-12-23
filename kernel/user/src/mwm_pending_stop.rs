//! A failed MWM scenario keeps its display generation while a child stop is pending.
use absd_user::{Child, Console, LineBuffer, kill, sleep, time, wait_timeout};
use core::fmt::Write;

pub(crate) const UNREAPED: &str = "MWM peer stop outcome unknown";
const RETRY_TICKS: u64 = 1_000;

/// The caller has already attempted bounded cleanup. Keep the exact handle
/// and block teardown or a successor generation until its outcome is known.
/// Each retry waits on the same child; a hard error yields before retrying.
pub(super) fn reap(console: Console, child: Child, ticks: u64) -> Result<(), &'static str> {
    let deadline = time().saturating_add(RETRY_TICKS);
    let mut line = LineBuffer::new();
    let _ = writeln!(line, "MWM STOP PENDING child={}", child.raw());
    let _ = console.write_all(line.as_bytes());
    loop {
        let remaining = deadline.saturating_sub(time());
        if remaining == 0 {
            let mut line = LineBuffer::new();
            let _ = writeln!(
                line,
                "MWM STOP UNREAPED child={} outcome=unknown generation=retained",
                child.raw()
            );
            let _ = console.write_all(line.as_bytes());
            return Err(UNREAPED);
        }
        let _ = kill(child);
        if let Ok(outcome) = wait_timeout(Some(child), ticks.min(remaining)) {
            let mut line = LineBuffer::new();
            let _ = writeln!(
                line,
                "MWM STOP REAPED child={} outcome={outcome:?}",
                child.raw()
            );
            let _ = console.write_all(line.as_bytes());
            return Ok(());
        }
        sleep(1);
    }
}
