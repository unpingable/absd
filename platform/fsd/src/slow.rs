//! Bounded per-request timing: the file server serves one request at a
//! time to completion, so a request that takes long holds every other
//! client for that long. The loop times each dispatch and each step of a
//! commit cycle, and reports only the ones that took at least
//! [`SLOW_TICKS`], as one console line:
//!
//! `FSD SLOW REQUEST client=<channel|fsd> op=<opcode|step> ticks=<n> commit=<yes|no>[ held=yes] suppressed=<n>`
//!
//! `ticks` is the dispatch duration: from the tick the loop took the whole
//! request frame to the tick its reply frame was built, which is the time
//! no other client could be served. It excludes reading the request and
//! sending the reply, which the loop bounds per visit separately. For a
//! commit step (`client=fsd`) it is that step's duration. A reply held for
//! its commit is reported with `held=yes` and `ticks` from its request's
//! dispatch to the reply's release: the requester's wait.
//!
//! `commit=yes` means the request wrote a new metadata image (the
//! filesystem's commit count moved); a sync that found nothing to commit
//! and only flushed the device is `commit=no`. At most [`WINDOW_RECORDS`]
//! lines are printed per [`WINDOW_TICKS`]; the ones held back are counted
//! and the next printed line carries that count as `suppressed`, so a
//! burst cannot flood the log and is still visible in total.

use alloc::format;
use alloc::string::String;

/// A dispatch that took at least this many ticks (about 20 ms) is reported.
/// Native idle commits measured 12 to 22 ticks at boot (166 objects), and
/// the logger's ordinary requests time out at 100.
pub const SLOW_TICKS: u64 = 20;
/// The rate-limit window.
pub const WINDOW_TICKS: u64 = 1000;
/// Lines printed per window at most.
pub const WINDOW_RECORDS: u32 = 8;

/// Who held the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Client {
    /// A request on this channel.
    Channel(usize),
    /// The server's own commit work, between requests.
    Server,
}

/// What it was doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// The request's opcode (`proto::op`); 0 for an empty body.
    Request(u8),
    /// One step of a commit cycle (`commit-begin`, `commit-write`,
    /// `commit-flush`, `commit-super`, `commit-done`, `flush`).
    Commit(&'static str),
}

/// The rate-limited reporter. One per server loop.
#[derive(Clone, Debug)]
pub struct Slow {
    threshold: u64,
    window_start: Option<u64>,
    printed: u32,
    suppressed: u64,
}

impl Default for Slow {
    fn default() -> Self {
        Self::with_threshold(SLOW_TICKS)
    }
}

impl Slow {
    /// A reporter with its own threshold (a host replay of the loop uses a
    /// low one; the server uses [`SLOW_TICKS`]).
    pub fn with_threshold(threshold: u64) -> Self {
        Self { threshold, window_start: None, printed: 0, suppressed: 0 }
    }

    /// One served request (or commit step) that ended at `now` after
    /// `ticks`. Returns the line to print, if any.
    pub fn observe(&mut self, now: u64, client: Client, op: Op, ticks: u64, commit: bool) -> Option<String> {
        self.record(now, client, op, ticks, commit, false)
    }

    /// A held reply went out `ticks` after its request was served: the
    /// requester's wait for its commit (`held=yes`, `commit=yes`).
    pub fn observe_held(&mut self, now: u64, client: Client, op: Op, ticks: u64) -> Option<String> {
        self.record(now, client, op, ticks, true, true)
    }

    fn record(&mut self, now: u64, client: Client, op: Op, ticks: u64, commit: bool, held: bool) -> Option<String> {
        if ticks < self.threshold {
            return None;
        }
        match self.window_start {
            Some(start) if now.saturating_sub(start) < WINDOW_TICKS => {}
            _ => {
                self.window_start = Some(now);
                self.printed = 0;
            }
        }
        if self.printed >= WINDOW_RECORDS {
            self.suppressed = self.suppressed.saturating_add(1);
            return None;
        }
        self.printed += 1;
        let suppressed = core::mem::take(&mut self.suppressed);
        let client = match client {
            Client::Channel(channel) => format!("{channel}"),
            Client::Server => String::from("fsd"),
        };
        let op = match op {
            Op::Request(code) => format!("{code}"),
            Op::Commit(step) => String::from(step),
        };
        let commit = if commit { "yes" } else { "no" };
        let held = if held { " held=yes" } else { "" };
        Some(format!(
            "FSD SLOW REQUEST client={client} op={op} ticks={ticks} commit={commit}{held} suppressed={suppressed}"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn only_requests_at_or_over_the_threshold_are_reported() {
        let mut slow = Slow::default();
        assert_eq!(slow.observe(100, Client::Channel(3), Op::Request(1), SLOW_TICKS - 1, false), None);
        assert_eq!(
            slow.observe(200, Client::Channel(3), Op::Request(22), SLOW_TICKS, true).as_deref(),
            Some("FSD SLOW REQUEST client=3 op=22 ticks=20 commit=yes suppressed=0")
        );
        assert_eq!(
            slow.observe(300, Client::Server, Op::Commit("commit-done"), 57, true).as_deref(),
            Some("FSD SLOW REQUEST client=fsd op=commit-done ticks=57 commit=yes suppressed=0")
        );
        assert_eq!(
            slow.observe(400, Client::Channel(0), Op::Request(7), 31, false).as_deref(),
            Some("FSD SLOW REQUEST client=0 op=7 ticks=31 commit=no suppressed=0")
        );
        assert_eq!(
            slow.observe(500, Client::Server, Op::Commit("commit-write"), 21, false).as_deref(),
            Some("FSD SLOW REQUEST client=fsd op=commit-write ticks=21 commit=no suppressed=0")
        );
        assert_eq!(
            slow.observe_held(600, Client::Channel(4), Op::Request(2), 90).as_deref(),
            Some("FSD SLOW REQUEST client=4 op=2 ticks=90 commit=yes held=yes suppressed=0")
        );
        assert_eq!(slow.observe_held(700, Client::Channel(4), Op::Request(2), 3), None);
    }

    #[test]
    fn a_burst_is_bounded_per_window_and_counted_on_the_next_line() {
        let mut slow = Slow::default();
        // A flood: a slow request every tick for three windows.
        let lines: Vec<(u64, String)> = (0..3 * WINDOW_TICKS)
            .filter_map(|now| slow.observe(now, Client::Channel(1), Op::Request(2), 40, true).map(|l| (now, l)))
            .collect();
        assert_eq!(lines.len(), 3 * WINDOW_RECORDS as usize, "{lines:?}");
        for window in 0..3u64 {
            let start = window * WINDOW_TICKS;
            let inside: Vec<_> = lines.iter().filter(|(now, _)| (start..start + WINDOW_TICKS).contains(now)).collect();
            assert_eq!(inside.len(), WINDOW_RECORDS as usize);
            let held = if window == 0 { 0 } else { WINDOW_TICKS - WINDOW_RECORDS as u64 };
            assert!(inside[0].1.ends_with(&format!("suppressed={held}")), "{:?}", inside[0]);
            assert!(inside[1..].iter().all(|(_, l)| l.ends_with("suppressed=0")));
        }
        // Quiet requests in between neither print nor open a window.
        let mut slow = Slow::default();
        assert!(slow.observe(0, Client::Server, Op::Commit("flush"), 25, true).is_some());
        for now in 1..5000 {
            assert_eq!(slow.observe(now, Client::Channel(2), Op::Request(3), 1, false), None);
        }
    }
}
