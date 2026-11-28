//! Init's record of refused service appends (diag-231 G8b). A record init
//! attempted but the kernel refused was not written; init says so on its
//! console instead of discarding the result. Each distinct (service, code)
//! is reported once per boot, so a refusing kernel cannot flood the console.
//! If the table is full, every further refusal is reported: never silence.
use core::fmt::Write;

pub const SLOTS: usize = 16;

pub struct Refusals {
    seen: [(u64, i64); SLOTS],
    len: usize,
    /// Console writes of a refusal notice that failed; each is retried.
    pub failed_writes: u64,
}
impl Refusals {
    pub const fn new() -> Self {
        Self {
            seen: [(0, 0); SLOTS],
            len: 0,
            failed_writes: 0,
        }
    }
    /// Formats the console line for this refusal unless it has already been
    /// reported. Nothing is marked: call `reported` only once the line was
    /// written, so a failed console write leaves the pair to report again.
    pub fn unreported(&self, service: u64, code: i64, line: &mut impl Write) -> bool {
        if self.seen[..self.len].contains(&(service, code)) {
            return false;
        }
        let _ = writeln!(
            line,
            "init: service append refused service={service} code={code}"
        );
        true
    }
    /// The line was written. Past the bounded table nothing is marked, so
    /// every further refusal is reported: never silence.
    pub fn reported(&mut self, service: u64, code: i64) {
        if self.len < SLOTS && !self.seen[..self.len].contains(&(service, code)) {
            self.seen[self.len] = (service, code);
            self.len += 1;
        }
    }
}
