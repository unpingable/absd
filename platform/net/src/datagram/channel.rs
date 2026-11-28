//! Bounded stream framing for one endpoint capability. Exactly one request
//! is in flight. The adapter makes at most one <=256 byte pipe transfer per
//! call; an incomplete request or blocked response expires after 250 ms.

use super::*;

pub const FRAME_TIMEOUT_MS: u64 = 250;
const MAX_TRANSACTION_MS: u64 = 10_000;

pub trait Pipe {
    /// Nonblocking or bounded to one timer tick. None means no progress;
    /// zero or Err means EOF/failure. Never return more than buffer.len().
    fn read(&mut self, buffer: &mut [u8]) -> Result<Option<usize>, i64>;
    /// Appnet client reply reads can wait within the remaining frame budget.
    /// Other transports keep their existing individual read behavior.
    fn read_reply(&mut self, buffer: &mut [u8], remaining_ms: u64) -> Result<Option<usize>, i64> {
        if remaining_ms == 0 {
            return Err(-110);
        }
        self.read(buffer)
    }
    fn write(&mut self, buffer: &[u8]) -> Result<Option<usize>, i64>;
    fn now_ms(&self) -> u64;
}

/// One bounded client transaction. A lost reply never retries SEND: its
/// remote effect is unknown. Partial/error streams must be discarded.
pub fn transact<P: Pipe>(
    pipe: &mut P,
    request: &[u8],
    reply: &mut [u8; MAX_MESSAGE],
    timeout_ms: u64,
) -> Result<usize, i64> {
    transact_versioned(pipe, request, reply, timeout_ms, VERSION, 0)
}

/// Internal typed-header reuse; existing v1 callers retain their exact bytes.
pub(crate) fn transact_versioned<P: Pipe>(
    pipe: &mut P,
    request: &[u8],
    reply: &mut [u8; MAX_MESSAGE],
    timeout_ms: u64,
    version: u8,
    family: u8,
) -> Result<usize, i64> {
    transact_with_transfer_limit::<P, 256, false>(pipe, request, reply, timeout_ms, version, family)
}

/// Appnet can offer larger slices and wait for its reply. Issuer polling
/// and every legacy datagram and stream limit stay unchanged.
pub(crate) fn transact_with_transfer_limit<P: Pipe, const TRANSFER: usize, const WAIT_REPLY: bool>(
    pipe: &mut P,
    request: &[u8],
    reply: &mut [u8; MAX_MESSAGE],
    timeout_ms: u64,
    version: u8,
    family: u8,
) -> Result<usize, i64> {
    if !(12..=MAX_MESSAGE).contains(&request.len()) || timeout_ms == 0 || timeout_ms > MAX_TRANSACTION_MS {
        return Err(-22);
    }
    let end = pipe.now_ms().checked_add(timeout_ms).ok_or(-22i64)?;
    let prefix = (request.len() as u16).to_be_bytes();
    let mut scratch = [0; TRANSFER];
    let request_parts = if WAIT_REPLY {
        // Appnet can send the length and the first body bytes together.
        // The legacy transport still writes the length separately.
        let body_bytes = request.len().min(TRANSFER - prefix.len());
        let first_len = prefix.len() + body_bytes;
        scratch[..prefix.len()].copy_from_slice(&prefix);
        scratch[prefix.len()..first_len].copy_from_slice(&request[..body_bytes]);
        [&scratch[..first_len], &request[body_bytes..]]
    } else {
        [&prefix[..], request]
    };
    for bytes in request_parts {
        let mut at = 0;
        while at < bytes.len() {
            if pipe.now_ms() >= end {
                return Err(-110);
            }
            match pipe.write(&bytes[at..(at + TRANSFER).min(bytes.len())])? {
                Some(n) if n > 0 && n <= (bytes.len() - at).min(TRANSFER) => at += n,
                None => {}
                _ => return Err(-5),
            }
        }
    }
    let mut prefix = [0; 2];
    let mut wanted = 2;
    let mut at = 0;
    loop {
        let now = pipe.now_ms();
        if now >= end {
            return Err(-110);
        }
        let target: &mut [u8] = if wanted != 2 {
            &mut reply[..wanted]
        } else if WAIT_REPLY {
            // The request has been sent, so its scratch can hold the
            // reply length and whatever body bytes are already available.
            &mut scratch
        } else {
            &mut prefix
        };
        let room = (target.len() - at).min(TRANSFER);
        let slice = &mut target[at..at + room];
        let remaining = end - now;
        let read = if WAIT_REPLY {
            pipe.read_reply(slice, remaining)
        } else {
            pipe.read(slice)
        };
        match read? {
            Some(n) if n > 0 && n <= room => at += n,
            None if WAIT_REPLY && remaining == 1 => return Err(-110),
            None => {}
            _ => return Err(-5),
        }
        if wanted == 2 && at >= 2 {
            let length = if WAIT_REPLY { [scratch[0], scratch[1]] } else { prefix };
            wanted = u16::from_be_bytes(length) as usize;
            if !(12..=MAX_MESSAGE).contains(&wanted) {
                return Err(-22);
            }
            at -= 2;
            if WAIT_REPLY {
                // Appnet has exactly one reply outstanding. Surplus bytes
                // returned with its prefix cannot belong to this frame.
                if at > wanted {
                    return Err(-22);
                }
                reply[..at].copy_from_slice(&scratch[2..2 + at]);
            }
        }
        if wanted != 2 && at == wanted {
            if WAIT_REPLY && pipe.now_ms() >= end {
                return Err(-110);
            }
            if reply[0] != version || reply[1] != request[1] || reply[3] != family {
                return Err(-22);
            }
            return Ok(wanted);
        }
    }
}

pub struct Channel {
    session: Session,
    input: [u8; MAX_MESSAGE + 2],
    used: usize,
    wanted: usize,
    output: [u8; MAX_MESSAGE + 2],
    sent: usize,
    pending: usize,
    deadline: Option<u64>,
    live: bool,
}

impl Channel {
    pub fn grant<S: Service>(stack: &mut S, grant: Grant) -> Result<Self, Error> {
        Ok(Self {
            session: Session::grant(stack, grant)?,
            input: [0; MAX_MESSAGE + 2],
            used: 0,
            wanted: 2,
            output: [0; MAX_MESSAGE + 2],
            sent: 0,
            pending: 0,
            deadline: None,
            live: true,
        })
    }

    pub fn revoke<S: Service>(&mut self, stack: &mut S) {
        self.session.revoke(stack);
        self.live = false;
        self.pending = 0;
        self.used = 0;
    }

    pub fn live(&self) -> bool {
        self.live
    }

    /// Returns whether the channel remains usable. At false the owner must
    /// drop both pipe ends, and reap/stop its consumer under existing policy.
    pub fn poll<S: Service, P: Pipe>(&mut self, stack: &mut S, pipe: &mut P) -> bool {
        if !self.live {
            return false;
        }
        let now = pipe.now_ms();
        if self.deadline.is_some_and(|end| now >= end) {
            self.revoke(stack);
            return false;
        }
        if self.pending != 0 {
            let end = (self.sent + 256).min(self.pending);
            match pipe.write(&self.output[self.sent..end]) {
                Ok(Some(n)) if n > 0 && n <= end - self.sent => {
                    self.sent += n;
                    if self.sent == self.pending {
                        self.pending = 0;
                        self.sent = 0;
                        self.deadline = None;
                    }
                }
                Ok(None) => {}
                _ => self.revoke(stack),
            }
            return self.live;
        }
        let end = (self.used + 256).min(self.wanted);
        match pipe.read(&mut self.input[self.used..end]) {
            Ok(Some(n)) if n > 0 && n <= end - self.used => {
                if self.used == 0 {
                    self.deadline = now.checked_add(FRAME_TIMEOUT_MS);
                }
                if self.deadline.is_none() {
                    self.revoke(stack);
                    return false;
                }
                self.used += n;
                if self.used == 2 && self.wanted == 2 {
                    let length = u16::from_be_bytes(self.input[..2].try_into().unwrap()) as usize;
                    if !(12..=MAX_MESSAGE).contains(&length) {
                        self.revoke(stack);
                        return false;
                    }
                    self.wanted = length + 2;
                }
                if self.used == self.wanted {
                    let mut reply = [0; MAX_MESSAGE];
                    let length = self
                        .session
                        .request(stack, &self.input[2..self.used], &mut reply);
                    self.output[..2].copy_from_slice(&(length as u16).to_be_bytes());
                    self.output[2..2 + length].copy_from_slice(&reply[..length]);
                    self.pending = 2 + length;
                    self.used = 0;
                    self.wanted = 2;
                    self.deadline = now.checked_add(FRAME_TIMEOUT_MS);
                }
            }
            Ok(None) => {}
            _ => self.revoke(stack),
        }
        self.live
    }
}

#[cfg(any(target_os = "absd", test))]
pub(crate) fn read_reply_with_budget(
    bytes: &mut [u8],
    remaining_ms: u64,
    timed: impl FnOnce(&mut [u8], u64) -> Result<usize, i64>,
) -> Result<Option<usize>, i64> {
    if remaining_ms == 0 {
        return Err(-110);
    }
    // Reserve the kernel's trailing wake tick where it fits. The final
    // millisecond uses the legacy one-tick wait so a producer in the same
    // clock bucket can still make progress. The client checks the absolute
    // deadline before accepting a full frame, even if the wait returns late.
    let ticks = (remaining_ms.min(MAX_TRANSACTION_MS) - 1).max(1);
    reply_transfer_result(timed(bytes, ticks))
}

#[cfg(any(target_os = "absd", test))]
fn reply_transfer_result(outcome: Result<usize, i64>) -> Result<Option<usize>, i64> {
    match outcome {
        Ok(n) => Ok(Some(n)),
        Err(-110 | -11) => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(target_os = "absd")]
pub struct KernelPipe {
    pub request_reader: u64,
    pub reply_writer: u64,
}

#[cfg(target_os = "absd")]
impl Pipe for KernelPipe {
    fn read(&mut self, bytes: &mut [u8]) -> Result<Option<usize>, i64> {
        reply_transfer_result(absd_runtime::read_within(self.request_reader, bytes, 1))
    }
    fn read_reply(&mut self, bytes: &mut [u8], remaining_ms: u64) -> Result<Option<usize>, i64> {
        read_reply_with_budget(
            bytes,
            remaining_ms,
            |buffer, ticks| absd_runtime::read_within(self.request_reader, buffer, ticks),
        )
    }
    fn write(&mut self, bytes: &[u8]) -> Result<Option<usize>, i64> {
        match absd_runtime::write_within(self.reply_writer, bytes, 1) {
            Ok(n) => Ok(Some(n)),
            Err(-110 | -11) => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn now_ms(&self) -> u64 {
        absd_runtime::boot_millis()
    }
}

#[cfg(target_os = "absd")]
impl Drop for KernelPipe {
    fn drop(&mut self) {
        let _ = absd_runtime::close(self.request_reader);
        let _ = absd_runtime::close(self.reply_writer);
    }
}

#[cfg(test)]
mod reply_budget_tests {
    use super::read_reply_with_budget;
    use core::cell::Cell;

    #[test]
    fn inclusive_kernel_wake_tick_fits_original_millisecond_deadline() {
        let now = 100u64;
        let start_ms = now * 3_579_000 / 3_579_545;
        let remaining = 5000;
        let wake_tick = Cell::new(now);
        let result = read_reply_with_budget(
            &mut [0; 2],
            remaining,
            |_, timeout| {
                wake_tick.set(now + timeout + 1);
                Err(-110)
            },
        );
        assert_eq!(result, Ok(None));
        assert_eq!(wake_tick.get(), 5100);
        assert_eq!(wake_tick.get() * 3_579_000 / 3_579_545, start_ms + remaining);
    }

    #[test]
    fn final_budget_uses_one_timed_tick_and_preserves_ready_idle_eof_and_error() {
        let last_budget = 1;
        for (transfer, expected) in [
            (Ok(1), Ok(Some(1))),
            (Ok(0), Ok(Some(0))),
            (Err(-11), Ok(None)),
            (Err(-9), Err(-9)),
            (Err(-38), Err(-38)),
        ] {
            assert_eq!(
                read_reply_with_budget(
                    &mut [0; 2],
                    last_budget,
                    |_, ticks| {
                        assert_eq!(ticks, 1);
                        transfer
                    },
                ),
                expected,
            );
        }
    }

    #[test]
    fn oversized_budget_does_not_issue_an_unbounded_kernel_wait() {
        assert_eq!(
            read_reply_with_budget(
                &mut [0; 2],
                u64::MAX,
                |_, ticks| {
                    assert_eq!(ticks, super::MAX_TRANSACTION_MS - 1);
                    Err(-110)
                },
            ),
            Ok(None),
        );
    }

    #[test]
    fn zero_budget_issues_no_transfer() {
        assert_eq!(
            read_reply_with_budget(
                &mut [0; 2],
                0,
                |_, _| panic!("an expired budget cannot start a timed read"),
            ),
            Err(-110),
        );
    }
}
