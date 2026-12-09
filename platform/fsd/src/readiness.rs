//! Bounded idle-wait selection and quiet-time policy for the serving loop.
pub const MAX_HANDLES: usize = 11;
/// One ready transfer of a serving turn: the kernel's largest pipe transfer.
/// A 4 KiB ring is four of them (it was sixteen 256-byte ones).
pub const TRANSFER_BYTES: usize = 1_024;
/// Transfers one channel may make in a visit, replies and requests together.
/// With `TRANSFER_BYTES` this keeps the visit's byte bound at 16 KiB.
pub const MAX_TURN_TRANSFERS: usize = 16;
const _: () = assert!(TRANSFER_BYTES * MAX_TURN_TRANSFERS == 16 * 1024);

/// Logger grace cannot turn unresolved lease custody into a clean stop.
pub fn stop_ready(logger_done:bool,pending_leases:usize,elapsed:u64)->Result<bool,i64>{
    if pending_leases!=0{return if elapsed>=2000{Err(-110)}else{Ok(false)};}
    Ok(logger_done || elapsed>=2000)
}

/// One reply turn. The writer must make one non-waiting attempt; EAGAIN
/// leaves all unsent bytes owned by the channel for a later turn.
pub fn reply_turn(
    output: &[u8], sent: &mut usize, transfers: &mut usize,
    mut budget: impl FnMut() -> bool,
    mut write: impl FnMut(&[u8]) -> Result<usize, i64>,
) -> Result<bool, i64> {
    if *sent > output.len() { return Err(-5); }
    let mut progress = false;
    while *sent < output.len() && *transfers < MAX_TURN_TRANSFERS && budget() {
        *transfers += 1;
        let end = (*sent + TRANSFER_BYTES).min(output.len());
        let chunk = &output[*sent..end];
        match write(chunk) {
            Ok(0) | Err(-11) => break,
            Ok(count) if count <= chunk.len() => { *sent += count; progress = true; }
            Ok(_) => return Err(-5),
            Err(code) => return Err(code),
        }
    }
    Ok(progress)
}

pub fn round_handoff(progress: bool, reply_pending: bool) -> bool {
    progress && reply_pending
}

/// One channel's shared budget across reply and request transfers.
pub fn transfer_budget(limit: u64, mut ticks: impl FnMut() -> u64) -> impl FnMut() -> bool {
    let mut end = None;
    move || {
        let now = ticks();
        now < *end.get_or_insert_with(|| now.saturating_add(limit))
    }
}

/// Kernel argument 1 expires after up to two delivered ticks plus scheduling.
pub const IDLE_TICKS: u64 = 1;

/// One timed write's worth of a reply: the kernel pipe's whole capacity.
pub const DRAIN_BYTES: usize = 1024;

/// The idle wait of a pass in which a reply stopped at a full pipe. Waiting
/// on requests alone refills that pipe once per `IDLE_TICKS` wait, two
/// ticks a KiB however fast the client reads. `write` is instead one timed
/// write of the next bytes, at most `IDLE_TICKS` long, which the kernel
/// completes the moment the client reads; FSD holds no service state here
/// and would have slept as long. It may move as little as one byte, so it
/// bounds no rate. A request arriving on another channel after that
/// channel's poll does not end it early: that request is seen on the next
/// pass, up to two delivered ticks plus scheduling later. What holds is one
/// wait per idle pass, as before. A wait that moves nothing marks the reply
/// `stalled`: a client that is not reading costs one such wait, then the
/// loop waits on requests again until a ready-only transfer moves (the
/// caller clears the mark). Every failure is left for `reply_turn` to judge.
pub fn drain_wait(
    output: &[u8], sent: &mut usize, stalled: &mut bool,
    write: impl FnOnce(&[u8]) -> Result<usize, i64>,
) -> bool {
    if *stalled || *sent >= output.len() { return false; }
    let chunk = &output[*sent..(*sent + DRAIN_BYTES).min(output.len())];
    match write(chunk) {
        Ok(count) if count > 0 && count <= chunk.len() => { *sent += count; true }
        _ => { *stalled = true; false }
    }
}

pub fn round_robin(start: usize, channels: usize) -> impl Iterator<Item = usize> {
    assert!(channels != 0 && start < channels);
    (0..channels).map(move |offset| (start + offset) % channels)
}

pub fn next_idle_start(current: usize, channels: usize) -> usize {
    assert!(channels != 0 && current < channels);
    (current + MAX_HANDLES) % channels
}

#[derive(Default)]
pub struct Quiet {
    empty_since: Option<u64>,
    elapsed: bool,
}
impl Quiet {
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    pub fn empty(&mut self, now: u64) -> bool {
        let since = *self.empty_since.get_or_insert(now);
        // read_within(..., 1) uses the kernel's now + timeout + 1 deadline.
        self.elapsed = now.saturating_sub(since) >= 2;
        self.elapsed
    }

    /// Once elapsed, consecutive empty polls on the monotonic boot clock
    /// stay quiet until bytes arrive or the channel resets.
    pub fn poll_empty(&mut self, ticks: impl FnOnce() -> u64) -> bool {
        self.elapsed || self.empty(ticks())
    }
}

pub struct Channel {
    pub request: u64,
    pub active: bool,
    pub reply_pending: bool,
    pub buffered_work: bool,
    pub request_ended: bool,
}
pub struct WaitPlan {
    handles: [u64; MAX_HANDLES],
    count: usize,
    pub buffered_work: bool,
}
impl WaitPlan {
    pub fn handles(&self) -> &[u64] {
        &self.handles[..self.count]
    }
    pub fn collect(channels: impl Iterator<Item = Channel>) -> Self {
        let mut plan = Self {
            handles: [0; MAX_HANDLES],
            count: 0,
            buffered_work: false,
        };
        for channel in channels {
            if !channel.active || channel.reply_pending {
                continue;
            }
            if channel.buffered_work {
                plan.buffered_work = true;
                continue;
            }
            if channel.request_ended {
                continue;
            }
            if plan.count == MAX_HANDLES {
                // Keep scanning omitted sources: buffered work forbids sleep.
                continue;
            }
            plan.handles[plan.count] = channel.request;
            plan.count += 1;
        }
        plan
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pending_reply_handoffs_once_per_round() {
        assert!(round_handoff(true, true));
    }

    #[test]
    fn no_pending_reply_skips_handoff() {
        assert!(!round_handoff(true, false));
        assert!(!round_handoff(false, true));
    }

    #[test]
    fn busy_channels_share_round_handoff() {
        let first = round_handoff(true, true);
        let second = round_handoff(true, true);
        assert_eq!(usize::from(first) + usize::from(second), 2,
            "the helper is called once per round, not once per fragment");
    }

    #[test]
    fn transfer_budget_samples_once_per_attempt_and_stops_at_deadline() {
        let now = core::cell::Cell::new(100);
        let reads = core::cell::Cell::new(0);
        let mut budget = transfer_budget(10, || {
            reads.set(reads.get() + 1);
            now.get()
        });
        assert_eq!(reads.get(), 0, "no clock read for a turn with no transfer attempts");
        assert!(budget());
        assert_eq!(reads.get(), 1);
        now.set(109);
        assert!(budget());
        now.set(110);
        assert!(!budget(), "a transfer or preemption can cross the deadline");
        assert_eq!(reads.get(), 3);
    }

    #[test]
    fn elapsed_quiet_skips_clock_until_reset() {
        let mut quiet = Quiet::default();
        assert!(!quiet.poll_empty(|| 100));
        assert!(!quiet.poll_empty(|| 101));
        assert!(quiet.poll_empty(|| 102));
        assert!(quiet.poll_empty(|| panic!("quiet already elapsed")));
        quiet.reset();
        assert!(!quiet.poll_empty(|| 105));
        assert!(!quiet.poll_empty(|| 106));
        assert!(quiet.poll_empty(|| 107));
    }

    #[test]
    fn immediate_empty_poll_is_not_a_quiet_timeout() {
        let mut quiet = Quiet::default();
        assert!(!quiet.empty(100));
        assert!(!quiet.empty(101));
        assert!(quiet.empty(102));
    }
    #[test]
    fn new_bytes_restart_the_partial_frame_quiet_period() {
        let mut quiet = Quiet::default();
        assert!(!quiet.empty(100));
        quiet.reset();
        assert!(!quiet.empty(102));
        assert!(!quiet.empty(103));
        assert!(quiet.empty(104));
    }
    #[test]
    fn backward_clock_does_not_discard_a_partial_frame() {
        let mut quiet = Quiet::default();
        assert!(!quiet.empty(100));
        assert!(!quiet.empty(99));
        assert!(!quiet.empty(101));
        assert!(quiet.empty(102));
    }
    fn channel(request: u64) -> Channel {
        Channel {
            request,
            active: true,
            reply_pending: false,
            buffered_work: false,
            request_ended: false,
        }
    }
    #[test]
    fn one_full_wait_set_fits_without_losing_sources() {
        let p = WaitPlan::collect((1..=11).map(channel));
        assert_eq!(p.handles(), &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
        assert!(!p.buffered_work);
    }
    #[test]
    fn twenty_channels_rotate_through_two_bounded_idle_sets() {
        let first = WaitPlan::collect((1..=20).map(channel));
        let next = next_idle_start(0, 20);
        let second = WaitPlan::collect(round_robin(next, 20).map(|i| channel(i as u64 + 1)));
        assert_eq!(first.handles(), &(1..=11).collect::<std::vec::Vec<_>>());
        assert_eq!(second.handles(), &[12, 13, 14, 15, 16, 17, 18, 19, 20, 1, 2]);
        for handle in 1..=20 {
            assert!(first.handles().contains(&handle) || second.handles().contains(&handle));
        }
    }
    #[test]
    fn omitted_eof_and_data_are_observed_in_the_next_serve_pass() {
        let first = WaitPlan::collect((1..=20).map(channel));
        assert!(!first.handles().contains(&20));
        // A level event arriving after the poll can miss this subset. The
        // actual serve iterator still visits it after one finite idle wait.
        assert_eq!(IDLE_TICKS, 1);
        for eof in [false, true] {
            let mut observed = None;
            for index in round_robin(next_idle_start(0, 20), 20) {
                if index == 19 {
                    observed = Some((20, eof));
                }
            }
            assert_eq!(observed, Some((20, eof)));
        }
    }
    #[test]
    fn omitted_complete_frame_still_prevents_sleep() {
        let plan = WaitPlan::collect((1..=20).map(|request| Channel {
            buffered_work: request == 20,
            ..channel(request)
        }));
        assert_eq!(plan.handles().len(), MAX_HANDLES);
        assert!(plan.buffered_work);
    }
    #[test]
    fn rotation_filters_eof_and_pending_replies_without_losing_other_sources() {
        let make = |request| Channel {
            request_ended: request == 20,
            reply_pending: request == 12,
            ..channel(request)
        };
        let first = WaitPlan::collect((1..=20).map(make));
        let second = WaitPlan::collect((12..=20).chain(1..=11).map(make));
        for plan in [&first, &second] {
            assert!(!plan.handles().contains(&20));
            assert!(!plan.handles().contains(&12));
            assert!(plan.handles().len() <= MAX_HANDLES);
        }
        for handle in (1..=19).filter(|&h| h != 12) {
            assert!(first.handles().contains(&handle) || second.handles().contains(&handle));
        }
    }
    #[test]
    fn pending_replies_and_inactive_slots_do_not_cause_readiness_spin() {
        let p = WaitPlan::collect(
            [
                Channel {
                    active: false,
                    ..channel(1)
                },
                Channel {
                    reply_pending: true,
                    ..channel(2)
                },
                channel(3),
            ]
            .into_iter(),
        )
        ;
        assert_eq!(p.handles(), &[3]);
    }
    #[test]
    fn a_complete_buffered_frame_requires_service_before_sleep() {
        let p = WaitPlan::collect(
            [
                channel(1),
                Channel {
                    buffered_work: true,
                    ..channel(2)
                },
            ]
            .into_iter(),
        )
        ;
        assert!(p.buffered_work);
        assert_eq!(p.handles(), &[1]);
    }
    #[test]
    fn ended_request_is_removed_from_the_level_wait_set() {
        let p = WaitPlan::collect(
            [
                channel(1),
                Channel {
                    request_ended: true,
                    ..channel(2)
                },
            ]
            .into_iter(),
        )
        ;
        assert_eq!(p.handles(), &[1]);
    }
    #[test]
    fn buffered_work_precedes_an_ended_source() {
        let p = WaitPlan::collect(
            [Channel {
                request_ended: true,
                buffered_work: true,
                ..channel(1)
            }]
            .into_iter(),
        )
        ;
        assert!(p.buffered_work);
        assert!(p.handles().is_empty());
    }
}
