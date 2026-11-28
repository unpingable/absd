//! Session-local foreground keyboard fence. This owns no descriptor and never
//! observes or drains data stdin. Callers supply nondestructive FIFO evidence
//! under the producer fence, and service exits/control before writing keys.

pub const TRANSITION_TICKS: u64 = 60_000;
pub const MAX_FRAMED_KEYS: usize = 512;
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
pub const MAX_KEY_PAYLOAD: usize = 32;
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
pub const CONTROL_HEADROOM: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase { Cooked, Acquiring, Keys, Restoring, Ended }

/// Child identity, lease generation and request correlation are separate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease { pub child: u64, pub generation: u64, pub correlation: u64 }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal { PendingInput, Busy, Nonterminal, Stale, Unknown }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
pub enum QueueError { Inactive, Payload, Full }

pub struct Producer {
    phase: Phase,
    lease: Option<Lease>,
    retired: u64,
    focused: bool,
    deadline: u64,
    keys: [u8; MAX_FRAMED_KEYS],
    queued: usize,
}

impl Default for Producer {
    fn default() -> Self {
        Self { phase: Phase::Cooked, lease: None, retired: 0, focused: true,
            deadline: 0, keys: [0; MAX_FRAMED_KEYS], queued: 0 }
    }
}

impl Producer {
    pub fn phase(&self) -> Phase { self.phase }
    pub fn lease(&self) -> Option<Lease> { self.lease }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn retired_generation(&self) -> u64 { self.retired }
    pub fn keys_enabled(&self) -> bool { self.phase == Phase::Keys && self.focused }
    /// Enter the preserving fence only after the actual terminal producer and
    /// all of its ordinary writer queues attest empty. No input is discarded.
    pub fn prepare(&mut self, lease: Lease, terminal: bool, producer_empty: bool, now: u64) -> Result<(), Refusal> {
        if self.phase != Phase::Cooked { return Err(Refusal::Busy); }
        if lease.child == 0 || lease.generation <= self.retired || lease.correlation == 0 { return Err(Refusal::Stale); }
        if !terminal { return Err(Refusal::Nonterminal); }
        if !producer_empty { return Err(Refusal::PendingInput); }
        if !self.focused { return Err(Refusal::Busy); }
        self.phase = Phase::Acquiring;
        self.lease = Some(lease);
        self.deadline = now.saturating_add(TRANSITION_TICKS);
        Ok(())
    }
    /// The caller observes the original terminal FIFO nondestructively while
    /// ordinary input remains fenced. Unknown evidence never means empty.
    pub fn ready(&mut self, lease: Lease, fifo_empty: Result<bool, ()>, child_live: bool, now: u64) -> Result<(), Refusal> {
        let matches = self.lease.is_some_and(|current| current.child == lease.child
            && current.generation == lease.generation && lease.correlation >= current.correlation);
        if self.phase != Phase::Acquiring || !matches || lease.generation <= self.retired {
            return Err(Refusal::Stale);
        }
        self.lease = Some(lease);
        let refusal = if !child_live { Some(Refusal::Stale) }
            else { match fifo_empty { Ok(true) => None, Ok(false) => Some(Refusal::PendingInput), Err(()) => Some(Refusal::Unknown) } };
        if let Some(reason) = refusal {
            self.retire(lease, now);
            return Err(reason);
        }
        self.phase = Phase::Keys;
        Ok(())
    }
    /// Retirement belongs to a child+generation, not the acquire request's
    /// correlation. The newest retirement request identifies its own reply.
    /// Repeated requests cannot restart the restoration deadline.
    pub fn retire(&mut self, lease: Lease, now: u64) -> bool {
        let Some(current) = self.lease else { return false; };
        if current.child != lease.child || current.generation != lease.generation || lease.correlation < current.correlation
            || !matches!(self.phase, Phase::Acquiring | Phase::Keys | Phase::Restoring) { return false; }
        if self.phase != Phase::Restoring { self.deadline = now.saturating_add(TRANSITION_TICKS); }
        self.retired = self.retired.max(lease.generation);
        self.lease = Some(lease);
        self.phase = Phase::Restoring;
        self.keys.fill(0); self.queued = 0;
        true
    }
    pub fn restored(&mut self, lease: Lease) -> bool {
        if self.phase != Phase::Restoring || self.lease != Some(lease) { return false; }
        self.phase = Phase::Cooked; self.lease = None;
        true
    }
    /// Human think time in Keys has no deadline. Unknown transitional mode
    /// closes this conversation; the transport owner resets locally and must
    /// not announce delivery of RESTORED to a dead peer or emit a new prompt.
    pub fn tick(&mut self, now: u64) -> bool {
        if matches!(self.phase, Phase::Acquiring | Phase::Restoring) && now >= self.deadline {
            self.end(); true
        } else { false }
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn set_focus(&mut self, focused: bool, now: u64) {
        self.focused = focused;
        if !focused && self.phase == Phase::Acquiring
            && let Some(lease) = self.lease { self.retire(lease, now); }
    }
    /// The child gave up its endpoint: its lease is retired locally (no
    /// RESTORED can come) and ordinary cooked delivery resumes, with any
    /// input the fence held still queued. Unlike `end`, the session goes on.
    pub fn released(&mut self) {
        if let Some(lease) = self.lease { self.retired = self.retired.max(lease.generation); }
        self.keys.fill(0); self.queued = 0; self.lease = None; self.phase = Phase::Cooked;
    }
    pub fn end(&mut self) {
        if let Some(lease) = self.lease { self.retired = self.retired.max(lease.generation); }
        self.keys.fill(0); self.queued = 0; self.lease = None; self.phase = Phase::Ended;
    }
    /// `external_framed` includes actual unread pipe bytes and every other
    /// writer queue. Dequeuing bytes here is not acknowledgement by the child.
    /// Callers must observe those bytes again in that outside count.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn queue_key_frame(&mut self, lease: Lease, frame: &[u8], payload_len: usize, external_framed: usize) -> Result<(), QueueError> {
        if !self.keys_enabled() || self.lease != Some(lease) { return Err(QueueError::Inactive); }
        if payload_len == 0 || payload_len > MAX_KEY_PAYLOAD || frame.len() < payload_len { return Err(QueueError::Payload); }
        if frame.len() > MAX_FRAMED_KEYS.saturating_sub(self.queued).saturating_sub(external_framed) { return Err(QueueError::Full); }
        self.keys[self.queued..self.queued + frame.len()].copy_from_slice(frame);
        self.queued += frame.len(); Ok(())
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn key_bytes(&self) -> &[u8] { &self.keys[..self.queued] }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn consume_key_bytes(&mut self, n: usize) {
        let n = n.min(self.queued);
        self.keys.copy_within(n..self.queued, 0);
        self.queued -= n; self.keys[self.queued..].fill(0);
    }
    /// Nonblocking writer allowance. The owner additionally caps its write
    /// to the real descriptor's immediate availability; it must never wait.
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn key_write_limit(&self, pipe_free: usize) -> usize {
        if self.keys_enabled() { self.queued.min(pipe_free.saturating_sub(CONTROL_HEADROOM)) } else { 0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn lease(child: u64, generation: u64, correlation: u64) -> Lease { Lease { child, generation, correlation } }
    fn active() -> (Producer, Lease) {
        let mut p = Producer::default(); let l = lease(90, 1, 400);
        p.prepare(l, true, true, 0).unwrap(); p.ready(l, Ok(true), true, 1).unwrap(); (p, l)
    }
    #[test] fn pending_input_refuses_without_changing_cooked_mode() {
        let mut p = Producer::default();
        assert_eq!(p.prepare(lease(90, 1, 400), true, false, 1), Err(Refusal::PendingInput));
        assert_eq!(p.phase(), Phase::Cooked); assert_eq!(p.retired_generation(), 0);
        assert_eq!(p.prepare(lease(90, 1, 400), false, true, 1), Err(Refusal::Nonterminal));
        assert_eq!(p.phase(), Phase::Cooked);
    }
    #[test] fn failed_post_fence_checks_restore_before_cooked_refusal() {
        for evidence in [Ok(false), Err(())] {
            let mut p = Producer::default(); let l = lease(90, 1, 400);
            p.prepare(l, true, true, 1).unwrap();
            assert_eq!(p.ready(l, evidence, true, 2), Err(if evidence.is_ok() { Refusal::PendingInput } else { Refusal::Unknown }));
            assert_eq!(p.phase(), Phase::Restoring);
            assert_eq!(p.prepare(lease(90, 2, 401), true, true, 3), Err(Refusal::Busy));
            assert!(p.restored(l)); assert_eq!(p.phase(), Phase::Cooked);
        }
    }
    #[test] fn retirement_dominates_ready_and_child_identity_does_not_retire_lease() {
        let mut p = Producer::default(); let l = lease(900, 1, 400);
        p.prepare(l, true, true, 1).unwrap();
        assert!(!p.retire(lease(9999, 9999, 500), 2)); assert_eq!(p.retired_generation(), 0);
        assert!(p.retire(l, 3)); assert_eq!(p.retired_generation(), 1);
        assert_eq!(p.ready(l, Ok(true), true, 4), Err(Refusal::Stale));
        assert!(p.restored(l));
        assert_eq!(p.prepare(l, true, true, 5), Err(Refusal::Stale));
        let next = lease(900, 2, 401); p.prepare(next, true, true, 5).unwrap();
        assert_eq!(p.ready(lease(900, 2, 400), Ok(true), true, 6), Err(Refusal::Stale));
        assert_eq!(p.phase(), Phase::Acquiring);
        p.ready(next, Ok(true), true, 7).unwrap(); assert!(p.keys_enabled());
    }
    #[test] fn only_transitions_have_deadlines_and_repeated_retire_cannot_extend_them() {
        let (mut p, l) = active(); assert!(!p.tick(u64::MAX)); assert!(p.keys_enabled());
        assert!(p.retire(l, 100)); assert!(p.retire(l, 50_000));
        assert!(!p.tick(60_099)); assert!(p.tick(60_100)); assert_eq!(p.phase(), Phase::Ended);
        assert!(!p.restored(l)); assert!(!p.keys_enabled());
    }
    #[test] fn focus_suspends_active_keys_but_cancels_pending_acquire() {
        let (mut p, l) = active(); p.set_focus(false, 2); assert!(!p.keys_enabled());
        assert_eq!(p.phase(), Phase::Keys); p.set_focus(true, 3); assert!(p.keys_enabled());
        p.retire(l, 4); p.restored(l); let next = lease(90, 2, 401);
        p.prepare(next, true, true, 5).unwrap(); p.set_focus(false, 6);
        assert_eq!(p.phase(), Phase::Restoring);
        assert_eq!(p.ready(next, Ok(true), true, 7), Err(Refusal::Stale));
    }
    #[test] fn all_framed_bytes_count_and_control_headroom_survives_nonreader() {
        let (mut p, l) = active(); let frame = [b'k'; 60];
        // The wire's 28-byte header plus its largest 32-byte payload.
        for _ in 0..8 { p.queue_key_frame(l, &frame, 32, 0).unwrap(); }
        assert_eq!(p.key_bytes().len(), 480);
        assert_eq!(p.queue_key_frame(l, &frame, 32, 0), Err(QueueError::Full));
        assert_eq!(p.queue_key_frame(l, &frame, 33, 0), Err(QueueError::Payload));
        p.queue_key_frame(l, &[b's'; 32], 4, 0).unwrap();
        assert_eq!(p.key_write_limit(64), 0); assert_eq!(p.key_write_limit(80), 16);
        p.consume_key_bytes(60); assert_eq!(p.key_bytes().len(), 452);
        assert_eq!(p.queue_key_frame(l, &frame, 32, 60), Err(QueueError::Full));
        assert!(p.retire(l, 2)); assert!(p.key_bytes().is_empty());
        assert!(p.restored(l)); assert_eq!(p.phase(), Phase::Cooked);
    }
    #[test] fn dead_child_after_fence_never_enters_keys_and_dead_peer_never_claims_restored() {
        let mut p = Producer::default(); let l = lease(90, 1, 400);
        p.prepare(l, true, true, 0).unwrap(); assert_eq!(p.ready(l, Ok(true), false, 1), Err(Refusal::Stale));
        assert_eq!(p.phase(), Phase::Restoring); p.end(); assert_eq!(p.phase(), Phase::Ended);
        assert!(!p.restored(l)); assert!(p.key_bytes().is_empty());
    }
    #[test] fn each_transition_may_use_a_fresh_request_correlation() {
        let mut p = Producer::default(); let prepare = lease(90, 1, 400);
        p.prepare(prepare, true, true, 0).unwrap();
        let commit = lease(90, 1, 401); p.ready(commit, Ok(true), true, 1).unwrap();
        assert_eq!(p.lease(), Some(commit));
        let retire = lease(90, 1, 402); assert!(p.retire(retire, 2));
        assert!(!p.restored(commit)); assert!(p.restored(retire));
        assert_eq!(p.ready(commit, Ok(true), true, 3), Err(Refusal::Stale));
        assert_eq!(p.prepare(prepare, true, true, 3), Err(Refusal::Stale));
    }
}
