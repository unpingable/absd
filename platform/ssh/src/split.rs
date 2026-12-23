//! Stable side of the bounded transport interface.
#![allow(clippy::result_unit_err)]
use crate::transport_wire::*;
use absd_fsd::{generation::Peer, session::Owner, settlement::Ledger};
use std::{cell::Cell, collections::VecDeque, rc::Rc};
use sunset::{ChanData, ChanFail};

pub enum Admission {
    Selected,
    Unadmitted,
    MissingCut,
}

/// Three CONTROL exchanges, at most 50 ticks each. Only the exact
/// acknowledgement opens a generation. Until then no Init has been sent.
pub fn admit(
    sessions: &mut Owner,
    settled: &mut Option<Ledger>,
    g: u64,
    mut exchange: impl FnMut(absd_fsd::proto::Frame, u64) -> Result<(i64, Vec<u8>), i64>,
) -> Admission {
    if g == 1 {
        return Admission::Selected;
    }
    let Some(cut) = settled
        .as_ref()
        .filter(|cut| cut.outcome() == absd_fsd::settlement::Outcome::Complete)
    else {
        return Admission::MissingCut;
    };
    for _ in 0..absd_fsd::settlement::SUCCESSOR_ATTEMPTS {
        if sessions
            .successor(cut, g, |frame| exchange(frame, 50))
            .is_ok()
        {
            *settled = None;
            return Admission::Selected;
        }
    }
    Admission::Unadmitted
}

pub fn lost(sessions: &mut Owner, peer: Peer, retire: impl FnOnce()) -> Result<Ledger, i64> {
    let ledger = sessions.seal(peer);
    retire();
    ledger
}

/// The runtime's answer on a CONTROL channel it fenced. A timed-out
/// exchange leaves the channel fenced until that exact conversation is
/// reconciled. A transport failure requires a replacement pair.
const CONTROL_FENCED: i64 = -116;

/// One settlement read (inventory or receipt) on CONTROL. A reply later
/// than `ticks`, its own or any other CONTROL caller's, fences the channel
/// and every later read would be refused until the settlement interval
/// expires. Settle the saved conversation first, without submitting a new
/// operation, then read again. The reads replay an immutable cut, so the
/// late reply is discarded and the same index is asked again. A blocked
/// exact client or missing saved exchange needs a verified standby swap.
/// Silence or a live owner never authorizes replacement. Only the ledger
/// read is repeated, never the request that fenced CONTROL.
pub fn settlement_exchange(
    frame: Vec<u8>,
    ticks: u64,
    mut request: impl FnMut(Vec<u8>, u64) -> Result<(i64, Vec<u8>), i64>,
    reconcile: impl FnOnce(u64) -> Result<(i64, Vec<u8>), i64>,
    rebind: impl FnOnce() -> Result<(), i64>,
) -> Result<(i64, Vec<u8>), i64> {
    use absd_fsd::proto::{HEADER, TRAILER, op};
    if frame.len() != HEADER + 3 + absd_fsd::generation::SIZE + TRAILER
        || !matches!(frame[HEADER..HEADER + 2], [op::SESSION_SEAL, 0 | 1])
    {
        return Err(-22);
    }
    match request(frame.clone(), ticks) {
        Err(CONTROL_FENCED) => {
            match reconcile(ticks) {
                Ok(_) => {}
                Err(CONTROL_FENCED | -22) => rebind()?,
                Err(code) => return Err(code),
            }
            request(frame, ticks)
        }
        other => other,
    }
}

/// One settlement interval, matching init's SSH settlement bound.
pub const SETTLEMENT_TICKS: u64 = 30_000;

/// Both edges of a bounded FSD exchange must be inside the original
/// interval. Partial inventory and per-member receipts never rearm it.
pub fn settlement(
    fenced: u64,
    now: u64,
    step: impl FnOnce() -> bool,
    clock: impl FnOnce() -> u64,
) -> Option<bool> {
    let deadline = fenced.checked_add(SETTLEMENT_TICKS)?;
    if now < fenced || now >= deadline {
        return None;
    }
    let complete = step();
    let after = clock();
    (after >= now && after < deadline).then_some(complete)
}

/// #384: the wait before a held settlement re-arms. It starts short and
/// doubles to a cap; each re-arm opens one full interval first.
pub const HOLD_FIRST_WAIT: u64 = 1_000;
pub const HOLD_MAX_WAIT: u64 = 30_000;

/// A settlement whose interval ended unconfirmed. The owner keeps the same
/// sealed ledger (the old custody: the frozen FSD seal, legacy bindings and
/// accounted rows) and never releases or re-binds it here. Init keeps SSH
/// offline with no successor until this same ledger completes.
pub struct Hold {
    /// None once no later interval fits the clock.
    next: Option<u64>,
    wait: u64,
}
impl Hold {
    pub fn begin(now: u64) -> Self {
        Self {
            next: Some(now.saturating_add(HOLD_FIRST_WAIT)),
            wait: HOLD_FIRST_WAIT,
        }
    }
    /// The start of a fresh interval for the same ledger, once the wait has
    /// passed. Explicit, never a silent widening of the old interval.
    pub fn rearm(&mut self, now: u64) -> Option<u64> {
        if now < self.next? {
            return None;
        }
        self.wait = self.wait.saturating_mul(2).min(HOLD_MAX_WAIT);
        self.next = now.checked_add(SETTLEMENT_TICKS + self.wait);
        Some(now)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settle {
    /// Inside an interval, not complete yet.
    Pending,
    /// The interval just ended unconfirmed: the hold begins.
    Held,
    /// Held, waiting before the next interval. Nothing is sent.
    Waiting,
    /// Held, and a fresh interval for the same ledger begins now.
    Rearmed,
    Complete,
}
impl Settle {
    /// Witnesses count only from a pass whose both edges were inside an
    /// interval. A step that completed but ended late is not evidence.
    pub fn counts(self) -> bool {
        matches!(self, Settle::Pending | Settle::Complete)
    }
}

/// One owner pass of settlement, holding instead of giving up. `step`
/// runs only inside an interval; outside one, nothing is sent.
pub fn settle_or_hold(
    fenced: &mut u64,
    hold: &mut Option<Hold>,
    now: u64,
    step: impl FnOnce() -> bool,
    clock: impl FnOnce() -> u64,
) -> Settle {
    match settlement(*fenced, now, step, clock) {
        Some(true) => Settle::Complete,
        Some(false) => Settle::Pending,
        None => match hold {
            None => {
                *hold = Some(Hold::begin(now));
                Settle::Held
            }
            Some(hold) => match hold.rearm(now) {
                Some(start) => {
                    *fenced = start;
                    Settle::Rearmed
                }
                None => Settle::Waiting,
            },
        },
    }
}

/// Qualification-only forcing of an unreconcilable CONTROL fence for the
/// worker's settlement reads (#384 native plan). Compiled only with the
/// `fault-qualification` feature and configured only at build time through
/// `ABSD_SSHD_FORCE_FENCE=SCOPE:TICKS` (scope `all` or `receipts`; ticks 0
/// means for the life of the hold). `rebind:0` instead fails one real
/// receipt read on the private pair. A production build has neither this
/// code nor [`forced_fence::MARKER`]; scripts/check-sshd-fault.py and
/// served_kernel.py refuse an ordinary build whose sshd carries it.
#[cfg(feature = "fault-qualification")]
pub mod forced_fence {
    pub const MARKER: &str = "SSHD QUALIFICATION FORCED CONTROL FENCE";
    const RECEIPT: u8 = 1;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Scope {
        /// Every settlement read: the file server never sees the seal.
        All,
        /// Receipt reads only: the seal forms, its receipts never arrive.
        Receipts,
        Rebind,
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Spec {
        pub scope: Scope,
        pub ticks: u64,
    }
    pub fn parse(text: &str) -> Option<Spec> {
        let (scope, ticks) = text.split_once(':')?;
        let scope = match scope {
            "all" => Scope::All,
            "receipts" => Scope::Receipts,
            "rebind" if ticks == "0" => Scope::Rebind,
            _ => return None,
        };
        if ticks.is_empty() || !ticks.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(Spec {
            scope,
            ticks: ticks.parse().ok()?,
        })
    }
    /// The build's spec. A set but malformed value is a build error that
    /// surfaces at worker start, never a silent ordinary run.
    pub fn configured() -> Option<Spec> {
        from_build(option_env!("ABSD_SSHD_FORCE_FENCE"))
    }
    /// The build's value: absent is no fence; malformed stops the worker.
    pub fn from_build(text: Option<&str>) -> Option<Spec> {
        text.map(|text| parse(text).unwrap_or_else(|| panic!("{MARKER}: bad spec {text:?}")))
    }
    pub struct Forced {
        spec: Spec,
        until: Option<u64>,
        injected: std::cell::Cell<bool>,
    }
    impl Forced {
        pub fn begin(spec: Spec, fenced: u64) -> Self {
            Self {
                spec,
                injected: std::cell::Cell::new(false),
                until: (spec.ticks != 0).then(|| fenced.saturating_add(spec.ticks)),
            }
        }
        pub fn inject_read_error(&self, frame: &[u8]) -> bool {
            self.spec.scope == Scope::Rebind
                && frame.get(absd_fsd::proto::HEADER + 1) == Some(&RECEIPT)
                && !self.injected.replace(true)
        }
        pub fn applies(&self, frame: &[u8], now: u64) -> bool {
            if self.until.is_some_and(|until| now >= until) {
                return false;
            }
            match self.spec.scope {
                Scope::Rebind => false,
                Scope::All => true,
                Scope::Receipts => frame.get(absd_fsd::proto::HEADER + 1) == Some(&RECEIPT),
            }
        }
    }
}

/// The worker's settlement read in a qualification build. When the forced
/// fence applies, the read takes the ordinary reconciling path against a
/// channel that is fenced (-116) and cannot be reconciled (-22): nothing
/// reaches CONTROL. Otherwise it is [`settlement_exchange`] unchanged.
#[cfg(feature = "fault-qualification")]
pub fn qualification_exchange(
    forced: Option<&forced_fence::Forced>,
    now: u64,
    frame: Vec<u8>,
    ticks: u64,
    request: impl FnMut(Vec<u8>, u64) -> Result<(i64, Vec<u8>), i64>,
    reconcile: impl FnOnce(u64) -> Result<(i64, Vec<u8>), i64>,
    rebind: impl FnOnce() -> Result<(), i64>,
) -> Result<(i64, Vec<u8>), i64> {
    match forced {
        Some(forced) if forced.applies(&frame, now) => settlement_exchange(
            frame,
            ticks,
            |_, _| Err(CONTROL_FENCED),
            |_| Err(-22),
            || Err(-22),
        ),
        _ => settlement_exchange(frame, ticks, request, reconcile, rebind),
    }
}

pub struct ChanHandle;
pub struct Question {
    body: Vec<u8>,
    answer: Rc<Cell<Option<bool>>>,
}
impl Question {
    pub fn succeed(self) -> Result<(), ()> {
        self.answer.set(Some(true));
        Ok(())
    }
    pub fn fail(self) -> Result<(), ()> {
        self.answer.set(Some(false));
        Ok(())
    }
    pub fn accept(self) -> Result<ChanHandle, ()> {
        self.succeed()?;
        Ok(ChanHandle)
    }
    pub fn reject(self, _: ChanFail) -> Result<(), ()> {
        self.fail()
    }
    pub fn dimensions(&self) -> Result<(u32, u32), ()> {
        Ok((
            u32::from_le_bytes(self.body[..4].try_into().unwrap()),
            u32::from_le_bytes(self.body[4..8].try_into().unwrap()),
        ))
    }
    pub fn terminal(&self) -> Result<Option<&str>, ()> {
        std::str::from_utf8(&self.body[8..])
            .map(Some)
            .map_err(|_| ())
    }
    pub fn command(&self) -> Result<&str, ()> {
        std::str::from_utf8(&self.body).map_err(|_| ())
    }
    pub fn key(&self) -> &[u8; 32] {
        self.body[1..].try_into().unwrap()
    }
    pub fn signature_verified(&self) -> bool {
        self.body[0] == 1
    }
    pub fn allow(self) -> Result<(), ()> {
        self.succeed()
    }
}
pub enum ServEvent {
    PubkeyAuth(Question),
    Authenticated,
    OpenSession(Question),
    SessionPty(Question),
    SessionWindow(Question),
    SessionSubsystem(Question),
    SessionShell(Question),
    SessionExec(Question),
    Refused,
    Defunct,
}
pub enum Event {
    None,
    Serv(ServEvent),
}

// This is a bounded mailbox for the owner-side session bridge. There is
// no SSH packet parser, key exchange, channel window or cipher here.
#[derive(Default)]
pub struct Remote {
    input: Vec<u8>,
    network: Vec<u8>,
    data: Vec<u8>,
    writes: VecDeque<(Op, Vec<u8>)>,
    event: Option<ServEvent>,
    answer: Rc<Cell<Option<bool>>>,
    verified: bool,
    authenticated: bool,
    opened: bool,
    eof: bool,
    closed: bool,
    poll: bool,
    prefer_input: bool,
    idle: bool,
    polled: u8,
}
impl Remote {
    fn receive(&mut self, op: Op, body: Vec<u8>) -> Result<(), ()> {
        use ServEvent::*;
        let q = Question {
            body,
            answer: self.answer.clone(),
        };
        self.event = Some(match op {
            Op::Key if !self.authenticated => PubkeyAuth(q),
            Op::Password if !self.authenticated => Refused,
            Op::Authenticated if self.verified && !self.authenticated => {
                self.authenticated = true;
                Authenticated
            }
            Op::Open if self.authenticated && !self.opened => OpenSession(q),
            Op::Pty if self.opened => SessionPty(q),
            Op::Window if self.opened => SessionWindow(q),
            Op::Exec if self.opened => SessionExec(q),
            Op::Shell if self.opened => SessionShell(q),
            Op::Subsystem if self.opened => SessionSubsystem(q),
            Op::Failed => Defunct,
            Op::Data if self.opened && self.data.is_empty() && !self.eof => {
                // A full channel chunk may leave the engine inside the
                // previous packet. Probe for more plaintext before copying
                // the same pending ciphertext across the relay again.
                // Never defer queued output. Idle or a short final chunk
                // allows the normal input turn even at a packet boundary.
                if q.body.len() == CHUNK && !self.input.is_empty() && self.writes.is_empty() {
                    self.poll = true;
                }
                self.data = q.body;
                return Ok(());
            }
            Op::Network if self.network.is_empty() => {
                self.network = q.body;
                return Ok(());
            }
            Op::End if self.opened => {
                self.eof = true;
                return Ok(());
            }
            Op::Closed if self.opened => {
                self.closed = true;
                return Ok(());
            }
            Op::Idle => {
                self.idle = self.polled == self.capacity();
                return Ok(());
            }
            Op::Ok if q.body.is_empty() => return Ok(()),
            _ => return Err(()),
        });
        Ok(())
    }
    pub fn progress(&mut self) -> Result<Event, ()> {
        Ok(self.event.take().map_or(Event::None, Event::Serv))
    }
    pub fn is_input_ready(&self) -> bool {
        self.input.is_empty()
    }
    pub fn input(&mut self, b: &[u8]) -> Result<usize, ()> {
        let n = b.len().min(CHUNK);
        self.input.extend_from_slice(&b[..n]);
        Ok(n)
    }
    pub fn output_buf(&self) -> &[u8] {
        &self.network
    }
    pub fn consume_output(&mut self, n: usize) {
        self.network.drain(..n);
        self.idle = false;
    }
    pub fn is_output_pending(&self) -> bool {
        !self.network.is_empty() || !self.writes.is_empty()
    }
    pub fn is_channel_closed(&self, _: &ChanHandle) -> bool {
        self.closed
    }
    pub fn is_channel_eof(&self, _: &ChanHandle) -> bool {
        self.eof && self.data.is_empty()
    }
    pub fn read_channel_ready(&self) -> Option<()> {
        (!self.data.is_empty()).then_some(())
    }
    pub fn discard_read_channel(&mut self, _: &ChanHandle) -> Result<(), ()> {
        self.data.clear();
        self.idle = false;
        Ok(())
    }
    pub fn read_channel(
        &mut self,
        _: &ChanHandle,
        _: ChanData,
        b: &mut [u8],
    ) -> Result<usize, sunset::Error> {
        let n = b.len().min(self.data.len());
        b[..n].copy_from_slice(&self.data[..n]);
        self.data.drain(..n);
        self.idle = false;
        Ok(n)
    }
    pub fn write_channel_ready(&self, _: &ChanHandle, _: ChanData) -> Result<Option<usize>, ()> {
        Ok((!self.closed).then_some(if self.writes.is_empty() { CHUNK } else { 0 }))
    }
    pub fn write_channel(&mut self, _: &ChanHandle, d: ChanData, b: &[u8]) -> Result<usize, ()> {
        if !self.writes.is_empty() || b.len() > CHUNK {
            return Err(());
        }
        if !b.is_empty() {
            self.writes.push_back((
                if d == ChanData::Stderr {
                    Op::ErrorOutput
                } else {
                    Op::Output
                },
                b.to_vec(),
            ));
        }
        Ok(b.len())
    }
    pub fn send_eof(&mut self, _: &ChanHandle) -> Result<(), ()> {
        self.writes.push_back((Op::Eof, vec![]));
        Ok(())
    }
    pub fn send_exit_status(&mut self, _: &ChanHandle, status: u32) -> Result<(), sunset::Error> {
        self.writes
            .push_back((Op::Status, status.to_le_bytes().to_vec()));
        Ok(())
    }
    pub fn close_channel(&mut self, _: &ChanHandle) -> Result<(), ()> {
        self.writes.push_back((Op::Close, vec![]));
        Ok(())
    }
    fn command(&mut self) -> (Op, Vec<u8>) {
        self.idle = false;
        if self.poll {
            self.poll = false;
        } else {
            self.poll = true;
            if !self.input.is_empty() && (self.writes.is_empty() || self.prefer_input) {
                self.prefer_input = false;
                return (Op::Input, self.input.clone());
            }
            if let Some(write) = self.writes.front() {
                self.prefer_input = true;
                return write.clone();
            }
        }
        self.poll = false;
        self.polled = self.capacity();
        (Op::Poll, vec![self.polled])
    }
    fn capacity(&self) -> u8 {
        u8::from(self.network.is_empty()) + 2 * u8::from(self.data.is_empty())
    }
    fn reply(&mut self, sent: Op, op: Op, body: Vec<u8>) -> Result<(), ()> {
        if op == Op::Failed {
            return self.receive(op, body);
        }
        if sent == Op::Poll {
            return self.receive(op, body);
        }
        if op != Op::Ok
            || (!body.is_empty() && !matches!(sent, Op::Input | Op::Output | Op::ErrorOutput))
        {
            return Err(());
        }
        if matches!(sent, Op::Input | Op::Output | Op::ErrorOutput) {
            let n = u32::from_le_bytes(body.try_into().map_err(|_| ())?) as usize;
            let buf = if sent == Op::Input {
                &mut self.input
            } else {
                &mut self.writes.front_mut().ok_or(())?.1
            };
            if n > buf.len() {
                return Err(());
            }
            buf.drain(..n);
            if sent != Op::Input && buf.is_empty() {
                self.writes.pop_front();
            }
        } else if matches!(sent, Op::Eof | Op::Status | Op::Close) {
            self.writes.pop_front();
        }
        Ok(())
    }
}

// One in-flight exchange bounds memory even when a peer stops reading.
// An answer resumes a borrowed event before any other connection is polled.
struct Turns {
    generation: absd_fsd::generation::Generation,
    counter: absd_fsd::generation::Counter,
    pending: Option<(absd_fsd::generation::Request, u64, Op)>,
    engines: Vec<u64>,
    question: Option<(u64, Op, bool)>,
    cursor: usize,
}
impl Turns {
    fn new(boot: [u8; 32]) -> Self {
        Self {
            generation: generation(boot),
            counter: Default::default(),
            pending: None,
            engines: vec![],
            question: None,
            cursor: 0,
        }
    }
    fn attempt(boot: [u8; 32], number: u64) -> Self {
        let mut turns = Self::new(boot);
        turns.generation.number = number;
        turns
    }
    fn send(&mut self, id: u64, op: Op, body: &[u8]) -> Result<Vec<u8>, ()> {
        if self.pending.is_some() {
            return Err(());
        }
        let request = absd_fsd::generation::Request {
            generation: self.generation,
            id: self.counter.issue().ok_or(())?,
        };
        self.pending = Some((request, id, op));
        Ok(Packet::new(request, id, op, body).encode())
    }
    fn next(&mut self, slots: &mut [(u64, &mut Remote)]) -> Result<Option<Vec<u8>>, ()> {
        if let Some((id, op, signed)) = self.question.take() {
            if let Some((_, slot)) = slots.iter_mut().find(|(n, _)| *n == id) {
                // A configuration-reply Wait can retain an ended slot without
                // consuming its borrowed event. Refuse it and discard the event.
                let allowed = slot.answer.take().unwrap_or_else(|| {
                    slot.event = None;
                    false
                });
                if op == Op::Key && signed && allowed {
                    slot.verified = true;
                }
                if op == Op::Open && allowed {
                    slot.opened = true;
                }
                return self.send(id, Op::Answer, &[allowed as u8]).map(Some);
            }
            return self.send(id, Op::Drop, &[]).map(Some);
        }
        if let Some(&id) = self
            .engines
            .iter()
            .find(|&&id| !slots.iter().any(|(n, _)| *n == id))
        {
            return self.send(id, Op::Drop, &[]).map(Some);
        }
        for _ in 0..slots.len() {
            self.cursor = (self.cursor + 1) % slots.len();
            let (id, side) = &mut slots[self.cursor];
            if side.idle && side.input.is_empty() && side.writes.is_empty() {
                continue;
            }
            let (op, body) = if self.engines.contains(id) {
                side.command()
            } else {
                (Op::New, vec![])
            };
            return self.send(*id, op, &body).map(Some);
        }
        Ok(None)
    }
    fn receive(&mut self, bytes: &[u8], slots: &mut [(u64, &mut Remote)]) -> Result<(), ()> {
        let (expected, id, sent) = self.pending.take().ok_or(())?;
        let Packet { op, body, .. } = Packet::decode(bytes, expected, id).ok_or(())?;
        match sent {
            Op::Init => return (op == Op::Ready).then_some(()).ok_or(()),
            Op::New if op == Op::Ok => self.engines.push(id),
            Op::Drop if op == Op::Ok && body.is_empty() => {
                self.engines.retain(|n| *n != id);
                return Ok(());
            }
            Op::Drop | Op::New => return Err(()),
            _ => {}
        }
        if matches!(
            op,
            Op::Key | Op::Open | Op::Shell | Op::Pty | Op::Window | Op::Exec | Op::Subsystem
        ) {
            self.question = Some((id, op, op == Op::Key && body[0] == 1));
        }
        if let Some((_, side)) = slots.iter_mut().find(|(n, _)| *n == id) {
            side.reply(sent, op, body)?;
        }
        Ok(())
    }
}

mod pipe {
    use super::*;
    use crate::ssh_bridge::*;
    #[cfg(target_os = "absd")]
    use absd_runtime::fsd::{pipe_info, read_fsd_within, write_fsd_within};

    #[cfg(target_os = "absd")]
    pub struct Bridge {
        pub tag: Tag,
        commands: u64,
        pub events: u64,
        reports: VecDeque<[u8; SIZE]>,
    }
    #[cfg(target_os = "absd")]
    impl Bridge {
        pub fn data(&self, bytes: &[u8]) -> Result<bool, ()> {
            if !self.reports.is_empty() {
                return Ok(false);
            }
            self.send(&self.tag.encode(DATA, bytes))
        }
        pub fn open() -> Option<Self> {
            let (commands, events) = absd_runtime::ssh_pipes(false)?;
            Some(Self {
                commands,
                events,
                tag: Tag::default(),
                reports: VecDeque::new(),
            })
        }
        pub fn report(&mut self, kind: u8, data: &[u8]) {
            // One route, one fence, two receipts, disable and end per attempt.
            if self.tag.pid != 0 && self.reports.len() < 8 {
                self.reports.push_back(self.tag.encode(kind, data));
            }
        }
        fn send(&self, b: &[u8; SIZE]) -> Result<bool, ()> {
            let [_, space, readers, _] = pipe_info(self.commands).map_err(|_| ())?;
            if readers != 1 {
                return Err(());
            }
            if space < SIZE as u64 {
                return Ok(false);
            }
            (write_fsd_within(self.commands, b, 1) == Ok(SIZE))
                .then_some(true)
                .ok_or(())
        }
        pub fn poll(&mut self) -> Result<Option<(u8, Vec<u8>)>, ()> {
            while let Some(frame) = self.reports.front() {
                if !self.send(frame)? {
                    break;
                }
                self.reports.pop_front();
            }
            let [available, _, _, writers] = pipe_info(self.events).map_err(|_| ())?;
            if writers != 1 {
                return Err(());
            }
            if available < SIZE as u64 {
                return Ok(None);
            }
            let mut b = [0; SIZE];
            if read_fsd_within(self.events, &mut b, 1) != Ok(SIZE) {
                return Err(());
            }
            let (tag, kind, data) = Tag::decode(&b).ok_or(())?;
            if kind == OFFER {
                if tag.generation <= self.tag.generation
                    || (self.tag.issuer != 0 && tag.issuer != self.tag.issuer)
                {
                    return Ok(None);
                }
                self.tag = tag;
            }
            Ok((tag == self.tag).then(|| (kind, data.to_vec())))
        }
        pub fn peer(&self) -> Peer {
            Peer {
                handle: self.tag.handle,
                pid: self.tag.pid,
                issuer: [self.tag.issuer, 1],
                endpoint: self.events,
            }
        }
    }
    pub struct Link {
        turns: Turns,
        output: Vec<u8>,
        input: Vec<u8>,
        startup: Startup,
    }
    impl Link {
        pub fn open(boot: [u8; 32], number: u64, key: &sunset::SignKey) -> Result<Self, ()> {
            let mut turns = Turns::attempt(boot, number);
            let sunset::SignKey::Ed25519(key) = key else {
                return Err(());
            };
            let output = turns.send(0, Op::Init, &key.to_bytes())?;
            Ok(Self {
                turns,
                output,
                input: vec![],
                startup: Startup::default(),
            })
        }
        pub fn ready(&self) -> bool {
            !matches!(self.turns.pending, Some((_, _, Op::Init)))
        }
        pub fn step(
            &mut self,
            mut ticks: impl FnMut() -> u64,
            address_available: bool,
            send: impl FnOnce(&[u8]) -> Result<bool, ()>,
            incoming: &[u8],
            slots: &mut [(u64, &mut Remote)],
        ) -> Result<bool, ()> {
            self.startup.check(ticks(), self.ready())?;
            if !incoming.is_empty() {
                if self.turns.pending.is_none() || !self.output.is_empty() {
                    return Err(());
                }
                self.input.extend_from_slice(incoming);
                if self.input.len() >= HEADER
                    && self.input.len() >= Packet::size(&self.input).ok_or(())?
                {
                    self.turns.receive(&self.input, slots)?;
                    self.startup.check(ticks(), self.ready())?;
                    self.input.clear();
                }
                return Ok(true);
            }
            if self.turns.pending.is_none() {
                let Some(frame) = self.turns.next(slots)? else {
                    return Ok(false);
                };
                self.output = frame;
            }
            if self.output.is_empty() {
                return Ok(false);
            }
            // Init receipt starts the supervisor's deadline for Ready AND
            // ROUTED. DHCP retries and conflict probes can exceed that entire
            // budget. Hold only the unsent Init, never a reply or a live turn.
            if !self.ready() && !address_available {
                return Ok(false);
            }
            let n = self.output.len().min(BODY);
            if !send(&self.output[..n])? {
                return Ok(false);
            }
            self.output.drain(..n);
            if self.output.is_empty() && !self.ready() {
                self.startup.sent(ticks())
            }
            Ok(true)
        }
    }
}
#[cfg(target_os = "absd")]
pub use pipe::Bridge;
pub use pipe::Link;
#[cfg(test)]
mod tests {
    use super::*;
    use absd_fsd::generation::{Generation, Request};
    #[test]
    fn ended_wait_refuses_question_and_other_exchange_survives() {
        let mut turns = Turns::new(generation().boot);
        turns.engines = vec![1, 2];
        let mut ended = Remote {
            opened: true,
            ..Default::default()
        };
        let mut live = Remote::default();
        let mut slots = [(1, &mut ended), (2, &mut live)];
        turns.send(1, Op::Poll, &[3]).unwrap();
        let (r, _, _) = turns.pending.unwrap();
        turns
            .receive(&Packet::new(r, 1, Op::Shell, &[]).encode(), &mut slots)
            .unwrap();
        // Configuration reply Wait holds the ended slot without polling its event.
        let answer = turns.next(&mut slots).unwrap().unwrap();
        let (r, id, op) = turns.pending.unwrap();
        assert_eq!((id, op), (1, Op::Answer));
        assert_eq!(Packet::decode(&answer, r, 1).unwrap().body, [0]);
        turns
            .receive(&Packet::new(r, 1, Op::Ok, &[]).encode(), &mut slots)
            .unwrap();
        turns.next(&mut slots).unwrap().unwrap();
        let (r, id, op) = turns.pending.unwrap();
        assert_eq!((id, op), (2, Op::Poll));
        turns
            .receive(
                &Packet::new(r, 2, Op::Network, b"live").encode(),
                &mut slots,
            )
            .unwrap();
        assert_eq!(live.output_buf(), b"live");
        assert!(matches!(ended.progress(), Ok(Event::None)));
    }
    fn generation() -> Generation {
        Generation {
            boot: [b'a'; 32],
            service: 1,
            number: 1,
        }
    }

    #[test]
    fn stale_transport_cannot_reach_a_reused_slot() {
        let request = Request {
            generation: generation(),
            id: 7,
        };
        let reply = Packet::new(request, 3, Op::Data, b"input");
        let bytes = reply.encode();
        for i in 0..bytes.len() {
            assert!(Packet::decode(&bytes[..i], request, 3).is_none());
        }
        let mut wrong = request;
        wrong.generation.number += 1;
        assert!(Packet::decode(&bytes, wrong, 3).is_none());
        assert!(Packet::decode(&bytes, request, 4).is_none());
        assert!(Packet::decode(&bytes, Request { id: 8, ..request }, 3).is_none());
        assert_eq!(Packet::decode(&bytes, request, 3).unwrap().body, b"input");
    }
    #[test]
    fn engine_only_accepts_ordered_session_events() {
        let mut side = Remote::default();
        assert!(side.receive(Op::Exec, b"reboot".to_vec()).is_err());
        assert!(side.receive(Op::Authenticated, vec![]).is_err());
        assert!(side.receive(Op::Data, b"bad".to_vec()).is_err());
    }

    #[test]
    fn partial_and_late_settlement_do_not_extend_the_bound() {
        let mut now = 100;
        let mut pass = |ticks: u64, done| {
            now += ticks;
            settlement(100, now, || done, || now)
        };
        assert_eq!(pass(1, false), Some(false));
        assert_eq!(pass(29998, false), Some(false));
        assert_eq!(pass(1, true), None);
        assert_eq!(settlement(100, 30099, || true, || 30100), None);
        assert_eq!(settlement(100, 30099, || true, || 30099), Some(true));
        assert_eq!(settlement(100, 99, || panic!(), || 99), None);
    }
    #[test]
    fn drain_channel_before_resending_buffered_network_input() {
        let mut side = Remote { opened: true, ..Remote::default() };
        let bytes = vec![7; CHUNK];
        side.input(&bytes).unwrap();
        // The engine still owns the previous channel packet. Input is
        // acknowledged only once the remaining channel data has drained.
        assert_eq!(side.command().0, Op::Input);
        side.reply(Op::Input, Op::Ok, 0u32.to_le_bytes().to_vec()).unwrap();
        for _ in 0..8 {
            assert_eq!(side.command().0, Op::Poll);
            side.reply(Op::Poll, Op::Data, vec![1; CHUNK]).unwrap();
            assert_eq!(side.data.len(), CHUNK);
            side.data.clear();
        }
        assert_eq!(side.command().0, Op::Poll);
        side.reply(Op::Poll, Op::Idle, vec![]).unwrap();
        assert_eq!(side.command(), (Op::Input, bytes));
    }

    #[test]
    fn full_channel_probe_preserves_output_and_short_packet_progress() {
        for (length, queued, expected) in [
            (CHUNK, true, Op::Output),
            (CHUNK - 1, false, Op::Input),
        ] {
            let mut side = Remote { opened: true, ..Remote::default() };
            side.input(b"next").unwrap();
            if queued {
                side.writes.push_back((Op::Output, vec![1]));
            }
            side.reply(Op::Poll, Op::Data, vec![2; length]).unwrap();
            assert_eq!(side.command().0, expected);
        }
    }

    #[test]
    fn turns_quiesce_until_input_and_keep_authorization_on_the_owner() {
        let mut turns = Turns::new(generation().boot);
        let mut remote = Remote::default();
        fn exchange(t: &mut Turns, s: &mut Remote, cmd: Op, reply: Op, body: &[u8]) {
            let bytes = t.next(&mut [(3, s)]).unwrap().unwrap();
            let (request, id, op) = t.pending.unwrap();
            assert_eq!(op, cmd);
            assert_eq!(Packet::decode(&bytes, request, id).unwrap().op, cmd);
            let frame = Packet::new(request, id, reply, body).encode();
            t.receive(&frame, &mut [(3, s)]).unwrap();
        }
        exchange(&mut turns, &mut remote, Op::New, Op::Ok, &[]);
        exchange(&mut turns, &mut remote, Op::Poll, Op::Idle, &[]);
        assert!(turns.next(&mut [(3, &mut remote)]).unwrap().is_none());
        remote.input(b"wire").unwrap();
        exchange(
            &mut turns,
            &mut remote,
            Op::Input,
            Op::Ok,
            &4u32.to_le_bytes(),
        );
        exchange(&mut turns, &mut remote, Op::Poll, Op::Key, &[1; 33]);
        let Event::Serv(ServEvent::PubkeyAuth(q)) = remote.progress().unwrap() else {
            panic!()
        };
        assert!(q.signature_verified());
        assert!(!remote.verified);
        q.allow().unwrap();
        exchange(&mut turns, &mut remote, Op::Answer, Op::Ok, &[]);
        exchange(&mut turns, &mut remote, Op::Poll, Op::Authenticated, &[]);
        assert!(matches!(
            remote.progress(),
            Ok(Event::Serv(ServEvent::Authenticated))
        ));
        exchange(&mut turns, &mut remote, Op::Poll, Op::Open, &[]);
        let Event::Serv(ServEvent::OpenSession(q)) = remote.progress().unwrap() else {
            panic!()
        };
        q.accept().unwrap();
        exchange(&mut turns, &mut remote, Op::Answer, Op::Ok, &[]);
        exchange(&mut turns, &mut remote, Op::Poll, Op::Data, b"local?");
        assert_eq!(remote.data, b"local?");
        assert!(turns.next(&mut []).unwrap().is_some());
        assert_eq!(turns.pending.unwrap().2, Op::Drop);
    }
}

#[cfg(test)]
#[path = "exchange_tests.rs"]
mod exchange_tests;
#[cfg(all(test, feature = "fault-qualification"))]
#[path = "forced_fence_tests.rs"]
mod forced_fence_tests;
#[cfg(test)]
#[path = "hold_tests.rs"]
mod hold_tests;
#[cfg(test)]
#[path = "settlement_tests.rs"]
mod settlement_tests;

#[derive(Default)]
struct Startup(Option<u64>);
impl Startup {
    fn sent(&mut self, now: u64) {
        self.0.get_or_insert(now.saturating_add(10_000));
    }
    fn check(&mut self, now: u64, ready: bool) -> Result<(), ()> {
        if self.0.is_some_and(|at| now >= at) {
            return Err(());
        }
        if ready {
            self.0 = None;
        }
        Ok(())
    }
}

#[test]
fn unread_init_and_late_ready_are_bounded_from_send() {
    let mut clock = Startup::default();
    assert!(clock.check(50_000, false).is_ok());
    clock.sent(51_000);
    clock.sent(55_000);
    assert!(clock.check(60_999, false).is_ok());
    assert!(clock.check(61_000, false).is_err());
    assert!(clock.check(61_001, true).is_err());
    let mut fast = Startup::default();
    fast.sent(50);
    assert!(fast.check(51, true).is_ok());
    assert!(fast.check(99_999, true).is_ok());
}
#[test]
fn refused_offer_retains_the_completed_cut_for_local_repair() {
    use absd_fsd::generation::{Frame, Message};
    let mut sessions = Owner::new(Some(generation([1; 32])));
    let local = sessions.local();
    let mut cut = sessions
        .seal(Peer {
            endpoint: 9,
            handle: 8,
            pid: 7,
            issuer: [20, 21],
        })
        .unwrap();
    let fence = cut.fence();
    for (action, message) in [(0, Message::Fence), (1, Message::Sealed(0))] {
        let mut data = vec![action, 0, 0];
        data.extend(Frame { message, ..fence }.encode());
        cut.step(|_| Ok((0, data))).unwrap();
    }
    let mut settled = Some(cut);
    for (g, code) in [(2, -110), (3, -13)] {
        let mut calls = 0;
        assert!(matches!(
            admit(&mut sessions, &mut settled, g, |_, ticks| {
                calls += 1;
                assert_eq!(ticks, 50);
                if code == -110 {
                    Err(code)
                } else {
                    Ok((code, vec![]))
                }
            }),
            Admission::Unadmitted
        ));
        assert!(settled.is_some(), "refusal consumed the only completed cut");
        assert_eq!(calls, 3);
        assert!(sessions.remote().is_err() && local.live());
    }
    let mut calls = 0;
    assert!(matches!(
        admit(&mut sessions, &mut settled, 4, |_, _| {
            calls += 1;
            if calls == 1 {
                return Err(-110);
            }
            let mut data = if calls == 2 { 3u64 } else { 4u64 }.to_le_bytes().to_vec();
            data.extend(fence.encode());
            Ok((0, data))
        }),
        Admission::Selected
    ));
    assert_eq!(calls, 3);
    assert!(settled.is_none());
    assert_eq!(
        sessions
            .remote()
            .unwrap()
            .request()
            .unwrap()
            .generation
            .number,
        4
    );
    assert!(local.live());
}

#[test]
fn link_bounds_unread_init_and_ready_at_both_edges() {
    for (before, after, ready, expected) in [
        (60_999, 60_999, false, Ok(false)),
        (61_000, 61_000, false, Err(())),
        (60_999, 61_000, true, Err(())),
        (60_999, 60_999, true, Ok(true)),
    ] {
        let key = sunset::SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&[1; 32]));
        let mut link = Link::open([1; 32], 2, &key).unwrap();
        assert_eq!(link.step(|| 1, true, |_| Ok(false), &[], &mut []), Ok(false));
        let mut init = Vec::new();
        assert_eq!(
            link.step(
                || 51_000,
                true,
                |bytes| {
                    init.extend_from_slice(bytes);
                    Ok(true)
                },
                &[],
                &mut []
            ),
            Ok(true)
        );
        let request = absd_fsd::generation::Request::decode(&init[8..64]).unwrap();
        let input = if ready {
            Packet::new(request, 0, Op::Ready, &[]).encode()
        } else {
            vec![]
        };
        let mut times = [before, after].into_iter();
        assert_eq!(
            link.step(|| times.next().unwrap(), false, |_| panic!(), &input, &mut []),
            expected
        );
        if ready && expected.is_ok() {
            assert!(link.ready());
            assert_eq!(link.step(|| 90_000, true, |_| panic!(), &[], &mut []), Ok(false));
        }
    }
}
