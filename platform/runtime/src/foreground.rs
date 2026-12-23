//! Restricted child foreground keys on startup roles 23/24. This private
//! endpoint never inherits its parent's endpoint and grants no session,
//! machine, configuration, physical Console or spawn operations.
//!
//! Supervisors own restoration, including endpoint EOF and child exit.
//! Consumers call `release` explicitly; Drop merely closes their ends.

use crate::keyboard_wire::{
    Counter, Decoder, Direction, Frame, Kind, MAX_FRAME, MAX_KEY_BYTES, TRANSITION_TICKS, WireError,
};
pub use crate::keyboard_wire::{DataIntent, InputKind, Provenance, Refusal};
use crate::{RIGHT_READ, RIGHT_WRITE, duplicate, syscall3};
use core::cell::Cell;

struct Global(Cell<[u64; 2]>);
// The CRT and process runtime are single-threaded.
unsafe impl Sync for Global {}
static OWN: Global = Global(Cell::new([0, 0]));
static NEXT: Global = Global(Cell::new([0, 0]));
static DEFERRED:crate::child_endpoints::Slot<1>=crate::child_endpoints::Slot::new();
/// Arm only metadata; take the parent pair from the ticket after spawn.
pub fn arm_next_child()->Result<crate::child_endpoints::Ticket<1>,i64>{
    if NEXT.0.get()!=[0,0]{return Err(-11);}
    DEFERRED.arm(1,2,crate::child_endpoints::Direction::Receiver)
}

pub(crate) fn install(events: u64, requests: u64) {
    OWN.0.set([events, requests]);
}
/// The unclaimed endpoint for this child only (events reader, requests writer).
pub fn channel() -> Option<(u64, u64)> {
    match OWN.0.get() {
        [0, _] | [_, 0] => None,
        [events, requests] => Some((events, requests)),
    }
}
fn close(handle: u64) {
    if handle != 0 {
        let _ = crate::close(handle);
    }
}
fn pipe() -> Result<(u64, u64), i64> {
    let both = unsafe { syscall3(16, 0, 0, 0) };
    if both < 0 {
        return Err(both);
    }
    let reader = duplicate(both as u64, RIGHT_READ);
    let writer = duplicate(both as u64, RIGHT_WRITE);
    close(both as u64);
    match (reader, writer) {
        (Ok(reader), Ok(writer)) => Ok((reader, writer)),
        (reader, writer) => {
            close(reader.unwrap_or(0));
            close(writer.unwrap_or(0));
            Err(reader.and(writer).err().unwrap_or(-12))
        }
    }
}
/// Fresh one-spawn pair; caller owns `(events writer, requests reader)`.
/// Re-arming closes the prior unspent child ends. The caller closes its
/// own returned ends on every failed/cancelled spawn as well as child exit.
pub fn give_next_child() -> Result<(u64, u64), i64> {
    if DEFERRED.occupied(){return Err(-11);}
    cancel_next_child();
    let (events_reader, events_writer) = pipe()?;
    let (requests_reader, requests_writer) = match pipe() {
        Ok(pair) => pair,
        Err(code) => {
            close(events_reader);
            close(events_writer);
            return Err(code);
        }
    };
    NEXT.0.set([events_reader, requests_writer]);
    Ok((events_writer, requests_reader))
}
pub(crate) struct ChildEnds {
    pub(crate) events: u64,
    pub(crate) requests: u64,
    deferred:Option<crate::child_endpoints::Captured<1>>,
}
impl ChildEnds {
    pub(crate) fn is_deferred(&self)->bool{self.deferred.is_some()}
    pub(crate) fn materialize(&mut self,token:u64)->Result<(),i64>{
        let deferred=self.deferred.as_mut().ok_or(-38)?;deferred.materialize(token)?;
        (self.events,self.requests)=deferred.pairs()[0];Ok(())
    }
}
impl Drop for ChildEnds {
    fn drop(&mut self) {
        if self.deferred.is_none(){close(self.events);close(self.requests);}
    }
}
pub(crate) fn take_next() -> Option<ChildEnds> {
    if let Some(deferred)=DEFERRED.capture(){return Some(ChildEnds{events:0,requests:0,deferred:Some(deferred)});}
    match NEXT.0.replace([0, 0]) {
        [0, 0] => None,
        [events, requests] => Some(ChildEnds { events, requests, deferred:None }),
    }
}
/// Spend an armed pair that never reached `std::process` spawn.
pub fn cancel_next_child() {
    drop(take_next());
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportError {
    Io(i64),
    Closed,
    Timeout,
    Protocol(WireError),
}
/// A known refusal leaves cooked mode usable. Unknown means the consumer
/// cannot assert producer mode; its endpoint is closed and supervisor
/// restoration/reset must finish before the conversation is reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Unavailable,
    Refused(Refusal),
    Unknown(TransportError),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key {
    pub bytes: [u8; MAX_KEY_BYTES],
    pub length: usize,
}
impl Key {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawKey {
    pub pressed: bool,
    pub usage: u16,
    pub modifiers: u8,
}

pub enum TerminalInput {
    Idle,
    End,
    Key(Key),
}

pub struct Client {
    events: u64,
    requests: u64,
    child_id: u64,
    provenance: Provenance,
    sequence: Counter,
    decoder: Decoder,
    intent: Option<DataIntent>,
    lease: u64,
    acquisition: u64,
    retired: u64,
}
impl Client {
    /// Consume this child's endpoint and the owner's attested Hello.
    /// Neither environment variables nor terminal dimensions attest provenance.
    pub fn connect() -> Result<Self, Error> {
        if let Some(client) = PROBED.0.take() { return Ok(client); } let (events, requests) = channel().ok_or(Error::Unavailable)?;
        OWN.0.set([0, 0]);
        let mut client = Self {
            events,
            requests,
            child_id: 0,
            provenance: Provenance {
                stdin: InputKind::Stream,
                stdout_terminal: false,
                stderr_terminal: false,
            },
            sequence: Counter::new(),
            decoder: Decoder::new(Direction::OwnerToChild),
            intent: None,
            lease: 0,
            acquisition: 0,
            retired: 0,
        };
        let hello = client.receive(Some(deadline()))?;
        if hello.kind != Kind::Hello {
            return Err(client.protocol(WireError::Kind));
        }
        client.child_id = hello.child_id;
        client.provenance = Provenance::decode(hello.payload()).map_err(|e| client.protocol(e))?;
        SEEN.0.set(Some(Ok(client.provenance))); Ok(client)
    }
    pub fn provenance(&self) -> Provenance {
        self.provenance
    }
    pub fn child_id(&self) -> u64 {
        self.child_id
    }
    pub fn lease(&self) -> Option<u64> {
        if self.lease == 0 {
            None
        } else {
            Some(self.lease)
        }
    }
    fn fail(&mut self, error: TransportError) -> Error {
        close(self.events);
        close(self.requests);
        self.events = 0;
        self.requests = 0;
        Error::Unknown(error)
    }
    fn protocol(&mut self, error: WireError) -> Error {
        self.fail(TransportError::Protocol(error))
    }
    fn next_request(&mut self) -> Result<u64, Error> {
        self.sequence.next().map_err(|e| self.protocol(e))
    }
    fn send(&mut self, frame: Frame, until: u64) -> Result<(), Error> {
        if self.requests == 0 {
            return Err(Error::Unavailable);
        }
        let mut bytes = [0; MAX_FRAME];
        let length = frame.encode(&mut bytes).map_err(|e| self.protocol(e))?;
        let mut sent = 0;
        while sent < length {
            let remaining = until.saturating_sub(crate::ticks());
            if remaining == 0 {
                return Err(self.fail(TransportError::Timeout));
            }
            let count = crate::write_within(self.requests, &bytes[sent..length], remaining)
                .map_err(|e| self.fail(TransportError::Io(e)))?;
            if count == 0 || count > length - sent {
                return Err(self.fail(TransportError::Closed));
            }
            sent += count;
        }
        Ok(())
    }
    fn receive(&mut self, mut until: Option<u64>) -> Result<Frame, Error> {
        if self.events == 0 {
            return Err(Error::Unavailable);
        }
        loop {
            let remaining = match until {
                Some(until) => {
                    let remaining = until.saturating_sub(crate::ticks());
                    if remaining == 0 {
                        return Err(self.fail(TransportError::Timeout));
                    }
                    remaining
                }
                None => TRANSITION_TICKS,
            };
            // Reading one byte avoids any hidden queue of framed keys in this
            // runtime. The supervisor accounts for the entire pipe instead.
            let mut byte = [0];
            match crate::read_within(self.events, &mut byte, remaining) {
                Ok(0) => return Err(self.fail(TransportError::Closed)),
                Ok(1) => {
                    if let Some(frame) = self.decoder.push(byte[0]).map_err(|e| self.protocol(e))? {
                        return Ok(frame);
                    }
                    // Human waiting ends at the first frame byte. An
                    // incomplete frame is protocol work, bounded as usual.
                    if until.is_none() {
                        until = Some(deadline());
                    }
                }
                Ok(_) => return Err(self.protocol(WireError::Length)),
                Err(-110) if until.is_none() => {}
                Err(-110) => return Err(self.fail(TransportError::Timeout)),
                Err(code) => return Err(self.fail(TransportError::Io(code))),
            }
        }
    }
    fn refusal(&mut self, frame: &Frame) -> Result<(), Error> {
        if frame.kind == Kind::Refused {
            return Err(Error::Refused(
                Refusal::decode(frame.payload()[0]).map_err(|e| self.protocol(e))?,
            ));
        }
        Ok(())
    }
    /// Declare before any terminal data read. UNUSED cannot later become DATA.
    pub fn declare_input(&mut self, intent: DataIntent) -> Result<(), Error> {
        if let Some(previous) = self.intent {
            return if previous == intent {
                Ok(())
            } else {
                Err(Error::Refused(Refusal::DataInput))
            };
        }
        if self.lease != 0 {
            return Err(Error::Refused(Refusal::Busy));
        }
        let request = self.next_request()?;
        let until = deadline();
        let frame = Frame::new(Kind::Declare, self.child_id, 0, request, &[intent as u8])
            .map_err(|e| self.protocol(e))?;
        self.send(frame, until)?;
        let frame = self.receive(Some(until))?;
        frame
            .matches(self.child_id, 0, request)
            .map_err(|e| self.protocol(e))?;
        self.refusal(&frame)?;
        if frame.kind != Kind::Declared {
            return Err(self.protocol(WireError::Kind));
        }
        self.intent = Some(intent);
        Ok(())
    }
    /// Acquire immediate keys independently from file/pipe data stdin.
    pub fn acquire(&mut self, intent: DataIntent) -> Result<(), Error> {
        self.acquire_kind(intent, Kind::Acquire, &[intent as u8])
    }

    /// Activate the display and raw keyboard grants from this spawn.
    pub fn acquire_graphics(&mut self) -> Result<(), Error> {
        self.acquire_kind(DataIntent::Unused, Kind::AcquireGraphics, &[])
    }

    pub fn acquire_terminal(&mut self, mode: crate::keyboard_wire::TerminalMode) -> Result<(), Error> {
        if self.provenance.stdin != InputKind::Terminal {
            return Err(Error::Refused(Refusal::NonTerminal));
        }
        self.acquire_kind(DataIntent::Unused, Kind::AcquireTerminal, &[mode.encode()])
    }

    fn acquire_kind(&mut self, intent: DataIntent, kind: Kind, payload: &[u8]) -> Result<(), Error> {
        if self.lease != 0 {
            return Err(Error::Refused(Refusal::Busy));
        }
        self.declare_input(intent)?;
        if !self.provenance.stdout_terminal {
            return Err(Error::Refused(Refusal::NonTerminal));
        }
        if self.provenance.stdin == InputKind::Terminal && intent == DataIntent::Data {
            return Err(Error::Refused(Refusal::DataInput));
        }
        let request = self.next_request()?;
        let until = deadline();
        let frame = Frame::new(kind, self.child_id, 0, request, payload)
            .map_err(|e| self.protocol(e))?;
        self.send(frame, until)?;
        let frame = self.receive(Some(until))?;
        if frame.child_id != self.child_id || frame.request_id != request {
            return Err(self.protocol(WireError::Correlation));
        }
        if frame.kind == Kind::Refused && frame.lease != 0 {
            if frame.lease <= self.retired {
                return Err(self.protocol(WireError::Identity));
            }
            self.retired = frame.lease;
        }
        self.refusal(&frame)?;
        if frame.kind != Kind::Ready || frame.lease <= self.retired {
            return Err(self.protocol(WireError::Identity));
        }
        self.lease = frame.lease;
        self.acquisition = request;
        Ok(())
    }
    /// Human think time is unbounded; only protocol transitions have deadlines.
    /// `None` means the owner ended this generation; explicitly release/close.
    pub fn next_key(&mut self) -> Result<Option<Key>, Error> {
        if self.lease == 0 {
            return Err(Error::Unavailable);
        }
        self.read_key(Kind::Key)
    }

    /// Wait for input readiness before starting a framed key read. An idle
    /// timeout preserves the lease. Once ready, malformed or incomplete
    /// input uses the existing bounded protocol-failure path.
    pub fn wait_key_ready(&mut self, ticks: u64) -> Result<bool, Error> {
        if self.lease == 0 {
            return Err(Error::Unavailable);
        }
        match crate::wait_readable(&[self.events], ticks) {
            Ok(mask) => Ok(mask != 0),
            Err(-110) => Ok(false),
            Err(code) => Err(self.fail(TransportError::Io(code))),
        }
    }

    /// Poll one HID usage edge. Empty live queues return `Ok(None)`.
    pub fn try_raw_key(&mut self) -> Result<Option<RawKey>, Error> {
        if self.lease == 0 {
            return Err(Error::Unavailable);
        }
        if let Ok([0, _, _, writers]) = crate::fsd::pipe_info(self.events)
            && writers != 0
        {
            return Ok(None);
        }
        self.read_key(Kind::RawKey).map(|event| event.map(|key| RawKey {
            pressed: key.bytes[0] != 0,
            usage: u16::from_le_bytes([key.bytes[1], key.bytes[2]]),
            modifiers: key.bytes[3],
        }))
    }

    fn read_key(&mut self, kind: Kind) -> Result<Option<Key>, Error> {
        let frame = self.receive(None)?;
        self.key_from_frame(frame, kind)
    }

    fn key_from_frame(&mut self, frame: Frame, kind: Kind) -> Result<Option<Key>, Error> {
        if frame.kind == Kind::Ended {
            if frame.child_id != self.child_id || frame.lease != self.lease {
                return Err(self.protocol(WireError::Identity));
            }
            self.retired = self.lease;
            self.lease = 0;
            return Ok(None);
        }
        frame
            .matches(self.child_id, self.lease, self.acquisition)
            .map_err(|e| self.protocol(e))?;
        if frame.kind != kind {
            return Err(self.protocol(WireError::Kind));
        }
        let mut bytes = [0; MAX_KEY_BYTES];
        bytes[..frame.payload().len()].copy_from_slice(frame.payload());
        Ok(Some(Key {
            bytes,
            length: frame.payload().len(),
        }))
    }
    /// Change a terminal lease's producer modes without dropping keys
    /// emitted before the acknowledgement. The caller supplies bounded storage.
    pub fn configure_terminal(
        &mut self,
        mode: crate::keyboard_wire::TerminalMode,
        mut save_key: impl FnMut(Key) -> bool,
    ) -> Result<(), Error> {
        let lease = self.lease().ok_or(Error::Unavailable)?;
        let request = self.next_request()?;
        let until = deadline();
        let frame = Frame::new(Kind::TerminalMode, self.child_id, lease, request, &[mode.encode()])
            .map_err(|e| self.protocol(e))?;
        self.send(frame, until)?;
        loop {
            let frame = self.receive(Some(until))?;
            if matches!(frame.kind, Kind::Key | Kind::Ended) {
                let Some(key) = self.key_from_frame(frame, Kind::Key)? else {
                    return Err(self.fail(TransportError::Closed));
                };
                if !save_key(key) { return Err(self.protocol(WireError::Length)); }
                continue;
            }
            frame.matches(self.child_id, lease, request).map_err(|e| self.protocol(e))?;
            self.refusal(&frame)?;
            return if frame.kind == Kind::TerminalModeSet { Ok(()) }
                else { Err(self.protocol(WireError::Kind)) };
        }
    }

    /// Read a complete terminal key, preserving a partial wire frame on
    /// expiry. Empty live and generation end are separate states.
    pub fn terminal_key_within(
        &mut self,
        ticks: u64,
        mut wait: impl FnMut(u64, u64) -> Result<u64, i64>,
    ) -> Result<TerminalInput, Error> {
        if self.lease == 0 { return Err(Error::Unavailable); }
        let poll = ticks == u64::MAX;
        let until = (!poll && ticks != 0).then(|| crate::ticks().saturating_add(ticks));
        loop {
            let remaining = match until {
                Some(end) => {
                    let left = end.saturating_sub(crate::ticks());
                    if left == 0 { return Ok(TerminalInput::Idle); }
                    left
                }
                None => ticks,
            };
            match wait(self.events, remaining) {
                Ok(0) | Err(-110) => return Ok(TerminalInput::Idle),
                Ok(_) => {}
                Err(error) => return Err(self.fail(TransportError::Io(error))),
            }
            let mut byte = [0];
            match crate::read_within(self.events, &mut byte, 1) {
                Ok(0) if !self.decoder.is_partial() => return Ok(TerminalInput::End),
                Ok(0) => return Err(self.protocol(WireError::Length)),
                Ok(1) => {}
                Ok(_) => return Err(self.protocol(WireError::Length)),
                Err(code) => return Err(self.fail(TransportError::Io(code))),
            }
            if let Some(frame) = self.decoder.push(byte[0]).map_err(|e| self.protocol(e))? {
                return self.key_from_frame(frame, Kind::Key)
                    .map(|key| key.map_or(TerminalInput::End, TerminalInput::Key));
            }
        }
    }

    /// Wait for matching upstream restoration; never rely on a destructor.
    /// Already queued keys of this lease are discarded while waiting, without
    /// requiring the supervisor to enqueue a final reply into a full pipe.
    pub fn release(&mut self) -> Result<(), Error> {
        if self.lease == 0 {
            return Ok(());
        }
        let request = self.next_request()?;
        let until = deadline();
        let frame = Frame::new(Kind::Release, self.child_id, self.lease, request, &[])
            .map_err(|e| self.protocol(e))?;
        self.send(frame, until)?;
        loop {
            let frame = self.receive(Some(until))?;
            if matches!(frame.kind, Kind::Key | Kind::RawKey) {
                frame
                    .matches(self.child_id, self.lease, self.acquisition)
                    .map_err(|e| self.protocol(e))?;
                continue;
            }
            frame
                .matches(self.child_id, self.lease, request)
                .map_err(|e| self.protocol(e))?;
            // A refusal is not proof of restoration; mode remains unknown.
            if frame.kind != Kind::Restored {
                return Err(self.protocol(WireError::Kind));
            }
            self.retired = self.lease;
            self.lease = 0;
            self.acquisition = 0;
            return Ok(());
        }
    }
}
fn deadline() -> u64 {
    crate::ticks().saturating_add(TRANSITION_TICKS)
}
impl Drop for Client {
    fn drop(&mut self) {
        close(self.events);
        close(self.requests);
    }
}

// Appended after every earlier line so no panic location above moves (the
// C kit links this file's spawn hand-off code; see lib.rs `c-entry`).
struct Seen(Cell<Option<Result<Provenance, Error>>>);
unsafe impl Sync for Seen {}
/// The stdin provenance of the Hello this process has read, or the error
/// `stdin_kind`'s own connection failed with, so every later ask agrees.
static SEEN: Seen = Seen(Cell::new(None));
struct Probed(Cell<Option<Client>>);
unsafe impl Sync for Probed {}
/// The client `stdin_kind` connected, kept for the process's own `connect`.
static PROBED: Probed = Probed(Cell::new(None));
/// What the owner's attested Hello says this process's standard input is:
/// `Ok(Some(kind))` from the Hello; `Ok(None)` when this process holds no
/// endpoint, which attests nothing (a spawner that is not an owner, such as
/// the C `env`, passes a terminal stdin on without arming one; an owner arms
/// one only for a child with a terminal stream, and its arm can fail).
/// Reading the Hello consumes the endpoint; the connected client is kept,
/// and the next `Client::connect` returns it, so a program that asks first
/// and connects later sees one ordinary connection. A failed Hello is the
/// connection's error (its endpoint is closed), and stays the answer.
pub fn stdin_kind() -> Result<Option<InputKind>, Error> {
    provenance().map(|origin| origin.map(|p| p.stdin))
}

pub fn provenance() -> Result<Option<Provenance>, Error> {
    if let Some(seen) = SEEN.0.get() {
        return seen.map(Some);
    }
    if channel().is_none() {
        return Ok(None);
    }
    match Client::connect() {
        Ok(client) => {
            let origin = client.provenance;
            PROBED.0.set(Some(client));
            Ok(Some(origin))
        }
        Err(error) => {
            SEEN.0.set(Some(Err(error)));
            Err(error)
        }
    }
}
/// Host tests only (runtime/foreground-tests.rs): forget a previous case's
/// Hello and probed client. The crate's own test target has no caller.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn forget_probe() {
    SEEN.0.set(None);
    drop(PROBED.0.take());
}
