//! MIK1 input policy shared by the init-selected coordinator and actual producer.
//! Only the coordinator validates physical continuity. Policy SYNC snapshots carry
//! the last observation's identity/sequence/tick; they are not new hardware edges.
use absd_abi::keyboard::{Baseline, Event, Identity, LossReason, Record};

pub const INPUT_BYTES: usize = 96;
const F6: u16 = 0x3f;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InputError;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InputFocus {
    pub session: u64,
    pub epoch: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum Kind {
    ResetInactive = 1,
    ResetActive = 2,
    Sync = 3,
    Edge = 4,
}
#[derive(Clone, Copy, Debug)]
pub struct Message {
    pub kind: Kind,
    pub focus: InputFocus,
    pub sequence: u64,
    pub physical: Option<Record>,
}
impl Message {
    pub fn encode(self) -> Result<[u8; INPUT_BYTES], InputError> {
        let mut bytes = [0; INPUT_BYTES];
        bytes[..4].copy_from_slice(b"MIK1");
        bytes[4..6].copy_from_slice(&1u16.to_le_bytes());
        bytes[6..8].copy_from_slice(&(self.kind as u16).to_le_bytes());
        for (at, value) in [
            (8, self.focus.session),
            (16, self.focus.epoch),
            (24, self.sequence),
        ] {
            bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        if let Some(record) = self.physical {
            bytes[32..].copy_from_slice(&record.to_bytes());
        }
        Self::decode(bytes)?;
        Ok(bytes)
    }
    pub fn decode(bytes: [u8; INPUT_BYTES]) -> Result<Self, InputError> {
        let word = |at| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        if &bytes[..4] != b"MIK1" || bytes[4..6] != [1, 0] {
            return Err(InputError);
        }
        let kind = match u16::from_le_bytes(bytes[6..8].try_into().unwrap()) {
            1 => Kind::ResetInactive,
            2 => Kind::ResetActive,
            3 => Kind::Sync,
            4 => Kind::Edge,
            _ => return Err(InputError),
        };
        let focus = InputFocus {
            session: word(8),
            epoch: word(16),
        };
        let sequence = word(24);
        if focus.session == 0 || focus.epoch == 0 || sequence == 0 {
            return Err(InputError);
        }
        let physical = if matches!(kind, Kind::ResetInactive | Kind::ResetActive) {
            if bytes[32..].iter().any(|b| *b != 0) {
                return Err(InputError);
            }
            None
        } else {
            let record =
                Record::from_bytes(bytes[32..].try_into().unwrap()).map_err(|_| InputError)?;
            if !valid_identity(record.identity()) || record.sequence() == 0 {
                return Err(InputError);
            }
            match (kind, record.event()) {
                (Kind::Sync, Event::Sync(b)) if !b.keys.contains(&(F6 as u8)) => {}
                (Kind::Edge, Event::Press { usage, .. } | Event::Release { usage, .. })
                    if usage != F6 => {}
                _ => return Err(InputError),
            }
            Some(record)
        };
        Ok(Self {
            kind,
            focus,
            sequence,
            physical,
        })
    }
}
fn valid_identity(id: Identity) -> bool {
    id.seat != 0 && id.attachment != 0 && id.lease != 0
}
fn empty() -> Baseline {
    Baseline {
        modifiers: 0,
        keys: [0; 6],
        key_count: 0,
    }
}
fn update(b: &mut Baseline, event: Event) -> Result<(), InputError> {
    let (usage, modifiers, press) = match event {
        Event::Press { usage, modifiers } => (usage, modifiers, true),
        Event::Release { usage, modifiers } => (usage, modifiers, false),
        _ => return Err(InputError),
    };
    b.modifiers = modifiers;
    if usage >= 0xe0 {
        return Ok(());
    }
    let count = b.key_count as usize;
    let found = b.keys[..count].iter().position(|k| *k == usage as u8);
    match (press, found) {
        (true, None) => {
            if count == 6 {
                return Err(InputError);
            }
            b.keys[count] = usage as u8;
            b.key_count += 1;
            b.keys[..count + 1].sort_unstable();
        }
        (false, Some(index)) => {
            b.keys.copy_within(index + 1..count, index);
            b.keys[count - 1] = 0;
            b.key_count -= 1;
        }
        _ => {}
    }
    Ok(())
}
fn without_f6(b: Baseline) -> Baseline {
    let mut clean = empty();
    clean.modifiers = b.modifiers;
    for key in &b.keys[..b.key_count as usize] {
        if *key != F6 as u8 {
            clean.keys[clean.key_count as usize] = *key;
            clean.key_count += 1;
        }
    }
    clean
}
/// A narrow adapter to actual sole-writer Pipe operations. State is nonblocking.
pub trait Writable {
    fn state(&mut self) -> Result<(usize, bool), InputError>;
    fn write(&mut self, bytes: &[u8]) -> Result<usize, InputError>;
    fn close(&mut self);
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Flush {
    Idle,
    Sent,
    Retired,
}
#[derive(Clone, Copy)]
struct Client {
    focus: InputFocus,
    enabled: bool,
    active: bool,
    sequence: u64,
    reset: Option<bool>,
    sync: Option<Record>,
    edge: Option<Record>,
}
impl Client {
    fn new(session: u64) -> Self {
        Self {
            focus: InputFocus { session, epoch: 0 },
            enabled: true,
            active: false,
            sequence: 0,
            reset: None,
            sync: None,
            edge: None,
        }
    }
    fn next(&self) -> Result<Option<Message>, InputError> {
        let (kind, physical) = if let Some(active) = self.reset {
            (
                if active {
                    Kind::ResetActive
                } else {
                    Kind::ResetInactive
                },
                None,
            )
        } else if let Some(sync) = self.sync {
            (Kind::Sync, Some(sync))
        } else if let Some(edge) = self.edge {
            (Kind::Edge, Some(edge))
        } else {
            return Ok(None);
        };
        Ok(Some(Message {
            kind,
            physical,
            focus: self.focus,
            sequence: self.sequence.checked_add(1).ok_or(InputError)?,
        }))
    }
    fn sent(&mut self, m: Message) {
        self.sequence = m.sequence;
        match m.kind {
            Kind::ResetActive | Kind::ResetInactive => self.reset = None,
            Kind::Sync => self.sync = None,
            Kind::Edge => self.edge = None,
        }
    }
}
pub struct FocusRouter {
    clients: [Client; 2],
    epoch: u64,
    selected: Option<usize>,
    identity: Option<Identity>,
    last: Option<Record>,
    baseline: Option<Baseline>,
    f6: bool,
    refused: bool,
}
impl FocusRouter {
    pub fn new(sessions: [u64; 2]) -> Result<Self, InputError> {
        if sessions.contains(&0) || sessions[0] == sessions[1] {
            return Err(InputError);
        }
        Ok(Self {
            clients: sessions.map(Client::new),
            epoch: 0,
            selected: None,
            identity: None,
            last: None,
            baseline: None,
            f6: false,
            refused: false,
        })
    }
    /// Called only after retiring the old peers and ordinary spawning fresh ones.
    /// Physical identity/continuity/F6 latch remain unchanged; this renews no lease.
    pub fn replace_peers(&mut self, sessions: [u64; 2]) -> Result<(), InputError> {
        if self.clients.iter().any(|c| c.enabled)
            || sessions.contains(&0)
            || sessions[0] == sessions[1]
        {
            return Err(InputError);
        }
        self.clients = sessions.map(Client::new);
        self.selected = None;
        if self.baseline.is_some() && !self.refused {
            self.select(sessions[0])?;
        }
        Ok(())
    }
    pub fn focus(&self) -> Option<InputFocus> {
        self.selected.map(|i| self.clients[i].focus)
    }
    fn snapshot(&self) -> Option<Record> {
        let last = self.last?;
        Record::new(
            last.identity(),
            last.sequence(),
            last.ticks(),
            Event::Sync(without_f6(self.baseline?)),
        )
        .ok()
    }
    /// Advance a checked focus epoch and replace only unsent policy messages.
    pub fn select(&mut self, session: u64) -> Result<(), InputError> {
        let selected = self
            .clients
            .iter()
            .position(|c| c.enabled && c.focus.session == session)
            .ok_or(InputError)?;
        let epoch = self.epoch.checked_add(1).ok_or(InputError)?;
        let sync = self.snapshot();
        self.epoch = epoch;
        self.selected = Some(selected);
        for (i, c) in self.clients.iter_mut().enumerate() {
            if !c.enabled {
                continue;
            }
            c.focus.epoch = epoch;
            c.active = i == selected;
            c.reset = Some(c.active);
            c.sync = if c.active { sync } else { None };
            c.edge = None;
        }
        Ok(())
    }
    /// Permanent for this peer lifetime; a fresh ordinary spawn owns any repair.
    pub fn retire(&mut self, index: usize) {
        let c = &mut self.clients[index];
        c.enabled = false;
        c.active = false;
        c.reset = None;
        c.sync = None;
        c.edge = None;
        if self.selected == Some(index) {
            self.selected = None;
            if let Some(session) = self
                .clients
                .iter()
                .find(|c| c.enabled)
                .map(|c| c.focus.session)
                && self.select(session).is_err()
            {
                self.refuse();
            }
        }
    }
    /// Bad source records never stop frame service. Reset logical state and latch refusal.
    pub fn refuse(&mut self) {
        self.refused = true;
        self.baseline = None;
        self.f6 = false;
        for c in &mut self.clients {
            if c.enabled && c.focus.epoch != 0 {
                c.reset = Some(c.active);
                c.sync = None;
                c.edge = None;
            }
        }
    }
    pub fn accept(&mut self, bytes: [u8; 64]) -> Result<(), InputError> {
        let result = self.accept_inner(bytes);
        if result.is_err() {
            self.refuse();
        }
        result
    }
    fn accept_inner(&mut self, bytes: [u8; 64]) -> Result<(), InputError> {
        if self.refused {
            return Err(InputError);
        }
        let record = Record::from_bytes(bytes).map_err(|_| InputError)?;
        if !valid_identity(record.identity()) || record.sequence() == 0 {
            return Err(InputError);
        }
        if let Some(identity) = self.identity {
            if identity != record.identity() {
                return Err(InputError);
            }
        } else if !matches!(record.event(), Event::Sync(_) | Event::Lost { .. }) {
            return Err(InputError);
        }
        if let Some(last) = self.last {
            let expected = last.sequence().checked_add(1).ok_or(InputError)?;
            if record.sequence() < expected {
                return Err(InputError);
            }
            if record.sequence() > expected
                && !matches!(record.event(),Event::Lost{reason:LossReason::Overflow,omitted,..} if u64::from(omitted)>=record.sequence()-expected)
            {
                return Err(InputError);
            }
        }
        self.identity = Some(record.identity());
        self.last = Some(record);
        match record.event() {
            Event::Lost { .. } => {
                self.baseline = None;
                self.f6 = false;
                for c in &mut self.clients {
                    if c.enabled && c.focus.epoch != 0 {
                        c.reset = Some(c.active);
                        c.sync = None;
                        c.edge = None;
                    }
                }
            }
            Event::Sync(b) => {
                self.baseline = Some(b);
                self.f6 = b.keys.contains(&(F6 as u8));
                if self.selected.is_none() {
                    if let Some(session) = self
                        .clients
                        .iter()
                        .find(|c| c.enabled)
                        .map(|c| c.focus.session)
                    {
                        self.select(session)?;
                    }
                } else {
                    let snapshot = self.snapshot();
                    for c in &mut self.clients {
                        if c.enabled && c.active {
                            c.reset = Some(true);
                            c.sync = snapshot;
                            c.edge = None;
                        }
                    }
                }
            }
            event @ (Event::Press { usage, .. } | Event::Release { usage, .. }) => {
                let baseline = self.baseline.as_mut().ok_or(InputError)?;
                update(baseline, event)?;
                if usage == F6 {
                    let pressed = matches!(event, Event::Press { .. });
                    let switch = pressed && !self.f6;
                    self.f6 = pressed;
                    if switch && let Some(i) = self.selected {
                        let next = 1 - i;
                        if self.clients[next].enabled {
                            self.select(self.clients[next].focus.session)?;
                        }
                    }
                    return Ok(());
                }
                let snapshot = self.snapshot();
                if let Some(i) = self.selected {
                    let c = &mut self.clients[i];
                    if c.enabled {
                        if c.reset.is_some() || c.sync.is_some() || c.edge.is_some() {
                            if c.reset.is_none() && c.sync.is_none() {
                                c.reset = Some(true);
                            }
                            c.edge = None;
                            c.sync = snapshot;
                        } else {
                            c.edge = Some(record);
                        }
                    }
                }
            }
        }
        Ok(())
    }
    /// One atomic-sized write after space observation. Unexpected partial/EPIPE
    /// closes the input writer forever, so a prefix cannot splice with new focus.
    pub fn flush(&mut self, index: usize, out: &mut impl Writable) -> Flush {
        if !self.clients[index].enabled {
            return Flush::Retired;
        }
        let result = (|| {
            let (space, readers) = out.state()?;
            if !readers {
                return Err(InputError);
            }
            let Some(message) = self.clients[index].next()? else {
                return Ok(Flush::Idle);
            };
            if space < INPUT_BYTES {
                return Ok(Flush::Idle);
            }
            let bytes = message.encode()?;
            if out.write(&bytes)? != INPUT_BYTES {
                return Err(InputError);
            }
            self.clients[index].sent(message);
            Ok(Flush::Sent)
        })();
        match result {
            Ok(status) => status,
            Err(_) => {
                out.close();
                self.retire(index);
                Flush::Retired
            }
        }
    }
}
/// Receiver owns only logical state. EOF/refusal is unknown, never physical all-up.
pub struct InputReceiver {
    session: u64,
    epoch: u64,
    sequence: u64,
    identity: Option<Identity>,
    bytes: [u8; INPUT_BYTES],
    used: usize,
    closed: bool,
    pub active: bool,
    pub known: bool,
    pub held: Option<Baseline>,
}
impl InputReceiver {
    pub const fn new(session: u64) -> Self {
        Self {
            session,
            epoch: 0,
            sequence: 0,
            identity: None,
            bytes: [0; INPUT_BYTES],
            used: 0,
            closed: false,
            active: false,
            known: false,
            held: None,
        }
    }
    pub fn end(&mut self) {
        self.closed = true;
        self.used = 0;
        self.active = false;
        self.known = false;
        self.held = None;
    }
    pub fn bytes(&mut self, bytes: &[u8]) -> Result<(), InputError> {
        self.bytes_with(bytes, |_| {})
    }
    pub fn bytes_with(
        &mut self,
        mut bytes: &[u8],
        mut applied: impl FnMut(Applied),
    ) -> Result<(), InputError> {
        if self.closed {
            return Err(InputError);
        }
        while !bytes.is_empty() {
            let n = bytes.len().min(INPUT_BYTES - self.used);
            self.bytes[self.used..self.used + n].copy_from_slice(&bytes[..n]);
            self.used += n;
            bytes = &bytes[n..];
            if self.used == INPUT_BYTES {
                let result = Message::decode(self.bytes).and_then(|m| {
                    self.accept(m)?;
                    Ok(m)
                });
                self.used = 0;
                match result {
                    Ok(message) => applied(Applied {
                        message,
                        active: self.active,
                        known: self.known,
                        held: self.held,
                    }),
                    Err(_) => {
                        self.end();
                        return Err(InputError);
                    }
                }
            }
        }
        Ok(())
    }
    fn accept(&mut self, m: Message) -> Result<(), InputError> {
        if m.focus.session != self.session
            || m.focus.epoch < self.epoch
            || self.sequence.checked_add(1) != Some(m.sequence)
        {
            return Err(InputError);
        }
        if m.focus.epoch != self.epoch && !matches!(m.kind, Kind::ResetActive | Kind::ResetInactive)
        {
            return Err(InputError);
        }
        match m.kind {
            Kind::ResetActive | Kind::ResetInactive => {
                self.active = m.kind == Kind::ResetActive;
                self.known = false;
                self.held = None;
            }
            Kind::Sync => {
                if !self.active {
                    return Err(InputError);
                }
                let r = m.physical.ok_or(InputError)?;
                if self.identity.is_some_and(|id| id != r.identity()) {
                    return Err(InputError);
                }
                self.identity = Some(r.identity());
                let Event::Sync(b) = r.event() else {
                    return Err(InputError);
                };
                self.held = Some(b);
                self.known = true;
            }
            Kind::Edge => {
                let r = m.physical.ok_or(InputError)?;
                if !self.active || !self.known || self.identity != Some(r.identity()) {
                    return Err(InputError);
                }
                update(self.held.as_mut().ok_or(InputError)?, r.event())?;
            }
        }
        self.epoch = m.focus.epoch;
        self.sequence = m.sequence;
        Ok(())
    }
}
/// One frame record tail. No new record can overwrite an already-written prefix.
pub struct FrameTail {
    bytes: [u8; 256],
    used: usize,
    length: usize,
}
impl Default for FrameTail {
    fn default() -> Self {
        Self::new()
    }
}
impl FrameTail {
    pub const fn new() -> Self {
        Self {
            bytes: [0; 256],
            used: 0,
            length: 0,
        }
    }
    pub fn pending(&self) -> bool {
        self.used != self.length
    }
    pub fn enqueue(&mut self, bytes: &[u8]) -> Result<(), InputError> {
        if self.pending() || bytes.is_empty() || bytes.len() > 256 {
            return Err(InputError);
        }
        self.bytes[..bytes.len()].copy_from_slice(bytes);
        self.used = 0;
        self.length = bytes.len();
        Ok(())
    }
    pub fn turn(&mut self, out: &mut impl Writable) -> Result<bool, InputError> {
        if !self.pending() {
            return Ok(false);
        }
        let (space, readers) = out.state()?;
        if !readers {
            return Err(InputError);
        }
        let n = space.min(self.length - self.used);
        if n == 0 {
            return Ok(false);
        }
        let written = out.write(&self.bytes[self.used..self.used + n])?;
        if written == 0 || written > n {
            return Err(InputError);
        }
        self.used += written;
        Ok(true)
    }
}
/// Sleep only without buffered frame work; timeout zero is indefinite only when
/// no actual policy/frame deadline exists. MAX remains the explicit poll marker.
pub fn wait_ticks(now: u64, deadline: Option<u64>, buffered: bool) -> Result<u64, InputError> {
    if buffered {
        return Ok(u64::MAX);
    }
    match deadline {
        None => Ok(0),
        Some(end) if end <= now => Ok(u64::MAX),
        Some(end) => {
            let ticks = end - now;
            if ticks == u64::MAX {
                Err(InputError)
            } else {
                Ok(ticks)
            }
        }
    }
}

/// Fixed observation allowance, followed by one explicit cutoff marker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Trace {
    Emit,
    Limit,
    Quiet,
}
pub struct TraceBudget {
    remaining: usize,
    limited: bool,
}
impl TraceBudget {
    pub const fn new(limit: usize) -> Self {
        Self {
            remaining: limit,
            limited: false,
        }
    }
    pub fn take(&mut self) -> Trace {
        if self.remaining != 0 {
            self.remaining -= 1;
            Trace::Emit
        } else if !self.limited {
            self.limited = true;
            Trace::Limit
        } else {
            Trace::Quiet
        }
    }
}
/// Emitted only after a complete policy record is actually applied.
#[derive(Clone, Copy)]
pub struct Applied {
    pub message: Message,
    pub active: bool,
    pub known: bool,
    pub held: Option<Baseline>,
}
impl core::fmt::Display for Applied {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let kind = match self.message.kind {
            Kind::ResetInactive => "reset-inactive",
            Kind::ResetActive => "reset-active",
            Kind::Sync => "sync",
            Kind::Edge => "edge",
        };
        write!(
            f,
            "MWM INPUT APPLY session={} epoch={} sequence={} kind={} active={} known={}",
            self.message.focus.session,
            self.message.focus.epoch,
            self.message.sequence,
            kind,
            self.active,
            self.known
        )?;
        if let Some(b) = self.held {
            write!(f, " modifiers={:02x} keys=", b.modifiers)?;
            for key in b.keys {
                write!(f, "{key:02x}")?;
            }
            Ok(())
        } else {
            write!(f, " held=unknown")
        }
    }
}
pub struct PhysicalTrace(pub Record);
impl core::fmt::Display for PhysicalTrace {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let r = self.0;
        let id = r.identity();
        let kind = match r.event() {
            Event::Press { .. } => "press",
            Event::Release { .. } => "release",
            Event::Sync(_) => "sync",
            Event::Lost { .. } => "lost",
        };
        write!(
            f,
            "MWM INPUT RECORD seat={} attachment={} lease={} sequence={} kind={}",
            id.seat,
            id.attachment,
            id.lease,
            r.sequence(),
            kind
        )
    }
}
