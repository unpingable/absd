//! Actual terminal producer adapter. Data stdin never carries key frames.
use crate::conn::SessionChild;
use crate::keyboard::{Lease, Phase, Producer, Refusal};
use crate::keyboard_wire::{self as wire, Direction, Frame, Kind};
use crate::tty::LineDiscipline;

#[derive(Default)]
pub struct Foreground {
    pub producer: Producer,
    raw_active: bool,
}
fn decode(bytes: &[u8]) -> Result<Frame, ()> {
    let mut decoder = wire::Decoder::new(Direction::OwnerToProducer);
    let mut result = None;
    for &byte in bytes {
        if result.is_some() {
            return Err(());
        }
        result = decoder.push(byte).map_err(|_| ())?;
    }
    result.ok_or(())
}
fn send(
    child: &mut impl SessionChild,
    kind: Kind,
    lease: Lease,
    payload: &[u8],
    key: bool,
) -> Result<bool, ()> {
    let frame = Frame::new(
        kind,
        lease.child,
        lease.generation,
        lease.correlation,
        payload,
    )
    .map_err(|_| ())?;
    let mut bytes = [0; wire::MAX_FRAME];
    let n = frame.encode(&mut bytes).map_err(|_| ())?;
    child.foreground_event(&bytes[..n], key).map_err(|_| ())
}
fn reason(reason: Refusal) -> wire::Refusal {
    match reason {
        Refusal::PendingInput => wire::Refusal::PendingInput,
        Refusal::Busy => wire::Refusal::Busy,
        Refusal::Nonterminal => wire::Refusal::NonTerminal,
        Refusal::Stale => wire::Refusal::Stale,
        Refusal::Unknown => wire::Refusal::Unavailable,
    }
}
impl Foreground {
    pub fn cooked(&self) -> bool {
        self.producer.phase() == Phase::Cooked
    }
    pub fn request(
        &mut self,
        bytes: &[u8],
        child: &mut impl SessionChild,
        tty: Option<&mut LineDiscipline>,
        queue_empty: bool,
        echo: &mut Vec<u8>,
        now: u64,
    ) -> Result<(), ()> {
        let frame = decode(bytes)?;
        let lease = Lease {
            child: frame.child_id,
            generation: frame.lease,
            correlation: frame.request_id,
        };
        let actual = child.foreground_provenance();
        let mut tty = tty;
        if let Some(tty) = tty.as_mut() {
            tty.pending_source_bytes(usize::from(!queue_empty));
        }
        match frame.kind {
            Kind::Provenance => {
                if !send(child, Kind::Provenance, lease, &actual.encode(), false)? {
                    return Err(());
                }
            }
            Kind::Prepare => {
                let claimed = wire::Provenance::decode(frame.payload()).map_err(|_| ())?;
                let terminal = tty.is_some() && actual.stdin == wire::InputKind::Terminal;
                // Shell routes can narrow terminal provenance but cannot widen it.
                let eligible = terminal
                    && claimed.stdout_terminal
                    && (actual.stdout_terminal || actual.stderr_terminal);
                let empty = queue_empty && tty.as_ref().is_some_and(|tty| !tty.keyboard_pending());
                match self.producer.prepare(lease, eligible, empty, now) {
                    Ok(()) => {
                        if !send(child, Kind::Prepared, lease, &[], false)? {
                            return Err(());
                        }
                    }
                    Err(why) => {
                        if !send(child, Kind::Refused, lease, &[reason(why) as u8], false)? {
                            return Err(());
                        }
                    }
                }
            }
            Kind::Commit => {
                if self.producer.phase() == Phase::Restoring {
                    if !self.producer.retire(lease, now) {
                        return Err(());
                    }
                    if self.raw_active {
                        if let Some(tty) = tty.as_mut() {
                            tty.keyboard_restored(echo);
                        }
                        self.raw_active = false;
                    }
                    if !self.producer.restored(lease) {
                        return Err(());
                    }
                    if !send(
                        child,
                        Kind::Refused,
                        lease,
                        &[wire::Refusal::Busy as u8],
                        false,
                    )? {
                        return Err(());
                    }
                    return Ok(());
                }
                if self.producer.phase() == Phase::Keys {
                    return Err(());
                }
                let empty = child.terminal_fifo_empty().map_err(|_| ());
                let live = matches!(child.final_wait(), Ok(None));
                let empty = empty.map(|fifo| {
                    fifo && queue_empty && tty.as_ref().is_some_and(|tty| !tty.keyboard_pending())
                });
                match self.producer.ready(lease, empty, live, now) {
                    Ok(()) => {
                        self.raw_active = true;
                        if !send(child, Kind::Ready, lease, &[], false)? {
                            return Err(());
                        }
                    }
                    Err(why) => {
                        // Local mode is restored before publishing a known refusal.
                        if self.producer.phase() == Phase::Restoring {
                            if self.raw_active {
                                if let Some(tty) = tty.as_mut() {
                                    tty.keyboard_restored(echo);
                                }
                                self.raw_active = false;
                            }
                            self.producer.restored(lease);
                        }
                        if !send(child, Kind::Refused, lease, &[reason(why) as u8], false)? {
                            return Err(());
                        }
                    }
                }
            }
            Kind::Retire => {
                if !self.producer.retire(lease, now) {
                    return Err(());
                }
                if self.raw_active {
                    if let Some(tty) = tty.as_mut() {
                        tty.keyboard_restored(echo);
                    }
                    self.raw_active = false;
                }
                if !self.producer.restored(lease) {
                    return Err(());
                }
                if !send(child, Kind::Restored, lease, &[], false)? {
                    return Err(());
                }
            }
            _ => return Err(()),
        }
        Ok(())
    }
    pub fn input(
        &mut self,
        child: &mut impl SessionChild,
        tty: &mut LineDiscipline,
        bytes: &[u8],
        echo: &mut Vec<u8>,
        now: u64,
    ) -> bool {
        let Some(lease) = self.producer.lease() else {
            return false;
        };
        if !self.producer.keys_enabled() {
            return false;
        }
        if !matches!(child.final_wait(), Ok(None)) {
            self.end(Some(tty), echo);
            child.terminate();
            return true;
        }
        let event = tty.key_input(bytes, echo, |payload| {
            let Ok((outstanding, free)) = child.foreground_outstanding() else {
                return false;
            };
            // Include the session envelope (3) even for a direct endpoint,
            // conservatively preserving the same bound for both adapters.
            let framed = wire::HEADER_BYTES + payload.len() + 3;
            if outstanding.saturating_add(framed) > wire::KEY_BUDGET
                || free < framed + wire::CONTROL_RESERVE
            {
                return false;
            }
            matches!(send(child, Kind::Key, lease, payload, true), Ok(true))
        });
        if event.interrupt || event.overflow {
            self.restore_local(tty, echo, now);
            // Interrupt/control progresses independently of a nonreading child.
            if !child.interrupt() {
                child.terminate();
            }
        }
        true
    }
    pub fn restore_local(&mut self, tty: &mut LineDiscipline, echo: &mut Vec<u8>, now: u64) {
        if let Some(lease) = self.producer.lease() {
            self.producer.retire(lease, now);
            if self.raw_active {
                tty.keyboard_restored(echo);
                self.raw_active = false;
            }
        }
    }
    pub fn end(&mut self, tty: Option<&mut LineDiscipline>, echo: &mut Vec<u8>) {
        if self.raw_active {
            if let Some(tty) = tty {
                tty.keyboard_restored(echo);
            }
            self.raw_active = false;
        }
        self.producer.end();
    }
}
pub fn ticks(now: std::time::Instant, started: std::time::Instant) -> u64 {
    #[cfg(target_os = "absd")]
    {
        let _ = (now, started);
        absd_runtime::ticks()
    }
    #[cfg(not(target_os = "absd"))]
    {
        now.saturating_duration_since(started)
            .as_millis()
            .min(u64::MAX as u128) as u64
    }
}

/// Single direct child owner. It has no shell administration endpoints.
pub struct Direct {
    provenance: wire::Provenance,
    intent: Option<wire::DataIntent>,
    lease: wire::Counter,
    operation: wire::Counter,
    active: u64,
    child_request: u64,
    latest_child_request: u64,
    key_operation: u64,
    pending: Option<Frame>,
    expected: Option<(Kind, u64)>,
}
impl Direct {
    pub fn new(provenance: wire::Provenance) -> Self {
        Self {
            provenance,
            intent: None,
            lease: wire::Counter::new(),
            operation: wire::Counter::new(),
            active: 0,
            child_request: 0,
            latest_child_request: 0,
            key_operation: 0,
            pending: None,
            expected: None,
        }
    }
    pub fn hello(&self) -> Frame {
        Frame::new(Kind::Hello, 1, 0, 0, &self.provenance.encode()).unwrap()
    }
    fn refuse(&self, request: &Frame, why: wire::Refusal) -> Frame {
        Frame::new(
            Kind::Refused,
            1,
            request.lease,
            request.request_id,
            &[why as u8],
        )
        .unwrap()
    }
    fn operation(&mut self, kind: Kind) -> Result<(), ()> {
        let request = self.operation.next().map_err(|_| ())?;
        let payload = if kind == Kind::Prepare {
            self.provenance.encode().to_vec()
        } else {
            Vec::new()
        };
        self.pending = Some(Frame::new(kind, 1, self.active, request, &payload).map_err(|_| ())?);
        self.expected = Some((kind, request));
        Ok(())
    }
    pub fn request(&mut self, request: Frame) -> Result<Option<Frame>, ()> {
        request
            .validate_direction(Direction::ChildToOwner)
            .map_err(|_| ())?;
        if request.child_id != 1 || request.request_id <= self.latest_child_request {
            return Err(());
        }
        self.latest_child_request = request.request_id;
        match request.kind {
            Kind::Declare => {
                let intent = wire::DataIntent::decode(request.payload()[0]).map_err(|_| ())?;
                if self.intent.is_some_and(|old| old != intent) {
                    return Ok(Some(self.refuse(&request, wire::Refusal::DataInput)));
                }
                self.intent = Some(intent);
                Ok(Some(
                    Frame::new(Kind::Declared, 1, 0, request.request_id, &[]).unwrap(),
                ))
            }
            Kind::Acquire => {
                let intent = wire::DataIntent::decode(request.payload()[0]).map_err(|_| ())?;
                if self.active != 0 {
                    return Ok(Some(self.refuse(&request, wire::Refusal::Busy)));
                }
                if self.intent != Some(intent) {
                    return Ok(Some(self.refuse(&request, wire::Refusal::IntentUnresolved)));
                }
                if !self.provenance.stdout_terminal {
                    return Ok(Some(self.refuse(&request, wire::Refusal::NonTerminal)));
                }
                if self.provenance.stdin == wire::InputKind::Terminal
                    && intent == wire::DataIntent::Data
                {
                    return Ok(Some(self.refuse(&request, wire::Refusal::DataInput)));
                }
                self.active = self.lease.next().map_err(|_| ())?;
                self.child_request = request.request_id;
                self.operation(Kind::Prepare)?;
                Ok(None)
            }
            Kind::Release => {
                if request.lease != self.active || self.active == 0 {
                    return Err(());
                }
                self.child_request = request.request_id;
                self.operation(Kind::Retire)?;
                Ok(None)
            }
            _ => Err(()),
        }
    }
    pub fn pending(&mut self) -> Option<Frame> {
        self.pending.take()
    }
    pub fn event(&mut self, event: Frame) -> Result<Option<Frame>, ()> {
        event
            .validate_direction(Direction::ProducerToOwner)
            .map_err(|_| ())?;
        if event.child_id != 1 || event.lease != self.active {
            return Err(());
        }
        if event.kind == Kind::Key {
            if self.expected.is_some() || self.active == 0 || event.request_id != self.key_operation
            {
                return Err(());
            }
            return Ok(Some(
                Frame::new(
                    Kind::Key,
                    1,
                    self.active,
                    self.child_request,
                    event.payload(),
                )
                .map_err(|_| ())?,
            ));
        }
        let (operation, correlation) = self.expected.ok_or(())?;
        if event.request_id != correlation {
            return Err(());
        }
        match (operation, event.kind) {
            (Kind::Prepare, Kind::Prepared) => {
                self.operation(Kind::Commit)?;
                Ok(None)
            }
            (Kind::Commit, Kind::Ready) => {
                self.key_operation = correlation;
                self.expected = None;
                Ok(Some(
                    Frame::new(Kind::Ready, 1, self.active, self.child_request, &[]).unwrap(),
                ))
            }
            (_, Kind::Refused) => {
                let reply = Frame::new(Kind::Refused, 1, 0, self.child_request, event.payload())
                    .map_err(|_| ())?;
                self.active = 0;
                self.expected = None;
                Ok(Some(reply))
            }
            (Kind::Retire, Kind::Restored) => {
                let reply =
                    Frame::new(Kind::Restored, 1, self.active, self.child_request, &[]).unwrap();
                self.active = 0;
                self.expected = None;
                Ok(Some(reply))
            }
            _ => Err(()),
        }
    }
}

#[cfg(test)]
mod direct_tests {
    use super::*;
    fn direct(terminal: bool) -> Direct {
        Direct::new(wire::Provenance {
            stdin: if terminal {
                wire::InputKind::Terminal
            } else {
                wire::InputKind::Stream
            },
            stdout_terminal: terminal,
            stderr_terminal: terminal,
        })
    }
    fn child(kind: Kind, lease: u64, request: u64, payload: &[u8]) -> Frame {
        Frame::new(kind, 1, lease, request, payload).unwrap()
    }
    #[test]
    fn direct_owner_drives_real_handshake_and_fresh_lease_without_shell_controls() {
        let mut d = direct(true);
        assert_eq!(d.hello().payload(), &[1, 1, 1]);
        assert_eq!(
            d.request(child(Kind::Declare, 0, 1, &[1]))
                .unwrap()
                .unwrap()
                .kind,
            Kind::Declared
        );
        assert!(
            d.request(child(Kind::Acquire, 0, 2, &[1]))
                .unwrap()
                .is_none()
        );
        let prepare = d.pending().unwrap();
        assert_eq!(prepare.kind, Kind::Prepare);
        assert!(
            d.event(child(
                Kind::Prepared,
                prepare.lease,
                prepare.request_id,
                &[]
            ))
            .unwrap()
            .is_none()
        );
        let commit = d.pending().unwrap();
        assert_eq!(commit.kind, Kind::Commit);
        let ready = d
            .event(child(Kind::Ready, commit.lease, commit.request_id, &[]))
            .unwrap()
            .unwrap();
        assert_eq!(ready.request_id, 2);
        let key = d
            .event(child(Kind::Key, commit.lease, commit.request_id, b"q"))
            .unwrap()
            .unwrap();
        assert_eq!(key.request_id, 2);
        d.request(child(Kind::Release, ready.lease, 3, &[]))
            .unwrap();
        let retire = d.pending().unwrap();
        let restored = d
            .event(child(Kind::Restored, retire.lease, retire.request_id, &[]))
            .unwrap()
            .unwrap();
        assert_eq!(restored.request_id, 3);
        d.request(child(Kind::Acquire, 0, 4, &[1])).unwrap();
        assert!(d.pending().unwrap().lease > ready.lease);
    }
    #[test]
    fn direct_nonpty_and_terminal_data_are_typed_refusals_and_stale_requests_fail() {
        for (terminal, intent, reason) in [
            (false, 1, wire::Refusal::NonTerminal),
            (true, 2, wire::Refusal::DataInput),
        ] {
            let mut d = direct(terminal);
            d.request(child(Kind::Declare, 0, 1, &[intent])).unwrap();
            let refusal = d
                .request(child(Kind::Acquire, 0, 2, &[intent]))
                .unwrap()
                .unwrap();
            assert_eq!(refusal.payload(), &[reason as u8]);
            assert!(d.pending().is_none());
            assert!(d.request(child(Kind::Acquire, 0, 2, &[intent])).is_err());
        }
        let mut d = direct(true);
        assert!(d.request(child(Kind::Retire, 1, 1, &[])).is_err());
    }
}
