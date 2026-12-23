//! Actual terminal producer adapter. Data stdin never carries key frames.
use crate::conn::SessionChild;
use crate::keyboard::{Lease, Phase, Producer, Refusal};
use crate::keyboard_wire::{self as wire, Direction, Frame, Kind};
use crate::tty::LineDiscipline;

#[derive(Default)]
pub struct Foreground {
    pub producer: Producer,
    raw_active: bool,
    graphical: bool,
    mode: Option<wire::TerminalMode>,
    mode_request: u64,
}
pub trait PhysicalSeat {
    fn acquire(&mut self) -> Result<bool, ()>;
    fn retire(&mut self) -> Result<(), ()>;
    fn active(&self) -> bool;
    fn edge(&mut self) -> Result<Option<[u8; 4]>, ()>;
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
    pub fn terminal_mode(&self) -> bool {
        self.raw_active && self.mode.is_some()
    }

    pub fn output(&self, bytes: &[u8], into: &mut Vec<u8>) {
        if self.terminal_mode() && self.mode.is_some_and(|mode| !mode.onlcr()) {
            into.extend_from_slice(bytes);
        } else {
            crate::tty::output(bytes, into);
        }
    }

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
        self.request_with_seat(bytes, child, tty, queue_empty, echo, now, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn request_with_seat(
        &mut self,
        bytes: &[u8],
        child: &mut impl SessionChild,
        tty: Option<&mut LineDiscipline>,
        queue_empty: bool,
        echo: &mut Vec<u8>,
        now: u64,
        physical: Option<&mut dyn PhysicalSeat>,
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
            Kind::Prepare | Kind::PrepareGraphics | Kind::PrepareTerminal => {
                let graphical = frame.kind == Kind::PrepareGraphics;
                if graphical && physical.is_none() {
                    if !send(child, Kind::Refused, lease, &[wire::Refusal::Unavailable as u8], false)? {
                        return Err(());
                    }
                    return Ok(());
                }
                let mode = if frame.kind == Kind::PrepareTerminal {
                    Some(wire::TerminalMode::decode(frame.payload()[3]).map_err(|_| ())?)
                } else { None };
                let claimed = wire::Provenance::decode(&frame.payload()[..3]).map_err(|_| ())?;
                let terminal = tty.is_some() && actual.stdin == wire::InputKind::Terminal;
                // Shell routes can narrow terminal provenance but cannot widen it.
                let eligible = terminal
                    && claimed.stdout_terminal
                    && (actual.stdout_terminal || actual.stderr_terminal);
                let empty = queue_empty && tty.as_ref().is_some_and(|tty| !tty.keyboard_pending());
                match self.producer.prepare(lease, eligible, empty, now) {
                    Ok(()) => {
                        self.graphical = graphical;
                        self.mode = mode;
                        self.mode_request = 0;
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
                        if self.graphical && !physical.ok_or(())?.acquire()? {
                            if !self.producer.retire(lease, now) || !self.producer.restored(lease) {
                                return Err(());
                            }
                            self.graphical = false;
                            if !send(child, Kind::Refused, lease, &[wire::Refusal::Unavailable as u8], false)? {
                                return Err(());
                            }
                            return Ok(());
                        }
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
            Kind::TerminalMode => {
                let eligible = self.producer.lease().is_some_and(|current|
                    self.raw_active && self.mode.is_some() && self.producer.phase() == Phase::Keys
                        && current.child == lease.child && current.generation == lease.generation
                        && lease.correlation > current.correlation && lease.correlation > self.mode_request
                );
                if !eligible {
                    if !send(child, Kind::Refused, lease, &[wire::Refusal::Stale as u8], false)? {
                        return Err(());
                    }
                } else {
                    self.mode = Some(wire::TerminalMode::decode(frame.payload()[0]).map_err(|_| ())?);
                    self.mode_request = lease.correlation;
                    if !send(child, Kind::TerminalModeSet, lease, &[], false)? {
                        return Err(());
                    }
                }
            }
            Kind::Retire => {
                if !self.producer.retire(lease, now) {
                    return Err(());
                }
                if self.graphical && self.raw_active {
                    physical.ok_or(())?.retire()?;
                }
                self.graphical = false;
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
    pub fn graphical(&self) -> bool {
        self.graphical && self.raw_active && self.producer.keys_enabled()
    }

    pub fn raw_edge(&self, child: &mut impl SessionChild, event: [u8; 4]) -> Result<(), ()> {
        if !self.graphical() {
            return Err(());
        }
        let (outstanding, free) = child.foreground_outstanding().map_err(|_| ())?;
        let framed = wire::HEADER_BYTES + event.len() + 3;
        if outstanding.saturating_add(framed) > wire::KEY_BUDGET
            || free < framed + wire::CONTROL_RESERVE
        {
            return Err(());
        }
        let lease = self.producer.lease().ok_or(())?;
        send(child, Kind::RawKey, lease, &event, true)?.then_some(()).ok_or(())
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
        if self.graphical {
            if bytes.contains(&3) && !child.interrupt() {
                child.terminate();
            }
            return true;
        }
        let emit = |payload: &[u8]| {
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
        };
        let event = match self.mode {
            Some(mode) => tty.terminal_key_input(bytes, echo, mode.echo(), mode.interrupt(),
                                                 mode.carriage_return(), emit),
            None => tty.key_input(bytes, echo, emit),
        };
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
    /// The child released its endpoint: restore the terminal as `end` does,
    /// but return to cooked delivery instead of ending the conversation.
    pub fn release(&mut self, tty: Option<&mut LineDiscipline>, echo: &mut Vec<u8>) {
        if self.raw_active {
            if let Some(tty) = tty {
                tty.keyboard_restored(echo);
            }
            self.raw_active = false;
        }
        self.graphical = false;
        self.producer.released();
    }
    pub fn end(&mut self, tty: Option<&mut LineDiscipline>, echo: &mut Vec<u8>) {
        if self.raw_active {
            if let Some(tty) = tty {
                tty.keyboard_restored(echo);
            }
            self.raw_active = false;
        }
        self.graphical = false;
        self.producer.end();
    }
}
/// Ticks since boot: the kernel clock (the PIT tick, about 1 kHz), which does not restart with a connection,
/// a console or a session. Every deadline a keyboard producer keeps is set and checked on this clock, so every
/// caller that hands a producer its `now` passes this and nothing else.
///
/// On ABSD the kernel is asked directly, as it always was; `now` is the caller's reading of the same moment and
/// selects nothing there. The Linux host build has no kernel tick: it counts milliseconds from the host's boot
/// (`host_boot`) to `now`.
pub fn boot_ticks(now: std::time::Instant) -> u64 {
    #[cfg(target_os = "absd")]
    {
        let _ = now;
        absd_runtime::ticks()
    }
    #[cfg(not(target_os = "absd"))]
    {
        elapsed_ticks(now, host_boot())
    }
}

/// Ticks from `started` to `now`, at the nominal 1 kHz (milliseconds): the length of an interval, zero when
/// `now` is not after `started`. It restarts with whatever `started` names, so it is never a producer's clock.
pub fn elapsed_ticks(now: std::time::Instant, started: std::time::Instant) -> u64 {
    now.saturating_duration_since(started)
        .as_millis()
        .min(u64::MAX as u128) as u64
}

/// The instant the host booted, read once: now less the uptime the host reports. Only std is used, because
/// this file is also compiled outside the sshd crate (scripts/test-plain-input-session-composition.py). A host
/// that reports no uptime counts from this first reading instead; either way the origin belongs to the process
/// and never to a connection.
#[cfg(not(target_os = "absd"))]
fn host_boot() -> std::time::Instant {
    static BOOT: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    *BOOT.get_or_init(|| {
        let now = std::time::Instant::now();
        let up = std::fs::read_to_string("/proc/uptime").ok()
            .and_then(|text| text.split_whitespace().next()?.parse::<f64>().ok())
            .and_then(|seconds| std::time::Duration::try_from_secs_f64(seconds).ok())
            .unwrap_or(std::time::Duration::ZERO);
        now.checked_sub(up).unwrap_or(now)
    })
}

/// Single direct child owner. It has no shell administration endpoints.
// Unused in the Linux host build; used on ABSD or by other includers of this file.
#[allow(dead_code)]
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
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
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
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn hello(&self) -> Frame {
        Frame::new(Kind::Hello, 1, 0, 0, &self.provenance.encode()).unwrap()
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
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
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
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
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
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
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
    pub fn pending(&mut self) -> Option<Frame> {
        self.pending.take()
    }
    // Unused in the Linux host build; used on ABSD or by other includers of this file.
    #[allow(dead_code)]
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
    #[test]
    fn elapsed_ticks_is_the_interval_from_the_given_start() {
        let started = std::time::Instant::now();
        let reclaimed = started + std::time::Duration::from_millis(1234);
        assert_eq!(elapsed_ticks(reclaimed, started), 1234);
        assert_eq!(elapsed_ticks(started, reclaimed), 0);
        assert_eq!(elapsed_ticks(started, started), 0, "an interval starts at zero");
    }
    #[test]
    fn boot_ticks_does_not_restart_with_a_start() {
        use std::time::{Duration, Instant};
        let now = Instant::now();
        // The same `now` seen from two starts: an interval differs with its start, the boot clock cannot.
        let (young, old) = (now - Duration::from_millis(5_000), now - Duration::from_millis(7_000));
        assert_eq!((elapsed_ticks(now, young), elapsed_ticks(now, old)), (5_000, 7_000));
        let boot = boot_ticks(now);
        assert!(boot != elapsed_ticks(now, young) || boot != elapsed_ticks(now, old));
        // At a start the interval is zero; the boot clock is already running there.
        assert!(boot_ticks(young) > elapsed_ticks(young, young), "the boot clock was at zero at a start");
        // It advances with `now` exactly as an interval does: only the origin differs.
        assert_eq!(boot_ticks(now) - boot_ticks(young), 5_000);
        assert_eq!(boot_ticks(now) - boot_ticks(old), 7_000);
        // A start placed any distance before boot moves the interval and leaves the boot clock alone.
        let before_boot = now - Duration::from_millis(boot + 200_000);
        assert_eq!(elapsed_ticks(now, before_boot), boot + 200_000);
        assert_eq!(boot_ticks(now), boot);
    }
    /// Call sites no host test can drive (`Connection::bridge` needs a live channel, absd.rs is ABSD only) are
    /// held by their text: producer owners never name the interval, and the reclaim report is one.
    #[test]
    fn producer_owners_name_only_the_boot_clock_and_the_reclaim_report_an_interval() {
        for (file, text) in [("conn.rs", include_str!("../../ssh/src/conn.rs")), ("local_console.rs", include_str!("local_console.rs")), ("review02_conn.rs", include_str!("../../ssh/src/review02_conn.rs"))] {
            assert!(!text.contains("elapsed_ticks"), "{file} hands a producer an interval");
            assert!(text.contains("foreground::boot_ticks("), "{file} no longer reads the producer clock");
        }
        let absd = include_str!("../../served/src/absd.rs");
        assert_eq!(absd.matches("foreground::elapsed_ticks(Instant::now(), since)").count(), 2, "each transport reports reclaim_ms only since the first close");
        assert!(!absd.contains("boot_ticks"), "absd.rs reports a duration on the boot clock");
    }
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
