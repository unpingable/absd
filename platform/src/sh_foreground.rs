//! One fresh restricted child endpoint. The pipeline supervisor owns its
//! lifetime; keys never enter the child's data stdin.

use std::collections::VecDeque;
use std::io;

use super::key_wire::{self as wire, Decoder, Direction, Frame, Kind};

fn error(message: &'static str) -> io::Error { io::Error::other(message) }

pub struct Endpoint {
    pub child_id: u64,
    pub events: u64,
    pub(crate) graphics: Option<absd_runtime::graphics::Reservation>,
    requests: u64,
    decoder: Decoder,
    output: VecDeque<Frame>,
    last_request: u64,
    failed: bool,
    peer_closed: bool,
    pending: Option<absd_runtime::child_endpoints::Ticket<1>>,
}

impl Endpoint {
    /// Arms only the immediately following spawn. The caller must always
    /// cancel unspent child ends, including failure before runtime spawn.
    pub fn arm(child_id: u64, provenance: wire::Provenance) -> io::Result<Self> {
        let accounted = absd_runtime::process::account_mode()
            .map_err(|_| error("foreground endpoint allocation failed"))?;
        let (events, requests, pending) = if accounted {
            (0, 0, Some(absd_runtime::foreground::arm_next_child()
                .map_err(|_| error("foreground endpoint allocation failed"))?))
        } else {
            let (events, requests) = absd_runtime::foreground::give_next_child()
                .map_err(|_| error("foreground endpoint allocation failed"))?;
            (events, requests, None)
        };
        let mut endpoint = Self {
            child_id, events, requests, graphics: None,
            decoder: Decoder::new(Direction::ChildToOwner),
            output: VecDeque::new(), last_request: 0, failed: false, peer_closed: false, pending,
        };
        let hello = Frame::new(Kind::Hello, child_id, 0, 0, &provenance.encode())
            .map_err(|_| error("invalid foreground identity"))?;
        if endpoint.pending.is_some() {
            endpoint.output.push_back(hello);
        } else {
            endpoint.queue(hello)?;
            endpoint.flush()?;
        }
        Ok(endpoint)
    }

    pub fn queue(&mut self, frame: Frame) -> io::Result<()> {
        if self.failed { return Err(error("foreground endpoint is poisoned")); }
        frame.validate_direction(Direction::OwnerToChild)
            .map_err(|_| error("invalid foreground reply direction"))?;
        if frame.child_id != self.child_id { return Err(error("wrong foreground child")); }
        let [available, _, readers, _] = absd_runtime::fsd::pipe_info(self.events)
            .map_err(|_| error("foreground events pipe unavailable"))?;
        if readers == 0 { return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "foreground child closed events")); }
        let queued: usize = self.output.iter().map(Frame::encoded_len).sum();
        let used = usize::try_from(available).unwrap_or(usize::MAX)
            .saturating_add(queued).saturating_add(frame.encoded_len());
        let limit = if matches!(frame.kind, Kind::Key | Kind::RawKey) { wire::KEY_BUDGET }
            else { wire::KEY_BUDGET + wire::CONTROL_RESERVE };
        if used > limit { return Err(error("foreground events queue full")); }
        if matches!(frame.kind, Kind::Key | Kind::RawKey) { self.output.push_back(frame); }
        else {
            let before_keys = self.output.iter().position(|frame| matches!(frame.kind, Kind::Key | Kind::RawKey)).unwrap_or(self.output.len());
            self.output.insert(before_keys, frame);
        }
        Ok(())
    }

    /// Only this owner writes this pipe. With enough observed free space,
    /// a reader can only increase that space before this whole-frame write.
    /// An unexpected partial write poisons the endpoint rather than letting
    /// retirement bytes splice into a partial key frame.
    pub fn flush(&mut self) -> io::Result<bool> {
        if self.failed { return Err(error("foreground endpoint is poisoned")); }
        if let Some(ticket) = self.pending.take() {
            let parents = ticket.finish()
                .map_err(|_| error("foreground endpoint materialization failed"))?;
            let (pairs, _) = parents.into_pairs();
            self.events = pairs[0].0;
            self.requests = pairs[0].1;
        }
        let mut moved = false;
        while let Some(frame) = self.output.front() {
            let [_, space, readers, writers] = absd_runtime::fsd::pipe_info(self.events)
                .map_err(|_| error("foreground events pipe unavailable"))?;
            if readers == 0 { return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "foreground child closed events")); }
            if writers != 1 { return Err(error("foreground events writer is not exclusive")); }
            let reserve = if matches!(frame.kind, Kind::Key | Kind::RawKey) { wire::CONTROL_RESERVE } else { 0 };
            if space < (frame.encoded_len() + reserve) as u64 { break; }
            let mut bytes = [0; wire::MAX_FRAME];
            let n = frame.encode(&mut bytes).map_err(|_| error("invalid foreground reply"))?;
            match absd_runtime::write_within(self.events, &bytes[..n], 1) {
                Ok(written) if written == n => { self.output.pop_front(); moved = true; },
                Ok(_) => {
                    if absd_runtime::fsd::pipe_info(self.events).is_ok_and(|[_, _, readers, _]| readers == 0) {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "foreground child closed events"));
                    }
                    self.failed = true;
                    return Err(error("partial or failed foreground frame write"));
                },
                Err(-110) => break,
                Err(-32) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "foreground child closed events")),
                _ => { self.failed = true; return Err(error("partial or failed foreground frame write")); },
            }
        }
        Ok(moved)
    }

    /// At most one complete request per supervision turn. A fragmented frame
    /// lives in a fixed-size decoder, never in an unbounded request buffer.
    pub fn receive(&mut self) -> io::Result<Option<Frame>> {
        if self.failed { return Err(error("foreground endpoint is poisoned")); }
        for _ in 0..wire::MAX_FRAME {
            let [available, _, _, writers] = absd_runtime::fsd::pipe_info(self.requests)
                .map_err(|_| error("foreground requests pipe unavailable"))?;
            if available == 0 {
                return if writers == 0 {
                    Err(io::Error::new(if self.decoder.is_partial() { io::ErrorKind::InvalidData }
                        else { io::ErrorKind::UnexpectedEof }, "foreground child closed requests"))
                } else { Ok(None) };
            }
            let mut byte = [0];
            match absd_runtime::read_within(self.requests, &mut byte, 1) {
                Ok(1) => {},
                Err(-110) => return Ok(None),
                _ => return Err(error("foreground request read failed")),
            }
            if let Some(frame) = self.decoder.push(byte[0]).map_err(|_| error("malformed foreground request"))? {
                if frame.child_id != self.child_id || frame.request_id <= self.last_request {
                    return Err(error("stale foreground child or request"));
                }
                self.last_request = frame.request_id;
                return Ok(Some(frame));
            }
        }
        Ok(None)
    }

    pub fn discard_queued_keys(&mut self, lease: u64) {
        self.output.retain(|frame| !matches!(frame.kind, Kind::Key | Kind::RawKey) || frame.lease != lease);
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        if self.events != 0 { let _ = absd_runtime::close(self.events); }
        if self.requests != 0 { let _ = absd_runtime::close(self.requests); }
    }
}

pub fn decode_event(bytes: &[u8]) -> io::Result<Frame> {
    let mut decoder = Decoder::new(Direction::ProducerToOwner);
    let mut frame = None;
    for byte in bytes {
        if frame.is_some() { return Err(error("multiple foreground event frames")); }
        frame = decoder.push(*byte).map_err(|_| error("malformed foreground event"))?;
    }
    frame.ok_or_else(|| error("incomplete foreground event"))
}

pub fn encoded(frame: &Frame) -> io::Result<Vec<u8>> {
    let mut bytes = [0; wire::MAX_FRAME];
    let n = frame.encode(&mut bytes).map_err(|_| error("malformed foreground frame"))?;
    Ok(bytes[..n].to_vec())
}

use super::sh_keyboard::{Admission, Cohort, Counter, Intent, Route};
use super::{Control, Ran, Child};

const SETTLEMENT_TICKS: u64 = 5_000;

struct Pending { stage: usize, request: Frame, deadline: u64 }
struct Active {
    stage: usize, child: u64, generation: u64,
    acquisition: u64, producer_request: u64, terminal: bool,
}

/// Kept beside the actual foreground children, never a process-name registry.
pub struct Pipeline<'a> {
    strict_cleanup: bool,
    endpoints: Vec<Option<Endpoint>>,
    cohort: Cohort,
    provenance: Vec<wire::Provenance>,
    pending: Option<Pending>,
    active: Option<Active>,
    leases: &'a mut Counter,
    requests: &'a mut Counter,
}

impl<'a> Pipeline<'a> {
    pub fn new(endpoints: Vec<Option<Endpoint>>, routes: Vec<Route>, provenance: Vec<wire::Provenance>,
        leases: &'a mut Counter, requests: &'a mut Counter) -> Self {
        Self { strict_cleanup: false, endpoints, cohort: Cohort::new(routes), provenance, pending: None, active: None, leases, requests }
    }

    pub fn use_strict_cleanup(&mut self) { self.strict_cleanup = true; }
    pub fn strict_cleanup(&self) -> bool { self.strict_cleanup }

    pub fn graphical_stage(&self, stage: usize) -> bool {
        self.endpoints[stage].as_ref().is_some_and(|endpoint| endpoint.graphics.is_some())
    }

    /// Withdraw the child's display and input before submitting an end intent
    /// or waiting for the upstream producer. Keep the lease for restoration.
    pub fn force_revoke(&mut self) -> io::Result<Option<usize>> {
        self.pending = None;
        let Some(active) = self.active.as_ref() else { return Ok(None); };
        if !self.graphical_stage(active.stage) { return Ok(None); }
        let mut endpoint = self.endpoints[active.stage].take().expect("graphical endpoint");
        let graphics = endpoint.graphics.take().expect("display reservation");
        graphics.revoke_with_input(endpoint.events)
            .map_err(|_| error("the previous application may still own the display. Display revocation failed"))?;
        endpoint.events = 0; // The kernel withdrew this writer with the display.
        Ok(Some(active.stage))
    }

    fn next_request(&mut self) -> io::Result<u64> {
        self.requests.take().ok_or_else(|| error("foreground request identities exhausted"))
    }

    fn answer(&mut self, stage: usize, kind: Kind, lease: u64, request: u64, payload: &[u8]) -> io::Result<()> {
        let endpoint = self.endpoints.get_mut(stage).and_then(Option::as_mut)
            .ok_or_else(|| error("foreground endpoint ended"))?;
        let frame = Frame::new(kind, endpoint.child_id, lease, request, payload)
            .map_err(|_| error("invalid foreground response"))?;
        endpoint.queue(frame)?;
        endpoint.flush()?;
        Ok(())
    }

    fn refuse(&mut self, stage: usize, request: u64, why: wire::Refusal) -> io::Result<()> {
        if self.answer(stage, Kind::Refused, 0, request, &[why as u8]).is_err() {
            self.endpoints[stage] = None;
        }
        Ok(())
    }

    /// A retirement reply is upstream proof of restored producer state.
    /// Delivery of the optional downstream reply is not that proof.
    fn retire(&mut self, channel: &mut Control, reply: Option<u64>) -> io::Result<()> {
        let Some(active) = self.active.take() else { return Ok(()); };
        if let Some(endpoint) = self.endpoints[active.stage].as_mut() {
            endpoint.discard_queued_keys(active.generation);
            // Revocation fences all aliases before the producer restores and
            // redraws. The child may have closed only one of its endpoints.
            if let Some(graphics) = endpoint.graphics.take() {
                graphics.revoke().map_err(|_| error("the previous application may still own the display. Display revocation failed"))?;
            }
        }
        let request = self.next_request()?;
        let frame = Frame::new(Kind::Retire, active.child, active.generation, request, &[])
            .map_err(|_| error("invalid foreground retirement"))?;
        let restored = channel.ask_foreground(&frame)
            .map_err(|error| io::Error::new(io::ErrorKind::ConnectionAborted, error))?;
        if restored.kind != Kind::Restored { return Err(error("the previous application has not confirmed release of the display and input")); }
        channel.foreground_retired = channel.foreground_retired.max(active.generation);
        if let Some(request) = reply {
            // A gone/non-reading child cannot hold producer restoration hostage.
            if self.answer(active.stage, Kind::Restored, active.generation, request, &[]).is_err() {
                self.endpoints[active.stage] = None;
            }
        }
        Ok(())
    }

    pub fn child_ended(&mut self, stage: usize, channel: &mut Control) -> io::Result<()> {
        if self.active.as_ref().is_some_and(|active| active.stage == stage) { self.retire(channel, None)?; }
        if self.pending.as_ref().is_some_and(|pending| pending.stage == stage) { self.pending = None; }
        self.cohort.ended(stage);
        self.endpoints[stage] = None;
        Ok(())
    }

    pub fn cancel(&mut self, channel: &mut Control) -> io::Result<()> {
        self.pending = None;
        self.retire(channel, None)
    }

    pub fn event(&mut self, frame: Frame, channel: &mut Control) -> io::Result<()> {
        if frame.lease != 0 && frame.lease <= channel.foreground_retired { return Ok(()); }
        let Some(active) = self.active.as_ref() else { return Err(error("unsolicited foreground event")); };
        let graphical = self.endpoints[active.stage].as_ref()
            .is_some_and(|endpoint| endpoint.graphics.is_some());
        let expected = if graphical { Kind::RawKey } else { Kind::Key };
        if frame.kind != expected || frame.child_id != active.child || frame.lease != active.generation
            || frame.request_id != active.producer_request {
            return Err(error("foreground key identity mismatch"));
        }
        let forwarded = Frame::new(frame.kind, active.child, active.generation, active.acquisition, frame.payload())
            .map_err(|_| error("invalid foreground key"))?;
        let stage = active.stage;
        let endpoint = self.endpoints[stage].as_mut().ok_or_else(|| error("foreground endpoint ended"))?;
        if endpoint.peer_closed { return Ok(()); }
        if let Err(error) = endpoint.queue(forwarded) {
            if graphical {
                if error.kind() == io::ErrorKind::UnexpectedEof {
                    // An ordinary exit may close its pipe just before reaping.
                    endpoint.peer_closed = true;
                    return Ok(());
                }
                return Err(error);
            }
            self.retire(channel, None)?;
            self.endpoints[stage] = None;
        }
        Ok(())
    }

    fn receive(&mut self, stage: usize, frame: Frame, channel: &mut Control, now: u64) -> io::Result<()> {
        match frame.kind {
            Kind::Declare => {
                let intent = match wire::DataIntent::decode(frame.payload()[0]) {
                    Ok(wire::DataIntent::Unused) => Intent::Unused,
                    Ok(wire::DataIntent::Data) => Intent::Data,
                    Err(_) => return Err(error("invalid input declaration")),
                };
                if self.cohort.declare(stage, intent).is_err() {
                    self.refuse(stage, frame.request_id, wire::Refusal::Ineligible)
                } else {
                    if self.answer(stage, Kind::Declared, 0, frame.request_id, &[]).is_err() { self.endpoints[stage] = None; }
                    Ok(())
                }
            }
            Kind::Acquire | Kind::AcquireGraphics | Kind::AcquireTerminal => {
                if self.pending.is_some() || self.active.is_some() {
                    return self.refuse(stage, frame.request_id, wire::Refusal::Busy);
                }
                let graphical = self.endpoints[stage].as_ref()
                    .is_some_and(|endpoint| endpoint.graphics.is_some());
                if graphical != (frame.kind == Kind::AcquireGraphics) {
                    return self.refuse(stage, frame.request_id, wire::Refusal::Ineligible);
                }
                let intent = if graphical || frame.kind == Kind::AcquireTerminal { Intent::Unused } else {
                    match wire::DataIntent::decode(frame.payload()[0]) {
                        Ok(wire::DataIntent::Unused) => Intent::Unused,
                        Ok(wire::DataIntent::Data) => Intent::Data,
                        Err(_) => return Err(error("invalid input declaration")),
                    }
                };
                if self.cohort.declare(stage, intent).is_err() {
                    return self.refuse(stage, frame.request_id, wire::Refusal::Ineligible);
                }
                self.pending = Some(Pending { stage, request: frame, deadline: now.saturating_add(SETTLEMENT_TICKS) });
                Ok(())
            }
            Kind::TerminalMode => {
                let Some(active) = self.active.as_ref().filter(|active|
                    active.stage == stage && active.generation == frame.lease && active.terminal
                ) else {
                    return self.refuse(stage, frame.request_id, wire::Refusal::Stale);
                };
                let generation = active.generation;
                let acquired = active.acquisition;
                let producer_request = active.producer_request;
                let child = active.child;
                let request = self.next_request()?;
                let configure = Frame::new(Kind::TerminalMode, child, generation, request, frame.payload())
                    .map_err(|_| error("invalid terminal mode"))?;
                let response = channel.ask_foreground_with_keys(&configure, |key| {
                    key.matches(child, generation, producer_request)
                        .map_err(|_| error("foreground key identity mismatch during mode change"))?;
                    self.answer(stage, Kind::Key, generation, acquired, key.payload())
                }).map_err(|cause| io::Error::new(io::ErrorKind::ConnectionAborted, cause))?;
                match response.kind {
                    Kind::TerminalModeSet => self.answer(stage, Kind::TerminalModeSet, generation, frame.request_id, &[]),
                    Kind::Refused => self.answer(stage, Kind::Refused, generation, frame.request_id, response.payload()),
                    _ => Err(error("terminal mode was not acknowledged")),
                }
            }
            Kind::Release => {
                let matched = self.active.as_ref().is_some_and(|active| active.stage == stage && active.generation == frame.lease);
                if !matched { self.refuse(stage, frame.request_id, wire::Refusal::Stale) }
                else { self.retire(channel, Some(frame.request_id)) }
            }
            _ => Err(error("invalid child foreground operation")),
        }
    }

    fn start_ready(&mut self, channel: &mut Control, children: &mut [Option<Child>], now: u64) -> io::Result<()> {
        let Some(pending) = self.pending.as_ref() else { return Ok(()); };
        let admission = self.cohort.admission(pending.stage, now, pending.deadline);
        if admission == Admission::Pending { return Ok(()); }
        let pending = self.pending.take().expect("pending acquisition");
        let stage = pending.stage;
        if let Admission::Refused(why) = admission {
            use super::sh_keyboard::Refusal as R;
            let reason = match why {
                R::NoTerminalOutput => wire::Refusal::NonTerminal,
                R::TerminalData | R::CompetingInput => wire::Refusal::DataInput,
                R::UnresolvedInput => wire::Refusal::IntentUnresolved,
                _ => wire::Refusal::Ineligible,
            };
            return self.refuse(stage, pending.request.request_id, reason);
        }
        let generation = self.leases.take().ok_or_else(|| error("foreground lease identities exhausted"))?;
        let prepare_id = self.next_request()?;
        let child = pending.request.child_id;
        let terminal = pending.request.kind == Kind::AcquireTerminal;
        let kind = match pending.request.kind {
            Kind::AcquireGraphics => Kind::PrepareGraphics,
            Kind::AcquireTerminal => Kind::PrepareTerminal,
            _ => Kind::Prepare,
        };
        let provenance = self.provenance[stage].encode();
        let mut payload = [provenance[0], provenance[1], provenance[2], 0];
        if terminal { payload[3] = pending.request.payload()[0]; }
        let prepare = Frame::new(kind, child, generation, prepare_id, &payload[..if terminal { 4 } else { 3 }])
            .map_err(|_| error("invalid foreground preparation"))?;
        self.active = Some(Active { stage, child, generation, acquisition: pending.request.request_id, producer_request: prepare_id, terminal });
        let response = channel.ask_foreground(&prepare)
            .map_err(|error| io::Error::new(io::ErrorKind::ConnectionAborted, error))?;
        if response.kind == Kind::Refused {
            self.active = None;
            return self.refuse(stage, pending.request.request_id, wire::Refusal::decode(response.payload()[0])
                .map_err(|_| error("invalid producer refusal"))?);
        }
        if response.kind != Kind::Prepared { return Err(error("foreground preparation not acknowledged")); }
        let live = children.get_mut(stage).and_then(Option::as_mut)
            .is_some_and(|child| matches!(child.try_wait(), Ok(None)));
        let (input, _) = absd_runtime::standard_stream_handles();
        let empty = input != 0 && absd_runtime::fsd::pipe_info(input).is_ok_and(|[available, ..]| available == 0);
        if !live || !empty || channel.prompt_cancelled {
            self.retire(channel, None)?;
            if !live { return Ok(()); }
            return self.refuse(stage, pending.request.request_id, wire::Refusal::PendingInput);
        }
        let commit_id = self.next_request()?;
        let commit = Frame::new(Kind::Commit, child, generation, commit_id, &[])
            .map_err(|_| error("invalid foreground commit"))?;
        self.active.as_mut().expect("prepared lease").producer_request = commit_id;
        let response = channel.ask_foreground(&commit)
            .map_err(|error| io::Error::new(io::ErrorKind::ConnectionAborted, error))?;
        if response.kind == Kind::Refused {
            self.active = None;
            channel.foreground_retired = channel.foreground_retired.max(generation);
            return self.refuse(stage, pending.request.request_id, wire::Refusal::decode(response.payload()[0])
                .map_err(|_| error("invalid producer refusal"))?);
        }
        if response.kind != Kind::Ready { return Err(error("foreground commit not acknowledged")); }
        if channel.prompt_cancelled { return Ok(()); }
        let child_pid = children.get_mut(stage).and_then(Option::as_mut)
            .and_then(|child| matches!(child.try_wait(), Ok(None)).then(|| u64::from(child.id())));
        let Some(child_pid) = child_pid else {
            self.retire(channel, None)?;
            return Ok(());
        };
        if let Some(graphics) = self.endpoints[stage].as_ref().and_then(|endpoint| endpoint.graphics.as_ref())
            && graphics.activate(child_pid).is_err()
        {
            self.retire(channel, None)?;
            return self.refuse(stage, pending.request.request_id, wire::Refusal::Unavailable);
        }
        if self.answer(stage, Kind::Ready, generation, pending.request.request_id, &[]).is_err() {
            self.retire(channel, None)?;
            self.endpoints[stage] = None;
        }
        Ok(())
    }

    /// Called after process status/control progress and before forwarding keys.
    pub fn poll(&mut self, channel: &mut Control, children: &mut [Option<Child>], ran: &mut [Ran]) -> io::Result<()> {
        let now = absd_runtime::ticks();
        for stage in 0..self.endpoints.len() {
            let Some(endpoint) = self.endpoints[stage].as_mut() else { continue; };
            if endpoint.peer_closed { continue; }
            let result = endpoint.flush().and_then(|_| endpoint.receive());
            match result {
                Ok(Some(frame)) => {
                    if let Err(error) = self.receive(stage, frame, channel, now) {
                        if self.strict_cleanup || self.graphical_stage(stage) {
                            ran[stage].exit = Err(error);
                            return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "foreground failure requires pipeline cleanup"));
                        }
                        if error.kind() == io::ErrorKind::ConnectionAborted { return Err(error); }
                        if self.active.as_ref().is_some_and(|active| active.stage == stage) { self.retire(channel, None)?; }
                        self.endpoints[stage] = None;
                        if let Some(child) = children[stage].as_mut() { let _ = child.kill(); let _ = child.wait(); }
                        children[stage] = None;
                        self.cohort.ended(stage);
                        ran[stage].exit = Err(error);
                    }
                }
                Ok(None) => {},
                Err(error) => {
                    if endpoint.graphics.is_some() {
                        if error.kind() == io::ErrorKind::UnexpectedEof {
                            endpoint.peer_closed = true;
                            continue;
                        }
                        ran[stage].exit = Err(error);
                        return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "graphical transport requires pipeline cleanup"));
                    }
                    if self.strict_cleanup && error.kind() != io::ErrorKind::UnexpectedEof {
                        ran[stage].exit = Err(error);
                        return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "foreground transport requires pipeline cleanup"));
                    }
                    if self.active.as_ref().is_some_and(|active| active.stage == stage) { self.retire(channel, None)?; }
                    if self.pending.as_ref().is_some_and(|pending| pending.stage == stage) { self.pending = None; }
                    self.endpoints[stage] = None;
                    if error.kind() != io::ErrorKind::UnexpectedEof {
                        if let Some(child) = children[stage].as_mut() { let _ = child.kill(); let _ = child.wait(); }
                        children[stage] = None;
                        self.cohort.ended(stage);
                        ran[stage].exit = Err(error);
                    }
                }
            }
        }
        self.start_ready(channel, children, now)
    }
}
