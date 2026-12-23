//! Init is the single-threaded compositor and sole holder of display authority.
#[path = "mwm_pending_stop.rs"]
mod pending_stop;
pub(crate) use pending_stop::UNREAPED;
#[allow(
    dead_code,
    reason = "Producer and consumer use complementary parts of this private wire protocol."
)]
#[path = "mwm_successor.rs"]
mod transport;
use absd_user::mwm_input::{
    Flush, FocusRouter, InputFocus, PhysicalTrace, Trace, TraceBudget, wait_ticks,
};
use absd_user::mwm_pipe::Output;
use absd_user::{
    Child, Console, Error, KeyboardSession, LineBuffer, Outcome, Pipe, RIGHT_READ, RIGHT_WRITE,
    SPAWN_NO_SPAWN, SpawnHandleCopy, close, duplicate, getpid, kill, program, spawn_many_copy,
    syscall3, time, wait_readable, wait_timeout, yield_now,
};
use core::fmt::Write;
use transport::*;
const WAIT: u64 = 30_000;
static mut CONSUMERS: [[Consumer; 2]; 2] = [
    [Consumer::new_const(), Consumer::new_const()],
    [Consumer::new_const(), Consumer::new_const()],
];

fn line(console: Console, args: core::fmt::Arguments<'_>) -> Result<(), &'static str> {
    let mut text = LineBuffer::new();
    text.write_fmt(args).map_err(|_| "line overflow")?;
    console.write_all(text.as_bytes()).map_err(|_| "console")
}
struct Peer {
    reader: Pipe,
    input: Option<Pipe>,
    child: Option<Child>,
    bytes: [u8; 256],
    used: usize,
    length: usize,
    last_progress: u64,
    read_size: usize,
}
// Split one pipe without leaving extra readers or writers that would hide EOF.
fn channel() -> Result<(Pipe, Pipe), &'static str> {
    let pipe = Pipe::create().map_err(|_| "pipe")?;
    let reader = duplicate(pipe.raw(), RIGHT_READ);
    let writer = duplicate(pipe.raw(), RIGHT_WRITE);
    let closed = close(pipe.raw());
    match (reader, writer, closed) {
        (Ok(r), Ok(w), Ok(())) => Ok((Pipe::from_raw(r), Pipe::from_raw(w))),
        (r, w, _) => {
            if let Ok(r) = r {
                let _ = close(r);
            }
            if let Ok(w) = w {
                let _ = close(w);
            }
            Err("pipe rights")
        }
    }
}
impl Peer {
    fn spawn(
        slot: &mut Option<Self>,
        console: Console,
        session: u64,
        generation: u64,
        count: u64,
        delay: u64,
        crash: bool,
    ) -> Result<(), &'static str> {
        let (reader, writer) = channel()?;
        let (config, control) = match channel() {
            Ok(pair) => pair,
            Err(error) => {
                let _ = close(reader.raw());
                let _ = close(writer.raw());
                return Err(error);
            }
        };
        let (input, input_writer) = match channel() {
            Ok(pair) => pair,
            Err(error) => {
                for handle in [reader, writer, config, control] {
                    let _ = close(handle.raw());
                }
                return Err(error);
            }
        };
        let spawned = spawn_many_copy(
            program::EXTERNAL_WORKLOAD | SPAWN_NO_SPAWN,
            &[
                SpawnHandleCopy::new(writer.raw(), RIGHT_WRITE),
                SpawnHandleCopy::new(config.raw(), RIGHT_READ),
                SpawnHandleCopy::new(input.raw(), RIGHT_READ),
                SpawnHandleCopy::console(console.raw(), RIGHT_WRITE),
            ],
        );
        let closed = close(writer.raw())
            .and(close(config.raw()))
            .and(close(input.raw()));
        let child = match spawned {
            Ok(child) => child,
            Err(_) => {
                let _ = close(reader.raw());
                let _ = close(control.raw());
                let _ = close(input_writer.raw());
                return Err("producer spawn");
            }
        };
        *slot = Some(Self {
            reader,
            input: Some(input_writer),
            child: Some(child),
            bytes: [0; 256],
            used: 0,
            length: 0,
            last_progress: time(),
            read_size: if delay == 0 { 256 } else { 63 },
        });
        let configured = [session, generation, count, delay, u64::from(crash)]
            .iter()
            .try_for_each(|word| control.write_all(&word.to_le_bytes()));
        let config_closed = close(control.raw());
        if closed.is_err() || configured.is_err() || config_closed.is_err() {
            return Err("producer configuration");
        }
        Ok(())
    }
    fn retire(
        &mut self,
        console: Console,
        session: u64,
        deadline: u64,
    ) -> Result<Outcome, &'static str> {
        let child = self.child.ok_or("producer already reaped")?;
        let closed = self.reader.raw() == 0 || close(self.reader.raw()).is_ok();
        if closed {
            self.reader = Pipe::from_raw(0);
        }
        let input_closed = self.input.is_none_or(|pipe| close(pipe.raw()).is_ok());
        if input_closed {
            self.input = None;
        }
        let mut killed = false;
        let outcome = match absd_user::timeout_before(deadline)
            .and_then(|ticks| wait_timeout(Some(child), ticks.min(WAIT)))
        {
            Ok(outcome) => Ok(outcome),
            Err(Error::Timeout) => {
                killed = true;
                let _ = kill(child);
                wait_timeout(Some(child), WAIT)
            }
            Err(error) => Err(error),
        };
        // An exact reap consumes the handle even if later reporting fails.
        if outcome.is_ok() {
            self.child = None;
        }
        line(
            console,
            format_args!(
                "MWM SLICE3 RETIRE session={} closed={} killed={} outcome={:?}\n",
                session, closed, killed, outcome
            ),
        )?;
        if closed && input_closed && !killed {
            outcome.map_err(|_| "producer wait")
        } else {
            Err("producer retirement")
        }
    }
}
impl Stream for Peer {
    // Sole reader: writers can add bytes or close, preserving observed readiness.
    fn poll(&mut self, c: &mut Consumer) -> Result<(), End> {
        if self.used == self.length {
            let info = self.reader.info().map_err(|_| End::Io)?;
            let Some(limit) = ready_read(
                info.available as usize,
                info.writers as usize,
                self.read_size,
            ) else {
                return if time().saturating_sub(self.last_progress) >= WAIT {
                    Err(End::Timeout)
                } else {
                    Ok(())
                };
            };
            self.length = self
                .reader
                .read_once(&mut self.bytes[..limit])
                .map_err(|_| End::Io)?;
            self.used = 0;
            self.last_progress = time();
            if self.length == 0 {
                c.end(End::UnexpectedEof);
                return Ok(());
            }
        }
        self.used += c
            .bytes(&self.bytes[self.used..self.length])
            .map_err(|_| End::Malformed)?;
        Ok(())
    }
}
struct Source(Option<Peer>);
impl Source {
    fn settle_pending(&mut self, console: Console) -> Result<(), &'static str> {
        if let Some(child) = self.0.as_ref().and_then(|peer| peer.child) {
            pending_stop::reap(console, child, WAIT)?;
            self.0 = None;
        }
        Ok(())
    }

    fn retire(
        &mut self,
        console: Console,
        session: u64,
        deadline: u64,
    ) -> Result<Outcome, &'static str> {
        let peer = self.0.as_mut().ok_or("missing peer")?;
        let outcome = peer.retire(console, session, deadline);
        if peer.child.is_none() {
            self.0 = None;
        }
        outcome
    }
}
impl Stream for Source {
    fn poll(&mut self, c: &mut Consumer) -> Result<(), End> {
        self.0.as_mut().ok_or(End::Io)?.poll(c)
    }
}
struct Display {
    handle: u64,
    generation: u64,
    operation: u64,
    x: u32,
}
impl Sink for Display {
    fn select(&mut self, client: usize) {
        self.x = [16, 400][client];
    }
    fn strip(&mut self, _: u64, row: usize, pixels: &[u8]) -> Result<(), SinkError> {
        self.operation = self.operation.checked_add(1).ok_or(SinkError)?;
        let mut r = [0u8; 48];
        r[..8].copy_from_slice(&self.operation.to_le_bytes());
        r[8..12].copy_from_slice(&self.x.to_le_bytes());
        r[12..16].copy_from_slice(&(16 + row as u32).to_le_bytes());
        r[16..20].copy_from_slice(&(WIDTH as u32).to_le_bytes());
        r[20..24].copy_from_slice(&(ROWS as u32).to_le_bytes());
        r[24..28].copy_from_slice(&((WIDTH * 4) as u32).to_le_bytes());
        r[28..32].copy_from_slice(&(1u32 | (32 << 8)).to_le_bytes());
        r[32..40].copy_from_slice(&(pixels.len() as u64).to_le_bytes());
        r[40..48].copy_from_slice(&self.generation.to_le_bytes());
        if unsafe {
            syscall3(
                0x7fd2,
                self.handle,
                r.as_ptr() as u64,
                pixels.as_ptr() as u64,
            )
        } == 0
        {
            Ok(())
        } else {
            Err(SinkError)
        }
    }
    fn mask(&mut self) -> Result<(), SinkError> {
        self.operation = self.operation.checked_add(1).ok_or(SinkError)?;
        if unsafe { syscall3(0x7fd3, self.handle, self.operation, self.generation) } == 0 {
            Ok(())
        } else {
            Err(SinkError)
        }
    }
}
fn ledger(console: Console, client: usize, c: &Consumer) -> Result<(), &'static str> {
    let l = c.ledger;
    line(
        console,
        format_args!(
            "MWM SLICE3 LEDGER client={} accepted={} presented={} failed={} unknown={} discarded={} revoked={} refused_revoked={} queued={} balanced={} end={:?} last={:?}\n",
            client,
            l.accepted,
            l.presented,
            l.failed,
            l.unknown,
            l.discarded,
            l.revoked,
            l.refused_revoked,
            c.queued(),
            c.balanced(),
            c.end_reason(),
            c.last_presented()
        ),
    )?;
    if !c.balanced() {
        return Err("ledger imbalance");
    }
    Ok(())
}
fn checkpoint(
    console: Console,
    name: &str,
    clients: &[Consumer; 2],
    deadline: u64,
) -> Result<(), &'static str> {
    for (i, c) in clients.iter().enumerate() {
        absd_user::timeout_before(deadline).map_err(|_| "scenario deadline")?;
        ledger(console, i, c)?;
    }
    line(console, format_args!("MWM SLICE3 PIXELS READY {}\n", name))?;
    absd_user::mwm_protocol::wait_ack_until(console, deadline)
}
pub fn run(console: Console) -> Result<(), &'static str> {
    let digest = env!("ABSD_MWM_SUCCESSOR_SHA");
    if digest.len() != 64 {
        return Err("missing ELF identity");
    }
    line(
        console,
        format_args!("MWM SLICE3 BOOT elf_sha256={} tick={}\n", digest, time()),
    )?;
    let handle = unsafe { syscall3(0x7fd0, 0, 0, 0) };
    if handle <= 0 {
        return Err("display open");
    }
    let handle = handle as u64;
    // Only the original init enrolls. An unsupported/unavailable source is an
    // explicit input refusal; frame service and serial diagnostics continue.
    let mut keyboard = match KeyboardSession::start() {
        Ok(session) => {
            line(
                console,
                format_args!(
                    "MWM INPUT ENROLL pid={} outcome={} code={}\n",
                    getpid(),
                    if session.claim_pending() {
                        "pending"
                    } else {
                        "claimed"
                    },
                    if session.claim_pending() { -11 } else { 0 }
                ),
            )?;
            Some(session)
        }
        Err(error) => {
            line(
                console,
                format_args!(
                    "MWM INPUT ENROLL pid={} outcome=refused code={}\n",
                    getpid(),
                    error.code()
                ),
            )?;
            None
        }
    };
    let mut trace = TraceBudget::new(64);
    let mut last_focus = None;
    let result = (|| {
        let mut info = [0; 48];
        if unsafe { syscall3(0x7fd1, handle, info.as_mut_ptr() as u64, 0) } != 0 {
            return Err("display info");
        }
        let info = absd_user::mwm_protocol::parse_info(&info)?;
        if info.generation != 1 || info.high_water != 0 {
            return Err("fresh display");
        }
        let pairs = unsafe { &mut *core::ptr::addr_of_mut!(CONSUMERS) };
        let mut display = Display {
            handle,
            generation: info.generation,
            operation: 0,
            x: 16,
        };
        let mut input = FocusRouter::new([17, 29]).map_err(|_| "input sessions")?;
        for (phase, clients) in pairs.iter_mut().enumerate() {
            let sessions = if phase == 0 { [17, 29] } else { [41, 53] };
            for i in 0..2 {
                clients[i].grant(sessions[i], 1).map_err(|_| "grant")?;
            }
            let mut peers = [Source(None), Source(None)];
            let mut pump = Pump::new();
            if phase != 0 {
                input
                    .replace_peers(sessions)
                    .map_err(|_| "fresh input peers")?;
            }
            let scenario = (|| {
                Peer::spawn(&mut peers[0].0, console, sessions[0], 1, 24, 0, phase == 0)?;
                Peer::spawn(&mut peers[1].0, console, sessions[1], 1, 8, 150, false)?;
                // These are observation boundaries only; neither producer receives
                // frame requests or acknowledgements. Pipe backpressure bounds them.
                let mut live = false;
                let mut masked = false;
                let deadline = time()
                    .checked_add(WAIT)
                    .ok_or("scenario deadline overflow")?;
                loop {
                    if time() >= deadline {
                        return Err("scenario deadline");
                    }
                    service_keyboard(
                        console,
                        &mut keyboard,
                        &mut input,
                        &mut trace,
                        &mut last_focus,
                    )?;
                    // A retired source is never polled; a small adapter allows its
                    // actual child to be reaped immediately while B keeps running.
                    pump.turn(clients, &mut peers, &mut display)
                        .map_err(|_| "pump display")?;
                    for (index, source) in peers.iter_mut().enumerate() {
                        if pump.retired[index] {
                            input.retire(index);
                            if let Some(peer) = source.0.as_mut()
                                && let Some(pipe) = peer.input.take()
                            {
                                let _ = close(pipe.raw());
                            }
                            continue;
                        }
                        if let Some(peer) = source.0.as_mut()
                            && let Some(pipe) = peer.input
                            && input.flush(index, &mut Output(pipe)) == Flush::Retired
                        {
                            peer.input = None;
                            line(
                                console,
                                format_args!("MWM INPUT RETIRED session={}\n", sessions[index]),
                            )?;
                        }
                    }
                    trace_focus(console, &input, &mut trace, &mut last_focus)?;
                    if !live && clients.iter().all(|c| c.last_presented().is_some()) {
                        live = true;
                        checkpoint(
                            console,
                            if phase == 0 {
                                "crash-live"
                            } else {
                                "revoke-live"
                            },
                            clients,
                            deadline,
                        )?;
                        if phase == 1 {
                            pump.revoke(0, clients, &mut display)
                                .map_err(|_| "revoke/recompose")?;
                        }
                    }
                    if pump.retired[0] && !masked {
                        if !live {
                            return Err("A retired before live checkpoint");
                        }
                        masked = true;
                        line(
                            console,
                            format_args!(
                                "MWM SLICE3 SERVICE phase={} visits_a={} visits_b={} b_at_retirement={}\n",
                                phase, pump.visits[0], pump.visits[1], clients[1].ledger.presented
                            ),
                        )?;
                        let outcome = peers[0].retire(console, sessions[0], deadline)?;
                        let expected = if phase == 0 {
                            matches!(outcome, Outcome::Faulted { vector: 6, .. })
                        } else {
                            matches!(outcome, Outcome::Exited(91) | Outcome::Exited(0))
                        };
                        if !expected {
                            return Err("unexpected A outcome");
                        }
                        checkpoint(
                            console,
                            if phase == 0 {
                                "crash-masked"
                            } else {
                                "revoke-masked"
                            },
                            clients,
                            deadline,
                        )?;
                    }
                    if clients[1].end_reason() == Some(End::Orderly) && clients[1].queued() == 0 {
                        if !masked || clients[1].ledger.presented != 8 {
                            return Err("B continuation");
                        }
                        input.retire(1);
                        let outcome = peers[1].retire(console, sessions[1], deadline)?;
                        if outcome != Outcome::Exited(0) {
                            return Err("B retirement");
                        }
                        line(console, format_args!("MWM SLICE3 FAIR phase={} visits_a={} visits_b={} presented_a={} presented_b={}
",
                            phase, pump.visits[0], pump.visits[1], clients[0].ledger.presented, clients[1].ledger.presented))?;
                        checkpoint(
                            console,
                            if phase == 0 {
                                "crash-done"
                            } else {
                                "revoke-done"
                            },
                            clients,
                            deadline,
                        )?;
                        break;
                    }
                    wait_turn(console, &keyboard, &peers, clients, deadline)?;
                }
                Ok(())
            })();
            // Always close/reap both actual peers; keep the first scenario failure.
            let mut cleanup = Ok(());
            for (i, peer) in peers.iter_mut().enumerate() {
                if peer.0.is_some() {
                    clients[i].end(End::Io);
                    if peer
                        .retire(console, sessions[i], time().saturating_add(WAIT + 1))
                        .is_err()
                    {
                        cleanup = Err("cleanup");
                    }
                }
                cleanup = cleanup.and(ledger(console, i, &clients[i]));
            }
            let mut pending = Ok(());
            for peer in &mut peers {
                pending = pending.and(peer.settle_pending(console));
            }
            pending?;
            scenario?;
            cleanup?;
            if clients
                .iter()
                .any(|c| !c.balanced() || c.queued() != 0 || c.mask_required())
            {
                return Err("unresolved responsibility");
            }
            // Clear the prior pair before installing fresh lifetime objects.
            pump.revoke(1, clients, &mut display)
                .map_err(|_| "pair mask")?;
        }
        console
            .write_str("MWM SLICE3 OK\n")
            .map_err(|_| "success marker")
    })();
    if result == Err(UNREAPED) {
        return result;
    }
    if let Some(session) = keyboard.as_mut() {
        session.retire();
    }
    let closed = close(handle);
    result?;
    closed.map_err(|_| "display close")
}

fn service_keyboard(
    console: Console,
    keyboard: &mut Option<KeyboardSession>,
    input: &mut FocusRouter,
    trace: &mut TraceBudget,
    last_focus: &mut Option<InputFocus>,
) -> Result<(), &'static str> {
    let Some(session) = keyboard.as_mut() else {
        return Ok(());
    };
    let result = (|| {
        let pending = session.claim_pending();
        session.try_initial_claim()?;
        if pending && !session.claim_pending() {
            line(
                console,
                format_args!("MWM INPUT ENROLL pid={} outcome=claimed code=0\n", getpid()),
            )
            .map_err(|_| Error::Io)?;
        }
        let Some(reader) = session.reader() else {
            return Ok(());
        };
        let mut records = [[0; 64]; 4];
        match reader.read_records(&mut records) {
            Ok(count) => {
                for record in &records[..count] {
                    input.accept(*record).map_err(|_| Error::Invalid)?;
                    let record = absd_abi::keyboard::Record::from_bytes(*record)
                        .map_err(|_| Error::Invalid)?;
                    trace_line(console, trace, format_args!("{}\n", PhysicalTrace(record)))
                        .map_err(|_| Error::Io)?;
                    trace_focus(console, input, trace, last_focus).map_err(|_| Error::Io)?;
                }
                Ok(())
            }
            Err(Error::Again) => Ok(()),
            Err(error) => Err(error),
        }
    })();
    if let Err(error) = result {
        session.retire();
        *keyboard = None;
        input.refuse();
        line(
            console,
            format_args!("MWM INPUT REFUSED pid={} code={}\n", getpid(), error.code()),
        )?;
    }
    Ok(())
}
fn wait_turn(
    console: Console,
    keyboard: &Option<KeyboardSession>,
    peers: &[Source; 2],
    clients: &[Consumer; 2],
    deadline: u64,
) -> Result<(), &'static str> {
    let buffered = clients.iter().any(|c| c.queued() != 0)
        || peers
            .iter()
            .any(|s| s.0.as_ref().is_some_and(|p| p.used != p.length));
    let ticks = wait_ticks(time(), Some(deadline), buffered).map_err(|_| "input deadline")?;
    if ticks == u64::MAX {
        yield_now();
        return Ok(());
    }
    let mut handles = [0; 3];
    let mut count = 0;
    if let Some(session) = keyboard {
        if let Some(reader) = session.reader() {
            handles[count] = reader.raw();
            count += 1;
        } else if session.claim_pending() {
            handles[count] = console.raw();
            count += 1;
        }
    }
    for (index, source) in peers.iter().enumerate() {
        if clients[index].end_reason().is_none()
            && let Some(peer) = &source.0
        {
            handles[count] = peer.reader.raw();
            count += 1;
        }
    }
    if count == 0 {
        yield_now();
        return Ok(());
    }
    // A stale lease is handled by the next service turn, never silently renewed.
    match wait_readable(&handles[..count], ticks) {
        Ok(_) | Err(Error::Timeout) | Err(Error::BadHandle) => Ok(()),
        Err(_) => Err("input/frame readiness"),
    }
}

fn trace_line(
    console: Console,
    budget: &mut TraceBudget,
    args: core::fmt::Arguments<'_>,
) -> Result<(), &'static str> {
    match budget.take() {
        Trace::Emit => line(console, args),
        Trace::Limit => line(console, format_args!("MWM INPUT TRACE LIMIT role=init\n")),
        Trace::Quiet => Ok(()),
    }
}
fn trace_focus(
    console: Console,
    input: &FocusRouter,
    budget: &mut TraceBudget,
    last: &mut Option<InputFocus>,
) -> Result<(), &'static str> {
    let focus = input.focus();
    if focus != *last {
        if let Some(f) = focus {
            trace_line(
                console,
                budget,
                format_args!("MWM INPUT FOCUS session={} epoch={}\n", f.session, f.epoch),
            )?;
        }
        *last = focus;
    }
    Ok(())
}
