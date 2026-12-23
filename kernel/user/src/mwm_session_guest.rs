#[path = "mwm_pending_stop.rs"]
mod pending_stop;
pub(crate) use pending_stop::UNREAPED;

use absd_user::mwm_decorations::{
    CLIENT_X, DecorationOutput, Decorations, SURFACE_Y, TITLE_HEIGHT, TITLE_Y,
    strip_with_decoration,
};
use absd_user::mwm_display::{bgrx, present_request};
use absd_user::mwm_input::{
    Flush, FocusRouter, InputFocus, PhysicalTrace, Trace, TraceBudget, wait_ticks,
};
use absd_user::mwm_pipe::Output;
use absd_user::mwm_session_policy::{
    client_spawn_flags, drain_pending_console, pending_console_read, should_decorate,
    should_reap_orderly,
};
use absd_user::mwm_successor::*;
use absd_user::{
    Child, Console, Error, KeyboardSession, LineBuffer, Outcome, Pipe, RIGHT_READ, RIGHT_WRITE,
    SpawnHandleCopy, WAIT_READABLE_POLL, close, duplicate, getpid, kill, program, spawn_many_copy,
    syscall3, time, wait_readable, wait_timeout, yield_now,
};
use core::fmt::Write;

const WAIT: u64 = 100;
const SESSIONS: [u64; 2] = [17, 29];
static mut CONSUMERS: [Consumer; 2] = [Consumer::new_const(), Consumer::new_const()];
static mut TITLE: absd_user::mwm_canvas::Canvas = absd_user::mwm_canvas::Canvas::new_const();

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
}

fn channel() -> Result<(Pipe, Pipe), &'static str> {
    let pipe = Pipe::create().map_err(|_| "pipe")?;
    let reader = duplicate(pipe.raw(), RIGHT_READ);
    let writer = duplicate(pipe.raw(), RIGHT_WRITE);
    let closed = close(pipe.raw());
    match (reader, writer, closed) {
        (Ok(reader), Ok(writer), Ok(())) => Ok((Pipe::from_raw(reader), Pipe::from_raw(writer))),
        (reader, writer, _) => {
            if let Ok(reader) = reader {
                let _ = close(reader);
            }
            if let Ok(writer) = writer {
                let _ = close(writer);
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
        role: u64,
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
            program::EXTERNAL_WORKLOAD | client_spawn_flags(role),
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
                return Err("client spawn");
            }
        };
        *slot = Some(Self {
            reader,
            input: Some(input_writer),
            child: Some(child),
            bytes: [0; 256],
            used: 0,
            length: 0,
        });
        let configured = [session, generation, role, 0, 0]
            .iter()
            .try_for_each(|word| control.write_all(&word.to_le_bytes()));
        let config_closed = close(control.raw());
        if closed.is_err() || configured.is_err() || config_closed.is_err() {
            return Err("client configuration");
        }
        Ok(())
    }

    fn retire(&mut self, console: Console, session: u64) -> Result<Outcome, &'static str> {
        let child = self.child.ok_or("client already reaped")?;
        let closed = self.reader.raw() == 0 || close(self.reader.raw()).is_ok();
        if closed {
            self.reader = Pipe::from_raw(0);
        }
        let input_closed = self.input.is_none_or(|pipe| close(pipe.raw()).is_ok());
        if input_closed {
            self.input = None;
        }
        let mut killed = false;
        let outcome = match wait_timeout(Some(child), WAIT) {
            Ok(outcome) => Ok(outcome),
            Err(Error::Timeout) => {
                killed = true;
                let _ = kill(child);
                wait_timeout(Some(child), WAIT)
            }
            Err(error) => Err(error),
        };
        if outcome.is_ok() {
            self.child = None;
        }
        line(
            console,
            format_args!(
                "MWM SESSION RETIRE session={} closed={} killed={} outcome={:?}\n",
                session, closed, killed, outcome
            ),
        )?;
        if outcome == Ok(Outcome::Exited(absd_user::mwm_jobs::JOBS_UNREAPED_STATUS)) {
            return Err("client job outcome unknown");
        }
        if closed && input_closed {
            outcome.map_err(|_| "client wait")
        } else {
            Err("client retirement")
        }
    }
}

impl Stream for Peer {
    fn poll(&mut self, consumer: &mut Consumer) -> Result<(), End> {
        if self.used == self.length {
            let info = self.reader.info().map_err(|_| End::Io)?;
            let Some(limit) = ready_read(info.available as usize, info.writers as usize, 256)
            else {
                return Ok(());
            };
            self.length = self
                .reader
                .read_once(&mut self.bytes[..limit])
                .map_err(|_| End::Io)?;
            self.used = 0;
            if self.length == 0 {
                consumer.end(End::UnexpectedEof);
                return Ok(());
            }
        }
        self.used += consumer
            .bytes(&self.bytes[self.used..self.length])
            .map_err(|_| End::Malformed)?;
        Ok(())
    }
}

struct Source(Option<Peer>);
impl Source {
    fn retire(&mut self, console: Console, session: u64) -> Result<Outcome, &'static str> {
        let peer = self.0.as_mut().ok_or("missing client")?;
        let outcome = peer.retire(console, session);
        if peer.child.is_none() {
            self.0 = None;
        }
        outcome
    }

    fn settle_pending(&mut self, console: Console) -> Result<(), &'static str> {
        if let Some(child) = self.0.as_ref().and_then(|peer| peer.child) {
            pending_stop::reap(console, child, WAIT)?;
            self.0 = None;
        }
        Ok(())
    }
}
impl Stream for Source {
    fn poll(&mut self, consumer: &mut Consumer) -> Result<(), End> {
        self.0.as_mut().ok_or(End::Io)?.poll(consumer)
    }
}

struct Display {
    handle: u64,
    generation: u64,
    operation: u64,
    selected: usize,
    focus: Option<usize>,
}

impl Display {
    fn present(
        &mut self,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
        payload: &[u8],
    ) -> Result<(), SinkError> {
        let next = self.operation.checked_add(1).ok_or(SinkError)?;
        let request = present_request(next, x, y, width, height, self.generation, payload.len())
            .ok_or(SinkError)?;
        if unsafe {
            syscall3(
                0x7fd2,
                self.handle,
                request.as_ptr() as u64,
                payload.as_ptr() as u64,
            )
        } != 0
        {
            return Err(SinkError);
        }
        self.operation = next;
        Ok(())
    }
}

impl DecorationOutput<SinkError> for Display {
    fn decoration(
        &mut self,
        client: usize,
        _focused: bool,
        title: &absd_user::mwm_canvas::Canvas,
    ) -> Result<(), SinkError> {
        let mut direct = [0u8; WIDTH * TITLE_HEIGHT * 4];
        for (index, color) in title.pixels()[..WIDTH * TITLE_HEIGHT].iter().enumerate() {
            direct[index * 4..index * 4 + 4].copy_from_slice(&bgrx(*color));
        }
        self.present(
            CLIENT_X[client],
            TITLE_Y,
            WIDTH as u32,
            TITLE_HEIGHT as u32,
            &direct,
        )
    }

    fn strip(&mut self, row: usize, pixels: &[u8]) -> Result<(), SinkError> {
        self.present(
            CLIENT_X[self.selected],
            SURFACE_Y + row as u32,
            WIDTH as u32,
            ROWS as u32,
            pixels,
        )
    }
}

impl Sink for Display {
    fn select(&mut self, client: usize) {
        self.selected = client;
    }

    fn strip(&mut self, _sequence: u64, row: usize, pixels: &[u8]) -> Result<(), SinkError> {
        let title = unsafe { &mut *core::ptr::addr_of_mut!(TITLE) };
        Decorations::draw(title, self.selected, self.focus == Some(self.selected));
        strip_with_decoration(
            self,
            self.selected,
            self.focus == Some(self.selected),
            row,
            title,
            pixels,
        )
    }

    fn mask(&mut self) -> Result<(), SinkError> {
        let next = self.operation.checked_add(1).ok_or(SinkError)?;
        if unsafe { syscall3(0x7fd3, self.handle, next, self.generation) } != 0 {
            return Err(SinkError);
        }
        self.operation = next;
        Ok(())
    }
}

fn ledger(console: Console, client: usize, consumer: &Consumer) -> Result<(), &'static str> {
    let value = consumer.ledger;
    line(
        console,
        format_args!(
            "MWM SESSION LEDGER client={} accepted={} presented={} failed={} unknown={} discarded={} revoked={} refused_revoked={} queued={} balanced={} end={:?} last={:?}\n",
            client,
            value.accepted,
            value.presented,
            value.failed,
            value.unknown,
            value.discarded,
            value.revoked,
            value.refused_revoked,
            consumer.queued(),
            consumer.balanced(),
            consumer.end_reason(),
            consumer.last_presented()
        ),
    )?;
    if !consumer.balanced() {
        return Err("ledger imbalance");
    }
    Ok(())
}

pub fn run(console: Console) -> Result<(), &'static str> {
    let digest = env!("ABSD_MWM_SUCCESSOR_SHA");
    if digest.len() != 64 {
        return Err("missing ELF identity");
    }
    line(
        console,
        format_args!("MWM SESSION BOOT elf_sha256={} tick={}\n", digest, time()),
    )?;
    let handle = unsafe { syscall3(0x7fd0, 0, 0, 0) };
    if handle <= 0 {
        return Err("display open");
    }
    let handle = handle as u64;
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
        let mut raw_info = [0; 48];
        if unsafe { syscall3(0x7fd1, handle, raw_info.as_mut_ptr() as u64, 0) } != 0 {
            return Err("display info");
        }
        let info = absd_user::mwm_protocol::parse_info(&raw_info)?;
        if info.generation != 1 || info.high_water != 0 {
            return Err("fresh display");
        }
        let mut display = Display {
            handle,
            generation: info.generation,
            operation: 0,
            selected: 0,
            focus: Some(0),
        };
        display.mask().map_err(|_| "initial mask")?;
        let clients = unsafe { &mut *core::ptr::addr_of_mut!(CONSUMERS) };
        for (index, session) in [17, 29].into_iter().enumerate() {
            clients[index].grant(session, 1).map_err(|_| "grant")?;
        }
        let mut peers = [Source(None), Source(None)];
        let mut input = FocusRouter::new(SESSIONS).map_err(|_| "input sessions")?;
        let mut pump = Pump::new();
        let mut last_presented = [None, None];
        let mut ready = false;
        let sessions = SESSIONS;
        let scenario = (|| {
            Peer::spawn(&mut peers[0].0, console, sessions[0], 1, 1)?;
            Peer::spawn(&mut peers[1].0, console, sessions[1], 1, 2)?;
            loop {
                service_keyboard(console, &mut keyboard, &mut input, &mut trace, &mut peers)?;
                pump.turn(clients, &mut peers, &mut display)
                    .map_err(|_| "session pump")?;
                for index in 0..2 {
                    if should_reap_orderly(
                        clients[index].end_reason(),
                        clients[index].queued(),
                        pump.retired[index],
                    ) {
                        pump.revoke(index, clients, &mut display)
                            .map_err(|_| "orderly client removal")?;
                    }
                    if pump.retired[index] {
                        input.retire(index);
                        if peers[index].0.is_some()
                            && let Err(error) = peers[index].retire(console, sessions[index])
                        {
                            let _ = line(
                                console,
                                format_args!(
                                    "MWM SESSION RETIRE FAILED session={} error={}\n",
                                    sessions[index], error
                                ),
                            );
                            return Err(error);
                        }
                    } else if let Some(peer) = peers[index].0.as_mut() {
                        flush_input(console, &mut input, index, peer)?;
                    }
                    if last_presented[index] != clients[index].last_presented() {
                        ledger(console, index, &clients[index])?;
                        last_presented[index] = clients[index].last_presented();
                    }
                }
                if input.focus() != last_focus {
                    trace_focus(console, &input, &mut trace, &mut last_focus)?;
                    let focused = input
                        .focus()
                        .map(|focus| usize::from(focus.session == sessions[1]));
                    display.focus = focused;
                    for index in 0..2 {
                        if !should_decorate(pump.retired[index]) {
                            continue;
                        }
                        let title = unsafe { &mut *core::ptr::addr_of_mut!(TITLE) };
                        Decorations::draw(title, index, focused == Some(index));
                        display
                            .decoration(index, focused == Some(index), title)
                            .map_err(|_| "focus decoration")?;
                    }
                }
                if !ready
                    && clients
                        .iter()
                        .all(|client| client.last_presented().is_some())
                {
                    ready = true;
                    line(console, format_args!("MWM SESSION READY\n"))?;
                }
                if pump.retired.iter().all(|retired| *retired) {
                    return Ok(());
                }
                wait_turn(console, &keyboard, &peers, clients)?;
            }
        })();
        let mut cleanup = Ok(());
        for (index, source) in peers.iter_mut().enumerate() {
            if source.0.is_some() {
                clients[index].end(End::Io);
                if source.retire(console, sessions[index]).is_err() {
                    cleanup = cleanup.and(Err("session cleanup"));
                }
            }
            cleanup = cleanup.and(ledger(console, index, &clients[index]));
        }
        let mut pending = Ok(());
        for source in &mut peers {
            pending = pending.and(source.settle_pending(console));
        }
        pending?;
        scenario?;
        cleanup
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

/// Writes every input message this peer's pipe has room for. The router
/// holds at most a reset, a sync and one edge per client, so that is at most
/// three records.
fn flush_input(
    console: Console,
    input: &mut FocusRouter,
    index: usize,
    peer: &mut Peer,
) -> Result<(), &'static str> {
    while let Some(pipe) = peer.input {
        match input.flush(index, &mut Output(pipe)) {
            Flush::Sent => {}
            Flush::Idle => break,
            Flush::Retired => {
                peer.input = None;
                line(
                    console,
                    format_args!("MWM INPUT RETIRED session={}\n", SESSIONS[index]),
                )?;
            }
        }
    }
    Ok(())
}

fn service_keyboard(
    console: Console,
    keyboard: &mut Option<KeyboardSession>,
    input: &mut FocusRouter,
    trace: &mut TraceBudget,
    peers: &mut [Source; 2],
) -> Result<(), &'static str> {
    let Some(session) = keyboard.as_mut() else {
        return Ok(());
    };
    let result = (|| {
        let pending = session.claim_pending();
        if pending {
            let drained = drain_pending_console(|_bytes| {
                pending_console_read(
                    || wait_readable(&[console.raw()], WAIT_READABLE_POLL).ok(),
                    |bytes| {
                        console
                            .read_timeout(bytes, 1)
                            .ok()
                            .filter(|count| *count != 0)
                    },
                )
            });
            if drained != 0 {
                line(
                    console,
                    format_args!("MWM INPUT DRAIN pending=true bytes={drained}\n"),
                )
                .map_err(|_| Error::Io)?;
            }
        }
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
                    // The router replaces an edge it has not sent when the
                    // next arrives. Send each record's messages before
                    // accepting the next, so only a full pipe leaves one
                    // unsent (absd-coord#164).
                    for (index, source) in peers.iter_mut().enumerate() {
                        if let Some(peer) = source.0.as_mut() {
                            flush_input(console, input, index, peer).map_err(|_| Error::Io)?;
                        }
                    }
                    let decoded = absd_abi::keyboard::Record::from_bytes(*record)
                        .map_err(|_| Error::Invalid)?;
                    trace_line(console, trace, format_args!("{}\n", PhysicalTrace(decoded)))
                        .map_err(|_| Error::Io)?;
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
) -> Result<(), &'static str> {
    let buffered = clients.iter().any(|client| client.queued() != 0)
        || peers.iter().any(|source| {
            source
                .0
                .as_ref()
                .is_some_and(|peer| peer.used != peer.length)
        });
    let ticks = wait_ticks(time(), None, buffered).map_err(|_| "input wait")?;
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
        if let Some(focus) = focus {
            trace_line(
                console,
                budget,
                format_args!(
                    "MWM INPUT FOCUS session={} epoch={}\n",
                    focus.session, focus.epoch
                ),
            )?;
        }
        *last = focus;
    }
    Ok(())
}
