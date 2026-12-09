//! absd-sh's platform (`shell::Host`) on ABSD: files through `std::fs` with
//! the running process's own filesystem authority, and pipelines composed
//! from `std::process::Command` over kernel pipes. Included by path by
//! `/bin/absd-sh` and by `sh-launch` (which runs the same executor in a
//! process that holds write authority).
//!
//! Composition. `a | b`: `a` starts with a piped stdout, whose read end
//! comes back to this process as `ChildStdout`; it is given to `b` as its
//! stdin with `Stdio::from`, and the successful spawn of `b` consumes it
//! (the personality closes this process's copy at once). The write end was
//! only ever `a`'s: the runtime closes the parent's copy right after `a`
//! starts. So once both are running, the pipe's only reader is `b` and its
//! only writer is `a`: `b` sees end-of-file exactly when `a` is done, and
//! `a` gets a typed broken-pipe error (`io::ErrorKind::BrokenPipe`, the
//! kernel's `-32`) exactly when `b` is gone. No handle is inherited
//! implicitly and there are no signals.
//!
//! Files. A child never gets a file: ABSD files are the `absd-fs` library's
//! objects inside the process that mounted them, not kernel handles. For
//! `< f` this process opens `f` and copies it into a pipe whose read end is
//! the child's stdin; for `> f`, `>> f`, `2> f` it opens `f` for writing
//! and copies the child's output pipe into it. The child holds one pipe end
//! per redirected stream and nothing else. The copier (`Feed`, `Drain`)
//! only uses `std::fs` files the shell opened, so it works unchanged when
//! `std::fs` goes through a filesystem server whose mount list gives the
//! shell a writable directory; if such a server later hands out a handle
//! for exactly one file, a redirection can give the child that handle
//! instead of a pipe, and the shell's own open stays the authority check.
//!
//! Interruption. A shell sshd started for a session holds a session
//! control channel (startup roles 16 and 17, `absd_runtime::session`;
//! the protocol is `ssh/src/control.rs`). While a pipeline runs, the shell
//! alternates a timed wait on each child it has not reaped (`try_wait`, one
//! tick) with a control check. Progressing copies inspect channel readiness;
//! otherwise the check uses a timed read ([`CONTROL_TICKS`]). On
//! ^C there it kills every child still running with the process handle it
//! holds and reaps it. No signal, process group, or wait on several objects
//! at once is involved. A shell without the channel waits for its children
//! as before.
//!
//! Ending. When the session ends (client gone, idle timeout, or the system
//! going down), sshd sends `END` on the same channel before it does
//! anything else to the shell. The shell kills and reaps every child still
//! running exactly as for ^C, drops its copiers, and exits without reading
//! another line; at the prompt, the end of its input (sshd closes it too)
//! is enough. Legacy `absd-sh` starts commands without the spawn right.
//! Accounted commands may have descendants under the same kernel account;
//! parent-owned whole-tree end intent owns their cancellation. The direct
//! child loop alone does not establish cooperative interruption of make's
//! descendants.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::absd::process::{AsRawHandle, ChildExt, ExitStatusExt};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio};

use absd_runtime::fsd::ChildFs;

use crate::session_control::{self as control, Decoder, Frame};
use crate::shell::{Authority, Exit, Fault, Host, Input, Observation, Output, Ran, SessionRequest, Stage, Traced};

#[path = "../runtime/src/keyboard_wire.rs"]
#[allow(dead_code)]
mod key_wire;
#[path = "sh_keyboard.rs"]
mod sh_keyboard;
#[path = "sh_foreground.rs"]
mod sh_foreground;
#[path = "authpath.rs"]
mod authpath;

/// Longest single wait on one pipe while several are being copied.
const INTERLEAVE_TICKS: u64 = 1;
/// Wait on the only pipe left (the loop only repeats on a timeout).
const ALONE_TICKS: u64 = 1000;
const KERNEL_TIMEOUT: i64 = -110;
const KERNEL_BROKEN_PIPE: i64 = -32;
/// Longest wait on the control channel between two looks at the children
/// (the children are looked at with a one-tick wait each): bounds how late
/// the shell notices a child's end. ^C wakes the wait at once.
const CONTROL_TICKS: u64 = 4;
const END_OBSERVATION_TICKS: u64 = 5_000;
/// How long the shell waits for sshd to take a request and answer it.
const ANSWER_TICKS: u64 = 60_000;
/// Copying rounds that moved bytes between two looks at the children and
/// the control channel.
const COPY_STREAK: u32 = 8;

pub struct Absd {
    control: Option<Control>,
    /// sshd ended the session: every child is gone and the shell exits.
    ended: bool,
    paste_records: bool,
    plain_recovery: bool,
    plain_refused: bool,
    pause_confirmed: bool,
    key_children: sh_keyboard::Counter,
    key_leases: sh_keyboard::Counter,
    key_requests: sh_keyboard::Counter,
    /// #225: which of this session's network request channels (startup
    /// roles 26/27, `absd_runtime::netchan`) may be handed to a `net`
    /// command: false while one holds it and until sshd has confirmed the
    /// end of its scope.
    net_free: [bool; absd_runtime::netchan::MAX],
}

impl Absd {
    pub fn new() -> Self {
        let control = absd_runtime::session::channel().map(Control::new);
        let mut net_free = [false; absd_runtime::netchan::MAX];
        for (index, free) in net_free.iter_mut().enumerate() {
            *free = index < absd_runtime::netchan::count();
        }
        Absd { control, ended: false, paste_records: false, plain_recovery: false, plain_refused: false, pause_confirmed: false,
            key_children: sh_keyboard::Counter::new(), key_leases: sh_keyboard::Counter::new(), key_requests: sh_keyboard::Counter::new(),
            net_free }
    }

    /// Wait on control, never on a stdin pipe whose producer is paused.
    fn wait_plain_cancel(&mut self) -> bool {
        let Some(channel) = self.control.as_mut() else { self.ended = true; return true; };
        channel.prompt_cancelled = false;
        loop {
            match channel.listen(1) {
                Heard::Nothing => {},
                Heard::Interrupt => {
                    channel.prompt_cancelled = false;
                    self.plain_refused = false;
                    return true;
                }
                Heard::End | Heard::Gone | Heard::Answer(..) | Heard::Foreground(..) => {
                    self.ended = true;
                    return true;
                }
            }
        }
    }
}

/// This shell's ends of its session control channel: it reads events
/// (^C, answers) and writes requests.
struct Control {
    events: u64,
    requests: u64,
    decoder: Decoder,
    prompt_cancelled: bool,
    foreground_retired: u64,
}

enum Heard {
    Nothing,
    Interrupt,
    Answer(u8, String),
    Foreground(key_wire::Frame),
    /// The session ended: end every command and exit.
    End,
    /// sshd closed the channel or sent something malformed.
    Gone,
}

impl Control {
    fn new((events, requests): (u64, u64)) -> Self {
        Self { events, requests, decoder: Decoder::new(control::EVENTS), prompt_cancelled: false, foreground_retired: 0 }
    }
    /// The shell is the sole reader of this event pipe. Ready bytes cannot
    /// be consumed by a competing reader between the query and the read.
    /// An event arriving just after an empty snapshot waits until the next
    /// bounded supervision turn. Decoder-buffered frames still need service.
    fn poll(&mut self) -> Heard {
        match absd_runtime::fsd::pipe_info(self.events) {
            Ok([0, _, _, writers]) if writers > 0 => self.decode(),
            Ok(_) => self.listen(1), // ready bytes or EOF; neither needs a wait
            Err(_) => Heard::Gone,
        }
    }

    /// Uses the existing timed read with a `ticks` timeout.
    fn listen(&mut self, ticks: u64) -> Heard {
        let mut buffer = [0u8; 256];
        match absd_runtime::read_within(self.events, &mut buffer, ticks) {
            Ok(0) => return Heard::Gone,
            Ok(count) => self.decoder.push(&buffer[..count]),
            Err(KERNEL_TIMEOUT) => {}
            Err(_) => return Heard::Gone,
        }
        self.decode()
    }

    fn decode(&mut self) -> Heard {
        let mut heard = Heard::Nothing;
        loop {
            match self.decoder.next() {
                Ok(None) => return heard,
                Ok(Some(Frame::Interrupt)) => {
                    self.prompt_cancelled = true;
                    heard = Heard::Interrupt;
                },
                Ok(Some(Frame::End)) => return Heard::End,
                Ok(Some(Frame::Reply { status, text })) => return Heard::Answer(status, text),
                Ok(Some(Frame::ForegroundEvent(bytes))) => {
                    return match sh_foreground::decode_event(&bytes) {
                        Ok(frame) if frame.lease != 0 && frame.lease <= self.foreground_retired => continue,
                        Ok(frame) => Heard::Foreground(frame),
                        Err(_) => Heard::Gone,
                    };
                },
                Ok(Some(_)) | Err(_) => return Heard::Gone,
            }
        }
    }

    /// Consume available control frames, retaining interruption for the
    /// interactive loop. Return `Nothing`, `End`, or `Gone`.
    fn drain_events(&mut self) -> Heard {
        loop {
            match self.listen(1) {
                Heard::Interrupt | Heard::Answer(..) => {}
                other => return other,
            }
        }
    }

    fn ask(&mut self, frame: &[u8]) -> io::Result<(u8, String)> {
        let gone = || io::Error::new(io::ErrorKind::BrokenPipe, "the session control channel is closed");
        let start = absd_runtime::ticks();
        let mut left = frame;
        while !left.is_empty() {
            match absd_runtime::write_within(self.requests, left, ANSWER_TICKS) {
                Ok(count) => left = &left[count..],
                Err(KERNEL_TIMEOUT) => return Err(io::Error::new(io::ErrorKind::TimedOut, "sshd did not take the request")),
                Err(_) => return Err(gone()),
            }
        }
        // The request completes, while interrupts remain latched for the
        // interactive loop to cancel input before any command effect.
        while absd_runtime::ticks() < start + ANSWER_TICKS {
            match self.listen(1000) {
                Heard::Answer(status, text) => return Ok((status, text)),
                Heard::End => return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "the session ended")),
                Heard::Gone => return Err(gone()),
                Heard::Nothing | Heard::Interrupt => {}
                Heard::Foreground(_) => return Err(gone()),
            }
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, "sshd did not answer"))
    }

    fn ask_foreground(&mut self, request: &key_wire::Frame) -> io::Result<key_wire::Frame> {
        let bytes = sh_foreground::encoded(request)?;
        let frame = control::encode(control::FOREGROUND, &bytes)
            .map_err(|_| io::Error::other("invalid foreground control frame"))?;
        let start = absd_runtime::ticks();
        let mut left = frame.as_slice();
        while !left.is_empty() {
            match absd_runtime::write_within(self.requests, left, ANSWER_TICKS) {
                Ok(0) => return Err(io::ErrorKind::BrokenPipe.into()),
                Ok(n) => left = &left[n..],
                Err(_) => return Err(io::Error::other("foreground request transport failed")),
            }
        }
        while absd_runtime::ticks().saturating_sub(start) < ANSWER_TICKS {
            match self.listen(1000) {
                Heard::Foreground(response) => {
                    // Retirement may meet keys produced before the fence.
                    if request.kind == key_wire::Kind::Retire && response.kind == key_wire::Kind::Key
                        && response.child_id == request.child_id && response.lease == request.lease { continue; }
                    response.matches(request.child_id, request.lease, request.request_id)
                        .map_err(|_| io::Error::other("foreground reply correlation mismatch"))?;
                    return Ok(response);
                }
                Heard::Nothing | Heard::Interrupt => {},
                _ => return Err(io::Error::other("foreground owner conversation ended")),
            }
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, "foreground owner did not acknowledge transition"))
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        let _ = absd_runtime::close(self.events);
        let _ = absd_runtime::close(self.requests);
    }
}

#[path = "sh_drain.rs"]
mod sh_drain;
use sh_drain::{BufferedFile, Step, Target};

struct FileBacking(File);
impl Write for FileBacking {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> { self.0.write(bytes) }
    fn flush(&mut self) -> io::Result<()> { self.0.sync_all() }
}
/// One buffer per actual file endpoint, inside the shell's SharedSink.
/// Write::flush keeps its existing durability meaning.
pub struct Sink(BufferedFile<FileBacking, fn() -> u64>);
impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> { self.0.write(bytes) }
    fn flush(&mut self) -> io::Result<()> { self.0.flush() }
}
enum DrainTarget {
    File(crate::shell::SharedSink<Sink>),
    Immediate(Box<dyn Write>),
}
impl Write for DrainTarget {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self { Self::File(w) => w.write(bytes), Self::Immediate(w) => w.write(bytes) }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self { Self::File(w) => w.flush(), Self::Immediate(w) => w.flush() }
    }
}
impl Target for DrainTarget {
    fn flush_pending(&mut self, force: bool) -> io::Result<bool> {
        match self { Self::File(w) => w.with_mut(|w| w.0.flush_pending(force)), Self::Immediate(_) => Ok(false) }
    }
    fn wait_limit(&self, ticks: u64) -> u64 {
        match self { Self::File(w) => w.with_mut(|w| w.0.wait_limit(ticks)), Self::Immediate(_) => ticks }
    }
    fn finish(&mut self, durable: bool) -> io::Result<()> {
        self.flush_pending(true)?;
        if durable { self.flush() } else { Ok(()) }
    }
}

fn kernel_error(code: i64) -> io::Error {
    match code {
        KERNEL_BROKEN_PIPE => io::Error::new(io::ErrorKind::BrokenPipe, "pipe has no reader"),
        code => io::Error::other(format!("kernel error {code}")),
    }
}

fn kernel_result<T>(result: Result<T, i64>) -> io::Result<T> {
    result.map_err(kernel_error)
}

/// Refill file input in 4 KiB reads; each step offers at most 1 KiB to the
/// pipe, bounded by its capacity so other streams and session control get their turn.
struct Feed {
    stage: usize,
    to: ChildStdin,
    from: Source,
    buffer: [u8; 4096],
    start: usize,
    end: usize,
}

enum Source {
    Bytes(Vec<u8>, usize),
    File(File),
}

impl Source {
    fn fill(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Source::Bytes(bytes, at) => {
                let count = buffer.len().min(bytes.len() - *at);
                buffer[..count].copy_from_slice(&bytes[*at..*at + count]);
                *at += count;
                Ok(count)
            }
            Source::File(file) => file.read(buffer),
        }
    }
}

enum Pipe {
    Out(ChildStdout),
    Err(ChildStderr),
}

impl Pipe {
    fn handle(&self) -> u64 {
        match self {
            Pipe::Out(pipe) => pipe.as_raw_handle(),
            Pipe::Err(pipe) => pipe.as_raw_handle(),
        }
    }
}

type Drain = sh_drain::Drain<Pipe, DrainTarget>;

impl Feed {
    fn step(&mut self, ticks: u64) -> Step {
        if self.start == self.end {
            match self.from.fill(&mut self.buffer) {
                // Source exhausted: dropping `to` closes the only writer
                // this process holds, so the child reads end-of-file.
                Ok(0) => return Step::Done,
                Ok(count) => (self.start, self.end) = (0, count),
                Err(error) => return Step::Failed(error),
            }
        }
        let end = self.end.min(self.start + sh_drain::PIPE_CHUNK_BYTES);
        let bytes = &self.buffer[self.start..end];
        match absd_runtime::write_within(self.to.as_raw_handle(), bytes, ticks) {
            Ok(count) => {
                self.start += count;
                Step::Moved
            }
            Err(KERNEL_TIMEOUT) => Step::Pending,
            // The child stopped reading its input: not an error of ours.
            Err(KERNEL_BROKEN_PIPE) => Step::Done,
            Err(code) => Step::Failed(kernel_error(code)),
        }
    }
}

/// Copies every feed and drain to its end, interleaving bounded waits so
/// that no pipe can stall another. Dropping a feed or drain closes this
/// process's end of that pipe.
fn copy_all(mut feeds: Vec<Feed>, mut drains: Vec<Drain>, ran: &mut [Ran]) {
    while !feeds.is_empty() || !drains.is_empty() {
        let ticks = if feeds.len() + drains.len() > 1 { INTERLEAVE_TICKS } else { ALONE_TICKS };
        copy_round(&mut feeds, &mut drains, ran, ticks);
    }
}

/// One step of every feed and drain, each waiting at most `ticks`.
/// Whether any of them moved bytes or finished.
fn copy_round(feeds: &mut Vec<Feed>, drains: &mut Vec<Drain>, ran: &mut [Ran], ticks: u64) -> bool {
    let mut moved = false;
    let mut index = 0;
    while index < feeds.len() {
        match feeds[index].step(ticks) {
            Step::Pending => index += 1,
            Step::Moved => {
                moved = true;
                index += 1;
            }
            Step::Done => {
                moved = true;
                drop(feeds.swap_remove(index));
            }
            Step::Failed(error) => {
                moved = true;
                let feed = feeds.swap_remove(index);
                ran[feed.stage].redirect.get_or_insert(error);
            }
        }
    }
    let mut index = 0;
    while index < drains.len() {
        match drains[index].step(ticks, |from, buffer, wait| {
            match absd_runtime::read_within(from.handle(), buffer, wait) {
                Ok(n) => Ok(Some(n)),
                Err(KERNEL_TIMEOUT) => Ok(None),
                Err(code) => Err(kernel_error(code)),
            }
        }) {
            Step::Pending => index += 1,
            Step::Moved => {
                moved = true;
                index += 1;
            }
            Step::Done => {
                moved = true;
                drop(drains.swap_remove(index));
            }
            Step::Failed(error) => {
                moved = true;
                let drain = drains.swap_remove(index);
                ran[drain.stage].redirect.get_or_insert(error);
            }
        }
    }
    moved
}

fn exit_of(status: io::Result<std::process::ExitStatus>) -> io::Result<Exit> {
    status.map(|status| match (status.code(), status.fault()) {
        (Some(code), _) => Exit::Code(code),
        (None, Some(fault)) => Exit::Fault(Fault {
            vector: fault.vector(),
            address: fault.address(),
            error: fault.error_code(),
            pc: fault.pc(),
        }),
        (None, None) => Exit::Other,
    })
}

fn append_cleanup_error(result: &mut Ran, phase: &str, error: io::Error) {
    let previous = std::mem::replace(&mut result.exit, Ok(Exit::Other));
    result.exit = Err(io::Error::other(match previous {
        Err(previous) => format!("{previous}; {phase}: {error}"),
        Ok(_) => format!("{phase}: {error}"),
    }));
}

/// No stream I/O: submit every remaining intent before the first bounded
/// exit-only observation. Refusal retains real children and stays visible.
fn strict_end_children(
    children: &mut [Option<Child>], ran: &mut [Ran],
    failed: &mut Option<absd_runtime::process::FailedStart>, interrupted: bool,
    captures: &mut Option<Vec<absd_runtime::authority_trace::Capture>>,
) -> bool {
    if children.iter().all(Option::is_none) && failed.is_none() { return true; }
    let mut failures = Vec::with_capacity(children.len() + 1);
    let submitted = absd_runtime::process::with_end_intents(|| {
        if let Some(child) = failed.as_ref() {
            if let Err(code) = child.request_end() {
                failures.push((ran.len().saturating_sub(1), io::Error::other(format!("failed-start intent {code}"))));
            }
        }
        for (index, child) in children.iter_mut().enumerate() {
            if let Some(child) = child {
                if let Err(error) = child.request_end() { failures.push((index, error)); }
            }
        }
    });
    if let Err(code) = submitted {
        for (index, child) in children.iter().enumerate() {
            if child.is_some() { failures.push((index, io::Error::other(format!("intent negotiation {code}")))); }
        }
        if failed.is_some() { failures.push((ran.len().saturating_sub(1), io::Error::other(format!("failed-start intent negotiation {code}")))); }
    }
    let refused = !failures.is_empty();
    for (index, error) in failures {
        if let Some(result) = ran.get_mut(index) { append_cleanup_error(result, "cleanup intent", error); }
    }
    if refused {
        return false;
    }
    let Some(deadline) = absd_runtime::ticks().checked_add(END_OBSERVATION_TICKS) else {
        for result in ran { append_cleanup_error(result, "cleanup observation", io::Error::other("guest clock exhausted")); }
        return false;
    };
    loop {
        let mut pending = false;
        let mut refused = false;
        match failed.as_mut().map(|child| child.try_reap()) {
            Some(Ok(Some(_))) => *failed = None,
            Some(Ok(None)) => pending = true,
            Some(Err(code)) => {
                if let Some(result) = ran.last_mut() { append_cleanup_error(result, "failed-start reap", io::Error::other(format!("{code}"))); }
                refused = true;
            }
            None => {},
        }
        for index in 0..children.len() {
            if let Some(child) = children[index].as_ref() {
                capture_child(captures, index, child);
                if awaiting_end(captures, index) { pending = true; continue; }
            }
            match children[index].as_mut().map(|child| child.try_reap()) {
                Some(Ok(Some(status))) => {
                    if ran[index].exit.is_ok() {
                        ran[index].exit = if interrupted { Ok(Exit::Interrupted) } else { exit_of(Ok(status)) };
                    }
                    children[index] = None;
                }
                Some(Ok(None)) => pending = true,
                Some(Err(error)) => { append_cleanup_error(&mut ran[index], "cleanup reap", error); refused = true; }
                None => {},
            }
        }
        if refused {
                return false;
        }
        if !pending { return true; }
        if absd_runtime::ticks() >= deadline {
            for (index, child) in children.iter().enumerate() {
                if child.is_some() { append_cleanup_error(&mut ran[index], "cleanup unresolved", io::Error::new(io::ErrorKind::TimedOut, "end observation deadline")); }
            }
            if failed.is_some() {
                if let Some(result) = ran.last_mut() { append_cleanup_error(result, "failed-start unresolved", io::Error::new(io::ErrorKind::TimedOut, "end observation deadline")); }
            }
                return false;
        }
    }
}

fn capture_child(captures: &mut Option<Vec<absd_runtime::authority_trace::Capture>>, index: usize, child: &Child) {
    if let Some(captures) = captures {
        let pid = child.id() as u64;
        captures[index].capture_with(
            pid,
            absd_runtime::authority_trace::summary,
            absd_runtime::authority_trace::events,
        );
    }
}

/// authpath-child-settlement: a traced child is reaped only after a capture
/// in which the kernel's answer says it has ended, so that capture holds its
/// whole answer and settles it. While the last capture read the answer and
/// the kernel said the child is still running, its reap waits; a failed
/// capture or the query cap ends the wait (the observation then stays
/// incomplete, never COMPLETE).
fn awaiting_end(captures: &Option<Vec<absd_runtime::authority_trace::Capture>>, index: usize) -> bool {
    captures.as_ref().is_some_and(|captures| captures[index].awaiting_end())
}

/// [`awaiting_end`] for a reap that blocks: capture once a tick until the
/// kernel reports the end, the capture fails, or its query cap is reached.
fn capture_until_end(captures: &mut Option<Vec<absd_runtime::authority_trace::Capture>>, index: usize, child: &Child) {
    capture_child(captures, index, child);
    while awaiting_end(captures, index) {
        absd_runtime::sleep_ticks(1);
        capture_child(captures, index, child);
    }
}

fn native_observation(observation: absd_runtime::authority_trace::authpath::Observation) -> Observation {
    Observation {
        events: observation.events.into_iter().map(|event| absd_utils::authpath::Event {
            sequence: event.sequence,
            dropped: event.dropped,
            boot: event.boot,
            ticks: event.ticks,
            subject_pid: event.subject_pid,
            parent_pid: event.parent_pid,
            related_pid: event.related_pid,
            provider: event.provider,
            kind: event.kind,
            operation: event.operation,
            object_kind: event.object_kind,
            object_generation: event.object_generation,
            source_handle: event.source_handle,
            effective_handle: event.effective_handle,
            required_rights: event.required_rights,
            source_rights: event.source_rights,
            requested_rights: event.requested_rights,
            effective_rights: event.effective_rights,
            decision: event.decision,
            reason: event.reason,
            outcome: event.outcome,
            edge_sequence: event.edge_sequence,
        }).collect(),
        complete: observation.complete,
        reason: observation.reason,
    }
}

fn finish_observations(captures: Option<Vec<absd_runtime::authority_trace::Capture>>) -> Vec<Observation> {
    captures.map_or_else(Vec::new, |captures| captures.into_iter().map(|mut capture| native_observation(capture.finish())).collect())
}

/// Runs a started pipeline to its end under a control channel: copies,
/// timed waits on the children, and a control-channel check, in turn.
/// On ^C every child still running is killed and reaped
/// (`Exit::Interrupted`); what was copied into files so far is kept. On
/// `END` the same, flushing accepted bytes without an extra explicit sync
/// (the destination's existing close semantics still apply); `true`
/// then: the session has ended.
fn supervise(
    control: &mut Option<Control>,
    children: &mut [Option<Child>],
    mut feeds: Vec<Feed>,
    mut drains: Vec<Drain>,
    ran: &mut [Ran],
    foreground: &mut sh_foreground::Pipeline<'_>,
    captures: &mut Option<Vec<absd_runtime::authority_trace::Capture>>,
) -> bool {
    let mut streak = 0;
    loop {
        let mut copied = false;
        if !feeds.is_empty() || !drains.is_empty() {
            // While bytes flow, several rounds of copying between looks at
            // the children and the channel. Keep the same observation cadence
            // without paying an empty control timeout after a successful copy.
            copied = copy_round(&mut feeds, &mut drains, ran, INTERLEAVE_TICKS);
            if copied && streak < COPY_STREAK {
                streak += 1;
                continue;
            }
            streak = 0;
        }
        let mut running = false;
        let mut foreground_failed = false;
        for (index, (result, slot)) in ran.iter_mut().zip(children.iter_mut()).enumerate() {
            let Some(child) = slot.as_mut() else { continue };
            capture_child(captures, index, child);
            if awaiting_end(captures, index) {
                running = true;
                continue;
            }
            match child.try_wait() {
                Ok(None) => running = true,
                Ok(Some(status)) => {
                    if let Some(channel) = control.as_mut() {
                        foreground_failed |= foreground.child_ended(index, channel).is_err();
                    }
                    result.exit = exit_of(Ok(status));
                    *slot = None;
                }
                Err(error) => {
                    if let Some(channel) = control.as_mut() {
                        foreground_failed |= foreground.child_ended(index, channel).is_err();
                    }
                    result.exit = Err(error);
                    *slot = None;
                }
            }
        }
        if !running && feeds.is_empty() && drains.is_empty() && !foreground_failed {
            return false;
        }
        let Some(channel) = control.as_mut() else {
            // This shell started without a session channel. Managed control loss
            // is handled below as END before another round can run.
            copy_all(feeds, drains, ran);
            for (result, slot) in ran.iter_mut().zip(children.iter_mut()) {
                if let Some(mut child) = slot.take() {
                    result.exit = exit_of(child.wait());
                }
            }
            return false;
        };
        let ticks = if feeds.is_empty() && drains.is_empty() { CONTROL_TICKS } else { 1 };
        let mut heard = if foreground_failed { Heard::Gone }
            else if channel.prompt_cancelled { Heard::Interrupt }
            else if copied { channel.poll() } else { channel.listen(ticks) };
        if let Heard::Foreground(frame) = heard {
            heard = if foreground.event(frame, channel).is_ok() { Heard::Nothing } else { Heard::Gone };
        }
        if !matches!(heard, Heard::Interrupt | Heard::End | Heard::Gone) {
            if foreground.poll(channel, children, ran).is_err() { heard = Heard::Gone; }
            else if channel.prompt_cancelled { heard = Heard::Interrupt; }
        }
        if let Heard::Interrupt | Heard::End | Heard::Gone = heard {
            let restore_failed = if matches!(heard, Heard::Gone) { true }
                else { foreground.cancel(channel).is_err() };
            if foreground.strict_cleanup() {
                drop(feeds);
                let mut failed_start = None;
                let reaped = strict_end_children(children, ran, &mut failed_start, true, captures);
                let ending = !reaped || restore_failed || matches!(heard, Heard::End | Heard::Gone);
                for mut drain in drains {
                    if let Err(error) = drain.finish(!ending) { ran[drain.stage].redirect.get_or_insert(error); }
                }
                return ending;
            }
            // A killed child releases everything it held at once; `wait`
            // then frees its slot. It had no spawn right, so nothing of
            // its own is left behind.
            for (result, slot) in ran.iter_mut().zip(children.iter_mut()) {
                if let Some(mut child) = slot.take() {
                    let _ = child.kill();
                    let _ = child.wait();
                    result.exit = Ok(Exit::Interrupted);
                }
            }
            // Dropping the copiers closes this shell's pipe ends; what
            // was accepted into shared file buffers is written (on ^C synced
            // too). A terminal flush error remains a redirection failure.
            drop(feeds);
            let ending = restore_failed || matches!(heard, Heard::End | Heard::Gone);
            for mut drain in drains {
                if let Err(error) = drain.finish(!ending) { ran[drain.stage].redirect.get_or_insert(error); }
            }
            return ending;
        }
    }
}

impl Absd {
    /// #225: the commands that held these channels are reaped. Reuse each
    /// only once sshd says it has seen the holder go and ended the scope.
    fn release_net(&mut self, used: &[usize]) {
        for &at in used {
            if self.ended {
                return;
            }
            let Some(channel) = self.control.as_mut() else { return };
            let Ok(frame) = control::encode(control::NET_RELEASE, &[at as u8]) else { continue };
            match channel.ask(&frame) {
                Ok((0, _)) => {
                    // sshd writes nothing to an idle channel: drain what an
                    // earlier command left unread, so the next starts empty
                    // (its client also skips to its scope's HELLO).
                    if let Some((_, replies)) = absd_runtime::netchan::channel(at) {
                        let mut sink = [0u8; 256];
                        while matches!(absd_runtime::fsd::pipe_info(replies), Ok([available, ..]) if available > 0) {
                            if !matches!(absd_runtime::read_within(replies, &mut sink, 1), Ok(n) if n > 0) {
                                break;
                            }
                        }
                    }
                    self.net_free[at] = true
                }
                // Left unusable: a later `net` uses the other or refuses.
                Ok(_) => {}
                Err(_) => {
                    self.ended = true;
                    self.control = None;
                }
            }
        }
    }
}

impl Host for Absd {
    fn access_run(&mut self, args: &[String], cwd: &str) -> io::Result<(String, Vec<String>, Authority)> {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let run = absd_fsd::access::parse_run(&args).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let mounts = absd_runtime::fsd::mounts().map_err(|code| io::Error::other(format!("cannot read this process's mounts: {code}")))?;
        let narrowed = absd_fsd::access::narrow(&mounts, &run.selections, cwd)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let narrowed = narrowed.into_iter().map(|mount| (String::from_utf8_lossy(&mount.path).into_owned(), mount.writable)).collect();
        Ok((run.program, run.args, Authority::Mounts(narrowed)))
    }

    fn prompt_cancelled(&mut self) -> bool {
        if self.plain_refused {
            // The producer can confirm cancellation that already arrived in
            // the refusal batch. Otherwise this is still a discard, not EOF.
            self.prompt_input(0);
            if self.ended { return true; }
            if self.pause_confirmed {
                if let Some(channel) = self.control.as_mut() { channel.prompt_cancelled = false; }
                return true;
            }
            return self.wait_plain_cancel();
        }
        self.control.as_mut().is_some_and(|channel| std::mem::take(&mut channel.prompt_cancelled))
    }

    fn terminal_size(&self) -> Option<(u32, u32)> {
        absd_runtime::terminal::size().map(|s| (s.columns, s.rows))
    }

    fn command_candidates(&mut self) -> Vec<String> {
        let mut names = Vec::new();
        let Ok(entries) = std::fs::read_dir(crate::shell::BIN_DIR) else { return names; };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else { continue; };
            if !kind.is_file() { continue; }
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue; };
            if name.is_empty() || name.bytes().any(|b| b < 0x20 || b == 0x7f) { continue; }
            names.push(name.to_string());
        }
        names.sort();
        names.dedup();
        names
    }

    fn prompt_input(&mut self, mode: u8) {
        self.pause_confirmed = false;
        let candidates = if mode == 1 { self.command_candidates() } else { Vec::new() };
        if let Some(channel) = self.control.as_mut() {
            let mut payload = vec![mode];
            if !candidates.is_empty() {
                payload.push(0);
                payload.extend_from_slice(candidates.join("\n").as_bytes());
            }
            // Serialize this with all other shell requests. Commands never
            // receive these pipe ends, so an application cannot race replies.
            let frame = match control::encode(control::INPUT_MODE, &payload) {
                Ok(frame) => frame,
                Err(_) if !candidates.is_empty() => {
                    control::encode(control::INPUT_MODE, &[mode]).expect("single-byte input mode")
                },
                Err(_) => { self.ended = true; return; }
            };
            match channel.ask(&frame) {
                Ok((status @ (0 | control::INPUT_REFUSED | control::INPUT_PAUSED), capability)) => {
                    self.paste_records = capability == "paste-record-v2";
                    self.plain_recovery = capability == "plain-discard-v1";
                    self.plain_refused = self.plain_recovery && status == control::INPUT_REFUSED;
                    self.pause_confirmed = matches!(mode, 0 | 4) && status == control::INPUT_PAUSED;
                },
                Ok(_) => self.ended = true,
                Err(_) => { self.ended = true; self.control = None; }
            }
        }
    }

    fn input_limit_notice(&self) -> &'static str {
        if self.plain_recovery {
            "absd-sh: input exceeds 1 MiB; command discarded; press Ctrl-C to recover"
        } else {
            "absd-sh: input exceeds 1 MiB"
        }
    }

    fn refuse_interactive_input(&mut self) -> bool {
        if self.plain_recovery {
            self.prompt_input(4);
            if self.ended || !self.pause_confirmed { return false; }
            // Its reply follows the producer's new discard fence.
            return self.wait_plain_cancel();
        }
        if !self.paste_records { return false; }
        self.prompt_input(4);
        !self.ended
    }

    fn input_quarantine(&self) -> bool { self.paste_records || self.plain_recovery }

    /// #179: the shell-owned discard's code; RDRAND refusal leaves it discarded.
    fn recovery_entropy(&mut self) -> Option<[u8; 8]> {
        let mut random = [0u8; 8];
        getrandom_0_2::getrandom(&mut random).ok().map(|()| random)
    }

    fn discard_pending_input(&mut self) {
        if self.ended || self.control.is_none() { return; }
        // A cancelled session's mode-0 reply fences the producer pause.
        // No later stdin write can race the drain until the next prompt.
        self.prompt_input(0);
        if self.ended || !self.pause_confirmed { return; }
        let (input, _) = absd_runtime::standard_stream_handles();
        if input == 0 { return; }
        let mut bytes = [0u8; 256];
        for _ in 0..=4096 {
            match absd_runtime::read_within(input, &mut bytes, 1) {
                Ok(0) | Err(KERNEL_TIMEOUT) => return,
                Ok(_) => {},
                Err(_) => { self.ended = true; return; },
            }
        }
        // Keep the producer quarantined if the acknowledged pipe contract
        // was exceeded. Do not label a partial drain successful.
        self.prompt_input(4);
    }

    fn interrupted(&mut self) -> bool {
        let Some(channel) = &mut self.control else { return false; };
        match channel.listen(1) {
            Heard::Interrupt => true,
            Heard::End | Heard::Gone => { self.ended = true; true },
            _ => channel.prompt_cancelled,
        }
    }

    fn read_interactive(&mut self, input: &mut dyn io::BufRead, text: &mut String) -> io::Result<usize> {
        if self.paste_records { crate::shell::read_interactive_record(input, text) }
        else { crate::shell::read_interactive_plain(input, text) }
    }

    type Source = File;
    type Sink = Sink;

    fn open_read(&mut self, path: &str) -> io::Result<File> {
        let file = File::open(path)?;
        if file.metadata()?.is_dir() {
            return Err(io::ErrorKind::IsADirectory.into());
        }
        Ok(file)
    }

    fn open_write(&mut self, path: &str, append: bool) -> io::Result<Sink> {
        let mut options = OpenOptions::new();
        options.create(true);
        if append {
            options.append(true);
        } else {
            options.write(true).truncate(true);
        }
        options.open(path).map(|file| Sink(BufferedFile::new(FileBacking(file), absd_runtime::ticks as fn() -> u64)))
    }

    fn run(&mut self, stages: Vec<Stage<File, Sink>>) -> Vec<Ran> {
        self.run_pipeline(stages, false).0
    }

    fn run_traced(&mut self, stages: Vec<Stage<File, Sink>>) -> io::Result<Vec<Traced>> {
        let (ran, observations) = self.run_pipeline(stages, true);
        if ran.is_empty() || ran.len() != observations.len() {
            return Err(io::Error::other("authority observation result count mismatch"));
        }
        Ok(ran.into_iter().zip(observations).map(|(ran, observation)| Traced { ran, observation }).collect())
    }

    fn inspect(&mut self, pid: u64) -> io::Result<Observation> {
        Ok(native_observation(absd_runtime::authority_trace::inspect_with(
            pid,
            absd_runtime::authority_trace::summary,
            absd_runtime::authority_trace::events,
        )))
    }

    fn check(&mut self, loss: bool) -> io::Result<Observation> {
        let pid = std::process::id() as u64;
        let diagnostics = absd_runtime::diagnostics_handle();
        let start = match absd_runtime::authority_trace::summary(pid) {
            Ok(summary) => summary,
            Err(code) => {
                return Ok(Observation {
                    events: Vec::new(),
                    complete: false,
                    reason: Some(format!("authority summary query failed ({code})")),
                });
            }
        };
        let mut capture = absd_runtime::authority_trace::Capture::with_baseline(pid, &start);
        let mut fixture_first = 0;
        let mut overwrite_observed = false;
        let operations = if loss { absd_runtime::authority_trace::CAPACITY + 1 } else { 4 };
        for index in 0..operations {
            match index {
                0 => { kernel_result(absd_runtime::observation::read(257))?; }
                1 => {
                    let narrowed = kernel_result(absd_runtime::duplicate(diagnostics, 0))?;
                    let _ = absd_runtime::observation::read_with_handle(narrowed, 257);
                    kernel_result(absd_runtime::close(narrowed))?;
                }
                2 => {
                    let narrowed = kernel_result(absd_runtime::duplicate(diagnostics, 0))?;
                    let replacement = kernel_result(absd_runtime::duplicate(diagnostics, absd_runtime::RIGHT_READ))?;
                    kernel_result(absd_runtime::close(narrowed))?;
                    let _ = absd_runtime::observation::read_with_handle(narrowed, 257);
                    kernel_result(absd_runtime::close(replacement))?;
                }
                _ => {
                    let narrowed = kernel_result(absd_runtime::duplicate(diagnostics, 0))?;
                    kernel_result(absd_runtime::close(narrowed))?;
                }
            }
            match absd_runtime::authority_trace::capture_after_operation(
                loss,
                pid,
                &mut fixture_first,
                &mut capture,
                absd_runtime::authority_trace::summary,
                absd_runtime::authority_trace::events,
            ) {
                Ok(true) => {
                    overwrite_observed = true;
                    break;
                }
                Ok(false) => {}
                Err(code) => {
                    return Ok(authpath::check_with(true, false, || Observation {
                        events: Vec::new(),
                        complete: false,
                        reason: Some(format!("authority summary query failed ({code})")),
                    }));
                }
            }
        }
        if loss {
            // authpath-loss-observation: the loss fixture reads summaries
            // only, so its result is the verdict alone, not a capture that
            // never read events (whose initial not-settled reason would hide it).
            return Ok(authpath::check_with(true, overwrite_observed, || Observation {
                events: Vec::new(),
                complete: false,
                reason: None,
            }));
        }
        capture.settle();
        Ok(authpath::check_with(false, false, || native_observation(capture.finish())))
    }

    fn run_pipeline(&mut self, stages: Vec<Stage<File, Sink>>, trace: bool) -> (Vec<Ran>, Vec<Observation>) {
        let strict = match absd_runtime::process::account_mode() {
            Ok(strict) => strict,
            Err(code) => {
                self.ended = true;
                return (vec![Ran { exit: Err(io::Error::other(format!("account status {code}"))), redirect: None }], Vec::new());
            }
        };
        let construction = if strict {
            match absd_runtime::process::ConstructionScope::begin() {
                Ok(scope) => Some(scope),
                Err(code) => {
                    self.ended = true;
                    return (vec![Ran { exit: Err(io::Error::other(format!("construction custody {code}"))), redirect: None }], Vec::new());
                }
            }
        } else { None };
        let mut construction_failed = false;
        let terminal = if let Some(channel) = self.control.as_mut() {
            let Some(request) = self.key_requests.take() else { self.ended = true; return (Vec::new(), Vec::new()); };
            let frame = key_wire::Frame::new(key_wire::Kind::Provenance, 1, 0, request, &[])
                .expect("nonzero provenance request");
            match channel.ask_foreground(&frame).and_then(|reply| {
                if reply.kind != key_wire::Kind::Provenance { return Err(io::Error::other("missing terminal provenance")); }
                key_wire::Provenance::decode(reply.payload()).map_err(|_| io::Error::other("invalid terminal provenance"))
            }) {
                Ok(provenance) => Some(provenance),
                Err(_) => { self.ended = true; return (Vec::new(), Vec::new()); },
            }
        } else { None };
        let mut ran: Vec<Ran> = Vec::with_capacity(stages.len());
        let mut children: Vec<Option<Child>> = Vec::with_capacity(stages.len());
        let mut feeds = Vec::new();
        let mut drains = Vec::new();
        let mut previous: Option<Stdio> = None;
        let mut key_endpoints = Vec::with_capacity(stages.len());
        let mut key_routes = Vec::with_capacity(stages.len());
        let mut key_provenance = Vec::with_capacity(stages.len());
        // While a redirection is being copied this shell uses its own
        // channel to the file server, so no child may borrow it then.
        let copying = stages.iter().any(Stage::copies_files);
        // #225: the request channels this pipeline's `net` commands hold.
        let mut net_used: Vec<usize> = Vec::new();
        for (index, stage) in stages.into_iter().enumerate() {
            let inherited_input = matches!(&stage.stdin, Input::Inherit);
            let parent_streams = terminal.map(|p| sh_keyboard::Streams {
                stdin: p.stdin == key_wire::InputKind::Terminal, stdout: p.stdout_terminal, stderr: p.stderr_terminal,
            });
            let output_route = match &stage.stdout {
                Output::Inherit | Output::ParentStdout => sh_keyboard::OutputRoute::ParentStdout,
                Output::ParentStderr => sh_keyboard::OutputRoute::ParentStderr,
                _ => sh_keyboard::OutputRoute::Other,
            };
            let terminal_input = inherited_input && parent_streams.is_some_and(|p| p.stdin);
            let terminal_output = parent_streams.is_some_and(|p| sh_keyboard::terminal_output(p, output_route));
            let stderr_terminal = parent_streams.is_some_and(|p| match &stage.stderr {
                Output::Inherit | Output::ParentStderr => p.stderr,
                Output::ParentStdout => p.stdout,
                Output::SameAsStdout => terminal_output,
                _ => false,
            });
            let provenance = key_wire::Provenance { stdin: if terminal_input { key_wire::InputKind::Terminal } else { key_wire::InputKind::Stream },
                stdout_terminal: terminal_output, stderr_terminal };
            key_routes.push(sh_keyboard::Route { terminal_input, terminal_output });
            key_provenance.push(provenance);
            let narrowed_mounts = match &stage.authority {
                Authority::Mounts(mounts) => Some(mounts.iter().map(|(path, writable)| absd_fsd::proto::Mount::new(path.as_bytes(), *writable)).collect::<Vec<_>>()),
                _ => None,
            };
            let cwd_visible = narrowed_mounts.as_ref().is_none_or(|mounts| absd_fsd::proto::visible_under(mounts, stage.cwd.as_bytes()));
            absd_runtime::fsd::set_next_child(match stage.authority {
                Authority::Shell if copying => ChildFs::SpareOnly,
                Authority::Shell => ChildFs::Inherit,
                Authority::ReadOnly => ChildFs::ReadOnly,
                Authority::None => ChildFs::None,
                Authority::Mounts(_) => ChildFs::Mounts(narrowed_mounts.expect("mount authority has a mount list")),
            });
            let mut command = Command::new(&stage.program);
            command.args(&stage.args);
            if cwd_visible { command.current_dir(&stage.cwd); }
            command.env_clear().envs(stage.env);
            if stage.program == "/bin/rg" {
                // A stage with no terminal stream has no foreground Hello.
                // Tell the port about input supplied explicitly by this shell.
                if inherited_input {
                    command.env_remove("__ABSD_RG_STDIN");
                } else {
                    command.env("__ABSD_RG_STDIN", "stream");
                }
            }
            if let Some(size) = absd_runtime::terminal::size() {
                if size.columns > 0 { command.env("COLUMNS", size.columns.to_string()); } else { command.env_remove("COLUMNS"); }
                if size.rows > 0 { command.env("LINES", size.rows.to_string()); } else { command.env_remove("LINES"); }
            }
            let feed = match stage.stdin {
                Input::Inherit => {
                    command.stdin(Stdio::inherit());
                    None
                }
                // The previous command's read end, consumed by this spawn;
                // if the previous command never started, end-of-file.
                Input::Previous => {
                    command.stdin(previous.take().unwrap_or_else(Stdio::null));
                    None
                }
                Input::Bytes(bytes) => {
                    command.stdin(Stdio::piped());
                    Some(Source::Bytes(bytes, 0))
                }
                Input::File(file) => {
                    command.stdin(Stdio::piped());
                    Some(Source::File(file))
                }
            };
            let merged = matches!(stage.stderr, Output::SameAsStdout);
            let direct = match &stage.stdout {
                Output::Inherit | Output::ParentStdout => Some(0),
                Output::ParentStderr => Some(1),
                _ => None,
            };
            let merge_pipe = merged && direct.is_none();
            let mut next = [false, false];
            let mut sinks: [Option<DrainTarget>; 2] = [None, None];
            for (slot, output) in [stage.stdout, stage.stderr].into_iter().enumerate() {
                let stdio = match output {
                    Output::Inherit => Stdio::inherit(),
                    Output::ParentStdout => Stdio::from(io::stdout()),
                    Output::ParentStderr => Stdio::from(io::stderr()),
                    Output::SameAsStdout => match direct {
                        Some(0) => Stdio::from(io::stdout()),
                        Some(_) => Stdio::from(io::stderr()),
                        None => Stdio::piped(),
                    },
                    Output::Next => { next[slot] = true; Stdio::piped() },
                    Output::Discard => { sinks[slot] = Some(DrainTarget::Immediate(Box::new(io::sink()))); Stdio::piped() },
                    Output::Shared(sink) => { sinks[slot] = Some(DrainTarget::File(sink)); Stdio::piped() },
                    Output::Capture(capture) => { sinks[slot] = Some(DrainTarget::Immediate(Box::new(capture))); Stdio::piped() },
                };
                if slot == 0 { command.stdout(stdio) } else { command.stderr(stdio) };
            }
            // Existing per-process spawn policy, scoped to this single spawn.
            // Clearing before handling either result also covers refused starts.
            absd_runtime::process::merge_output_for_children(merge_pipe);
            let endpoint = if terminal_input || terminal_output {
                match self.key_children.take() {
                    Some(id) => match sh_foreground::Endpoint::arm(id, provenance) {
                        Ok(endpoint) => Some(endpoint),
                        Err(_) => { absd_runtime::foreground::cancel_next_child(); None },
                    },
                    None => { self.ended = true; None },
                }
            } else { None };
            // #225: hand one free request channel to this command only. The
            // shell keeps its own copy; sshd sees the command as a second holder.
            let net = if !stage.network { Ok(None) } else if absd_runtime::netchan::count() == 0 {
                Err(io::Error::other("net: this session has no network channel"))
            } else {
                match self.net_free.iter().position(|free| *free) {
                    None => Err(io::Error::other("net: no free network channel (at most two net commands at once)")),
                    Some(at) => absd_runtime::netchan::give_next_child(at)
                        .map(|()| Some(at))
                        .map_err(|code| io::Error::other(format!("net: channel {code}"))),
                }
            };
            let spawned = if self.ended { Err(io::Error::other("foreground identities exhausted; session ended")) }
                else if let Err(error) = &net { Err(io::Error::new(error.kind(), error.to_string())) }
                else { command.spawn() };
            absd_runtime::netchan::cancel_next_child();
            absd_runtime::fsd::cancel_next_child();
            if let (Ok(_), Ok(Some(at))) = (&spawned, &net) {
                self.net_free[*at] = false;
                net_used.push(*at);
            }
            absd_runtime::foreground::cancel_next_child();
            absd_runtime::process::merge_output_for_children(false);
            match spawned {
                Ok(mut child) => {
                    key_endpoints.push(endpoint);
                    if let Some(from) = feed {
                        let to = child.stdin.take().expect("piped stdin");
                        feeds.push(Feed { stage: index, to, from, buffer: [0; 4096], start: 0, end: 0 });
                    }
                    let [out_sink, err_sink] = sinks;
                    match out_sink {
                        Some(to) => {
                            let from = Pipe::Out(child.stdout.take().expect("piped stdout"));
                            drains.push(Drain::new(index, from, to));
                        }
                        None if next[0] => previous = child.stdout.take().map(Stdio::from),
                        None => {},
                    }
                    if let Some(to) = err_sink {
                        let from = Pipe::Err(child.stderr.take().expect("piped stderr"));
                        drains.push(Drain::new(index, from, to));
                    } else if next[1] {
                        previous = child.stderr.take().map(Stdio::from);
                    }
                    ran.push(Ran { exit: Ok(Exit::Other), redirect: None });
                    children.push(Some(child));
                }
                // A refused spawn consumed nothing: dropping `command` here
                // closes the previous command's read end, so that command
                // gets a broken pipe rather than blocking forever.
                Err(error) => {
                    drop(endpoint);
                    key_endpoints.push(None);
                    ran.push(Ran { exit: Err(error), redirect: None });
                    children.push(None);
                    if strict { construction_failed = true; break; }
                }
            }
        }
        let mut failed_start = construction.and_then(|scope| scope.finish());
        drop(previous);
        let mut foreground = sh_foreground::Pipeline::new(key_endpoints, key_routes, key_provenance,
            &mut self.key_leases, &mut self.key_requests);
        if strict { foreground.use_strict_cleanup(); }
        let mut captures = trace.then(|| children.iter().map(|child| {
            absd_runtime::authority_trace::Capture::new(child.as_ref().map_or(0, |child| child.id() as u64))
        }).collect::<Vec<_>>());
        if strict && (construction_failed || self.ended || failed_start.is_some()) {
            drop(feeds);
            drop(drains);
            let reaped = strict_end_children(&mut children, &mut ran, &mut failed_start, false, &mut captures);
            if reaped { self.release_net(&net_used); } else { self.ended = true; }
            return (ran, finish_observations(captures));
        }
        for (index, child) in children.iter().enumerate() {
            if child.is_none() {
                if let Some(channel) = self.control.as_mut() { let _ = foreground.child_ended(index, channel); }
            }
        }
        if self.ended {
            for (index, (result, slot)) in ran.iter_mut().zip(children.iter_mut()).enumerate() {
                if let Some(mut child) = slot.take() {
                    let _ = child.kill();
                    capture_child(&mut captures, index, &child);
                    let _ = child.wait();
                    result.exit = Ok(Exit::Interrupted);
                }
            }
            return (ran, finish_observations(captures));
        }
        if self.control.is_some() {
            self.ended |= supervise(&mut self.control, &mut children, feeds, drains, &mut ran, &mut foreground, &mut captures);
            self.release_net(&net_used);
            return (ran, finish_observations(captures));
        }
        copy_all(feeds, drains, &mut ran);
        for (index, (result, child)) in ran.iter_mut().zip(children).enumerate() {
            if let Some(mut child) = child {
                capture_until_end(&mut captures, index, &child);
                result.exit = exit_of(child.wait());
            }
        }
        (ran, finish_observations(captures))
    }

    fn is_dir(&mut self, path: &str) -> io::Result<bool> {
        std::fs::metadata(path).map(|m| m.is_dir())
    }

    fn pause(&mut self, ticks: u64) {
        absd_runtime::sleep_ticks(ticks);
    }

    fn session_request(&mut self, request: SessionRequest) -> io::Result<(i32, String)> {
        let Some(channel) = self.control.as_mut() else { return Err(io::ErrorKind::Unsupported.into()) };
        let frame = match request {
            SessionRequest::Machine(words) => control::encode(control::MACHINE, words.as_bytes()),
            SessionRequest::Clock(words) => control::encode(control::CLOCK, words.as_bytes()),
            SessionRequest::List => control::encode(control::LIST, b""),
            SessionRequest::Configuration(bytes) => control::encode(control::CONFIG, bytes),
            SessionRequest::Service(bytes) => control::encode(control::SERVICE, bytes),
        }.map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "session control request exceeds bound"))?;
        match channel.ask(&frame) {
            Ok((status, text)) => Ok((i32::from(status), text)),
            Err(error) => {
                // A partial request or an unread reply may remain. Retire the
                // existing ends before another request or prompt can use them.
                self.ended = true;
                self.control = None;
                Err(error)
            }
        }
    }

    fn line_read(&mut self) {
        if let Some(channel) = self.control.as_mut() {
            match channel.drain_events() {
                Heard::End => self.ended = true,
                Heard::Gone => self.ended = true,
                _ => {}
            }
        }
    }

    fn ended(&self) -> bool {
        self.ended
    }

    fn last_crash(&mut self) -> Option<crate::shell::CrashRecord> {
        let record = absd_runtime::process::last_crash_record()?;
        let names = absd_runtime::crash_record::names(record.arch);
        Some(crate::shell::CrashRecord {
            pid: record.pid,
            arch: if record.arch == absd_runtime::crash_record::ARCH_AARCH64 {
                crate::shell::Arch::Aarch64
            } else {
                crate::shell::Arch::X86_64
            },
            fault: crate::shell::Fault {
                vector: record.vector,
                address: Some(record.address),
                error: Some(record.error),
                pc: Some(record.pc),
            },
            registers: names.iter().copied().zip(record.registers().iter().copied()).collect(),
        })
    }
}
