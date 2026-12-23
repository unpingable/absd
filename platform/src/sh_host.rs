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
//! ^C it consults the shell's current INT disposition. Unless ignored, it
//! ends and reaps the running foreground stages. No signal, process group, or wait on several objects
//! at once is involved. A shell without the channel waits for its children
//! as before.
//!
//! Ending. When the session ends (client gone, idle timeout, or the system
//! going down), sshd sends `END` on the same channel before it does
//! anything else to the shell. The shell kills and reaps every child still
//! running exactly as for ^C, drops its copiers, and exits without reading
//! another line; at the prompt, the end of its input (sshd closes it too)
//! is enough. Legacy commands start with the spawn right removed, with a
//! one-shot delegation for the `pkg run` intermediary.
//! Accounted commands may have descendants under the same kernel account;
//! parent-owned whole-tree end intent owns their cancellation. The direct
//! child loop alone does not establish cooperative interruption of make's
//! descendants.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::absd::process::{AsRawHandle, ChildExt, ExitStatusExt};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio};

use absd_runtime::fsd::ChildFs;

use crate::session_control::{self as control, Decoder, Frame};
use crate::shell::{completion, path_completion};
#[path = "sh_prompt_completion.rs"]
mod prompt_completion;
use crate::shell::{
    Authority, Exit, Fault, Host, Input, InterruptDisposition, JobId, Observation, Output, Ran,
    SessionRequest, Stage, Traced, package_launch,
};

#[path = "../runtime/src/keyboard_wire.rs"]
#[allow(dead_code)]
mod key_wire;
#[path = "sh_keyboard.rs"]
mod sh_keyboard;
#[path = "sh_foreground.rs"]
mod sh_foreground;
#[path = "authpath.rs"]
mod authpath;

#[path = "pkg_archive.rs"]
#[allow(dead_code)]
mod package;
#[path = "pkg_store.rs"]
#[allow(dead_code)]
mod store;

struct GraphicalPackage {
    name: String,
    store: Option<store::Store>,
    runs: Vec<String>,
}

impl GraphicalPackage {
    fn prepare(stages: &mut [Stage<File, Sink>]) -> io::Result<Option<Self>> {
        let [stage] = stages else { return Ok(None) };
        let pkg_run = package_launch(&stage.program, &stage.args);
        let name = if pkg_run {
            stage.args[1].as_str()
        } else if stage.graphical {
            stage.program.strip_prefix("/bin/").unwrap_or_default()
        } else {
            return Ok(None);
        };
        if !package::component(name) {
            return Ok(None);
        }
        let Some(metadata) = store::Store::selected_metadata(name)? else {
            return Ok(None);
        };
        if metadata.authority != package::Authority::Graphical {
            if stage.graphical {
                return Err(package::invalid(format!("{name}: selected package is not graphical")));
            }
            return Ok(None);
        }
        if stage.authority != Authority::Shell || stage.network {
            return Err(package::invalid(format!("{name}: graphical package requires ordinary foreground policy")));
        }
        let name = name.to_owned();
        let store = store::Store::open_mut()?;
        let (artifact, manifest) = store.selected(&name)?;
        if manifest.authority != package::Authority::Graphical {
            return Err(package::invalid(format!("{name}: package selection changed before launch")));
        }
        let program = store.artifacts.join(&artifact).join(&manifest.entrypoint);
        let mut args = if pkg_run { stage.args.split_off(2) } else { std::mem::take(&mut stage.args) };
        if pkg_run && args.first().is_some_and(|arg| arg == "--") {
            args.remove(0);
        }
        let mut artifacts = vec![artifact];
        stage.authority = Authority::None;
        if let Some(binding) = manifest.data {
            let (id, data) = store.selected(&binding.package).map_err(|error| {
                package::invalid(format!("{name}: data binding {}: {error}", binding.package))
            })?;
            if data.kind != package::Kind::Data || data.files.get(&binding.path) != Some(&binding.sha256) {
                return Err(package::invalid(format!("{name}: selected data does not match {}", binding.package)));
            }
            let path = store.artifacts.join(&id).join(&binding.path).to_string_lossy().into_owned();
            stage.authority = Authority::Mounts(vec![(path.clone(), false)]);
            args.splice(..0, [binding.argument, path]);
            artifacts.push(id);
        }
        let mut runs = Vec::with_capacity(artifacts.len());
        for artifact in artifacts {
            match store.start_run(&artifact) {
                Ok(run) => runs.push(run),
                Err(error) => {
                    for run in runs {
                        if let Err(cleanup) = store.finish_run(&run) {
                            eprintln!("pkg: run reference retained: {cleanup}");
                        }
                    }
                    return Err(error);
                }
            }
        }
        stage.program = program.to_string_lossy().into_owned();
        stage.args = args;
        stage.cwd = "/".to_owned();
        stage.graphical = true;
        Ok(Some(Self { name, store: Some(store), runs }))
    }

    fn observe_spawn(&mut self, child: Option<&Child>) {
        let Some(store) = self.store.take() else { return };
        if let Some(child) = child {
            for run in &self.runs {
                match store.register_run(run, u64::from(child.id())) {
                    Ok(true) => {}
                    Ok(false) => eprintln!("pkg: pending-start reference retained for {}", self.name),
                    Err(error) => eprintln!("pkg: pending-start reference retained for {}: {error}", self.name),
                }
            }
        }
    }

}

impl Drop for GraphicalPackage {
    fn drop(&mut self) {
        // A failed publication or wait can leave a child. Reuse #269's
        // census check and fail closed even when the pipeline returned.
        let result = self.store.take().map_or_else(store::Store::open_mut, Ok).and_then(|store| {
            for run in &self.runs {
                if !store.finish_refused_run(run)? {
                    return Err(package::invalid("foreground child retirement is indeterminate"));
                }
            }
            Ok(())
        });
        if let Err(error) = result {
            eprintln!("pkg: run references retained for {}: {error}", self.name);
        }
    }
}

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

struct PkgControl {
    events: u64,
    requests: u64,
}

impl PkgControl {
    fn signal(&self, end: bool) -> io::Result<()> {
        let frame = if end { control::end() } else { control::interrupt() };
        match absd_runtime::write_within(self.events, &frame, 4) {
            Ok(count) if count == frame.len() => Ok(()),
            Ok(_) => Err(io::Error::new(io::ErrorKind::WriteZero, "partial pkg session event")),
            Err(code) => Err(io::Error::other(format!("pkg session event: {code}"))),
        }
    }
}

impl Drop for PkgControl {
    fn drop(&mut self) {
        let _ = absd_runtime::close(self.events);
        let _ = absd_runtime::close(self.requests);
    }
}

#[cfg(feature = "native-pkg-fixtures")]
fn pkg_ro_fixture_mounts(program: &str, args: &[String]) -> Option<io::Result<Vec<absd_fsd::proto::Mount>>> {
    if program != "/home/operator/pkg-ro-fixture"
        || !args.first().is_some_and(|arg| arg == "spawn-pkg-ro")
        || absd_runtime::fsd::channels().len() != 3
    {
        return None;
    }
    Some(absd_runtime::fsd::mounts().and_then(|mut mounts| {
        if !mounts.iter().any(|mount| mount.path == b"/home/operator" && mount.writable) {
            return Err(-13);
        }
        mounts.push(absd_fsd::proto::Mount::new(b"/home/operator/.pkg", false));
        Ok(mounts)
    }).map_err(|code| io::Error::other(format!("pkg fixture nested mount derivation: {code}"))))
}

#[path = "sh_prompt.rs"]
mod sh_prompt;

pub struct Absd {
    pub edit_prompt: bool,
    edit_cancelled: bool,
    control: Option<Control>,
    /// sshd ended the session: every child is gone and the shell exits.
    ended: bool,
    paste_records: bool,
    plain_recovery: bool,
    plain_refused: bool,
    pause_confirmed: bool,
    primary_read: bool,
    prompt_text: Option<String>,
    key_children: sh_keyboard::Counter,
    key_leases: sh_keyboard::Counter,
    key_requests: sh_keyboard::Counter,
    /// #225: which of this session's network request channels (startup
    /// roles 26/27, `absd_runtime::netchan`) may be handed to a `net`
    /// command: false while one holds it and until sshd has confirmed the
    /// end of its scope.
    net_free: [bool; absd_runtime::netchan::MAX],
    background: BTreeMap<u32, Background>,
}

impl Absd {
    pub fn new() -> Self {
        let control = absd_runtime::session::channel().map(Control::new);
        let mut net_free = [false; absd_runtime::netchan::MAX];
        for (index, free) in net_free.iter_mut().enumerate() {
            *free = index < absd_runtime::netchan::count();
        }
        Absd { control, edit_prompt: false, edit_cancelled: false, ended: false, paste_records: false, plain_recovery: false, plain_refused: false, pause_confirmed: false, primary_read: false, prompt_text: None,
            key_children: sh_keyboard::Counter::new(), key_leases: sh_keyboard::Counter::new(), key_requests: sh_keyboard::Counter::new(),
            net_free, background: BTreeMap::new() }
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
    interrupt_disposition: InterruptDisposition,
    terminating: bool,
    foreground_retired: u64,
    completion: Option<Vec<u8>>,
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
        Self {
            events,
            requests,
            decoder: Decoder::new(control::EVENTS),
            prompt_cancelled: false,
            interrupt_disposition: InterruptDisposition::Default,
            terminating: false,
            foreground_retired: 0,
            completion: None,
        }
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
                Ok(Some(Frame::PathQuery(bytes))) => {
                    self.completion = Some(bytes);
                }
                Ok(Some(Frame::End)) => {
                    self.terminating = true;
                    return Heard::End;
                }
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

    /// Execution owns cooperative INT. Read ready control first so a latched
    /// cancellation cannot mask END or transport loss.
    fn execution_event(
        &mut self,
        ticks: u64,
        on_ignored: impl FnOnce(&mut Self) -> io::Result<()>,
    ) -> Heard {
        if self.terminating {
            return Heard::End;
        }
        let heard = if ticks == 0 || self.prompt_cancelled {
            self.poll()
        } else {
            self.listen(ticks)
        };
        if self.prompt_cancelled && !matches!(heard, Heard::End | Heard::Gone) {
            if self.interrupt_disposition != InterruptDisposition::Ignored {
                return Heard::Interrupt;
            }
            self.prompt_cancelled = false;
            if on_ignored(self).is_err() {
                return Heard::Gone;
            }
            return Heard::Nothing;
        }
        heard
    }

    // The producer dropped the cancelled batch. Release ordinary program
    // input without reading the child's stdin or reopening a quarantine.
    fn resume_ignored_interrupt(&mut self) -> io::Result<()> {
        let frame = control::encode(control::INPUT_MODE, &[control::INPUT_RESUME])
            .expect("single-byte input mode");
        self.send_request(&frame)
    }

    fn send_request(&self, mut frame: &[u8]) -> io::Result<()> {
        while !frame.is_empty() {
            match absd_runtime::write_within(self.requests, frame, ANSWER_TICKS) {
                Ok(0) => return Err(io::ErrorKind::BrokenPipe.into()),
                Ok(count) => frame = &frame[count..],
                Err(KERNEL_TIMEOUT) => {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        if cfg!(feature = "no-ssh") { "served did not take the request" } else { "sshd did not take the request" },
                    ));
                }
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "the session control channel is closed",
                    ));
                }
            }
        }
        Ok(())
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
        self.send_request(frame)?;
        // The request completes, while interrupts remain latched for the
        // interactive loop to cancel input before any command effect.
        // passwd waits for a human at the private console. The console owner
        // handles cancellation and pipe closure still ends the wait.
        while frame.first() == Some(&control::PASSWD) || absd_runtime::ticks() < start + ANSWER_TICKS {
            match self.listen(1000) {
                Heard::Answer(status, text) => return Ok((status, text)),
                Heard::End => return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "the session ended")),
                Heard::Gone => return Err(gone()),
                Heard::Nothing | Heard::Interrupt => {}
                Heard::Foreground(_) => return Err(gone()),
            }
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, if cfg!(feature = "no-ssh") { "served did not answer" } else { "sshd did not answer" }))
    }

    fn ask_foreground(&mut self, request: &key_wire::Frame) -> io::Result<key_wire::Frame> {
        self.ask_foreground_with_keys(request, |_| Ok(()))
    }

    fn ask_foreground_with_keys(
        &mut self,
        request: &key_wire::Frame,
        mut key: impl FnMut(key_wire::Frame) -> io::Result<()>,
    ) -> io::Result<key_wire::Frame> {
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
                    if request.kind == key_wire::Kind::Retire && matches!(response.kind, key_wire::Kind::Key | key_wire::Kind::RawKey)
                        && response.child_id == request.child_id && response.lease == request.lease { continue; }
                    if request.kind == key_wire::Kind::TerminalMode && response.kind == key_wire::Kind::Key {
                        key(response)?;
                        continue;
                    }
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

/// Multiplex only the armed primary read. A child's inherited stdin never
/// contains editor messages. The one-byte buffer stops at the physical line
/// boundary, while a paste body can still read in larger chunks.
struct PromptRead<'a> {
    input: &'a mut dyn io::BufRead,
    control: Option<&'a mut Control>,
    stdin: u64,
    cwd: &'a str,
    home: &'a str,
    search_path: &'a str,
    complete: bool,
    available: usize,
    background: &'a mut BTreeMap<u32, Background>,
}

impl io::Read for PromptRead<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() { return Ok(0); }
        while self.available == 0 {
            if let Some(control) = self.control.as_mut() {
                match control.poll() {
                    Heard::Nothing => {},
                    Heard::Interrupt => return Ok(0),
                    _ => return Err(io::Error::other("session control lost during prompt read")),
                }
                if let Some(query) = control.completion.take().filter(|_| self.complete) {
                    prompt_completion::reply(
                        &query,
                        self.cwd,
                        self.home,
                        self.search_path,
                        |bytes| {
                            kernel_result(absd_runtime::write_within(
                                control.requests,
                                bytes,
                                ANSWER_TICKS,
                            ))
                        },
                    )?;
                }
            }
            let ticks = if advance_background(self.background)? { CONTROL_TICKS } else { 0 };
            let handles = [self.stdin, self.control.as_ref().map_or(0, |control| control.events)];
            let count = if self.control.is_some() { 2 } else { 1 };
            let ready = match absd_runtime::wait_readable(&handles[..count], ticks) {
                Err(KERNEL_TIMEOUT) => continue,
                result => kernel_result(result)?,
            };
            if ready & 1 != 0 {
                if self.control.is_none() {
                    self.available = 1;
                    break;
                }
                let [available, _, _, _] = kernel_result(absd_runtime::fsd::pipe_info(self.stdin))?;
                self.available = available as usize;
                if self.available == 0 { return Ok(0); }
            }
        }
        let limit = bytes.len().min(self.available);
        let count = self.input.read(&mut bytes[..limit])?;
        self.available -= count;
        Ok(count)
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

struct Background {
    number: u32,
    label: String,
    pipefail: bool,
    completion_reported: bool,
    killed: bool,
    reported_faults: Vec<usize>,
    children: Vec<Option<Child>>,
    feeds: Vec<Feed>,
    drains: Vec<Drain>,
    ran: Vec<Ran>,
    net_used: Vec<usize>,
}

impl Background {
    fn pending(&self) -> bool {
        self.children.iter().any(Option::is_some) || !self.feeds.is_empty() || !self.drains.is_empty()
    }

    fn advance(&mut self) -> io::Result<()> {
        copy_round(&mut self.feeds, &mut self.drains, &mut self.ran, INTERLEAVE_TICKS);
        self.reap()
    }

    fn reap(&mut self) -> io::Result<()> {
        for (slot, result) in self.children.iter_mut().zip(&mut self.ran) {
            if let Some(child) = slot && let Some(status) = child.try_reap()? {
                result.exit = exit_of(Ok(status));
                *slot = None;
            }
        }
        Ok(())
    }

    fn listing(&mut self) -> Option<String> {
        if self.pending() {
            Some(self.label.clone())
        } else if !std::mem::replace(&mut self.completion_reported, true) {
            Some(format!("done\t{}", self.label))
        } else {
            None
        }
    }

    fn report_faults(&mut self, id: u32, err: &mut dyn Write) {
        for (index, result) in self.ran.iter().enumerate() {
            if let Ok(Exit::Fault(fault)) = &result.exit
                && !self.reported_faults.contains(&index)
                && writeln!(
                    err,
                    "absd-sh: job {id} ({}), stage {}: fault: {}",
                    self.label,
                    index + 1,
                    crate::shell::describe_native_fault(fault)
                )
                .is_ok()
            {
                self.reported_faults.push(index);
            }
        }
    }

    fn stop(&mut self, strict: bool) -> io::Result<()> {
        // Reap already-ended children before asking the kernel to end the rest.
        self.reap()?;
        let live: Vec<_> = self
            .children
            .iter()
            .enumerate()
            .filter_map(|(index, child)| child.is_some().then_some(index))
            .collect();
        for &index in &live {
            self.ran[index].exit = Ok(Exit::Other);
        }
        let result = end_background_children(&mut self.children, &mut self.ran, strict);
        self.killed |= live.iter().any(|&index| {
            self.children[index].is_none() && matches!(self.ran[index].exit, Ok(Exit::Other))
        });
        result
    }

    fn finish_output(&mut self) -> io::Result<()> {
        self.feeds.clear();
        let started = absd_runtime::ticks();
        while !self.drains.is_empty() {
            // A legacy descendant may still hold a pipe writer after the
            // direct child ended. Bound the wait but sync bytes already read.
            copy_round(
                &mut self.feeds,
                &mut self.drains,
                &mut self.ran,
                INTERLEAVE_TICKS,
            );
            if !self.drains.is_empty()
                && absd_runtime::ticks().saturating_sub(started) >= END_OBSERVATION_TICKS
            {
                for mut drain in self.drains.drain(..) {
                    if let Err(error) = drain.finish(true) {
                        self.ran[drain.stage].redirect.get_or_insert(error);
                    }
                }
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "background output did not reach EOF",
                ));
            }
        }
        if let Some(error) = self.ran.iter_mut().find_map(|stage| stage.redirect.take()) {
            return Err(error);
        }
        Ok(())
    }

    fn status(self) -> io::Result<i32> {
        let last = self
            .ran
            .len()
            .checked_sub(1)
            .ok_or_else(|| io::Error::other("background job returned no result"))?;
        let mut status = 0;
        for (index, result) in self.ran.into_iter().enumerate() {
            if let Some(error) = result.redirect {
                return Err(error);
            }
            let code = match result.exit? {
                Exit::Code(code) => code,
                Exit::Interrupted | Exit::DisplayRevoked => crate::shell::STATUS_INTERRUPTED,
                Exit::Other | Exit::Fault(_) => crate::shell::STATUS_ABNORMAL,
            };
            if (self.pipefail && code != 0) || (!self.pipefail && index == last) {
                status = code;
            }
        }
        Ok(if self.killed {
            crate::shell::STATUS_ABNORMAL
        } else {
            status
        })
    }
}

fn advance_background(jobs: &mut BTreeMap<u32, Background>) -> io::Result<bool> {
    let mut pending = false;
    for job in jobs.values_mut().filter(|job| job.pending()) {
        job.advance()?;
        pending |= job.pending();
    }
    Ok(pending)
}

/// End only the retained child handles. Keep any unsettled handle available
/// to the caller for later observation or session teardown.
fn end_background_children(
    children: &mut [Option<Child>],
    ran: &mut [Ran],
    strict: bool,
) -> io::Result<()> {
    if strict {
        if strict_end_children(children, ran, &mut None, false, &mut None) {
            return Ok(());
        }
        return Err(ran
            .iter()
            .find_map(|result| result.exit.as_ref().err())
            .map_or_else(
                || io::Error::other("background end was not observed"),
                |error| io::Error::other(error.to_string()),
            ));
    }
    let mut failure = None;
    for (slot, result) in children.iter_mut().zip(ran) {
        if let Some(child) = slot {
            match child.kill().and_then(|()| child.wait()) {
                Ok(status) => {
                    result.exit = exit_of(Ok(status));
                    *slot = None;
                }
                Err(error) => {
                    failure.get_or_insert(error);
                }
            }
        }
    }
    failure.map_or(Ok(()), Err)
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

/// Submit every remaining intent without I/O or waiting on a child.
fn submit_end_children(
    children: &mut [Option<Child>], ran: &mut [Ran],
    failed: &Option<absd_runtime::process::FailedStart>,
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
    !refused
}

fn reap_ended_children(
    children: &mut [Option<Child>], ran: &mut [Ran],
    failed: &mut Option<absd_runtime::process::FailedStart>, interrupted: bool,
    captures: &mut Option<Vec<absd_runtime::authority_trace::Capture>>,
) -> bool {
    if children.iter().all(Option::is_none) && failed.is_none() { return true; }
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

fn strict_end_children(
    children: &mut [Option<Child>], ran: &mut [Ran],
    failed: &mut Option<absd_runtime::process::FailedStart>, interrupted: bool,
    captures: &mut Option<Vec<absd_runtime::authority_trace::Capture>>,
) -> bool {
    submit_end_children(children, ran, failed)
        && reap_ended_children(children, ran, failed, interrupted, captures)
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

fn forced_exit(
    result: &mut Ran,
    status: io::Result<std::process::ExitStatus>,
    graphical: bool,
    revoked: bool,
) {
    if result.exit.is_err() { return; }
    result.exit = match exit_of(status) {
        Ok(Exit::Other) if revoked => Ok(Exit::DisplayRevoked),
        Ok(Exit::Code(code)) if revoked && code == absd_runtime::graphics::Stop::Revoked.status() => {
            Ok(Exit::DisplayRevoked)
        }
        Ok(_) if !graphical => Ok(Exit::Interrupted),
        outcome => outcome,
    };
}

fn retire_pkg_controls(
    children: &mut [Option<Child>],
    ran: &mut [Ran],
    controls: &mut [Option<PkgControl>],
    captures: &mut Option<Vec<absd_runtime::authority_trace::Capture>>,
    end: bool,
    graphical: Option<usize>,
    revoked: Option<usize>,
) {
    for control in controls.iter().flatten() {
        let _ = control.signal(end);
    }
    let deadline = absd_runtime::ticks().saturating_add(100);
    loop {
        let mut pending = false;
        for (index, control) in controls.iter_mut().enumerate() {
            if control.is_none() {
                continue;
            }
            let Some(child) = children[index].as_mut() else {
                *control = None;
                continue;
            };
            capture_child(captures, index, child);
            if awaiting_end(captures, index) {
                pending = true;
                continue;
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    children[index] = None;
                    *control = None;
                    // try_wait consumes this observation. Attribute it before
                    // dropping the stage from the legacy cleanup loop.
                    forced_exit(&mut ran[index], Ok(status), graphical == Some(index), revoked == Some(index));
                }
                Ok(None) => pending = true,
                Err(error) => {
                    children[index] = None;
                    *control = None;
                    forced_exit(&mut ran[index], Err(error), graphical == Some(index), revoked == Some(index));
                }
            }
        }
        if !pending || absd_runtime::ticks() >= deadline {
            return;
        }
        absd_runtime::sleep_ticks(1);
    }
}

/// Runs a started pipeline to its end under a control channel: copies,
/// timed waits on the children, and a control-channel check, in turn.
/// A non-ignored INT ends and reaps the foreground stages
/// (`Exit::Interrupted`), keeping what was copied into files so far.
/// END or transport loss always ends the foreground stages, flushing
/// accepted bytes without an extra explicit sync
/// (the destination's existing close semantics still apply); `true`
/// then: the session has ended.
fn supervise(
    control: &mut Option<Control>,
    children: &mut [Option<Child>],
    (mut feeds, mut drains): (Vec<Feed>, Vec<Drain>),
    ran: &mut [Ran],
    foreground: &mut sh_foreground::Pipeline<'_>,
    pkg_controls: &mut [Option<PkgControl>],
    captures: &mut Option<Vec<absd_runtime::authority_trace::Capture>>,
    background: &mut BTreeMap<u32, Background>,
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
                    result.exit = exit_of(Ok(status));
                    if let Some(channel) = control.as_mut()
                        && let Err(error) = foreground.child_ended(index, channel)
                    {
                        result.exit = Err(error);
                        foreground_failed = true;
                    }
                    *slot = None;
                    pkg_controls[index] = None;
                }
                Err(error) => {
                    if foreground.graphical_stage(index) {
                        result.exit = Err(error);
                        foreground_failed = true;
                        break;
                    }
                    if let Some(channel) = control.as_mut() {
                        foreground_failed |= foreground.child_ended(index, channel).is_err();
                    }
                    result.exit = Err(error);
                    *slot = None;
                    pkg_controls[index] = None;
                }
            }
        }
        let jobs_pending = match advance_background(background) {
            Ok(pending) => pending,
            Err(_) => { foreground_failed = true; false }
        };
        if !running && feeds.is_empty() && drains.is_empty() && !foreground_failed {
            return false;
        }
        let Some(channel) = control.as_mut() else {
            if jobs_pending {
                if !copied { absd_runtime::sleep_ticks(CONTROL_TICKS); }
                continue;
            }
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
        let mut heard = if foreground_failed {
            Heard::Gone
        } else {
            channel.execution_event(if copied { 0 } else { ticks }, |channel| {
                // The terminal may already be retiring a keyboard lease on
                // cancellation. Settle that fence before resuming cooked
                // input, while leaving all foreground processes live.
                foreground.cancel(channel)?;
                channel.resume_ignored_interrupt()
            })
        };
        if let Heard::Foreground(frame) = heard {
            heard = if foreground.event(frame, channel).is_ok() { Heard::Nothing } else { Heard::Gone };
        }
        if !matches!(heard, Heard::Interrupt | Heard::End | Heard::Gone)
            && foreground.poll(channel, children, ran).is_err()
        {
            heard = Heard::Gone;
        }
        let forced = matches!(heard, Heard::End | Heard::Gone);
        if forced || matches!(heard, Heard::Interrupt) {
            let graphical = (0..children.len()).find(|&index| foreground.graphical_stage(index));
            let revoked = foreground.force_revoke().inspect_err(|error| {
                eprintln!("{error}");
                if let Some(index) = graphical && ran[index].exit.is_ok() {
                    ran[index].exit = Err(io::Error::new(error.kind(), error.to_string()));
                }
            });
            let revoke_failed = revoked.is_err();
            let revoked = revoked.ok().flatten();
            let record_revoked = |result: &mut Ran| {
                // A self-exit or fault can win the race with the end intent.
                // Keep its observed outcome unless it cooperatively returned
                // the reserved revocation code or was killed.
                if matches!(result.exit, Ok(Exit::Other))
                    || matches!(result.exit, Ok(Exit::Code(code)) if code == absd_runtime::graphics::Stop::Revoked.status())
                {
                    result.exit = Ok(Exit::DisplayRevoked);
                }
            };
            let restore = |foreground: &mut sh_foreground::Pipeline<'_>, channel: &mut Control| {
                matches!(heard, Heard::Gone) || foreground.cancel(channel).is_err()
            };
            if foreground.strict_cleanup() {
                drop(feeds);
                let mut failed_start = None;
                let submitted = submit_end_children(children, ran, &failed_start);
                let restore_failed = restore(foreground, channel);
                // A graphical invocation is a single stage. Keep its actual
                // exit outcome until confirmed revocation can be attributed.
                let reaped = submitted && reap_ended_children(
                    children, ran, &mut failed_start, graphical.is_none(), captures,
                );
                if let Some(index) = revoked
                    && children[index].is_none()
                {
                    record_revoked(&mut ran[index]);
                }
                let ending = !reaped || revoke_failed || restore_failed || forced;
                for mut drain in drains {
                    if let Err(error) = drain.finish(!ending) { ran[drain.stage].redirect.get_or_insert(error); }
                }
                return ending;
            }
            // The legacy package intermediary can end and reap its package
            // child. Withdraw graphical custody before asking it to do so.
            retire_pkg_controls(children, ran, pkg_controls, captures, !matches!(heard, Heard::Interrupt), graphical, revoked);
            for child in children.iter_mut().flatten() {
                let _ = child.kill();
            }
            let restore_failed = restore(foreground, channel);
            for (index, (result, slot)) in ran.iter_mut().zip(children.iter_mut()).enumerate() {
                if let Some(mut child) = slot.take() {
                    capture_until_end(captures, index, &child);
                    forced_exit(result, child.wait(), graphical == Some(index), revoked == Some(index));
                }
            }
            // Dropping the copiers closes this shell's pipe ends; what
            // was accepted into shared file buffers is written (on ^C synced
            // too). A terminal flush error remains a redirection failure.
            drop(feeds);
            let ending = revoke_failed || restore_failed || forced;
            for mut drain in drains {
                if let Err(error) = drain.finish(!ending) { ran[drain.stage].redirect.get_or_insert(error); }
            }
            return ending;
        }
    }
}

impl Absd {
    fn refresh_jobs(&mut self) -> io::Result<()> {
        advance_background(&mut self.background)?;
        let used: Vec<_> = self.background.values_mut().filter(|job| !job.pending())
            .flat_map(|job| std::mem::take(&mut job.net_used)).collect();
        self.release_net(&used);
        Ok(())
    }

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
    fn sound_device(&self) -> Option<&'static str> {
        match absd_runtime::audio::supervisor_device() {
            Ok(()) => Some("device ready"),
            Err(-19) => Some("device absent"),
            Err(-5) => Some("device failed"),
            Err(_) => None,
        }
    }

    fn sound_underruns(&self) -> Option<u64> {
        absd_runtime::audio::supervisor_underruns().ok()
    }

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
        if std::mem::take(&mut self.edit_cancelled) { return true; }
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

    fn prompt_text(&mut self, text: &str) {
        if self.edit_prompt && self.control.is_none() {
            self.prompt_text = Some(text.into());
            return;
        }
        if self.prompt_text.as_deref().unwrap_or(crate::shell::PROMPT) == text { return; }
        let Some(channel) = self.control.as_mut() else { return; };
        let frame = control::encode(control::PROMPT_TEXT, text.as_bytes()).expect("bounded PS1");
        match channel.ask(&frame) {
            Ok((0, _)) => self.prompt_text = Some(text.into()),
            _ => { self.ended = true; self.control = None; }
        }
    }

    fn prompt_input(&mut self, mode: u8) {
        if self.ended {
            return;
        }
        self.pause_confirmed = false;
        self.primary_read = mode == 1;
        if let Some(channel) = self.control.as_mut() {
            channel.completion = None;
            // Serialize input mode with the other shell requests. Completion
            // queries use their own bounded exchange while the shell reads.
            let frame =
                control::encode(control::INPUT_MODE, &[mode]).expect("single-byte input mode");
            match channel.ask(&frame) {
                Ok((status @ (0 | control::INPUT_REFUSED | control::INPUT_PAUSED), capability)) => {
                    self.paste_records = capability == "paste-record-v2";
                    self.plain_recovery = capability == "plain-discard-v1";
                    self.plain_refused = self.plain_recovery && status == control::INPUT_REFUSED;
                    self.pause_confirmed = matches!(mode, 0 | 4) && status == control::INPUT_PAUSED;
                },
                Ok(_) => self.ended = true,
                Err(_) => {
                    self.ended = true;
                    if !channel.terminating {
                        self.control = None;
                    }
                }
            }
        }
    }

    fn input_limit_notice(&self) -> &'static str {
        if self.edit_prompt && self.control.is_none() {
            return "absd-sh: invalid or excessive input. Press Enter, then type the displayed code without echo and press Enter";
        }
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

    fn set_interrupt_disposition(&mut self, disposition: InterruptDisposition) {
        if let Some(channel) = self.control.as_mut() {
            channel.interrupt_disposition = disposition;
        }
    }

    fn interrupted(&mut self) -> bool {
        if self.refresh_jobs().is_err() {
            self.ended = true;
            return false;
        }
        let Some(channel) = &mut self.control else { return false; };
        match channel.execution_event(1, Control::resume_ignored_interrupt) {
            Heard::Interrupt => true,
            Heard::End | Heard::Gone => {
                self.ended = true;
                false
            }
            _ => false,
        }
    }

    fn read_interactive(&mut self, input: &mut dyn io::BufRead, text: &mut String) -> io::Result<usize> {
        if self.paste_records { crate::shell::read_interactive_record(input, text) }
        else { crate::shell::read_interactive_plain(input, text) }
    }

    fn read_prompt(
        &mut self,
        input: &mut dyn io::BufRead,
        text: &mut String,
        cwd: &str,
        home: &str,
        search_path: &str,
    ) -> io::Result<usize> {
        let (stdin, _) = absd_runtime::standard_stream_handles();
        let edit = self.edit_prompt && self.control.is_none();
        if edit && (stdin == 0 || self.background.is_empty()) {
            return sh_prompt::read(input, &mut io::stdout(), text, &mut self.edit_cancelled, self.primary_read, self.prompt_text.as_deref());
        }
        let managed_primary = self.primary_read && (self.paste_records || self.plain_recovery);
        if stdin == 0 || (!managed_primary && self.background.is_empty()) {
            return self.read_interactive(input, text);
        }
        let mut input = io::BufReader::with_capacity(1, PromptRead {
            input, control: self.control.as_mut(), stdin, cwd, home, search_path,
            complete: managed_primary, available: 0,
            background: &mut self.background,
        });
        let result = if edit {
            sh_prompt::read(&mut input, &mut io::stdout(), text, &mut self.edit_cancelled, self.primary_read, self.prompt_text.as_deref())
        } else if self.paste_records {
            crate::shell::read_interactive_record(&mut input, text)
        } else {
            crate::shell::read_interactive_plain(&mut input, text)
        };
        if self.termination_requested() {
            self.ended = true;
        }
        result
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
        self.run_pipeline(stages, false, None).0
    }

    fn start_job(
        &mut self,
        stages: Vec<Stage<File, Sink>>,
        label: String,
        pipefail: bool,
    ) -> io::Result<u32> {
        if self.background.len() >= 64 {
            return Err(io::Error::other("too many retained background jobs; use wait"));
        }
        if stages.iter().any(|stage| matches!(stage.stdout, Output::Capture(_)) || matches!(stage.stderr, Output::Capture(_))) {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "background output cannot enter command substitution"));
        }
        let mut id = None;
        let (results, _) = self.run_pipeline(stages, false, Some((label, pipefail, &mut id)));
        if let Some(id) = id { return Ok(id); }
        for result in results {
            result.exit?;
        }
        Err(io::Error::other("background launch did not publish a child"))
    }

    fn jobs(&mut self) -> Vec<(u32, u32, String)> {
        self.background
            .iter_mut()
            .filter_map(|(&pid, job)| {
                let number = job.number;
                job.listing().map(|label| (number, pid, label))
            })
            .collect()
    }

    fn wait_job(&mut self, id: Option<u32>, err: &mut dyn Write) -> io::Result<i32> {
        if let Some(id) = id && !self.background.contains_key(&id) {
            return Err(io::ErrorKind::NotFound.into());
        }
        loop {
            self.refresh_jobs()?;
            if let Some(id) = id {
                if !self.background[&id].pending() {
                    let mut job = self.background.remove(&id).expect("retained job");
                    job.report_faults(id, err);
                    return job.status();
                }
            } else if self.background.values().all(|job| !job.pending()) {
                let mut failure = None;
                for (id, mut job) in std::mem::take(&mut self.background) {
                    job.report_faults(id, err);
                    if let Err(error) = job.status() {
                        failure.get_or_insert(error);
                    }
                }
                return failure.map_or(Ok(0), Err);
            }
            if let Some(control) = self.control.as_mut() {
                match control.execution_event(CONTROL_TICKS, Control::resume_ignored_interrupt) {
                    Heard::Nothing => {}
                    Heard::Interrupt => return Err(io::ErrorKind::Interrupted.into()),
                    _ => { self.ended = true; return Err(io::ErrorKind::Interrupted.into()); }
                }
            } else {
                absd_runtime::sleep_ticks(CONTROL_TICKS);
            }
        }
    }

    fn kill_job(&mut self, id: JobId) -> io::Result<()> {
        let job = match id {
            JobId::Pid(pid) => self.background.get_mut(&pid),
            JobId::Number(number) => self
                .background
                .values_mut()
                .find(|job| job.number == number),
        }
        .ok_or(io::ErrorKind::NotFound)?;
        let strict = kernel_result(absd_runtime::process::account_mode())?;
        job.stop(strict)
    }

    fn report_job_faults(&mut self, err: &mut dyn Write) {
        // A job can finish between the last execution poll and the prompt.
        if let Err(error) = self.refresh_jobs() {
            let _ = writeln!(err, "absd-sh: background observation failed: {error}");
            self.ended = true;
        }
        for (&id, job) in &mut self.background {
            job.report_faults(id, err);
        }
        let _ = err.flush();
    }

    fn end_jobs(&mut self) -> io::Result<()> {
        if self.background.is_empty() {
            return Ok(());
        }
        let strict = kernel_result(absd_runtime::process::account_mode())?;
        let mut failure = None;
        let mut children = Vec::new();
        for job in self.background.values_mut() {
            if let Err(error) = job.reap() {
                failure.get_or_insert(error);
            }
            children.extend(job.children.iter_mut().map(Option::take));
        }
        let mut ran = (0..children.len())
            .map(|_| Ran {
                exit: Ok(Exit::Other),
                redirect: None,
            })
            .collect::<Vec<_>>();
        // Submit accounted intents for every remaining child before waiting
        // for any of them or draining output.
        if let Err(error) = end_background_children(&mut children, &mut ran, strict) {
            failure.get_or_insert(error);
        }
        let mut net_used = Vec::new();
        let mut children = children.into_iter();
        for job in self.background.values_mut() {
            for (slot, child) in job.children.iter_mut().zip(&mut children) {
                *slot = child;
            }
            if job.children.iter().all(Option::is_none) {
                if let Err(error) = job.finish_output() {
                    failure.get_or_insert(error);
                }
                net_used.append(&mut job.net_used);
            }
        }
        self.release_net(&net_used);
        self.background.retain(|_, job| job.pending());
        failure.map_or(Ok(()), Err)
    }

    fn run_traced(&mut self, stages: Vec<Stage<File, Sink>>) -> io::Result<Vec<Traced>> {
        let (ran, observations) = self.run_pipeline(stages, true, None);
        if ran.is_empty() || ran.len() != observations.len() {
            return Err(io::Error::other("authority observation result count mismatch"));
        }
        Ok(ran.into_iter().zip(observations).map(|(ran, observation)| Traced { ran, observation }).collect())
    }

    fn graphical_pointer_source(&self) -> Option<&'static str> {
        absd_runtime::graphics::pointer_source()
    }

    fn graphical_ps2_resyncs(&self) -> Option<u64> {
        absd_runtime::graphics::ps2_resyncs()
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

    fn is_dir(&mut self, path: &str) -> io::Result<bool> {
        std::fs::metadata(path).map(|m| m.is_dir())
    }

    fn is_executable(&mut self, path: &str) -> io::Result<bool> {
        let mut file = File::open(path)?;
        if file.metadata()?.is_dir() {
            return Ok(false);
        }
        // ABSD file metadata has no execute bit. Screen out ordinary data
        // here; the loader and script evaluator still validate the image.
        let mut prefix = [0; 4];
        match file.read_exact(&mut prefix) {
            Ok(()) => Ok(prefix == *b"\x7fELF" || prefix.starts_with(b"#!")),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn pause(&mut self, ticks: u64) {
        absd_runtime::sleep_ticks(ticks);
    }

    fn session_request(&mut self, request: SessionRequest) -> io::Result<(i32, String)> {
        let Some(channel) = self.control.as_mut() else { return Err(io::ErrorKind::Unsupported.into()) };
        #[cfg(feature = "no-ssh")]
        if matches!(request, SessionRequest::Passwd | SessionRequest::Network) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let frame = match request {
            SessionRequest::Machine(words) => control::encode(control::MACHINE, words.as_bytes()),
            SessionRequest::Clock(words) => control::encode(control::CLOCK, words.as_bytes()),
            SessionRequest::Passwd => control::encode(control::PASSWD, &[]),
            SessionRequest::Network => control::encode(control::NETWORK, &[]),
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

    fn termination_requested(&self) -> bool {
        self.control
            .as_ref()
            .is_some_and(|control| control.terminating)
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

impl Absd {
    fn run_pipeline(
        &mut self,
        stages: Vec<Stage<File, Sink>>,
        trace: bool,
        job: Option<(String, bool, &mut Option<u32>)>,
    ) -> (Vec<Ran>, Vec<Observation>) {
        if self.ended {
            let error = io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "session ended before launch",
            );
            return (
                vec![Ran {
                    exit: Err(error),
                    redirect: None,
                }],
                Vec::new(),
            );
        }
        if let Err(error) = self.refresh_jobs() {
            self.ended = true;
            return (vec![Ran { exit: Err(error), redirect: None }], Vec::new());
        }
        let mut stages = stages;
        let mut package = match GraphicalPackage::prepare(&mut stages) {
            Ok(package) => package,
            Err(error) => return (vec![Ran { exit: Err(error), redirect: None }], Vec::new()),
        };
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
        let terminal = if job.is_some() { None } else if let Some(channel) = self.control.as_mut() {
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
        let mut pkg_controls: Vec<Option<PkgControl>> = Vec::with_capacity(stages.len());
        let mut feeds = Vec::new();
        let mut drains = Vec::new();
        let mut previous: Option<Stdio> = None;
        let mut key_endpoints = Vec::with_capacity(stages.len());
        let mut key_routes = Vec::with_capacity(stages.len());
        let mut key_provenance = Vec::with_capacity(stages.len());
        // While a redirection is being copied this shell uses its own
        // channel to the file server, so no child may borrow it then.
        let copying = job.is_some() || stages.iter().any(Stage::copies_files)
            || self.background.values().any(|job| !job.feeds.is_empty() || !job.drains.is_empty());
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
            // `pkg run` in a legacy session (and the fixture's nested case) replaces
            // the policy armed above with its delegated mount list.
            let package_launch = package_launch(&stage.program, &stage.args);
            let delegated_mounts = (!strict && package_launch && stage.authority == Authority::Shell)
                .then(|| absd_runtime::fsd::mounts()
                    .map_err(|code| io::Error::other(format!("pkg launch mount derivation: {code}"))));
            #[cfg(feature = "native-pkg-fixtures")]
            let delegated_mounts = pkg_ro_fixture_mounts(&stage.program, &stage.args).or(delegated_mounts);
            match &delegated_mounts {
                Some(Ok(mounts)) => absd_runtime::fsd::set_next_child(ChildFs::MountsWithSpares(mounts.clone())),
                Some(Err(_)) => absd_runtime::fsd::set_next_child(ChildFs::None),
                None => {}
            }
            if let Some(size) = absd_runtime::terminal::size() {
                if size.columns > 0 { command.env("COLUMNS", size.columns.to_string()); } else { command.env_remove("COLUMNS"); }
                if size.rows > 0 { command.env("LINES", size.rows.to_string()); } else { command.env_remove("LINES"); }
            }
            let feed = match stage.stdin {
                Input::Null => { command.stdin(Stdio::null()); None }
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
            let (mut endpoint, mut arm_error) = if terminal_input || terminal_output {
                match self.key_children.take() {
                    Some(id) => match sh_foreground::Endpoint::arm(id, provenance) {
                        Ok(endpoint) => (Some(endpoint), None),
                        Err(error) => { absd_runtime::foreground::cancel_next_child(); (None, Some(error)) },
                    },
                    None => { self.ended = true; (None, None) },
                }
            } else { (None, None) };
            if stage.graphical && arm_error.is_none() {
                match (endpoint.as_mut(), self.control.as_ref()) {
                    (Some(endpoint), Some(_)) if terminal_input && terminal_output => {
                        match absd_runtime::graphics::Reservation::reserve() {
                            Ok(graphics) => {
                                graphics.grant_next_child();
                                endpoint.graphics = Some(graphics);
                            }
                            Err(code) => {
                                let reason = format!("graphical display grant refused ({code})");
                                arm_error = Some(io::Error::other(package.as_ref().map_or_else(
                                    || reason.clone(), |package| format!("{}: {reason}", package.name))));
                            }
                        }
                    }
                    _ => {
                        let reason = package.as_ref().map_or_else(
                            || "graphical: needs a managed local terminal".to_owned(),
                            |package| format!("{}: graphical foreground requires a managed local terminal", package.name));
                        arm_error = Some(io::Error::other(reason));
                    }
                }
            }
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
            let pkg_control = if !strict && self.control.is_some() && package_launch {
                absd_runtime::session::give_next_child()
                    .map(|(events, requests)| Some(PkgControl { events, requests }))
                    .map_err(|code| io::Error::other(format!("pkg session channel: {code}")))
            } else {
                Ok(None)
            };
            let spawned = if let Some(error) = stage.lookup_error { Err(error) }
                else if self.ended { Err(io::Error::other("foreground identities exhausted; session ended")) }
                else if let Some(error) = arm_error { Err(error) }
                else if let Some(Err(error)) = &delegated_mounts { Err(io::Error::new(error.kind(), error.to_string())) }
                else if let Err(error) = &net { Err(io::Error::new(error.kind(), error.to_string())) }
                else if let Err(error) = &pkg_control { Err(io::Error::new(error.kind(), error.to_string())) }
                else {
                    if package.is_some() {
                        // The foreground package takes the ordinary display lease and
                        // explicitly narrowed FSD view. Preserve #269's child ceiling.
                        let previous = absd_runtime::process::deny_spawn_to_children(true);
                        absd_runtime::process::omit_diagnostics_next_child();
                        let started = command.spawn();
                        absd_runtime::process::cancel_omit_diagnostics_next_child();
                        absd_runtime::process::deny_spawn_to_children(previous);
                        started
                    } else {
                        if package_launch || delegated_mounts.is_some() {
                            absd_runtime::process::retain_spawn_next_child();
                        }
                        command.spawn()
                    }
                };
            if let Some(package) = package.as_mut() {
                package.observe_spawn(spawned.as_ref().ok());
            }
            let mut startup_error = None;
            if strict {
                if let (Ok(_), Some(endpoint)) = (&spawned, endpoint.as_mut()) {
                    match endpoint.flush() {
                        Ok(_) => {},
                        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {},
                        Err(error) => { self.ended = true; startup_error = Some(error); },
                    }
                }
            }
            absd_runtime::session::cancel_next_child();
            absd_runtime::netchan::cancel_next_child();
            absd_runtime::fsd::cancel_next_child();
            if let (Ok(_), Ok(Some(at))) = (&spawned, &net) {
                self.net_free[*at] = false;
                net_used.push(*at);
            }
            absd_runtime::foreground::cancel_next_child();
            absd_runtime::graphics::cancel_next_grant();
            absd_runtime::process::merge_output_for_children(false);
            match spawned {
                Ok(mut child) => {
                    key_endpoints.push(endpoint);
                    pkg_controls.push(pkg_control.ok().flatten());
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
                    ran.push(Ran { exit: startup_error.map_or(Ok(Exit::Other), Err), redirect: None });
                    children.push(Some(child));
                }
                // A refused spawn consumed nothing: dropping `command` here
                // closes the previous command's read end, so that command
                // gets a broken pipe rather than blocking forever.
                Err(error) => {
                    drop(endpoint);
                    drop(pkg_control);
                    key_endpoints.push(None);
                    pkg_controls.push(None);
                    ran.push(Ran { exit: Err(error), redirect: None });
                    children.push(None);
                    if strict || job.is_some() { construction_failed = true; break; }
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
        if let Some((label, pipefail, id)) = job
            && !self.ended
        {
            if construction_failed {
                // The accounted case was settled above. Legacy construction
                // can fail after an earlier stage has already started.
                drop(feeds);
                drop(drains);
                match end_background_children(&mut children, &mut ran, false) {
                    Ok(()) => self.release_net(&net_used),
                    Err(error) => {
                        self.ended = true;
                        if let Some(result) = ran.last_mut() {
                            append_cleanup_error(result, "background cleanup", error);
                        }
                    }
                }
                return (ran, Vec::new());
            }
            if let Some(child) = children.iter().rev().find_map(Option::as_ref) {
                let pid = child.id();
                let number = (1..)
                    .find(|number| self.background.values().all(|job| job.number != *number))
                    .expect("the retained job table is bounded");
                self.background.insert(
                    pid,
                    Background {
                        number,
                        label,
                        pipefail,
                        completion_reported: false,
                        killed: false,
                        reported_faults: Vec::new(),
                        children,
                        feeds,
                        drains,
                        ran,
                        net_used,
                    },
                );
                *id = Some(pid);
                return (Vec::new(), Vec::new());
            }
            return (ran, Vec::new());
        }
        for (index, child) in children.iter().enumerate() {
            if child.is_none() {
                if let Some(channel) = self.control.as_mut() { let _ = foreground.child_ended(index, channel); }
            }
        }
        if self.ended {
            retire_pkg_controls(&mut children, &mut ran, &mut pkg_controls, &mut captures, true, None, None);
            for (index, (result, slot)) in ran.iter_mut().zip(children.iter_mut()).enumerate() {
                if let Some(mut child) = slot.take() {
                    let _ = child.kill();
                    capture_until_end(&mut captures, index, &child);
                    let _ = child.wait();
                    result.exit = Ok(Exit::Interrupted);
                }
            }
            return (ran, finish_observations(captures));
        }
        if self.control.is_some() || self.background.values().any(Background::pending) {
            self.ended |= supervise(&mut self.control, &mut children, (feeds, drains), &mut ran, &mut foreground, &mut pkg_controls, &mut captures, &mut self.background);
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
}
