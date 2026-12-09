//! Linux stand-in for `absd_user`, so the unchanged MWM sources build and
//! run as ordinary Linux processes (absd-coord#283).
//!
//! `user/src/mwm_client_host.rs` replaces the same call surface with a
//! scripted world for unit tests. This one backs it with real processes: each
//! ABSD process is a forked Linux process, and the objects they share (pipes,
//! child outcomes, handle tables) live in one shared mapping that plays the
//! kernel's part. Linux pipes are not used: a native pipe holds 1,024 bytes
//! and reports its reader and writer counts, and a Linux pipe does neither.
//!
//! Nothing here is ABSD enforcement. Every process has the same UID and maps
//! the whole table; a handle is refused because this code checks it, not
//! because the process could not reach the object. See `README.md`.
#![allow(clippy::missing_safety_doc)]

extern crate absd_abi;
extern crate absd_fbcon;
// The session loop the tests include names this crate as its users do.
#[cfg(test)]
extern crate self as absd_user;

#[path = "../../user/src/mwm_canvas.rs"]
pub mod mwm_canvas;
#[path = "../../user/src/mwm_decorations.rs"]
pub mod mwm_decorations;
#[path = "../../user/src/mwm_display.rs"]
pub mod mwm_display;
#[path = "../../user/src/mwm_frame_record.rs"]
pub mod mwm_frame_record;
#[path = "../../user/src/mwm_input.rs"]
pub mod mwm_input;
#[path = "../../user/src/mwm_jobs.rs"]
pub mod mwm_jobs;
#[path = "../../user/src/mwm_operator.rs"]
pub mod mwm_operator;
#[path = "../../user/src/mwm_pipe.rs"]
pub mod mwm_pipe;
#[path = "../../user/src/mwm_protocol.rs"]
pub mod mwm_protocol;
#[path = "../../user/src/mwm_session_policy.rs"]
pub mod mwm_session_policy;
#[path = "../../user/src/mwm_successor.rs"]
pub mod mwm_successor;
#[path = "../../user/src/mwm_terminal.rs"]
pub mod mwm_terminal;

pub mod display;
pub mod host;
#[cfg(test)]
mod tests;

pub use absd_abi::program;
use absd_abi::syscall::{
    ERROR_AGAIN, ERROR_BAD_HANDLE, ERROR_FAULT, ERROR_INVALID, ERROR_IO, ERROR_NO_CARRIER,
    ERROR_NO_CHILD, ERROR_NO_MEMORY, ERROR_NOT_ADMITTED, ERROR_NOT_EXECUTABLE, ERROR_NOT_FOUND, ERROR_NOT_IMPLEMENTED,
    ERROR_PID_EXHAUSTED, ERROR_PIPE, ERROR_RIGHTS, ERROR_STALE, ERROR_TIMEOUT,
    ERROR_TOO_MANY_HANDLES, SPAWN_CONSOLE, SPAWN_HANDLE_COPY_CONSOLE, SPAWN_PROGRAM_MASK,
};
pub use absd_abi::syscall::{
    Outcome, PipeInfo, RIGHT_KILL, RIGHT_READ, RIGHT_WAIT, RIGHT_WRITE, SPAWN_NO_SPAWN,
    SpawnHandleCopy, WAIT_READABLE_MAX, WAIT_READABLE_POLL,
};

use host::{K_CHILD, K_KEYBOARD, K_PIPE, K_SERIAL, Slot};

pub const MAX_WRITE: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Rights,
    NotFound,
    Io,
    BadHandle,
    NoChild,
    Again,
    NoMemory,
    Fault,
    Invalid,
    TooManyHandles,
    NotImplemented,
    /// The caller lacks an authority the call needs (frame admission).
    NotAdmitted,
    PidExhausted,
    Stale,
    BrokenPipe,
    Timeout,
    NoCarrier,
    NotExecutable,
    Unknown(i64),
}

impl Error {
    pub const fn code(self) -> i64 {
        match self {
            Self::Rights => ERROR_RIGHTS,
            Self::NotFound => ERROR_NOT_FOUND,
            Self::Io => ERROR_IO,
            Self::BadHandle => ERROR_BAD_HANDLE,
            Self::NoChild => ERROR_NO_CHILD,
            Self::Again => ERROR_AGAIN,
            Self::NoMemory => ERROR_NO_MEMORY,
            Self::Fault => ERROR_FAULT,
            Self::Invalid => ERROR_INVALID,
            Self::TooManyHandles => ERROR_TOO_MANY_HANDLES,
            Self::NotImplemented => ERROR_NOT_IMPLEMENTED,
            Self::NotAdmitted => ERROR_NOT_ADMITTED,
            Self::PidExhausted => ERROR_PID_EXHAUSTED,
            Self::Stale => ERROR_STALE,
            Self::BrokenPipe => ERROR_PIPE,
            Self::Timeout => ERROR_TIMEOUT,
            Self::NoCarrier => ERROR_NO_CARRIER,
            Self::NotExecutable => ERROR_NOT_EXECUTABLE,
            Self::Unknown(code) => code,
        }
    }

    pub const fn from_code(code: i64) -> Self {
        match code {
            ERROR_RIGHTS => Self::Rights,
            ERROR_NOT_FOUND => Self::NotFound,
            ERROR_IO => Self::Io,
            ERROR_BAD_HANDLE => Self::BadHandle,
            ERROR_NO_CHILD => Self::NoChild,
            ERROR_AGAIN => Self::Again,
            ERROR_NO_MEMORY => Self::NoMemory,
            ERROR_FAULT => Self::Fault,
            ERROR_INVALID => Self::Invalid,
            ERROR_TOO_MANY_HANDLES => Self::TooManyHandles,
            ERROR_NOT_IMPLEMENTED => Self::NotImplemented,
            ERROR_NOT_ADMITTED => Self::NotAdmitted,
            ERROR_PID_EXHAUSTED => Self::PidExhausted,
            ERROR_STALE => Self::Stale,
            ERROR_PIPE => Self::BrokenPipe,
            ERROR_TIMEOUT => Self::Timeout,
            ERROR_NO_CARRIER => Self::NoCarrier,
            ERROR_NOT_EXECUTABLE => Self::NotExecutable,
            other => Self::Unknown(other),
        }
    }
}

/// What a single-start catalog program receives.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Start {
    pub console: Console,
    pub handle: u64,
    pub arg: u64,
    pub nic: u64,
    pub machine: u64,
    pub maintenance: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MultiStart<'a> {
    pub console: Console,
    pub handles: &'a [u64],
}

/// Exposes a program's private `main` as `host_main` for the host catalog.
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        pub fn host_main(start: $crate::Start) -> i32 {
            $main(start)
        }
    };
}

#[macro_export]
macro_rules! multi_entry {
    ($main:path) => {
        pub fn host_main(start: $crate::MultiStart<'_>) -> i32 {
            $main(start)
        }
    };
}

pub struct LineBuffer {
    bytes: [u8; MAX_WRITE],
    length: usize,
}

impl LineBuffer {
    pub const fn new() -> Self {
        Self {
            bytes: [0; MAX_WRITE],
            length: 0,
        }
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

impl Default for LineBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Write for LineBuffer {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        let take = text.len().min(MAX_WRITE - self.length);
        self.bytes[self.length..self.length + take].copy_from_slice(&text.as_bytes()[..take]);
        self.length += take;
        Ok(())
    }
}

pub fn time() -> u64 {
    host::ticks()
}

pub fn getpid() -> u64 {
    let _guard = host::lock();
    host::me().pid
}

pub fn yield_now() {
    host::turn();
    host::nap();
}

pub fn sleep(ticks: u64) {
    let end = time().saturating_add(ticks);
    loop {
        host::turn();
        if time() >= end {
            return;
        }
        host::nap();
    }
}

pub fn exit(status: i32) -> ! {
    host::exit(status)
}

/// `fault.rs` sets RFLAGS.AC so the ABSD exception entry is tested with it
/// set. A Linux process has no such entry to test, so this does nothing.
#[cfg(target_arch = "x86_64")]
pub fn set_alignment_check(_set: bool) {}

/// Runs `attempt` until it answers. Zero ticks never expires;
/// `WAIT_READABLE_POLL` tries once.
fn block<T>(ticks: u64, mut attempt: impl FnMut() -> Option<Result<T, Error>>) -> Result<T, Error> {
    let end = (ticks != 0 && ticks != WAIT_READABLE_POLL).then(|| time().saturating_add(ticks));
    loop {
        host::turn();
        if let Some(result) = attempt() {
            return result;
        }
        if ticks == WAIT_READABLE_POLL || end.is_some_and(|end| time() >= end) {
            return Err(Error::Timeout);
        }
        host::nap();
    }
}

fn pipe_of(handle: u64, right: u64) -> Result<usize, Error> {
    let entry = host::entry(handle)?;
    if entry.kind != K_PIPE {
        return Err(Error::BadHandle);
    }
    if entry.rights & right == 0 {
        return Err(Error::Rights);
    }
    Ok(entry.object as usize)
}

fn pipe_read(handle: u64, buffer: &mut [u8], ticks: u64) -> Result<usize, Error> {
    let limit = buffer.len().min(MAX_WRITE);
    block(ticks, || {
        let _guard = host::lock();
        let pipe = match pipe_of(handle, RIGHT_READ) {
            Ok(index) => &mut host::shared().pipes[index],
            Err(error) => return Some(Err(error)),
        };
        let available = pipe.len();
        if available == 0 {
            return (pipe.writers == 0 || limit == 0).then_some(Ok(0));
        }
        let count = limit.min(available);
        for byte in &mut buffer[..count] {
            *byte = pipe.ring[pipe.read as usize % host::PIPE_CAPACITY];
            pipe.read = pipe.read.wrapping_add(1);
        }
        Some(Ok(count))
    })
}

fn pipe_write(handle: u64, bytes: &[u8], ticks: u64) -> Result<usize, Error> {
    let limit = bytes.len().min(MAX_WRITE);
    block(ticks, || {
        let _guard = host::lock();
        let pipe = match pipe_of(handle, RIGHT_WRITE) {
            Ok(index) => &mut host::shared().pipes[index],
            Err(error) => return Some(Err(error)),
        };
        if pipe.readers == 0 {
            return Some(Err(Error::BrokenPipe));
        }
        let space = host::PIPE_CAPACITY - pipe.len();
        if space == 0 && limit != 0 {
            return None;
        }
        let count = limit.min(space);
        for (offset, byte) in bytes[..count].iter().enumerate() {
            pipe.ring[(pipe.written as usize + offset) % host::PIPE_CAPACITY] = *byte;
        }
        // One store commits the write.
        pipe.written = pipe.written.wrapping_add(count as u32);
        Some(Ok(count))
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Pipe(u64);

impl Pipe {
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }
    pub const fn raw(self) -> u64 {
        self.0
    }
    pub fn create() -> Result<Self, Error> {
        let _guard = host::lock();
        let shared = host::shared();
        let index = shared
            .pipes
            .iter()
            .position(|pipe| pipe.used == 0)
            .ok_or(Error::NoMemory)?;
        let handle = host::insert(
            host::me(),
            Slot {
                kind: K_PIPE,
                rights: RIGHT_READ | RIGHT_WRITE,
                object: index as u64,
            },
        )?;
        let pipe = &mut shared.pipes[index];
        pipe.used = 1;
        pipe.read = 0;
        pipe.written = 0;
        pipe.readers = 1;
        pipe.writers = 1;
        Ok(Self(handle))
    }
    /// Blocks while the pipe is empty; zero means no writer is left.
    pub fn read_once(self, buffer: &mut [u8]) -> Result<usize, Error> {
        pipe_read(self.0, buffer, 0)
    }
    /// Blocks while the pipe is full, then takes what fits.
    pub fn write_once(self, bytes: &[u8]) -> Result<usize, Error> {
        pipe_write(self.0, bytes, 0)
    }
    pub fn read_timeout(self, buffer: &mut [u8], ticks: u64) -> Result<usize, Error> {
        pipe_read(self.0, buffer, ticks)
    }
    pub fn write_timeout(self, bytes: &[u8], ticks: u64) -> Result<usize, Error> {
        pipe_write(self.0, bytes, ticks)
    }
    pub fn info(self) -> Result<PipeInfo, Error> {
        host::turn();
        let _guard = host::lock();
        let entry = host::entry(self.0)?;
        if entry.kind != K_PIPE {
            return Err(Error::BadHandle);
        }
        let pipe = &host::shared().pipes[entry.object as usize];
        Ok(PipeInfo {
            available: pipe.len() as u64,
            space: (host::PIPE_CAPACITY - pipe.len()) as u64,
            readers: u64::from(pipe.readers),
            writers: u64::from(pipe.writers),
        })
    }
    pub fn write_all(self, mut bytes: &[u8]) -> Result<(), Error> {
        while !bytes.is_empty() {
            let written = self.write_once(bytes)?;
            bytes = &bytes[written..];
        }
        Ok(())
    }
}

/// A process's console: the session's serial line, or a pipe when a parent
/// captured the child's output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Console(u64);

impl Console {
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }
    pub const fn raw(self) -> u64 {
        self.0
    }
    fn entry(self) -> Result<Slot, Error> {
        let _guard = host::lock();
        host::entry(self.0)
    }
    pub fn write_once(self, bytes: &[u8]) -> Result<usize, Error> {
        let entry = self.entry()?;
        match entry.kind {
            K_PIPE => pipe_write(self.0, bytes, 0),
            K_SERIAL if entry.rights & RIGHT_WRITE == 0 => Err(Error::Rights),
            K_SERIAL => {
                let chunk = &bytes[..bytes.len().min(MAX_WRITE)];
                host::serial_write(entry.object, chunk).map(|()| chunk.len())
            }
            _ => Err(Error::BadHandle),
        }
    }
    pub fn write_all(self, mut bytes: &[u8]) -> Result<(), Error> {
        while !bytes.is_empty() {
            let written = self.write_once(bytes)?;
            if written == 0 {
                return Err(Error::Invalid);
            }
            bytes = &bytes[written..];
        }
        Ok(())
    }
    pub fn write_str(self, text: &str) -> Result<(), Error> {
        self.write_all(text.as_bytes())
    }
    pub fn line(self, arguments: core::fmt::Arguments<'_>) -> Result<(), Error> {
        let mut buffer = LineBuffer::new();
        let _ = core::fmt::Write::write_fmt(&mut buffer, arguments);
        self.write_all(buffer.as_bytes())
    }
    pub fn read_once(self, buffer: &mut [u8]) -> Result<usize, Error> {
        self.read_timeout(buffer, 0)
    }
    /// Serial input is not modelled: a readable serial console never has
    /// bytes, so a timed read expires and an untimed one does not return.
    pub fn read_timeout(self, buffer: &mut [u8], ticks: u64) -> Result<usize, Error> {
        let entry = self.entry()?;
        match entry.kind {
            K_PIPE => pipe_read(self.0, buffer, ticks),
            K_SERIAL if entry.rights & RIGHT_READ == 0 => Err(Error::Rights),
            K_SERIAL => block(ticks, || None),
            _ => Err(Error::BadHandle),
        }
    }
}

impl core::fmt::Write for Console {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        Console::write_str(*self, text).map_err(|_| core::fmt::Error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Child(u64);

impl Child {
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }
    pub const fn raw(self) -> u64 {
        self.0
    }
}

pub fn close(handle: u64) -> Result<(), Error> {
    host::turn();
    let _guard = host::lock();
    let entry = host::entry(handle)?;
    host::me().handles[handle as usize - 1] = Slot::EMPTY;
    host::release(host::shared(), entry, true);
    Ok(())
}

pub fn duplicate(handle: u64, rights: u64) -> Result<u64, Error> {
    let _guard = host::lock();
    let entry = host::entry(handle)?;
    if rights == 0 || rights & !entry.rights != 0 {
        return Err(Error::Rights);
    }
    if entry.kind == K_CHILD || entry.kind == K_KEYBOARD {
        return Err(Error::Invalid);
    }
    let copy = Slot { rights, ..entry };
    let new = host::insert(host::me(), copy)?;
    host::retain(host::shared(), copy, true);
    Ok(new)
}

/// Level readiness for pipe and keyboard read handles, including end of
/// stream. A serial console is accepted and is never ready.
pub fn wait_readable(handles: &[u64], ticks: u64) -> Result<u64, Error> {
    if handles.len() > WAIT_READABLE_MAX {
        return Err(Error::Invalid);
    }
    block(ticks, || {
        let _guard = host::lock();
        let mut ready = 0;
        for handle in handles {
            let entry = match host::entry(*handle) {
                Ok(entry) => entry,
                Err(error) => return Some(Err(error)),
            };
            if entry.rights & RIGHT_READ == 0 {
                return Some(Err(Error::Rights));
            }
            ready += match entry.kind {
                K_PIPE => {
                    let pipe = &host::shared().pipes[entry.object as usize];
                    u64::from(pipe.len() != 0 || pipe.writers == 0)
                }
                K_KEYBOARD => u64::from(host::keyboard_ready()),
                K_SERIAL => 0,
                _ => return Some(Err(Error::Invalid)),
            };
        }
        (ready != 0).then_some(Ok(ready))
    })
}

pub fn spawn_captured(program: u64, console: u64, arg: u64) -> Result<Child, Error> {
    host::spawn(
        program | SPAWN_CONSOLE,
        &[(console, RIGHT_WRITE, true)],
        arg,
    )
    .map(Child)
}

pub fn spawn_many_copy(program: u64, copies: &[SpawnHandleCopy]) -> Result<Child, Error> {
    let mut list = Vec::with_capacity(copies.len());
    for copy in copies {
        if copy.flags & !SPAWN_HANDLE_COPY_CONSOLE != 0 {
            return Err(Error::Invalid);
        }
        list.push((
            copy.source,
            copy.rights,
            copy.flags & SPAWN_HANDLE_COPY_CONSOLE != 0,
        ));
    }
    host::spawn(program & !SPAWN_CONSOLE, &list, 0).map(Child)
}

pub fn kill(child: Child) -> Result<(), Error> {
    host::turn();
    host::kill(child.0)
}

/// Waits for one child, or for any when `target` is `None`. The handle is
/// consumed with the outcome.
pub fn wait_timeout(target: Option<Child>, ticks: u64) -> Result<Outcome, Error> {
    block(ticks, || host::collect(target.map(Child::raw)).transpose())
}

/// The private display calls; every other number is not implemented.
pub unsafe fn syscall3(number: u64, a: u64, b: u64, c: u64) -> i64 {
    host::turn();
    match host::display_call(number, a, b, c) {
        Ok(value) => value,
        Err(error) => error,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyboardReader(u64);

impl KeyboardReader {
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }
    pub const fn raw(self) -> u64 {
        self.0
    }
    /// One to four whole records; an empty live queue is `Again`.
    pub fn read_records(self, records: &mut [[u8; 64]]) -> Result<usize, Error> {
        if records.is_empty() || records.len() > 4 {
            return Err(Error::Invalid);
        }
        host::turn();
        let _guard = host::lock();
        if host::entry(self.0)?.kind != K_KEYBOARD {
            return Err(Error::BadHandle);
        }
        host::keyboard_read(records)
    }
}

/// The compositor's keyboard enrollment. The host device is present from the
/// start, so the claim never stays pending; USB enumeration is not modelled.
pub struct KeyboardSession {
    reader: Option<KeyboardReader>,
    retired: bool,
}

impl KeyboardSession {
    pub fn start() -> Result<Self, Error> {
        let _guard = host::lock();
        host::keyboard_claim().map(|handle| Self {
            reader: Some(KeyboardReader(handle)),
            retired: false,
        })
    }
    pub fn reader(&self) -> Option<KeyboardReader> {
        self.reader
    }
    pub fn claim_pending(&self) -> bool {
        !self.retired && self.reader.is_none()
    }
    pub fn try_initial_claim(&mut self) -> Result<(), Error> {
        if self.retired {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    pub fn retire(&mut self) {
        if self.retired {
            return;
        }
        self.retired = true;
        if let Some(reader) = self.reader.take() {
            let _ = close(reader.raw());
        }
    }
}

impl Drop for KeyboardSession {
    fn drop(&mut self) {
        self.retire();
    }
}

pub(crate) fn program_of(program: u64) -> (u64, u64) {
    (program & SPAWN_PROGRAM_MASK, program & !SPAWN_PROGRAM_MASK)
}
