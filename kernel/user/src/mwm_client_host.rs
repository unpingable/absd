//! Host-only stand-in for `absd_user`, used solely to compile the unchanged
//! `bin/mwm_session_client.rs` source in a host test. The MWM modules are the
//! real ones; only the syscall surface is replaced by a scripted world.
#![allow(dead_code)]

extern crate absd_abi;
extern crate absd_fbcon;

#[path = "mwm_canvas.rs"]
pub mod mwm_canvas;
#[path = "mwm_frame_record.rs"]
pub mod mwm_frame_record;
#[path = "mwm_input.rs"]
pub mod mwm_input;
#[path = "mwm_jobs.rs"]
pub mod mwm_jobs;
#[path = "mwm_operator.rs"]
pub mod mwm_operator;
#[path = "mwm_pipe.rs"]
pub mod mwm_pipe;
#[path = "mwm_session_policy.rs"]
pub mod mwm_session_policy;
#[path = "mwm_successor.rs"]
pub mod mwm_successor;
#[path = "mwm_terminal.rs"]
pub mod mwm_terminal;

pub use absd_abi::syscall::{Outcome, PipeInfo, RIGHT_READ, RIGHT_WRITE, SPAWN_NO_SPAWN};

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    TooManyHandles,
    BrokenPipe,
    Timeout,
    BadHandle,
    NotFound,
}

impl Error {
    pub const fn code(self) -> i64 {
        match self {
            Self::Invalid => -1,
            Self::TooManyHandles => -2,
            Self::BrokenPipe => -3,
            Self::Timeout => -4,
            Self::BadHandle => -5,
            Self::NotFound => -2,
        }
    }
}

pub struct FakePipe {
    pub bytes: VecDeque<u8>,
    pub capacity: usize,
    pub readers: u64,
    pub writers: u64,
}

impl FakePipe {
    pub fn new(capacity: usize) -> Self {
        Self {
            bytes: VecDeque::new(),
            capacity,
            readers: 1,
            writers: 1,
        }
    }
}

pub type Hook = Box<dyn FnMut(&mut World)>;

pub struct World {
    pub clock: u64,
    pub pending_job: Option<Child>,
    /// Every spawn fails with this error: a catalog slot with no image.
    pub spawn_error: Error,
    next_handle: u64,
    pub pipes: BTreeMap<u64, FakePipe>,
    pub console: Vec<u8>,
    hook: Option<Hook>,
}

impl World {
    /// A fresh pipe handle; duplicates are modelled as independent handles.
    fn open(&mut self) -> u64 {
        let handle = self.next_handle;
        self.next_handle += 1;
        self.pipes.insert(handle, FakePipe::new(4096));
        handle
    }
}

thread_local! {
    static WORLD: RefCell<Option<World>> = const { RefCell::new(None) };
}

/// Install a world; `hook` runs at every yield and readiness wait.
pub fn install(clock: u64, pipes: BTreeMap<u64, FakePipe>, hook: Hook) {
    WORLD.with(|w| {
        *w.borrow_mut() = Some(World {
            clock,
            pending_job: None,
            spawn_error: Error::NotFound,
            next_handle: 100,
            pipes,
            console: Vec::new(),
            hook: Some(hook),
        })
    });
}

pub fn take() -> World {
    WORLD.with(|w| w.borrow_mut().take().expect("world"))
}

fn with<T>(f: impl FnOnce(&mut World) -> T) -> T {
    WORLD.with(|w| f(w.borrow_mut().as_mut().expect("world")))
}

fn run_hook() {
    let mut hook = with(|w| w.hook.take()).expect("hook");
    with(|w| hook(w));
    with(|w| w.hook = Some(hook));
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Console(u64);

impl Console {
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }
    pub const fn raw(self) -> u64 {
        self.0
    }
    pub fn write_all(self, bytes: &[u8]) -> Result<(), Error> {
        with(|w| w.console.extend_from_slice(bytes));
        Ok(())
    }
    pub fn write_str(self, text: &str) -> Result<(), Error> {
        self.write_all(text.as_bytes())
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MultiStart<'a> {
    pub console: Console,
    pub handles: &'a [u64],
}

pub struct LineBuffer {
    bytes: Vec<u8>,
}

impl LineBuffer {
    pub fn new() -> Self {
        Self { bytes: Vec::new() }
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl core::fmt::Write for LineBuffer {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        let take = text.len().min(256 - self.bytes.len());
        self.bytes.extend_from_slice(&text.as_bytes()[..take]);
        Ok(())
    }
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
        Ok(Self(with(World::open)))
    }
    pub fn info(self) -> Result<PipeInfo, Error> {
        with(|w| {
            let pipe = w.pipes.get(&self.0).ok_or(Error::BadHandle)?;
            Ok(PipeInfo {
                available: pipe.bytes.len() as u64,
                space: (pipe.capacity - pipe.bytes.len()) as u64,
                readers: pipe.readers,
                writers: pipe.writers,
            })
        })
    }
    pub fn read_once(self, buffer: &mut [u8]) -> Result<usize, Error> {
        with(|w| {
            let pipe = w.pipes.get_mut(&self.0).ok_or(Error::BadHandle)?;
            let count = buffer.len().min(pipe.bytes.len());
            for byte in &mut buffer[..count] {
                *byte = pipe.bytes.pop_front().unwrap();
            }
            Ok(count)
        })
    }
    pub fn read_timeout(self, buffer: &mut [u8], _ticks: u64) -> Result<usize, Error> {
        self.read_once(buffer)
    }
    pub fn write_once(self, bytes: &[u8]) -> Result<usize, Error> {
        with(|w| {
            let pipe = w.pipes.get_mut(&self.0).ok_or(Error::BadHandle)?;
            if pipe.readers == 0 {
                return Err(Error::BrokenPipe);
            }
            let count = bytes.len().min(pipe.capacity - pipe.bytes.len());
            pipe.bytes.extend(&bytes[..count]);
            Ok(count)
        })
    }
}

pub fn time() -> u64 {
    with(|w| w.clock)
}

pub fn yield_now() {
    run_hook();
}

pub fn sleep(ticks: u64) {
    run_hook();
    with(|w| w.clock += ticks);
}

pub fn wait_readable(handles: &[u64], ticks: u64) -> Result<u64, Error> {
    run_hook();
    with(|w| {
        if handles
            .iter()
            .any(|h| w.pipes.get(h).is_some_and(|p| !p.bytes.is_empty()))
        {
            return Ok(1);
        }
        assert_ne!(ticks, 0, "indefinite wait in scripted world");
        w.clock += ticks;
        Err(Error::Timeout)
    })
}

pub fn close(handle: u64) -> Result<(), Error> {
    with(|w| w.pipes.remove(&handle));
    Ok(())
}

pub fn duplicate(handle: u64, _rights: u64) -> Result<u64, Error> {
    with(|w| {
        if !w.pipes.contains_key(&handle) {
            return Err(Error::BadHandle);
        }
        Ok(w.open())
    })
}

pub fn kill(child: Child) -> Result<(), Error> {
    with(|w| assert_eq!(w.pending_job, Some(child)));
    Ok(())
}

pub fn spawn_captured(_program: u64, _console: u64, _arg: u64) -> Result<Child, Error> {
    with(|w| Err(w.spawn_error))
}

pub fn wait_timeout(target: Option<Child>, ticks: u64) -> Result<Outcome, Error> {
    with(|w| {
        assert!(w.pending_job.is_some());
        assert_eq!(w.pending_job, target);
        w.clock += ticks;
        Err(Error::Timeout)
    })
}

/// Exposes the client's private `main` as `host_main` for the host test.
#[macro_export]
macro_rules! multi_entry {
    ($main:path) => {
        pub fn host_main(start: $crate::MultiStart<'_>) -> i32 {
            $main(start)
        }
    };
}
