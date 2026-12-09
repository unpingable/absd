//! The part of the kernel the Linux session has to imitate: a shared table of
//! pipes and processes, fork-based spawn, a keyboard device, and a control
//! socket that speaks enough of the QEMU monitor for the native session
//! runner to drive it.
use crate::display::Display;
use crate::{Console, Error, MultiStart, Start, program_of};
use absd_abi::keyboard::{Baseline, Event, Identity, Record};
use absd_abi::syscall::{
    ERROR_BAD_HANDLE, ERROR_FAULT, ERROR_INVALID, ERROR_NOT_IMPLEMENTED, ERROR_RIGHTS, Outcome,
    RIGHT_KILL, RIGHT_READ, RIGHT_WAIT, RIGHT_WRITE, SPAWN_NO_SPAWN,
};
use std::cell::UnsafeCell;
use std::collections::VecDeque;
use std::ffi::{c_int, c_ulong, c_void};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicI32, AtomicPtr, Ordering};
use std::time::Instant;

pub const PIPE_CAPACITY: usize = 1024;
const PIPES: usize = 64;
const PROCS: usize = 32;
const HANDLES: usize = 32;

pub const K_NONE: u32 = 0;
pub const K_PIPE: u32 = 1;
pub const K_SERIAL: u32 = 2;
pub const K_CHILD: u32 = 3;
pub const K_DISPLAY: u32 = 4;
pub const K_KEYBOARD: u32 = 5;

const FREE: u32 = 0;
const LIVE: u32 = 1;
const DEAD: u32 = 2;
const NOBODY: u32 = u32::MAX;

mod sys {
    use std::ffi::{c_int, c_void};
    pub const SIGILL: c_int = 4;
    pub const SIGBUS: c_int = 7;
    pub const SIGFPE: c_int = 8;
    pub const SIGKILL: c_int = 9;
    pub const SIGSEGV: c_int = 11;
    pub const WNOHANG: c_int = 1;
    pub const PR_SET_PDEATHSIG: c_int = 1;
    pub const SA_SIGINFO: c_int = 4;
    pub const SA_RESETHAND: c_int = 0x8000_0000u32 as c_int;

    #[repr(C)]
    pub struct SigAction {
        pub handler: usize,
        pub mask: [u64; 16],
        pub flags: c_int,
        pub restorer: usize,
    }

    unsafe extern "C" {
        pub fn mmap(
            address: *mut c_void,
            length: usize,
            protection: c_int,
            flags: c_int,
            fd: c_int,
            offset: i64,
        ) -> *mut c_void;
        pub fn fork() -> c_int;
        pub fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
        pub fn kill(pid: c_int, signal: c_int) -> c_int;
        pub fn _exit(status: c_int) -> !;
        pub fn prctl(option: c_int, ...) -> c_int;
        pub fn getpid() -> c_int;
        pub fn getppid() -> c_int;
        pub fn usleep(microseconds: u32) -> c_int;
        pub fn write(fd: c_int, bytes: *const c_void, count: usize) -> isize;
        pub fn sigaction(signal: c_int, action: *const SigAction, old: *mut SigAction) -> c_int;
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Slot {
    pub kind: u32,
    pub rights: u64,
    pub object: u64,
}

impl Slot {
    pub const EMPTY: Self = Self {
        kind: K_NONE,
        rights: 0,
        object: 0,
    };
}

#[repr(C)]
pub struct PipeObject {
    pub used: u32,
    /// Bytes ever read and ever written, wrapping; the difference is what is
    /// queued. Each side commits with one store.
    pub read: u32,
    pub written: u32,
    pub readers: u32,
    pub writers: u32,
    pub ring: [u8; PIPE_CAPACITY],
}

impl PipeObject {
    pub fn len(&self) -> usize {
        self.written.wrapping_sub(self.read) as usize
    }
}

#[repr(C)]
pub struct Process {
    state: u32,
    os_pid: i32,
    parent: u32,
    no_spawn: u32,
    pub pid: u64,
    exited: u32,
    status: i32,
    killed: u32,
    /// Written by the dying process's own fault handler: set, vector,
    /// address, error code.
    fault: [u64; 4],
    outcome: [u64; 4],
    pub handles: [Slot; HANDLES],
}

#[repr(C)]
pub struct Shared {
    lock: AtomicI32,
    next_pid: u64,
    pub pipes: [PipeObject; PIPES],
    procs: [Process; PROCS],
}

/// The device hands over one report per interval, as a USB keyboard does.
/// A report carries every key that changed since the last one, all at the
/// same tick; `sendkey` and `tap` change one key per report.
const REPORT_TICKS: u64 = 8;

struct Keyboard {
    /// Reports the device has not handed over yet, each a list of
    /// (usage, pressed). An empty report only passes an interval.
    pending: VecDeque<Vec<(u16, bool)>>,
    next_report: u64,
    queue: VecDeque<[u8; 64]>,
    sequence: u64,
    modifiers: u8,
    claimed: bool,
}

struct Monitor {
    listener: UnixListener,
    stream: Option<UnixStream>,
    pending: Vec<u8>,
    stopped: bool,
}

/// State only the first process has: the devices and the control socket.
struct Local {
    display: Display,
    keyboard: Keyboard,
    monitor: Option<Monitor>,
}

/// Every process here is single-threaded; this is ordinary global state.
struct Racy<T>(UnsafeCell<T>);
unsafe impl<T> Sync for Racy<T> {}
impl<T> Racy<T> {
    #[allow(clippy::mut_from_ref)]
    fn get(&self) -> &mut T {
        unsafe { &mut *self.0.get() }
    }
}

pub enum Entry {
    Single(fn(Start) -> i32),
    Multi(fn(MultiStart<'_>) -> i32),
}

static SHARED: AtomicPtr<Shared> = AtomicPtr::new(core::ptr::null_mut());
static ME: Racy<usize> = Racy(UnsafeCell::new(0));
static LOCAL: Racy<Option<Local>> = Racy(UnsafeCell::new(None));
static CATALOG: Racy<Option<fn(u64) -> Option<Entry>>> = Racy(UnsafeCell::new(None));
static START: OnceLock<Instant> = OnceLock::new();

pub fn shared() -> &'static mut Shared {
    let pointer = SHARED.load(Ordering::Relaxed);
    assert!(!pointer.is_null(), "host::boot has not run");
    unsafe { &mut *pointer }
}

pub fn me() -> &'static mut Process {
    &mut shared().procs[*ME.get()]
}

pub struct Guard(());

impl Drop for Guard {
    fn drop(&mut self) {
        shared().lock.store(0, Ordering::Release);
    }
}

/// One lock over the whole table. A holder that no longer exists (an orphan
/// killed with its parent) is replaced; every update commits with a single
/// store, so the table it leaves is consistent.
pub fn lock() -> Guard {
    let lock = &shared().lock;
    let mine = unsafe { sys::getpid() };
    let mut spins = 0u32;
    loop {
        match lock.compare_exchange(0, mine, Ordering::Acquire, Ordering::Relaxed) {
            Ok(_) => return Guard(()),
            Err(holder) => {
                spins += 1;
                if spins % 64 == 0 {
                    unsafe { sys::usleep(50) };
                }
                if spins > 20_000 {
                    spins = 0;
                    if unsafe { sys::kill(holder, 0) } != 0
                        && lock
                            .compare_exchange(holder, mine, Ordering::Acquire, Ordering::Relaxed)
                            .is_ok()
                    {
                        return Guard(());
                    }
                }
            }
        }
    }
}

pub fn ticks() -> u64 {
    START.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}

pub fn nap() {
    unsafe { sys::usleep(200) };
}

pub fn entry(handle: u64) -> Result<Slot, Error> {
    let index = handle.checked_sub(1).ok_or(Error::BadHandle)? as usize;
    match me().handles.get(index) {
        Some(slot) if slot.kind != K_NONE => Ok(*slot),
        _ => Err(Error::BadHandle),
    }
}

pub fn insert(process: &mut Process, slot: Slot) -> Result<u64, Error> {
    let index = process
        .handles
        .iter()
        .position(|held| held.kind == K_NONE)
        .ok_or(Error::TooManyHandles)?;
    process.handles[index] = slot;
    Ok(index as u64 + 1)
}

/// Counts a new handle on its object. `local` is false when the handle
/// belongs to another process, which never holds a device.
pub fn retain(shared: &mut Shared, slot: Slot, local: bool) {
    match slot.kind {
        K_PIPE => {
            let pipe = &mut shared.pipes[slot.object as usize];
            pipe.readers += u32::from(slot.rights & RIGHT_READ != 0);
            pipe.writers += u32::from(slot.rights & RIGHT_WRITE != 0);
        }
        K_DISPLAY if local => {
            if let Some(local) = LOCAL.get() {
                local.display.retain(slot.rights);
            }
        }
        _ => {}
    }
}

pub fn release(shared: &mut Shared, slot: Slot, local: bool) {
    match slot.kind {
        K_PIPE => {
            let pipe = &mut shared.pipes[slot.object as usize];
            pipe.readers -= u32::from(slot.rights & RIGHT_READ != 0);
            pipe.writers -= u32::from(slot.rights & RIGHT_WRITE != 0);
            if pipe.readers == 0 && pipe.writers == 0 {
                pipe.used = 0;
            }
        }
        K_CHILD => {
            let child = &mut shared.procs[slot.object as usize];
            if child.state == DEAD {
                child.state = FREE;
            } else {
                child.parent = NOBODY;
            }
        }
        K_DISPLAY if local => {
            if let Some(local) = LOCAL.get() {
                local.display.release(slot.rights);
            }
        }
        K_KEYBOARD if local => {
            if let Some(local) = LOCAL.get() {
                local.keyboard.claimed = false;
                local.keyboard.queue.clear();
            }
        }
        _ => {}
    }
}

fn release_all(shared: &mut Shared, index: usize) {
    for handle in 0..HANDLES {
        let slot = core::mem::replace(&mut shared.procs[index].handles[handle], Slot::EMPTY);
        release(shared, slot, false);
    }
}

/// Starts the table with this process as PID 1, holding the serial console
/// and, when given, the control socket.
pub fn boot(serial: c_int, monitor: Option<UnixListener>) -> Console {
    START.get_or_init(Instant::now);
    let mapping = unsafe {
        sys::mmap(
            core::ptr::null_mut(),
            core::mem::size_of::<Shared>(),
            3,
            0x21,
            -1,
            0,
        )
    };
    assert!(mapping as isize != -1, "shared table mapping failed");
    SHARED.store(mapping.cast(), Ordering::Relaxed);
    *ME.get() = 0;
    let shared = shared();
    shared.next_pid = 2;
    let first = &mut shared.procs[0];
    first.state = LIVE;
    first.os_pid = unsafe { sys::getpid() };
    first.parent = NOBODY;
    first.pid = 1;
    let console = insert(
        first,
        Slot {
            kind: K_SERIAL,
            rights: RIGHT_READ | RIGHT_WRITE,
            object: serial as u64,
        },
    )
    .expect("empty table");
    if let Some(listener) = &monitor {
        listener.set_nonblocking(true).expect("control socket");
    }
    *LOCAL.get() = Some(Local {
        display: Display::new(),
        keyboard: Keyboard {
            pending: VecDeque::new(),
            next_report: 0,
            queue: VecDeque::new(),
            sequence: 0,
            modifiers: 0,
            claimed: false,
        },
        monitor: monitor.map(|listener| Monitor {
            listener,
            stream: None,
            pending: Vec::new(),
            stopped: false,
        }),
    });
    Console::from_raw(console)
}

pub fn set_catalog(catalog: fn(u64) -> Option<Entry>) {
    *CATALOG.get() = Some(catalog);
}

pub fn serial_write(fd: u64, mut bytes: &[u8]) -> Result<(), Error> {
    while !bytes.is_empty() {
        let wrote = unsafe { sys::write(fd as c_int, bytes.as_ptr().cast(), bytes.len()) };
        if wrote <= 0 {
            return Err(Error::Io);
        }
        bytes = &bytes[wrote as usize..];
    }
    Ok(())
}

/// What every call does first: collect children that ended and, in the first
/// process, serve the control socket.
pub fn turn() {
    reap();
    if let Some(local) = LOCAL.get() {
        if let Some(mut monitor) = local.monitor.take() {
            monitor.service(local);
            local.monitor = Some(monitor);
        }
        local.keyboard.report();
    }
}

fn settle(shared: &mut Shared, index: usize, status: c_int) {
    let signal = status & 0x7f;
    let process = &shared.procs[index];
    let outcome = if process.exited != 0 {
        Outcome::Exited(process.status)
    } else if signal == 0 {
        Outcome::Exited((status >> 8) & 0xff)
    } else if process.fault[0] != 0 {
        Outcome::Faulted {
            vector: process.fault[1],
            address: process.fault[2],
            error: process.fault[3],
        }
    } else if signal == sys::SIGKILL {
        Outcome::Killed
    } else {
        Outcome::Faulted {
            vector: match signal {
                sys::SIGILL => 6,
                sys::SIGFPE => 0,
                _ => 14,
            },
            address: 0,
            error: 0,
        }
    };
    release_all(shared, index);
    for orphan in 0..PROCS {
        if shared.procs[orphan].state == LIVE && shared.procs[orphan].parent == index as u32 {
            // It dies with its parent (PR_SET_PDEATHSIG) and nobody waits.
            release_all(shared, orphan);
            shared.procs[orphan].state = FREE;
        }
    }
    let process = &mut shared.procs[index];
    let bytes = outcome.to_bytes();
    for (word, chunk) in process.outcome.iter_mut().zip(bytes.chunks_exact(8)) {
        *word = u64::from_le_bytes(chunk.try_into().unwrap());
    }
    process.state = if process.parent == NOBODY { FREE } else { DEAD };
}

fn reap() {
    loop {
        let mut status = 0;
        let pid = unsafe { sys::waitpid(-1, &mut status, sys::WNOHANG) };
        if pid <= 0 {
            return;
        }
        let _guard = lock();
        let shared = shared();
        if let Some(index) = shared
            .procs
            .iter()
            .position(|process| process.state == LIVE && process.os_pid == pid)
        {
            settle(shared, index, status);
        }
    }
}

extern "C" fn on_fault(_signal: c_int, _info: *mut c_void, context: *mut c_void) {
    // Own slot only, and no lock: this process is about to die where it stands.
    let fault = &mut me().fault;
    #[cfg(target_arch = "x86_64")]
    unsafe {
        // ucontext_t: flags, link, stack (24 bytes), then the register array.
        let registers = (context as *const u8).add(40) as *const u64;
        let (instruction, error, vector, address) = (
            *registers.add(16),
            *registers.add(19),
            *registers.add(20),
            *registers.add(22),
        );
        fault[1] = vector;
        fault[2] = if vector == 14 { address } else { instruction };
        fault[3] = error;
        fault[0] = 1;
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = (context, fault);
    // SA_RESETHAND: returning repeats the fault under the default action.
}

fn child(index: usize, parent: c_int, entry: Entry, console: u64, handles: &[u64], arg: u64) -> ! {
    *ME.get() = index;
    unsafe { sys::prctl(sys::PR_SET_PDEATHSIG, sys::SIGKILL as c_ulong) };
    *LOCAL.get() = None;
    let action = sys::SigAction {
        handler: on_fault as *const () as usize,
        mask: [0; 16],
        flags: sys::SA_SIGINFO | sys::SA_RESETHAND,
        restorer: 0,
    };
    for signal in [sys::SIGILL, sys::SIGSEGV, sys::SIGBUS, sys::SIGFPE] {
        unsafe { sys::sigaction(signal, &action, core::ptr::null_mut()) };
    }
    if unsafe { sys::getppid() } != parent {
        // The parent died before the death signal was armed.
        unsafe { sys::_exit(0) };
    }
    let console = Console::from_raw(console);
    let status = std::panic::catch_unwind(|| match entry {
        Entry::Single(main) => main(Start {
            console,
            handle: 0,
            arg,
            nic: 0,
            machine: 0,
            maintenance: 0,
        }),
        Entry::Multi(main) => main(MultiStart { console, handles }),
    });
    match status {
        Ok(status) => exit(status),
        Err(_) => unsafe { sys::_exit(101) },
    }
}

/// An orderly exit closes its own handles first, as the kernel does at once.
pub fn exit(status: i32) -> ! {
    {
        let _guard = lock();
        let shared = shared();
        let index = *ME.get();
        release_all(shared, index);
        shared.procs[index].status = status;
        shared.procs[index].exited = 1;
    }
    unsafe { sys::_exit(0) }
}

/// `copies` are (source handle, rights, is the child's console).
pub fn spawn(program: u64, copies: &[(u64, u64, bool)], arg: u64) -> Result<u64, Error> {
    turn();
    let (program, flags) = program_of(program);
    let entry = (*CATALOG.get())
        .and_then(|catalog| catalog(program))
        .ok_or(Error::NotFound)?;
    let (index, handle, console, handles) = {
        let _guard = lock();
        let shared = shared();
        let parent = *ME.get();
        if shared.procs[parent].no_spawn != 0 {
            return Err(Error::Rights);
        }
        let mut slots = Vec::with_capacity(copies.len());
        for (source, rights, _) in copies {
            let held = self::entry(*source)?;
            if *rights == 0 || rights & !held.rights != 0 {
                return Err(Error::Rights);
            }
            if !matches!(held.kind, K_PIPE | K_SERIAL) {
                return Err(Error::Invalid);
            }
            slots.push(Slot {
                rights: *rights,
                ..held
            });
        }
        if slots.len() > HANDLES {
            return Err(Error::TooManyHandles);
        }
        let index = shared
            .procs
            .iter()
            .position(|process| process.state == FREE)
            .ok_or(Error::NoMemory)?;
        let handle = insert(
            &mut shared.procs[parent],
            Slot {
                kind: K_CHILD,
                rights: RIGHT_WAIT | RIGHT_KILL,
                object: index as u64,
            },
        )?;
        let pid = shared.next_pid;
        shared.next_pid += 1;
        let process = &mut shared.procs[index];
        process.state = LIVE;
        process.os_pid = 0;
        process.parent = parent as u32;
        process.no_spawn = u32::from(flags & SPAWN_NO_SPAWN != 0);
        process.pid = pid;
        process.exited = 0;
        process.killed = 0;
        process.fault = [0; 4];
        process.handles = [Slot::EMPTY; HANDLES];
        let mut console = 0;
        let mut handles = Vec::with_capacity(slots.len());
        for (slot, (_, _, is_console)) in slots.iter().zip(copies) {
            let given = insert(&mut shared.procs[index], *slot).expect("fresh table");
            retain(shared, *slot, false);
            handles.push(given);
            if *is_console {
                console = given;
            }
        }
        (index, handle, console, handles)
    };
    let parent = unsafe { sys::getpid() };
    match unsafe { sys::fork() } {
        0 => child(index, parent, entry, console, &handles, arg),
        pid if pid > 0 => {
            let _guard = lock();
            shared().procs[index].os_pid = pid;
            Ok(handle)
        }
        _ => {
            let _guard = lock();
            let shared = shared();
            release_all(shared, index);
            shared.procs[index].state = FREE;
            me().handles[handle as usize - 1] = Slot::EMPTY;
            Err(Error::NoMemory)
        }
    }
}

fn child_of(handle: u64, right: u64) -> Result<usize, Error> {
    let held = entry(handle)?;
    if held.kind != K_CHILD {
        return Err(Error::BadHandle);
    }
    if held.rights & right == 0 {
        return Err(Error::Rights);
    }
    Ok(held.object as usize)
}

/// The signal is sent and collected with the table locked, so the child
/// cannot be inside the table when it dies.
pub fn kill(handle: u64) -> Result<(), Error> {
    let _guard = lock();
    let index = child_of(handle, RIGHT_KILL)?;
    let shared = shared();
    if shared.procs[index].state != LIVE {
        return Ok(());
    }
    let pid = shared.procs[index].os_pid;
    shared.procs[index].killed = 1;
    let mut status = 0;
    unsafe {
        sys::kill(pid, sys::SIGKILL);
        if sys::waitpid(pid, &mut status, 0) == pid {
            settle(shared, index, status);
        }
    }
    Ok(())
}

/// The outcome of the named child, or of any child, once it has ended.
pub fn collect(target: Option<u64>) -> Result<Option<Outcome>, Error> {
    let _guard = lock();
    let shared = shared();
    let found = match target {
        Some(handle) => {
            let index = child_of(handle, RIGHT_WAIT)?;
            (shared.procs[index].state == DEAD).then_some((handle, index))
        }
        None => {
            let mut any = false;
            let mut found = None;
            for (at, held) in me().handles.iter().enumerate() {
                if held.kind == K_CHILD && held.rights & RIGHT_WAIT != 0 {
                    any = true;
                    if found.is_none() && shared.procs[held.object as usize].state == DEAD {
                        found = Some((at as u64 + 1, held.object as usize));
                    }
                }
            }
            if !any {
                return Err(Error::NoChild);
            }
            found
        }
    };
    let Some((handle, index)) = found else {
        return Ok(None);
    };
    let outcome = Outcome::from_words(shared.procs[index].outcome).ok_or(Error::Invalid)?;
    shared.procs[index].state = FREE;
    me().handles[handle as usize - 1] = Slot::EMPTY;
    Ok(Some(outcome))
}

fn display_slot(handle: u64) -> Result<Slot, i64> {
    match entry(handle) {
        Ok(slot) if slot.kind == K_DISPLAY => Ok(slot),
        _ => Err(ERROR_BAD_HANDLE),
    }
}

pub fn display_call(number: u64, a: u64, b: u64, c: u64) -> Result<i64, i64> {
    if !(0x7fd0..=0x7fd3).contains(&number) {
        return Err(ERROR_NOT_IMPLEMENTED);
    }
    // What the kernel settles from the arguments alone comes before any
    // question of who is asking or which handle was named.
    match number {
        0x7fd0 if a != 0 || b != 0 || c != 0 => return Err(ERROR_INVALID),
        0x7fd1 if c != 0 => return Err(ERROR_INVALID),
        0x7fd2 if b == 0 => return Err(ERROR_FAULT),
        _ => {}
    }
    let _guard = lock();
    // Only the first process has the device: any other is refused the open
    // and can hold no display handle.
    let Some(local) = LOCAL.get() else {
        return Err(if number == 0x7fd0 {
            ERROR_RIGHTS
        } else {
            ERROR_BAD_HANDLE
        });
    };
    match number {
        0x7fd0 => {
            let generation = local.display.open()?;
            let slot = Slot {
                kind: K_DISPLAY,
                rights: RIGHT_READ | RIGHT_WRITE,
                object: generation,
            };
            insert(me(), slot)
                .map(|handle| handle as i64)
                .map_err(|error| {
                    local.display.release(slot.rights);
                    error.code()
                })
        }
        0x7fd1 => {
            let slot = display_slot(a)?;
            let record = local.display.info(slot.object, slot.rights)?;
            if b == 0 {
                return Err(ERROR_FAULT);
            }
            unsafe { core::ptr::copy_nonoverlapping(record.as_ptr(), b as *mut u8, 48) };
            Ok(0)
        }
        0x7fd2 => {
            let request = unsafe { *(b as *const [u8; 48]) };
            let slot = display_slot(a)?;
            // A missing payload is a fault only once the request itself has
            // passed: a stale or misplaced request is refused as that first.
            local
                .display
                .present(slot.object, slot.rights, &request, |length| {
                    (c != 0).then(|| unsafe {
                        core::slice::from_raw_parts(c as *const u8, length).to_vec()
                    })
                })?;
            Ok(0)
        }
        _ => {
            let slot = display_slot(a)?;
            local.display.mask(slot.object, slot.rights, b, c)?;
            Ok(0)
        }
    }
}

pub fn keyboard_claim() -> Result<u64, Error> {
    let Some(local) = LOCAL.get() else {
        return Err(Error::Rights);
    };
    if local.keyboard.claimed {
        return Err(Error::Again);
    }
    let handle = insert(
        me(),
        Slot {
            kind: K_KEYBOARD,
            rights: RIGHT_READ,
            object: 0,
        },
    )?;
    local.keyboard.claimed = true;
    local.keyboard.queue.clear();
    local.keyboard.sequence = 0;
    let held = Baseline {
        modifiers: local.keyboard.modifiers,
        keys: [0; 6],
        key_count: 0,
    };
    local.keyboard.push(Event::Sync(held), ticks());
    Ok(handle)
}

pub fn keyboard_ready() -> bool {
    LOCAL
        .get()
        .as_ref()
        .is_some_and(|local| !local.keyboard.queue.is_empty())
}

pub fn keyboard_read(records: &mut [[u8; 64]]) -> Result<usize, Error> {
    let local = LOCAL.get().as_mut().ok_or(Error::BadHandle)?;
    let mut count = 0;
    while count < records.len() {
        let Some(record) = local.keyboard.queue.pop_front() else {
            break;
        };
        records[count] = record;
        count += 1;
    }
    if count == 0 {
        Err(Error::Again)
    } else {
        Ok(count)
    }
}

impl Keyboard {
    fn push(&mut self, event: Event, tick: u64) {
        self.sequence += 1;
        let identity = Identity {
            seat: 1,
            attachment: 1,
            lease: 1,
        };
        if let Ok(record) = Record::new(identity, self.sequence, tick, event) {
            self.queue.push_back(record.to_bytes());
        }
    }

    /// Hands over at most one report per interval.
    fn report(&mut self) {
        let now = ticks();
        if now >= self.next_report
            && let Some(edges) = self.pending.pop_front()
        {
            for (usage, press) in edges {
                self.key(usage, press, now);
            }
            self.next_report = now + REPORT_TICKS;
        }
    }

    /// One key edge from the device. Without a claimed lease it only updates
    /// the held modifiers, as an unowned keyboard delivers nothing.
    fn key(&mut self, usage: u16, press: bool, tick: u64) {
        if (0xe0..=0xe7).contains(&usage) {
            let bit = 1u8 << (usage - 0xe0);
            if press {
                self.modifiers |= bit;
            } else {
                self.modifiers &= !bit;
            }
        }
        if self.claimed {
            let modifiers = self.modifiers;
            self.push(
                if press {
                    Event::Press { usage, modifiers }
                } else {
                    Event::Release { usage, modifiers }
                },
                tick,
            );
        }
    }
}

/// Presses and releases one key of a US keyboard, by HID usage.
pub fn tap(usage: u16) {
    report(&[(usage, true)]);
    report(&[(usage, false)]);
}

/// Queues one device report: these keys change together, at one tick.
pub fn report(edges: &[(u16, bool)]) {
    if let Some(local) = LOCAL.get() {
        local.keyboard.pending.push_back(edges.to_vec());
    }
}

pub fn frame() -> Option<&'static Display> {
    LOCAL.get().as_ref().map(|local| &local.display)
}

/// The QEMU `sendkey` names the session runner uses.
pub fn key_usage(name: &str) -> Option<u16> {
    let bytes = name.as_bytes();
    match (name, bytes) {
        (_, [letter @ b'a'..=b'z']) => Some(u16::from(letter - b'a') + 4),
        (_, [digit @ b'1'..=b'9']) => Some(u16::from(digit - b'1') + 0x1e),
        ("0", _) => Some(0x27),
        ("ret", _) => Some(0x28),
        ("spc", _) => Some(0x2c),
        ("minus", _) => Some(0x2d),
        ("f6", _) => Some(0x3f),
        ("shift", _) => Some(0xe1),
        _ => None,
    }
}

impl Monitor {
    fn send(stream: &mut UnixStream, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            match stream.write(bytes) {
                Ok(0) => return,
                Ok(count) => bytes = &bytes[count..],
                Err(error) if error.kind() == ErrorKind::WouldBlock => nap(),
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(_) => return,
            }
        }
    }

    fn execute(&mut self, line: &str, local: &mut Local) -> String {
        let (command, argument) = line.split_once(' ').unwrap_or((line, ""));
        match command {
            "" => String::new(),
            "sendkey" => match key_usage(argument) {
                Some(usage) => {
                    local.keyboard.pending.push_back(vec![(usage, true)]);
                    local.keyboard.pending.push_back(vec![(usage, false)]);
                    String::new()
                }
                None => format!("Error: unknown key {argument:?}\r\n"),
            },
            "stop" => {
                self.stopped = true;
                String::new()
            }
            "cont" => {
                self.stopped = false;
                String::new()
            }
            "screendump" => match std::fs::write(argument, local.display.ppm()) {
                Ok(()) => String::new(),
                Err(error) => format!("Error: screendump {argument:?}: {error}\r\n"),
            },
            _ => format!("Error: unknown command {command:?}\r\n"),
        }
    }

    /// Runs every complete command that has arrived. While stopped it does
    /// not return, which holds the compositor at the point between two turns
    /// of its loop; clients keep running but cannot change the frame.
    fn service(&mut self, local: &mut Local) {
        loop {
            if self.stream.is_none()
                && let Ok((mut stream, _)) = self.listener.accept()
            {
                let _ = stream.set_nonblocking(true);
                Self::send(&mut stream, b"ABSD MWM Linux host control\r\n(qemu) ");
                self.stream = Some(stream);
            }
            if let Some(stream) = self.stream.as_mut() {
                let mut bytes = [0u8; 512];
                match stream.read(&mut bytes) {
                    Ok(0) => {
                        self.stream = None;
                        self.stopped = false;
                    }
                    Ok(count) => self.pending.extend_from_slice(&bytes[..count]),
                    Err(_) => {}
                }
            }
            while let Some(end) = self.pending.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = self.pending.drain(..=end).collect();
                let line = String::from_utf8_lossy(&line).trim().to_string();
                let mut reply = self.execute(&line, local);
                reply.push_str("(qemu) ");
                if let Some(stream) = self.stream.as_mut() {
                    Self::send(stream, reply.as_bytes());
                }
            }
            if !self.stopped {
                return;
            }
            nap();
        }
    }
}
