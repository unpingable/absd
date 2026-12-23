//! `std::process` for a process that holds the kernel's spawn right and no
//! broker channel: the program is a file on the mounted filesystem, read
//! in bounded chunks and started with staged spawn (kernel `docs/PROCESS-STARTUP.md`).
//!
//! The child's startup vector is
//! `[startup, stdin, stdout, stderr, (fs | channels), (events, requests),
//! console]`: `startup` is a pipe carrying the startup record (roles, argv,
//! environment, working directory), `fs` a read-only duplicate of this
//! process's block handle, which the child's runtime mounts read-only,
//! `channels` file server channels (`crate::fsd`: a spare bound to this
//! process's authority or less, this process's own lent to it, or none)
//! when this process reaches the filesystem through a file server,
//! `events` and `requests` a session control channel when the caller armed
//! one for this child (`crate::session`), and `console` the stdout handle
//! again. The writable filesystem view is never lent: the exclusive writer
//! stays the one process init gave the read-write handle to.
//!
//! There is no PATH search, no interpreter or `#!` line, no dynamic
//! linking, and no execute permission (ABSD files have none): what may run
//! is decided by the spawn right this process holds and by which files are
//! on the filesystem it can read.

use alloc::vec::Vec;
/// #234: the owner's bound on one whole resumable construction.
#[cfg(not(target_os = "linux"))]
pub use crate::spawn_stages::CONSTRUCTION_TICKS;
pub use crate::construction::{ConstructionScope, FailedStart, account_mode, pending_failed_start, with_end_intents};

use absd_broker::{MAX_STARTUP, RequestError, encode_startup, role};

use crate::{BLOCK, ERROR, INPUT, OUTPUT, RIGHT_READ, RIGHT_WRITE, cwd, syscall3};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use crate::observation::display_label;
use crate::process_profile::{LaunchProfile, append_process_rights};

const SYS_WAIT: u64 = 6;
const SYS_CLOSE: u64 = 9;
const SYS_DUPLICATE: u64 = 13;
const SYS_PIPE_CREATE: u64 = 16;
const SYS_INFO: u64 = 19;
/// Kernel `INFO_STATE_TERMINAL`: exited or faulted, not yet reaped.
const INFO_STATE_TERMINAL: u64 = 2;
const SYS_KILL: u64 = 20;
const SYS_SPAWN_IMAGE: u64 = 31;
pub(crate) const COPY_CONSOLE: u64 = 1;
const SYS_SPAWN_BEGIN: u64 = 48;
const SYS_SPAWN_LOAD: u64 = 49;
const SYS_SPAWN_COMMIT: u64 = 50;
const SYS_SPAWN_ABORT: u64 = 51;
const SYS_SPAWN_CONSTRUCT: u64 = 52;
const SYS_SPAWN_ATTACH: u64 = 53;
const ERROR_TIMEOUT: i64 = -110;

/// A process token for an image child: this bit plus the process handle.
/// Broker children are identified by their slot number, always below it.
pub const IMAGE_CHILD: u64 = 1 << 63;

/// Hook results below every kernel error code; `sys/process/absd.rs` maps
/// them to `io::ErrorKind`s.
pub const SPAWN_NO_PATH_SEARCH: i64 = -2010;
pub const SPAWN_BAD_ENVIRONMENT: i64 = -2011;
pub const SPAWN_TOO_LARGE: i64 = -2003;
pub const SPAWN_INVALID: i64 = -2002;
pub const SPAWN_NOT_A_FILE: i64 = -2012;
pub const SPAWN_IMAGE_TOO_LARGE: i64 = -2013;
pub const SPAWN_NOT_A_DIRECTORY: i64 = -2014;
/// The kernel confirmed that an image spawn was refused because this process
/// holds no spawn right.
pub const SPAWN_NOT_PERMITTED: i64 = -2015;

/// Standard stream sources, as `sys/process/absd.rs` passes them.
pub const STDIO_NULL: u32 = 0;
pub const STDIO_PIPE: u32 = 1;
pub const STDIO_INHERIT: u32 = 2;
pub const STDIO_PARENT_STDOUT: u32 = 3;
pub const STDIO_PARENT_STDERR: u32 = 4;
/// A pipe end the caller holds (`RawSpawn::handles`): the child gets a copy
/// with only the right its stream needs, and the caller closes its own copy
/// once the spawn succeeds (`std` does, by consuming the `Stdio`).
pub const STDIO_HANDLE: u32 = 5;

#[repr(C)]
pub struct RawSpawn {
    pub path: *const u8,
    pub path_length: usize,
    pub args: *const [usize; 2],
    pub argc: usize,
    /// `KEY=VALUE` entries: the child's whole environment.
    pub env: *const [usize; 2],
    pub envc: usize,
    /// The child's working directory, resolved against ours; empty: ours.
    pub cwd: *const u8,
    pub cwd_length: usize,
    pub stdio: [u32; 3],
    /// The pipe end for each `STDIO_HANDLE` stream, else 0.
    pub handles: [u64; 3],
}

/// The kernel's `SPAWN_NO_SPAWN` flag: the child, and everything it could
/// start, has no spawn right.
pub const SPAWN_NO_SPAWN: u64 = 1 << 33;

/// Flags this process passes to staged spawn for every `Command` child.
static CHILD_FLAGS: AtomicU64 = AtomicU64::new(0);
static RETAIN_SPAWN_NEXT: AtomicBool = AtomicBool::new(false);

/// Keep this process's spawn right for exactly the next direct child, even
/// when its ordinary descendants are narrowed. Both successful and refused
/// starts consume the exception.
pub fn retain_spawn_next_child() {
    RETAIN_SPAWN_NEXT.store(true, Ordering::Relaxed);
}

/// Personality policy: when `deny` is set, children `std::process` starts
/// from now on get no spawn right (the kernel's `SPAWN_NO_SPAWN`), so they
/// and their descendants cannot start programs at all. The right only
/// narrows; clearing this affects later children only. Returns the previous
/// policy so a shell can scope the narrowing to one direct spawn.
pub fn deny_spawn_to_children(deny: bool) -> bool {
    let next = if deny { SPAWN_NO_SPAWN } else { 0 };
    CHILD_FLAGS.swap(next, Ordering::Relaxed) & SPAWN_NO_SPAWN != 0
}

/// Accounted descendants retain only the caller's existing kernel spawn
/// ceiling. Legacy shells keep their historical default unless qualification
/// explicitly overrides it; a closing account refuses before policy changes.
pub fn select_descendant_spawn_policy(legacy_override:bool)->Result<(),i64>{
    let accounted=crate::construction::account_mode()?;
    deny_spawn_to_children(!accounted && !legacy_override);Ok(())
}

/// Experimental fixed-envelope root for the next direct filesystem Command.
/// Broker-mediated spawning does not consume or apply this image-path option.
/// Ordinary children still inherit the account selected by the kernel.
pub const SPAWN_PARENT_BOUND_V1: u64 = 1 << 34;
/// Select a root account only through the kernel-enrolled constructor.
#[derive(Clone,Copy,Debug)]
pub enum RootOrigin {Local,Remote}
static NEXT_ROOT:AtomicU64=AtomicU64::new(0);
pub fn cancel_root_next_child(){NEXT_ROOT.store(0,Ordering::Relaxed);}
pub fn root_account_next_child(origin:RootOrigin){
    let origin=match origin{RootOrigin::Local=>1<<35,RootOrigin::Remote=>1<<36};
    NEXT_ROOT.store(SPAWN_PARENT_BOUND_V1|origin,Ordering::Relaxed);
}
static NEXT_PARENT_BOUND: AtomicBool = AtomicBool::new(false);
pub fn parent_bind_next_child() { NEXT_PARENT_BOUND.store(true, Ordering::Relaxed); }
/// Developer personality policy (#231): when `enable` is set and the kernel
/// takes `SPAWN_CRASH_RECORD`, children `std::process` starts from now on
/// keep their registers if they fault, for this process alone to collect
/// ([`last_crash_record`]). Nothing is printed. Service and session spawners
/// never call this; a kernel without the flag is asked once and never sent
/// it. Returns whether capture is now on.
pub fn crash_record_children(enable: bool) -> bool {
    let on = enable
        && crate::crash_record::SUPPORT.get(|| unsafe { syscall3(SYS_SPAWN_CONSTRUCT, 0, 0, crate::crash_record::PROBE) });
    crate::crash_record::CHILDREN.store(on, Ordering::Relaxed);
    on
}
/// INHERIT for the next child only (#231): requests
/// `SPAWN_CRASH_RECORD_INHERIT`, so the kernel gives that child capture iff
/// this process's own flag is still set when the child is published. The
/// kernel decides under its lock; nothing here asks about this process's
/// own flag. Returns false, requesting nothing, on a kernel without it:
/// the child is spawned without capture, and the spawn is not refused.
/// Never an environment variable, so no ancestor can turn capture on for
/// unrelated descendants.
pub fn crash_record_inherit_next_child() -> bool {
    let on = crate::crash_record::INHERIT_SUPPORT
        .get(|| unsafe { syscall3(SYS_SPAWN_CONSTRUCT, 0, 0, crate::crash_record::INHERIT_PROBE) });
    crate::crash_record::NEXT_INHERIT.store(on, Ordering::Relaxed);
    on
}
/// C view of [`crash_record_inherit_next_child`]: 1 requested, 0 the kernel
/// does not take it. The only C crash-record hook; see c/include/absd/runtime.h.
#[unsafe(no_mangle)]
pub extern "C" fn __absd_std_process_crash_record_inherit_next_child() -> i64 {
    crash_record_inherit_next_child() as i64
}
/// The most recent crash record of a child this process waited for: only an
/// opted-in child that faulted has one. Explicit retrieval only.
pub fn last_crash_record() -> Option<crate::crash_record::CrashRecord> {
    crate::crash_record::LAST.get()
}
fn take_child_flags() -> u64 {
    let retained = RETAIN_SPAWN_NEXT.swap(false, Ordering::Relaxed);
    let ordinary = CHILD_FLAGS.load(Ordering::Relaxed);
    (if retained { ordinary & !SPAWN_NO_SPAWN } else { ordinary }) | NEXT_ROOT.swap(0,Ordering::Relaxed)
        | if NEXT_PARENT_BOUND.swap(false, Ordering::Relaxed) { SPAWN_PARENT_BOUND_V1 } else { 0 }
        | crash_record_child_flag()
}
/// The developer policy's explicit request wins over a one-shot INHERIT:
/// the kernel refuses both bits at once. The one-shot is consumed either way.
fn crash_record_child_flag() -> u64 {
    let inherit = crate::crash_record::NEXT_INHERIT.swap(false, Ordering::Relaxed);
    if crate::crash_record::CHILDREN.load(Ordering::Relaxed) {
        crate::crash_record::SPAWN_CRASH_RECORD
    } else if inherit {
        crate::crash_record::SPAWN_CRASH_RECORD_INHERIT
    } else {
        0
    }
}

/// Whether children with piped stdout and stderr share one pipe.
static MERGE_OUTPUT: AtomicBool = AtomicBool::new(false);

/// Personality policy: when `merge` is set, a child `std::process` starts
/// from now on with both stdout and stderr piped gets one pipe for both
/// (its stderr end is a second copy of its stdout end), so the caller
/// reads them as one ordered stream, as a terminal shows them. The caller
/// then holds no stderr end: `Child::stderr` is `None`. sshd uses this
/// for PTY sessions.
pub fn merge_output_for_children(merge: bool) {
    MERGE_OUTPUT.store(merge, Ordering::Relaxed);
}

static OMIT_DIAGNOSTICS_NEXT: AtomicBool = AtomicBool::new(false);
/// Do not give the next child this process's read-only diagnostics handle.
pub fn omit_diagnostics_next_child() {
    OMIT_DIAGNOSTICS_NEXT.store(true, Ordering::Relaxed);
}
pub fn cancel_omit_diagnostics_next_child() {
    OMIT_DIAGNOSTICS_NEXT.store(false, Ordering::Relaxed);
}
pub(crate) fn take_diagnostics_for_child() -> u64 {
    if OMIT_DIAGNOSTICS_NEXT.swap(false, Ordering::Relaxed) {
        0
    } else {
        crate::diagnostics_handle()
    }
}

/// The raw `spawn_image(request, flags, reserved)` syscall, for callers
/// that build their own request record (negative controls).
pub fn spawn_image_raw(request: u64, flags: u64, reserved: u64) -> i64 {
    unsafe { syscall3(SYS_SPAWN_IMAGE, request, flags, reserved) }
}

fn image_error(code: i64) -> i64 {
    match code {
        -21 => SPAWN_NOT_A_FILE,
        -27 => SPAWN_IMAGE_TOO_LARGE,
        other => other,
    }
}

/// Whether the kernel takes display labels: 0 not yet asked, 1 yes, 2 no (an
/// older kernel, which refuses the probe's nonzero third argument).
static DISPLAY_LABELS: AtomicU8 = AtomicU8::new(0);
static EXECUTE_MEMORY_SUPPORT: AtomicU8 = AtomicU8::new(0);
// Standalone consumers include this module; the library test target does not.
#[allow(dead_code)]
pub(crate) fn reset_display_labels_for_test() {
    DISPLAY_LABELS.store(0, Ordering::Relaxed);
}
fn display_labels_supported() -> bool {
    display_label::negotiate(&DISPLAY_LABELS, || unsafe { syscall3(SYS_SPAWN_CONSTRUCT, 0, 0, display_label::PROBE) })
}

fn profile_rights(profile: LaunchProfile) -> Result<u64, i64> {
    if !profile.executable_memory {
        return Ok(0);
    }
    match EXECUTE_MEMORY_SUPPORT.load(Ordering::Relaxed) {
        1 => return Ok(profile.rights()),
        2 => return Err(-38),
        _ => {}
    }
    let rights = crate::process_profile::negotiate(profile, || unsafe {
        syscall3(SYS_SPAWN_CONSTRUCT, 0, 0, crate::process_profile::PROBE)
    });
    EXECUTE_MEMORY_SUPPORT.store(if rights.is_ok() { 1 } else { 2 }, Ordering::Relaxed);
    rights
}

struct KernelStaging<'a> {
    copies: &'a [[u64; 3]],
    flags: u64,
    constructed: Option<Created>,
    escrow:Option<&'a crate::fsd::EscrowSpawn>,
    /// Display-label record pointer for begin's third argument, or zero.
    label: u64,
}
/// Exact own unpublished token. Builder refusal and attach failure still abort
/// it; the ordinary stream takes abort custody only after successful attach.
struct Created { token:Option<u64> }
impl Created {
    fn begin(header:&[u8],length:u64,count:usize,flags:u64,label:u64,rights:u64)->Result<Self,i64> {
        match unsafe{syscall3(SYS_SPAWN_CONSTRUCT,0,0,0)} {
            0x535047330001=>{},error if error<0=>return Err(error),_=>return Err(-38),
        }
        let request=[header.as_ptr() as u64,header.len() as u64,length,count as u64,rights];
        let flags = flags | crate::process_profile::construction_flags(rights);
        let token = result(unsafe {
            syscall3(SYS_SPAWN_CONSTRUCT, request.as_ptr() as u64, flags, label)
        })
        .map_err(|code| explain_capacity(begin_refusal(code, lacks_accounted_spawn_right), true, 0))?;
        if token==0{return Err(-5);}
        Ok(Self{token:Some(token)})
    }
    fn abort(&mut self){if let Some(token)=self.token.take(){let _=unsafe{syscall3(SYS_SPAWN_ABORT,token,0,0)};}}
}
impl Drop for Created {fn drop(&mut self){self.abort();}}

/// COMMIT checks the spawn right before its second reserved word.
/// The refusal clears this caller's staging. Call only before staging or
/// after a refused BEGIN that has already cleared it.
pub fn lacks_spawn_right() -> bool {
    let probe = unsafe { syscall3(SYS_SPAWN_COMMIT, 0, 1, 0) };
    probe == -1
}

/// ATTACH checks the spawn right before the request and refuses a zero copy
/// count before looking up the token. Its refusal preserves any live stage.
fn lacks_accounted_spawn_right() -> bool {
    let request = [0u64; 2];
    let probe = unsafe { syscall3(SYS_SPAWN_ATTACH, 0, request.as_ptr() as u64, 0) };
    probe == -1
}

/// Other permission refusals, such as those from account policy or copy
/// rights, keep the original code.
fn begin_refusal(code: i64, lacks_right: fn() -> bool) -> i64 {
    if code == -1 && lacks_right() { SPAWN_NOT_PERMITTED } else { code }
}

/// An accounted start refused because this session is at one of its fixed
/// ceilings, confirmed by the kernel's own-account occupancy read at the
/// refusal (`construction::account_usage`). Each names the ceiling the
/// kernel reported, and only when it equals the size the message states;
/// any other refusal keeps the kernel's code.
pub const SPAWN_SESSION_PROCESS_LIMIT: i64 = -2016;
pub const SPAWN_SESSION_LEASE_LIMIT: i64 = -2017;
pub const SPAWN_SESSION_PIPE_LIMIT: i64 = -2018;
pub const SPAWN_SESSION_START_BUSY: i64 = -2019;
/// The sizes the std messages for those codes state (kernel
/// `PARENT_BOUND_V1_LIMIT`, `LEASES_PER_ACCOUNT`, and the Ordinary and
/// Startup per-account pipe quotas).
pub const SESSION_PROCESS_LIMIT: u64 = 8;
pub const SESSION_LEASE_LIMIT: u64 = 8;
pub const SESSION_PIPE_LIMIT: u64 = 24;
pub const SESSION_START_LIMIT: u64 = 1;
/// The bounded wait for the session's one start pipe (F3, DESIGN-B1.md):
/// up to `START_RETRY_LIMIT` tries `START_RETRY_TICKS` apart (about 2 s).
pub const START_RETRY_TICKS: u64 = 10;
pub const START_RETRY_LIMIT: u32 = 200;

/// Which ceiling a capacity refusal of an accounted start hit, from the
/// occupancy read right after it, before this attempt releases anything.
/// `construct` is the construction call (records, then leases, in the
/// kernel's check order); otherwise the refused call was a construction pipe
/// of `pipe_class` (0 Ordinary, 1 Startup).
pub(crate) fn capacity_refusal(code: i64, usage: Option<crate::construction::AccountUsage>, construct: bool, pipe_class: u64) -> i64 {
    let full = |(used, limit): (u64, u64), stated: u64| limit == stated && used >= limit;
    let Some(usage) = usage else { return code };
    match (code, construct, pipe_class) {
        (-11, true, _) if full(usage.records, SESSION_PROCESS_LIMIT) => SPAWN_SESSION_PROCESS_LIMIT,
        (-11, true, _) if full(usage.leases, SESSION_LEASE_LIMIT) => SPAWN_SESSION_LEASE_LIMIT,
        (-12, false, 0) if full(usage.ordinary_pipes, SESSION_PIPE_LIMIT) => SPAWN_SESSION_PIPE_LIMIT,
        (-12, false, 1) if full(usage.startup_pipes, SESSION_START_LIMIT) => SPAWN_SESSION_START_BUSY,
        _ => code,
    }
}

fn explain_capacity(code: i64, construct: bool, pipe_class: u64) -> i64 {
    // Only the two capacity answers are explained: the construction's -11
    // (record or lease ceiling) and a construction pipe's -12 (class quota).
    if !(construct && code == -11 || !construct && code == -12) { return code; }
    capacity_refusal(code, crate::construction::account_usage().ok().flatten(), construct, pipe_class)
}

impl crate::staged_image::Staging for KernelStaging<'_> {
    fn begin(&mut self, header: &[u8], length: u64) -> Result<u64, i64> {
        if let Some(created)=self.constructed.as_ref(){
            let token=created.token.ok_or(-116i64)?;
            let request=[self.copies.as_ptr() as u64,self.copies.len() as u64];
            match unsafe{syscall3(SYS_SPAWN_ATTACH,token,request.as_ptr() as u64,0)} {
                0 => return Ok(token),
                error if error < 0 => return Err(begin_refusal(error, lacks_accounted_spawn_right)),
                _ => return Err(-38),
            }
        }
        let request = [
            header.as_ptr() as u64,
            header.len() as u64,
            length,
            self.copies.as_ptr() as u64,
            self.copies.len() as u64,
        ];
        result(unsafe { syscall3(SYS_SPAWN_BEGIN, request.as_ptr() as u64, self.flags, self.label) })
            .map_err(|code| begin_refusal(code, lacks_spawn_right))
    }
    fn load(&mut self, token: u64, offset: u64, bytes: &[u8]) -> Result<(), i64> {
        let request = [offset, bytes.as_ptr() as u64, bytes.len() as u64];
        result(unsafe { syscall3(SYS_SPAWN_LOAD, token, request.as_ptr() as u64, 0) }).map(|_| ())
    }
    fn commit(&mut self, token: u64) -> Result<u64, i64> {
        let child=match self.escrow{
            Some(selection)=>crate::fsd::publish_loaded(token,selection)?,
            None=>result(unsafe { syscall3(SYS_SPAWN_COMMIT, token, 0, 0) })?,
        };
        if let Some(created)=self.constructed.as_mut(){created.token=None;}
        Ok(child)
    }
    fn abort(&mut self, token: u64) {
        if let Some(created)=self.constructed.as_mut(){created.abort();}
        else{let _ = unsafe { syscall3(SYS_SPAWN_ABORT, token, 0, 0) };}
    }
}

/// Whether `std::process` goes through init's broker (a brokered worker)
/// rather than starting files itself.
#[unsafe(no_mangle)]
pub extern "C" fn __absd_std_process_brokered() -> u64 {
    u64::from(crate::broker::installed())
}

struct Owned(Vec<u64>);

impl Owned {
    fn keep(&mut self, handle: u64) -> u64 {
        self.0.push(handle);
        handle
    }
    /// Closes `handle` now and forgets it.
    fn close(&mut self, handle: u64) {
        if let Some(at) = self.0.iter().position(|&held| held == handle) {
            self.0.swap_remove(at);
        }
        unsafe { syscall3(SYS_CLOSE, handle, 0, 0) };
    }
    /// Stops owning `handle` (it now belongs to the caller).
    fn release(&mut self, handle: u64) -> u64 {
        if let Some(at) = self.0.iter().position(|&held| held == handle) {
            self.0.swap_remove(at);
        }
        handle
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        for &handle in &self.0 {
            unsafe { syscall3(SYS_CLOSE, handle, 0, 0) };
        }
    }
}

fn result(raw: i64) -> Result<u64, i64> {
    if raw < 0 { Err(raw) } else { Ok(raw as u64) }
}

fn duplicate(handle: u64, rights: u64) -> Result<u64, i64> {
    result(unsafe { syscall3(SYS_DUPLICATE, handle, rights, 0) })
}

/// A new pipe split into `(reader, writer)`.
fn pipe(owned: &mut Owned,created:Option<&Created>,class:u64) -> Result<(u64, u64), i64> {
    let raw=match created {
        Some(created)=>match unsafe{syscall3(59,created.token.ok_or(-116i64)?,class,0)} {
            raw if raw<0=>return Err(explain_capacity(raw,false,class)),
            raw=>raw,
        },
        None=>unsafe{syscall3(SYS_PIPE_CREATE,0,0,0)},
    };
    let both = owned.keep(result(raw)?);
    let reader = owned.keep(duplicate(both, RIGHT_READ)?);
    let writer = owned.keep(duplicate(both, RIGHT_WRITE)?);
    owned.close(both);
    Ok((reader, writer))
}


unsafe fn pairs<'a>(pointer: *const [usize; 2], count: usize) -> Vec<&'a [u8]> {
    if count == 0 {
        return Vec::new();
    }
    unsafe { core::slice::from_raw_parts(pointer, count) }
        .iter()
        .map(|&[bytes, length]| {
            if length == 0 { &[][..] } else { unsafe { core::slice::from_raw_parts(bytes as *const u8, length) } }
        })
        .collect()
}

unsafe fn bytes<'a>(pointer: *const u8, length: usize) -> &'a [u8] {
    if length == 0 { &[] } else { unsafe { core::slice::from_raw_parts(pointer, length) } }
}

/// The handle this process writes its own stdout or stderr to.
fn own_output(stream: u32) -> u64 {
    match stream {
        STDIO_PARENT_STDERR => match ERROR.load(Ordering::Relaxed) {
            0 => OUTPUT.load(Ordering::Relaxed),
            handle => handle,
        },
        _ => OUTPUT.load(Ordering::Relaxed),
    }
}

/// Which optional copies a child's startup vector carries. Roles name
/// vector positions, so the shape alone fixes the roles, the vector length
/// and so the startup record's size, before any handle exists.
#[derive(Clone, Copy)]
struct VectorShape {
    display: bool,
    view: bool,
    channels: usize,
    control: bool,
    foreground: bool,
    terminal: bool,
    nets: usize,
    diagnostics: bool,
    escrow: bool,
}

impl VectorShape {
    /// The roles, in the order `spawn` pushes the copies, and the length of
    /// the vector the child receives: `[startup, stdin, stdout, stderr]`,
    /// the optional copies, then the console, with an escrow child's two
    /// FSD positions reserved by construct just before it.
    fn roles(&self) -> (Vec<(u8, u8)>, usize) {
        let mut roles = alloc::vec![(role::STDIN, 1), (role::STDOUT, 2), (role::STDERR, 3)];
        let mut at = 4;
        let mut put = |roles: &mut Vec<(u8, u8)>, role: u8| {
            roles.push((role, at as u8));
            at += 1;
        };
        if self.view { put(&mut roles, role::FS); }
        for _ in 0..self.channels { put(&mut roles, role::FS_REQUEST); put(&mut roles, role::FS_REPLY); }
        if self.control { put(&mut roles, role::SESSION_EVENTS); put(&mut roles, role::SESSION_REQUESTS); }
        if self.display { put(&mut roles, role::DISPLAY); }
        if self.foreground { put(&mut roles, role::FOREGROUND_EVENTS); put(&mut roles, role::FOREGROUND_REQUESTS); }
        if self.terminal { put(&mut roles, role::TERMINAL); }
        for _ in 0..self.nets { put(&mut roles, role::NET_REQUESTS); put(&mut roles, role::NET_REPLIES); }
        if self.diagnostics { put(&mut roles, role::DIAGNOSTICS); }
        let console = at;
        if self.escrow {
            roles.push((role::FS_REQUEST, console as u8));
            roles.push((role::FS_REPLY, (console + 1) as u8));
        }
        (roles, console + 1 + if self.escrow { 2 } else { 0 })
    }
}

fn startup_error(error: RequestError) -> i64 {
    match error {
        RequestError::Invalid => SPAWN_INVALID,
        RequestError::TooManyArguments | RequestError::TooLarge => SPAWN_TOO_LARGE,
    }
}

/// The stream modes a request may name, each with what it needs now: a
/// handle for STDIO_HANDLE, this process's own output for the parent-output
/// modes (stdout or stderr only). Shared by the synchronous spawn's preflight
/// and #234's resumable prepare, so both refuse before anything exists.
fn preflight_stdio(request: &RawSpawn) -> Result<(), i64> {
    for (stream, &mode) in request.stdio.iter().enumerate() {
        let valid = match mode {
            STDIO_HANDLE => request.handles[stream] != 0,
            STDIO_NULL | STDIO_PIPE | STDIO_INHERIT => true,
            STDIO_PARENT_STDOUT | STDIO_PARENT_STDERR => stream != 0 && own_output(mode) != 0,
            _ => false,
        };
        if !valid { return Err(SPAWN_INVALID); }
    }
    Ok(())
}

/// Every refusal the request itself decides (argument and environment
/// counts, entry and record sizes, NUL bytes, duplicate keys, stream modes),
/// checked before any kernel object, pipe, image open or FSD request
/// exists: the startup record is encoded for the vector `shape` predicts,
/// so a refused spawn leaves no trace and returns its own error.
fn preflight(request: &RawSpawn, shape: &VectorShape, args: &[&[u8]], env: &[&[u8]], cwd: &[u8], path: &[u8], record: &mut [u8]) -> Result<(), i64> {
    preflight_stdio(request)?;
    let (roles, vector) = shape.roles();
    encode_startup(&roles, args.iter().copied(), env.iter().copied(), cwd, path, vector, record)
        .map(|_| ()).map_err(startup_error)
}

/// Starts the file at `path` as a child. On success `out` is
/// `[IMAGE_CHILD | process handle, pid, stdin writer, stdout reader,
/// stderr reader]`; a stream that is inherited has no end here (0).
// C ABI entry point called from C and the std shim; pointer validity is the caller's contract.
#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_process_spawn_image(request: *const RawSpawn, out: *mut [u64; 5]) -> i64 {
    // Spend before argument/file validation, including every early refusal.
    let flags = take_child_flags();
    let display = crate::graphics::take_next_display();
    let diagnostics = take_diagnostics_for_child();
    let request = unsafe { &*request };
    // A session control channel armed for this child is spent by this
    // spawn whatever its outcome; its drop closes this process's copies of
    // the child's ends.
    let mut control = crate::session::take_next();
    let mut terminal = crate::terminal::take_next();
    let mut foreground = crate::foreground::take_next();
    let mut net = crate::netchan::take_next();
    // #234: one construction per process; a resumable one (or its
    // retirement) refuses every synchronous spawn, spending its intents.
    // F3 (DESIGN-B1.md): another program of this session holding the one
    // start pipe is gone shortly (its child takes its startup record). A
    // start refused for that alone is retried after this attempt released
    // everything it built, a bounded number of times; the refusal stays.
    // The start pipe is the first thing built after the construction, so
    // armed channel and terminal intents are still unspent then. An armed
    // FSD next-child policy is spent by planning; each retry re-arms it.
    let policy = crate::fsd::next_child_policy();
    let mut tries = 0;
    let spawned = loop {
        let attempt = match crate::construction::admit().and_then(|()| if resumable_outstanding() { Err(-11) } else { Ok(()) }) {
            Ok(()) => unsafe { spawn(request, control.as_mut(), terminal.as_mut(), foreground.as_mut(), net.as_mut(), (display, diagnostics), flags) },
            Err(code) => Err(code),
        };
        match attempt {
            // Not `construction::refused()`: nothing was started, and a
            // pipeline scope must not stop at a start that is retried.
            Err(SPAWN_SESSION_START_BUSY) if tries < START_RETRY_LIMIT => {
                tries += 1;
                crate::sleep_ticks(START_RETRY_TICKS);
                crate::fsd::restore_next_child(policy.clone());
            }
            other => break other,
        }
    };
    // plan_child normally consumes this policy. Early argument/image errors
    // must spend it too, rather than donate it to a later unrelated spawn.
    crate::fsd::cancel_next_child();
    match spawned {
        Ok(ends) => {
            unsafe { *out = ends };
            0
        }
        Err(code) => { crate::construction::refused(); code },
    }
}

unsafe fn spawn(request: &RawSpawn, mut control: Option<&mut crate::session::ChildEnds>, terminal: Option<&mut crate::terminal::Child>, mut foreground: Option<&mut crate::foreground::ChildEnds>, mut net: Option<&mut crate::netchan::ChildEnds>, (display, diagnostics): (Option<(u64, u32)>, u64), flags: u64) -> Result<[u64; 5], i64> {
    let path = unsafe { bytes(request.path, request.path_length) };
    if path.is_empty() || path.contains(&0) {
        return Err(SPAWN_INVALID);
    }
    // A bare name would need a search path; ABSD has none (yet).
    if !path.contains(&b'/') {
        return Err(SPAWN_NO_PATH_SEARCH);
    }
    let launch_profile = LaunchProfile::for_path(path);
    let rights = profile_rights(launch_profile)?;
    let args = unsafe { pairs(request.args, request.argc) };
    let env = unsafe { pairs(request.env, request.envc) };
    for entry in &env {
        let key_end = entry.iter().position(|&byte| byte == b'=');
        if key_end.is_none_or(|end| end == 0) {
            return Err(SPAWN_BAD_ENVIRONMENT);
        }
    }
    let child_cwd = match unsafe { bytes(request.cwd, request.cwd_length) } {
        b"" => cwd::get().to_vec(),
        given => cwd::normalize(given),
    };
    let root=flags&((1<<35)|(1<<36))!=0;
    let accounted=crate::construction::account_mode()? || root;
    if accounted && crate::fsd::active(){crate::fsd::enable_private_channel()?;}
    if !accounted && (control.as_ref().is_some_and(|control|control.is_deferred())
        || foreground.as_ref().is_some_and(|foreground|foreground.is_deferred())
        || net.as_ref().is_some_and(|net|net.is_deferred()) || terminal.as_ref().is_some_and(|terminal|terminal.is_deferred())){return Err(-38);}
    let accounted_plan=if accounted{Some(crate::fsd::plan_accounted_child(root,(request.cwd_length!=0).then_some(child_cwd.as_slice()))?)}else{None};
    let nofs=matches!(accounted_plan,Some(crate::fsd::Plan::NoFs));
    if accounted && (control.as_ref().is_some_and(|control|!control.is_deferred()) || foreground.as_ref().is_some_and(|foreground|!foreground.is_deferred()) || net.as_ref().is_some_and(|net|!net.can_attach_accounted())
        || terminal.as_ref().is_some_and(|terminal|!terminal.is_deferred())
        || (!nofs && BLOCK.load(Ordering::Relaxed)!=0)){return Err(-38);}
    let flags=if accounted && nofs{flags|(1<<37)}else{flags};
    let mut terminal_handle = terminal.as_ref().map(|t| t.handle).unwrap_or_else(|| {
        if request.stdio.iter().any(|mode| matches!(*mode, STDIO_INHERIT | STDIO_PARENT_STDOUT | STDIO_PARENT_STDERR)) { crate::terminal::handle() } else { 0 }
    });
    // The accounted plan is already chosen; the legacy plan is read without
    // asking the server. An accounted child never gets the read-only view.
    let (planned_nofs,planned_channels)=match &accounted_plan{Some(_)=>(nofs,0),None=>crate::fsd::peek_child_ends()};
    let predicted=VectorShape{
        display: display.is_some(),
        view:!accounted && !planned_nofs && BLOCK.load(Ordering::Relaxed)!=0,channels:planned_channels,
        control:control.is_some(),foreground:foreground.is_some(),terminal:terminal.is_some() || terminal_handle!=0,
        nets:net.as_ref().map_or(0,|net|net.pairs().len()),diagnostics:diagnostics!=0,
        escrow:matches!(accounted_plan,Some(crate::fsd::Plan::Escrow(_))),
    };
    let mut record = alloc::vec![0u8; MAX_STARTUP];
    preflight(request,&predicted,&args,&env,&child_cwd,path,&mut record)?;
    // An explicit cwd, through the view the child will get (sshd's control
    // view deliberately cannot see a session's /home/operator, so a Slot is
    // asked on the slot), before any construct, pipe or DERIVE.
    validate_child_cwd(accounted_plan.as_ref(), &child_cwd, request.cwd_length != 0 && !matches!(accounted_plan, Some(crate::fsd::Plan::Escrow(_))))?;
    let mut image = crate::storage::ImageFile::open(path).map_err(image_error)?;
    // The executable's basename, for the operator only (never identity).
    let label_record = if display_labels_supported() { display_label::record_for_path(path) } else { None };
    let label = label_record.as_ref().map_or(0, |record| record.as_ptr() as u64);

    let prefix=if accounted{Some(crate::staged_image::ImagePrefix::read(&mut image).map_err(image_error)?)}else{None};
    let count=5+usize::from(display.is_some())+usize::from(terminal.is_some() || terminal_handle!=0)+usize::from(diagnostics!=0)+2*usize::from(control.is_some())+2*usize::from(foreground.is_some())+2*net.as_ref().map_or(0,|net|net.pairs().len());
    let constructed=prefix.as_ref().map(|prefix|Created::begin(prefix.header(),prefix.length(),count,flags,label,rights).map_err(image_error)).transpose()?;
    let mut owned = Owned(Vec::new());
    let (startup_reader, startup_writer) = pipe(&mut owned,constructed.as_ref(),1)?;
    if accounted && let Some(control)=control.as_deref_mut(){
        let token=constructed.as_ref().and_then(|created|created.token).ok_or(-116)?;
        control.materialize(token)?;
    }
    if accounted{
        let token=constructed.as_ref().and_then(|created|created.token).ok_or(-116)?;
        if let Some(foreground)=foreground.as_deref_mut(){foreground.materialize(token)?;}
        if let Some(net)=net.as_deref_mut(){net.materialize(token)?;}
        if let Some(terminal)=terminal{terminal.materialize(token)?;terminal_handle=terminal.handle;}
    }
    // Each stream: the end the child gets, and the end this process keeps.
    let mut child_ends = [0u64; 3];
    let mut parent_ends = [0u64; 3];
    let mut close_after_start = [false; 3];
    let merge = MERGE_OUTPUT.load(Ordering::Relaxed) && request.stdio[1] == STDIO_PIPE && request.stdio[2] == STDIO_PIPE;
    for (stream, &mode) in request.stdio.iter().enumerate() {
        if stream == 2 && merge {
            // stdout's writer again; this process keeps no stderr end.
            child_ends[2] = child_ends[1];
            continue;
        }
        let inherited = match (stream, mode) {
            // Copied below as the stream's direction only (read for stdin,
            // write for output); the kernel refuses a right the end lacks.
            (_, STDIO_HANDLE) if request.handles[stream] != 0 => request.handles[stream],
            (_, STDIO_HANDLE) => return Err(SPAWN_INVALID),
            (0, STDIO_INHERIT) => INPUT.load(Ordering::Relaxed),
            (0, _) => 0,
            (_, STDIO_INHERIT) => own_output(if stream == 1 { STDIO_PARENT_STDOUT } else { STDIO_PARENT_STDERR }),
            (_, STDIO_PARENT_STDOUT | STDIO_PARENT_STDERR) => own_output(mode),
            _ => 0,
        };
        if inherited != 0 {
            child_ends[stream] = inherited;
            continue;
        }
        if !matches!(mode, STDIO_NULL | STDIO_PIPE | STDIO_INHERIT) {
            return Err(SPAWN_INVALID);
        }
        // Piped, null, or an inherited stdin this process does not have:
        // a pipe. Null stdin loses its writer once the child runs (EOF);
        // null output keeps a reader the caller drains and discards.
        let (reader, writer) = pipe(&mut owned,constructed.as_ref(),0)?;
        if stream == 0 {
            child_ends[0] = reader;
            parent_ends[0] = writer;
            close_after_start[0] = mode != STDIO_PIPE;
        } else {
            child_ends[stream] = writer;
            parent_ends[stream] = reader;
        }
    }
    let plan = match accounted_plan{Some(plan)=>plan,None=>crate::fsd::plan_child()?};
    let channel_ends = plan.ends();
    let block = BLOCK.load(Ordering::Relaxed);
    let view = if block != 0 && !matches!(plan, crate::fsd::Plan::NoFs) {
        match duplicate(block, RIGHT_READ) {
            Ok(view) => owned.keep(view),
            Err(code) => {
                crate::fsd::child_failed(&plan);
                return Err(code);
            }
        }
    } else {
        0
    };

    let escrow=match &plan{crate::fsd::Plan::Escrow(selection)=>Some(selection),_=>None};
    let shape=VectorShape{
        display: display.is_some(),
        view:view!=0,channels:channel_ends.len(),control:control.is_some(),foreground:foreground.is_some(),terminal:terminal_handle!=0,
        nets:net.as_ref().map_or(0,|net|net.pairs().len()),diagnostics:diagnostics!=0,escrow:escrow.is_some(),
    };
    let mut copies: Vec<[u64; 3]> = Vec::with_capacity(6);
    copies.push([startup_reader, RIGHT_READ, 0]);
    copies.push([child_ends[0], RIGHT_READ, 0]);
    copies.push([child_ends[1], RIGHT_WRITE, 0]);
    copies.push([child_ends[2], RIGHT_WRITE, 0]);
    if view != 0 {
        copies.push([view, RIGHT_READ, 0]);
    }
    for &(request, reply) in &channel_ends {
        copies.push([request, RIGHT_WRITE, 0]);
        copies.push([reply, RIGHT_READ, 0]);
    }
    if let Some(control) = control {
        copies.push([control.events, RIGHT_READ, 0]);
        copies.push([control.requests, RIGHT_WRITE, 0]);
    }
    if let Some((handle, rights)) = display {
        copies.push([handle, u64::from(rights), 0]);
    }
    // Restricted foreground endpoints are delegated only by an explicit
    // one-spawn arm; OWN is never consulted here.
    if let Some(foreground) = foreground {
        copies.push([foreground.events, RIGHT_READ, 0]);
        copies.push([foreground.requests, RIGHT_WRITE, 0]);
    }

    if terminal_handle != 0 {
        copies.push([terminal_handle, RIGHT_READ, 0]);
    }
    // Clock-owner authority is deliberately not inherited; only root init
    // delegates role22 to the exact trusted owner.
    // #225 request channels: only an explicit one-spawn arm, never OWN.
    for &(requests, replies) in net.map(|n| n.pairs()).unwrap_or(&[]) {
        copies.push([requests, RIGHT_WRITE, 0]);
        copies.push([replies, RIGHT_READ, 0]);
    }
    if diagnostics!=0 {
        copies.push([diagnostics,RIGHT_READ,0]);
    }
    copies.push([child_ends[1], RIGHT_WRITE, COPY_CONSOLE]);
    let ordinary_copies = copies.len();
    if !accounted {
        append_process_rights(&mut copies, launch_profile);
    }
    let process_records = copies.len() - ordinary_copies;

    // Construct reserves an escrow child's two FSD positions immediately
    // before the final console; ordinary copies never carry an FSD capability.
    let (roles, vector) = shape.roles();
    let encoded = if vector + process_records == copies.len() + if escrow.is_some() { 2 } else { 0 } {
        encode_startup(&roles, args.iter().copied(), env.iter().copied(), &child_cwd, path, vector, &mut record).map_err(startup_error)
    } else {
        Err(SPAWN_INVALID)
    };
    let length = match encoded {
        Ok(length) => length,
        Err(code) => {
            crate::fsd::child_failed(&plan);
            return Err(code);
        }
    };

    let mut staging = KernelStaging { copies: &copies, flags, constructed, escrow, label };
    let spawned=match prefix {
        Some(prefix)=>prefix.spawn(&mut image,&mut staging),
        None=>crate::staged_image::spawn(&mut image,&mut staging),
    };
    let child = match spawned.map_err(image_error) {
        Ok(child) => child,
        Err(code) => {
            crate::fsd::child_failed(&plan);
            return Err(code);
        }
    };
    drop(image);
    // The child holds this copy now. Free it before FSD records its WAIT
    // holder: successful spawn needed one slot and used it for `child`,
    // so this guarantees another slot in the single-threaded runtime.
    owned.close(startup_reader);
    crate::fsd::child_started(&plan, child);
    // The child holds its own copies now.
    for stream in 0..3 {
        if parent_ends[stream] != 0 {
            owned.close(child_ends[stream]);
        }
    }
    if view != 0 {
        owned.close(view);
    }
    for (stream, close) in close_after_start.iter().enumerate() {
        if *close {
            owned.close(parent_ends[stream]);
            parent_ends[stream] = 0;
        }
    }
    let written = crate::startup_delivery::write(startup_writer, &record[..length]);
    owned.close(startup_writer);
    let mut info = [0u64; 4];
    let identified = unsafe { syscall3(SYS_INFO, child, info.as_mut_ptr() as u64, 0) };
    if written < 0 || identified < 0 {
        // A real child is already published, including when late delivery
        // completed. A pipeline scope keeps it through the intent barrier.
        let error = if written < 0 { written } else { identified };
        if crate::construction::retain_failed_start(child, error) { return Err(error); }
        unsafe { syscall3(SYS_KILL, child, 0, 0) };
        let mut outcome = [0u64; 4];
        let reaped = unsafe { syscall3(SYS_WAIT, child, outcome.as_mut_ptr() as u64, 0) };
        if reaped >= 0 { crate::fsd::child_reaped(child); }
        return Err(if written < 0 { written } else { identified });
    }
    let [stdin, stdout, stderr] = parent_ends;
    for end in parent_ends {
        if end != 0 {
            owned.release(end);
        }
    }
    Ok([IMAGE_CHILD | child, info[0], stdin, stdout, stderr])
}

/// The operator-only basename record for `path`, when the kernel takes
/// one (the resumable spawn sends the same record as `spawn`).
#[cfg(not(target_os = "linux"))]
type LabelRecord = Option<[u8; display_label::RECORD_BYTES]>;
#[cfg(not(target_os = "linux"))]
fn label_for(path: &[u8]) -> LabelRecord {
    display_labels_supported().then(|| display_label::record_for_path(path)).flatten()
}

#[cfg(not(target_os = "linux"))]
#[path = "pending_spawn.rs"]
mod pending;
#[cfg(not(target_os = "linux"))]
pub(crate) fn resumable_outstanding() -> bool { pending::outstanding() }
/// After an in-place rebind of this process's own file-server channel
/// (`fsd::rebind_private_channel`): settle and resume a fenced resumable
/// construction from the server's record (lane fsd-release).
#[cfg(not(target_os = "linux"))]
pub fn resumable_rebound() { pending::rebound() }
#[cfg(not(target_os = "linux"))]
pub(crate) fn resumable_server_handles() -> Vec<u64> { pending::server_handles() }
#[cfg(target_os = "linux")]
fn resumable_outstanding() -> bool { false }

/// `accounted_plan` is the accounted child's selected plan; None: the legacy
/// plan, not yet taken.
fn validate_child_cwd(accounted_plan: Option<&crate::fsd::Plan>, directory: &[u8], explicit: bool) -> Result<(), i64> {
    // Inherited cwd remains the existing logical label, even for nofs children.
    if !explicit {
        return Ok(());
    }
    let kind = match accounted_plan {
        Some(plan) => crate::fsd::child_cwd_kind(plan, directory),
        None => crate::fsd::planned_child_cwd_kind(directory),
    }
        .or_else(|| crate::storage::stat_kind(directory));
    match kind {
        Some(Ok(absd_fs::Kind::Dir)) => Ok(()),
        Some(Ok(_)) => Err(SPAWN_NOT_A_DIRECTORY),
        Some(Err(code)) => Err(code),
        None if directory == b"/" => Ok(()),
        None => Err(-2),
    }
}

/// `wait` for an image child: 1 with `*record` set to the kernel's outcome
/// record (`absd_broker::outcome`) once it has ended (and is reaped: the
/// kernel closes the process handle); 0 when `nonblocking` and it has not
/// ended within one tick, or at once under [`poll_nonblocking_waits`].
pub(crate) fn wait(token: u64, nonblocking: bool, record: &mut [u64; 4]) -> i64 {
    let handle = token & !IMAGE_CHILD;
    *record = [0; 4];
    if crate::construction::intent_mode() { return -22; }
    if nonblocking && still_running(handle) { return 0; }
    let timeout = u64::from(nonblocking);
    let result = unsafe { syscall3(SYS_WAIT, handle, record.as_mut_ptr() as u64, timeout) };
    match result {
        ERROR_TIMEOUT if nonblocking => 0,
        result if result < 0 => result,
        _ => {
            crate::fsd::child_reaped(handle);
            1
        }
    }
}

/// [`wait`] through `wait_outcome_pc` (#231): `*record` gains the faulting
/// PC as a fifth word. 1 with the PC, 3 with the `wait` record alone (a
/// kernel predating the call; the fifth word is zero), 0 and errors as
/// [`wait`]. Only -38 falls back, and it latches for the process.
/// Once this process has found a kernel with crash records, the wait is
/// `wait_crash_record` instead, so an opted-in child's registers survive its
/// reap ([`last_crash_record`]); its first five words are the same record.
pub(crate) fn wait_pc(token: u64, nonblocking: bool, record: &mut [u64; crate::outcome_pc::OUTCOME_PC_BYTES / 8]) -> i64 {
    let handle = token & !IMAGE_CHILD;
    *record = [0; 5];
    if crate::construction::intent_mode() { return -22; }
    if nonblocking && still_running(handle) { return 0; }
    let timeout = u64::from(nonblocking);
    if crate::crash_record::SUPPORT.known() {
        let mut full = [0u64; crate::crash_record::WORDS];
        let result = unsafe { syscall3(crate::crash_record::SYS_WAIT_CRASH_RECORD, handle, full.as_mut_ptr() as u64, timeout) };
        return match result {
            ERROR_TIMEOUT if nonblocking => 0,
            result if result < 0 => result,
            pid => {
                crate::fsd::child_reaped(handle);
                record.copy_from_slice(&full[..5]);
                crate::crash_record::LAST.keep(pid as u64, &full);
                1
            }
        };
    }
    let at = record.as_mut_ptr() as u64;
    let (result, pc) = crate::outcome_pc::LATCH.wait(
        || unsafe { syscall3(crate::outcome_pc::SYS_WAIT_OUTCOME_PC, handle, at, timeout) },
        || unsafe { syscall3(SYS_WAIT, handle, at, timeout) },
    );
    match result {
        ERROR_TIMEOUT if nonblocking => 0,
        result if result < 0 => result,
        _ => {
            crate::fsd::child_reaped(handle);
            if pc { 1 } else { 3 }
        }
    }
}

static POLLED_WAITS: AtomicBool = AtomicBool::new(false);

/// Whether this process's nonblocking child waits are polls (#263). Off (the
/// default), each is the kernel's one-tick timed wait, which takes a tick or
/// two when the child is still running; loops that only make that wait are
/// paced by it. On, a child that `info` reports as not ended costs no wait:
/// 0 comes back at once, and the caller paces itself. An ended child is
/// reaped by the same wait as before, which then returns without waiting.
pub fn poll_nonblocking_waits(on: bool) {
    POLLED_WAITS.store(on, Ordering::Relaxed);
}

/// Under [`poll_nonblocking_waits`], whether `info` shows the child has not
/// ended. An `info` error is not an answer: the wait is made and reports it.
fn still_running(handle: u64) -> bool {
    if !POLLED_WAITS.load(Ordering::Relaxed) { return false; }
    let mut info = [0u64; 4];
    let result = unsafe { syscall3(SYS_INFO, handle, info.as_mut_ptr() as u64, 0) };
    result >= 0 && info[3] != INFO_STATE_TERMINAL
}

/// `Child::kill` for an image child: the kernel ends it at once.
#[unsafe(no_mangle)]
pub extern "C" fn __absd_std_process_kill(token: u64) -> i64 {
    if token & IMAGE_CHILD == 0 {
        return crate::broker::SPAWN_NO_BROKER;
    }
    crate::construction::kill_owned_image(token & !IMAGE_CHILD)
}

/// Explicit intent-only hook used by the ABSD ChildExt cleanup path.
#[unsafe(no_mangle)]
pub extern "C" fn __absd_std_process_end_intent(token: u64) -> i64 {
    if token & IMAGE_CHILD == 0 { return crate::broker::SPAWN_NO_BROKER; }
    match crate::construction::request_end_owned(token & !IMAGE_CHILD) {
        Ok(()) => 0, Err(error) => error,
    }
}
