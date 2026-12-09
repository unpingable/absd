//! #234: a resumable accounted spawn for an owner whose event loop must
//! keep running (sshd). `begin` does everything that is not a wait: it
//! spends the one-shot child flags, root origin and the armed session,
//! terminal, foreground and network intents, admits, validates, copies
//! the request into owned buffers, selects the plan and captures the
//! merge flag, all before the first request is written. The stages are
//! `spawn_stages`; this module is their kernel and file-server side.
//!
//! One job per process, addressed by a generation. A second begin while a
//! job is unretired is refused with -11 and spends nothing. The ordinary
//! synchronous `spawn` is unchanged.
use super::*;
use crate::spawn_stages::{Construction, Delivery, Exchange, Ops, Poll, Request, Retirement};
use absd_fsd::proto::{Frame, op};
use core::cell::UnsafeCell;

struct Job {
    generation: u64,
    construction: Construction,
    ops: KernelOps,
    /// The caller dropped its handle: retire, then free the slot.
    orphaned: bool,
}
struct Slot(UnsafeCell<(u64, Option<Job>)>);
// ABSD runs this process single-threaded and the hooks never re-enter.
unsafe impl Sync for Slot {}
static SLOT: Slot = Slot(UnsafeCell::new((0, None)));
fn slot() -> &'static mut (u64, Option<Job>) { unsafe { &mut *SLOT.0.get() } }

struct KernelOps {
    path: Vec<u8>,
    stdio: [u32; 3],
    flags: u64,
    rights: u64,
    merge: bool,
    label_record: LabelRecord,
    control: Option<crate::session::ChildEnds>,
    terminal: Option<crate::terminal::Child>,
    foreground: Option<crate::foreground::ChildEnds>,
    net: Option<crate::netchan::ChildEnds>,
    plan: crate::fsd::Plan,
    created: Option<Created>,
    owned: Owned,
    copies: Vec<[u64; 3]>,
    /// The startup record `prepare` encoded before anything was
    /// constructed, its vector, and the inherited terminal and diagnostics
    /// handles it was encoded for (startup_layout.rs); attach sends these
    /// bytes unchanged and construct copies exactly these handles.
    layout: crate::startup_layout::Layout,
    delivered: usize,
    startup: (u64, u64),
    child_ends: [u64; 3],
    parent_ends: [u64; 3],
    close_after_start: [bool; 3],
}

/// `begin`: everything but the waits. Refusals spend the intents, as the
/// synchronous hook's do.
fn prepare(request: &RawSpawn) -> Result<KernelOps, i64> {
    let flags = take_child_flags();
    let mut control = crate::session::take_next();
    let mut terminal = crate::terminal::take_next();
    let mut foreground = crate::foreground::take_next();
    let mut net = crate::netchan::take_next();
    let prepared = (|| {
        crate::construction::admit()?;
        // Post-publication failure must have a non-blocking owner.
        if !crate::construction::scope_active() { return Err(-22); }
        let path = unsafe { bytes(request.path, request.path_length) }.to_vec();
        if path.is_empty() || path.contains(&0) { return Err(SPAWN_INVALID); }
        if !path.contains(&b'/') { return Err(SPAWN_NO_PATH_SEARCH); }
        let rights = profile_rights(LaunchProfile::for_path(&path))?;
        let args: Vec<Vec<u8>> = unsafe { pairs(request.args, request.argc) }.iter().map(|a| a.to_vec()).collect();
        let env: Vec<Vec<u8>> = unsafe { pairs(request.env, request.envc) }.iter().map(|e| e.to_vec()).collect();
        for entry in &env {
            if entry.iter().position(|&byte| byte == b'=').is_none_or(|end| end == 0) { return Err(SPAWN_BAD_ENVIRONMENT); }
        }
        // A caller's pipe end held across loop passes would need its own
        // ownership rule; the one consumer (sshd) uses pipes only.
        if request.stdio.iter().any(|&mode| !matches!(mode, STDIO_NULL | STDIO_PIPE | STDIO_INHERIT | STDIO_PARENT_STDOUT | STDIO_PARENT_STDERR)) {
            return Err(SPAWN_INVALID);
        }
        let child_cwd = match unsafe { bytes(request.cwd, request.cwd_length) } {
            b"" => cwd::get().to_vec(),
            given => cwd::normalize(given),
        };
        let root = flags & ((1 << 35) | (1 << 36)) != 0;
        let accounted = crate::construction::account_mode()? || root;
        // Only the accounted construction is resumable; legacy stays synchronous.
        if !accounted || !crate::fsd::active() { return Err(-38); }
        crate::fsd::enable_private_channel()?;
        let plan = crate::fsd::plan_accounted_child(root, (request.cwd_length != 0).then_some(child_cwd.as_slice()))?;
        let nofs = matches!(plan, crate::fsd::Plan::NoFs);
        if control.as_ref().is_some_and(|c| !c.is_deferred()) || foreground.as_ref().is_some_and(|f| !f.is_deferred())
            || net.as_ref().is_some_and(|n| !n.can_attach_accounted()) || terminal.as_ref().is_some_and(|t| !t.is_deferred())
            || cfg!(feature = "native-pcm-delegate") || (!nofs && BLOCK.load(Ordering::Relaxed) != 0) {
            return Err(-38);
        }
        let flags = if nofs { flags | (1 << 37) } else { flags };
        let label_record = label_for(&path);
        // Captured now, never re-read after a wait (#234 finding 4).
        let merge = MERGE_OUTPUT.load(Ordering::Relaxed) && request.stdio[1] == STDIO_PIPE && request.stdio[2] == STDIO_PIPE;
        // The spawn preflight's rule on this path too: every refusal the
        // request decides (sizes, counts, NUL bytes, duplicate keys) happens
        // here, before any Created, pipe or FSD request. The record is
        // encoded once, for the vector this shape fixes, and kept.
        let captured = crate::startup_layout::Captured {
            stdio: request.stdio, live_terminal: crate::terminal::handle(), live_diagnostics: crate::diagnostics_handle(),
            control: control.is_some(), foreground: foreground.is_some(), terminal_intent: terminal.is_some(),
            nets: net.as_ref().map_or(0, |net| net.pairs().len()), escrow: matches!(plan, crate::fsd::Plan::Escrow(_)),
            args: &args, env: &env, cwd: &child_cwd, path: &path,
            // The synchronous spawn's checks (process.rs), shared: stream
            // modes and parent output, and an explicit cwd through the view
            // the child will get (an escrow child's cwd is the server's, at
            // RESERVE), so a resumable spawn refuses as `spawn` does.
            stdio_verdict: preflight_stdio(request),
            cwd_verdict: validate_child_cwd(Some(&plan), &child_cwd,
                request.cwd_length != 0 && !matches!(plan, crate::fsd::Plan::Escrow(_))),
        };
        crate::startup_layout::begin_job(&captured, |layout| KernelOps {
            path: path.clone(), stdio: request.stdio, flags, rights, merge, label_record,
            control: None, terminal: None, foreground: None, net: None, plan,
            created: None, owned: Owned(Vec::new()), copies: Vec::new(), layout, delivered: 0,
            startup: (0, 0), child_ends: [0; 3], parent_ends: [0; 3], close_after_start: [false; 3],
        })
    })();
    crate::fsd::cancel_next_child();
    match prepared {
        Ok(mut ops) => {
            (ops.control, ops.terminal, ops.foreground, ops.net) = (control.take(), terminal.take(), foreground.take(), net.take());
            Ok(ops)
        }
        Err(code) => { crate::construction::refused(); Err(code) }
    }
}

impl Ops for KernelOps {
    fn now(&mut self) -> u64 { crate::ticks() }
    fn begin(&mut self, request: Request, deadline: u64) -> Result<(), i64> {
        let frame = match request {
            Request::Open => Frame::request(op::OPEN).u32(1).bytes(&cwd::resolve(&self.path)),
            Request::Fstat(handle) => Frame::request(op::FSTAT).u64(handle),
            Request::ReadAt { handle, offset, length } => Frame::request(op::READ_AT).u64(handle).u64(offset).u32(length),
            Request::Reserve(token) => match &self.plan {
                crate::fsd::Plan::Escrow(selection) => crate::fsd::reserve_frame(token, selection)?,
                // A NoFs child has no lease: commit needs no request.
                _ => return Err(-38),
            },
            Request::Close(handle) => Frame::request(op::CLOSE).u64(handle),
            Request::Custody(_) => Frame::request(op::LEASE_CUSTODY),
        };
        crate::fsd::resumable_begin(frame, deadline)
    }
    fn step(&mut self) -> Exchange { convert(crate::fsd::resumable_step()) }
    fn reconcile(&mut self) -> Exchange { convert(crate::fsd::resumable_reconcile()) }
    fn construct(&mut self, header: &[u8], length: u64) -> Result<u64, i64> {
        let terminal_handle = self.terminal.as_ref().map(|t| t.handle).unwrap_or(self.layout.inherited_terminal);
        let diagnostics = self.layout.diagnostics;
        let count = 5 + usize::from(self.terminal.is_some() || terminal_handle != 0) + usize::from(diagnostics != 0)
            + 2 * usize::from(self.control.is_some()) + 2 * usize::from(self.foreground.is_some())
            + 2 * self.net.as_ref().map_or(0, |net| net.pairs().len());
        let label = self.label_record.as_ref().map_or(0, |record| record.as_ptr() as u64);
        // Created's drop aborts it on every refusal below.
        let created = Created::begin(header, length, count, self.flags, label, self.rights).map_err(image_error)?;
        let token = created.token.ok_or(-116i64)?;
        let (startup_reader, startup_writer) = pipe(&mut self.owned, Some(&created), 1)?;
        if let Some(control) = self.control.as_mut() { control.materialize(token)?; }
        if let Some(foreground) = self.foreground.as_mut() { foreground.materialize(token)?; }
        if let Some(net) = self.net.as_mut() { net.materialize(token)?; }
        if let Some(terminal) = self.terminal.as_mut() { terminal.materialize(token)?; }
        for (stream, &mode) in self.stdio.iter().enumerate() {
            if stream == 2 && self.merge { self.child_ends[2] = self.child_ends[1]; continue; }
            let inherited = match (stream, mode) {
                (0, STDIO_INHERIT) => INPUT.load(Ordering::Relaxed),
                (0, _) => 0,
                (_, STDIO_INHERIT) => own_output(if stream == 1 { STDIO_PARENT_STDOUT } else { STDIO_PARENT_STDERR }),
                (_, STDIO_PARENT_STDOUT | STDIO_PARENT_STDERR) => own_output(mode),
                _ => 0,
            };
            if inherited != 0 { self.child_ends[stream] = inherited; continue; }
            if !matches!(mode, STDIO_NULL | STDIO_PIPE | STDIO_INHERIT) { return Err(SPAWN_INVALID); }
            let (reader, writer) = pipe(&mut self.owned, Some(&created), 0)?;
            if stream == 0 {
                self.child_ends[0] = reader; self.parent_ends[0] = writer; self.close_after_start[0] = mode != STDIO_PIPE;
            } else {
                self.child_ends[stream] = writer; self.parent_ends[stream] = reader;
            }
        }
        // Accounted children never get a view or a channel through the
        // ordinary copies (process.rs spawn).
        // In the layout's role order, from the handles prepare captured (startup_layout::copies).
        let copies = crate::startup_layout::copies(&self.layout, &crate::startup_layout::Made {
            startup_reader, child_ends: self.child_ends,
            control: self.control.as_ref().map(|c| (c.events, c.requests)),
            foreground: self.foreground.as_ref().map(|f| (f.events, f.requests)),
            terminal_intent: self.terminal.as_ref().map(|t| t.handle),
            nets: self.net.as_ref().map(|n| n.pairs()).unwrap_or(&[]),
            escrow: matches!(self.plan, crate::fsd::Plan::Escrow(_)),
        })?;
        let request = [copies.as_ptr() as u64, copies.len() as u64];
        match unsafe { syscall3(SYS_SPAWN_ATTACH, token, request.as_ptr() as u64, 0) } {
            0 => {}
            error if error < 0 => return Err(image_error(error)),
            _ => return Err(-38),
        }
        self.copies = copies;
        self.startup = (startup_reader, startup_writer);
        self.created = Some(created);
        Ok(token)
    }
    fn load(&mut self, token: u64, offset: u64, bytes: &[u8]) -> Result<(), i64> {
        let request = [offset, bytes.as_ptr() as u64, bytes.len() as u64];
        result(unsafe { syscall3(SYS_SPAWN_LOAD, token, request.as_ptr() as u64, 0) }).map(|_| ()).map_err(image_error)
    }
    fn reserves(&self) -> bool { matches!(self.plan, crate::fsd::Plan::Escrow(_)) }
    fn commit(&mut self, token: u64, reserve: &[u8]) -> Result<u64, i64> {
        let child = match self.plan {
            crate::fsd::Plan::Escrow(_) => crate::fsd::commit_reserved(token, reserve)?,
            _ => result(unsafe { syscall3(SYS_SPAWN_COMMIT, token, 0, 0) }).map_err(image_error)?,
        };
        if let Some(created) = self.created.as_mut() { created.token = None; }
        Ok(child)
    }
    fn abort(&mut self, _: u64) {
        if let Some(created) = self.created.as_mut() { created.abort(); }
    }
    fn published(&mut self, child: u64) {
        self.owned.close(self.startup.0);
        crate::fsd::child_started(&self.plan, child);
        for stream in 0..3 {
            if self.parent_ends[stream] != 0 { self.owned.close(self.child_ends[stream]); }
        }
        for stream in 0..3 {
            if self.close_after_start[stream] { self.owned.close(self.parent_ends[stream]); self.parent_ends[stream] = 0; }
        }
    }
    /// One write of at most 256 bytes, made only when `pipe_info` shows
    /// room, so the transfer's one-tick bound is never waited out.
    fn deliver(&mut self) -> Result<Delivery, i64> {
        if self.delivered >= self.layout.record.len() { return Ok(Delivery::Done); }
        let room = crate::fsd::pipe_info(self.startup.1)?[1] as usize;
        if room == 0 { return Ok(Delivery::Idle); }
        let count = (self.layout.record.len() - self.delivered).min(room).min(256);
        let bytes = &self.layout.record[self.delivered..self.delivered + count];
        let request = [bytes.as_ptr() as u64, count as u64, 1];
        let written = unsafe { syscall3(21, self.startup.1, request.as_ptr() as u64, 1) };
        if written == -110 { return Ok(Delivery::Idle); }
        if written < 0 { return Err(written); }
        if written == 0 || written as usize > count { return Err(-5); }
        self.delivered += written as usize;
        Ok(if self.delivered == self.layout.record.len() { Delivery::Done } else { Delivery::Moved })
    }
    fn identify(&mut self, child: u64) -> Result<[u64; 5], i64> {
        self.owned.close(self.startup.1);
        let mut info = [0u64; 4];
        let identified = unsafe { syscall3(SYS_INFO, child, info.as_mut_ptr() as u64, 0) };
        if identified < 0 { return Err(identified); }
        // The parent ends stay owned until `complete` hands them over: a
        // ready child cancelled before that closes them with this job.
        let [stdin, stdout, stderr] = self.parent_ends;
        Ok([IMAGE_CHILD | child, info[0], stdin, stdout, stderr])
    }
    fn retain_failed(&mut self, child: u64, error: i64) {
        // begin requires an open scope, so custody is always taken here.
        if !crate::construction::retain_failed_start(child, error) {
            unsafe { syscall3(SYS_KILL, child, 0, 0) };
        }
    }
}

fn convert(step: absd_fsd::exact_exchange::Step) -> Exchange {
    match step {
        absd_fsd::exact_exchange::Step::Moved => Exchange::Moved,
        absd_fsd::exact_exchange::Step::Idle => Exchange::Idle,
        absd_fsd::exact_exchange::Step::Done(result) => Exchange::Done(result),
    }
}

fn retirement_code(retirement: Option<Retirement>) -> i64 {
    match retirement {
        None => -1,
        Some(Retirement::Retiring) => 0,
        Some(Retirement::NothingStarted) => 1,
        Some(Retirement::Aborted) => 2,
        Some(Retirement::AbortedFsdUnreconciled) => 3,
        Some(Retirement::PublishedFailedStart) => 4,
        Some(Retirement::FencedUnconfirmed) => 5,
    }
}

/// Free the slot of a job whose retirement is complete with evidence.
fn release_if_settled() {
    let slot = slot();
    if let Some(job) = slot.1.as_ref()
        && job.construction.retirement().is_some() && job.construction.settled() {
            slot.1 = None;
        }
}

/// The own channel was replaced in place (lane fsd-release): settle a
/// fenced retirement from the rebind's record and resume it.
pub(crate) fn rebound() {
    if let Some(job) = slot().1.as_mut() {
        // Only a fenced retirement takes the settlement here; an unreconciled
        // request takes it through its own reconcile step.
        if job.construction.fenced() { job.construction.rebound(crate::fsd::take_rebind_outcome()); }
        job.construction.poll(&mut job.ops);
    }
}

/// Server handles the job will close itself.
pub(crate) fn server_handles() -> Vec<u64> {
    slot().1.as_ref().map_or(Vec::new(), |job| job.construction.server_handles())
}

/// Whether a resumable construction or its retirement holds the slot. The
/// synchronous spawn hook refuses while it does (one construction per process).
pub(crate) fn outstanding() -> bool { slot().1.is_some() }

fn job(generation: u64) -> Result<&'static mut Job, i64> {
    match slot().1.as_mut() {
        Some(job) if job.generation == generation && !job.orphaned => Ok(job),
        _ => Err(-116),
    }
}

/// Start a resumable spawn; a generation (> 0) or a refusal.
#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_process_spawn_pending_begin(request: *const RawSpawn, ticks: u64) -> i64 {
    // An orphaned job is retired first; an unretired one refuses, spending nothing.
    if let Some(job) = slot().1.as_mut() {
        if job.orphaned { job.construction.poll(&mut job.ops); }
        release_if_settled();
        if slot().1.is_some() { return -11; }
    }
    if ticks == 0 { return -22; }
    let ops = match prepare(unsafe { &*request }) { Ok(ops) => ops, Err(code) => return code };
    let slot = slot();
    slot.0 = slot.0.wrapping_add(1).max(1);
    slot.1 = Some(Job { generation: slot.0, construction: Construction::new(crate::ticks(), ticks), ops, orphaned: false });
    slot.0 as i64
}

/// 0 pending, 1 pending and moved, 2 ready; a refusal is reported once
/// (then the job retires and reports 0 until it is settled).
#[unsafe(no_mangle)]
pub extern "C" fn __absd_std_process_spawn_pending_poll(generation: u64) -> i64 {
    let job = match job(generation) { Ok(job) => job, Err(code) => return code };
    match job.construction.poll(&mut job.ops) {
        Poll::Pending { moved } => i64::from(moved),
        Poll::Ready => 2,
        // As the synchronous hook: a refused start fails its scope.
        Poll::Failed(code) => { crate::construction::refused(); image_error(code) }
    }
}

/// After a 2 from poll: the synchronous hook's `out`, and the slot is free.
#[allow(clippy::missing_safety_doc)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __absd_std_process_spawn_pending_complete(generation: u64, out: *mut [u64; 5]) -> i64 {
    let job = match job(generation) { Ok(job) => job, Err(code) => return code };
    match job.construction.complete() {
        Ok(ends) => {
            for end in &ends[2..] { if *end != 0 { job.ops.owned.release(*end); } }
            unsafe { *out = ends };
            slot().1 = None;
            0
        }
        Err(code) => code,
    }
}

/// Initiate retirement (idempotent); the retirement state, as
/// `__absd_std_process_spawn_pending_retirement`.
#[unsafe(no_mangle)]
pub extern "C" fn __absd_std_process_spawn_pending_cancel(generation: u64) -> i64 {
    let job = match job(generation) { Ok(job) => job, Err(code) => return code };
    job.construction.cancel(&mut job.ops);
    crate::construction::refused();
    let code = retirement_code(job.construction.retirement());
    release_if_settled();
    code
}

/// -1 not retiring, 0 retiring, 1 nothing started, 2 aborted, 3 the file
/// server has not answered (new construction refused), 4 published child
/// in failed-start custody, 5 the channel fenced with release unconfirmed.
/// A settled state frees the slot.
#[unsafe(no_mangle)]
pub extern "C" fn __absd_std_process_spawn_pending_retirement(generation: u64) -> i64 {
    let job = match job(generation) { Ok(job) => job, Err(code) => return code };
    if job.construction.retirement().is_some() { job.construction.poll(&mut job.ops); }
    let code = retirement_code(job.construction.retirement());
    release_if_settled();
    code
}

/// The caller's handle is gone. Retirement is initiated without waiting;
/// a later begin finishes it before admitting another job.
#[unsafe(no_mangle)]
pub extern "C" fn __absd_std_process_spawn_pending_drop(generation: u64) {
    if let Ok(job) = job(generation) {
        job.construction.cancel(&mut job.ops);
        job.orphaned = true;
        release_if_settled();
    }
}
