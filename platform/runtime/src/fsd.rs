//! `std::fs` through the file server (kernel `docs/PROCESS-STARTUP.md`,
//! "File server"; the platform's `fsd/`). A process whose startup record
//! names file server channels (roles 13 and 14) and no block handle
//! reaches the filesystem only here: every hook becomes one request on its
//! own channel and one reply. It holds no block handle, so what it can see
//! and change is exactly what the server's record for that channel allows.
//!
//! A channel carries one conversation: one process uses it at a time. A
//! child therefore gets either a spare channel of its own, bound by the
//! server on this process's request to this process's authority or less,
//! or, when no spare is free, this channel lent to it; this process then
//! makes no request until that child has ended (`WouldBlock` until then).
//! A child may also get no filesystem at all.

use alloc::vec::Vec;
use core::cell::UnsafeCell;

use absd_fsd::Inbox;
use absd_fsd::exact_exchange::RequestFrame;
use absd_fsd::proto::{self, Frame, Mount, Reader, derive, op, status};
use absd_fsd::version;

use crate::syscall3;
use crate::wire_kind::WireKind;

const SYS_GETPID: u64 = 4;
const SYS_CLOSE: u64 = 9;
const SYS_DUPLICATE: u64 = 13;
const SYS_READ: u64 = 15;
const SYS_INFO: u64 = 19;
const SYS_PIPE_INFO: u64 = 36;
const RIGHT_WAIT: u64 = 1 << 1;
const INFO_STATE_TERMINAL: u64 = 2;
const MAX_TRANSFER: usize = 1_024;
const SYS_TRANSFER: u64 = 21;

/// How the next child `std::process` starts reaches the filesystem.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChildFs {
    /// A free spare bound to this process's mounts, else this channel lent.
    Inherit,
    /// A free spare bound to this process's mounts, else the spawn is
    /// refused (`WouldBlock`): for a child that runs while this process
    /// keeps using its own channel (a shell copying a redirection).
    SpareOnly,
    /// A free spare bound to this process's mounts, all read-only.
    ReadOnly,
    /// A free spare bound to this process's mounts as the child's own
    /// channel, with every later spare pre-bound to these mounts for its
    /// explicit children. No underived channel changes holders early.
    MountsWithSpares(Vec<Mount>),
    /// A free spare bound to exactly these mounts (each inside one of
    /// this process's, with no more access).
    Mounts(Vec<Mount>),
    /// No filesystem at all.
    None,
    /// This process's channel number `own` (1-based among its spares) as
    /// the child's own, already bound by the server, plus these spares
    /// (sshd starting a session on a slot it bound).
    Slot { own: usize, spares: Vec<usize> },
    /// Kernel-enrolled constructor only; actual origin is selected separately
    /// by the one-spawn root flags and checked by the kernel.
    Root {mounts:Vec<Mount>},
    SessionRoot {mounts:Vec<Mount>,permit:absd_fsd::session::Permit},
}

/// A failed tracking copy is occupied, not an unused channel. Retirement
/// requires a positive terminal observation or successful owned wait.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Holder {
    Vacant,
    Tracked { process: u64, wait: u64 },
    Untracked { process: u64 },
}

/// A request's reply (status, payload) or the refusal that ended it.
type Reply = Result<(i64, Vec<u8>), i64>;

/// One directory entry: name and its attribute record.
type DirEntry = (Vec<u8>, [u8; proto::ATTR_BYTES]);

struct Spare {
    request: u64,
    reply: u64,
    /// Child tracking, including a failed-copy state that forbids reuse.
    holder: Holder,
}

struct State {
    own: Option<(u64, u64)>,
    /// Successful VERSION admission for this installed server identity.
    admitted: bool,
    private:bool,
    exact:absd_fsd::exact_exchange::Client,
    spares: Vec<Spare>,
    /// Reply bytes read so far, per reply end: whole frames always, the
    /// first of which may be an earlier holder's (`proto`).
    inboxes: Vec<(u64, Inbox)>,
    /// Unresolved legacy conversations cannot be reused after a transport failure.
    fenced: Vec<(u64, u64)>,
    /// The fenced legacy exchange whose whole request was sent and whose
    /// reply did not arrive in time: (channel, sequence word). Only
    /// [`reconcile_own_channel`] may finish it.
    unsettled: Option<((u64, u64), u64)>,
    /// This process's sequence words: its PID in the high half, a count
    /// in the low half (0 means not yet taken).
    seq: u64,
    /// Child tracking, including a failed-copy state that forbids requests.
    lent: Holder,
    default_child: ChildFs,
    next_child: Option<ChildFs>,
    /// The last directory listed, for `read_dir`'s one-entry-per-call hook.
    listing: Option<(Vec<u8>, Vec<DirEntry>)>,
    /// Lane fsd-release-20261120: the standby control pair (never a spare,
    /// never passed to a child), the retiring pair after a rebind, and the
    /// generations the server knows them by.
    standby: Option<(u64, u64)>,
    retiring: Option<(u64, u64)>,
    primary_gen: u64,
    other_gen: u64,
    /// A REBIND whose reply did not arrive in time: resumed, never resent.
    rebinding: Option<absd_fsd::exact_exchange::Client>,
    /// What the last rebind settled a pending request as, for the
    /// resumable construction that owns it: (seq, reply or NOT_EXECUTED).
    rebind_outcome: Option<(u64, Reply)>,
    /// The token of a RESERVE the last rebind settled as executed.
    rebind_custody: Option<u64>,
    /// Handles std holds open on the own channel (OPEN replied, no CLOSE
    /// yet): after a rebind every other handle the server lists is closed.
    held: alloc::collections::BTreeSet<u64>,
    /// Handles of the old transport not yet confirmed closed on the new one.
    orphans: alloc::collections::BTreeSet<u64>,
    /// The orphan whose CLOSE timed out: reconciled, never resent.
    orphan_in_flight: Option<u64>,
}

struct Global(UnsafeCell<State>);
// ABSD runs this process single-threaded and the hooks never re-enter.
unsafe impl Sync for Global {}
const fn initial() -> State {
    State {
    own: None,
    admitted: false,
    private:false,
    exact:absd_fsd::exact_exchange::Client::new(),
    spares: Vec::new(),
    inboxes: Vec::new(),
    fenced: Vec::new(),
    unsettled: None,
    seq: 0,
    lent: Holder::Vacant,
    default_child: ChildFs::Inherit,
    next_child: None,
    listing: None,
    standby: None,
    retiring: None,
    primary_gen: 1,
    other_gen: 2,
    rebinding: None,
    rebind_outcome: None,
    rebind_custody: None,
    held: alloc::collections::BTreeSet::new(),
    orphans: alloc::collections::BTreeSet::new(),
    orphan_in_flight: None,
}
}
static STATE: Global = Global(UnsafeCell::new(initial()));

fn state() -> &'static mut State {
    unsafe { &mut *STATE.0.get() }
}

/// Test builds only (a crate that includes this file under `cfg(test)`):
/// back to the process's initial state between host scenarios.
#[cfg(test)]
pub fn reset_for_tests() {
    *state() = initial();
}

/// Called by the CRT with the record's channels in order; the first is
/// this process's own.
pub(crate) fn install(channels: &[(u64, u64)]) {
    let state = state();
    state.own = channels.first().copied();
    state.admitted = false;
    // CRT installation is a new startup transport, never an exchange retry.
    state.fenced.clear();
    state.unsettled = None;
    state.inboxes.clear();
    state.spares =
        channels.iter().skip(1).map(|&(request, reply)| Spare { request, reply, holder: Holder::Vacant }).collect();
}

/// The standby control pair from the startup record (roles 30 and 31).
pub(crate) fn install_standby(pair: (u64, u64)) {
    let state = state();
    state.standby = Some(pair);
    state.retiring = None;
    (state.primary_gen, state.other_gen) = (1, 2);
}

/// Whether a standby control pair can replace this process's channel.
pub fn standby_available() -> bool {
    state().standby.is_some()
}

/// Replaces this process's own (private) channel's transport in place with
/// the standby pair (`absd_fsd::control`, contract 2.2/3.5) and settles any
/// pending conversation exactly from the server's dispatch record. The
/// channel's client record (opens, mounts) is kept by the server. A
/// timeout keeps the REBIND conversation for the next call; a refusal
/// leaves no standby (the server retires the pair; `recycle_private_channel`
/// cannot help until a usable primary exists).
pub fn rebind_private_channel(ticks: u64) -> Result<(absd_fsd::control::Resolution, absd_fsd::control::RebindReply), i64> {
    let state = state();
    if !state.private {
        return Err(status::UNSUPPORTED);
    }
    let standby = state.standby.ok_or(status::NOT_FOUND)?;
    let mut transport = PrivateTransport { channel: standby };
    let result = match state.rebinding.as_mut() {
        Some(client) => client.reconcile(&mut transport, ticks),
        None => {
            let seq = allocate_seq(state);
            let mut client = absd_fsd::exact_exchange::Client::new();
            let result = client.request(&mut transport, absd_fsd::control::rebind_frame(state.primary_gen), seq, ticks);
            state.rebinding = Some(client);
            result
        }
    };
    // Only a timed wait can resume this exact conversation. On any
    // other wire failure the server may already have switched pairs.
    if let Err(code @ (-110 | -11)) = result {
        return Err(code);
    }
    state.rebinding = None;
    let (code, payload) = result.inspect_err(|_| {
        state.standby = None;
        state.exact.latch();
    })?;
    if code == status::BUSY {
        // The old transport's undispatched frames could not be listed
        // exactly: nothing changed and the standby is still usable; retry.
        return Err(code);
    }
    if code != 0 {
        // Refused: the server retired the standby pair.
        state.retiring = state.standby.take();
        return Err(code);
    }
    // A success spends the standby even if the report is unusable. Do
    // not install, recycle or close anything on an unverified channel.
    state.standby = None;
    let report = absd_fsd::control::RebindReply::decode(&payload).map_err(|_| {
        state.exact.latch();
        absd_fsd::control::CONTRADICTION
    })?;
    if report.old_gen != state.primary_gen || report.new_gen != state.other_gen {
        // The server replaced a transport this process does not know as
        // its own: nothing about the pending conversation can be trusted.
        state.exact.latch();
        return Err(absd_fsd::control::CONTRADICTION);
    }
    // A RESERVE whose fate this rebind settles may leave a row in the
    // server's custody; its token is waited on when it executed.
    let pending = state.exact.pending().map(|(seq, _, _)| seq);
    let reserve_token = state.exact.pending_body().and_then(|body| absd_fsd::lease_request::ReserveRequest::decode(body).ok()).map(|(request, _)| request.token);
    let resolution = state.exact.settle_rebind(&report);
    if resolution == absd_fsd::control::Resolution::Contradiction {
        return Err(absd_fsd::control::CONTRADICTION);
    }
    state.rebind_outcome = match (&resolution, pending) {
        (absd_fsd::control::Resolution::Reconciled(code, payload), Some(seq)) => Some((seq, Ok((*code, payload.clone())))),
        (absd_fsd::control::Resolution::NotExecuted, Some(seq)) => Some((seq, Err(absd_fsd::control::NOT_EXECUTED))),
        _ => None,
    };
    state.rebind_custody = match resolution {
        absd_fsd::control::Resolution::Reconciled(..) => reserve_token,
        _ => None,
    };
    state.retiring = state.own.replace(standby);
    state.orphan_in_flight = None;
    (state.primary_gen, state.other_gen) = (report.new_gen, report.old_gen);
    // Replies of the old transport are never read again.
    state.inboxes.retain(|(reply, _)| Some(*reply) != state.retiring.map(|pair| pair.1));
    // Every server-held handle that neither std nor the resumable
    // construction holds is an orphan of the old transport (a lost OPEN
    // reply): it is closed on the new one, and each close is confirmed.
    let owned = construction_handles();
    state.orphans = report.opens.iter().copied().filter(|handle| !state.held.contains(handle) && !owned.contains(handle)).collect();
    close_orphans(ticks);
    Ok((resolution, report))
}

/// Closes the orphans a rebind found, each confirmed by the server's reply
/// (closed, or already unknown to it). A refused, failed or unanswered close
/// keeps its handle for the next call; an unanswered one is reconciled
/// first, never resent. Returns how many are still unconfirmed.
pub fn close_orphans(ticks: u64) -> usize {
    if let Some(handle) = state().orphan_in_flight {
        match reconcile_private_channel(ticks) {
            Ok(result) => {
                let state = state();
                state.orphan_in_flight = None;
                if let (0 | status::BAD_HANDLE, _) = result { state.orphans.remove(&handle); }
            }
            Err(_) => return state().orphans.len(),
        }
    }
    // Never attribute another owner's pending request to an orphan.
    if state().exact.pending().is_some() { return state().orphans.len(); }
    let orphans: Vec<u64> = state().orphans.iter().copied().collect();
    for handle in orphans {
        let result = call_within(Frame::request(op::CLOSE).u64(handle), Some(ticks));
        let state = state();
        if let Ok((0 | status::BAD_HANDLE, _)) = result { state.orphans.remove(&handle); }
        if state.exact.pending().is_some() { state.orphan_in_flight = Some(handle); break; }
    }
    state().orphans.len()
}

/// Handles of the old transport not yet confirmed closed.
pub fn orphans_open() -> usize {
    state().orphans.len()
}

#[cfg(not(target_os = "linux"))]
fn construction_handles() -> Vec<u64> { crate::process::resumable_server_handles() }
#[cfg(target_os = "linux")]
fn construction_handles() -> Vec<u64> { Vec::new() }


/// The token of a RESERVE the last rebind settled as executed: the server
/// may still hold its row, so starts stay refused until `lease_custody`
/// no longer lists it (contract 2.3). Taken once.
pub fn take_rebind_custody() -> Option<u64> {
    state().rebind_custody.take()
}

/// The rebind's settlement of the pending request, for its construction.
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub(crate) fn take_rebind_outcome() -> Option<Reply> {
    let state = state();
    if state.exact.pending().is_some() { return None; }
    state.rebind_outcome.take().map(|(_, outcome)| outcome)
}

fn recycling(state: &State) -> bool {
    state.retiring.is_some()
        && state.exact.pending_body().is_some_and(|body| body.first() == Some(&op::RECYCLE))
}

/// After a rebind: drain the retiring pair's reply end and ask the server
/// to make it the standby again (`op::RECYCLE`). Returns its generation.
pub fn recycle_private_channel(ticks: u64) -> Result<u64, i64> {
    let state = state();
    let retiring = state.retiring.ok_or(status::NOT_FOUND)?;
    let mut scratch = [0u8; 256];
    while pipe_info(retiring.1)?[0] > 0 {
        read_fsd_within(retiring.1, &mut scratch, 1)?;
    }
    let (code, payload) = if recycling(state) {
        reconcile_private_channel(ticks)?
    } else {
        call_within(absd_fsd::control::recycle_frame(state.other_gen), Some(ticks))?
    };
    if code != 0 {
        return Err(code);
    }
    let generation = u64::from_le_bytes(payload.try_into().map_err(|_| status::IO)?);
    let state = self::state();
    state.standby = state.retiring.take();
    state.other_gen = generation;
    Ok(generation)
}

/// Root reservations this process made that the server still holds in
/// custody (`op::LEASE_CUSTODY`): a start is retired only once its token
/// is absent here (contract 2.3).
pub fn lease_custody(ticks: u64) -> Result<Vec<absd_fsd::control::CustodyRow>, i64> {
    let (code, payload) = call_within(Frame::request(op::LEASE_CUSTODY), Some(ticks))?;
    if code != 0 {
        return Err(code);
    }
    let mut reader = Reader(&payload);
    let rows = absd_fsd::control::decode_rows(&mut reader)?;
    if !reader.0.is_empty() {
        return Err(status::IO);
    }
    Ok(rows)
}

/// Selected transport profile only; kernel construction still checks the
/// actual enrolled constructor and account. This grants no authority.
pub fn private_channel_active()->bool{state().private}

/// Select one private own-channel conversation. This grants no filesystem
/// authority and refuses a legacy spare-vector installation.
pub fn enable_private_channel()->Result<(),i64>{
    let state=state();if state.own.is_none() || !state.spares.is_empty(){return Err(status::UNSUPPORTED);}
    if state.private{return Ok(());}
    // Selecting a stricter parser cannot discard a legacy conversation.
    // Bootstrap must opt in before its first sequence is issued.
    if state.seq!=0{return Err(-116);}
    state.private=true;Ok(())
}
/// The private channel is delimited in both directions
/// (`absd_fsd::delimit`): the logger's, which outlives its holders. Before
/// any sequence is issued.
pub(crate) fn delimit_private_replies()->Result<(),i64>{
    let state=state();if !state.private || state.seq!=0{return Err(-116);}
    state.exact=absd_fsd::exact_exchange::Client::delimited();Ok(())
}
pub(crate) fn private_client_refused(code:i64)->!{
    let text=alloc::format!("FSD CLIENT private channel refused code={code}\n");
    unsafe{crate::__absd_std_stderr_write(text.as_ptr(),text.len());}crate::__absd_std_exit(104)
}
const PRIVATE_EXCHANGE_TICKS:u64=5000;
struct PrivateTransport{channel:(u64,u64)}
impl absd_fsd::exact_exchange::Transport for PrivateTransport {
    fn ticks(&mut self)->u64{crate::ticks()}
    fn write(&mut self,bytes:&[u8],ticks:u64)->Result<usize,i64>{write_fsd_within(self.channel.0,bytes,ticks)}
    fn read(&mut self,bytes:&mut[u8],ticks:u64)->Result<usize,i64>{read_fsd_within(self.channel.1,bytes,ticks)}
}
/// #234: the private conversation without waiting. A transfer is
/// attempted only when the channel shows room or bytes, and then for one
/// tick at most; otherwise the exchange reports -11 (idle).
#[cfg(not(target_os = "linux"))]
struct NonBlocking{channel:(u64,u64)}
#[cfg(not(target_os = "linux"))]
impl absd_fsd::exact_exchange::Transport for NonBlocking {
    fn ticks(&mut self)->u64{crate::ticks()}
    fn write(&mut self,bytes:&[u8],_:u64)->Result<usize,i64>{
        let room=pipe_info(self.channel.0)?[1] as usize;if room==0{return Err(status::AGAIN);}
        write_fsd_within(self.channel.0,&bytes[..bytes.len().min(room)],1)
    }
    fn read(&mut self,bytes:&mut[u8],_:u64)->Result<usize,i64>{
        let available=pipe_info(self.channel.1)?[0] as usize;if available==0{return Err(status::AGAIN);}
        let length=bytes.len().min(available);read_fsd_within(self.channel.1,&mut bytes[..length],1)
    }
}
/// Start one request on the private own channel with its absolute
/// deadline; no I/O. The exact client refuses while another is in flight.
#[cfg(not(target_os = "linux"))]
pub(crate) fn resumable_begin(frame:Frame,deadline:u64)->Result<(),i64>{
    let state=state();if !state.private{return Err(status::UNSUPPORTED);}
    // Construction never performs this process's first VERSION admission.
    if !state.admitted || state.own.is_none(){return Err(-116);}
    let frame = RequestFrame::from(frame);
    if !frame.has_valid_length(){return Err(status::INVALID);}
    // A new conversation: no earlier rebind outcome belongs to it.
    state.rebind_outcome=None;
    let seq=next_seq();state.exact.start(frame,seq,deadline)
}
#[cfg(not(target_os = "linux"))]
pub(crate) fn resumable_step()->absd_fsd::exact_exchange::Step{
    if let Some(outcome)=take_rebind_outcome(){return absd_fsd::exact_exchange::Step::Done(outcome);}
    let state=state();let Some(channel)=state.own else{return absd_fsd::exact_exchange::Step::Done(Err(status::NOT_FOUND));};
    absd_fsd::exact_exchange::reporting_stale(&mut state.exact,|client|client.step(&mut NonBlocking{channel},0),stderr_line)
}
/// One unit of a timed-out request, for its saved reply only. Silence is
/// idle here: an unreconciled request is polled, never abandoned.
#[cfg(not(target_os = "linux"))]
pub(crate) fn resumable_reconcile()->absd_fsd::exact_exchange::Step{
    use absd_fsd::exact_exchange::Step;
    if let Some(outcome)=take_rebind_outcome(){return Step::Done(outcome);}
    let state=state();let Some(channel)=state.own else{return Step::Done(Err(status::NOT_FOUND));};
    let until=crate::ticks().saturating_add(1);
    match absd_fsd::exact_exchange::reporting_stale(&mut state.exact,|client|client.step_reconcile(&mut NonBlocking{channel},0,until),stderr_line){Step::Done(Err(-110))=>Step::Idle,other=>other}
}
/// An earlier holder's late replies dropped by the private conversation
/// are reported, never lost silently (`exact_exchange::reporting_stale`).
fn stderr_line(text:&str){
    unsafe{crate::__absd_std_stderr_write(text.as_ptr(),text.len());}
}
/// Reconcile only the exact saved conversation after a timeout. No new
/// operation or reservation is submitted. A malformed channel stays refused.
pub fn reconcile_private_channel(ticks:u64)->Result<(i64,Vec<u8>),i64>{
    let state=state();if !state.private{return Err(status::UNSUPPORTED);}
    let channel=state.own.ok_or(status::NOT_FOUND)?;
    absd_fsd::exact_exchange::reporting_stale(&mut state.exact,|client|client.reconcile(&mut PrivateTransport{channel},ticks),stderr_line)
}

/// Qualification only. Send a real receipt request but fail the read
/// before consuming any of its reply. The exact client owns the fence.
#[cfg(target_os = "absd")]
#[cfg(feature = "fault-qualification")]
pub fn fail_receipt_read(frame: Vec<u8>, ticks: u64) -> Result<(i64, Vec<u8>), i64> {
    struct FailRead(PrivateTransport);
    impl absd_fsd::exact_exchange::Transport for FailRead {
        fn ticks(&mut self) -> u64 { self.0.ticks() }
        fn write(&mut self, bytes: &[u8], ticks: u64) -> Result<usize, i64> {
            self.0.write(bytes, ticks)
        }
        fn read(&mut self, _: &mut [u8], _: u64) -> Result<usize, i64> { Err(status::IO) }
    }
    let state = state();
    if !state.private || !state.admitted || frame.get(proto::HEADER..proto::HEADER + 2) != Some(&[op::SESSION_SEAL, 1]) {
        return Err(status::INVALID);
    }
    let channel = state.own.ok_or(status::NOT_FOUND)?;
    let seq = allocate_seq(state);
    state.exact.request(&mut FailRead(PrivateTransport { channel }), frame, seq, ticks)
}

/// Whether `std::fs` goes through a file server in this process.
pub fn active() -> bool {
    state().own.is_some()
}

/// The raw ends of this process's channels: its own first, then spares.
pub fn channels() -> Vec<(u64, u64)> {
    let state = state();
    state.own.into_iter().chain(state.spares.iter().map(|s| (s.request, s.reply))).collect()
}

/// Policy for every later child (a server such as sshd sets `None`, so no
/// child of its ever gets its control channel by default).
pub fn set_default_child(policy: ChildFs) {
    state().default_child = policy;
}

/// Policy for the next child only.
pub fn set_next_child(policy: ChildFs) {
    state().next_child = Some(policy);
}

/// Cancel a policy armed for a spawn that failed before entering the runtime.
/// This only clears this process's one-shot metadata; it performs no FSD request.
pub fn cancel_next_child() {
    state().next_child = None;
}

/// The armed next-child FSD policy, unchanged (the next spawn takes it), and
/// putting one back: a start retried after it built nothing re-arms the
/// policy its first attempt's planning spent (process.rs, F3).
pub(crate) fn next_child_policy() -> Option<ChildFs> {
    state().next_child.clone()
}
pub(crate) fn restore_next_child(policy: Option<ChildFs>) {
    state().next_child = policy;
}

/// `pipe_info` words: available, space, readers, writers.
pub fn pipe_info(handle: u64) -> Result<[u64; 4], i64> {
    let mut record = [0u64; 4];
    let result = unsafe { syscall3(SYS_PIPE_INFO, handle, record.as_mut_ptr() as u64, 0) };
    if result < 0 { Err(result) } else { Ok(record) }
}

fn ended(holder: u64) -> bool {
    let mut info = [0u64; 4];
    let result = unsafe { syscall3(SYS_INFO, holder, info.as_mut_ptr() as u64, 0) };
    result >= 0 && info[3] == INFO_STATE_TERMINAL
}

fn release_holder(holder: &mut Holder) {
    if let Holder::Tracked { wait, .. } = *holder
        && ended(wait)
    {
        unsafe { syscall3(SYS_CLOSE, wait, 0, 0) };
        *holder = Holder::Vacant;
    }
}

pub fn read_fsd_within(handle: u64, bytes: &mut [u8], ticks: u64) -> Result<usize, i64> {
    let length = bytes.len().min(MAX_TRANSFER) as u64;
    let record = [bytes.as_mut_ptr() as u64, length, ticks.max(1)];
    let result = unsafe { syscall3(SYS_TRANSFER, handle, record.as_ptr() as u64, 0) };
    if result < 0 { Err(result) } else { Ok(result as usize) }
}

pub fn write_fsd_within(handle: u64, bytes: &[u8], ticks: u64) -> Result<usize, i64> {
    let length = bytes.len().min(MAX_TRANSFER) as u64;
    let record = [bytes.as_ptr() as u64, length, ticks.max(1)];
    let result = unsafe { syscall3(SYS_TRANSFER, handle, record.as_ptr() as u64, 1) };
    if result < 0 { Err(result) } else { Ok(result as usize) }
}

/// The next sequence word of this process (never 0).
fn next_seq() -> u64 {
    allocate_seq(state())
}

fn allocate_seq(state: &mut State) -> u64 {
    if state.seq == 0 {
        let pid = unsafe { syscall3(SYS_GETPID, 0, 0, 0) } as u64;
        state.seq = pid << 32;
    }
    state.seq = (state.seq & !0xffff_ffff) | ((state.seq + 1) & 0xffff_ffff).max(1);
    state.seq
}

fn reply_inbox(reply: u64) -> &'static mut Inbox {
    let state = state();
    let at = match state.inboxes.iter().position(|(end, _)| *end == reply) {
        Some(at) => at,
        None => {
            state.inboxes.push((reply, Inbox::new()));
            state.inboxes.len() - 1
        }
    };
    &mut state.inboxes[at].1
}

/// One request on `channel` and its whole reply: `(status, payload)`.
/// The request goes out under this process's next sequence word, and the
/// reply read is the one carrying it; replies addressed to an earlier
/// holder are consumed only as complete verified frames. Unresolved transport
/// is bounded and fences this channel before another request.
/// Waits at most `budget` ticks in all for the reply when
/// given (`-110` once they pass): for a first request to a server that may
/// not understand the frame and so never answers.
fn exchange_within(channel: (u64, u64), frame: RequestFrame, budget: Option<u64>) -> Result<(i64, Vec<u8>), i64> {
    exchange_bounded(channel, frame, budget, None, None)
}

fn exchange_before(channel: (u64, u64), frame: RequestFrame, deadline: u64) -> Result<(i64, Vec<u8>), i64> {
    exchange_bounded(channel, frame, None, Some(deadline), None)
}

fn exchange_bounded(channel: (u64, u64), frame: RequestFrame, budget: Option<u64>, deadline: Option<u64>, startup_beat: Option<fn()>) -> Result<(i64, Vec<u8>), i64> {
    // A body the server cannot take (a path of tens of KiB) would leave
    // this process waiting for a reply that never comes: refuse it here.
    if !frame.has_valid_length() {
        return Err(status::INVALID);
    }
    // Deferred diagnostic startup is not a protocol bypass, even for a
    // caller with a forged startup name or using the public raw request API.
    // Only a checked VERSION answer admits this installation; a raw VERSION
    // exchange alone does not. The recursive admission exchange is VERSION.
    if !state().admitted && frame.opcode() != Some(op::VERSION) {
        require_server(0, false);
    }
    if state().private {
        if state().own!=Some(channel){return Err(status::UNSUPPORTED);}
        let seq=next_seq();
        let mut transport=PrivateTransport{channel};
        return absd_fsd::exact_exchange::reporting_stale(&mut state().exact, |client| {
            if let Some(beat) = startup_beat {
                // One VERSION conversation, not repeated requests or extended
                // deadlines. Waiting for FSD startup is live logger work; no
                // LOGD READY/admission is claimed until the checked answer.
                let end = deadline.unwrap_or_else(|| crate::ticks().saturating_add(budget.unwrap_or(PRIVATE_EXCHANGE_TICKS)));
                client.start(frame, seq, end)?;
                loop {
                    beat();
                    match client.step(&mut transport, 100) {
                        absd_fsd::exact_exchange::Step::Done(result) => return result,
                        absd_fsd::exact_exchange::Step::Moved | absd_fsd::exact_exchange::Step::Idle => {}
                    }
                }
            }
            match deadline {
                Some(deadline)=>client.request_before(&mut transport,frame,seq,deadline),
                None=>client.request(&mut transport,frame,seq,budget.unwrap_or(PRIVATE_EXCHANGE_TICKS)),
            }
        }, stderr_line);
    }
    if state().fenced.contains(&channel) { return Err(-116); }
    let successor = frame.is_successor();
    let mut started = false;
    let mut sent = None;
    let result = (|| {
        let seq = next_seq();
        let frame = frame.stamp(seq);
        let deadline = deadline.unwrap_or_else(|| crate::ticks().saturating_add(budget.unwrap_or(PRIVATE_EXCHANGE_TICKS)));
        let mut remaining = frame.as_slice();
        while !remaining.is_empty() {
            let now = crate::ticks();
            if now >= deadline { return Err(absd_fsd::version::TIMEOUT); }
            let count = remaining.len().min(MAX_TRANSFER);
            if let Some(beat) = startup_beat { beat(); }
            let wait = if startup_beat.is_some() { (deadline - now).min(100) } else { deadline - now };
            let n = match write_fsd_within(channel.0, &remaining[..count], wait) {
                Err(-110) if startup_beat.is_some() => continue,
                result => result?,
            };
            if n == 0 { return Err(status::IO); }
            started = true;
            remaining = &remaining[n..];
        }
        sent = Some(seq);
        let inbox = reply_inbox(channel.1);
        loop {
            let now = crate::ticks();
            if now >= deadline { return Err(absd_fsd::version::TIMEOUT); }
            if let Some(body) = inbox.take_for(seq) {
                if body.len() < 8 { return Err(status::IO); }
                let status = i64::from_le_bytes(body[..8].try_into().unwrap());
                return Ok((status, body[8..].to_vec()));
            }
            if let Some(beat) = startup_beat { beat(); }
            let mut chunk = [0u8; MAX_TRANSFER];
            // Quiet is not evidence that a live frame is incomplete forever.
            // Keep its bytes intact; refuse at the original absolute deadline.
            let count = match read_fsd_within(channel.1, &mut chunk, (deadline - now).min(10)) {
                Ok(n) => n,
                Err(-110) => continue,
                Err(e) => return Err(e),
            };
            if count == 0 { return Err(status::IO); }
            inbox.push(&chunk[..count]);
        }
    })();
    if let Err(code) = result {
        // A provisional successor is safe to retry at a frame boundary.
        // take_for keeps partial replies and skips complete late sequences.
        if successor && code == absd_fsd::version::TIMEOUT && (!started || sent.is_some()) {
            return result;
        }
        state().fenced.push(channel);
        // A reply still owed for a whole request can settle the exchange.
        state().unsettled = if code == absd_fsd::version::TIMEOUT { sent.map(|seq| (channel, seq)) } else { None };
    }
    result
}

/// Finish this process's own timed-out exchange, waiting at most `ticks`:
/// the private conversation's saved request ([`reconcile_private_channel`]),
/// or a legacy exchange whose whole request was sent. Only the reply
/// carrying that request's sequence word settles it; the legacy channel is
/// then usable again. No new operation is submitted. A transport failure
/// leaves the channel fenced for good; a timeout keeps it reconcilable.
pub fn reconcile_own_channel(ticks: u64) -> Result<(i64, Vec<u8>), i64> {
    if state().private {
        // Maintenance owns these replies even after a timeout. Consuming
        // one as an unrelated late reply loses a handle or a generation.
        if state().orphan_in_flight.is_some() || recycling(state()) {
            return Err(status::AGAIN);
        }
        return reconcile_private_channel(ticks);
    }
    let own = state().own.ok_or(status::NOT_FOUND)?;
    let Some((channel, seq)) = state().unsettled.filter(|(channel, _)| *channel == own) else { return Err(-22); };
    if ticks == 0 { return Err(-22); }
    let deadline = crate::ticks().saturating_add(ticks);
    let inbox = reply_inbox(channel.1);
    let result = loop {
        if let Some(body) = inbox.take_for(seq) {
            break if body.len() < 8 { Err(status::IO) } else {
                Ok((i64::from_le_bytes(body[..8].try_into().unwrap()), body[8..].to_vec()))
            };
        }
        let now = crate::ticks();
        if now >= deadline { return Err(absd_fsd::version::TIMEOUT); }
        let mut chunk = [0u8; MAX_TRANSFER];
        match read_fsd_within(channel.1, &mut chunk, (deadline - now).min(10)) {
            Ok(0) => break Err(status::IO),
            Ok(n) => inbox.push(&chunk[..n]),
            Err(-110) => {}
            Err(e) => break Err(e),
        }
    };
    state().unsettled = None;
    if result.is_ok() { state().fenced.retain(|fenced| *fenced != channel); }
    result
}

/// Asks the server on channel `index` of [`channels`] (0 is this process's
/// own; for sshd, the control channel) who it is (`op::VERSION`), waiting
/// at most `absd_fsd::version::ANSWER_TICKS`, and judges the answer: the
/// protocol must be this build's, and with `require_release` the release
/// too. A failed diagnostic recheck preserves a previously admitted
/// installation; it does not admit a process that has never passed VERSION.
pub fn check_server(index: usize, require_release: bool) -> Result<version::Version, version::Refusal> {
    check_server_budget(index, require_release, version::ANSWER_TICKS)
}

/// Explicit bounded VERSION probe used by logs' optional retained read.
/// Invalidate old own-channel admission first: refusal must not permit a
/// later filesystem operation until another checked negotiation succeeds.
pub fn check_server_within(index: usize, require_release: bool, ticks: u64) -> Result<version::Version, version::Refusal> {
    if index == 0 { state().admitted = false; }
    check_server_budget(index, require_release, ticks)
}
fn check_server_budget(index: usize, require_release: bool, ticks: u64) -> Result<version::Version, version::Refusal> {
    let deadline = crate::ticks().saturating_add(ticks);
    check_server_deadline(index, require_release, deadline)
}
/// Explicit bounded VERSION admission sharing the caller's absolute deadline.
pub fn check_server_before(index: usize, require_release: bool, deadline: u64) -> Result<version::Version, version::Refusal> {
    if index == 0 { state().admitted = false; }
    check_server_deadline(index, require_release, deadline)
}
fn check_server_deadline(index: usize, require_release: bool, deadline: u64) -> Result<version::Version, version::Refusal> {
    let channel = *channels().get(index).ok_or(version::Refusal::NoServer(status::NOT_FOUND))?;
    let answer = exchange_before(channel, Frame::request(op::VERSION).into(), deadline);
    let version = version::check(answer, require_release)?;
    if index == 0 { state().admitted = true; }
    Ok(version)
}

/// [`check_server`], or the refusal's line on standard error (the console
/// unless the startup record named another) and exit 104. The runtime
/// calls it before `main` except for kernel-first diagnostics, whose first
/// actual filesystem request enforces the same admission; sshd calls it
/// again, requiring its own release, before it listens.
pub fn require_server(index: usize, require_release: bool) -> version::Version {
    require_server_named(index, require_release, b"", || {})
}
/// Pre-main admission uses the explicitly supplied startup name. The CRT
/// supplies its liveness beat, used only while the logger awaits VERSION.
pub fn require_server_named(index: usize, require_release: bool, name: &[u8], beat: fn()) -> version::Version {
    let answer = absd_fsd::client_startup::check_frame(name, require_release, |frame, ticks| {
        let channel = *channels().get(index).ok_or(status::NOT_FOUND)?;
        exchange_bounded(channel, frame.into(), Some(ticks), None, (name == b"logd").then_some(beat))
    });
    match answer {
        Ok(version) => {
            if index == 0 { state().admitted = true; }
            version
        },
        Err((refusal, exit_status)) => {
            let mut line = refusal.line().into_bytes();
            line.push(b'\n');
            unsafe { crate::__absd_std_stderr_write(line.as_ptr(), line.len()) };
            crate::__absd_std_exit(exit_status)
        }
    }
}

/// One request on this process's own channel.
fn call(frame: Frame) -> Result<(i64, Vec<u8>), i64> {
    call_within(frame, None)
}
fn call_within(frame: Frame, budget: Option<u64>) -> Result<(i64, Vec<u8>), i64> {
    let state = state();
    let own = state.own.ok_or(status::NOT_FOUND)?;
    release_holder(&mut state.lent);
    if state.lent != Holder::Vacant {
        // A child is using this channel: it is not ours to use until then.
        return Err(status::AGAIN);
    }
    exchange_within(own, frame.into(), budget)
}

fn status_of(frame: Frame) -> i64 {
    match call(frame) {
        Ok((status, _)) => status,
        Err(code) => code,
    }
}

/// The mounts this process's channel sees.
pub fn mounts() -> Result<Vec<Mount>, i64> {
    let (code, payload) = call(Frame::request(op::MOUNTS))?;
    if code < 0 {
        return Err(code);
    }
    Reader(&payload).mount_reply().ok_or(status::IO)
}

/// The file server's effect obligations (`absd_fsd::effects`): the
/// checked listing text. `-95` when the server does not record effects.
pub fn effects() -> Result<Vec<u8>, i64> {
    let (code, payload) = call(Frame::request(op::EFFECTS))?;
    if code < 0 {
        return Err(code);
    }
    absd_fsd::effects::parse_listing(&payload).ok_or(status::IO)?;
    Ok(payload)
}

/// Live local file-server opens by lease PID (zero is unattributed).
pub fn file_users(path: &[u8]) -> Result<Vec<(u64, u64)>, i64> {
    let path = proto::normalize(path).ok_or(status::INVALID)?;
    let (code, data) = call(Frame::request(op::FILE_USERS).bytes(&path))?;
    if code < 0 {
        return Err(code);
    }
    if code != 0 || data.len() % 16 != 0 {
        return Err(status::IO);
    }
    let mut rows = Vec::new();
    for pair in data.chunks_exact(16) {
        let mut reader = Reader(pair);
        let pid = reader.u64().ok_or(status::IO)?;
        let count = reader.u64().ok_or(status::IO)?;
        if count == 0 || rows.last().is_some_and(|&(last, _)| last >= pid) {
            return Err(status::IO);
        }
        rows.push((pid, count));
    }
    Ok(rows)
}

/// The filesystem's shared data-block capacity (not a per-session quota).
#[path = "space_wire.rs"]
mod space_wire;
pub use space_wire::Space;

pub fn space() -> Result<Space, i64> {
    let (code, payload) = call(Frame::request(op::SPACE))?;
    if code < 0 {
        return Err(code);
    }
    space_wire::decode(&payload)
}

/// Strict read-only diagnostic SPACE request on an admitted channel. Both
/// writes and sequenced reply reads share this budget; no request retries.
/// Normal clients complete checked VERSION admission before main. If called
/// unadmitted, the mandatory VERSION check runs first under its separate
/// startup budget; `ticks` bounds the subsequent SPACE exchange, not startup.
pub fn space_within(ticks: u64) -> Result<Space, i64> {
    if ticks == 0 {
        return Err(version::TIMEOUT);
    }
    let (code, payload) = call_within(Frame::request(op::SPACE), Some(ticks))?;
    if code < 0 {
        return Err(code);
    }
    if code != 0 {
        return Err(status::INVALID);
    }
    space_wire::decode_strict(&payload)
}

/// Asks the file server to commit everything it has accepted and flush the
/// device (`op::COMMIT`); returns the commit sequence now durable.
pub fn commit() -> Result<u64, i64> {
    let (code, payload) = call(Frame::request(op::COMMIT))?;
    if code < 0 {
        return Err(code);
    }
    Ok(u64::from_le_bytes(payload.as_slice().try_into().map_err(|_| status::IO)?))
}

/// sshd: a request on the channel at `index` of [`channels`] (the control
/// channel is 0), such as `BIND` and `RELEASE`.
pub fn request_on(index: usize, frame: Vec<u8>) -> Result<(i64, Vec<u8>), i64> {
    let channel = *channels().get(index).ok_or(status::INVALID)?;
    exchange_within(channel, frame.into(), None)
}

/// Bounded control request, including both request writes and reply reads.
/// A timed-out partial frame is never acknowledged; the server's existing
/// holder framing and idle handling determine its disposition.
pub fn request_on_within(index: usize, frame: Vec<u8>, ticks: u64) -> Result<(i64, Vec<u8>), i64> {
    let channel = *channels().get(index).ok_or(status::INVALID)?;
    exchange_within(channel, frame.into(), Some(ticks))
}

/// Control request sharing the caller's absolute deadline across writes and
/// reply completion. A complete reply received too late is still refused.
pub fn request_on_before(index: usize, frame: Vec<u8>, deadline: u64) -> Result<(i64, Vec<u8>), i64> {
    let channel = *channels().get(index).ok_or(status::INVALID)?;
    exchange_before(channel, frame.into(), deadline)
}

/// Reads and discards reply bytes an earlier holder of channel `index`
/// never read (a killed client), so the next holder's first reply is its
/// own. Only a keeper of the channel's reply end can do this.
pub fn drain_reply(index: usize) -> Result<usize, i64> {
    let (_, reply) = *channels().get(index).ok_or(status::INVALID)?;
    reply_inbox(reply).discard();
    let mut drained = 0;
    loop {
        let [available, ..] = pipe_info(reply)?;
        if available == 0 {
            return Ok(drained);
        }
        let mut chunk = [0u8; MAX_TRANSFER];
        let length = (available as usize).min(MAX_TRANSFER);
        let count = unsafe { syscall3(SYS_READ, reply, chunk.as_mut_ptr() as u64, length as u64) };
        if count <= 0 {
            return Err(status::IO);
        }
        drained += count as usize;
    }
}

/// The channels a child gets, as `(request, reply)` ends, own first; the
/// caller records the child with [`child_started`] once it runs.
pub(crate) struct EscrowSpawn {permit:Option<absd_fsd::session::Permit>,policy:absd_fsd::lease_request::Policy,cwd:Option<Vec<u8>>}
pub(crate) enum Plan {
    /// This process reaches no file server: the child gets what it would
    /// have without one (a read-only view where there is a block handle).
    None,
    /// The child is to get no filesystem at all.
    NoFs,
    Escrow(EscrowSpawn),
    Lend((u64, u64)),
    Spare(usize),
    Slot(Vec<(u64, u64)>),
}

impl Plan {
    pub(crate) fn ends(&self) -> Vec<(u64, u64)> {
        match self {
            Plan::None | Plan::NoFs | Plan::Escrow(_) => Vec::new(),
            Plan::Lend(own) => alloc::vec![*own],
            Plan::Spare(index) => {
                let spare = &state().spares[*index];
                alloc::vec![(spare.request, spare.reply)]
            }
            Plan::Slot(ends) => ends.clone(),
        }
    }
}

/// Check an explicit child directory through the filesystem view already
/// selected for that child. This never expands the parent's control view.
/// Plans without an FSD channel retain the caller's legacy local-FS check.
pub(crate) fn child_cwd_kind(plan: &Plan, path: &[u8]) -> Option<Result<absd_fs::Kind, i64>> {
    let channel = plan.ends().first().copied()?;
    Some(stat_kind_on(channel, path))
}

/// [`child_cwd_kind`] for the plan [`plan_child`] would select, asked
/// before it takes the one-shot policy, derives a spare or allocates
/// anything, so a refused cwd leaves no trace. A derived spare sees this
/// process's own namespace (SAME, READ_ONLY) or the part of it its mount
/// list covers: the own channel answers, as one ordinary request (its
/// budget, its fencing, and its refusal while a child holds the lent
/// channel, when DERIVE could not be asked either), filtered by that list
/// as the server will filter the spare. None: no channel answers.
pub(crate) fn planned_child_cwd_kind(path: &[u8]) -> Option<Result<absd_fs::Kind, i64>> {
    let state = state();
    let policy = state.next_child.as_ref().unwrap_or(&state.default_child);
    if *policy == ChildFs::None || state.own.is_none() {
        return None;
    }
    Some(match policy {
        ChildFs::None => return None,
        ChildFs::Root { .. } | ChildFs::SessionRoot { .. } => Err(status::UNSUPPORTED),
        // The slot is already the child's binding, and only the child's.
        ChildFs::Slot { own: index, .. } => match channels().get(*index) {
            Some(channel) => stat_kind_on(*channel, path),
            None => Err(status::INVALID),
        },
        ChildFs::Mounts(mounts) if !proto::visible_under(mounts, path) => Err(status::NOT_FOUND),
        ChildFs::Inherit | ChildFs::MountsWithSpares(_) | ChildFs::SpareOnly | ChildFs::ReadOnly | ChildFs::Mounts(_) => {
            stat_kind_from(call(Frame::request(op::STAT).bytes(path)))
        }
    })
}

fn stat_kind_from(result: Result<(i64, Vec<u8>), i64>) -> Result<absd_fs::Kind, i64> {
    let (code, payload) = result?;
    if code < 0 {
        return Err(code);
    }
    if code != 0 {
        return Err(status::IO);
    }
    let attr: [u8; proto::ATTR_BYTES] = payload.try_into().map_err(|_| status::IO)?;
    match kind(&attr)? {
        WireKind::File => Ok(absd_fs::Kind::File),
        WireKind::Dir => Ok(absd_fs::Kind::Dir),
    }
}

/// A child's channel answers within its own bounded budget.
fn stat_kind_on(channel: (u64, u64), path: &[u8]) -> Result<absd_fs::Kind, i64> {
    stat_kind_from(exchange_within(channel, Frame::request(op::STAT).bytes(path).into(), Some(1000)))
}

/// Pure selection: no namespace request or FSD endpoint before full LOAD.
pub(crate) fn plan_accounted_child(root:bool,cwd:Option<&[u8]>)->Result<Plan,i64>{
    let state=state();let policy=state.next_child.take().unwrap_or_else(||state.default_child.clone());
    let mut permit=None;
    let policy=match policy {
        ChildFs::None=>return Ok(Plan::NoFs),
        ChildFs::SessionRoot{mounts,permit:start} if root && start.live()=>{
            permit=Some(start);
            absd_fsd::lease_request::Policy::Root(mounts)
        }
        ChildFs::Root{mounts} if root=>absd_fsd::lease_request::Policy::Root(mounts),
        ChildFs::Inherit|ChildFs::SpareOnly if !root=>absd_fsd::lease_request::Policy::Same,
        ChildFs::ReadOnly if !root=>absd_fsd::lease_request::Policy::ReadOnly,
        ChildFs::Mounts(mounts) if !root=>absd_fsd::lease_request::Policy::Mounts(mounts),
        _=>return Err(status::UNSUPPORTED),
    };
    if !state.private{return Err(status::UNSUPPORTED);}
    Ok(Plan::Escrow(EscrowSpawn{permit,policy,cwd:cwd.map(|path|path.to_vec())}))
}
/// The caller owns the actual fully loaded Created token. No endpoint is
/// copied through its table: FINISH has already moved child ends directly.
pub(crate) fn publish_loaded(token:u64,selection:&EscrowSpawn)->Result<u64,i64>{
    let (code,bytes)=call(reserve_frame(token,selection)?)?;
    if code<0{return Err(code);}
    if code!=0{return Err(status::IO);}
    commit_reserved(token,&bytes,selection)
}
/// The RESERVE request for a fully loaded Created token (#234 shares it).
pub(crate) fn reserve_frame(token:u64,selection:&EscrowSpawn)->Result<Frame,i64>{
    let constructor=unsafe{syscall3(SYS_GETPID,0,0,0)};
    if constructor<=0{return Err(status::INVALID);}
    let request=absd_fsd::lease_request::ReserveRequest{constructor:constructor as u64,token,serial:token,policy:selection.policy.clone(),cwd:selection.cwd.clone()};
    if selection.permit.as_ref().is_some_and(|p|!p.live()){return Err(status::DENIED);}
    request.scoped_frame(selection.permit.as_ref().and_then(|p|p.request()))
}
/// Commit after a successful RESERVE reply's payload, as `publish_loaded`.
pub(crate) fn commit_reserved(token:u64,bytes:&[u8],selection:&EscrowSpawn)->Result<u64,i64>{
    let constructor=unsafe{syscall3(SYS_GETPID,0,0,0)};
    if constructor<=0{return Err(status::INVALID);}
    let observation=absd_fsd::lease_status::LeaseStatus::from_bytes(bytes)?;
    let target=observation.target().words();
    if observation.phase()!=1 || target[0]!=constructor as u64 || target[2]!=token{return Err(-116);}
    if let Some(start)=&selection.permit {start.materialize(observation)?;}
    crate::fsd_escrow::commit_constructor(token,observation.reference())?.ok_or(-116)
}

/// What [`plan_child`] would select, read without taking the one-shot
/// policy or asking the server: whether the child gets no filesystem, and
/// how many channel pairs its vector carries. `spawn` sizes the startup
/// record from this before anything is allocated.
pub(crate) fn peek_child_ends() -> (bool, usize) {
    let state = state();
    let policy = state.next_child.as_ref().unwrap_or(&state.default_child);
    match policy {
        ChildFs::None => (true, 0),
        _ if state.own.is_none() => (false, 0),
        ChildFs::Slot { spares, .. } => (false, 1 + spares.len()),
        ChildFs::MountsWithSpares(_) => (false, state.spares.len()),
        _ => (false, 1),
    }
}

/// Decides, and asks the server for, the next child's channel.
pub(crate) fn plan_child() -> Result<Plan, i64> {
    let state = state();
    let policy = state.next_child.take().unwrap_or_else(|| state.default_child.clone());
    if policy == ChildFs::None {
        return Ok(Plan::NoFs);
    }
    let Some(own) = state.own else { return Ok(Plan::None) };
    match &policy {
        ChildFs::None => return Ok(Plan::NoFs),
        ChildFs::Root{..}|ChildFs::SessionRoot{..}=>return Err(status::UNSUPPORTED),
        ChildFs::Slot { own, spares } => {
            let all = channels();
            let mut ends = Vec::with_capacity(1 + spares.len());
            for index in core::iter::once(own).chain(spares) {
                ends.push(*all.get(*index).ok_or(status::INVALID)?);
            }
            return Ok(Plan::Slot(ends));
        }
        ChildFs::Inherit | ChildFs::MountsWithSpares(_) | ChildFs::SpareOnly | ChildFs::ReadOnly | ChildFs::Mounts(_) => {}
    }
    for index in 0..state.spares.len() {
        release_holder(&mut state.spares[index].holder);
        if state.spares[index].holder != Holder::Vacant {
            continue;
        }
        // A reply an earlier child left unread would be read by the next.
        drain_reply(1 + index)?;
        let frame = Frame::request(op::DERIVE).u8(1 + index as u8);
        let frame = match &policy {
            ChildFs::Inherit | ChildFs::MountsWithSpares(_) | ChildFs::SpareOnly => frame.u8(derive::SAME),
            ChildFs::ReadOnly => frame.u8(derive::READ_ONLY),
            ChildFs::Mounts(mounts) => frame.u8(derive::LIST).mounts(mounts),
            _ => unreachable!(),
        };
        match call(frame)? {
            (0, _) if matches!(policy, ChildFs::MountsWithSpares(_)) => {
                let ChildFs::MountsWithSpares(mounts) = &policy else { unreachable!() };
                for next in index + 1..state.spares.len() {
                    release_holder(&mut state.spares[next].holder);
                    if state.spares[next].holder != Holder::Vacant { return Err(status::AGAIN); }
                    drain_reply(1 + next)?;
                    let frame = Frame::request(op::DERIVE).u8(1 + next as u8).u8(derive::LIST).mounts(mounts);
                    match call(frame)? {
                        (0, _) => {}
                        (status::BUSY, _) => return Err(status::AGAIN),
                        (code, _) => return Err(code),
                    }
                }
                let ends = state.spares.iter().skip(index).map(|spare| (spare.request, spare.reply)).collect();
                return Ok(Plan::Slot(ends));
            }
            (0, _) => return Ok(Plan::Spare(index)),
            // Still held by an earlier child's descendants: try another.
            (status::BUSY, _) => continue,
            // An already derived spare cannot be derived again; lend our own channel below.
            (status::DENIED, _) if policy == ChildFs::Inherit => continue,
            (code, _) => return Err(code),
        }
    }
    match policy {
        ChildFs::Inherit => {
            release_holder(&mut state.lent);
            if state.lent != Holder::Vacant {
                return Err(status::AGAIN);
            }
            Ok(Plan::Lend(own))
        }
        // Narrower authority needs a channel of its own.
        _ => Err(status::AGAIN),
    }
}

/// Records which child now uses the planned channel (`process` is the
/// child's process handle). A failed wait copy keeps the channel occupied
/// without inventing a handle. Process exit drops this local record, but
/// does not prove that adopted children have released their channel ends.
pub(crate) fn child_started(plan: &Plan, process: u64) {
    let holder = || {
        let result = unsafe { syscall3(SYS_DUPLICATE, process, RIGHT_WAIT, 0) };
        if result < 0 { Holder::Untracked { process } } else { Holder::Tracked { process, wait: result as u64 } }
    };
    match plan {
        Plan::Lend(_) => state().lent = holder(),
        Plan::Spare(index) => state().spares[*index].holder = holder(),
        _ => {}
    }
}

/// Called only after this process successfully waited for this exact child.
/// The kernel retires all its Process handles at that boundary, including
/// our wait copy. An INFO error alone never supplies this proof.
pub(crate) fn child_reaped(process: u64) {
    let state = state();
    for holder in core::iter::once(&mut state.lent)
        .chain(state.spares.iter_mut().map(|spare| &mut spare.holder))
    {
        let original = match *holder {
            Holder::Vacant => continue,
            Holder::Tracked { process, .. } | Holder::Untracked { process } => process,
        };
        if original == process { *holder = Holder::Vacant; }
    }
}

/// A spawn that failed after planning: nobody uses the channel.
pub(crate) fn child_failed(plan: &Plan) {
    if let Plan::Spare(index) = plan {
        let _ = call(Frame::request(op::UNDERIVE).u8(1 + *index as u8));
    }
}

// -- std::fs hooks ------------------------------------------------------------

pub(crate) fn open(path: &[u8], flags: u32) -> i64 {
    let handle = status_of(Frame::request(op::OPEN).u32(flags).bytes(path));
    if handle > 0 { state().held.insert(handle as u64); }
    handle
}

pub(crate) fn close(handle: u64) -> i64 {
    // std holds it no longer, whatever the server answers.
    state().held.remove(&handle);
    status_of(Frame::request(op::CLOSE).u64(handle))
}

pub(crate) fn read_at(handle: u64, offset: u64, buffer: &mut [u8]) -> isize {
    let length = buffer.len().min(proto::MAX_IO) as u32;
    match call(Frame::request(op::READ_AT).u64(handle).u64(offset).u32(length)) {
        Ok((count, data)) if count >= 0 => {
            let count = data.len().min(buffer.len());
            buffer[..count].copy_from_slice(&data[..count]);
            count as isize
        }
        Ok((code, _)) | Err(code) => code as isize,
    }
}

pub(crate) fn write_at(handle: u64, offset: u64, data: &[u8]) -> isize {
    let data = &data[..data.len().min(proto::MAX_IO)];
    status_of(Frame::request(op::WRITE_AT).u64(handle).u64(offset).bytes(data)) as isize
}

pub(crate) fn set_len(handle: u64, length: u64) -> i64 {
    status_of(Frame::request(op::SET_LEN).u64(handle).u64(length))
}

pub(crate) fn sync(handle: u64) -> i64 {
    status_of(Frame::request(op::SYNC).u64(handle))
}

/// `stat` or `fstat`: the attribute record (`proto::ATTR_BYTES`) in
/// `RawAttr` layout.
pub(crate) fn attr(frame: Frame) -> Result<[u8; proto::ATTR_BYTES], i64> {
    let (code, payload) = call(frame)?;
    if code < 0 {
        return Err(code);
    }
    payload.as_slice().try_into().map_err(|_| status::IO)
}

pub(crate) fn fstat(handle: u64) -> Result<[u8; proto::ATTR_BYTES], i64> {
    attr(Frame::request(op::FSTAT).u64(handle))
}

pub(crate) fn stat(path: &[u8]) -> Result<[u8; proto::ATTR_BYTES], i64> {
    attr(Frame::request(op::STAT).bytes(path))
}

/// The kind of an attribute record: 1 file, 2 directory; any other word
/// is refused with -5 (SPEC A21), never read as either.
pub(crate) fn kind(attr: &[u8; proto::ATTR_BYTES]) -> Result<WireKind, i64> {
    crate::wire_kind::of_attr(attr)
}

pub(crate) fn set_readonly(handle: u64, readonly: bool) -> i64 {
    status_of(Frame::request(op::SET_READONLY).u64(handle).u8(readonly as u8))
}

pub(crate) fn set_readonly_path(path: &[u8], readonly: bool) -> i64 {
    status_of(Frame::request(op::SET_READONLY_PATH).u8(readonly as u8).bytes(path))
}

pub(crate) fn path_op(code: u8, path: &[u8]) -> i64 {
    status_of(Frame::request(code).bytes(path))
}

pub(crate) fn rename(from: &[u8], to: &[u8], noreplace: bool) -> i64 {
    if from.len() > proto::MAX_PATH {
        return status::INVALID;
    }
    let frame =
        Frame::request(op::RENAME).u8(noreplace as u8).u16(from.len() as u16).bytes(from).bytes(to);
    status_of(frame)
}

pub(crate) fn lock(handle: u64, mode: u32) -> i64 {
    status_of(Frame::request(op::LOCK).u64(handle).u32(mode))
}

pub(crate) fn canonical(path: &[u8]) -> Result<Vec<u8>, i64> {
    let (code, payload) = call(Frame::request(op::CANONICAL).bytes(path))?;
    if code < 0 { Err(code) } else { Ok(payload) }
}

/// Entry `index` of the directory at `path`: the whole listing is fetched
/// at index 0 (or for another path) and served from memory after that.
pub(crate) fn read_dir_entry(path: &[u8], index: u64) -> Result<Option<DirEntry>, i64> {
    let state = state();
    let cached = matches!(&state.listing, Some((listed, _)) if listed == path);
    if index == 0 || !cached {
        let (count, payload) = call(Frame::request(op::READ_DIR).bytes(path))?;
        if count < 0 {
            return Err(count);
        }
        let mut reader = Reader(&payload);
        let mut entries = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let length = reader.u16().ok_or(status::IO)? as usize;
            let name = reader.take(length).ok_or(status::IO)?.to_vec();
            let attr: [u8; proto::ATTR_BYTES] =
                reader.take(proto::ATTR_BYTES).ok_or(status::IO)?.try_into().unwrap();
            entries.push((name, attr));
        }
        state.listing = Some((path.to_vec(), entries));
    }
    let Some((_, entries)) = &state.listing else { return Ok(None) };
    Ok(entries.get(index as usize).cloned())
}


/// Request a personal data operation under this channel's current view.
pub fn versions(body: &[u8]) -> Result<Vec<u8>, i64> {
    if body.len() > 16384 {
        return Err(status::INVALID);
    }
    let (code, data) = call(Frame::request(op::VERSIONS).bytes(body))?;
    match code {
        0 => Ok(data),
        n if n < 0 => Err(n),
        _ => Err(status::IO),
    }
}
