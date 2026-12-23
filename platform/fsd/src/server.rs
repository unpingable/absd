//! The dispatcher: channel records, bindings, and every request.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use absd_fs::{Attr, CycleKind, Device, Error, Fs, Kind, OpenFlags, Space, Step};

use crate::proto::{
    self, Frame, MAX_IO, MAX_MOUNTS, Mount, Reader, derive, normalize, op, status, within,
};
use crate::recovery;
use crate::route::{self, MountId, Remote, Route, Want};
use crate::lease_status::{LeaseStatus,Reservation,Target};
use crate::lease_request::Policy;
use crate::release::{BOUND, HIDDEN, hidden};

/// The control channel is always channel 0; client slots follow.
pub const CONTROL: usize = 0;
/// Subtrees no session binding may include, in every build: `/ssh` (the
/// host key, keys and an SSH image's local login) and the account
/// namespace of an image without SSH (`accounts::DIR`). Neither build may
/// hand a session the other layout's credentials after an upgrade.
pub const RESERVED: [&[u8]; 5] = [b"/ssh", crate::accounts::DIR, crate::personal_history::DIR, crate::personal_history::INITIAL, crate::repair::KEY];
/// A read-write mount point below this is scratch: emptied when bound,
/// removed when released, and swept whole before the server first serves
/// (`sweep_scratch`), so nothing a session of an earlier boot left there
/// outlives that boot.
pub const SCRATCH: &[u8] = b"/tmp";
/// Object-record bytes kept back from every session's creations so that
/// a scratch directory can still be made for a new session when the
/// sessions have filled the filesystem (`absd_fs::Fs::set_reserve`): the
/// operator can then get in and delete. Room for every slot's directory.
pub const SCRATCH_RESERVE: usize = 1024;
/// Open files one channel may hold at once.
pub const MAX_OPEN: usize = 64;
/// A file written but not yet committed is committed after this many ticks
/// without a commit (about 200 ms), so an abrupt stop loses at most that.
pub const COMMIT_TICKS: u64 = 200;
/// A wall-clock reading is reused for changes made within this many ticks
/// of it (about 250 ms), so an `mtime` lags the RTC by less than that plus
/// the RTC's own whole second, and a busy server reads the RTC at most
/// four times a second instead of once a request.
pub const CLOCK_TICKS: u64 = 250;

/// What the kernel's `pipe_info` says about one channel's two pipes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PipeState {
    /// Bytes waiting in the request pipe.
    pub request_available: u64,
    /// Handles, in every process, that can write the request pipe.
    pub request_writers: u64,
    /// Bytes waiting in the reply pipe (not yet read by any client).
    pub reply_available: u64,
    /// Handles, in every process, that can read the reply pipe.
    pub reply_readers: u64,
}

impl PipeState {
    /// Only the keepers hold client ends.
    fn held_by(self, keepers: u64) -> bool {
        self.request_writers <= keepers && self.reply_readers <= keepers
    }
    /// Only the keepers hold client ends and no reply bytes wait: nothing
    /// from an earlier holder can reach, or be read by, the next one.
    fn quiescent(self, keepers: u64) -> bool {
        self.held_by(keepers) && self.reply_available == 0
    }
}

/// Something the loop should report on the console.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Bound {
        slot: usize,
        spares: Vec<usize>,
        mounts: Vec<Mount>,
    },
    /// A holder other than the keeper, or a reply left unread by one:
    /// something leaked from an earlier session.
    BindRefused {
        slot: usize,
        status: i64,
    },
    /// Refused `BUSY` only because a released channel's work is not yet
    /// consumed (a request still waiting, or its refusal not yet drained):
    /// the loop gets to it, and sshd binds another slot or tries again.
    BindDeferred {
        slot: usize,
    },
    /// `scratch`: objects removed with the session's own scratch
    /// directories (the directories included).
    Released {
        slot: usize,
        closed: usize,
        scratch: usize,
    },
    Derived {
        spare: usize,
        owner: usize,
        mounts: Vec<Mount>,
    },
    DeriveRefused {
        owner: usize,
        status: i64,
    },
    /// sshd's line for the console (`op::NOTICE`), made printable.
    Notice(Vec<u8>),
    /// An effect-owner record (`crate::effects`), for the console.
    Effect(crate::effects::Record),
    /// CONTROL's primary transport stopped being dispatched
    /// (`crate::control::Fence`); the client record is kept for REBIND.
    ControlFenced { generation: u64, reason: &'static str },
    /// CONTROL's transport was replaced in place (`op::REBIND`).
    Rebound { old: u64, new: u64, executed_through: u64, not_executed: usize, partial: u64, opens: usize },
    /// The standby's first frame was not a valid REBIND: it is retiring.
    StandbyRefused { generation: u64 },
    /// The retiring pair is the standby again (`op::RECYCLE`).
    Recycled { generation: u64 },
    /// A REBIND found more undispatched frames than its reply lists exactly:
    /// refused with no effect (`crate::control::Control::rebind_fits`).
    RebindBusy { undispatched: usize },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Role {
    Unbound,
    Control,
    Logger,
    /// Init's private maintenance inspector: `crate::maintenance::DIR` only.
    Maintenance,
    /// A file helper (`crate::route`): a spare of the session on channel
    /// `owner` that gave up its view (`op::HELPER`). Every frame it sends is
    /// an answer to a request the server forwarded; it is served nothing.
    Helper { owner: usize },
    /// `withdrawn`: the registry ended the row (`withdraw_lease`). Terminal:
    /// the lease is never served again; only `fence_lease` sets `fenced`.
    Lease { reference:Reservation,target:Target,root:bool,active:bool,withdrawn:bool,fenced:bool,effects:LeaseEffects },
    /// A session's own channel and the spares reserved for its children.
    Session {
        spares: Vec<usize>,
        request_number: u64,
        mount_number: i64,
    },
    /// A spare of the session on channel `owner`, bound for one child.
    Spare {
        owner: usize,
        bound: bool,
    },
}

#[derive(Clone,Copy,Debug,Eq,PartialEq)]
enum LeaseEffects { Fresh, Prepared, Cleanup, Settled, Unknown }

#[derive(Clone, Copy, Debug)]
struct Open {
    fs: u64,
    /// Opened under a read-write mount.
    writable: bool,
    wrote: bool,
    needs_capture: bool,
}

struct Channel {
    role: Role,
    /// Released (the binding is over), but read on: what the session sent
    /// while its binding was live is its work and is not discarded. Each
    /// request still waiting, and any a process the session left keeps
    /// writing, is read and refused (`-13`), so no holder is left blocked
    /// on a reply, and a length no frame may have is reported as a broken
    /// channel. The reading stops once only the keeper holds the channel.
    /// A release never puts the channel in `resets`: only a bind does.
    draining: bool,
    mounts: Vec<Mount>,
    opens: BTreeMap<u64, Open>,
    next_open: u64,
    /// Routed mounts in this view, and what is open under them. Handle
    /// numbers come from `next_open`, as local opens' do.
    routes: Vec<Route>,
    remote: BTreeMap<u64, Remote>,
    /// The right to ATTACH one helper's export in this view, given by the
    /// session's DERIVE (`route::Grant`). A session's own channel needs
    /// none; any other view without one attaches nothing.
    grant: Option<route::Grant>,
    /// This channel's one request the server has served but not answered
    /// yet (`Held`); the channel is parked while it is set. Owned by this
    /// channel alone and cleared without a reply only when its recipient
    /// is defunct (`Server::drop_held`).
    held: Option<Held>,
}

/// A served request whose answer waits for a commit cycle
/// (docs/fsd-split-commit-20261120/CONTRACT.md 5.1).
#[derive(Clone, Debug)]
enum Held {
    /// A success reply that promises durability: sent once cycle `ticket`
    /// (the first one begun after the request's effect) has completed.
    Reply { ticket: u64, seq: u64, frame: proto::UnstampedFrame, commit: bool, since: u64, op: u8 },
    /// A request that ran out of blocks that commits will free: served
    /// again, once, after cycle `after` has completed.
    Redispatch { after: u64, seq: u64, body: Vec<u8>, since: u64 },
    /// A lease reserve the registry finishes once its effects' ticket has
    /// completed (`lease_service::Registry::advance`); its reply comes from
    /// there (`release_external`), not from a cycle here.
    External { seq: u64, since: u64, op: u8 },
}

/// A held reply the loop may now send.
pub struct Released {
    pub channel: usize,
    /// The whole reply frame, its request's sequence word stamped.
    pub frame: Vec<u8>,
    /// The tick its request was served at, and its opcode.
    pub since: u64,
    pub op: u8,
}

/// A request to serve again now (it ran out of space before).
pub struct Retry {
    pub channel: usize,
    pub seq: u64,
    pub body: Vec<u8>,
    pub since: u64,
}

/// What one [`Server::commit_step`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitWork {
    None,
    /// A cycle began; `idle` when the idle timer, not a waiting reply,
    /// asked for it.
    Began { kind: CycleKind, idle: bool },
    Stepped(Step),
}

/// What `Server::route` made of a request.
enum Routed {
    /// Nothing routed is involved: serve it from the local filesystem.
    Local,
    /// Answered here.
    Reply(proto::UnstampedFrame),
    /// Forwarded to a helper; the channel is parked for its answer.
    Held,
}

/// Whether a served request's success promises durability (rule R4).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Durability {
    No,
    /// Held while anything is not yet durable (a no-op success may rest on
    /// an earlier, uncommitted request).
    WhilePending,
    /// Always held: it needs at least a flush.
    Always,
}

fn logger_path(path:&[u8])->bool {
    let service = [crate::journal::WORKER_LOG,crate::journal::WORKER_LOG_ROTATED];
    within(path,crate::journal::DIR) || [b"/var/log/journal-health".as_slice()].contains(&path) || service.contains(&path)
}

impl Channel {
    fn new(role: Role) -> Self {
        Self {
            role,
            draining: false,
            mounts: Vec::new(),
            opens: BTreeMap::new(),
            next_open: 1,
            routes: Vec::new(),
            remote: BTreeMap::new(),
            grant: None,
            held: None,
        }
    }
    /// Whether requests other than control ones are served.
    fn serves(&self) -> bool {
        match self.role {
            Role::Unbound | Role::Helper { .. } => false,
            Role::Control | Role::Logger | Role::Maintenance | Role::Session { .. } => true,
            Role::Spare { bound, .. } => bound,
            Role::Lease{active,fenced,..}=>active && !fenced,
        }
    }
    /// The longest mount covering `path`. Nothing under the [`HIDDEN`]
    /// roots (`/releases`, `/absd`) is ever covered, whatever the mounts say: the selected tree is reached
    /// only through its binding (`Server::physical`).
    fn mount_for(&self, path: &[u8]) -> Option<&Mount> {
        if self.role == Role::Logger && !logger_path(path) {return None;}
        if hidden(path) {
            return None;
        }
        Self::covering(&self.mounts, path)
    }
    fn covering<'a>(mounts: &'a [Mount], path: &[u8]) -> Option<&'a Mount> {
        crate::proto::covering(mounts, path)
    }
    /// On validated, normalized mount lists, access changes only at a mount
    /// root. Comparing the union of roots therefore covers every path, even
    /// when the child omits a parent's nested read-only carve-out.
    fn narrows(parent: &[Mount], child: &[Mount]) -> bool {
        let access = |mounts: &[Mount], path: &[u8]| {
            Self::covering(mounts, path).map_or(0, |m| if m.writable { 2 } else { 1 })
        };
        parent.iter().chain(child).all(|m| {
            access(child, &m.path) <= access(parent, &m.path)
        }) && child.iter().all(|mount| {
            mount.permits_replacement(&mount.path)
                || parent.iter().any(|cover| !cover.permits_replacement(&cover.path)
                    && within(&mount.path, &cover.path))
        }) && Self::narrows_replacement(parent, child)
    }
    /// A replacement grant is separate from ordinary write access. A
    /// child may inherit the same exact name or narrow an ordinary parent
    /// grant that could already rename that entry.
    fn narrows_replacement(parent: &[Mount], child: &[Mount]) -> bool {
        child.iter().filter(|mount| mount.permits_replacement(&mount.path)).all(|mount| {
            let path = &mount.path;
            !proto::mount_ancestor(parent, path)
                && Self::covering(parent, path).is_some_and(|cover| {
                    cover.permits_replacement(path) || (cover.writable && cover.path != *path)
                })
        })
    }

    fn read_only_mounts(mounts: &[Mount]) -> Vec<Mount> {
        mounts.iter().filter(|mount| !mount.permits_replacement(&mount.path))
            .map(|mount| Mount::new(&mount.path, false)).collect()
    }

    /// `path` is a strict ancestor of a mount point: a directory the
    /// client may look at but sees only the way down to its mounts in.
    fn ancestor(&self, path: &[u8]) -> bool {
        crate::proto::mount_ancestor(&self.mounts, path)
    }
    fn visible(&self, path: &[u8]) -> bool {
        if self.role == Role::Logger && !logger_path(path) {
            return self.ancestor(path);
        }
        crate::proto::visible_under(&self.mounts, path)
    }
    /// The mount a mutation of `path` needs: read-write, and `path` not the
    /// mount point itself (a mount point cannot be removed or renamed).
    fn writable_below(&self, path: &[u8]) -> Result<(), i64> {
        match self.mount_for(path) {
            Some(m) if !m.writable => Err(status::READ_ONLY),
            Some(m) if m.path == path => Err(status::BUSY),
            Some(_) => Ok(()),
            None if self.ancestor(path) => Err(status::READ_ONLY),
            None => Err(status::NOT_FOUND),
        }
    }
    /// Removing or replacing a namespace anchor must not relocate a nested
    /// mount into a wider writable mount. Check both endpoints of a rename.
    fn writable_namespace(&self, path: &[u8]) -> Result<(), i64> {
        self.writable_below(path)?;
        if self.ancestor(path) {
            return Err(status::BUSY);
        }
        Ok(())
    }
}

pub fn errno(error: Error) -> i64 {
    match error {
        Error::NotFound => -2,
        Error::Exists => -17,
        Error::NotDir => -20,
        Error::IsDir => -21,
        Error::NotEmpty => -39,
        Error::NoSpace => -28,
        Error::ReadOnlyFs => -30,
        Error::Denied => -13,
        Error::Invalid => -22,
        Error::WouldBlock => -11,
        Error::BadHandle => -9,
        Error::Device(-1) => -1,
        Error::Device(_) => -5,
        Error::Poisoned => -116,
        Error::Unformatted => -2,
        Error::NotBlank => -17,
        Error::Corrupt(_) => -74,
        Error::UnsupportedFormat => status::UNSUPPORTED,
    }
}

fn attr_bytes(frame: Frame, attr: Attr) -> Frame {
    frame
        .u32(match attr.kind {
            Kind::File => 1,
            Kind::Dir => 2,
        })
        .u32(u32::from(attr.readonly))
        .u64(attr.size)
        .u64(attr.fs_id)
        .u64(attr.serial)
        .u64(u64::from(attr.links))
        .u64(attr.mtime)
}

fn reply(result: Result<i64, i64>) -> proto::UnstampedFrame {
    match result {
        Ok(value) => Frame::reply(value).finish_unstamped(),
        Err(code) => Frame::reply(code).finish_unstamped(),
    }
}

pub struct Server<D: Device> {
    sessions: generation::Sessions,
    pub fs: Fs<D>,
    pub config: crate::config::Store,
    channels: Vec<Channel>,
    /// Channels just bound: their buffered and waiting request bytes
    /// predate the binding, and the loop discards them, so nothing an
    /// earlier binding sent runs under the new one. A release adds
    /// nothing here (see `Channel::draining`): it ends a binding, and the
    /// bytes that binding sent are still read and refused or reported.
    pub resets: Vec<usize>,
    pub events: Vec<Event>,
    dirty_since: Option<u64>,
    /// The selected release's id once bound (`bind_release`): `/bin` and
    /// `/share` then resolve under `/releases/<id>/`.
    release: Option<Vec<u8>>,
    /// The last wall-clock reading and the tick it was taken at.
    wall: Option<(u64, Option<u64>)>,
    wall_generation:Option<u64>,
    /// Released channels that have left draining (see [`Server::settled`]).
    settled: u64,
    /// Set by `attach_maintenance`: the one boot shape in which the report
    /// directory exists and sessions may mount it.
    maintenance: bool,
    lease_mode: bool,
    /// Inside `serve`: commits are left to the loop's cycles.
    defer: bool,
    /// The idle timer asked for the cycle in flight.
    idle_cycle: bool,
    /// The highest ticket a lease effect on the management path waits for
    /// (`want_cycle`): a cycle begins until it has completed.
    wanted: u64,
    /// Lease reserve replies the registry released (`release_external`).
    external: Vec<Released>,
    /// Routed mounts' helpers and forwarded requests (`crate::route`).
    routing: route::Table,
    /// Effect-owner records and obligations; `None` until enabled.
    effects: Option<crate::effects::Ledger>,
    /// The op `effect` last accepted, for naming a target afterwards.
    last_effect: Option<u64>,
    /// How fence asks for the commit that settles a lease's pending effects:
    /// `Server::sync` now; split commit will request a cycle instead.
    settle_commit: fn(&mut Self) -> Result<(), Error>,
    /// Fence passes that left a lease's effects pending, by lease reference.
    unsettled_passes: BTreeMap<[u64; 2], u32>,
}

/// Synchronous fence passes a lease's effects may stay pending after a
/// requested commit before they are settled `unknown` and reported. A
/// deferred fence waits for its ticket's cycle instead.
pub const SETTLE_PASSES: u32 = 8;

impl<D: Device> Server<D> {
    /// Software civil corrections invalidate a previously cached wall value
    /// even when fewer than CLOCK_TICKS have passed. Normal samples retain the
    /// existing bounded refresh budget; legacy callers need not supply a generation.
    pub fn observe_clock_generation(&mut self,generation:u64) {
        if self.wall_generation!=Some(generation){self.wall=None;self.wall_generation=Some(generation);}
    }
    /// A refused/corrupt civil observation must not reuse a known cached date.
    pub fn forget_clock(&mut self){self.wall=None;self.wall_generation=None;}
    /// Sets the filesystem's clock (`Fs::set_clock`) for what happens next,
    /// at tick `ticks`: `read` is the wall clock (`None` when it is
    /// unavailable or refused), called only when the last reading is
    /// [`CLOCK_TICKS`] old or older, or from a later tick than `ticks`.
    /// The loop calls this before each request and before its own work.
    pub fn clock(&mut self, ticks: u64, read: impl FnOnce() -> Option<u64>) {
        let fresh = match self.wall {
            Some((at, value)) if at <= ticks && ticks - at < CLOCK_TICKS => value,
            _ => {
                let value = read();
                self.wall = Some((ticks, value));
                value
            }
        };
        self.fs.set_clock(fresh);
    }

    /// A server over a writable mount with `slots` client channels after
    /// the control channel, which sees `control` (sshd: `/ssh` and `/bin`
    /// read-only).
    pub fn new(mut fs: Fs<D>, slots: usize, control: Vec<Mount>) -> Self {
        fs.set_reserve(SCRATCH_RESERVE);
        let mut channels = Vec::with_capacity(1 + slots);
        let mut first = Channel::new(Role::Control);
        first.mounts = control;
        channels.push(first);
        for _ in 0..slots {
            channels.push(Channel::new(Role::Unbound));
        }
        Self {
            fs,
            sessions: generation::Sessions::default(),
            config: crate::config::Store::default(),
            channels,
            resets: Vec::new(),
            events: Vec::new(),
            dirty_since: None,
            release: None,
            wall: None,
            wall_generation:None,
            settled: 0,
            maintenance: false,
            lease_mode: false,
            defer: false,
            idle_cycle: false,
            wanted: 0,
            external: Vec::new(),
            routing: route::Table::default(),
            effects: None,
            last_effect: None,
            settle_commit: Self::sync,
            unsettled_passes: BTreeMap::new(),
        }
    }

    /// Replace how fence asks for the settling commit (`Server::sync` by
    /// default). The seam split commit fills with a cycle request; host tests
    /// use it to model a commit that has not completed yet.
    /// Host tests: whether a lease's filesystem effects are `Settled`.
    #[cfg(test)]
    pub(crate) fn lease_effects_settled(&self, reference: Reservation) -> Option<bool> {
        let index = self.lease_index(reference).ok()?;
        match self.channels[index].role {
            Role::Lease { effects, .. } => Some(effects == LeaseEffects::Settled),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn set_settle_commit(&mut self, commit: fn(&mut Self) -> Result<(), Error>) {
        self.settle_commit = commit;
    }

    /// Startup-only: record effect-owner events for lease channels and
    /// answer `op::EFFECTS` (`crate::effects`). `boot` is the kernel boot
    /// identity, `generation` this file server's recovery generation.
    pub fn enable_effect_records(&mut self, boot: &[u8], generation: u64) {
        let since = self.fs.sequence();
        self.effects.get_or_insert_with(|| {
            crate::effects::Ledger::new(crate::effects::CAPACITY, crate::effects::Boot::new(boot), generation, since)
        });
    }

    /// The incarnation a lease channel was granted to: the kernel target's
    /// process (status word 3) and the lease reference (slot, issue).
    fn lease_authority(&self, channel: usize) -> Option<crate::effects::Authority> {
        match self.channels.get(channel)?.role {
            Role::Lease { reference, target, .. } => {
                let [slot, issue] = reference.words();
                Some(crate::effects::Authority { pid: target.words()[1], slot, issue })
            }
            _ => None,
        }
    }

    /// The single acceptance point: the server's own request checks passed
    /// and `apply` is the filesystem call. Only a lease channel with records
    /// enabled is recorded; any other channel just applies.
    fn effect<T>(&mut self, channel: usize, apply: impl FnOnce(&mut Fs<D>) -> Result<T, Error>) -> Result<T, i64> {
        self.effect_on(channel, None, apply)
    }

    /// `effect` for a write to the open file `handle`: the row names the
    /// file object, so its unlink is reported (`unreachable cause=unlink`).
    fn effect_on<T>(&mut self, channel: usize, handle: Option<u64>, apply: impl FnOnce(&mut Fs<D>) -> Result<T, Error>) -> Result<T, i64> {
        let authority = if self.effects.is_some() { self.lease_authority(channel) } else { None };
        let Some(authority) = authority else { return apply(&mut self.fs).map_err(errno) };
        // The ticket rule (composition audit 2026-11-20 #2, D1): the op is
        // durable once a cycle begun after now has completed, not when any
        // later sequence is installed (a cycle in flight was encoded before it).
        let begun = self.fs.cycles_begun();
        let accepted = match self.effects.as_mut().unwrap().accept(authority, begun) {
            Ok(record) => record,
            Err(refused) => {
                self.effect_record(refused);
                return Err(status::BUSY);
            }
        };
        self.effect_record(accepted);
        if let Some(serial) = handle.and_then(|handle| self.fs.fstat(handle).ok()).map(|attr| attr.serial) {
            self.effects.as_mut().unwrap().target(accepted.op, serial);
        }
        self.last_effect = Some(accepted.op);
        let result = apply(&mut self.fs);
        if result.is_err() {
            let poisoned = self.fs.poisoned();
            if let Some(failed) = self.effects.as_mut().and_then(|ledger| ledger.failed(accepted.op, poisoned)) {
                self.effect_record(failed);
            }
        }
        result.map_err(errno)
    }

    fn effect_record(&mut self, record: crate::effects::Record) {
        self.events.push(Event::Effect(record));
    }

    /// A request on a lease channel that is not served: the retired or
    /// not-yet-admitted authority is refused, and that is recorded.
    fn refuse_effect(&mut self, channel: usize) {
        let Some(authority) = self.lease_authority(channel) else { return };
        let Some(ledger) = self.effects.as_mut() else { return };
        let record = ledger.refuse(authority);
        self.effect_record(record);
    }

    /// The serving loop stopped reading a dead lease row's queue at its bound
    /// (or left a partial frame): at least `count` requests got no record.
    pub fn refuse_unrecorded(&mut self, channel: usize, count: u64) {
        let Some(authority) = self.lease_authority(channel) else { return };
        let Some(ledger) = self.effects.as_mut() else { return };
        let record = ledger.refused_unrecorded(authority, count);
        self.effect_record(record);
    }

    /// Settle pending obligations against the commit cycles completed.
    /// Dispatch does this before and after each request; the serving loop
    /// also does it once a pass, for cycles completed outside a request.
    pub fn observe_effects(&mut self) {
        if self.effects.is_none() {
            return;
        }
        let (completed, poisoned) = (self.fs.cycles_completed(), self.fs.poisoned());
        let Some(ledger) = self.effects.as_mut() else { return };
        let fs = &self.fs;
        for record in ledger.observe(completed, poisoned, |serial| fs.linked(serial)) {
            self.effect_record(record);
        }
    }

    /// After a successful sync: everything accepted is durable.
    fn synced_effects(&mut self) {
        let Some(ledger) = self.effects.as_mut() else { return };
        let fs = &self.fs;
        for record in ledger.synced(|serial| fs.linked(serial)) {
            self.effect_record(record);
        }
    }

    /// Startup-only selection of the admitted fixed48-row lease layout.
    /// Existing legacy sessions cannot silently become lease registrations.
    pub fn enable_lease_mode(&mut self)->Result<(),i64> {
        if self.lease_mode{return Ok(());}
        if self.channels.len()<49{return Err(status::INVALID);}
        if self.channels[1..49].iter().any(|c|c.role!=Role::Unbound || c.draining || !c.opens.is_empty()) {
            return Err(status::BUSY);
        }
        self.lease_mode=true;Ok(())
    }
    pub fn lease_source(&self,channel:usize)->Option<(Reservation,u64)> {
        match self.channels.get(channel)?.role {
            Role::Lease{reference,target,active:true,fenced:false,..}=>Some((reference,target.words()[1])),
            _=>None,
        }
    }
    /// Pure policy selection. The kernel subsequently verifies the real
    /// source/target relation; these mount bytes alone confer no authority.
    pub fn lease_mounts(&self,channel:usize,source:Option<Reservation>,policy:&Policy)->Result<Vec<Mount>,i64> {
        if !self.lease_mode{return Err(status::UNSUPPORTED);}
        if let Policy::Root(asked)=policy {
            if channel != CONTROL || source.is_some() || !Self::valid_session_mounts(asked)
                || asked.iter().any(|mount| mount.permits_replacement(&mount.path))
            {
                return Err(status::DENIED);
            }
            let mut mounts=asked.clone();
            if !self.maintenance{mounts.retain(|m|m.path!=crate::maintenance::DIR);}
            return Ok(mounts);
        }
        let (registered,_)=self.lease_source(channel).ok_or(status::DENIED)?;
        if source!=Some(registered){return Err(status::DENIED);}
        Self::narrow_lease_mounts(&self.channels[channel].mounts,policy)
    }
    fn narrow_lease_mounts(parent:&[Mount],policy:&Policy)->Result<Vec<Mount>,i64> {
        match policy {
            Policy::Same=>Ok(parent.to_vec()),
            Policy::ReadOnly=>Ok(Channel::read_only_mounts(parent)),
            Policy::Mounts(asked)=>{
                if !Self::valid_session_mounts(asked){return Err(status::INVALID);}
                if !Channel::narrows(parent,asked) {
                    return Err(status::DENIED);
                }
                Ok(asked.clone())
            },
            Policy::Root(_)=>Err(status::DENIED),
        }
    }
    fn lease_index(&self,reference:Reservation)->Result<usize,i64> {
        let index=reference.words()[0] as usize+1;
        match self.channels.get(index).map(|c|&c.role) {
            Some(Role::Lease{reference:held,..}) if *held==reference=>Ok(index),
            _=>Err(status::BAD_HANDLE),
        }
    }
    fn scratch_paths(mounts:&[Mount])->Vec<Vec<u8>> {
        mounts.iter().filter(|m|m.writable && within(&m.path,SCRATCH) && m.path!=SCRATCH).map(|m|m.path.clone()).collect()
    }
    pub fn install_lease(&mut self,observation:LeaseStatus,mounts:Vec<Mount>)->Result<usize,i64> {
        if !self.lease_mode{return Err(status::UNSUPPORTED);}
        if observation.phase()!=0 || observation.physical_objects()!=0 || !Self::valid_session_mounts(&mounts){return Err(status::INVALID);}
        let reference=observation.reference();let index=reference.words()[0] as usize+1;
        let target=observation.target();let words=observation.words();let root=words[10]==0;
        let channel=self.channels.get(index).ok_or(status::INVALID)?;
        if channel.role!=Role::Unbound || channel.draining || !channel.opens.is_empty(){return Err(status::BUSY);}
        if !root {
            let source=Reservation::from_words([words[11],words[12]])?;
            let parent=self.lease_index(source)?;
            let (source_ref,constructor)=self.lease_source(parent).ok_or(status::DENIED)?;
            let Role::Lease{target:parent_target,..}=self.channels[parent].role else{return Err(status::DENIED);};
            if source_ref!=source || constructor!=target.words()[0] || parent_target.words()[3..]!=target.words()[3..]
                || !Channel::narrows(&self.channels[parent].mounts,&mounts) {return Err(status::DENIED);}
        } else {
            if mounts.iter().any(|mount| mount.permits_replacement(&mount.path)) {
                return Err(status::DENIED);
            }
            let scratch=Self::scratch_paths(&mounts);
            if self.channels.iter().any(|other|matches!(other.role,Role::Lease{root:true,..})
                && Self::scratch_paths(&other.mounts).iter().any(|old|scratch.iter().any(|new|within(old,new)||within(new,old)))) {
                return Err(status::BUSY);
            }
        }
        self.channels[index].mounts=mounts;
        self.channels[index].role=Role::Lease{reference,target,root,active:false,withdrawn:false,fenced:false,effects:LeaseEffects::Fresh};
        Ok(index)
    }
    pub fn prepare_lease(&mut self,reference:Reservation)->Result<(),i64> {
        let index=self.lease_index(reference)?;
        let Role::Lease{root,fenced,effects,..}=self.channels[index].role else{return Err(status::INVALID);};
        if fenced{return Err(status::DENIED);}
        match effects {LeaseEffects::Prepared=>return Ok(()),LeaseEffects::Fresh=>{},_=>return Err(status::IO)}
        if let Role::Lease{effects,..}=&mut self.channels[index].role{*effects=LeaseEffects::Cleanup;}
        let mounts=self.channels[index].mounts.clone();
        let result=(||{
            if root {for mount in mounts.iter().filter(|m|m.writable){
                let scratch=within(&mount.path,SCRATCH) && mount.path!=SCRATCH;
                let path=self.physical(&mount.path);self.ensure_directory(&path,scratch)?;
                if scratch{self.fs.remove_tree(&path,false).map_err(errno)?;}
            }}
            Ok(())
        })();
        if let Role::Lease{effects,..}=&mut self.channels[index].role {
            *effects=if result.is_ok(){LeaseEffects::Prepared}else if self.fs.poisoned(){LeaseEffects::Unknown}else{LeaseEffects::Cleanup};
        }
        result
    }
    /// Validate only in the prepared child view, before endpoints/publication.
    pub fn lease_cwd(&mut self,reference:Reservation,path:&[u8])->Result<(),i64> {
        let index=self.lease_index(reference)?;
        if !matches!(self.channels[index].role,Role::Lease{fenced:false,effects:LeaseEffects::Prepared,..}){return Err(status::DENIED);}
        if normalize(path).as_deref()!=Some(path) || !self.channels[index].visible(path){return Err(status::NOT_FOUND);}
        let attr=self.fs.stat(&self.physical(path)).map_err(errno)?;
        if attr.kind!=Kind::Dir{return Err(errno(Error::NotDir));}Ok(())
    }
    pub fn activate_lease(&mut self,observation:LeaseStatus)->Result<(),i64> {
        let index=self.lease_index(observation.reference())?;let words=observation.words();
        if observation.phase()!=2 || words[18]!=1 || words[19]!=0{return Err(status::DENIED);}
        let Role::Lease{target,active,withdrawn,fenced,effects,..}=&mut self.channels[index].role else{return Err(status::INVALID);};
        if *target!=observation.target() || *withdrawn || *fenced || *effects!=LeaseEffects::Prepared{return Err(status::DENIED);}
        *active=true;Ok(())
    }
    /// The registry's death transition: the row is no longer served, and
    /// never again (`activate_lease` refuses it). `fenced` stays for
    /// `fence_lease`, which still owns open files, scratch settlement and
    /// retirement. Unknown rows: no-op.
    pub fn withdraw_lease(&mut self,reference:Reservation){
        let Ok(index)=self.lease_index(reference) else{return;};
        // Its holder is dead: a held reply has no reader.
        self.drop_held(index);
        if let Role::Lease{active,withdrawn,..}=&mut self.channels[index].role{*active=false;*withdrawn=true;}
    }
    /// Filesystem settlement is independent of endpoint and process closure.
    /// A false result retains only a real related scratch-scope dependency.
    pub fn fence_lease(&mut self,reference:Reservation)->Result<bool,i64> {
        // Scratch removal commits too: settle what any commit covered.
        let result=self.fence_lease_effects(reference);self.observe_effects();result
    }
    fn fence_lease_effects(&mut self,reference:Reservation)->Result<bool,i64> {
        let index=self.lease_index(reference)?;
        let Role::Lease{root,effects:previous,..}=self.channels[index].role else{return Err(status::INVALID);};
        if let Role::Lease{active,fenced,..}=&mut self.channels[index].role{*active=false;*fenced=true;}
        if previous==LeaseEffects::Settled{return Ok(true);}
        let opens=core::mem::take(&mut self.channels[index].opens);let mut wrote=false;let mut failed=false;
        for open in opens.values(){failed|=self.fs.close(open.fs).is_err();wrote|=open.wrote;}
        // Settlement means every effect the lease caused is durable: a
        // dead client's held, deferred effects too (composition audit D2),
        // not only files still open here. Every commit fence asks for goes
        // through the one settle seam; under `fence_lease_deferred` it is
        // left to the cycle its ticket names.
        if wrote || self.fs.pending(){failed|=(self.settle_commit)(self).is_err();}
        if failed || previous==LeaseEffects::Unknown || self.fs.poisoned(){
            if let Role::Lease{effects,..}=&mut self.channels[index].role{*effects=LeaseEffects::Unknown;}
            return Err(status::IO);
        }
        if root && previous!=LeaseEffects::Fresh {
            let scratch=Self::scratch_paths(&self.channels[index].mounts);
            let related=self.channels.iter().enumerate().any(|(other,c)|other!=index
                && matches!(c.role,Role::Lease{fenced:false,..})
                && c.mounts.iter().any(|m|scratch.iter().any(|path|within(&m.path,path)||within(path,&m.path))));
            if related{return Ok(false);}
            for path in scratch {
                let physical=self.physical(&path);
                match self.fs.remove_tree(&physical,true){Ok(_)|Err(Error::NotFound)=>{},Err(_)=>{
                    if let Role::Lease{effects,..}=&mut self.channels[index].role{*effects=LeaseEffects::Unknown;}
                    return Err(status::IO);
                }}
            }
        }
        // effects_settled (crate::effects, "Lease settlement"): never while the
        // ledger lists an op of this lease pending. Ask for the commit, then
        // read the ledger again.
        let [slot,issue]=reference.words();
        let pending=|server:&Self|server.effects.as_ref().is_some_and(|ledger|ledger.pending_for(slot,issue));
        if pending(self) {
            let failed=(self.settle_commit)(self).is_err();
            self.observe_effects();
            if failed || self.fs.poisoned(){
                if let Role::Lease{effects,..}=&mut self.channels[index].role{*effects=LeaseEffects::Unknown;}
                return Err(status::IO);
            }
            // Deferred (the management path): the commit asked for is a cycle
            // the loop has yet to complete, and `fence_lease_deferred` wants
            // one covering these ops; no pass bound applies, because the loop
            // completes every cycle or stops (a device error is fatal).
            if pending(self) && self.defer {return Ok(false);}
            if pending(self){
                let passes=self.unsettled_passes.entry([slot,issue]).or_insert(0);*passes+=1;
                if *passes<SETTLE_PASSES{return Ok(false);}
                // Bounded: report what never settled as unknown, then settle.
                let unknown=self.effects.as_mut().map(|ledger|ledger.unknown_for(slot,issue)).unwrap_or_default();
                for record in unknown{self.effect_record(record);}
            }
        }
        self.unsettled_passes.remove(&[slot,issue]);
        if let Role::Lease{effects,..}=&mut self.channels[index].role{*effects=LeaseEffects::Settled;}
        Ok(true)
    }
    /// Called with the authenticated kernel's exact retired observation.
    pub fn forget_lease(&mut self,observation:LeaseStatus)->Result<(),i64> {
        let index=self.lease_index(observation.reference())?;
        if observation.phase()!=4 || observation.physical_objects()!=0{return Err(status::BUSY);}
        let Role::Lease{target,fenced:true,effects:LeaseEffects::Settled,..}=self.channels[index].role else{return Err(status::BUSY);};
        // Withdrawal (which clears any held entry) always precedes fence and
        // forget; enforce it rather than rely on call order (audit L4).
        debug_assert!(self.channels[index].held.is_none(),"a forgotten lease row still has a held entry");
        if target!=observation.target() || !self.channels[index].opens.is_empty(){return Err(status::BAD_HANDLE);}
        let channel=&mut self.channels[index];channel.role=Role::Unbound;channel.mounts.clear();channel.next_open=1;channel.draining=false;
        Ok(())
    }

    /// Trusted construction only: init gave this trailing channel to one
    /// non-spawning logger generation, never to a session or worker pool.
    /// Its path ceiling is checked server-side on every ordinary operation.
    pub fn attach_logger(&mut self, channel:usize)->bool {
        let Some(target)=self.channels.get_mut(channel) else{return false};
        if channel==CONTROL || target.role!=Role::Unbound{return false}
        target.role=Role::Logger;target.mounts=alloc::vec![Mount::new(crate::log::DIR,true)];true
    }
    /// Trusted construction only: init gave this channel to its one private
    /// maintenance inspector. Its ceiling is the report directory, checked
    /// server-side on every operation like any mount.
    pub fn attach_maintenance(&mut self, channel: usize) -> bool {
        let Some(target) = self.channels.get_mut(channel) else {
            return false;
        };
        if channel == CONTROL || target.role != Role::Unbound {
            return false;
        }
        target.role = Role::Maintenance;
        target.mounts = alloc::vec![Mount::new(crate::maintenance::DIR, true)];
        self.maintenance = true;
        true
    }
    pub fn retire_logger(&mut self,channel:usize) {
        if self.channels.get(channel).is_some_and(|c|c.role==Role::Logger){self.drop_opens(channel);self.drop_held(channel);}
    }
    /// Whether `channel` is a file helper's (`crate::route`): the loop
    /// writes it forwarded requests and reads their answers.
    pub fn is_helper(&self, channel: usize) -> bool {
        self.channels.get(channel).is_some_and(|c| matches!(c.role, Role::Helper { .. }))
    }
    /// The helper on `channel`, if any, is over: the channel is being
    /// taken back by its session or the session is ending. Its askers are
    /// answered `IO` now; its mounts answer `IO` until detached.
    fn end_helper(&mut self, channel: usize) {
        for pending in self.routing.end_helper(channel) {
            self.route_answer(&pending, reply(Err(status::IO)));
        }
    }
    /// The next forwarded request to write to `helper`'s channel. The loop
    /// writes it as it writes a reply, without waiting on the helper.
    pub fn helper_outbound(&mut self, helper: usize) -> Option<Vec<u8>> {
        self.routing.take_outbound(helper)
    }
    /// `helper`'s channel ended (end of file, or nobody reads it any
    /// more): its askers are answered `IO` now, and so is every later
    /// request under its mounts.
    pub fn helper_dead(&mut self, helper: usize) {
        for pending in self.routing.helper_dead(helper) {
            self.route_answer(&pending, reply(Err(status::IO)));
        }
    }
    /// The loop's look at a live helper's pipes: once only the spare's two
    /// keepers (sshd and the session's process) hold its ends and nothing
    /// it sent is unread, the helper process is gone, and it is ended as
    /// [`Server::helper_dead`] does. Without this its askers would wait out
    /// the deadline until the session reused the spare.
    pub fn check_helper(&mut self, helper: usize, state: Option<PipeState>) -> bool {
        if !self.is_helper(helper) || !self.routing.alive(helper) {
            return false;
        }
        if !state.is_some_and(|state| state.held_by(2) && state.request_available == 0) {
            return false;
        }
        self.helper_dead(helper);
        true
    }
    /// Whether the loop hands `body` to the lease registry: a lease request
    /// by its opcode, from any channel but a helper's, whose frames are
    /// answers that start with a status, not an opcode.
    pub fn lease_request(&self, channel: usize, body: &[u8]) -> bool {
        !self.is_helper(channel) && matches!(body.first(), Some(&op::LEASE_CHILD) | Some(&op::LEASE_ROOT))
    }
    /// Answers `TIMED_OUT` to every forwarded request past its deadline.
    /// Called once a pass; costs nothing when nothing is forwarded.
    pub fn expire_routes(&mut self, now: u64) -> usize {
        let expired = self.routing.expire(now);
        for pending in &expired {
            self.route_answer(pending, reply(Err(status::TIMED_OUT)));
        }
        expired.len()
    }
    pub fn route_stats(&self) -> route::Stats {
        self.routing.stats
    }
    /// Forwarded requests not yet answered.
    pub fn routed_pending(&self) -> usize {
        self.routing.pending()
    }
    /// Forwarded requests waiting to be written to `helper`.
    pub fn helper_queued(&self, helper: usize) -> usize {
        self.routing.queued(helper)
    }
    fn route_answer(&mut self, pending: &route::Pending, frame: proto::UnstampedFrame) {
        // A channel no longer parked for that request gets nothing.
        self.release_external(pending.channel, pending.seq, frame);
    }
    /// The view on `channel` is over: its routed mounts, what it had open
    /// under them, and any answer it was waiting for.
    fn end_routes(&mut self, channel: usize) {
        self.channels[channel].routes.clear();
        self.channels[channel].remote.clear();
        self.channels[channel].grant = None;
        self.routing.drop_channel(channel);
    }
    /// Handle numbers in `channel`'s open table (the REBIND report).
    pub fn open_handles(&self,channel:usize)->Vec<u64>{self.channels.get(channel).map_or(Vec::new(),|c|c.opens.keys().copied().collect())}
    pub fn logger_opens(&self)->usize {self.channels.iter().filter(|c|c.role==Role::Logger).map(|c|c.opens.len()).sum()}
    pub fn logger_quiet(&self,channel:usize)->bool {
        self.channels.get(channel).is_some_and(|c|c.role==Role::Logger&&c.opens.is_empty())
    }

    /// How many released channels have left draining since the server
    /// started: each channel a RELEASE marks draining is counted once, when
    /// it settles. The loop reports it as `settled_releases`.
    pub fn settled(&self) -> u64 {
        self.settled
    }

    /// Binds `/bin` and `/share` to the release tree `/releases/<id>/`
    /// for the rest of this server's life (`docs/RELEASE.md` section 3,
    /// item 3): once, from the record that passed `release::select`.
    /// Returns false, changing nothing, when a release is already bound.
    pub fn bind_release(&mut self, id: &[u8]) -> bool {
        if self.release.is_some() {
            return false;
        }
        self.release = Some(id.to_vec());
        true
    }

    pub fn recover_config(&mut self)->Result<(),Error>{self.config.recover(&mut self.fs)}
    /// Whether a trial needs a clock sample for its expiry check.
    pub fn config_expiry_pending(&self) -> bool {
        self.config.deadline.is_some()
    }
    pub fn expire_config(&mut self,now:u64)->Result<bool,Error>{self.config.expire(&mut self.fs,now)}
    fn config_open_generations(&self)->Vec<u64>{
        let mut blocked=Vec::new();
        let Ok(dirs)=self.fs.read_dir(crate::config::ROOT) else{return blocked;};
        for (name,_) in dirs {
            let Some(id)=core::str::from_utf8(&name).ok().and_then(|s|s.strip_prefix('g')).and_then(|s|u64::from_str_radix(s,16).ok()) else{continue;};
            let serials:Vec<u64>=(0..crate::config::COMPONENTS.len()).filter_map(|i|self.fs.stat(&crate::config::path(id,i)).ok().map(|a|a.serial)).collect();
            if self.channels.iter().any(|ch|ch.opens.values().any(|o|self.fs.fstat(o.fs).is_ok_and(|a|serials.contains(&a.serial)))){blocked.push(id);}
        }blocked
    }

    /// Where a logical path (normalized, already authorized) is stored:
    /// below a bound root, inside the selected tree; anywhere else, the
    /// path itself. Every filesystem call the dispatcher makes on a
    /// client's behalf goes through this.
    pub fn physical(&self, path: &[u8]) -> Vec<u8> {
        if let Some(mapped)=self.config.resolve(path){
            // A generation without an optional component leaves that path as
            // it was before the component existed: the image's own file, if
            // any. An installation older than the component keeps its policy.
            if !(crate::config::optional(path) && self.fs.stat(&mapped)==Err(Error::NotFound)) {return mapped;}
        }
        if let Some(id) = &self.release
            && BOUND.iter().any(|root| within(path, root))
        {
            return crate::release::tree_path(id, path);
        }
        path.to_vec()
    }

    pub fn channels(&self) -> usize {
        self.channels.len()
    }

    /// Removes everything under the scratch root: what sessions of an
    /// earlier boot left there when the machine reset under them. Before
    /// the server first serves, so no session of this boot has anything
    /// there yet. Returns the objects removed; a missing scratch root is
    /// nothing to sweep.
    pub fn sweep_scratch(&mut self) -> Result<usize, Error> {
        let entries = match self.fs.read_dir(SCRATCH) {
            Ok(entries) => entries,
            Err(Error::NotFound) => return Ok(0),
            Err(error) => return Err(error),
        };
        let mut removed = 0;
        for (name, attr) in entries {
            let mut path = SCRATCH.to_vec();
            path.push(b'/');
            path.extend_from_slice(&name);
            if attr.kind == Kind::Dir {
                removed += self.fs.remove_tree(&path, true)?;
            } else {
                self.fs.unlink(&path)?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Current file-server table occupancy at one dispatcher boundary:
    /// bound session roles, open file records, and released channels still
    /// draining prior requests.
    pub fn capacity(&self) -> (usize, usize, usize) {
        let bound = self
            .channels
            .iter()
            .filter(|channel| matches!(&channel.role, Role::Session { .. }|Role::Lease{root:true,active:true,fenced:false,..}))
            .count();
        let opens = self
            .channels
            .iter()
            .map(|channel| channel.opens.len())
            .sum();
        let draining = self
            .channels
            .iter()
            .filter(|channel| channel.draining)
            .count();
        (bound, opens, draining)
    }

    /// Whether the loop reads `channel` now: bound, the control channel,
    /// or released and not yet quiet. A released channel with work waiting
    /// is not bound before the loop has consumed it (`bind` answers BUSY),
    /// so what a bind discards is only what nobody sent as that
    /// binding's work.
    pub fn active(&self, channel: usize) -> bool {
        self.channels[channel].serves() || self.channels[channel].draining
            || (self.is_helper(channel) && self.routing.alive(channel))
    }

    /// Whether `channel` was released and may still have other holders.
    pub fn draining(&self, channel: usize) -> bool {
        self.channels[channel].draining
    }

    /// Stops reading a released channel once only the keeper holds it.
    pub fn settle(&mut self, channel: usize, state: Option<PipeState>) -> bool {
        if self.channels[channel].draining && state.is_some_and(|state| state.quiescent(1)) {
            self.channels[channel].draining = false;
            // Released: its holder is gone and never reads a held reply.
            self.drop_held(channel);
            self.drained(channel);
            self.settled = self.settled.saturating_add(1);
            return true;
        }
        false
    }

    /// Commits file data written more than [`COMMIT_TICKS`] ago, whole,
    /// before returning (the synchronous form; the loop uses
    /// [`Server::commit_step`]).
    pub fn idle_commit(&mut self, now: u64) -> Result<bool, Error> {
        match self.dirty_since {
            Some(since) if now.saturating_sub(since) >= COMMIT_TICKS => {
                self.dirty_since = None;
                let result = self.fs.sync();
                self.observe_effects();
                result?;
                self.synced_effects();
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Serves one request as the loop does (docs/fsd-split-commit-20261120/CONTRACT.md): its
    /// effect is applied now and its commit left to the loop's cycles. The
    /// reply is returned with the request's sequence when it can go now.
    /// A held reply or redispatch parks the channel until `take_released`
    /// or `take_retry`. CONFIG stays synchronous (contract 7a).
    pub fn serve(&mut self, channel: usize, seq: u64, body: &[u8], pipes: &dyn Fn(usize) -> Option<PipeState>, now: u64) -> Option<Vec<u8>> {
        self.serve_once(channel, seq, body, pipes, now, false).map(|reply| reply.stamp(seq))
    }

    fn serve_once(&mut self, channel: usize, seq: u64, body: &[u8], pipes: &dyn Fn(usize) -> Option<PipeState>, now: u64, retry: bool) -> Option<proto::UnstampedFrame> {
        if self.is_helper(channel) {
            self.helper_reply(channel, seq, body);
            return None;
        }
        match self.route(channel, seq, body, now) {
            Routed::Local => {}
            Routed::Reply(frame) => return Some(frame),
            Routed::Held => return None,
        }
        let durability = self.durability(channel, body);
        let deferred = !matches!(body.first(), Some(&op::CONFIG | &op::PASSWD | &op::VERSIONS | &op::RECOVERY_LOGIN));
        self.fs.take_shortfall();
        if deferred {
            self.defer = true;
            self.fs.set_deferred_commits(true);
        }
        let reply = self.dispatch_unstamped(channel, body, pipes, now);
        self.defer = false;
        self.fs.set_deferred_commits(false);
        let status = reply.reply_status();
        let op = body.first().copied().unwrap_or(0);
        let shortfall = self.fs.take_shortfall();
        if status == errno(Error::NoSpace) && !retry && let Some(n) = shortfall {
            // Allocation is all or nothing and precedes every change, so
            // the request changed nothing and can run again after the
            // cycles that free enough (contract section 3).
            let after = match self.fs.space(n) {
                Space::AfterInflight => self.fs.cycle_in_flight(),
                Space::AfterNext => Some(self.fs.cycles_begun() + 1),
                Space::Now | Space::Never => None,
            };
            if let Some(after) = after {
                self.channels[channel].held = Some(Held::Redispatch { after, seq, body: body.to_vec(), since: now });
                return None;
            }
        }
        let hold = status >= 0 && match durability {
            Durability::No => false,
            Durability::WhilePending => self.fs.pending(),
            Durability::Always => true,
        };
        if hold {
            let ticket = self.fs.cycles_begun() + 1;
            self.channels[channel].held = Some(Held::Reply { ticket, seq, frame: reply, commit: matches!(op, op::COMMIT), since: now, op });
            return None;
        }
        Some(reply)
    }

    /// Rule R4: which requests' successes promise durability.
    fn durability(&self, channel: usize, body: &[u8]) -> Durability {
        let mut reader = Reader(body);
        match reader.u8() {
            Some(op::COMMIT | op::SYNC) => Durability::Always,
            Some(op::CLOSE) => {
                let wrote = reader.u64().and_then(|handle| self.channels[channel].opens.get(&handle)).is_some_and(|open| open.wrote);
                if wrote { Durability::Always } else { Durability::No }
            }
            Some(op::OPEN) => match reader.u32() {
                Some(flags) if flags & (8 | 16) != 0 => Durability::WhilePending,
                _ => Durability::No,
            },
            // LOGGER_BEGIN that drops a written file promises what CLOSE
            // of it does (composition audit D4).
            Some(op::LOGGER_BEGIN) if self.channels[channel].opens.values().any(|open| open.wrote) => Durability::Always,
            Some(op::MKDIR | op::RMDIR | op::UNLINK | op::RENAME | op::SET_READONLY_PATH | op::SET_READONLY
                | op::BIND | op::RELEASE | op::LOGGER_BEGIN) => Durability::WhilePending,
            _ => Durability::No,
        }
    }

    /// Whether `channel` has a served request not yet answered (a held
    /// reply, a retry, or a lease reserve the registry finishes): the loop
    /// takes no further request from it. For CONTROL it is also the
    /// in-place release's precondition: a standby REBIND is not taken while
    /// CONTROL is parked, so the held reply is recorded and carried as the
    /// REBIND's `last_reply`, never dropped (fsd-release contract 2.2 step 1
    /// and section 8).
    pub fn parked(&self, channel: usize) -> bool {
        self.channels.get(channel).is_some_and(|c| c.held.is_some())
    }

    /// Clears `channel`'s held entry without answering: only for a defunct
    /// recipient (a bind's target slot, a dead or withdrawn holder, a
    /// retired logger, a released slot or one that settled, an underived
    /// spare). Never CONTROL, which carries BIND's and RELEASE's own held
    /// replies across a rebind. Commit cycles are
    /// not owned by clients and go on.
    pub fn drop_held(&mut self, channel: usize) {
        if let Some(target) = self.channels.get_mut(channel) {
            target.held = None;
        }
    }

    /// Held entries in total (at most one per channel).
    pub fn held(&self) -> usize {
        self.channels.iter().filter(|c| c.held.is_some()).count()
    }

    /// Whether a cycle should begin now (none is in flight): `Some(false)`
    /// when a held entry waits for a cycle not yet completed, `Some(true)`
    /// when only the idle timer asks.
    fn wants_cycle(&self, now: u64) -> Option<bool> {
        let completed = self.fs.cycles_completed();
        let waiting = self.wanted > completed || self.channels.iter().any(|c| match &c.held {
            Some(Held::Reply { ticket, .. }) => *ticket > completed,
            Some(Held::Redispatch { after, .. }) => *after > completed,
            Some(Held::External { .. }) | None => false,
        });
        if waiting {
            return Some(false);
        }
        match self.dirty_since {
            Some(since) if now.saturating_sub(since) >= COMMIT_TICKS => Some(true),
            _ => None,
        }
    }

    /// Commit work is waiting: a cycle in flight or one to begin.
    pub fn commit_due(&self, now: u64) -> bool {
        self.fs.cycle_in_flight().is_some() || self.wants_cycle(now).is_some()
    }

    /// One bounded piece of commit work (contract 5.3): a step of the cycle
    /// in flight, or beginning the next one when a held entry waits for it
    /// or the idle timer expired. A device error poisons the filesystem.
    pub fn commit_step(&mut self, now: u64) -> Result<CommitWork, Error> {
        if self.fs.cycle_in_flight().is_some() {
            return self.fs.step_cycle().map(CommitWork::Stepped);
        }
        let Some(idle) = self.wants_cycle(now) else { return Ok(CommitWork::None) };
        // Data written before this begins is covered by its flushes.
        self.dirty_since = None;
        self.idle_cycle = idle;
        self.fs.begin_cycle().map(|kind| CommitWork::Began { kind, idle })
    }

    /// Whether the idle timer began the cycle in flight (or last completed).
    pub fn idle_cycle(&self) -> bool {
        self.idle_cycle
    }

    /// Asks for commit cycles until `ticket` has completed: a lease
    /// effect on the management path waits for it (contract 7a, phase 2).
    pub fn want_cycle(&mut self, ticket: u64) {
        self.wanted = self.wanted.max(ticket);
    }

    /// Runs `effect` with its commits left to the loop's cycles, as `serve`
    /// does for a request; returns its result and the ticket (the first
    /// cycle begun after it) when anything is not yet durable. The ticket
    /// is wanted at once.
    fn deferred<R>(&mut self, effect: impl FnOnce(&mut Self) -> R) -> (R, Option<u64>) {
        self.defer = true;
        self.fs.set_deferred_commits(true);
        let result = effect(self);
        self.defer = false;
        self.fs.set_deferred_commits(false);
        let ticket = self.fs.pending().then(|| self.fs.cycles_begun() + 1);
        if let Some(ticket) = ticket {
            self.want_cycle(ticket);
        }
        (result, ticket)
    }

    /// `prepare_lease` with its namespace effects left to a cycle: the
    /// kernel calls that publish the lease wait for the returned ticket.
    pub fn prepare_lease_deferred(&mut self, reference: Reservation) -> (Result<(), i64>, Option<u64>) {
        self.deferred(|server| server.prepare_lease(reference))
    }

    /// `fence_lease` with its settlement left to a cycle: retirement waits
    /// for the returned ticket. An already settled lease takes none, so a
    /// row revisited pass after pass keeps the ticket of the pass that
    /// settled it. While the ledger lists an op of the lease pending, the
    /// ticket also covers it (every op's ticket is at most `cycles_begun + 1`),
    /// so a cycle that settles it is wanted even with nothing dirty.
    pub fn fence_lease_deferred(&mut self, reference: Reservation) -> (Result<bool, i64>, Option<u64>) {
        let settled = self.lease_index(reference).ok().is_some_and(|index|
            matches!(self.channels[index].role, Role::Lease { effects: LeaseEffects::Settled, .. }));
        if settled {
            return (self.fence_lease(reference), None);
        }
        let (result, mut ticket) = self.deferred(|server| server.fence_lease(reference));
        let [slot, issue] = reference.words();
        if self.effects.as_ref().is_some_and(|ledger| ledger.pending_for(slot, issue)) {
            let covering = self.fs.cycles_begun() + 1;
            ticket = Some(ticket.map_or(covering, |ticket| ticket.max(covering)));
            self.want_cycle(covering);
        }
        (result, ticket)
    }

    /// Parks `channel` for a lease reserve the registry will answer.
    pub fn hold_external(&mut self, channel: usize, seq: u64, since: u64, op: u8) {
        self.channels[channel].held = Some(Held::External { seq, since, op });
    }

    /// The registry's answer to the parked reserve whose request carried
    /// `seq`: queued for the loop to send. A channel no longer parked for
    /// that request (its holder is gone, or parked for a later one) gets
    /// nothing.
    pub fn release_external(&mut self, channel: usize, answers: u64, frame: proto::UnstampedFrame) -> bool {
        let Some(target) = self.channels.get_mut(channel) else { return false };
        let Some(Held::External { seq, since, op }) = target.held else { return false };
        if seq != answers {
            return false;
        }
        target.held = None;
        self.external.push(Released { channel, frame: frame.stamp(seq), since, op });
        true
    }

    /// Held replies whose cycle has completed, ready to send, and lease
    /// reserve answers the registry released.
    pub fn take_released(&mut self) -> Vec<Released> {
        self.advance_releases();
        let completed = self.fs.cycles_completed();
        let sequence = self.fs.sequence();
        let mut released = core::mem::take(&mut self.external);
        for (channel, target) in self.channels.iter_mut().enumerate() {
            if let Some(Held::Reply { ticket, .. }) = &target.held && *ticket <= completed {
                let Some(Held::Reply { seq, mut frame, commit, since, op, .. }) = target.held.take() else { unreachable!() };
                if commit {
                    // COMMIT reports the durable sequence its cycle reached.
                    frame = Frame::reply(0).u64(sequence).finish_unstamped();
                }
                released.push(Released { channel, frame: frame.stamp(seq), since, op });
            }
        }
        released
    }

    /// `channel`'s request to serve again, if its cycle has completed. The
    /// loop takes it on that channel's own round-robin turn, as the one
    /// request that pass serves (contract 5.3), never several in a pass.
    pub fn take_retry(&mut self, channel: usize) -> Option<Retry> {
        let completed = self.fs.cycles_completed();
        let target = self.channels.get_mut(channel)?;
        if !matches!(&target.held, Some(Held::Redispatch { after, .. }) if *after <= completed) {
            return None;
        }
        let Some(Held::Redispatch { seq, body, since, .. }) = target.held.take() else { unreachable!() };
        Some(Retry { channel, seq, body, since })
    }

    /// Serves a [`Retry`] once more: a second shortfall is answered
    /// `NO_SPACE`, never deferred again; a durability success is held as
    /// in [`Server::serve`].
    pub fn serve_retry(&mut self, retry: &Retry, pipes: &dyn Fn(usize) -> Option<PipeState>, now: u64) -> Option<Vec<u8>> {
        self.serve_once(retry.channel, retry.seq, &retry.body, pipes, now, true).map(|reply| reply.stamp(retry.seq))
    }

    /// Something other than a client wrote the filesystem (the server's
    /// own log): the idle commit covers it like a client's write.
    pub fn note_write(&mut self, now: u64) {
        self.dirty_since.get_or_insert(now);
    }

    /// Commits everything, before returning. Inside `serve` it does
    /// nothing: the request's reply is held for a cycle instead.
    pub fn sync(&mut self) -> Result<(), Error> {
        if self.defer {
            return Ok(());
        }
        self.dirty_since = None;
        let result = self.fs.sync();
        self.observe_effects();
        if result.is_ok() {
            self.synced_effects();
        }
        result
    }

    /// Closes every file of `channel` (its framing is lost or its holder
    /// is gone), committing what they wrote. Returns how many it closed.
    pub fn drop_opens(&mut self, channel: usize) -> usize {
        let opens = core::mem::take(&mut self.channels[channel].opens);
        let mut wrote = false;
        for open in opens.values() {
            if self.fs.close(open.fs).is_err() { self.failed_close(channel); }
            wrote |= open.wrote;
        }
        if wrote && self.sync().is_err() { self.failed_close(channel); }
        opens.len()
    }

    /// Serves one request `body` that arrived on `channel`; returns the
    /// whole reply frame, sequence 0. `pipes` reports a channel's pipe
    /// state for the binding checks.
    pub fn dispatch(
        &mut self,
        channel: usize,
        body: &[u8],
        pipes: &dyn Fn(usize) -> Option<PipeState>,
        now: u64,
    ) -> Vec<u8> {
        self.dispatch_unstamped(channel, body, pipes, now).stamp(0)
    }

    /// [`Server::dispatch`] with the reply unstamped
    /// ([`Frame::finish_unstamped`]), for serving and holding replies.
    fn dispatch_unstamped(
        &mut self,
        channel: usize,
        body: &[u8],
        pipes: &dyn Fn(usize) -> Option<PipeState>,
        now: u64,
    ) -> proto::UnstampedFrame {
        // Before: a listing must not trail a commit made outside a request
        // (lease preparation, scratch removal). After: a CLOSE, SYNC or
        // COMMIT, or a commit inside the filesystem.
        self.observe_effects();
        let reply = self.dispatch_request(channel, body, pipes, now);
        self.observe_effects();
        reply
    }

    fn dispatch_request(
        &mut self,
        channel: usize,
        body: &[u8],
        pipes: &dyn Fn(usize) -> Option<PipeState>,
        now: u64,
    ) -> proto::UnstampedFrame {
        let mut reader = Reader(body);
        let Some(code) = reader.u8() else {
            return reply(Err(status::INVALID));
        };
        if self.lease_mode && matches!(code,op::BIND|op::RELEASE|op::DERIVE|op::UNDERIVE|op::HELPER|op::ATTACH|op::DETACH){return reply(Err(status::UNSUPPORTED));}
        match code {
            op::RECOVERY_LOGIN => {
                if channel != CONTROL || self.channels[channel].mount_for(crate::write_guard::LOCAL_PATH).is_none() {
                    return reply(Err(status::DENIED));
                }
                reply(crate::repair::enroll(&mut self.fs,reader.rest()).map(|()|0).map_err(errno))
            }
            op::PASSWD => {
                if channel != CONTROL || self.channels[channel].mount_for(crate::write_guard::LOCAL_PATH).is_none() {
                    return reply(Err(status::DENIED));
                }
                let result = crate::write_guard::replace_local(&mut self.fs, reader.rest());
                match result {
                    // The comparison and these filesystem refusals stop before
                    // the replacing rename can publish. A poisoned mount can
                    // never attest that the refusal was clean.
                    Err(error @ (Error::Denied | Error::ReadOnlyFs | Error::NoSpace | Error::Exists))
                        if self.fs.stat(crate::write_guard::LOCAL_PATH).is_ok() =>
                    {
                        Frame::reply(errno(error)).bytes(proto::PASSWD_REFUSED).finish_unstamped()
                    }
                    other => reply(other.map(|()| 0).map_err(errno)),
                }
            }
            op::CONFIG if channel!=CONTROL => reply(Err(status::DENIED)),
            op::CONFIG => {
                let blocked=self.config_open_generations();
                match self.config.request(&mut self.fs,&mut reader,now,&blocked) {
                    Ok(payload)=>Frame::reply(0).bytes(&payload).finish_unstamped(),
                    Err(error)=>reply(Err(errno(error))),
                }
            }
            op::LOGGER_BEGIN if self.channels[channel].role != Role::Logger => reply(Err(status::DENIED)),
            op::LOGGER_BEGIN => {
                if !reader.0.is_empty() {return reply(Err(status::INVALID));}
                self.drop_opens(channel);
                reply(Ok(0))
            }
            op::BIND | op::RELEASE | op::NOTICE if channel != CONTROL => reply(Err(status::DENIED)),
            op::NOTICE => {
                let text = reader.rest();
                if text.len() > proto::MAX_NOTICE {
                    return reply(Err(status::INVALID));
                }
                let shown = text
                    .iter()
                    .map(|&b| if (0x20..0x7f).contains(&b) { b } else { b'?' })
                    .collect();
                self.events.push(Event::Notice(shown));
                reply(Ok(0))
            }
            op::BIND => {
                let result = self.bind(&mut reader, pipes);
                reply(result)
            }
            op::RELEASE => {
                let result = self.release(&mut reader);
                reply(result)
            }
            // Before anything else a client may ask who serves it, on any
            // channel: the answer is a constant of this build.
            op::VERSION if reader.0.is_empty() => Frame::reply(0)
                .bytes(&crate::version::encode(&crate::version::compiled()))
                .finish_unstamped(),
            op::VERSION => reply(Err(status::INVALID)),
            _ if !self.channels[channel].serves() => {
                self.refuse_effect(channel);
                reply(Err(status::DENIED))
            }
            op::DERIVE => {
                let result = self.derive(channel, &mut reader, pipes);
                if let Err(status) = result {
                    self.events.push(Event::DeriveRefused {
                        owner: channel,
                        status,
                    });
                }
                reply(result)
            }
            op::UNDERIVE => {
                let result = self.underive(channel, &mut reader);
                reply(result)
            }
            op::HELPER => {
                let result = self.become_helper(channel, &mut reader);
                reply(result)
            }
            op::ATTACH => {
                let result = self.attach(channel, &mut reader);
                reply(result)
            }
            op::DETACH => {
                let result = self.detach(channel, &mut reader);
                reply(result)
            }
            op::MOUNTS => Frame::reply(0)
                .mounts(&self.channels[channel].mounts)
                .finish_unstamped(),
            op::SPACE => {
                let geometry = self.fs.geometry();
                Frame::reply(0)
                    .u32(absd_fs::BLOCK as u32)
                    .u32(geometry.data_blocks)
                    .u32(self.fs.free_blocks())
                    .u32(0)
                    .u64(self.fs.fs_id())
                    .u64(self.fs.sequence())
                    .finish_unstamped()
            }
            op::COMMIT => match self.sync() {
                Ok(()) => Frame::reply(0).u64(self.fs.sequence()).finish_unstamped(),
                Err(error) => reply(Err(errno(error))),
            },
            op::READ_AT => self.read_at(channel, &mut reader),
            op::FSTAT | op::STAT => self.stat(channel, code, &mut reader),
            op::READ_DIR => self.read_dir(channel, &mut reader),
            op::CANONICAL => self.canonical(channel, &mut reader),
            op::VERSIONS => {
                use crate::personal_history::{HOME, Outcome, STAGED, request};
                let caller = &self.channels[channel];
                if !matches!(caller.role, Role::Lease { .. } | Role::Session { .. } | Role::Spare { .. })
                    || !caller.mount_for(HOME).is_some_and(|m| m.writable && m.path == HOME)
                    || caller.mounts.iter().any(|m| m.path != HOME && within(&m.path, HOME))
                    || route::covering(&caller.routes, HOME).is_some()
                    || route::below(&caller.routes, HOME)
                {
                    return reply(Err(status::DENIED));
                }
                match request(&mut self.fs, reader.rest()) {
                    Err(e) => reply(Err(errno(e))),
                    Ok(Outcome::Reply(data)) => Frame::reply(0).bytes(&data).finish_unstamped(),
                    Ok(Outcome::Publish(prepared, data)) => {
                        match self.effect(channel, |fs| prepared.publish(fs)) {
                            Err(e) => reply(Err(e)),
                            Ok(()) => Frame::reply(0).bytes(&data).finish_unstamped(),
                        }
                    }
                    Ok(Outcome::Repair(path)) => {
                        match self.effect(channel, |fs| fs.rename(STAGED, &path, false)) {
                            Err(e) => reply(Err(e)),
                            Ok(()) => Frame::reply(0).bytes(b"Repaired saved contents. Current file unchanged.\n").finish_unstamped(),
                        }
                    }
                    Ok(Outcome::Restore(path)) => {
                        match self.effect(channel, |fs| fs.rename(STAGED, &path, false)) {
                            Err(e) => reply(Err(e)),
                            Ok(()) => Frame::reply(0).bytes(b"Restored. Earlier versions remain available.\n").finish_unstamped(),
                        }
                    }
                }
            }
            op::FILE_USERS => match self.file_users(channel, &mut reader) {
                Ok(rows) => {
                    let mut result = Frame::reply(0);
                    for (pid, count) in rows {
                        result = result.u64(pid).u64(count);
                    }
                    result.finish_unstamped()
                }
                Err(code) => reply(Err(code)),
            },
            op::EFFECTS if !reader.0.is_empty() => reply(Err(status::INVALID)),
            op::EFFECTS => match &self.effects {
                Some(ledger) => Frame::reply(0).bytes(&ledger.listing(self.fs.sequence())).finish_unstamped(),
                None => reply(Err(status::UNSUPPORTED)),
            },
            _ => {
                // Effects are accepted at `Server::effect`, after the checks.
                let result = self.simple(channel, code, &mut reader, now);
                reply(result)
            }
        }
    }

    fn path(reader: &mut Reader) -> Result<Vec<u8>, i64> {
        normalize(reader.rest()).ok_or(status::INVALID)
    }

    fn open_of(&self, channel: usize, reader: &mut Reader) -> Result<(u64, Open), i64> {
        let handle = reader.u64().ok_or(status::INVALID)?;
        let open = self.channels[channel]
            .opens
            .get(&handle)
            .copied()
            .ok_or(status::BAD_HANDLE)?;
        Ok((handle, open))
    }

    // Commit the preimage before effect_on samples its cycle ticket.
    // No request can interleave name resolution and the following effect.
    fn remember(&mut self, path: &[u8]) -> Result<(), i64> {
        let result = crate::personal_history::capture(&mut self.fs, path);
        self.observe_effects();
        result.map_err(errno)
    }

    fn remember_open(&mut self, open: Open) -> Result<(), i64> {
        if open.needs_capture
            && let Some(path) = self.fs.linked_path(open.fs).map_err(errno)?
        {
            self.remember(&path)?;
        }
        Ok(())
    }

    fn simple(
        &mut self,
        channel: usize,
        code: u8,
        reader: &mut Reader,
        now: u64,
    ) -> Result<i64, i64> {
        match code {
            op::OPEN => {
                let flags = reader.u32().ok_or(status::INVALID)?;
                let path = Self::path(reader)?;
                self.open(channel, flags, &path, now)
            }
            op::CLOSE => {
                let (handle, open) = self.open_of(channel, reader)?;
                self.channels[channel].opens.remove(&handle);
                self.fs.close(open.fs).map_err(errno)?;
                // A file is durable once its writer closes it.
                if open.wrote {
                    self.sync().map_err(errno)?;
                }
                Ok(0)
            }
            op::WRITE_AT => {
                let (handle, open) = self.open_of(channel, reader)?;
                let offset = reader.u64().ok_or(status::INVALID)?;
                let data = reader.rest();
                if data.len() > MAX_IO {
                    return Err(status::INVALID);
                }
                if !open.writable {
                    return Err(status::DENIED);
                }
                if !data.is_empty() {
                    self.remember_open(open)?;
                }
                let written = self.effect_on(channel, Some(open.fs), |fs| fs.write_at(open.fs, offset, data))?;
                self.wrote(channel, handle, now);
                if written != 0 { self.captured(channel, handle); }
                Ok(written as i64)
            }
            op::SET_LEN => {
                let (handle, open) = self.open_of(channel, reader)?;
                let length = reader.u64().ok_or(status::INVALID)?;
                if !open.writable {
                    return Err(status::DENIED);
                }
                let changed = self.fs.fstat(open.fs).map_err(errno)?.size != length;
                if changed { self.remember_open(open)?; }
                self.effect_on(channel, Some(open.fs), |fs| fs.set_len(open.fs, length))?;
                self.wrote(channel, handle, now);
                if changed { self.captured(channel, handle); }
                Ok(0)
            }
            op::SYNC => {
                self.open_of(channel, reader)?;
                self.sync().map_err(errno)?;
                Ok(0)
            }
            op::SET_READONLY => {
                let (_, open) = self.open_of(channel, reader)?;
                let flag = reader.u8().ok_or(status::INVALID)?;
                if !open.writable {
                    return Err(status::READ_ONLY);
                }
                self.effect_on(channel, Some(open.fs), |fs| fs.set_readonly(open.fs, flag != 0))?;
                Ok(0)
            }
            op::SET_READONLY_PATH => {
                let flag = reader.u8().ok_or(status::INVALID)?;
                let path = Self::path(reader)?;
                self.channels[channel].writable_below(&path)?;
                let path = self.physical(&path);
                self.effect(channel, |fs| fs.set_readonly_path(&path, flag != 0))?;
                Ok(0)
            }
            op::MKDIR | op::RMDIR | op::UNLINK => {
                let path = Self::path(reader)?;
                let target = &self.channels[channel];
                match target.mount_for(&path) {
                    // mkdir of an existing mount point answers as the
                    // filesystem would.
                    Some(m) if code == op::MKDIR && m.path == path && m.writable => {}
                    _ => target.writable_below(&path)?,
                }
                if code == op::RMDIR {
                    target.writable_namespace(&path)?;
                }
                let path = self.physical(&path);
                if code == op::UNLINK { self.remember(&path)?; }
                self.effect(channel, |fs| match code {
                    op::MKDIR => fs.mkdir(&path),
                    op::RMDIR => fs.rmdir(&path),
                    _ => fs.unlink(&path),
                })?;
                Ok(0)
            }
            op::RENAME => {
                let noreplace = reader.u8().ok_or(status::INVALID)? != 0;
                let length = reader.u16().ok_or(status::INVALID)? as usize;
                let from = normalize(reader.take(length).ok_or(status::INVALID)?)
                    .ok_or(status::INVALID)?;
                let to = Self::path(reader)?;
                let target = &self.channels[channel];
                target.writable_namespace(&from)?;
                let replace_file = target.mount_for(&to).is_some_and(|mount| mount.permits_replacement(&to));
                if replace_file {
                    if target.ancestor(&to) || noreplace {
                        return Err(status::DENIED);
                    }
                } else {
                    target.writable_namespace(&to)?;
                }
                let (from, to) = (self.physical(&from), self.physical(&to));
                if !noreplace && from != to && self.fs.stat(&from).is_ok_and(|a| a.kind == Kind::File) {
                    self.remember(&to)?;
                }
                self.effect(channel, |fs| {
                    if replace_file && (fs.stat(&from)?.kind != Kind::File || fs.stat(&to)?.kind != Kind::File) {
                        return Err(Error::Invalid);
                    }
                    fs.rename(&from, &to, noreplace)
                })?;
                Ok(0)
            }
            op::LOCK => {
                let (_, open) = self.open_of(channel, reader)?;
                let mode = reader.u32().ok_or(status::INVALID)?;
                match mode {
                    0 => self.fs.unlock(open.fs),
                    1 => self.fs.try_lock(open.fs, false),
                    2 => self.fs.try_lock(open.fs, true),
                    _ => return Err(status::INVALID),
                }
                .map_err(errno)?;
                Ok(0)
            }
            _ => Err(status::UNSUPPORTED),
        }
    }

    fn captured(&mut self, channel: usize, handle: u64) {
        if let Some(open) = self.channels[channel].opens.get_mut(&handle) {
            open.needs_capture = false;
        }
    }

    fn wrote(&mut self, channel: usize, handle: u64, now: u64) {
        if let Some(open) = self.channels[channel].opens.get_mut(&handle) {
            open.wrote = true;
        }
        self.dirty_since.get_or_insert(now);
    }

    /// Flags as `std` passes them: 1 read, 2 write, 8 create, 16 create
    /// new, 32 truncate.
    fn open(&mut self, channel: usize, flags: u32, path: &[u8], now: u64) -> Result<i64, i64> {
        let flags = OpenFlags {
            read: flags & 1 != 0,
            write: flags & 2 != 0,
            create: flags & 8 != 0,
            create_new: flags & 16 != 0,
            truncate: flags & 32 != 0,
        };
        let wants_write = flags.write || flags.truncate || flags.create || flags.create_new;
        let target = &self.channels[channel];
        let writable = match target.mount_for(path) {
            Some(m) if wants_write && !m.writable => return Err(status::READ_ONLY),
            Some(m) => m.writable,
            None if target.ancestor(path) && !wants_write => false,
            None if target.ancestor(path) => return Err(status::READ_ONLY),
            None => return Err(status::NOT_FOUND),
        };
        if target.opens.len() + target.remote.len() >= MAX_OPEN {
            return Err(status::TOO_MANY);
        }
        // Creating or truncating changes the filesystem: an effect.
        let physical = self.physical(path);
        // Truncation is a write in every profile (steward ruling 2026-11-20):
        // one that shortens a file marks the handle written, so its CLOSE,
        // the session's end and the idle bound commit it. Truncating a file
        // that is already empty changes nothing and is not a write.
        let shortened = flags.truncate && self.fs.stat(&physical).is_ok_and(|attr| attr.size > 0);
        if shortened && !flags.create_new { self.remember(&physical)?; }
        let fs = if flags.create || flags.create_new || flags.truncate {
            self.last_effect = None;
            let fs = self.effect(channel, |fs| fs.open(&physical, flags))?;
            // A truncate writes the opened file: name it.
            if let (true, Some(op), Ok(attr)) = (flags.truncate, self.last_effect, self.fs.fstat(fs))
                && let Some(ledger) = self.effects.as_mut()
            {
                ledger.target(op, attr.serial);
            }
            fs
        } else {
            self.fs.open(&physical, flags).map_err(errno)?
        };
        let target = &mut self.channels[channel];
        let handle = target.next_open;
        target.next_open += 1;
        target.opens.insert(
            handle,
            Open {
                fs,
                writable,
                wrote: false,
                needs_capture: flags.write && !shortened,
            },
        );
        if shortened {
            self.wrote(channel, handle, now);
        }
        Ok(handle as i64)
    }

    fn read_at(&mut self, channel: usize, reader: &mut Reader) -> proto::UnstampedFrame {
        let result = (|| {
            let (_, open) = self.open_of(channel, reader)?;
            let offset = reader.u64().ok_or(status::INVALID)?;
            let length = (reader.u32().ok_or(status::INVALID)? as usize).min(MAX_IO);
            let mut buffer = vec![0u8; length];
            let count = self
                .fs
                .read_at(open.fs, offset, &mut buffer)
                .map_err(errno)?;
            buffer.truncate(count);
            Ok(buffer)
        })();
        match result {
            Ok(data) => Frame::reply(data.len() as i64).bytes(&data).finish_unstamped(),
            Err(code) => reply(Err(code)),
        }
    }

    // Resolve the caller's name inside its own view in the same dispatch
    // as the handle sample. A replacement at that path is a different file.
    fn file_users(&self, channel: usize, reader: &mut Reader) -> Result<BTreeMap<u64, u64>, i64> {
        let path = Self::path(reader)?;
        let caller = &self.channels[channel];
        if !matches!(caller.role, Role::Lease { .. } | Role::Session { .. } | Role::Spare { .. }) {
            return Err(status::DENIED);
        }
        if caller.mount_for(&path).is_none() {
            return Err(status::NOT_FOUND);
        }
        if route::covering(&caller.routes, &path).is_some() {
            return Err(status::UNSUPPORTED);
        }
        let file = self.fs.stat(&self.physical(&path)).map_err(errno)?;
        if file.kind != Kind::File {
            return Err(status::INVALID);
        }
        let mut counts = BTreeMap::new();
        for (index, owner) in self.channels.iter().enumerate() {
            for open in owner.opens.values() {
                let attr = self.fs.fstat(open.fs).map_err(errno)?;
                if (attr.fs_id, attr.serial) == (file.fs_id, file.serial) {
                    let pid = self.lease_authority(index).map_or(0, |a| a.pid);
                    *counts.entry(pid).or_insert(0) += 1;
                }
            }
        }
        if counts.len() > (proto::MAX_BODY - 8) / 16 {
            return Err(status::TOO_MANY);
        }
        Ok(counts)
    }

    fn stat(&mut self, channel: usize, code: u8, reader: &mut Reader) -> proto::UnstampedFrame {
        let result = if code == op::FSTAT {
            self.open_of(channel, reader)
                .and_then(|(_, open)| self.fs.fstat(open.fs).map_err(errno))
        } else {
            Self::path(reader).and_then(|path| {
                if !self.channels[channel].visible(&path) {
                    return Err(status::NOT_FOUND);
                }
                self.fs.stat(&self.physical(&path)).map_err(errno)
            })
        };
        match result {
            Ok(attr) => attr_bytes(Frame::reply(0), attr).finish_unstamped(),
            Err(code) => reply(Err(code)),
        }
    }

    fn read_dir(&mut self, channel: usize, reader: &mut Reader) -> proto::UnstampedFrame {
        let result = Self::path(reader).and_then(|path| {
            let target = &self.channels[channel];
            let cover = target.mount_for(&path);
            if cover.is_some_and(|mount| mount.permits_replacement(&path))
                && !target.mounts.iter().any(|mount| !mount.permits_replacement(&mount.path)
                    && within(&path, &mount.path))
            {
                return Err(status::DENIED);
            }
            let whole = cover.is_some();
            if !whole && !target.ancestor(&path) {
                return Err(status::NOT_FOUND);
            }
            let mut entries = self.fs.read_dir(&self.physical(&path)).map_err(errno)?;
            if let Some(id)=self.config.selected(){
                for (index,logical) in crate::config::PATHS.iter().enumerate(){
                    if let Some(slash)=logical.iter().rposition(|&b|b==b'/')
                        && &logical[..slash]==path.as_slice(){
                            let name=logical[slash+1..].to_vec();
                            let attr=self.fs.stat(&crate::config::path(id,index));
                            // An absent optional component: the directory is as it
                            // was, with the image's own file if there is one (OPEN agrees).
                            if attr==Err(Error::NotFound) && crate::config::COMPONENTS[index].optional {continue;}
                            entries.retain(|(n,_)|*n!=name);
                            entries.push((name,attr.map_err(errno)?));
                        }
                }entries.sort_by(|a,b|a.0.cmp(&b.0));
            }
            if path == b"/" {
                self.bound_roots(&mut entries);
            }
            let mut shown = Vec::new();
            for (name, attr) in entries {
                if !whole {
                    let mut child = if path == b"/" {
                        Vec::new()
                    } else {
                        path.clone()
                    };
                    child.push(b'/');
                    child.extend_from_slice(&name);
                    if !target.visible(&child) {
                        continue;
                    }
                }
                shown.push((name, attr));
            }
            Ok(shown)
        });
        match result {
            Ok(entries) => {
                let mut frame = Frame::reply(entries.len() as i64);
                for (name, attr) in &entries {
                    frame = attr_bytes(frame.u16(name.len() as u16).bytes(name), *attr);
                }
                if frame.0.len() > proto::MAX_BODY {
                    return reply(Err(status::INVALID));
                }
                frame.finish_unstamped()
            }
            Err(code) => reply(Err(code)),
        }
    }

    /// The root listing as clients see it: `releases` and `absd` never; `bin` and
    /// `share`, when a release is bound, as the selected tree's (whatever
    /// the root itself holds under those names), in name order.
    fn bound_roots(&self, entries: &mut Vec<(Vec<u8>, absd_fs::Attr)>) {
        entries.retain(|(name, _)| !HIDDEN.iter().any(|root| name.as_slice() == &root[1..]));
        if self.release.is_none() {
            return;
        }
        for root in BOUND {
            entries.retain(|(name, _)| name.as_slice() != &root[1..]);
            if let Ok(attr) = self.fs.stat(&self.physical(root)) {
                entries.push((root[1..].to_vec(), attr));
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
    }

    fn canonical(&mut self, channel: usize, reader: &mut Reader) -> proto::UnstampedFrame {
        let result = Self::path(reader).and_then(|path| {
            if !self.channels[channel].visible(&path) {
                return Err(status::NOT_FOUND);
            }
            // Resolves the stored path; the answer is the logical one
            // (there are no links, so it is the normalized path itself).
            self.fs.canonical(&self.physical(&path)).map_err(errno)?;
            Ok(path)
        });
        match result {
            Ok(path) => Frame::reply(path.len() as i64).bytes(&path).finish_unstamped(),
            Err(code) => reply(Err(code)),
        }
    }

    /// Decides whether `body` concerns a routed mount of `channel`, and if
    /// so answers it or forwards it. Every check a helper could get wrong
    /// is made here: what the channel may name, that nothing is written,
    /// and how many files it holds open.
    fn route(&mut self, channel: usize, seq: u64, body: &[u8], now: u64) -> Routed {
        let target = &self.channels[channel];
        if target.routes.is_empty() && target.remote.is_empty() {
            return Routed::Local;
        }
        if !target.serves() {
            return Routed::Local;
        }
        let mut reader = Reader(body);
        let Some(code) = reader.u8() else { return Routed::Local };
        let refuse = |code: i64| Routed::Reply(reply(Err(code)));
        match code {
            op::CLOSE | op::READ_AT | op::FSTAT | op::WRITE_AT | op::SET_LEN | op::SYNC | op::SET_READONLY | op::LOCK => {
                let Some(handle) = reader.u64() else { return Routed::Local };
                let Some(open) = target.remote.get(&handle).cloned() else { return Routed::Local };
                let route = Route { path: Vec::new(), helper: open.helper, incarnation: open.incarnation, mount: open.mount, export: open.export, prefix: Vec::new(), attached: false };
                let id = |frame: Frame| frame.u8(open.id.len() as u8).bytes(&open.id);
                let (want, request) = match code {
                    op::CLOSE => {
                        self.channels[channel].remote.remove(&handle);
                        return Routed::Reply(reply(Ok(0)));
                    }
                    op::SYNC => return Routed::Reply(reply(Ok(0))),
                    op::WRITE_AT | op::SET_LEN => return refuse(status::DENIED),
                    op::SET_READONLY => return refuse(status::READ_ONLY),
                    op::LOCK => return refuse(status::UNSUPPORTED),
                    op::FSTAT => (Want::Attr, id(Frame::request(route::op::GETATTR).u64(open.export))),
                    _ => {
                        let (Some(offset), Some(length)) = (reader.u64(), reader.u32()) else {
                            return refuse(status::INVALID);
                        };
                        let length = length.min(MAX_IO as u32);
                        (Want::Read(length), id(Frame::request(route::op::READ).u64(open.export).u64(offset).u32(length)))
                    }
                };
                self.forward(&route, channel, seq, code, want, request, now)
            }
            op::RENAME => {
                let (Some(_), Some(length)) = (reader.u8(), reader.u16()) else { return Routed::Local };
                let Some(from) = reader.take(length as usize).and_then(normalize) else { return Routed::Local };
                let Some(to) = normalize(reader.rest()) else { return Routed::Local };
                if [&from, &to].iter().any(|path| route::covering(&target.routes, path).is_some()) {
                    return refuse(status::READ_ONLY);
                }
                if [&from, &to].iter().any(|path| route::below(&target.routes, path)) {
                    return refuse(status::BUSY);
                }
                Routed::Local
            }
            op::OPEN | op::STAT | op::READ_DIR | op::CANONICAL | op::MKDIR | op::RMDIR | op::UNLINK | op::SET_READONLY_PATH => {
                let flags = match code {
                    op::OPEN => match reader.u32() {
                        Some(flags) => flags,
                        None => return Routed::Local,
                    },
                    op::SET_READONLY_PATH => {
                        if reader.u8().is_none() {
                            return Routed::Local;
                        }
                        0
                    }
                    _ => 0,
                };
                let Some(path) = normalize(reader.rest()) else { return Routed::Local };
                let Some(route) = route::covering(&target.routes, &path).cloned() else {
                    // Removing a directory a routed mount stands in would
                    // leave the mount with no way down to it.
                    if code == op::RMDIR && route::below(&target.routes, &path) {
                        return refuse(status::BUSY);
                    }
                    return Routed::Local;
                };
                let (want, helper_op) = match code {
                    op::OPEN if flags & !1 != 0 => return refuse(status::READ_ONLY),
                    op::OPEN if target.opens.len() + target.remote.len() >= MAX_OPEN => return refuse(status::TOO_MANY),
                    op::OPEN => (Want::Open, route::op::LOOKUP),
                    op::STAT => (Want::Attr, route::op::LOOKUP),
                    op::CANONICAL => (Want::Canonical(path.clone()), route::op::LOOKUP),
                    op::READ_DIR => (Want::ReadDir, route::op::READDIR),
                    _ => return refuse(status::READ_ONLY),
                };
                let request = Frame::request(helper_op).u64(route.export).bytes(&route.relative(&path));
                self.forward(&route, channel, seq, code, want, request, now)
            }
            _ => Routed::Local,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn forward(&mut self, route: &Route, channel: usize, seq: u64, code: u8, want: Want, request: Frame, now: u64) -> Routed {
        let Role::Session { request_number, .. } = &mut self.channels[route.mount.session].role else {
            return Routed::Reply(reply(Err(status::IO)));
        };
        match self.routing.forward(route, request_number, (channel, seq), want, request, now) {
            Ok(()) => {
                self.hold_external(channel, seq, now, code);
                Routed::Held
            }
            Err(code) => Routed::Reply(reply(Err(code))),
        }
    }

    /// One frame from a helper: the answer to the forwarded request its
    /// sequence word numbers, or nothing. What the asker is told is built
    /// here from the checked parts of the helper's answer.
    fn helper_reply(&mut self, helper: usize, id: u64, body: &[u8]) {
        let Some(pending) = self.routing.complete(helper, id) else { return };
        let mut reader = Reader(body);
        let frame = match reader.i64() {
            Some(code) if code < 0 => Some(reply(Err(route::refusal(code)))),
            Some(code) => self.routed_reply(&pending, code, &mut reader),
            None => None,
        };
        let frame = frame.unwrap_or_else(|| {
            self.routing.stats.malformed += 1;
            reply(Err(status::IO))
        });
        self.route_answer(&pending, frame);
    }

    fn routed_reply(&mut self, pending: &route::Pending, code: i64, reader: &mut Reader) -> Option<proto::UnstampedFrame> {
        match &pending.want {
            Want::Open | Want::Attr | Want::Canonical(_) if code != 0 => None,
            Want::Open => {
                let (_, id) = route::lookup(reader)?;
                // The mount is still in this view: a detach, a new binding
                // or the session's end would have dropped the request.
                let target = &mut self.channels[pending.channel];
                if target.opens.len() + target.remote.len() >= MAX_OPEN {
                    return Some(reply(Err(status::TOO_MANY)));
                }
                let handle = target.next_open;
                target.next_open += 1;
                target.remote.insert(handle, Remote { mount: pending.mount, helper: pending.helper, incarnation: pending.incarnation, export: pending.export, id });
                Some(reply(Ok(handle as i64)))
            }
            Want::Canonical(path) => {
                route::lookup(reader)?;
                Some(Frame::reply(path.len() as i64).bytes(path).finish_unstamped())
            }
            Want::Attr => {
                // STAT asked by LOOKUP, FSTAT by GETATTR: the identifier,
                // when there is one, is not the asker's to see.
                let attr = route::Attr::parse(reader)?;
                Some(attr.encode(Frame::reply(0), pending.mount.number).finish_unstamped())
            }
            Want::Read(length) => {
                let data = reader.rest();
                (code as u64 <= u64::from(*length) && data.len() as i64 == code)
                    .then(|| Frame::reply(code).bytes(data).finish_unstamped())
            }
            Want::ReadDir => {
                let mut entries = route::entries(code, reader)?;
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                let mut frame = Frame::reply(entries.len() as i64);
                for (name, attr) in &entries {
                    frame = attr.encode(frame.u16(name.len() as u16).bytes(name), pending.mount.number);
                }
                (frame.0.len() <= proto::MAX_BODY).then(|| frame.finish_unstamped())
            }
        }
    }

    /// The session a serving channel belongs to: itself for a session, its
    /// owner for a bound spare. Nothing else may route its view.
    fn session_of(&self, channel: usize) -> Option<usize> {
        match self.channels[channel].role {
            Role::Session { .. } => Some(channel),
            Role::Spare { owner, bound: true } => Some(owner),
            _ => None,
        }
    }

    /// DERIVE's attach grant (`route::GRANT_ATTACH`, `u8 helper, u64 export,
    /// u16 length, export path`): a live helper of this session, and the
    /// part of its export the child may attach (`/` for all of it).
    fn grant_of(&self, session: usize, reader: &mut Reader) -> Result<route::Grant, i64> {
        let helper = self.spare_of(session, reader)?;
        let export = reader.u64().ok_or(status::INVALID)?;
        let length = reader.u16().ok_or(status::INVALID)? as usize;
        let mut prefix = reader.take(length).and_then(normalize).ok_or(status::INVALID)?;
        if self.channels[helper].role != (Role::Helper { owner: session }) {
            return Err(status::INVALID);
        }
        let incarnation = self.routing.incarnation(helper).ok_or(status::IO)?;
        if prefix == b"/" {
            prefix.clear();
        }
        Ok(route::Grant { helper, incarnation, export, prefix })
    }

    /// HELPER: this bound spare gives up its view and becomes a file helper
    /// of its session. What it had open, and any routes it was given, go;
    /// from now on it is served nothing. The reply names its spare in the
    /// session's DERIVE numbering, for the session's ATTACH.
    fn become_helper(&mut self, channel: usize, reader: &mut Reader) -> Result<i64, i64> {
        let Role::Spare { owner, bound: true } = self.channels[channel].role else {
            return Err(status::DENIED);
        };
        let protocol = reader.u32().ok_or(status::INVALID)?;
        if !reader.0.is_empty() {
            return Err(status::INVALID);
        }
        if protocol != route::PROTOCOL {
            return Err(status::UNSUPPORTED);
        }
        let Role::Session { spares, .. } = &self.channels[owner].role else {
            return Err(status::IO);
        };
        let spare = spares.iter().position(|&spare| spare == channel).ok_or(status::IO)?;
        self.drop_opens(channel);
        self.end_routes(channel);
        let target = &mut self.channels[channel];
        target.mounts.clear();
        target.role = Role::Helper { owner };
        let (_, ended) = self.routing.add_helper(channel);
        debug_assert!(ended.is_empty(), "a bound spare had no helper");
        Ok((spare + 1) as i64)
    }

    /// ATTACH: a routed, read-only mount in the caller's own view, served by
    /// a live helper of the caller's own session. The mount point must be a
    /// directory the view can already see under one of its mounts, so
    /// attaching shows it no name it could not see, and must not nest with
    /// another routed mount or hide a local one.
    fn attach(&mut self, channel: usize, reader: &mut Reader) -> Result<i64, i64> {
        let session = self.session_of(channel).ok_or(status::DENIED)?;
        let helper = self.spare_of(session, reader)?;
        let export = reader.u64().ok_or(status::INVALID)?;
        let path = Self::path(reader)?;
        // The session's own view may attach any of its helpers' exports. A
        // derived view attaches only what its DERIVE granted: that helper
        // incarnation, that export, from the granted path down.
        let prefix = if session == channel {
            Vec::new()
        } else {
            match &self.channels[channel].grant {
                Some(grant) if grant.helper == helper && grant.export == export
                    && self.routing.incarnation(helper) == Some(grant.incarnation) => grant.prefix.clone(),
                _ => return Err(status::DENIED),
            }
        };
        if self.channels[helper].role != (Role::Helper { owner: session }) {
            return Err(status::INVALID);
        }
        let incarnation = self.routing.incarnation(helper).ok_or(status::IO)?;
        if !Self::valid_session_mounts(&[Mount::new(&path, false)]) {
            return Err(status::INVALID);
        }
        let target = &self.channels[channel];
        if target.mount_for(&path).is_none() {
            return Err(status::NOT_FOUND);
        }
        if target.mounts.iter().any(|mount| mount.path != path && within(&mount.path, &path)) {
            // A local mount below the mount point would be hidden by it.
            return Err(status::BUSY);
        }
        if target.routes.iter().any(|route| within(&path, &route.path) || within(&route.path, &path)) {
            return Err(status::BUSY);
        }
        if target.routes.len() >= route::MAX_ROUTES {
            return Err(status::TOO_MANY);
        }
        match self.fs.stat(&self.physical(&path)) {
            Ok(attr) if attr.kind == Kind::Dir => {}
            Ok(_) => return Err(-20),
            Err(error) => return Err(errno(error)),
        }
        let Role::Session { mount_number, .. } = &mut self.channels[session].role else {
            return Err(status::IO);
        };
        *mount_number = mount_number.checked_add(1).ok_or(status::TOO_MANY)?;
        let number = *mount_number;
        let mount = MountId { session, number: number as u64 };
        self.channels[channel].routes.push(Route { path, helper, incarnation, mount, export, prefix, attached: true });
        Ok(number)
    }

    /// DETACH: the routed mount at `path` in the caller's view. In the view
    /// that attached it, it ends there and in every view derived from it;
    /// in a derived view only that view's copy goes. What was open under it
    /// is closed, and whoever was waiting on the helper for it is answered
    /// `IO`.
    fn detach(&mut self, channel: usize, reader: &mut Reader) -> Result<i64, i64> {
        let path = Self::path(reader)?;
        let route = self.channels[channel]
            .routes
            .iter()
            .find(|route| route.path == path)
            .cloned()
            .ok_or(status::NOT_FOUND)?;
        let mut closed = 0;
        if route.attached {
            for target in &mut self.channels {
                target.routes.retain(|r| r.mount != route.mount);
                let before = target.remote.len();
                target.remote.retain(|_, open| open.mount != route.mount);
                closed += before - target.remote.len();
            }
            for pending in self.routing.drop_mount(route.mount) {
                self.route_answer(&pending, reply(Err(status::IO)));
            }
        } else {
            // The view keeps nothing of it: its copy, and files it opened
            // through that copy (the mount number is the view's only one).
            let target = &mut self.channels[channel];
            target.routes.retain(|r| r.mount != route.mount);
            let before = target.remote.len();
            target.remote.retain(|_, open| open.mount != route.mount);
            closed = before - target.remote.len();
        }
        Ok(closed as i64)
    }

    fn slot_index(&self, raw: u8) -> Result<usize, i64> {
        let slot = raw as usize;
        if slot == CONTROL || slot >= self.channels.len() {
            return Err(status::INVALID);
        }
        Ok(slot)
    }

    /// Checks a session binding's mounts: normalized, absolute, never `/`,
    /// never touching [`RESERVED`], a [`HIDDEN`] root, or the recovery
    /// state (`recovery::DIR` and its staging directory, which only the
    /// server and sshd's control channel reach), the writable guard or the
    /// resume slot (`crate::write_guard::PATH`, `crate::resume::PATH`), at
    /// most [`MAX_MOUNTS`], no duplicates.
    fn valid_session_mounts(mounts: &[Mount]) -> bool {
        mounts.len() <= MAX_MOUNTS
            && mounts.iter().enumerate().all(|(index, m)| {
                normalize(&m.path).as_deref() == Some(&m.path[..])
                    && m.path != b"/"
                    && !((m.writable || m.permits_replacement(&m.path))
                        && (within(&m.path, crate::log::DIR) || within(crate::log::DIR, &m.path)))
                    && RESERVED.iter().all(|root| !within(&m.path, root) && !within(root, &m.path))
                    && !within(&m.path, recovery::DIR)
                    && !within(recovery::DIR, &m.path)
                    && !within(&m.path, recovery::STAGING)
                    && !within(recovery::STAGING, &m.path)
                    && !within(&m.path, crate::write_guard::PATH)
                    && !within(crate::write_guard::PATH, &m.path)
                    && !within(&m.path, crate::resume::PATH)
                    && !within(crate::resume::PATH, &m.path)
                    && !HIDDEN
                        .iter()
                        .any(|root| within(&m.path, root) || within(root, &m.path))
                    && !mounts[..index].iter().any(|earlier| earlier.path == m.path)
            })
    }

    /// `mkdir -p` for a read-write mount point, with the server's own
    /// authority (the session could not create its own mount point).
    /// Makes `path` and its parents; `reserved` lets a scratch directory
    /// come out of the budget reserve on a full filesystem.
    fn ensure_directory(&mut self, path: &[u8], reserved: bool) -> Result<(), i64> {
        let mut at = Vec::new();
        for part in path.split(|b| *b == b'/').filter(|p| !p.is_empty()) {
            at.push(b'/');
            at.extend_from_slice(part);
            match self.fs.stat(&at) {
                Ok(attr) if attr.kind == Kind::Dir => {}
                Ok(_) => return Err(-20),
                Err(Error::NotFound) if reserved => self.fs.mkdir_reserved(&at).map_err(errno)?,
                Err(Error::NotFound) => self.fs.mkdir(&at).map_err(errno)?,
                Err(error) => return Err(errno(error)),
            }
        }
        Ok(())
    }

    fn bind(
        &mut self,
        reader: &mut Reader,
        pipes: &dyn Fn(usize) -> Option<PipeState>,
    ) -> Result<i64, i64> {
        let slot = self.slot_index(reader.u8().ok_or(status::INVALID)?)?;
        let count = reader.u8().ok_or(status::INVALID)? as usize;
        let mut spares = Vec::with_capacity(count);
        for _ in 0..count {
            let spare = self.slot_index(reader.u8().ok_or(status::INVALID)?)?;
            if spare == slot || spares.contains(&spare) {
                return Err(status::INVALID);
            }
            spares.push(spare);
        }
        let mut mounts = reader.mounts().ok_or(status::INVALID)?;
        let start = self.bind_start(reader.rest())?;
        if !Self::valid_session_mounts(&mounts)
            || mounts.iter().any(|mount| mount.permits_replacement(&mount.path))
        {
            return Err(status::INVALID);
        }
        // sshd asks for the report directory in every boot; it exists only
        // in a boot with the inspector (`attach_maintenance`), and only then
        // is a session given that ceiling. An ordinary boot's sessions see
        // exactly what they saw before the inspector existed.
        if !self.maintenance {
            mounts.retain(|mount| mount.path != crate::maintenance::DIR);
        }
        let mut deferred = false;
        let result = (|| {
            // The control request writer belongs only to sshd. A queued
            // BIND can outlive sshd, so slot counts alone cannot identify
            // whether their sole holder is the keeper or an old client.
            if pipes(CONTROL).is_none_or(|state| state.request_writers != 1) {
                return Err(status::BUSY);
            }
            for &channel in core::iter::once(&slot).chain(&spares) {
                if self.channels[channel].role != Role::Unbound || self.unfinished_release(channel) {
                    return Err(status::BUSY);
                }
                let Some(state) = pipes(channel) else {
                    return Err(status::BUSY);
                };
                // Only the keeper (the control channel's holder) may hold
                // client ends now: anything an earlier session started is
                // gone.
                if !state.held_by(1) {
                    return Err(status::BUSY);
                }
                // A released channel whose work is not yet consumed: a
                // request its session sent is still to be read and refused,
                // or the refusal is still to be drained. Binding now would
                // discard that work, so the bind waits (BUSY); the loop
                // consumes it within a pass, and sshd takes another slot.
                if self.channels[channel].draining
                    && (state.request_available > 0 || state.reply_available > 0)
                {
                    deferred = true;
                    return Err(status::BUSY);
                }
                // No reply of an earlier holder's is left to be read.
                if !state.quiescent(1) {
                    return Err(status::BUSY);
                }
            }
            Ok(())
        })();
        if let Err(code) = result {
            if deferred {
                self.events.push(Event::BindDeferred { slot });
            } else {
                self.events.push(Event::BindRefused { slot, status: code });
            }
            return Err(code);
        }
        for mount in mounts.iter().filter(|m| m.writable) {
            let scratch = within(&mount.path, SCRATCH) && mount.path != SCRATCH;
            let path = self.physical(&mount.path);
            self.ensure_directory(&path, scratch)?;
            // Scratch starts empty: whatever an earlier binding of the
            // same name left there is gone (an earlier boot's was swept).
            if scratch {
                self.fs.remove_tree(&path, false).map_err(errno)?;
            }
        }
        // Recheck after filesystem preparation, immediately before the
        // role/mount commit. If sshd departed after the earlier samples,
        // an old holder may now be the sole counted slot endpoint. If sshd
        // remains, the <=1 slot samples excluded every old source, and its
        // synchronous BIND wait cannot copy a new endpoint in this gap.
        if pipes(CONTROL).is_none_or(|state| state.request_writers != 1) {
            self.events.push(Event::BindRefused {
                slot,
                status: status::BUSY,
            });
            return Err(status::BUSY);
        }
        // The new binding starts clean: whatever an earlier binding of
        // these channels sent and was not yet read is discarded by the
        // loop (`resets`), so no request from before this binding runs
        // under it. (A release does the opposite: see `release`.)
        for &spare in &spares {
            self.channels[spare].role = Role::Spare {
                owner: slot,
                bound: false,
            };
            self.reset(spare);
        }
        self.channels[slot].role = Role::Session {
            spares: spares.clone(),
            request_number: 0,
            mount_number: 0,
        };
        self.channels[slot].mounts = mounts.clone();
        self.reset(slot);
        // A released channel the bind takes over has settled: the bind
        // checked it quiescent, as `settle` would have. Count it here, or a
        // BIND that reaches a quiet spare before the loop's quiet read loses
        // that channel's settlement.
        for &channel in core::iter::once(&slot).chain(&spares) {
            if self.channels[channel].draining {
                self.channels[channel].draining = false;
                self.settled = self.settled.saturating_add(1);
            }
        }
        self.register_binding(slot, &spares, start);
        self.events.push(Event::Bound {
            slot,
            spares,
            mounts,
        });
        Ok(0)
    }

    /// A new binding of `channel`: its files are closed, its handles start
    /// over, and the loop is asked to discard what predates the binding.
    fn reset(&mut self, channel: usize) {
        self.drop_opens(channel);
        self.end_routes(channel);
        self.end_helper(channel);
        // The target slot's previous holder is gone. CONTROL, which
        // carries this BIND's own (possibly held) reply, is never a target.
        self.drop_held(channel);
        let target = &mut self.channels[channel];
        target.next_open = 1;
        if !self.resets.contains(&channel) {
            self.resets.push(channel);
        }
    }

    fn release(&mut self, reader: &mut Reader) -> Result<i64, i64> {
        let slot = self.slot_index(reader.u8().ok_or(status::INVALID)?)?;
        let tag = reader.rest();
        if self.seal_withdrew(slot,tag){return Ok(0);}
        self.check_release(slot,tag)?;
        let Role::Session { spares, .. } = self.channels[slot].role.clone() else {
            return Err(status::INVALID);
        };
        // The session's own scratch (`/tmp/session-N`): gone with the
        // session, so that session names used once do not accumulate.
        let scratch: Vec<Vec<u8>> = self.channels[slot]
            .mounts
            .iter()
            .filter(|m| m.writable && within(&m.path, SCRATCH) && m.path != SCRATCH)
            .map(|m| self.physical(&m.path))
            .collect();
        let mut closed = 0;
        for channel in core::iter::once(slot).chain(spares) {
            closed += self.channels[channel].opens.len();
            // Not `reset`: a release ends the binding but discards nothing
            // the binding sent. Bytes already on the channel are still
            // read and answered as the channel now stands (refused, `-13`)
            // or reported as a framing break, so a holder is never left
            // waiting on a request that was dropped, and the channel
            // quiesces only after that. Only a new binding (`bind`)
            // discards what predates it.
            self.drop_opens(channel);
            self.end_routes(channel);
            self.end_helper(channel);
            let target = &mut self.channels[channel];
            target.next_open = 1;
            target.role = Role::Unbound;
            target.mounts.clear();
            target.draining = true;
            // The session is over: a reply held for its holder has no
            // reader. RELEASE's own reply rides CONTROL, not this slot.
            target.held = None;
        }
        // Every open on the session's channels was dropped above; whatever
        // the session left can no longer reach the tree. One commit
        // however many files the session made, so the release (which sshd
        // waits for) costs what one namespace operation costs. A missing
        // scratch tree is harmless; a real cleanup failure must be reported
        // so sshd cannot reuse this channel as though release succeeded.
        let mut removed = 0;
        for path in scratch {
            match self.fs.remove_tree(&path, true) {
                Ok(count) => removed += count,
                Err(Error::NotFound) => {}
                Err(error) => return Err(errno(error)),
            }
        }
        self.released_binding(slot);
        self.events.push(Event::Released {
            slot,
            closed,
            scratch: removed,
        });
        Ok(closed as i64)
    }

    fn spare_of(&self, channel: usize, reader: &mut Reader) -> Result<usize, i64> {
        let Role::Session { spares, .. } = &self.channels[channel].role else {
            return Err(status::DENIED);
        };
        let index = reader.u8().ok_or(status::INVALID)? as usize;
        index
            .checked_sub(1)
            .and_then(|at| spares.get(at))
            .copied()
            .ok_or(status::INVALID)
    }

    fn derive(
        &mut self,
        channel: usize,
        reader: &mut Reader,
        pipes: &dyn Fn(usize) -> Option<PipeState>,
    ) -> Result<i64, i64> {
        let spare = self.spare_of(channel, reader)?;
        let how = reader.u8().ok_or(status::INVALID)?;
        let parent = &self.channels[channel].mounts;
        let mounts: Vec<Mount> = match how {
            derive::SAME => parent.clone(),
            derive::READ_ONLY => Channel::read_only_mounts(parent),
            derive::LIST => {
                let asked = reader.mounts().ok_or(status::INVALID)?;
                if !Self::valid_session_mounts(&asked) {
                    return Err(status::INVALID);
                }
                // Compare effective longest-prefix authority, not individual
                // entries: an outer writable mount cannot erase a carve-out.
                // Legacy routed paths resolve by subtree prefix. Exact
                // replacement grants are available only to accounted leases.
                if asked.iter().any(|mount| mount.permits_replacement(&mount.path))
                    || !Channel::narrows(parent, &asked)
                {
                    return Err(status::DENIED);
                }
                asked
            }
            _ => return Err(status::INVALID),
        };
        let grant = match reader.u8() {
            None => None,
            Some(route::GRANT_ATTACH) => Some(self.grant_of(channel, reader)?),
            Some(_) => return Err(status::INVALID),
        };
        if !reader.0.is_empty() {
            return Err(status::INVALID);
        }
        // Routed mounts go down only as the local mounts do, never wider
        // than the session's own; a grant only inside what is passed down.
        let routes = route::derive(&self.channels[channel].routes, &mounts);
        if routes.len() > route::MAX_ROUTES {
            return Err(status::TOO_MANY);
        }
        if let Some(grant) = &grant {
            // A child holding a narrowed copy of this helper's export may be
            // granted only what lies inside that copy.
            let copies: Vec<&Route> = routes.iter().filter(|r| r.helper == grant.helper && r.export == grant.export).collect();
            if !copies.iter().all(|r| r.prefix.is_empty() || within(&grant.prefix, &r.prefix)) {
                return Err(status::DENIED);
            }
        }
        // The keepers of a spare are the control channel's holder and the
        // session's own process; an earlier child (and anything it
        // started) must be gone, and its last reply read.
        if !pipes(spare).is_some_and(|state| state.quiescent(2)) {
            return Err(status::BUSY);
        }
        self.reset(spare);
        self.channels[spare].role = Role::Spare {
            owner: channel,
            bound: true,
        };
        self.channels[spare].routes = routes;
        self.channels[spare].grant = grant;
        self.channels[spare].mounts = mounts.clone();
        self.events.push(Event::Derived {
            spare,
            owner: channel,
            mounts,
        });
        Ok(0)
    }

    fn underive(&mut self, channel: usize, reader: &mut Reader) -> Result<i64, i64> {
        let spare = self.spare_of(channel, reader)?;
        let closed = self.channels[spare].opens.len();
        self.drop_opens(spare);
        self.end_routes(spare);
        self.end_helper(spare);
        // The spare's holder has ended: a reply held for it has no reader
        // (composition audit D5).
        self.drop_held(spare);
        self.channels[spare].role = Role::Spare {
            owner: channel,
            bound: false,
        };
        self.channels[spare].mounts.clear();
        Ok(closed as i64)
    }
}

#[cfg(test)]
mod authority_tests {
    use super::*;

    #[test]
    fn narrowing_matches_bounded_path_permission_sets() {
        let roots: [&[u8]; 5] = [
            b"/home/operator", b"/home/operator/a", b"/home/operator/a/b",
            b"/home/operator/a/b/c", b"/home/operator/ab",
        ];
        // Include each boundary, the intervening subtree, a byte-prefix
        // sibling and an inaccessible path. None/read/write at five roots
        // gives 243 lists and 59,049 ordered parent/child comparisons.
        let witnesses: [&[u8]; 11] = [
            b"/home/operator", b"/home/operator/other", b"/home/operator/a",
            b"/home/operator/a/other", b"/home/operator/a/b",
            b"/home/operator/a/b/other", b"/home/operator/a/b/c",
            b"/home/operator/a/b/c/leaf", b"/home/operator/ab",
            b"/home/operator/ab/leaf", b"/outside",
        ];
        let mut cases = Vec::new();
        for mut code in 0..3usize.pow(roots.len() as u32) {
            let mut mounts = Vec::new();
            for root in roots {
                match code % 3 {
                    1 => mounts.push(Mount::new(root, false)),
                    2 => mounts.push(Mount::new(root, true)),
                    _ => {}
                }
                code /= 3;
            }
            // Independent reference: apply overlays from broadest to
            // narrowest to concrete read/write permission sets.
            mounts.sort_by_key(|m| m.path.len());
            let (mut read, mut write) = (0u16, 0u16);
            for mount in &mounts {
                for (i, path) in witnesses.iter().enumerate() {
                    if within(path, &mount.path) {
                        read |= 1 << i;
                        if mount.writable { write |= 1 << i; } else { write &= !(1 << i); }
                    }
                }
            }
            cases.push((mounts, read, write));
        }
        assert_eq!(cases.len(), 243);
        for (parent, pr, pw) in &cases {
            for (child, cr, cw) in &cases {
                let subset = cr & !pr == 0 && cw & !pw == 0;
                assert_eq!(Channel::narrows(parent, child), subset,
                    "parent={parent:?}, child={child:?}");
            }
        }
    }

    /// Held-entry custody at a bind's target reset (Kimi tests review): the
    /// target slot's entry is cleared, CONTROL's (which carries the BIND's
    /// own reply) is kept. Through the protocol a target cannot hold one
    /// (a released slot's entry is cleared at RELEASE, a spare's at
    /// UNDERIVE), so this pins `reset` itself.
    #[test]
    fn a_bind_target_reset_clears_the_target_entry_and_keeps_controls() {
        use alloc::collections::BTreeMap as Map;
        struct Blank(Map<u64, [u8; absd_fs::SECTOR]>);
        impl Device for Blank {
            fn sectors(&self) -> u64 { 16384 }
            fn read(&mut self, sector: u64, buffer: &mut [u8; absd_fs::SECTOR]) -> Result<(), Error> {
                *buffer = self.0.get(&sector).copied().unwrap_or([0; absd_fs::SECTOR]); Ok(())
            }
            fn write(&mut self, sector: u64, buffer: &[u8; absd_fs::SECTOR]) -> Result<(), Error> {
                self.0.insert(sector, *buffer); Ok(())
            }
            fn flush(&mut self) -> Result<(), Error> { Ok(()) }
        }
        let mut disk = Blank(Map::new());
        absd_fs::format(&mut disk, 7).unwrap();
        let mut server = Server::new(Fs::mount(disk, true).unwrap(), 4, Vec::new());
        let held = |op| Some(Held::Reply { ticket: 1, seq: 1, frame: Frame::reply(0).finish_unstamped(), commit: false, since: 0, op });
        server.channels[2].held = held(op::MKDIR);
        server.channels[CONTROL].held = held(op::BIND);
        server.reset(2);
        assert!(!server.parked(2), "the target's previous holder is gone");
        assert!(server.parked(CONTROL), "CONTROL keeps the BIND's own held reply");
    }
}

mod generation;
