//! Routed mounts (absd-coord#124): part of a channel's view served by a
//! file helper on another channel instead of the local filesystem.
//!
//! A helper channel is a spare its session gave up (`op::HELPER`): served
//! nothing from then on, it carries forwarded requests one way and their
//! answers the other. The view that wants the mount attaches it from its
//! own channel (`op::ATTACH`); nothing else can change a view.
//!
//! The file server keeps every access decision. A helper is asked only for
//! names, attributes and bytes below an export it was started for; it never
//! learns which session asked, the session's path to the mount point, or a
//! handle number. The server knows nothing of what stands behind a helper:
//! a mount is a mount point, a helper channel, and an export number.
//!
//! A forwarded request parks only the channel that sent it (the server's
//! existing held-reply state). Nothing here waits: a helper that never
//! answers costs its askers [`DEADLINE_TICKS`] each and costs no other
//! channel anything. The helper keeps no state for the server (a file is
//! named by the opaque identifier the helper returned for it), so a reply
//! that arrives after its request was answered some other way is dropped
//! with no cleanup owed.
//!
//! First slice: read-only, no caching, no semantics beyond the server's own
//! file protocol.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::proto::{self, Frame, Reader, status, within};

/// The server-to-helper protocol (`op` below) a HELPER request names.
pub const PROTOCOL: u32 = 1;
/// Forwarded requests one helper may have unanswered. One more is refused
/// `BUSY` at once; a channel has at most one, since it is parked.
pub const MAX_PENDING: usize = 16;
/// Ticks (about a millisecond each) a forwarded request may wait before its
/// asker is answered [`status::TIMED_OUT`]: about three seconds. Below the
/// runtime client's own 5000-tick exchange budget, so the asker hears the
/// server's answer instead of timing out and fencing its own channel.
pub const DEADLINE_TICKS: u64 = 3000;
/// Routed mounts in one channel's view.
pub const MAX_ROUTES: usize = 4;
/// Longest opaque file identifier a helper may return.
pub const MAX_ID: usize = 64;
/// Longest directory entry name accepted from a helper.
pub const MAX_NAME: usize = 255;
/// Set in the `fs_id` of every attribute served from a routed mount, with
/// the mount's number below it: a helper cannot present an object as one
/// of the local filesystem's.
pub const FS_ID_ROUTED: u64 = 1 << 63;

/// Requests to a helper. Each is a frame of the server's own framing whose
/// sequence word is the session-local request number; the reply carries it back.
pub mod op {
    /// `export u64, path`: the object's attributes and opaque identifier.
    pub const LOOKUP: u8 = 1;
    /// `export u64, id_len u8, id`: the object's attributes.
    pub const GETATTR: u8 = 2;
    /// `export u64, offset u64, length u32, id_len u8, id`: status is the
    /// byte count, at most `length`, followed by exactly that many bytes.
    pub const READ: u8 = 3;
    /// `export u64, path`: status is the entry count; each entry is
    /// `name_len u16, name, attributes`. The whole directory in one reply.
    pub const READDIR: u8 = 4;
}

/// Identifies an attachment across the views of a live session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MountId {
    pub session: usize,
    pub number: u64,
}

/// One routed mount in one channel's view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    /// The mount point in the channel's namespace.
    pub path: Vec<u8>,
    pub helper: usize,
    /// The helper channel's incarnation at ATTACH: a later helper on the
    /// same channel number answers nothing for this mount.
    pub incarnation: u64,
    /// Minted at ATTACH; every view derived from that attachment carries
    /// it, and DETACH ends them all.
    pub mount: MountId,
    /// What the helper is asked for: chosen by the session's own view, or
    /// for a derived view by the session's grant ([`Grant`]).
    pub export: u64,
    /// The export-relative path the mount point stands for: empty for the
    /// attachment itself, a subdirectory for a narrowed child view.
    pub prefix: Vec<u8>,
    /// This is the view that attached the mount (not a derived copy):
    /// DETACH here ends it everywhere.
    pub attached: bool,
}

impl Route {
    /// The export-relative path of `path`, which lies at or below the
    /// mount point. Always absolute; the export's root is `/`.
    pub fn relative(&self, path: &[u8]) -> Vec<u8> {
        let mut out = self.prefix.clone();
        out.extend_from_slice(&path[self.path.len()..]);
        if out.is_empty() {
            out.push(b'/');
        }
        out
    }
}

/// The route of `routes` covering `path`. Routes in one view never nest.
pub fn covering<'a>(routes: &'a [Route], path: &[u8]) -> Option<&'a Route> {
    routes.iter().find(|route| within(path, &route.path))
}

/// Whether a route of `routes` lies strictly below `path`.
pub fn below(routes: &[Route], path: &[u8]) -> bool {
    routes.iter().any(|route| route.path != path && within(&route.path, path))
}

/// A child's routes: each of the parent's that the child's local mounts
/// still cover, whole; and for each child mount inside a parent route, that
/// route narrowed to the mount's subtree. Never more than the parent has.
/// Narrowing one route to several child mounts can make more than
/// [`MAX_ROUTES`]; the caller refuses such a derivation.
pub fn derive(parent: &[Route], child: &[proto::Mount]) -> Vec<Route> {
    let mut out: Vec<Route> = Vec::new();
    for route in parent {
        if proto::covering(child, &route.path).is_some() {
            out.push(Route { attached: false, ..route.clone() });
            continue;
        }
        for mount in child.iter().filter(|mount| within(&mount.path, &route.path)) {
            // A mount below one already taken adds nothing.
            if out.iter().any(|taken| taken.mount == route.mount && within(&mount.path, &taken.path)) {
                continue;
            }
            out.retain(|taken| !(taken.mount == route.mount && within(&taken.path, &mount.path)));
            let mut prefix = route.prefix.clone();
            prefix.extend_from_slice(&mount.path[route.path.len()..]);
            out.push(Route { path: mount.path.clone(), prefix, attached: false, ..route.clone() });
        }
    }
    out
}

/// DERIVE's optional trailer after the mounts: an attach grant.
pub const GRANT_ATTACH: u8 = 1;

/// The right, given to one derived view by its session's DERIVE, to attach
/// one helper incarnation's export, from `prefix` down. Without one a
/// derived view attaches nothing; the session's own view needs none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub helper: usize,
    pub incarnation: u64,
    pub export: u64,
    /// Export-relative, empty for the whole export.
    pub prefix: Vec<u8>,
}

/// A file or directory a channel opened under a routed mount.
#[derive(Clone, Debug)]
pub struct Remote {
    pub mount: MountId,
    pub helper: usize,
    pub incarnation: u64,
    pub export: u64,
    pub id: Vec<u8>,
}

/// What the asker's reply is made of once the helper answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Want {
    /// OPEN: a handle for the looked-up object.
    Open,
    /// STAT or FSTAT: the attributes.
    Attr,
    /// CANONICAL: this path, if the object exists.
    Canonical(Vec<u8>),
    /// READ_AT: at most this many bytes.
    Read(u32),
    ReadDir,
}

/// A forwarded request not yet answered.
#[derive(Clone, Debug)]
pub struct Pending {
    pub id: u64,
    pub helper: usize,
    pub incarnation: u64,
    pub channel: usize,
    /// The asker's request sequence: its reply answers exactly that.
    pub seq: u64,
    pub mount: MountId,
    pub export: u64,
    pub deadline: u64,
    pub want: Want,
}

struct Helper {
    channel: usize,
    incarnation: u64,
    alive: bool,
    /// Requests not yet written, by number. Only pending ones are kept.
    outbound: VecDeque<(u64, Vec<u8>)>,
}

/// Counters for the tests and the server's own reporting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub forwarded: u64,
    pub answered: u64,
    pub timed_out: u64,
    /// Replies naming no request this helper has outstanding.
    pub stale: u64,
    /// Replies that were not what the request allows.
    pub malformed: u64,
    pub refused_busy: u64,
}

/// Every helper's outstanding requests and frames waiting to be sent.
#[derive(Default)]
pub struct Table {
    helpers: Vec<Helper>,
    pending: Vec<Pending>,
    next_incarnation: u64,
    pub stats: Stats,
}

impl Table {
    /// A new helper on `channel`, replacing any earlier one there (whose
    /// unanswered requests are returned for an error reply). Its
    /// incarnation is never reused.
    pub fn add_helper(&mut self, channel: usize) -> (u64, Vec<Pending>) {
        let ended = self.end_helper(channel);
        self.next_incarnation += 1;
        let incarnation = self.next_incarnation;
        self.helpers.push(Helper { channel, incarnation, alive: true, outbound: VecDeque::new() });
        (incarnation, ended)
    }

    /// The helper on `channel` is over (its spare was taken back, or its
    /// session ended): forgotten, and its unanswered requests returned.
    pub fn end_helper(&mut self, channel: usize) -> Vec<Pending> {
        self.helpers.retain(|h| h.channel != channel);
        self.take(|p| p.helper == channel)
    }

    /// Whether a live helper is on `channel`.
    pub fn alive(&self, helper: usize) -> bool {
        self.helpers.iter().any(|h| h.channel == helper && h.alive)
    }

    /// The live helper on `channel`'s incarnation.
    pub fn incarnation(&self, helper: usize) -> Option<u64> {
        self.helpers.iter().find(|h| h.channel == helper && h.alive).map(|h| h.incarnation)
    }

    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Queues `request` (built with [`Frame::request`], unfinished) for
    /// `helper` and records who waits for its answer.
    pub fn forward(
        &mut self,
        route: &Route,
        request_number: &mut u64,
        asker: (usize, u64),
        want: Want,
        request: Frame,
        now: u64,
    ) -> Result<(), i64> {
        let helper = route.helper;
        let Some(entry) = self.helpers.iter_mut().find(|h| h.channel == helper && h.incarnation == route.incarnation && h.alive) else {
            return Err(status::IO);
        };
        if self.pending.iter().filter(|p| p.helper == helper).count() >= MAX_PENDING {
            self.stats.refused_busy += 1;
            return Err(status::BUSY);
        }
        // The session keeps this sequence even when a helper is replaced.
        // An old reply can name no later request on that helper channel.
        let id = request_number.checked_add(1).ok_or(status::TOO_MANY)?;
        *request_number = id;
        // Frames of requests answered some other way (timed out before the
        // helper read them) are not sent: the queue never outgrows what is
        // pending.
        let pending = &self.pending;
        entry.outbound.retain(|(queued, _)| {
            pending.iter().any(|p| p.helper == helper && p.id == *queued)
        });
        entry.outbound.push_back((id, request.finish_seq(id)));
        let (channel, seq) = asker;
        self.pending.push(Pending {
            id,
            helper,
            incarnation: route.incarnation,
            channel,
            seq,
            mount: route.mount,
            export: route.export,
            deadline: now.saturating_add(DEADLINE_TICKS),
            want,
        });
        self.stats.forwarded += 1;
        Ok(())
    }

    /// The next frame to write to `helper`, oldest first, skipping those
    /// whose request was answered some other way meanwhile.
    pub fn take_outbound(&mut self, helper: usize) -> Option<Vec<u8>> {
        let entry = self.helpers.iter_mut().find(|h| h.channel == helper)?;
        while let Some((id, frame)) = entry.outbound.pop_front() {
            if self.pending.iter().any(|p| p.helper == helper && p.id == id) {
                return Some(frame);
            }
        }
        None
    }

    /// Frames queued for `helper` (bounded by [`MAX_PENDING`]).
    pub fn queued(&self, helper: usize) -> usize {
        self.helpers.iter().find(|h| h.channel == helper).map_or(0, |h| h.outbound.len())
    }

    /// The request a reply numbered `id` from `helper` answers. A reply to
    /// a request that timed out, was detached, or was issued to another
    /// helper answers nothing.
    pub fn complete(&mut self, helper: usize, id: u64) -> Option<Pending> {
        match self.pending.iter().position(|p| p.id == id && p.helper == helper) {
            Some(at) => {
                self.stats.answered += 1;
                Some(self.pending.swap_remove(at))
            }
            None => {
                self.stats.stale += 1;
                None
            }
        }
    }

    fn take(&mut self, mut gone: impl FnMut(&Pending) -> bool) -> Vec<Pending> {
        let mut out = Vec::new();
        let mut at = 0;
        while at < self.pending.len() {
            if gone(&self.pending[at]) {
                out.push(self.pending.swap_remove(at));
            } else {
                at += 1;
            }
        }
        out
    }

    /// Requests whose deadline has passed.
    pub fn expire(&mut self, now: u64) -> Vec<Pending> {
        let out = self.take(|p| p.deadline <= now);
        self.stats.timed_out += out.len() as u64;
        out
    }

    /// The helper's channel ended: nothing more is sent to it and its
    /// unanswered requests are returned for an error reply.
    pub fn helper_dead(&mut self, helper: usize) -> Vec<Pending> {
        if let Some(entry) = self.helpers.iter_mut().find(|h| h.channel == helper) {
            entry.alive = false;
            entry.outbound.clear();
        }
        self.take(|p| p.helper == helper)
    }

    /// The mount was detached: its unanswered requests, for an error reply.
    pub fn drop_mount(&mut self, mount: MountId) -> Vec<Pending> {
        self.take(|p| p.mount == mount)
    }

    /// The asker is gone: nobody reads an answer.
    pub fn drop_channel(&mut self, channel: usize) {
        self.take(|p| p.channel == channel);
    }
}

/// Attributes as a helper reports them, checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attr {
    pub dir: bool,
    pub size: u64,
    pub serial: u64,
    pub links: u64,
    pub mtime: u64,
}

impl Attr {
    /// Reads the server's own attribute layout. The helper's read-only
    /// flag and filesystem identity are read and ignored.
    pub fn parse(reader: &mut Reader) -> Option<Self> {
        let dir = match reader.u32()? {
            1 => false,
            2 => true,
            _ => return None,
        };
        let _readonly = reader.u32()?;
        let size = reader.u64()?;
        let _fs_id = reader.u64()?;
        Some(Self { dir, size, serial: reader.u64()?, links: reader.u64()?, mtime: reader.u64()? })
    }

    /// As the asker sees it: read-only, on the mount's own filesystem
    /// identity.
    pub fn encode(self, frame: Frame, mount: u64) -> Frame {
        frame
            .u32(if self.dir { 2 } else { 1 })
            .u32(1)
            .u64(self.size)
            .u64(FS_ID_ROUTED | mount)
            .u64(self.serial)
            .u64(self.links)
            .u64(self.mtime)
    }
}

/// The error an asker is given for a helper's refusal: the helper may say
/// only what a read-only file tree can.
pub fn refusal(code: i64) -> i64 {
    match code {
        status::NOT_FOUND | status::DENIED | status::IO | status::INVALID | status::TIMED_OUT | -20 | -21 | -116 => code,
        _ => status::IO,
    }
}

/// A LOOKUP reply's attributes and identifier.
pub fn lookup(reader: &mut Reader) -> Option<(Attr, Vec<u8>)> {
    let attr = Attr::parse(reader)?;
    let length = reader.u8()? as usize;
    if length == 0 || length > MAX_ID {
        return None;
    }
    let id = reader.take(length)?.to_vec();
    reader.0.is_empty().then_some((attr, id))
}

/// A READDIR reply's entries, each name one plain component.
pub fn entries(count: i64, reader: &mut Reader) -> Option<Vec<(Vec<u8>, Attr)>> {
    let mut out: Vec<(Vec<u8>, Attr)> = Vec::new();
    for _ in 0..count {
        let length = reader.u16()? as usize;
        if length == 0 || length > MAX_NAME {
            return None;
        }
        let name = reader.take(length)?;
        if name == b"." || name == b".." || name.iter().any(|&b| b == b'/' || b == 0) {
            return None;
        }
        if out.iter().any(|(seen, _)| seen == name) {
            return None;
        }
        out.push((name.to_vec(), Attr::parse(reader)?));
    }
    reader.0.is_empty().then_some(out)
}
