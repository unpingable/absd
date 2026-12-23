//! Host tests of the split commit with held replies
//! (docs/fsd-split-commit-20261120/CONTRACT.md, section 7).
//! A `Rig` drives the real `Server` as the loop does: `serve`, then one
//! `commit_step` per pass, then the released replies and the retries. The
//! device records every sector write and flush, and every reply the rig
//! sends is recorded in the same log, so a reply's position against the
//! device's writes can be checked.

use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use std::collections::BTreeMap;

use absd_fs::{BLOCK, Device, Error, Fs, OpenFlags, SECTOR};

use crate::proto::{self, Frame, Mount, Reader, op};
use crate::{CONTROL, CommitWork, PipeState, Server};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Write(u64),
    Flush,
    Served(usize),
    Reply(usize),
}

#[derive(Default)]
struct State {
    sectors: BTreeMap<u64, [u8; SECTOR]>,
    log: Vec<Event>,
    /// Refuse sector writes once this many have been logged.
    fail_after: Option<usize>,
}

#[derive(Clone, Default)]
struct Disk(Rc<RefCell<State>>);

impl Disk {
    fn writes(&self) -> usize {
        self.0.borrow().log.iter().filter(|e| matches!(e, Event::Write(_))).count()
    }
    /// The device as it stands, mounted read-only: what a crash now (every
    /// acknowledged sector kept) would recover.
    fn recovered(&self) -> Fs<Disk> {
        let copy = Disk(Rc::new(RefCell::new(State { sectors: self.0.borrow().sectors.clone(), ..State::default() })));
        Fs::mount(copy, false).unwrap()
    }
    fn mark(&self, event: Event) {
        self.0.borrow_mut().log.push(event);
    }
}

impl Device for Disk {
    fn sectors(&self) -> u64 {
        16384
    }
    fn read(&mut self, sector: u64, buffer: &mut [u8; SECTOR]) -> Result<(), Error> {
        *buffer = self.0.borrow().sectors.get(&sector).copied().unwrap_or([0; SECTOR]);
        Ok(())
    }
    fn write(&mut self, sector: u64, buffer: &[u8; SECTOR]) -> Result<(), Error> {
        let mut state = self.0.borrow_mut();
        if state.fail_after.is_some_and(|limit| state.log.iter().filter(|e| matches!(e, Event::Write(_))).count() >= limit) {
            return Err(Error::Device(-5));
        }
        state.sectors.insert(sector, *buffer);
        state.log.push(Event::Write(sector));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        self.0.borrow_mut().log.push(Event::Flush);
        Ok(())
    }
}

fn quiet(_: usize) -> Option<PipeState> {
    Some(PipeState { request_available: 0, request_writers: 1, reply_available: 0, reply_readers: 1 })
}

fn body(frame: &[u8]) -> &[u8] {
    &frame[proto::HEADER..frame.len() - proto::TRAILER]
}

fn status(frame: &[u8]) -> i64 {
    Reader(body(frame)).i64().unwrap()
}

const SESSION: usize = 1;
const LOGGER: usize = 6;

fn session_mounts() -> Vec<Mount> {
    vec![Mount::new(b"/home/operator", true), Mount::new(b"/tmp/s1", true)]
}

struct Rig {
    server: Server<Disk>,
    disk: Disk,
    now: u64,
    /// Replies sent, per channel, oldest first.
    sent: BTreeMap<usize, Vec<Vec<u8>>>,
    /// Retries served so far.
    retried: usize,
}

impl Rig {
    /// A formatted disk with the session's directories, `extra` run on the
    /// mounted filesystem first, then a server with slot 1 bound.
    fn new(extra: impl FnOnce(&mut Fs<Disk>)) -> Self {
        let disk = Disk::default();
        absd_fs::format(&mut disk.clone(), 7).unwrap();
        {
            let mut fs = Fs::mount(disk.clone(), true).unwrap();
            for dir in [&b"/home"[..], b"/home/operator", b"/tmp", b"/var", b"/var/log"] {
                fs.mkdir(dir).unwrap();
            }
            extra(&mut fs);
            fs.sync().unwrap();
        }
        let fs = Fs::mount(disk.clone(), true).unwrap();
        let server = Server::new(fs, 6, vec![Mount::new(b"/home", false)]);
        let mut rig = Rig { server, disk, now: 1, sent: BTreeMap::new(), retried: 0 };
        let bind = Frame::request(op::BIND).u8(SESSION as u8).u8(0).mounts(&session_mounts()).finish();
        assert_eq!(rig.call(CONTROL, bind).0, 0);
        assert!(rig.server.attach_logger(LOGGER));
        rig
    }

    /// Serves one request; `Some` is the reply sent at once.
    fn serve(&mut self, channel: usize, frame: Vec<u8>) -> Option<Vec<u8>> {
        assert!(!self.server.parked(channel), "the loop takes nothing from a parked channel");
        self.now += 1;
        self.disk.mark(Event::Served(channel));
        let reply = self.server.serve(channel, 7, body(&frame), &quiet, self.now);
        if let Some(reply) = &reply {
            self.disk.mark(Event::Reply(channel));
            self.sent.entry(channel).or_default().push(reply.clone());
        }
        reply
    }

    /// One pass's commit work, then what it released and retried.
    fn pump(&mut self) -> CommitWork {
        self.now += 1;
        let work = self.server.commit_step(self.now).unwrap();
        for released in self.server.take_released() {
            self.disk.mark(Event::Reply(released.channel));
            self.sent.entry(released.channel).or_default().push(released.frame);
        }
        // At most one retry per pass, as the loop serves it on its channel's turn.
        if let Some(retry) = (0..self.server.channels()).find_map(|channel| self.server.take_retry(channel)) {
            self.retried += 1;
            self.disk.mark(Event::Served(retry.channel));
            if let Some(reply) = self.server.serve_retry(&retry, &quiet, self.now) {
                self.disk.mark(Event::Reply(retry.channel));
                self.sent.entry(retry.channel).or_default().push(reply);
            }
        }
        work
    }

    /// Serves and pumps until `channel` has its reply: (status, reply,
    /// whether it was held).
    fn call(&mut self, channel: usize, frame: Vec<u8>) -> (i64, Vec<u8>, bool) {
        let before = self.sent.get(&channel).map_or(0, Vec::len);
        if let Some(reply) = self.serve(channel, frame) {
            return (status(&reply), reply, false);
        }
        for _ in 0..200 {
            self.pump();
            if self.sent.get(&channel).map_or(0, Vec::len) > before {
                let reply = self.sent[&channel].last().unwrap().clone();
                return (status(&reply), reply, true);
            }
        }
        panic!("no reply on channel {channel}");
    }

    fn open(&mut self, flags: u32, path: &[u8]) -> (i64, bool) {
        let (handle, _, held) = self.call(SESSION, Frame::request(op::OPEN).u32(flags).bytes(path).finish());
        (handle, held)
    }

    fn write(&mut self, handle: i64, offset: u64, data: &[u8]) -> (i64, bool) {
        let frame = Frame::request(op::WRITE_AT).u64(handle as u64).u64(offset).bytes(data).finish();
        let (count, _, held) = self.call(SESSION, frame);
        (count, held)
    }

    fn settle(&mut self) {
        for _ in 0..200 {
            if self.server.held() == 0 && !self.server.commit_due(self.now) {
                return;
            }
            self.pump();
        }
        panic!("commit work did not settle");
    }

    /// Rule R1, by the device log: since `served`, a superblock write
    /// (sector 0 or 1) and then a flush happened before the reply that
    /// followed; or, for a flush ticket, a flush.
    fn covered(&self, channel: usize, needs_image: bool) -> bool {
        let log = &self.disk.0.borrow().log;
        let served = log.iter().rposition(|e| *e == Event::Served(channel)).unwrap();
        let reply = served + log[served..].iter().position(|e| *e == Event::Reply(channel)).unwrap();
        let window = &log[served..reply];
        let flush_after = |from: usize| window[from..].contains(&Event::Flush);
        if needs_image {
            window.iter().rposition(|e| matches!(e, Event::Write(0 | 1))).is_some_and(&flush_after)
        } else {
            flush_after(0)
        }
    }
}

const RW: u32 = 1 | 2;
const CREATE: u32 = 8;
const CREATE_NEW: u32 = 16;

/// Invariant 1 (R1): every durability success is released only after a
/// cycle that covers it, and a crash at that moment recovers its effect.
#[test]
fn every_durability_reply_follows_its_covering_commit() {
    let mut rig = Rig::new(|_| {});
    let check = |rig: &mut Rig, what: &str, frame: Vec<u8>, image: bool, effect: &dyn Fn(&mut Fs<Disk>) -> bool| {
        let channel = if what == "LOGGER_BEGIN" { LOGGER } else if what == "RELEASE" { CONTROL } else { SESSION };
        let (code, _, held) = rig.call(channel, frame);
        assert!(code >= 0, "{what}: {code}");
        assert!(held, "{what}: a durability success is held for a cycle");
        assert!(rig.covered(channel, image), "{what}: reply before its covering commit: {:?}", rig.disk.0.borrow().log);
        assert!(effect(&mut rig.disk.recovered()), "{what}: a crash at the reply loses its effect");
    };
    let path_op = |code: u8, path: &[u8]| Frame::request(code).bytes(path).finish();
    let exists = |path: &'static [u8]| move |fs: &mut Fs<Disk>| fs.stat(path).is_ok();
    check(&mut rig, "MKDIR", path_op(op::MKDIR, b"/home/operator/d"), true, &exists(b"/home/operator/d"));
    check(&mut rig, "OPEN create", Frame::request(op::OPEN).u32(RW | CREATE_NEW).bytes(b"/home/operator/f").finish(), true, &exists(b"/home/operator/f"));
    let handle = 1u64;
    let (count, held) = rig.write(handle as i64, 0, b"data");
    assert_eq!((count, held), (4, false), "a write promises nothing: answered at once");
    check(&mut rig, "SET_READONLY", Frame::request(op::SET_READONLY).u64(handle).u8(1).finish(), true,
        &|fs: &mut Fs<Disk>| fs.stat(b"/home/operator/f").unwrap().readonly);
    check(&mut rig, "SET_READONLY_PATH", Frame::request(op::SET_READONLY_PATH).u8(0).bytes(b"/home/operator/f").finish(), true,
        &|fs: &mut Fs<Disk>| !fs.stat(b"/home/operator/f").unwrap().readonly);
    let (count, _) = rig.write(handle as i64, 4, b"more");
    assert_eq!(count, 4);
    check(&mut rig, "CLOSE written", Frame::request(op::CLOSE).u64(handle).finish(), true,
        &|fs: &mut Fs<Disk>| fs.stat(b"/home/operator/f").unwrap().size == 8);
    check(&mut rig, "RENAME", Frame::request(op::RENAME).u8(0).u16(16).bytes(b"/home/operator/f").bytes(b"/home/operator/g").finish(), true,
        &exists(b"/home/operator/g"));
    check(&mut rig, "UNLINK", path_op(op::UNLINK, b"/home/operator/g"), true,
        &|fs: &mut Fs<Disk>| fs.stat(b"/home/operator/g").is_err());
    check(&mut rig, "RMDIR", path_op(op::RMDIR, b"/home/operator/d"), true,
        &|fs: &mut Fs<Disk>| fs.stat(b"/home/operator/d").is_err());
    // COMMIT and SYNC with nothing dirty: a flush cycle covers them.
    let (code, reply, held) = rig.call(SESSION, Frame::request(op::COMMIT).finish());
    assert!(code == 0 && held && rig.covered(SESSION, false));
    let mut reader = Reader(body(&reply));
    reader.i64();
    assert_eq!(reader.u64(), Some(rig.server.fs.sequence()), "COMMIT reports the durable sequence");
    let (handle, _) = rig.open(RW | CREATE, b"/home/operator/h");
    rig.write(handle, 0, b"x");
    let (code, _, held) = rig.call(SESSION, Frame::request(op::SYNC).u64(handle as u64).finish());
    assert!(code == 0 && held && rig.covered(SESSION, true), "SYNC after a write commits the image");
    assert_eq!(rig.disk.recovered().stat(b"/home/operator/h").unwrap().size, 1);
    // The logger's LOGGER_BEGIN drops its written files durably.
    let (log, _, _) = rig.call(LOGGER, Frame::request(op::OPEN).u32(RW | CREATE).bytes(crate::journal::WORKER_LOG).finish());
    assert!(log > 0);
    let (count, _, _) = rig.call(LOGGER, Frame::request(op::WRITE_AT).u64(log as u64).u64(0).bytes(b"line\n").finish());
    assert_eq!(count, 5);
    check(&mut rig, "LOGGER_BEGIN", Frame::request(op::LOGGER_BEGIN).finish(), true,
        &|fs: &mut Fs<Disk>| fs.stat(crate::journal::WORKER_LOG).unwrap().size == 5);
    // RELEASE: the session's scratch removal is durable when it answers.
    rig.call(SESSION, path_op(op::MKDIR, b"/tmp/s1/scratch"));
    check(&mut rig, "RELEASE", Frame::request(op::RELEASE).u8(SESSION as u8).finish(), true,
        &|fs: &mut Fs<Disk>| fs.stat(b"/tmp/s1").is_err());
}

/// Rule R4 (invariant 10): a no-op success over uncommitted state is held;
/// the same no-op on a clean, idle filesystem is answered at once.
#[test]
fn a_no_op_success_over_uncommitted_state_is_held() {
    let mut rig = Rig::new(|_| {});
    // Uncommitted: a create, then an OPEN `create` of the same name (a
    // no-op success that reports a name not yet durable).
    let frame = Frame::request(op::OPEN).u32(RW | CREATE_NEW).bytes(b"/home/operator/n").finish();
    assert_eq!(rig.serve(SESSION, frame), None, "the create is held");
    rig.pump(); // the cycle begins; the next request is served during it
    // A different channel stands in for a second client: the logger's
    // channel cannot see /home, so use CONTROL's read-only view instead to
    // check a plain read is not held, and the session itself after release.
    for _ in 0..200 {
        if !rig.server.parked(SESSION) {
            break;
        }
        rig.pump();
    }
    let (handle, held) = rig.open(RW, b"/home/operator/n");
    assert!(handle > 0 && !held, "a plain open is not a durability request");
    // Make memory dirty again with a durable-less change, then the no-op.
    rig.write(handle, 0, b"abc");
    let set = |flag: u8| Frame::request(op::SET_READONLY).u64(handle as u64).u8(flag).finish();
    let (code, _, held) = rig.call(SESSION, set(0));
    assert!(code == 0 && held, "SET_READONLY to the current value while data is uncommitted is held");
    rig.settle();
    let (code, _, held) = rig.call(SESSION, set(0));
    assert!(code == 0 && !held, "the same no-op on a clean, idle filesystem is answered at once");
    let (code, _, held) = rig.call(SESSION, Frame::request(op::OPEN).u32(RW | CREATE).bytes(b"/home/operator/n").finish());
    assert!(code > 0 && !held, "OPEN create of a durable name, nothing pending: at once");
    rig.call(SESSION, Frame::request(op::MKDIR).bytes(b"/home/operator/m").finish());
    rig.serve(SESSION, Frame::request(op::RMDIR).bytes(b"/home/operator/m").finish());
    assert!(rig.server.parked(SESSION));
}

/// Invariant 5: requests held during one cycle are all answered by the
/// next one; one more image, not one per request.
#[test]
fn requests_held_during_one_cycle_share_the_next_image() {
    let mut rig = Rig::new(|fs| {
        for index in 0..300 {
            fs.mkdir(std::format!("/home/operator/pad{index:0>40}").as_bytes()).unwrap();
        }
    });
    let bind = |rig: &mut Rig, slot: u8, name: &[u8]| {
        let mut tmp = b"/tmp/".to_vec();
        tmp.extend_from_slice(name);
        let frame = Frame::request(op::BIND).u8(slot).u8(0).mounts(&[Mount::new(&tmp, true)]).finish();
        assert_eq!(rig.call(CONTROL, frame).0, 0);
    };
    bind(&mut rig, 2, b"s2");
    bind(&mut rig, 3, b"s3");
    rig.settle();
    let commits = rig.server.fs.write_stats().commits;
    assert_eq!(rig.serve(SESSION, Frame::request(op::MKDIR).bytes(b"/home/operator/a").finish()), None);
    assert!(matches!(rig.pump(), CommitWork::Began { .. }));
    assert!(rig.server.fs.cycle_in_flight().is_some());
    assert_eq!(rig.serve(2, Frame::request(op::MKDIR).bytes(b"/tmp/s2/b").finish()), None);
    assert_eq!(rig.serve(3, Frame::request(op::MKDIR).bytes(b"/tmp/s3/c").finish()), None);
    rig.settle();
    for channel in [SESSION, 2, 3] {
        assert_eq!(status(rig.sent[&channel].last().unwrap()), 0);
    }
    assert_eq!(rig.server.fs.write_stats().commits, commits + 2, "the two served during the flight share one image");
}

/// Invariant 6 (R2): a device error in a cycle poisons the filesystem and
/// releases nothing.
#[test]
fn a_failed_cycle_releases_no_held_reply() {
    let mut rig = Rig::new(|_| {});
    let writes = rig.disk.writes();
    rig.disk.0.borrow_mut().fail_after = Some(writes);
    assert_eq!(rig.serve(SESSION, Frame::request(op::MKDIR).bytes(b"/home/operator/d").finish()), None);
    let mut error = None;
    for _ in 0..20 {
        match rig.server.commit_step(rig.now) {
            Ok(_) => {}
            Err(e) => {
                error = Some(e);
                break;
            }
        }
    }
    assert_eq!(error, Some(Error::Device(-5)));
    assert!(rig.server.fs.poisoned());
    assert!(rig.server.take_released().is_empty(), "no success after a failed cycle");
    assert!(rig.server.parked(SESSION));
}

/// Invariant 7: a held entry is cleared only for a defunct recipient; the
/// RELEASE's own reply on CONTROL is delivered.
#[test]
fn held_entries_belong_to_their_channel_and_control_keeps_its_reply() {
    let mut rig = Rig::new(|_| {});
    assert_eq!(rig.serve(SESSION, Frame::request(op::MKDIR).bytes(b"/home/operator/d").finish()), None);
    assert!(rig.server.parked(SESSION));
    let session_replies = rig.sent.get(&SESSION).map_or(0, Vec::len);
    // sshd releases the session while its request is held.
    assert_eq!(rig.serve(CONTROL, Frame::request(op::RELEASE).u8(SESSION as u8).finish()), None, "RELEASE is held too");
    assert!(!rig.server.parked(SESSION), "the released slot's holder is gone: its entry is cleared");
    assert!(rig.server.parked(CONTROL));
    rig.settle();
    assert_eq!(rig.sent.get(&SESSION).map_or(0, Vec::len), session_replies, "the released holder gets nothing written");
    assert_eq!(rig.sent[&CONTROL].len(), 2, "bind, then the RELEASE success");
    assert_eq!(status(rig.sent[&CONTROL].last().unwrap()), 0);
    assert!(rig.disk.recovered().stat(b"/home/operator/d").is_ok(), "the cycle still ran");
    // A retired logger's held entry is cleared.
    let (log, _, _) = rig.call(LOGGER, Frame::request(op::OPEN).u32(RW | CREATE).bytes(crate::journal::WORKER_LOG).finish());
    rig.call(LOGGER, Frame::request(op::WRITE_AT).u64(log as u64).u64(0).bytes(b"x").finish());
    assert_eq!(rig.serve(LOGGER, Frame::request(op::CLOSE).u64(log as u64).finish()), None);
    rig.server.retire_logger(LOGGER);
    assert!(!rig.server.parked(LOGGER));
    rig.settle();
    assert_eq!(rig.server.held(), 0);
}

/// Precondition of the custody re-dispatch: a block shortfall leaves the
/// filesystem exactly as it was.
#[test]
fn a_block_shortfall_changes_nothing() {
    let disk = Disk::default();
    absd_fs::format(&mut disk.clone(), 7).unwrap();
    let mut fs = Fs::mount(disk.clone(), true).unwrap();
    let free = fs.free_blocks() as usize;
    let flags = OpenFlags { read: true, write: true, create: true, ..OpenFlags::default() };
    let handle = fs.open(b"/f", flags).unwrap();
    fs.write_at(handle, 0, &vec![1; BLOCK]).unwrap();
    let (size, left) = (fs.fstat(handle).unwrap().size, fs.free_blocks());
    assert_eq!(fs.write_at(handle, 0, &vec![2; (free + 1) * BLOCK]), Err(Error::NoSpace));
    assert_eq!(fs.set_len(handle, ((free + 1) * BLOCK) as u64), Err(Error::NoSpace));
    assert_eq!((fs.fstat(handle).unwrap().size, fs.free_blocks()), (size, left));
    let mut first = [0u8; 4];
    fs.read_at(handle, 0, &mut first).unwrap();
    assert_eq!(first, [1; 4]);
}

/// Invariant 9: a write short of blocks that commits will free is served
/// again after exactly the cycle that frees them, and succeeds; beyond what
/// any commit frees it is refused at once.
#[test]
fn a_shortfall_is_served_again_after_the_cycle_that_frees_enough() {
    const K: usize = 3;
    // (a) The blocks are freed by the in-flight cycle: /d is durable, its
    // unlink is in the snapshot being written.
    let mut rig = Rig::new(|fs| {
        let flags = OpenFlags { read: true, write: true, create: true, ..OpenFlags::default() };
        let handle = fs.open(b"/home/operator/d", flags).unwrap();
        fs.write_at(handle, 0, &vec![4; K * BLOCK]).unwrap();
        fs.close(handle).unwrap();
        let rest = fs.free_blocks() as usize;
        let handle = fs.open(b"/home/operator/filler", flags).unwrap();
        fs.write_at(handle, 0, &vec![5; rest * BLOCK]).unwrap();
        fs.close(handle).unwrap();
    });
    // Another client (slot 2) unlinks while the session writes.
    let frame = Frame::request(op::BIND).u8(2).u8(0).mounts(&[Mount::new(b"/home/operator", true)]).finish();
    assert_eq!(rig.call(CONTROL, frame).0, 0);
    let (handle, _) = rig.open(RW | CREATE, b"/home/operator/new");
    rig.settle();
    assert_eq!(rig.server.fs.free_blocks(), 0);
    assert_eq!(rig.serve(2, Frame::request(op::UNLINK).bytes(b"/home/operator/d").finish()), None);
    assert!(matches!(rig.pump(), CommitWork::Began { .. }));
    let flight = rig.server.fs.cycle_in_flight().unwrap();
    let write = Frame::request(op::WRITE_AT).u64(handle as u64).u64(0).bytes(&vec![6; K * BLOCK]).finish();
    assert_eq!(rig.serve(SESSION, write), None, "(a) held for a retry");
    while rig.server.fs.cycles_completed() < flight {
        assert_eq!(rig.retried, 0);
        rig.pump();
    }
    assert_eq!(rig.retried, 1, "(a) retried in the pass that completed the in-flight cycle");
    assert_eq!(status(rig.sent[&SESSION].last().unwrap()), (K * BLOCK) as i64, "(a) served again after the in-flight install");
    // (c) Beyond everything not live: refused at once, no cycle begun for it.
    rig.settle();
    let begun = rig.server.fs.cycles_begun();
    assert_eq!(rig.server.fs.free_blocks(), 0);
    let refused = rig.write(handle, (K * BLOCK) as u64, b"+");
    assert_eq!(refused, (-28, false), "(c) no number of cycles makes room");
    assert_eq!(rig.server.fs.cycles_begun(), begun);
    // (b) The blocks are only in the in-flight snapshot: /young is written
    // after the last install, a cycle begins with it, and another client
    // unlinks it during that cycle. That install moves its blocks into the
    // durable set; only the next image frees them.
    let mut rig = Rig::new(|fs| {
        let flags = OpenFlags { read: true, write: true, create: true, ..OpenFlags::default() };
        let rest = fs.free_blocks() as usize;
        let handle = fs.open(b"/home/operator/filler", flags).unwrap();
        fs.write_at(handle, 0, &vec![5; (rest - K) * BLOCK]).unwrap();
        fs.close(handle).unwrap();
    });
    for slot in [2u8, 3] {
        let frame = Frame::request(op::BIND).u8(slot).u8(0).mounts(&[Mount::new(b"/home/operator", true)]).finish();
        assert_eq!(rig.call(CONTROL, frame).0, 0);
    }
    let open = |rig: &mut Rig, channel: usize, path: &[u8]| rig.call(channel, Frame::request(op::OPEN).u32(RW | CREATE).bytes(path).finish()).0;
    let new = open(&mut rig, 3, b"/home/operator/new");
    let young = open(&mut rig, SESSION, b"/home/operator/young");
    rig.settle();
    assert_eq!(rig.write(young, 0, &vec![8; K * BLOCK]).0, (K * BLOCK) as i64);
    assert_eq!(rig.server.fs.free_blocks(), 0);
    assert_eq!(rig.serve(SESSION, Frame::request(op::CLOSE).u64(young as u64).finish()), None);
    assert!(matches!(rig.pump(), CommitWork::Began { .. }), "a cycle begins with /young in its snapshot");
    let flight = rig.server.fs.cycle_in_flight().unwrap();
    assert_eq!(rig.serve(2, Frame::request(op::UNLINK).bytes(b"/home/operator/young").finish()), None);
    let write = Frame::request(op::WRITE_AT).u64(new as u64).u64(0).bytes(&vec![9; K * BLOCK]).finish();
    assert_eq!(rig.serve(3, write), None, "(b) short of blocks only a later image frees: held for a retry");
    assert_eq!(rig.server.fs.cycle_in_flight(), Some(flight));
    // Not after the in-flight cycle: only after exactly the next one.
    while rig.server.fs.cycles_completed() < flight + 1 {
        rig.pump();
        if rig.server.fs.cycles_completed() < flight + 1 {
            assert_eq!(rig.retried, 0, "(b) no retry before the cycle that excludes the blocks");
        }
    }
    assert_eq!(rig.retried, 1, "(b) retried in the pass that completed the named cycle");
    rig.settle();
    assert_eq!(rig.retried, 1);
    assert_eq!(status(rig.sent[&3].last().unwrap()), (K * BLOCK) as i64, "(b) served again after the image that excluded the blocks");
    assert!(rig.server.fs.cycles_completed() > flight);
}

/// Composition audit 2026-11-20 D5 (regression): UNDERIVE ends the spare's
/// holder, so its held reply is dropped, never released onto the unbound
/// spare.
#[test]
fn underive_drops_the_ended_spare_holders_held_reply() {
    let mut rig = Rig::new(|_| {});
    let mounts = vec![Mount::new(b"/home/operator", true), Mount::new(b"/tmp/s2", true)];
    let bind = Frame::request(op::BIND).u8(2).u8(1).u8(3).mounts(&mounts).finish();
    assert_eq!(rig.call(CONTROL, bind).0, 0);
    assert_eq!(rig.call(2, Frame::request(op::DERIVE).u8(1).u8(crate::proto::derive::SAME).finish()).0, 0);
    let (handle, _, _) = rig.call(3, Frame::request(op::OPEN).u32(RW | CREATE).bytes(b"/home/operator/u").finish());
    assert!(handle > 0);
    rig.call(3, Frame::request(op::WRITE_AT).u64(handle as u64).u64(0).bytes(b"data").finish());
    assert_eq!(rig.serve(3, Frame::request(op::CLOSE).u64(handle as u64).finish()), None, "held for a cycle");
    let reply = rig.serve(2, Frame::request(op::UNDERIVE).u8(1).finish()).expect("UNDERIVE answers at once");
    assert_eq!(status(&reply), 0);
    assert!(!rig.server.parked(3), "the ended holder's entry is cleared");
    let before = rig.sent.get(&3).map_or(0, Vec::len);
    rig.settle();
    assert_eq!(rig.sent.get(&3).map_or(0, Vec::len), before, "nothing released onto the unbound spare");
    assert!(rig.disk.recovered().stat(b"/home/operator/u").is_ok(), "the cycle still ran");
}

/// Composition audit 2026-11-20 D4 (regression): LOGGER_BEGIN that drops a
/// written file is held like CLOSE of it, even on a clean idle filesystem
/// where the write was in place.
#[test]
fn logger_begin_that_drops_a_written_file_waits_for_its_flush() {
    let mut rig = Rig::new(|fs| {
        let h = fs.open(crate::journal::WORKER_LOG, OpenFlags { write: true, create: true, ..Default::default() }).unwrap();
        fs.write_at(h, 0, b"old!").unwrap();
        fs.close(h).unwrap();
    });
    rig.settle();
    let (log, _, _) = rig.call(LOGGER, Frame::request(op::OPEN).u32(RW).bytes(crate::journal::WORKER_LOG).finish());
    assert!(log > 0);
    let (count, _, held) = rig.call(LOGGER, Frame::request(op::WRITE_AT).u64(log as u64).u64(0).bytes(b"new!").finish());
    assert_eq!((count, held), (4, false));
    let (code, _, held) = rig.call(LOGGER, Frame::request(op::LOGGER_BEGIN).finish());
    assert!(code == 0 && held, "held until a flush covers the dropped file's write");
    assert!(rig.covered(LOGGER, false));
}

/// Invariant 1, the remaining rows (Kimi tests review): BIND, a dirty
/// COMMIT that must cover another session's change, and CLOSE both as an
/// image commit and as a flush alone.
#[test]
fn bind_commit_and_close_replies_follow_their_covering_commit() {
    let mut rig = Rig::new(|_| {});
    // BIND creates the slot's writable directory: held, then covered.
    let bind = Frame::request(op::BIND).u8(2).u8(0).mounts(&[Mount::new(b"/tmp/s2", true)]).finish();
    let (code, _, held) = rig.call(CONTROL, bind);
    assert!(code == 0 && held && rig.covered(CONTROL, true));
    assert!(rig.disk.recovered().stat(b"/tmp/s2").is_ok());
    // Another session's change, still uncommitted, then this session's COMMIT.
    rig.settle();
    assert_eq!(rig.serve(2, Frame::request(op::MKDIR).bytes(b"/tmp/s2/other").finish()), None);
    let (code, reply, held) = rig.call(SESSION, Frame::request(op::COMMIT).finish());
    assert!(code == 0 && held && rig.covered(SESSION, true), "a dirty COMMIT waits for an image");
    assert!(rig.disk.recovered().stat(b"/tmp/s2/other").is_ok(), "COMMIT covers what every session had accepted");
    let mut reader = Reader(body(&reply));
    reader.i64();
    assert_eq!(reader.u64(), Some(rig.disk.recovered().sequence()), "COMMIT reports the durable sequence it reached");
    rig.settle();
    // CLOSE after growth: an image.
    let (handle, _) = rig.open(RW | CREATE_NEW, b"/home/operator/c");
    rig.settle();
    rig.write(handle, 0, b"abcd");
    let (code, _, held) = rig.call(SESSION, Frame::request(op::CLOSE).u64(handle as u64).finish());
    assert!(code == 0 && held && rig.covered(SESSION, true));
    assert_eq!(rig.disk.recovered().stat(b"/home/operator/c").unwrap().size, 4);
    rig.settle();
    // CLOSE after an in-place rewrite (no metadata change): a flush alone.
    let (handle, _) = rig.open(RW, b"/home/operator/c");
    rig.write(handle, 0, b"wxyz");
    assert!(!rig.server.fs.pending(), "the rewrite changed no metadata");
    let (code, _, held) = rig.call(SESSION, Frame::request(op::CLOSE).u64(handle as u64).finish());
    assert!(code == 0 && held && rig.covered(SESSION, false));
    let log = rig.disk.0.borrow().log.clone();
    let served = log.iter().rposition(|e| *e == Event::Served(SESSION)).unwrap();
    assert!(!log[served..].iter().any(|e| matches!(e, Event::Write(0 | 1))), "a flush cycle writes no superblock");
    // SYNC carries no sequence: its reply is the bare status.
    let (handle, _) = rig.open(RW, b"/home/operator/c");
    rig.write(handle, 4, b"!");
    let (code, reply, held) = rig.call(SESSION, Frame::request(op::SYNC).u64(handle as u64).finish());
    assert!(code == 0 && held && body(&reply).len() == 8, "SYNC replies its status only");
}

/// Rule R4 for OPEN create and BIND (Kimi tests review): a no-op success
/// over an uncommitted name or directory is held; on a clean, idle
/// filesystem it is answered at once.
#[test]
fn open_create_and_bind_no_ops_are_held_only_over_uncommitted_state() {
    let mut rig = Rig::new(|fs| { fs.mkdir(b"/home/operator/durable").unwrap(); });
    let frame = Frame::request(op::BIND).u8(3).u8(0).mounts(&[Mount::new(b"/tmp/s3", true)]).finish();
    assert_eq!(rig.call(CONTROL, frame).0, 0);
    rig.settle();
    // Slot 3 creates a name; before any cycle begins, the session opens it
    // with `create` (a no-op success over an uncommitted name).
    let frame = Frame::request(op::BIND).u8(2).u8(0).mounts(&[Mount::new(b"/home/operator", true)]).finish();
    assert_eq!(rig.call(CONTROL, frame).0, 0);
    rig.settle();
    assert_eq!(rig.serve(2, Frame::request(op::OPEN).u32(RW | CREATE_NEW).bytes(b"/home/operator/n").finish()), None);
    assert!(rig.server.fs.cycle_in_flight().is_none() && rig.server.fs.pending());
    assert_eq!(rig.serve(SESSION, Frame::request(op::OPEN).u32(RW | CREATE).bytes(b"/home/operator/n").finish()), None,
        "OPEN create of an uncommitted name is held");
    // BIND over a directory that exists only uncommitted.
    assert_eq!(rig.serve(3, Frame::request(op::MKDIR).bytes(b"/tmp/s3/d").finish()), None);
    rig.settle();
    rig.pump();
    let frame = Frame::request(op::BIND).u8(4).u8(0).mounts(&[Mount::new(b"/home/operator/durable", true)]).finish();
    let reply = rig.serve(CONTROL, frame);
    assert!(reply.is_some_and(|r| status(&r) == 0), "BIND over a durable directory, nothing pending: at once");
    let (handle, _) = rig.open(RW, b"/home/operator/n");
    rig.write(handle, 0, b"dirty");
    let frame = Frame::request(op::BIND).u8(5).u8(0).mounts(&[Mount::new(b"/home/operator/durable", true)]).finish();
    assert_eq!(rig.serve(CONTROL, frame), None, "the same no-op BIND while data is uncommitted is held");
    rig.settle();
    let (code, _, held) = rig.call(SESSION, Frame::request(op::OPEN).u32(RW | CREATE).bytes(b"/home/operator/n").finish());
    assert!(code > 0 && !held, "OPEN create of a durable name on a clean filesystem: at once");
}

/// Invariant 9 timing (Kimi tests review): the retry runs in the pass that
/// completes exactly the cycle the plan named, once; a second shortfall
/// (another client took the blocks) is answered NoSpace at once.
#[test]
fn a_retry_runs_once_right_after_the_named_cycle_and_never_twice() {
    const K: usize = 3;
    let mut rig = Rig::new(|fs| {
        let flags = OpenFlags { read: true, write: true, create: true, ..OpenFlags::default() };
        let handle = fs.open(b"/home/operator/d", flags).unwrap();
        fs.write_at(handle, 0, &vec![4; K * BLOCK]).unwrap();
        fs.close(handle).unwrap();
        let rest = fs.free_blocks() as usize;
        let handle = fs.open(b"/home/operator/filler", flags).unwrap();
        fs.write_at(handle, 0, &vec![5; rest * BLOCK]).unwrap();
        fs.close(handle).unwrap();
    });
    for slot in [2u8, 3] {
        let frame = Frame::request(op::BIND).u8(slot).u8(0).mounts(&[Mount::new(b"/home/operator", true)]).finish();
        assert_eq!(rig.call(CONTROL, frame).0, 0);
    }
    let (handle, _) = rig.open(RW | CREATE, b"/home/operator/new");
    let other = rig.call(3, Frame::request(op::OPEN).u32(RW | CREATE).bytes(b"/home/operator/other").finish()).0;
    rig.settle();
    assert_eq!(rig.serve(2, Frame::request(op::UNLINK).bytes(b"/home/operator/d").finish()), None);
    assert!(matches!(rig.pump(), CommitWork::Began { .. }));
    let flight = rig.server.fs.cycle_in_flight().unwrap();
    let write = Frame::request(op::WRITE_AT).u64(handle as u64).u64(0).bytes(&vec![6; K * BLOCK]).finish();
    assert_eq!(rig.serve(SESSION, write), None);
    // Drive the cycle by hand to its completion; nothing retried before.
    while rig.server.fs.cycles_completed() < flight {
        assert_eq!(rig.retried, 0);
        rig.server.commit_step(rig.now).unwrap();
    }
    // Another client takes the freed blocks before the retry's pass.
    let taken = Frame::request(op::WRITE_AT).u64(other as u64).u64(0).bytes(&vec![7; K * BLOCK]).finish();
    assert_eq!(rig.serve(3, taken).map(|r| status(&r)), Some((K * BLOCK) as i64));
    rig.pump();
    assert_eq!(rig.retried, 1, "retried in the first pass after the named cycle");
    assert_eq!(status(rig.sent[&SESSION].last().unwrap()), -28, "a second shortfall is answered NoSpace, not deferred");
    assert!(!rig.server.parked(SESSION));
    rig.settle();
    assert_eq!(rig.retried, 1, "exactly once");
}

/// Rule R4 for BIND over an uncommitted target directory (Kimi tests review
/// r2): the session's MKDIR of the directory is served but not committed;
/// a BIND naming it finds it (a no-op) and is held; once everything is
/// durable, the same no-op BIND is answered at once.
#[test]
fn bind_over_an_uncommitted_target_directory_is_held() {
    let mut rig = Rig::new(|_| {});
    rig.settle();
    assert_eq!(rig.serve(SESSION, Frame::request(op::MKDIR).bytes(b"/home/operator/target").finish()), None);
    assert!(rig.server.fs.cycle_in_flight().is_none() && rig.server.fs.pending(), "uncommitted, no cycle yet");
    let bind = |slot: u8| Frame::request(op::BIND).u8(slot).u8(0).mounts(&[Mount::new(b"/home/operator/target", true)]).finish();
    assert_eq!(rig.serve(CONTROL, bind(2)), None, "BIND over a directory that is not yet durable is held");
    rig.settle();
    assert_eq!(status(rig.sent[&CONTROL].last().unwrap()), 0);
    assert!(rig.covered(CONTROL, true));
    assert!(rig.disk.recovered().stat(b"/home/operator/target").is_ok());
    let reply = rig.serve(CONTROL, bind(3));
    assert!(reply.is_some_and(|r| status(&r) == 0), "the same no-op BIND on a clean, idle filesystem: at once");
}
