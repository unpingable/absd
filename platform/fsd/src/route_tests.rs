//! Host tests of routed mounts (absd-coord#124) against the real `Server`,
//! driven as the loop drives it: one request served per channel turn, a
//! parked channel never read, then the deadline check, one commit step and
//! the released replies. The helper is a fake the test answers for, or
//! does not answer for at all.

use alloc::rc::Rc;
use alloc::vec;
use alloc::format;
use alloc::vec::Vec;
use core::cell::RefCell;
use std::collections::BTreeMap;

use absd_fs::{Device, Error, Fs, OpenFlags, SECTOR};

use crate::proto::{self, Frame, Mount, Reader, derive, op, status};
use crate::route::{self, DEADLINE_TICKS, FS_ID_ROUTED, MAX_PENDING};
use crate::{CONTROL, PipeState, Server};

#[derive(Clone, Default)]
struct Disk(Rc<RefCell<BTreeMap<u64, [u8; SECTOR]>>>);

impl Device for Disk {
    fn sectors(&self) -> u64 {
        16384
    }
    fn read(&mut self, sector: u64, buffer: &mut [u8; SECTOR]) -> Result<(), Error> {
        *buffer = self.0.borrow().get(&sector).copied().unwrap_or([0; SECTOR]);
        Ok(())
    }
    fn write(&mut self, sector: u64, buffer: &[u8; SECTOR]) -> Result<(), Error> {
        self.0.borrow_mut().insert(sector, *buffer);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

fn quiet(_: usize) -> Option<PipeState> {
    Some(PipeState { request_available: 0, request_writers: 1, reply_available: 0, reply_readers: 1 })
}

fn body(frame: &[u8]) -> &[u8] {
    &frame[proto::HEADER..frame.len() - proto::TRAILER]
}

fn parts(frame: &[u8]) -> (i64, Vec<u8>) {
    let mut reader = Reader(body(frame));
    (reader.i64().unwrap(), reader.rest().to_vec())
}

const ALICE: usize = 1;
const BOB: usize = 2;
/// ALICE's spares: CHILD and the next ones for children, then her two
/// helpers. BOB's one spare is his helper.
const CHILD: usize = 3;
const CHILDREN: usize = MAX_PENDING + 1;
const BOB_HELPER: usize = 29;
const HELPER: usize = 30;
const OTHER_HELPER: usize = 31;
const SLOTS: usize = 32;
/// DERIVE's 1-based spare numbers for ALICE's helpers.
const HELPER_SPARE: u8 = CHILDREN as u8 + 1;
const OTHER_HELPER_SPARE: u8 = CHILDREN as u8 + 2;
const BOB_HELPER_SPARE: u8 = 1;
const EXPORT: u64 = 77;
const NET: &[u8] = b"/home/alice/net";

/// What a client is told about one routed object.
const FILE: (bool, u64) = (false, 5);
const DIR: (bool, u64) = (true, 0);

/// Attributes as a helper sends them: it claims to be writable and on the
/// local filesystem, which the server must not pass on.
fn helper_attr(frame: Frame, (dir, size): (bool, u64)) -> Frame {
    frame.u32(if dir { 2 } else { 1 }).u32(0).u64(size).u64(7).u64(900).u64(1).u64(1234)
}

struct Rig {
    server: Server<Disk>,
    now: u64,
    seq: u64,
    /// Replies sent, per channel, oldest first.
    sent: BTreeMap<usize, Vec<Vec<u8>>>,
    /// HELPER replies, indexed by the test fixture's physical channel.
    helper_numbers: [u8; SLOTS],
}

impl Rig {
    fn new() -> Self {
        let disk = Disk::default();
        absd_fs::format(&mut disk.clone(), 7).unwrap();
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        for dir in [&b"/home"[..], b"/home/alice", NET, b"/home/alice/net/sub", b"/home/alice/other", b"/home/bob", b"/tmp", b"/ssh"] {
            fs.mkdir(dir).unwrap();
        }
        let flags = OpenFlags { read: true, write: true, create: true, ..Default::default() };
        for path in [&b"/home/alice/net/underneath"[..], b"/home/alice/plain"] {
            let handle = fs.open(path, flags).unwrap();
            fs.write_at(handle, 0, b"local").unwrap();
            fs.close(handle).unwrap();
        }
        fs.sync().unwrap();
        let mut rig = Rig { server: Server::new(fs, SLOTS, vec![Mount::new(b"/home", false)]), now: 1, seq: 100, sent: BTreeMap::new(), helper_numbers: [0; SLOTS] };
        let bind = |slot: usize, spares: &[usize], home: &[u8]| {
            let mut frame = Frame::request(op::BIND).u8(slot as u8).u8(spares.len() as u8);
            for spare in spares {
                frame = frame.u8(*spare as u8);
            }
            frame.mounts(&[Mount::new(home, true)]).finish()
        };
        let alices: Vec<usize> = (CHILD..CHILD + CHILDREN).chain([HELPER, OTHER_HELPER]).collect();
        const { assert!(CHILD + CHILDREN <= BOB_HELPER) };
        assert_eq!(rig.call(CONTROL, bind(ALICE, &alices, b"/home/alice")).0, 0);
        assert_eq!(rig.call(CONTROL, bind(BOB, &[BOB_HELPER], b"/home/bob")).0, 0);
        // Each helper is a spare its session derived for a child, which
        // then gave up its view.
        for (owner, number, helper) in [(ALICE, HELPER_SPARE, HELPER), (ALICE, OTHER_HELPER_SPARE, OTHER_HELPER), (BOB, BOB_HELPER_SPARE, BOB_HELPER)] {
            assert_eq!(rig.derive(owner, number, derive::SAME, &[]), 0);
            let number = rig.call(helper, become_helper()).0;
            assert!(number > 0);
            rig.helper_numbers[helper] = u8::try_from(number).unwrap();
        }
        rig
    }

    /// A rig with the routed mount attached to ALICE's own view.
    fn attached() -> (Self, u64) {
        let mut rig = Self::new();
        let mount = rig.call(ALICE, attach(HELPER_SPARE, NET)).0;
        assert!(mount > 0, "attach refused: {mount}");
        (rig, mount as u64)
    }

    /// DERIVE of `owner`'s spare `number` (1-based), the spare quiescent
    /// with its two keepers (sshd and the session's process).
    fn derive(&mut self, owner: usize, number: u8, how: u8, mounts: &[Mount]) -> i64 {
        self.derive_granted(owner, number, how, mounts, None)
    }

    /// DERIVE, with an attach grant (`helper, export, export path`).
    fn derive_granted(&mut self, owner: usize, number: u8, how: u8, mounts: &[Mount], grant: Option<(u8, u64, &[u8])>) -> i64 {
        let spare = |_: usize| Some(PipeState { request_available: 0, request_writers: 2, reply_available: 0, reply_readers: 2 });
        self.now += 1;
        self.seq += 1;
        let mut frame = Frame::request(op::DERIVE).u8(number).u8(how);
        if how == derive::LIST {
            frame = frame.mounts(mounts);
        }
        if let Some((helper, export, prefix)) = grant {
            frame = frame.u8(route::GRANT_ATTACH).u8(helper).u64(export).u16(prefix.len() as u16).bytes(prefix);
        }
        let reply = self.server.serve(owner, self.seq, body(&frame.finish()), &spare, self.now).expect("DERIVE is answered at once");
        parts(&reply).0
    }

    /// Serves one request; `Some` is the reply sent at once.
    fn serve(&mut self, channel: usize, frame: Vec<u8>) -> Option<Vec<u8>> {
        assert!(!self.server.parked(channel), "the loop takes nothing from a parked channel");
        self.now += 1;
        self.seq += 1;
        let reply = self.server.serve(channel, self.seq, body(&frame), &quiet, self.now);
        if let Some(reply) = &reply {
            self.sent.entry(channel).or_default().push(reply.clone());
        }
        reply
    }

    /// The rest of a loop pass: deadlines, one commit step, released replies.
    fn pass(&mut self) {
        self.now += 1;
        self.server.expire_routes(self.now);
        self.server.commit_step(self.now).unwrap();
        for released in self.server.take_released() {
            self.sent.entry(released.channel).or_default().push(released.frame);
        }
    }

    /// Serves `frame` and runs passes until its reply is sent. Returns the
    /// reply and how many passes it waited.
    fn call_counted(&mut self, channel: usize, frame: Vec<u8>) -> ((i64, Vec<u8>), usize) {
        if let Some(reply) = self.serve(channel, frame) {
            return (parts(&reply), 0);
        }
        let before = self.sent.get(&channel).map_or(0, Vec::len);
        for passes in 1..=64 {
            self.pass();
            if let Some(reply) = self.sent.get(&channel).and_then(|sent| sent.get(before)) {
                return (parts(reply), passes);
            }
        }
        panic!("channel {channel} was not answered within 64 passes");
    }

    fn call(&mut self, channel: usize, frame: Vec<u8>) -> (i64, Vec<u8>) {
        self.call_counted(channel, frame).0
    }

    /// The forwarded request waiting for `helper`: its number and body.
    fn forwarded(&mut self, helper: usize) -> Option<(u64, Vec<u8>)> {
        let frame = self.server.helper_outbound(helper)?;
        assert!(proto::verify(&frame), "a forwarded request is one whole frame");
        let (_, id) = proto::parse_header(&frame).unwrap();
        Some((id, body(&frame).to_vec()))
    }

    /// The helper answers request `id`.
    fn answer(&mut self, helper: usize, id: u64, reply: Frame) {
        self.now += 1;
        let frame = reply.finish();
        assert!(self.server.serve(helper, id, body(&frame), &quiet, self.now).is_none(), "a helper is sent no reply");
    }

    /// The reply released to `channel` by the next pass, if any.
    fn released(&mut self, channel: usize) -> Option<(i64, Vec<u8>)> {
        let before = self.sent.get(&channel).map_or(0, Vec::len);
        self.pass();
        self.sent.get(&channel).and_then(|sent| sent.get(before)).map(|frame| parts(frame))
    }

    /// A routed request the fake helper answers at once.
    fn routed(&mut self, channel: usize, frame: Vec<u8>, reply: Frame) -> ((i64, Vec<u8>), Vec<u8>) {
        assert!(self.serve(channel, frame).is_none(), "a routed request is forwarded, not answered");
        let (id, request) = self.forwarded(HELPER).expect("one forwarded request");
        self.answer(HELPER, id, reply);
        (self.released(channel).expect("the asker is answered"), request)
    }

    /// Opens a routed file whose helper identifier is `id`.
    fn open_routed(&mut self, channel: usize, path: &[u8], id: &[u8]) -> u64 {
        let reply = helper_attr(Frame::reply(0), FILE).u8(id.len() as u8).bytes(id);
        let ((handle, _), _) = self.routed(channel, open(1, path), reply);
        assert!(handle > 0, "open refused: {handle}");
        handle as u64
    }
}

fn become_helper() -> Vec<u8> {
    Frame::request(op::HELPER).u32(route::PROTOCOL).finish()
}
fn attach(helper: u8, path: &[u8]) -> Vec<u8> {
    Frame::request(op::ATTACH).u8(helper).u64(EXPORT).bytes(path).finish()
}
fn detach(path: &[u8]) -> Vec<u8> {
    Frame::request(op::DETACH).bytes(path).finish()
}
fn open(flags: u32, path: &[u8]) -> Vec<u8> {
    Frame::request(op::OPEN).u32(flags).bytes(path).finish()
}
fn stat(path: &[u8]) -> Vec<u8> {
    Frame::request(op::STAT).bytes(path).finish()
}
fn read(handle: u64, offset: u64, length: u32) -> Vec<u8> {
    Frame::request(op::READ_AT).u64(handle).u64(offset).u32(length).finish()
}
fn handle_op(code: u8, handle: u64) -> Vec<u8> {
    Frame::request(code).u64(handle).finish()
}

/// What BOB does while ALICE waits: make a file, write it, close it (a
/// reply that waits for a commit cycle), read it back, list his directory.
fn local_work(rig: &mut Rig) -> Vec<((i64, Vec<u8>), usize)> {
    let mut log = Vec::new();
    let (opened, passes) = rig.call_counted(BOB, open(1 | 2 | 8, b"/home/bob/file"));
    let handle = opened.0 as u64;
    log.push((opened, passes));
    log.push(rig.call_counted(BOB, Frame::request(op::WRITE_AT).u64(handle).u64(0).bytes(b"bob's bytes").finish()));
    log.push(rig.call_counted(BOB, handle_op(op::CLOSE, handle)));
    let (opened, passes) = rig.call_counted(BOB, open(1, b"/home/bob/file"));
    let handle = opened.0 as u64;
    log.push((opened, passes));
    log.push(rig.call_counted(BOB, read(handle, 0, 64)));
    log.push(rig.call_counted(BOB, handle_op(op::CLOSE, handle)));
    log.push(rig.call_counted(BOB, Frame::request(op::READ_DIR).bytes(b"/home/bob").finish()));
    log.push(rig.call_counted(BOB, Frame::request(op::COMMIT).finish()));
    log
}

#[test]
fn helper_numbers_name_only_the_own_sessions_spares() {
    let mut rig = Rig::new();
    assert_eq!(rig.derive(ALICE, 1, derive::SAME, &[]), 0);
    let alice = rig.call(CHILD, become_helper()).0;
    let bob = rig.helper_numbers[BOB_HELPER];
    assert_eq!((alice, bob), (1, 1), "each helper is on its session's first spare");
    assert!(rig.call(ALICE, attach(u8::try_from(alice).unwrap(), NET)).0 > 0);
    assert!(rig.call(BOB, attach(bob, b"/home/bob")).0 > 0);
    assert!(rig.serve(ALICE, stat(b"/home/alice/net/a")).is_none());
    assert!(rig.serve(BOB, stat(b"/home/bob/b")).is_none());
    assert_eq!(
        rig.forwarded(CHILD).unwrap().1,
        body(&Frame::request(route::op::LOOKUP).u64(EXPORT).bytes(b"/a").finish()),
    );
    assert_eq!(
        rig.forwarded(BOB_HELPER).unwrap().1,
        body(&Frame::request(route::op::LOOKUP).u64(EXPORT).bytes(b"/b").finish()),
    );
}

#[test]
fn forwarded_request_numbers_and_queues_are_isolated_between_sessions() {
    let mut rig = Rig::new();
    assert!(rig.call(ALICE, attach(rig.helper_numbers[HELPER], NET)).0 > 0);
    assert!(rig.call(BOB, attach(rig.helper_numbers[BOB_HELPER], b"/home/bob")).0 > 0);

    assert!(rig.serve(ALICE, stat(b"/home/alice/net/expired")).is_none());
    // Leave Alice's first frame queued. Bob's first request stays pending
    // across Alice's timeout, with the same request number.
    rig.now += DEADLINE_TICKS - 10;
    assert!(rig.serve(BOB, stat(b"/home/bob/first")).is_none());
    let (bob_first, _) = rig.forwarded(BOB_HELPER).unwrap();
    assert_eq!(bob_first, 1, "Alice's request did not advance Bob's sequence");
    rig.now += 10;
    assert_eq!(rig.released(ALICE).unwrap().0, status::TIMED_OUT);

    // Exercise both ways a stale frame can be discarded: taking outbound
    // work directly and pruning the queue on a new forward.
    assert!(rig.forwarded(HELPER).is_none(), "Bob's pending ID did not keep Alice's expired frame");
    assert!(rig.serve(ALICE, stat(b"/home/alice/net/second")).is_none());
    let second_started = rig.now;
    rig.answer(BOB_HELPER, 2, Frame::reply(status::IO));
    assert_eq!(rig.released(BOB), None);
    assert!(rig.server.parked(ALICE));
    rig.answer(BOB_HELPER, bob_first, Frame::reply(status::NOT_FOUND));
    assert_eq!(rig.released(BOB).unwrap().0, status::NOT_FOUND);

    rig.now = second_started + DEADLINE_TICKS - 10;
    assert!(rig.serve(BOB, stat(b"/home/bob/second")).is_none());
    rig.now = second_started + DEADLINE_TICKS;
    assert_eq!(rig.released(ALICE).unwrap().0, status::TIMED_OUT);
    assert!(rig.serve(ALICE, stat(b"/home/alice/net/third")).is_none());
    assert_eq!(rig.server.helper_queued(HELPER), 1, "forward pruned Alice's expired ID even while Bob still waits for it");
    let (alice_third, request) = rig.forwarded(HELPER).unwrap();
    assert_eq!(alice_third, 3, "Bob's requests did not advance Alice's sequence");
    assert_eq!(request, body(&Frame::request(route::op::LOOKUP).u64(EXPORT).bytes(b"/third").finish()));
    let (bob_second, _) = rig.forwarded(BOB_HELPER).unwrap();
    assert_eq!(bob_second, 2);
    rig.answer(HELPER, alice_third, Frame::reply(status::DENIED));
    assert_eq!(rig.released(ALICE).unwrap().0, status::DENIED);
    rig.answer(BOB_HELPER, bob_second, Frame::reply(status::NOT_FOUND));
    assert_eq!(rig.released(BOB).unwrap().0, status::NOT_FOUND);
}

#[test]
fn mount_numbers_and_detach_are_isolated_between_sessions() {
    let mut rig = Rig::new();
    let alice = rig.helper_numbers[HELPER];
    let bob = rig.helper_numbers[BOB_HELPER];
    assert_eq!(rig.call(ALICE, attach(alice, NET)).0, 1);
    assert_eq!(rig.call(BOB, attach(bob, b"/home/bob")).0, 1, "Alice's mount did not advance Bob's counter");

    let handle = rig.open_routed(ALICE, b"/home/alice/net/a", b"x");
    assert!(rig.serve(BOB, open(1, b"/home/bob/b")).is_none());
    let (id, _) = rig.forwarded(BOB_HELPER).unwrap();
    rig.answer(BOB_HELPER, id, helper_attr(Frame::reply(0), FILE).u8(1).bytes(b"y"));
    let (bob_handle, _) = rig.released(BOB).unwrap();
    assert!(bob_handle > 0);
    assert!(rig.serve(BOB, stat(b"/home/bob/b")).is_none());
    assert_eq!(rig.call(ALICE, detach(NET)).0, 1, "only Alice's handle closed");
    assert_eq!(rig.call(ALICE, handle_op(op::FSTAT, handle)).0, status::BAD_HANDLE);
    assert_eq!(rig.released(BOB), None, "Bob's request with the same mount number still waits");
    let (id, _) = rig.forwarded(BOB_HELPER).unwrap();
    rig.answer(BOB_HELPER, id, helper_attr(Frame::reply(0), FILE).u8(1).bytes(b"y"));
    let (code, attr) = rig.released(BOB).unwrap();
    assert_eq!(code, 0);
    let mut reader = Reader(&attr);
    assert_eq!((reader.u32(), reader.u32(), reader.u64()), (Some(1), Some(1), Some(5)));
    assert_eq!(reader.u64(), Some(FS_ID_ROUTED | 1));
    assert_eq!(rig.call(BOB, handle_op(op::CLOSE, bob_handle as u64)).0, 0);
    assert!(rig.serve(BOB, stat(b"/home/bob/b")).is_none(), "Bob's route still forwards");
    let (id, _) = rig.forwarded(BOB_HELPER).unwrap();
    rig.answer(BOB_HELPER, id, Frame::reply(status::NOT_FOUND));
    assert_eq!(rig.released(BOB).unwrap().0, status::NOT_FOUND);
    assert_eq!(rig.call(ALICE, attach(alice, NET)).0, 2, "Bob's mount did not advance Alice's counter");
}

/// The falsifier (absd-coord#124 owner decision): a helper that never
/// answers must not cost any other channel anything. BOB's local work is
/// answered in exactly as many passes, with exactly the same replies, as
/// when nothing routed is outstanding.
#[test]
fn a_helper_that_never_answers_stalls_only_its_asker() {
    let mut baseline = Rig::new();
    let expected = local_work(&mut baseline);
    assert!(expected.iter().all(|((code, _), _)| *code >= 0), "the local work succeeds: {expected:?}");
    assert!(expected.iter().any(|(_, passes)| *passes > 0), "some of it waits for a commit cycle");

    let (mut rig, _) = Rig::attached();
    let answered = rig.sent.get(&ALICE).map_or(0, Vec::len);
    assert!(rig.serve(ALICE, stat(b"/home/alice/net/remote")).is_none());
    assert!(rig.server.parked(ALICE));
    assert!(rig.forwarded(HELPER).is_some(), "the request went to the helper");
    let started = rig.now;

    // The helper is a black hole from here on.
    assert_eq!(local_work(&mut rig), expected);
    assert!(rig.server.parked(ALICE), "ALICE still waits");
    assert_eq!(rig.sent.get(&ALICE).map_or(0, Vec::len), answered, "nothing was sent to ALICE");
    // The control channel is not held up either: another session is bound.
    let bind = Frame::request(op::BIND).u8(20).u8(0).mounts(&[Mount::new(b"/home/bob", false)]).finish();
    assert_eq!(rig.call(CONTROL, bind).0, 0);
    assert!(rig.now < started + DEADLINE_TICKS, "all of it inside ALICE's deadline");

    // ALICE is answered at her deadline, not before and not never.
    rig.now = started + DEADLINE_TICKS - 2;
    assert_eq!(rig.released(ALICE), None);
    rig.now = started + DEADLINE_TICKS + 1;
    assert_eq!(rig.released(ALICE), Some((status::TIMED_OUT, Vec::new())));
    assert!(!rig.server.parked(ALICE));
    assert_eq!(rig.server.route_stats().timed_out, 1);
    // And can go on with local work at once.
    assert_eq!(rig.call(ALICE, stat(b"/home/alice/plain")).0, 0);
}

#[test]
fn a_reply_after_the_deadline_answers_nothing() {
    let (mut rig, _) = Rig::attached();
    assert!(rig.serve(ALICE, open(1, b"/home/alice/net/late")).is_none());
    let (id, _) = rig.forwarded(HELPER).unwrap();
    rig.now += DEADLINE_TICKS;
    assert_eq!(rig.released(ALICE).unwrap().0, status::TIMED_OUT);

    // ALICE asks for something else; the old reply must not answer it.
    assert!(rig.serve(ALICE, stat(b"/home/alice/net/second")).is_none());
    let (second, _) = rig.forwarded(HELPER).unwrap();
    rig.answer(HELPER, id, helper_attr(Frame::reply(0), FILE).u8(1).bytes(b"x"));
    assert_eq!(rig.released(ALICE), None);
    assert!(rig.server.parked(ALICE), "still waiting for the second answer");
    assert_eq!(rig.server.route_stats().stale, 1);
    // The late OPEN made no handle.
    rig.answer(HELPER, second, Frame::reply(status::NOT_FOUND));
    assert_eq!(rig.released(ALICE).unwrap().0, status::NOT_FOUND);
    assert_eq!(rig.call(ALICE, handle_op(op::FSTAT, 1)).0, status::BAD_HANDLE);
}

#[test]
fn routed_requests_reach_the_helper_as_export_paths_and_come_back_checked() {
    let (mut rig, mount) = Rig::attached();
    // STAT: the helper sees the export and the path below it, nothing of
    // ALICE's namespace.
    let lookup = |attr| helper_attr(Frame::reply(0), attr).u8(3).bytes(b"id1");
    let ((code, attr), request) = rig.routed(ALICE, stat(b"/home/alice/net/dir/../a.txt"), lookup(FILE));
    assert_eq!(request, body(&Frame::request(route::op::LOOKUP).u64(EXPORT).bytes(b"/a.txt").finish()));
    assert_eq!(code, 0);
    let mut reader = Reader(&attr);
    assert_eq!((reader.u32(), reader.u32(), reader.u64()), (Some(1), Some(1), Some(5)), "a file, read-only whatever the helper said");
    assert_eq!(reader.u64(), Some(FS_ID_ROUTED | mount), "not the local filesystem's identity");

    // The mount point itself is the export's root.
    let (_, request) = rig.routed(ALICE, stat(NET), lookup(DIR));
    assert_eq!(request, body(&Frame::request(route::op::LOOKUP).u64(EXPORT).bytes(b"/").finish()));

    // OPEN, READ_AT, FSTAT by the helper's identifier; CLOSE never leaves.
    let handle = rig.open_routed(ALICE, b"/home/alice/net/a.txt", b"id1");
    let ((count, data), request) = rig.routed(ALICE, read(handle, 2, 4096), Frame::reply(3).bytes(b"llo"));
    assert_eq!(request, body(&Frame::request(route::op::READ).u64(EXPORT).u64(2).u32(4096).u8(3).bytes(b"id1").finish()));
    assert_eq!((count, data.as_slice()), (3, &b"llo"[..]));
    let ((code, _), request) = rig.routed(ALICE, handle_op(op::FSTAT, handle), helper_attr(Frame::reply(0), FILE));
    assert_eq!(request, body(&Frame::request(route::op::GETATTR).u64(EXPORT).u8(3).bytes(b"id1").finish()));
    assert_eq!(code, 0);
    assert_eq!(rig.call(ALICE, handle_op(op::CLOSE, handle)).0, 0);
    assert!(rig.forwarded(HELPER).is_none(), "the helper keeps no state to close");
    assert_eq!(rig.call(ALICE, read(handle, 0, 1)).0, status::BAD_HANDLE);

    // READ_DIR: names in order, attributes rewritten.
    let listing = helper_attr(helper_attr(Frame::reply(2).u16(1).bytes(b"z"), FILE).u16(1).bytes(b"a"), DIR);
    let ((count, entries), _) = rig.routed(ALICE, Frame::request(op::READ_DIR).bytes(NET).finish(), listing);
    assert_eq!(count, 2);
    let mut reader = Reader(&entries);
    assert_eq!((reader.u16(), reader.take(1)), (Some(1), Some(&b"a"[..])));

    // CANONICAL answers the caller's own path.
    let ((_, path), _) = rig.routed(ALICE, Frame::request(op::CANONICAL).bytes(b"/home/alice/net/./a.txt").finish(), lookup(FILE));
    assert_eq!(path, b"/home/alice/net/a.txt");

    // Around the mount, ALICE's own files are served locally as before.
    assert_eq!(rig.call(ALICE, stat(b"/home/alice/plain")).0, 0);
    assert!(rig.forwarded(HELPER).is_none());
    assert_eq!(rig.server.routed_pending(), 0);
}

#[test]
fn nothing_under_a_routed_mount_can_be_written() {
    let (mut rig, _) = Rig::attached();
    let handle = rig.open_routed(ALICE, b"/home/alice/net/a.txt", b"id1");
    let rename = |from: &[u8], to: &[u8]| Frame::request(op::RENAME).u8(0).u16(from.len() as u16).bytes(from).bytes(to).finish();
    let refused = [
        (open(1 | 2, b"/home/alice/net/a.txt"), status::READ_ONLY),
        (open(1 | 8, b"/home/alice/net/new"), status::READ_ONLY),
        (open(1 | 32, b"/home/alice/net/a.txt"), status::READ_ONLY),
        (Frame::request(op::MKDIR).bytes(b"/home/alice/net/d").finish(), status::READ_ONLY),
        (Frame::request(op::RMDIR).bytes(b"/home/alice/net/sub").finish(), status::READ_ONLY),
        (Frame::request(op::UNLINK).bytes(b"/home/alice/net/underneath").finish(), status::READ_ONLY),
        (Frame::request(op::SET_READONLY_PATH).u8(0).bytes(b"/home/alice/net/a.txt").finish(), status::READ_ONLY),
        (rename(b"/home/alice/net/a.txt", b"/home/alice/stolen"), status::READ_ONLY),
        (rename(b"/home/alice/plain", b"/home/alice/net/planted"), status::READ_ONLY),
        // The mount point and the way down to it stay where they are.
        (rename(NET, b"/home/alice/moved"), status::READ_ONLY),
        (Frame::request(op::RMDIR).bytes(NET).finish(), status::READ_ONLY),
        (Frame::request(op::WRITE_AT).u64(handle).u64(0).bytes(b"x").finish(), status::DENIED),
        (Frame::request(op::SET_LEN).u64(handle).u64(0).finish(), status::DENIED),
        (Frame::request(op::SET_READONLY).u64(handle).u8(0).finish(), status::READ_ONLY),
        (Frame::request(op::LOCK).u64(handle).u32(2).finish(), status::UNSUPPORTED),
    ];
    for (request, expected) in refused {
        assert_eq!(rig.call(ALICE, request.clone()).0, expected, "request {:?}", body(&request));
        assert!(rig.forwarded(HELPER).is_none(), "a refused request is never forwarded");
    }
    // The local directory under the mount point was not touched through it.
    assert_eq!(rig.call(ALICE, detach(NET)).0, 1);
    assert_eq!(rig.call(ALICE, stat(b"/home/alice/net/underneath")).0, 0);
    assert_eq!(rig.call(ALICE, stat(b"/home/alice/net/sub")).0, 0);
}

#[test]
fn a_view_attaches_only_to_itself_only_its_own_sessions_helper_and_only_where_it_reaches() {
    let mut rig = Rig::new();
    // CONTROL has no view to route; a helper is served nothing.
    assert_eq!(rig.call(CONTROL, attach(HELPER_SPARE, NET)).0, status::DENIED);
    assert!(rig.serve(HELPER, attach(HELPER_SPARE, NET)).is_none(), "a helper is served nothing");
    assert_eq!(rig.call(ALICE, detach(NET)).0, status::NOT_FOUND, "and attached nothing");
    let refused: [(Vec<u8>, i64); 9] = [
        (attach(0, NET), status::INVALID),                     // no spare zero
        (attach(1, NET), status::INVALID),                   // a spare, not a helper
        (attach(BOB_HELPER as u8, NET), status::INVALID),              // foreign physical channel number
        (attach(HELPER_SPARE, b"/"), status::INVALID),
        (attach(HELPER_SPARE, b"/ssh"), status::INVALID),
        (attach(HELPER_SPARE, b"/home/bob"), status::NOT_FOUND),       // outside ALICE's mounts
        (attach(HELPER_SPARE, b"/home/alice/absent"), status::NOT_FOUND),
        (attach(HELPER_SPARE, b"/home/alice/plain"), -20),             // not a directory
        (attach(HELPER_SPARE, b"/home"), status::NOT_FOUND),           // above her mount
    ];
    for (request, expected) in refused {
        assert_eq!(rig.call(ALICE, request.clone()).0, expected, "request {:?}", body(&request));
    }
    // BOB cannot route ALICE's helper into his view either.
    assert_eq!(rig.call(BOB, attach(HELPER as u8, b"/home/bob")).0, status::INVALID);
    assert!(rig.call(ALICE, attach(HELPER_SPARE, NET)).0 > 0);
    // Routed mounts in one view never nest or repeat.
    assert_eq!(rig.call(ALICE, attach(OTHER_HELPER_SPARE, NET)).0, status::BUSY);
    assert_eq!(rig.call(ALICE, attach(OTHER_HELPER_SPARE, b"/home/alice/net/sub")).0, status::BUSY);
    assert_eq!(rig.call(ALICE, attach(OTHER_HELPER_SPARE, b"/home/alice")).0, status::BUSY);
    // BOB's view is untouched by ALICE's mount, and so is an unbound spare.
    assert_eq!(rig.call(BOB, detach(NET)).0, status::NOT_FOUND);
    assert_eq!(rig.call(BOB, stat(b"/home/bob")).0, 0);
    assert_eq!(rig.call(CHILD, attach(HELPER_SPARE, NET)).0, status::DENIED, "an unbound spare has no view");
    // A bound spare given the right routes its own view, and only its own.
    assert_eq!(rig.derive_granted(ALICE, 1, derive::SAME, &[], Some((OTHER_HELPER_SPARE, EXPORT, b"/"))), 0);
    assert!(rig.call(CHILD, attach(OTHER_HELPER_SPARE, b"/home/alice/other")).0 > 0);
    assert_eq!(rig.call(ALICE, stat(b"/home/alice/other/x")).0, status::NOT_FOUND, "ALICE's view is not CHILD's");
    assert!(rig.forwarded(OTHER_HELPER).is_none());
}

#[test]
fn only_a_bound_spare_becomes_a_helper_and_then_it_is_served_nothing() {
    let mut rig = Rig::new();
    assert_eq!(rig.call(ALICE, become_helper()).0, status::DENIED, "a session keeps its view");
    assert_eq!(rig.call(CONTROL, become_helper()).0, status::DENIED);
    assert_eq!(rig.call(CHILD, become_helper()).0, status::DENIED, "an unbound spare has nothing to give up");
    assert_eq!(rig.derive(ALICE, 1, derive::SAME, &[]), 0);
    assert_eq!(rig.call(CHILD, Frame::request(op::HELPER).u32(route::PROTOCOL + 1).finish()).0, status::UNSUPPORTED);
    assert_eq!(rig.call(CHILD, Frame::request(op::HELPER).finish()).0, status::INVALID);
    // What the spare had open goes with its view.
    let opened = rig.call(CHILD, open(1, b"/home/alice/plain")).0;
    assert!(opened > 0);
    assert_eq!(rig.call(CHILD, become_helper()).0, 1);
    assert!(rig.server.is_helper(CHILD));
    assert!(rig.serve(CHILD, stat(b"/home/alice/plain")).is_none(), "a frame from a helper is an answer, never a request");
    assert!(rig.serve(CHILD, read(opened as u64, 0, 4)).is_none());
    assert_eq!(rig.server.route_stats().stale, 2);
    // Its session takes it back by deriving it again: a spare once more.
    assert_eq!(rig.derive(ALICE, 1, derive::SAME, &[]), 0);
    assert!(!rig.server.is_helper(CHILD));
    assert_eq!(rig.call(CHILD, read(opened as u64, 0, 4)).0, status::BAD_HANDLE);
    assert_eq!(rig.call(CHILD, stat(b"/home/alice/plain")).0, 0);
}

#[test]
fn a_spare_taken_back_ends_its_helper_and_a_new_helper_there_answers_nothing_old() {
    let (mut rig, _) = Rig::attached();
    let handle = rig.open_routed(ALICE, b"/home/alice/net/a.txt", b"id1");
    assert!(rig.serve(ALICE, read(handle, 0, 8)).is_none());
    let (id, _) = rig.forwarded(HELPER).unwrap();

    // ALICE derives the helper's spare for another child: the helper is over.
    assert_eq!(rig.derive(ALICE, HELPER_SPARE, derive::SAME, &[]), 0);
    assert_eq!(rig.released(ALICE).unwrap().0, status::IO, "its asker is told at once");
    assert_eq!(rig.server.routed_pending(), 0);
    // That child becomes a helper too: the old mount is not its to serve.
    assert_eq!(rig.call(HELPER, become_helper()).0, i64::from(HELPER_SPARE));
    assert_eq!(rig.call(ALICE, stat(b"/home/alice/net/a.txt")).0, status::IO);
    assert_eq!(rig.call(ALICE, read(handle, 0, 8)).0, status::IO);
    assert!(rig.forwarded(HELPER).is_none(), "nothing for the old mount reaches the new helper");
    rig.answer(HELPER, id, Frame::reply(1).bytes(b"x"));
    assert_eq!(rig.released(ALICE), None);
    // Detached and attached again, the new helper serves it.
    assert_eq!(rig.call(ALICE, detach(NET)).0, 1);
    assert!(rig.call(ALICE, attach(HELPER_SPARE, NET)).0 > 0);
    assert!(rig.serve(ALICE, stat(b"/home/alice/net/a.txt")).is_none());
    let (new_id, _) = rig.forwarded(HELPER).unwrap();
    assert!(new_id > id, "a helper replacement keeps the session's sequence");
    rig.answer(HELPER, id, Frame::reply(status::NOT_FOUND));
    assert_eq!(rig.released(ALICE), None);
    rig.answer(HELPER, new_id, helper_attr(Frame::reply(0), FILE).u8(1).bytes(b"y"));
    assert_eq!(rig.released(ALICE).unwrap().0, 0);
    // Underiving it ends it the same way, for a child waiting on it too.
    assert_eq!(rig.derive(ALICE, 1, derive::SAME, &[]), 0);
    assert!(rig.serve(CHILD, stat(b"/home/alice/net/b")).is_none());
    assert_eq!(rig.call(ALICE, Frame::request(op::UNDERIVE).u8(HELPER_SPARE).finish()).0, 0);
    assert_eq!(rig.released(CHILD).unwrap().0, status::IO);
    assert!(!rig.server.active(HELPER));
}

#[test]
fn a_reply_answers_only_the_request_its_own_helper_was_sent() {
    let mut rig = Rig::new();
    assert!(rig.call(ALICE, attach(HELPER_SPARE, NET)).0 > 0);
    assert!(rig.call(BOB, attach(BOB_HELPER_SPARE, b"/home/bob")).0 > 0);
    assert!(rig.serve(ALICE, stat(b"/home/alice/net/a")).is_none());
    assert!(rig.serve(BOB, stat(b"/home/bob/b")).is_none());
    let bob_seq = rig.seq;
    let (alices, _) = rig.forwarded(HELPER).unwrap();
    let (bobs, _) = rig.forwarded(BOB_HELPER).unwrap();
    assert!(rig.forwarded(BOB_HELPER).is_none(), "each helper is sent only its own mount's requests");

    // Both helpers have the same number. Bob's answer settles only Bob.
    assert_eq!(alices, bobs);
    // A number nobody was given: nothing happens.
    rig.answer(HELPER, 9999, Frame::reply(0));
    assert_eq!(rig.released(ALICE), None);
    assert_eq!(rig.server.route_stats().stale, 1);

    rig.answer(BOB_HELPER, bobs, Frame::reply(status::NOT_FOUND));
    assert_eq!(rig.released(BOB).unwrap().0, status::NOT_FOUND);
    let reply = rig.sent[&BOB].last().unwrap();
    assert!(proto::verify(reply));
    assert_eq!(proto::parse_header(reply).unwrap().1, bob_seq);
    assert!(rig.server.parked(ALICE));
    rig.answer(HELPER, alices, helper_attr(Frame::reply(0), FILE).u8(1).bytes(b"x"));
    assert_eq!(rig.released(ALICE).unwrap().0, 0);
    // Answering twice answers once.
    rig.answer(HELPER, alices, Frame::reply(status::NOT_FOUND));
    assert_eq!(rig.released(ALICE), None);
}

#[test]
fn a_dead_helper_fails_its_askers_at_once_and_everything_after() {
    let (mut rig, _) = Rig::attached();
    let handle = rig.open_routed(ALICE, b"/home/alice/net/a.txt", b"id1");
    assert!(rig.serve(ALICE, read(handle, 0, 16)).is_none());
    let (id, _) = rig.forwarded(HELPER).unwrap();
    assert!(rig.server.active(HELPER));

    rig.server.helper_dead(HELPER);
    assert_eq!(rig.released(ALICE).unwrap().0, status::IO);
    assert!(!rig.server.active(HELPER), "the loop stops reading it");
    assert_eq!(rig.call(ALICE, stat(b"/home/alice/net/a.txt")).0, status::IO);
    assert_eq!(rig.call(ALICE, read(handle, 0, 16)).0, status::IO);
    assert!(rig.forwarded(HELPER).is_none(), "nothing is queued for a dead helper");
    assert_eq!(rig.call(ALICE, attach(HELPER_SPARE, b"/home/alice/other")).0, status::IO);
    // What it had half-sent can answer nothing.
    rig.answer(HELPER, id, Frame::reply(4).bytes(b"late"));
    assert_eq!(rig.released(ALICE), None);
    // The mount is still ALICE's to have removed; local work was never affected.
    assert_eq!(rig.call(ALICE, detach(NET)).0, 1);
    assert_eq!(rig.call(ALICE, stat(b"/home/alice/net/underneath")).0, 0);
}

#[test]
fn detaching_ends_the_mount_everywhere_it_was_passed_down() {
    let (mut rig, _) = Rig::attached();
    let spare = |_: usize| Some(PipeState { request_available: 0, request_writers: 2, reply_available: 0, reply_readers: 2 });
    rig.now += 1;
    let derive_same = Frame::request(op::DERIVE).u8(1).u8(derive::SAME).finish();
    let reply = rig.server.serve(ALICE, 1, body(&derive_same), &spare, rig.now).unwrap();
    assert_eq!(parts(&reply).0, 0);

    let handle = rig.open_routed(ALICE, b"/home/alice/net/a.txt", b"id1");
    let childs = rig.open_routed(CHILD, b"/home/alice/net/a.txt", b"id1");
    assert!(rig.serve(CHILD, read(childs, 0, 8)).is_none());
    let (id, _) = rig.forwarded(HELPER).unwrap();

    assert_eq!(rig.call(ALICE, detach(NET)).0, 2, "both opens are closed");
    assert_eq!(rig.released(CHILD).unwrap().0, status::IO, "the waiting child is told");
    assert_eq!(rig.call(ALICE, read(handle, 0, 8)).0, status::BAD_HANDLE);
    assert_eq!(rig.call(CHILD, read(childs, 0, 8)).0, status::BAD_HANDLE);
    // The directory underneath is what both see again, served locally.
    assert_eq!(rig.call(ALICE, stat(b"/home/alice/net/underneath")).0, 0);
    assert_eq!(rig.call(CHILD, stat(b"/home/alice/net/underneath")).0, 0);
    assert!(rig.forwarded(HELPER).is_none());
    rig.answer(HELPER, id, Frame::reply(1).bytes(b"x"));
    assert_eq!(rig.released(CHILD), None);
    assert_eq!(rig.call(ALICE, detach(NET)).0, status::NOT_FOUND);
}

#[test]
fn a_child_gets_a_routed_mount_only_by_derivation_and_never_wider() {
    let (mut rig, _) = Rig::attached();
    let spare = |_: usize| Some(PipeState { request_available: 0, request_writers: 2, reply_available: 0, reply_readers: 2 });
    let derive_list = |rig: &mut Rig, mounts: &[Mount]| {
        rig.now += 1;
        let frame = Frame::request(op::DERIVE).u8(1).u8(derive::LIST).mounts(mounts).finish();
        parts(&rig.server.serve(ALICE, 1, body(&frame), &spare, rig.now).unwrap()).0
    };
    let lookup = || helper_attr(Frame::reply(0), FILE).u8(1).bytes(b"x");

    // A child given nothing at the mount point has no route to the helper.
    assert_eq!(derive_list(&mut rig, &[Mount::new(b"/home/alice/plain", false)]), 0);
    assert_eq!(rig.call(CHILD, stat(b"/home/alice/net/a")).0, status::NOT_FOUND);
    assert!(rig.forwarded(HELPER).is_none());

    // A child given a subdirectory of the mount reaches only that subtree
    // of the export, however it spells the path.
    assert_eq!(derive_list(&mut rig, &[Mount::new(b"/home/alice/net/sub", false)]), 0);
    let (_, request) = rig.routed(CHILD, stat(b"/home/alice/net/sub/deep/f"), lookup());
    assert_eq!(request, body(&Frame::request(route::op::LOOKUP).u64(EXPORT).bytes(b"/sub/deep/f").finish()));
    assert_eq!(rig.call(CHILD, stat(b"/home/alice/net/sub/../a")).0, status::NOT_FOUND);
    assert_eq!(rig.call(CHILD, stat(b"/home/alice/net/a")).0, status::NOT_FOUND);
    assert!(rig.forwarded(HELPER).is_none(), "nothing outside the subtree is ever forwarded");

    // A child that ends while it waits leaves the helper owed nothing.
    let waiting = rig.open_routed(CHILD, b"/home/alice/net/sub/g", b"id8");
    assert!(rig.serve(CHILD, read(waiting, 0, 8)).is_none());
    assert_eq!(rig.server.routed_pending(), 1);
    assert_eq!(rig.call(ALICE, Frame::request(op::UNDERIVE).u8(1).finish()).0, 0);
    assert_eq!(rig.server.routed_pending(), 0);
    assert!(rig.forwarded(HELPER).is_none(), "a request nobody waits for is not sent");
    assert_eq!(derive_list(&mut rig, &[Mount::new(b"/home/alice/net/sub", false)]), 0);

    // The next child on the same spare starts from nothing.
    let handle = rig.open_routed(CHILD, b"/home/alice/net/sub/f", b"id9");
    assert_eq!(derive_list(&mut rig, &[Mount::new(b"/home/alice/plain", false)]), 0);
    assert_eq!(rig.call(CHILD, read(handle, 0, 8)).0, status::BAD_HANDLE);

    // A mount attached after a child was made is not the child's.
    assert_eq!(rig.call(ALICE, detach(NET)).0, 0);
    assert_eq!(derive_list(&mut rig, &[Mount::new(b"/home/alice", false)]), 0);
    assert!(rig.call(ALICE, attach(HELPER_SPARE, NET)).0 > 0);
    assert_eq!(rig.call(CHILD, stat(b"/home/alice/net/underneath")).0, 0, "the child still sees the local directory");
    assert!(rig.forwarded(HELPER).is_none());
}

#[test]
fn a_session_that_ends_takes_its_mount_and_its_waiting_request_with_it() {
    let (mut rig, _) = Rig::attached();
    let handle = rig.open_routed(ALICE, b"/home/alice/net/a.txt", b"id1");
    assert!(rig.serve(ALICE, read(handle, 0, 8)).is_none());
    let (id, _) = rig.forwarded(HELPER).unwrap();
    assert_eq!(rig.server.routed_pending(), 1);

    assert!(rig.call(CONTROL, Frame::request(op::RELEASE).u8(ALICE as u8).finish()).0 >= 0);
    assert_eq!(rig.server.routed_pending(), 0, "nobody is left to answer");
    assert!(!rig.server.parked(ALICE));

    // The slot's next session has no mount, no handle, and is not answered
    // by the old session's reply.
    rig.server.settle(ALICE, quiet(ALICE));
    let bind = Frame::request(op::BIND).u8(ALICE as u8).u8(0).mounts(&[Mount::new(b"/home/alice", true)]).finish();
    assert_eq!(rig.call(CONTROL, bind).0, 0);
    assert_eq!(rig.call(ALICE, read(handle, 0, 8)).0, status::BAD_HANDLE);
    assert_eq!(rig.call(ALICE, stat(b"/home/alice/net/underneath")).0, 0);
    // The session's helper ended with it: its late frame is no answer.
    assert!(!rig.server.is_helper(HELPER));
    let late = rig.server.serve(HELPER, id, body(&Frame::reply(1).bytes(b"x").finish()), &quiet, rig.now);
    assert!(late.is_some_and(|frame| parts(&frame).0 < 0), "refused as a request on a released channel");
    assert_eq!(rig.released(ALICE), None);
    assert_eq!(rig.call(ALICE, detach(NET)).0, status::NOT_FOUND);
}

#[test]
fn a_helper_can_say_only_what_a_read_only_tree_can() {
    let (mut rig, _) = Rig::attached();
    let handle = rig.open_routed(ALICE, b"/home/alice/net/a.txt", b"id1");
    let lookup = stat(b"/home/alice/net/a.txt");
    let listing = Frame::request(op::READ_DIR).bytes(NET).finish();
    let name = |name: &[u8]| helper_attr(Frame::reply(1).u16(name.len() as u16).bytes(name), FILE);
    let malformed: Vec<(Vec<u8>, Frame)> = vec![
        (lookup.clone(), Frame::reply(0)),                                               // no attributes
        (lookup.clone(), Frame::reply(0).u32(3).u32(0).u64(0).u64(0).u64(0).u64(0).u64(0)), // no such kind
        (lookup.clone(), Frame::reply(1)),                                               // LOOKUP has no count
        (open(1, b"/home/alice/net/a.txt"), helper_attr(Frame::reply(0), FILE).u8(0)),   // empty identifier
        (open(1, b"/home/alice/net/a.txt"), helper_attr(Frame::reply(0), FILE).u8(65).bytes(&[1; 65])),
        (read(handle, 0, 4), Frame::reply(5).bytes(b"12345")),                           // more than asked
        (read(handle, 0, 4), Frame::reply(3).bytes(b"12")),                              // count and bytes differ
        (listing.clone(), name(b"a/b")),
        (listing.clone(), name(b"..")),
        (listing.clone(), name(b"")),
        (listing.clone(), helper_attr(name(b"dup").u16(3).bytes(b"dup"), FILE)),         // count 1, two entries
        (listing.clone(), Frame::reply(2).u16(1).bytes(b"a")),                           // cut short
    ];
    let count = malformed.len() as u64;
    for (request, reply) in malformed {
        let ((code, payload), _) = rig.routed(ALICE, request.clone(), reply);
        assert_eq!((code, payload.len()), (status::IO, 0), "request {:?}", body(&request));
    }
    assert_eq!(rig.server.route_stats().malformed, count);

    // Refusals a file tree can give pass through; anything else is `IO`.
    for (said, told) in [(status::NOT_FOUND, status::NOT_FOUND), (status::DENIED, status::DENIED), (-116, -116), (-1, status::IO), (-28, status::IO), (status::READ_ONLY, status::IO), (i64::MIN, status::IO)] {
        assert_eq!(rig.routed(ALICE, lookup.clone(), Frame::reply(said)).0.0, told);
    }
}

#[test]
fn a_helper_is_owed_a_bounded_number_of_answers() {
    let mut rig = Rig::new();
    // ALICE's children: each routes its own view to her helper and parks
    // on one request to it.
    let children: Vec<usize> = (CHILD..CHILD + CHILDREN).collect();
    for (at, &child) in children.iter().enumerate() {
        assert_eq!(rig.derive_granted(ALICE, at as u8 + 1, derive::SAME, &[], Some((HELPER_SPARE, EXPORT, b"/"))), 0);
        assert!(rig.call(child, attach(HELPER_SPARE, NET)).0 > 0);
    }
    for &child in &children[..MAX_PENDING] {
        assert!(rig.serve(child, stat(b"/home/alice/net/a")).is_none());
    }
    let last = children[MAX_PENDING];
    assert_eq!(rig.call(last, stat(b"/home/alice/net/a")).0, status::BUSY, "refused at once, not queued");
    assert_eq!(rig.call(last, stat(b"/home/alice/plain")).0, 0);
    assert_eq!(rig.server.routed_pending(), MAX_PENDING);
    // One answer makes room for one more.
    let (id, _) = rig.forwarded(HELPER).unwrap();
    rig.answer(HELPER, id, Frame::reply(status::NOT_FOUND));
    assert_eq!(rig.released(children[0]).unwrap().0, status::NOT_FOUND);
    assert!(rig.serve(last, stat(b"/home/alice/net/a")).is_none());
}

/// A helper that never even reads: what waits to be written to it is only
/// what is still pending, however long it stays silent.
#[test]
fn a_helper_that_never_reads_is_queued_only_what_is_pending() {
    let (mut rig, _) = Rig::attached();
    for round in 0..3 * MAX_PENDING {
        assert!(rig.serve(ALICE, stat(b"/home/alice/net/a")).is_none(), "round {round}");
        assert!(rig.server.helper_queued(HELPER) <= MAX_PENDING);
        rig.now += DEADLINE_TICKS;
        assert_eq!(rig.released(ALICE).unwrap().0, status::TIMED_OUT);
    }
    assert_eq!(rig.server.routed_pending(), 0);
    assert_eq!(rig.server.helper_queued(HELPER), 1, "only the newest frame was ever kept");
    assert_eq!(rig.forwarded(HELPER), None, "and it is not sent once its request is answered");
    assert_eq!(rig.server.route_stats().timed_out, 3 * MAX_PENDING as u64);
}

/// DETACH in a derived view drops only that view's copy; in the view that
/// attached it, it ends the mount everywhere.
#[test]
fn a_derived_view_detaches_only_its_own_copy() {
    let (mut rig, _) = Rig::attached();
    assert_eq!(rig.derive(ALICE, 1, derive::SAME, &[]), 0);
    let childs = rig.open_routed(CHILD, b"/home/alice/net/a.txt", b"id1");
    assert_eq!(rig.call(CHILD, detach(NET)).0, 1);
    assert_eq!(rig.call(CHILD, read(childs, 0, 1)).0, status::BAD_HANDLE);
    assert_eq!(rig.call(CHILD, stat(b"/home/alice/net/underneath")).0, 0, "the child sees the local directory");
    let ((code, _), _) = rig.routed(ALICE, stat(b"/home/alice/net/a.txt"), helper_attr(Frame::reply(0), FILE).u8(1).bytes(b"z"));
    assert_eq!(code, 0, "ALICE's mount stands");
    assert_eq!(rig.call(CHILD, detach(NET)).0, status::NOT_FOUND);
}

/// Attaching is a right, not ambient: a derived view with no grant attaches
/// nothing, whatever helper or export it names.
#[test]
fn a_child_without_a_grant_attaches_nothing() {
    let mut rig = Rig::new();
    assert_eq!(rig.derive(ALICE, 1, derive::LIST, &[Mount::new(b"/home/alice/other", true)]), 0);
    for (helper, export) in [(HELPER_SPARE, EXPORT), (OTHER_HELPER_SPARE, EXPORT), (HELPER_SPARE, 999)] {
        let frame = Frame::request(op::ATTACH).u8(helper).u64(export).bytes(b"/home/alice/other").finish();
        assert_eq!(rig.call(CHILD, frame).0, status::DENIED);
    }
    assert_eq!(rig.call(CHILD, stat(b"/home/alice/other/secret")).0, status::NOT_FOUND, "served locally");
    assert!(rig.forwarded(HELPER).is_none() && rig.forwarded(OTHER_HELPER).is_none());
    // Even after its session attached the helper: the child made before
    // has no route and still no right.
    assert!(rig.call(ALICE, attach(HELPER_SPARE, NET)).0 > 0);
    assert_eq!(rig.call(CHILD, attach(HELPER_SPARE, b"/home/alice/other")).0, status::DENIED);
}

/// A child narrowed to a subtree of a routed mount can never attach the
/// export outside that subtree: not by itself, and not by a grant.
#[test]
fn a_narrowed_child_cannot_attach_the_export_root() {
    let (mut rig, _) = Rig::attached();
    let sub = [Mount::new(b"/home/alice/net/sub", false)];
    assert_eq!(rig.derive(ALICE, 1, derive::LIST, &sub), 0);
    assert_eq!(rig.call(CHILD, detach(b"/home/alice/net/sub")).0, 0);
    assert_eq!(rig.call(CHILD, attach(HELPER_SPARE, b"/home/alice/net/sub")).0, status::DENIED);
    // A grant wider than the child's copy is refused at DERIVE.
    for wide in [&b"/"[..], b"/other", b"/subway"] {
        assert_eq!(rig.derive_granted(ALICE, 1, derive::LIST, &sub, Some((HELPER_SPARE, EXPORT, wide))), status::DENIED, "{wide:?}");
    }
    // One inside it is given, and is all the child can attach.
    assert_eq!(rig.derive_granted(ALICE, 1, derive::LIST, &sub, Some((HELPER_SPARE, EXPORT, b"/sub/deep"))), 0);
    assert_eq!(rig.call(CHILD, detach(b"/home/alice/net/sub")).0, 0);
    assert!(rig.call(CHILD, attach(HELPER_SPARE, b"/home/alice/net/sub")).0 > 0);
    let (_, request) = rig.routed(CHILD, stat(b"/home/alice/net/sub/f"), helper_attr(Frame::reply(0), FILE).u8(1).bytes(b"x"));
    assert_eq!(request, body(&Frame::request(route::op::LOOKUP).u64(EXPORT).bytes(b"/sub/deep/f").finish()));
}

/// A granted child attaches exactly the helper and export it was granted,
/// from the granted path down, and the right ends with its derivation.
#[test]
fn a_granted_child_attaches_exactly_what_was_granted() {
    let mut rig = Rig::new();
    let other = [Mount::new(b"/home/alice/other", true)];
    // The grant must name a live helper of the granting session.
    assert_eq!(rig.derive_granted(ALICE, 1, derive::LIST, &other, Some((BOB_HELPER as u8, EXPORT, b"/"))), status::INVALID);
    assert_eq!(rig.derive_granted(ALICE, 1, derive::LIST, &other, Some((0, EXPORT, b"/"))), status::INVALID);
    assert_eq!(rig.derive_granted(ALICE, 1, derive::LIST, &other, Some((HELPER_SPARE, EXPORT, b"/pub"))), 0);
    let frame = |helper: u8, export: u64| Frame::request(op::ATTACH).u8(helper).u64(export).bytes(b"/home/alice/other").finish();
    assert_eq!(rig.call(CHILD, frame(OTHER_HELPER_SPARE, EXPORT)).0, status::DENIED, "another helper");
    assert_eq!(rig.call(CHILD, frame(HELPER_SPARE, EXPORT + 1)).0, status::DENIED, "another export");
    assert!(rig.call(CHILD, frame(HELPER_SPARE, EXPORT)).0 > 0);
    let (_, request) = rig.routed(CHILD, stat(b"/home/alice/other/a"), helper_attr(Frame::reply(0), FILE).u8(1).bytes(b"x"));
    assert_eq!(request, body(&Frame::request(route::op::LOOKUP).u64(EXPORT).bytes(b"/pub/a").finish()));
    // Its session's own view is untouched.
    assert_eq!(rig.call(ALICE, stat(b"/home/alice/other/a")).0, status::NOT_FOUND);
    // The next derivation of the spare starts with no right.
    assert_eq!(rig.derive(ALICE, 1, derive::LIST, &other), 0);
    assert_eq!(rig.call(CHILD, frame(HELPER_SPARE, EXPORT)).0, status::DENIED);
    // A grant names one helper incarnation: a new helper there is not it.
    assert_eq!(rig.derive_granted(ALICE, 1, derive::LIST, &other, Some((HELPER_SPARE, EXPORT, b"/"))), 0);
    assert_eq!(rig.derive(ALICE, HELPER_SPARE, derive::SAME, &[]), 0);
    assert_eq!(rig.call(HELPER, become_helper()).0, i64::from(HELPER_SPARE));
    assert_eq!(rig.call(CHILD, frame(HELPER_SPARE, EXPORT)).0, status::DENIED);
}

/// The serving loop hands a frame to the lease registry by its first byte
/// (LEASE_CHILD 35, LEASE_ROOT 36), but never a helper's: an answer starts
/// with its status, whose low byte is a READ's count or a READDIR's.
#[test]
fn a_helper_answer_is_never_taken_for_a_lease_request() {
    let (mut rig, _) = Rig::attached();
    for count in [35usize, 36, 291, 292] {
        let answer = Frame::reply(count as i64).bytes(&vec![b'r'; count]).finish();
        assert!(!rig.server.lease_request(HELPER, body(&answer)), "count {count}");
        assert!(rig.server.lease_request(ALICE, &[op::LEASE_CHILD]) && rig.server.lease_request(ALICE, &[op::LEASE_ROOT]));
        let handle = rig.open_routed(ALICE, b"/home/alice/net/a.txt", b"id1");
        let ((got, data), _) = rig.routed(ALICE, read(handle, 0, count as u32), Frame::reply(count as i64).bytes(&vec![b'r'; count]));
        assert_eq!((got, data.len()), (count as i64, count));
        assert_eq!(rig.call(ALICE, handle_op(op::CLOSE, handle)).0, 0);
    }
    for count in [35usize, 36] {
        let mut listing = Frame::reply(count as i64);
        for at in 0..count {
            let name = format!("n{at:02}");
            listing = helper_attr(listing.u16(name.len() as u16).bytes(name.as_bytes()), FILE);
        }
        assert!(!rig.server.lease_request(HELPER, &listing.0[proto::HEADER..]));
        let ((got, _), _) = rig.routed(ALICE, Frame::request(op::READ_DIR).bytes(NET).finish(), listing);
        assert_eq!(got, count as i64);
    }
}

/// A helper whose process is gone (only the spare's two keepers hold its
/// ends, nothing unread) is ended at once: its asker is told `IO` without
/// waiting out the deadline, and so is every later request.
#[test]
fn a_helper_whose_process_is_gone_fails_its_askers_at_once() {
    let (mut rig, _) = Rig::attached();
    let held = |writers: u64, available: u64| Some(PipeState { request_available: available, request_writers: writers, reply_available: 0, reply_readers: writers });
    assert!(rig.serve(ALICE, stat(b"/home/alice/net/a")).is_none());
    assert!(!rig.server.check_helper(HELPER, held(3, 0)), "its process still holds it");
    assert!(!rig.server.check_helper(HELPER, held(2, 8)), "an answer it sent is still unread");
    assert!(!rig.server.check_helper(ALICE, held(2, 0)), "not a helper");
    assert!(rig.server.check_helper(HELPER, held(2, 0)));
    assert_eq!(rig.released(ALICE).unwrap().0, status::IO);
    assert_eq!(rig.call(ALICE, stat(b"/home/alice/net/a")).0, status::IO);
    assert!(!rig.server.check_helper(HELPER, held(2, 0)), "ended once");
}

/// Narrowing one route to more child mounts than a view may hold routes
/// refuses the derivation rather than dropping some silently.
#[test]
fn a_derivation_that_would_split_past_the_route_bound_is_refused() {
    let (mut rig, _) = Rig::attached();
    let names: Vec<Vec<u8>> = (0..=route::MAX_ROUTES).map(|at| format!("/home/alice/net/d{at}").into_bytes()).collect();
    let mounts: Vec<Mount> = names.iter().map(|path| Mount::new(path, false)).collect();
    assert_eq!(rig.derive(ALICE, 1, derive::LIST, &mounts), status::TOO_MANY);
    assert_eq!(rig.derive(ALICE, 1, derive::LIST, &mounts[..route::MAX_ROUTES]), 0);
}
