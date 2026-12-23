//! Wire golden vectors: the exact bytes of every request and reply frame
//! for a script that exercises every op the `Server` answers, the routed
//! mount ops of absd-coord#124 included, driven as the loop drives it
//! (serve with the request's sequence, passes for held and routed
//! replies) plus `dispatch` and `Frame::finish` on their own. The vectors
//! in `wire_golden.txt` were written by the implementation before the
//! single-pass reply check; any change to a byte on the wire fails here.
//!
//! To rewrite the file after a deliberate wire change:
//! `FSD_WIRE_GOLDEN_WRITE=/abs/path/wire_golden.txt cargo test -p absd-fsd wire_golden`.

use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use std::collections::BTreeMap;

use absd_fs::{BLOCK, Device, Error, Fs, OpenFlags, SECTOR};

use crate::proto::{self, Frame, Mount, derive, op};
use crate::route;
use crate::{CONTROL, PipeState, Server};

const GOLDEN: &str = include_str!("wire_golden.txt");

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
fn spare(_: usize) -> Option<PipeState> {
    Some(PipeState { request_available: 0, request_writers: 2, reply_available: 0, reply_readers: 2 })
}

fn body(frame: &[u8]) -> &[u8] {
    &frame[proto::HEADER..frame.len() - proto::TRAILER]
}
fn status(frame: &[u8]) -> i64 {
    i64::from_le_bytes(body(frame)[..8].try_into().unwrap())
}

const SESSION: usize = 1;
const CHILD: usize = 2;
const HELPER: usize = 3;
const HELPER_SPARE: u8 = 2;
const SLOTS: usize = 6;
const EXPORT: u64 = 77;
const NET: &[u8] = b"/home/op/net";

struct Rig {
    server: Server<Disk>,
    now: u64,
    seq: u64,
    lines: Vec<String>,
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

impl Rig {
    fn new() -> Self {
        let disk = Disk::default();
        absd_fs::format(&mut disk.clone(), 7).unwrap();
        let mut fs = Fs::mount(disk, true).unwrap();
        for dir in [&b"/home"[..], b"/home/op", NET, b"/home/op/sub", b"/etc", b"/ssh", b"/tmp"] {
            fs.mkdir(dir).unwrap();
        }
        let flags = OpenFlags { read: true, write: true, create: true, ..Default::default() };
        let big: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
        for (path, data) in [(&b"/etc/motd"[..], &b"hello\n"[..]), (b"/home/op/big", &big[..]), (b"/home/op/plain", b"local")] {
            let handle = fs.open(path, flags).unwrap();
            fs.write_at(handle, 0, data).unwrap();
            fs.close(handle).unwrap();
        }
        fs.sync().unwrap();
        let server = Server::new(fs, SLOTS, vec![Mount::new(b"/ssh", false), Mount::new(b"/etc", false)]);
        Rig { server, now: 1, seq: 0x0000_1234_0000_0000, lines: Vec::new() }
    }

    fn record(&mut self, label: &str, frame: &[u8]) {
        let line = format!("{label} {}", hex(frame));
        self.lines.push(line);
    }

    /// One loop pass: route deadlines, one commit step, released replies.
    fn pass(&mut self, label: &str) -> usize {
        self.now += 1;
        self.server.expire_routes(self.now);
        self.server.commit_step(self.now).unwrap();
        let released = self.server.take_released();
        let count = released.len();
        for (i, released) in released.into_iter().enumerate() {
            assert!(proto::verify(&released.frame), "{label}: released reply");
            self.record(&format!("{label}.released[{i}].ch{}", released.channel), &released.frame);
        }
        count
    }

    fn request(&mut self, label: &str, frame: Frame, record_finish: bool) -> Vec<u8> {
        self.now += 1;
        self.seq += 1;
        let mut request = frame.finish();
        if record_finish {
            self.record(&format!("{label}.finish"), &request);
        }
        proto::stamp_seq(&mut request, self.seq);
        self.record(&format!("{label}.request"), &request);
        request
    }

    /// Sends `frame` (as a client builds it) on `channel` and records the
    /// stamped request and the reply as the loop sends it. Returns the
    /// reply's status, or `None` when it is not answered within the passes.
    fn call_with(&mut self, label: &str, channel: usize, frame: Frame, pipes: &dyn Fn(usize) -> Option<PipeState>) -> Option<i64> {
        let request = self.request(label, frame, true);
        let seq = self.seq;
        if let Some(reply) = self.server.serve(channel, seq, body(&request), pipes, self.now) {
            assert_eq!(proto::parse_header(&reply).unwrap().1, seq, "{label}");
            assert!(proto::verify(&reply));
            self.record(&format!("{label}.reply"), &reply);
            return Some(status(&reply));
        }
        for pass in 0..64 {
            if self.pass(&format!("{label}.pass{pass}")) > 0 {
                let last = self.lines.last().unwrap();
                let frame = unhex(last.rsplit(' ').next().unwrap());
                assert!(proto::verify(&frame));
                return Some(status(&frame));
            }
            if self.server.helper_outbound(HELPER).is_some() {
                unreachable!("routed requests go through `routed`");
            }
        }
        None
    }

    fn call(&mut self, label: &str, channel: usize, frame: Frame) -> Option<i64> {
        self.call_with(label, channel, frame, &quiet)
    }

    /// A routed request: forwarded to the helper, which answers `answer`.
    fn routed(&mut self, label: &str, channel: usize, frame: Frame, answer: Frame) -> i64 {
        let id = self.forward(label, channel, frame);
        self.now += 1;
        let answer = answer.finish_seq(id);
        self.record(&format!("{label}.answer"), &answer);
        assert!(self.server.serve(HELPER, id, body(&answer), &quiet, self.now).is_none());
        assert_eq!(self.pass(label), 1, "{label}: answered");
        status(&unhex(self.lines.last().unwrap().rsplit(' ').next().unwrap()))
    }

    fn park(&mut self, label: &str, channel: usize, frame: Frame) -> u64 {
        let request = self.request(label, frame, false);
        assert!(self.server.serve(channel, self.seq, body(&request), &quiet, self.now).is_none(), "{label}: held");
        assert!(self.server.parked(channel), "{label}: parked");
        self.seq
    }

    fn forward(&mut self, label: &str, channel: usize, frame: Frame) -> u64 {
        self.park(label, channel, frame);
        let forwarded = self.server.helper_outbound(HELPER).expect("forwarded");
        assert!(proto::verify(&forwarded));
        self.record(&format!("{label}.forwarded"), &forwarded);
        proto::parse_header(&forwarded).unwrap().1
    }

    fn assert_last_reply(&self, index_from_end: usize, channel: usize, seq: u64, code: i64) {
        let line = &self.lines[self.lines.len() - 1 - index_from_end];
        let (label, frame) = line.split_once(' ').unwrap();
        let frame = unhex(frame);
        assert!(label.ends_with(&format!(".ch{channel}")), "{label}");
        assert_eq!(proto::parse_header(&frame).unwrap().1, seq, "{label}");
        assert_eq!(status(&frame), code, "{label}");
    }

    /// `dispatch` called directly, as tests and fixtures do: its reply is a
    /// whole frame with sequence 0.
    fn dispatch(&mut self, label: &str, channel: usize, frame: Frame) {
        self.now += 1;
        let request = frame.finish();
        let reply = self.server.dispatch(channel, body(&request), &quiet, self.now);
        assert!(proto::verify(&reply));
        self.record(&format!("{label}.dispatch"), &reply);
    }
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn helper_attr(frame: Frame, dir: bool, size: u64) -> Frame {
    frame.u32(if dir { 2 } else { 1 }).u32(0).u64(size).u64(7).u64(900).u64(1).u64(1234)
}

fn script() -> Vec<String> {
    let mut rig = Rig::new();
    let session_mounts = [Mount::new(b"/home/op", true), Mount::new(b"/tmp", true), Mount::new(b"/etc", false)];

    // CONTROL before any binding.
    rig.call("control.VERSION", CONTROL, Frame::request(op::VERSION));
    rig.call("control.NOTICE", CONTROL, Frame::request(op::NOTICE).bytes(b"golden vectors"));
    rig.call("control.SPACE", CONTROL, Frame::request(op::SPACE));
    rig.call("control.MOUNTS", CONTROL, Frame::request(op::MOUNTS));
    rig.call("control.EFFECTS", CONTROL, Frame::request(op::EFFECTS));
    rig.call("control.CONFIG", CONTROL, Frame::request(op::CONFIG).u8(0));
    rig.call("control.LEASE_CHILD", CONTROL, Frame::request(op::LEASE_CHILD));
    rig.call("control.LEASE_ROOT", CONTROL, Frame::request(op::LEASE_ROOT));
    rig.call("control.REBIND", CONTROL, Frame::request(op::REBIND).u64(1));
    rig.call("control.RECYCLE", CONTROL, Frame::request(op::RECYCLE).u64(1));
    rig.call("control.LEASE_CUSTODY", CONTROL, Frame::request(op::LEASE_CUSTODY));
    rig.call("control.empty", CONTROL, Frame(vec![0; proto::HEADER]));
    rig.call("control.unknown", CONTROL, Frame::request(0xEE));
    let bind = Frame::request(op::BIND).u8(SESSION as u8).u8(2).u8(CHILD as u8).u8(HELPER as u8).mounts(&session_mounts);
    assert_eq!(rig.call("control.BIND", CONTROL, bind), Some(0));

    // A bound session: every local op, successes and refusals.
    let s = SESSION;
    rig.call("s.VERSION", s, Frame::request(op::VERSION));
    rig.call("s.MOUNTS", s, Frame::request(op::MOUNTS));
    rig.call("s.SPACE", s, Frame::request(op::SPACE));
    rig.call("s.EFFECTS", s, Frame::request(op::EFFECTS));
    rig.call("s.STAT.file", s, Frame::request(op::STAT).bytes(b"/etc/motd"));
    rig.call("s.STAT.dir", s, Frame::request(op::STAT).bytes(b"/home/op"));
    rig.call("s.STAT.missing", s, Frame::request(op::STAT).bytes(b"/home/op/none"));
    rig.call("s.STAT.hidden", s, Frame::request(op::STAT).bytes(b"/ssh"));
    rig.call("s.STAT.relative", s, Frame::request(op::STAT).bytes(b"etc"));
    rig.call("s.CANONICAL", s, Frame::request(op::CANONICAL).bytes(b"/home/op/./sub/../plain"));
    rig.call("s.READ_DIR", s, Frame::request(op::READ_DIR).bytes(b"/home/op"));
    rig.call("s.READ_DIR.etc", s, Frame::request(op::READ_DIR).bytes(b"/etc"));
    rig.call("s.MKDIR", s, Frame::request(op::MKDIR).bytes(b"/home/op/made"));
    rig.call("s.MKDIR.ro", s, Frame::request(op::MKDIR).bytes(b"/etc/made"));
    let created = rig.call("s.OPEN.create", s, Frame::request(op::OPEN).u32(1 | 2 | 8).bytes(b"/home/op/made/f")).unwrap();
    assert!(created > 0);
    let h = created as u64;
    rig.call("s.WRITE_AT", s, Frame::request(op::WRITE_AT).u64(h).u64(0).bytes(&[0x5a; 300]));
    rig.call("s.SET_LEN", s, Frame::request(op::SET_LEN).u64(h).u64(200));
    rig.call("s.SYNC", s, Frame::request(op::SYNC).u64(h));
    rig.call("s.FSTAT", s, Frame::request(op::FSTAT).u64(h));
    rig.call("s.LOCK", s, Frame::request(op::LOCK).u64(h).u32(2));
    rig.call("s.UNLOCK", s, Frame::request(op::LOCK).u64(h).u32(0));
    rig.call("s.READ_AT.short", s, Frame::request(op::READ_AT).u64(h).u64(0).u32(256));
    rig.call("s.SET_READONLY", s, Frame::request(op::SET_READONLY).u64(h).u8(1));
    rig.call("s.CLOSE.wrote", s, Frame::request(op::CLOSE).u64(h));
    rig.call("s.SET_READONLY_PATH", s, Frame::request(op::SET_READONLY_PATH).u8(0).bytes(b"/home/op/made/f"));
    let from = b"/home/op/made/f";
    rig.call("s.RENAME", s, Frame::request(op::RENAME).u8(0).u16(from.len() as u16).bytes(from).bytes(b"/home/op/made/g"));
    rig.call("s.UNLINK", s, Frame::request(op::UNLINK).bytes(b"/home/op/made/g"));
    rig.call("s.RMDIR", s, Frame::request(op::RMDIR).bytes(b"/home/op/made"));
    let big = rig.call("s.OPEN.read", s, Frame::request(op::OPEN).u32(1).bytes(b"/home/op/big")).unwrap() as u64;
    for size in [0u32, 1, 48, 255, 256, 1000, 4096, 8192] {
        rig.call(&format!("s.READ_AT.{size}"), s, Frame::request(op::READ_AT).u64(big).u64(0).u32(size));
    }
    rig.call("s.READ_AT.offset", s, Frame::request(op::READ_AT).u64(big).u64(8000).u32(4096));
    rig.call("s.READ_AT.badhandle", s, Frame::request(op::READ_AT).u64(9999).u64(0).u32(16));
    rig.call("s.WRITE_AT.ro", s, Frame::request(op::WRITE_AT).u64(big).u64(0).bytes(b"x"));
    rig.call("s.CLOSE", s, Frame::request(op::CLOSE).u64(big));
    rig.call("s.LOGGER_BEGIN", s, Frame::request(op::LOGGER_BEGIN));
    rig.call("s.BIND.denied", s, Frame::request(op::BIND).u8(4).u8(0).mounts(&session_mounts));
    rig.call("s.CONFIG.denied", s, Frame::request(op::CONFIG).u8(0));
    rig.call("s.COMMIT", s, Frame::request(op::COMMIT));

    // A child view: DERIVE, a request on it, UNDERIVE.
    let narrowed = [Mount::new(b"/home/op", false)];
    rig.call_with("s.DERIVE.list", s, Frame::request(op::DERIVE).u8(1).u8(derive::LIST).mounts(&narrowed), &spare);
    rig.call("child.STAT", CHILD, Frame::request(op::STAT).bytes(b"/home/op/plain"));
    rig.call("child.MOUNTS", CHILD, Frame::request(op::MOUNTS));
    rig.call_with("s.UNDERIVE", s, Frame::request(op::UNDERIVE).u8(1), &spare);

    // Routed mounts (absd-coord#124): a helper, attach, every routed op.
    rig.call_with("s.DERIVE.helper", s, Frame::request(op::DERIVE).u8(HELPER_SPARE).u8(derive::SAME), &spare);
    assert_eq!(rig.call("helper.HELPER", HELPER, Frame::request(op::HELPER).u32(route::PROTOCOL)), Some(i64::from(HELPER_SPARE)));
    let mount = rig.call("s.ATTACH", s, Frame::request(op::ATTACH).u8(HELPER_SPARE).u64(EXPORT).bytes(NET)).unwrap();
    assert!(mount > 0, "attach refused: {mount}");
    let lookup = |dir: bool, size: u64| helper_attr(Frame::reply(0), dir, size).u8(3).bytes(b"id1");
    rig.routed("r.STAT", s, Frame::request(op::STAT).bytes(b"/home/op/net/a.txt"), lookup(false, 5));
    rig.routed("r.STAT.root", s, Frame::request(op::STAT).bytes(NET), lookup(true, 0));
    rig.routed("r.STAT.refused", s, Frame::request(op::STAT).bytes(b"/home/op/net/none"), Frame::reply(proto::status::NOT_FOUND));
    let handle = rig.routed("r.OPEN", s, Frame::request(op::OPEN).u32(1).bytes(b"/home/op/net/a.txt"), lookup(false, 5));
    assert!(handle > 0);
    let handle = handle as u64;
    rig.routed("r.READ_AT", s, Frame::request(op::READ_AT).u64(handle).u64(0).u32(4096), Frame::reply(5).bytes(b"hello"));
    let data: Vec<u8> = (0..4096u32).map(|i| (i * 7) as u8).collect();
    rig.routed("r.READ_AT.4096", s, Frame::request(op::READ_AT).u64(handle).u64(0).u32(4096), Frame::reply(4096).bytes(&data));
    rig.routed("r.READ_AT.malformed", s, Frame::request(op::READ_AT).u64(handle).u64(0).u32(4), Frame::reply(9).bytes(b"too long!"));
    rig.routed("r.FSTAT", s, Frame::request(op::FSTAT).u64(handle), helper_attr(Frame::reply(0), false, 5));
    let listing = helper_attr(helper_attr(Frame::reply(2).u16(1).bytes(b"z"), false, 5).u16(1).bytes(b"a"), true, 0);
    rig.routed("r.READ_DIR", s, Frame::request(op::READ_DIR).bytes(NET), listing);
    rig.routed("r.CANONICAL", s, Frame::request(op::CANONICAL).bytes(b"/home/op/net/./a.txt"), lookup(false, 5));
    rig.call("r.WRITE_AT.denied", s, Frame::request(op::WRITE_AT).u64(handle).u64(0).bytes(b"x"));
    rig.call("r.MKDIR.ro", s, Frame::request(op::MKDIR).bytes(b"/home/op/net/d"));
    rig.call("r.CLOSE", s, Frame::request(op::CLOSE).u64(handle));
    rig.call("r.DETACH", s, Frame::request(op::DETACH).bytes(NET));
    rig.call("r.DETACH.again", s, Frame::request(op::DETACH).bytes(NET));
    rig.call("s.STAT.after", s, Frame::request(op::STAT).bytes(b"/home/op/net"));

    // `dispatch` directly (sequence 0, whole frame).
    rig.dispatch("d.STAT", s, Frame::request(op::STAT).bytes(b"/etc/motd"));
    rig.dispatch("d.SPACE", s, Frame::request(op::SPACE));
    rig.dispatch("d.READ_DIR", s, Frame::request(op::READ_DIR).bytes(b"/home/op"));
    rig.dispatch("d.invalid", s, Frame(vec![0; proto::HEADER]));

    // The session ends.
    rig.call("control.RELEASE", CONTROL, Frame::request(op::RELEASE).u8(SESSION as u8));
    rig.call("s.STAT.released", s, Frame::request(op::STAT).bytes(b"/etc/motd"));
    rig.lines.extend(recovery_script());
    rig.lines
}

fn recovery_script() -> Vec<String> {
    let mut rig = Rig::new();
    let mounts = [Mount::new(b"/home/op", true)];
    let bind = Frame::request(op::BIND).u8(SESSION as u8).u8(2).u8(CHILD as u8).u8(HELPER as u8).mounts(&mounts);
    assert_eq!(rig.call("recovery.BIND", CONTROL, bind), Some(0));
    let derive = |slot| Frame::request(op::DERIVE).u8(slot).u8(derive::SAME);
    assert_eq!(rig.call_with("recovery.DERIVE.child", SESSION, derive(1), &spare), Some(0));
    assert_eq!(rig.call_with("recovery.DERIVE.helper", SESSION, derive(2), &spare), Some(0));
    assert_eq!(rig.call("recovery.HELPER", HELPER, Frame::request(op::HELPER).u32(route::PROTOCOL)), Some(i64::from(HELPER_SPARE)));
    let attach = Frame::request(op::ATTACH).u8(HELPER_SPARE).u64(EXPORT).bytes(NET);
    assert!(rig.call("recovery.ATTACH", SESSION, attach).unwrap() > 0);

    let stat = || Frame::request(op::STAT).bytes(NET);
    rig.forward("timeout", SESSION, stat());
    let expired = rig.seq;
    rig.now += route::DEADLINE_TICKS - 2;
    assert_eq!(rig.pass("before-timeout"), 0);
    assert_eq!(rig.pass("timeout"), 1);
    rig.assert_last_reply(0, SESSION, expired, proto::status::TIMED_OUT);
    let late = Frame::reply(0).finish_seq(rig.forward("helper-death", SESSION, stat()));
    let orphaned = rig.seq;
    assert!(rig.server.check_helper(HELPER, spare(HELPER)));
    assert_eq!(rig.pass("helper-death"), 1);
    rig.assert_last_reply(0, SESSION, orphaned, proto::status::IO);
    rig.record("helper-death.late-answer", &late);
    assert!(rig.server.serve(HELPER, proto::parse_header(&late).unwrap().1, body(&late), &quiet, rig.now).is_none());
    assert_eq!(rig.pass("after-helper-death"), 0);

    // Two distinct request sequences wait on the same commit. This also
    // covers the COMMIT reply rebuilt at the durable sequence.
    let mkdir = rig.park("batch.MKDIR", SESSION, Frame::request(op::MKDIR).bytes(b"/home/op/batch"));
    let commit = rig.park("batch.COMMIT", CHILD, Frame::request(op::COMMIT));
    let released = (0..64).map(|_| rig.pass("batch")).find(|&count| count != 0);
    assert_eq!(released, Some(2));
    rig.assert_last_reply(1, SESSION, mkdir, 0);
    rig.assert_last_reply(0, CHILD, commit, 0);
    assert_eq!(rig.pass("after-batch"), 0);

    // Fill the disk before the wire script unlinks a file on one channel
    // and tries to allocate its blocks on the other.
    let flags = OpenFlags { read: true, write: true, create: true, ..Default::default() };
    let file = rig.server.fs.open(b"/home/op/fill", flags).unwrap();
    let bytes = vec![0x5a; rig.server.fs.free_blocks() as usize * BLOCK];
    assert_eq!(rig.server.fs.write_at(file, 0, &bytes).unwrap(), bytes.len());
    rig.server.fs.close(file).unwrap();
    rig.server.fs.sync().unwrap();
    assert_eq!(rig.server.fs.free_blocks(), 0);
    let create = Frame::request(op::OPEN).u32(1 | 2 | 8).bytes(b"/home/op/retry");
    let handle = rig.call("retry.OPEN", SESSION, create).unwrap();
    assert!(handle > 0);
    let unlink = rig.park("retry.UNLINK", CHILD, Frame::request(op::UNLINK).bytes(b"/home/op/big"));
    assert_eq!(rig.pass("retry.begin"), 0);
    let write = Frame::request(op::WRITE_AT).u64(handle as u64).u64(0).bytes(b"after commit");
    let waiting = rig.park("retry.WRITE_AT", SESSION, write);
    assert!(rig.server.take_retry(SESSION).is_none(), "cannot retry before the freeing cycle");
    let released = (0..64).map(|_| rig.pass("retry")).find(|&count| count != 0);
    assert_eq!(released, Some(1));
    rig.assert_last_reply(0, CHILD, unlink, 0);
    let retry = rig.server.take_retry(SESSION).expect("retry after freeing cycle");
    assert_eq!(retry.seq, waiting);
    let reply = rig.server.serve_retry(&retry, &quiet, rig.now).expect("retry answered");
    assert!(proto::verify(&reply));
    rig.record("retry.released.ch1", &reply);
    rig.assert_last_reply(0, SESSION, waiting, 12);
    assert!(rig.server.take_retry(SESSION).is_none());
    assert_eq!(rig.pass("after-retry"), 0);
    rig.call("s.FILE_USERS", SESSION, Frame::request(op::FILE_USERS).bytes(b"/home/op/retry"));
    rig.call("s.VERSIONS", SESSION, Frame::request(op::VERSIONS).bytes(b"status"));
    rig.call("s.RECOVERY_LOGIN", SESSION, Frame::request(op::RECOVERY_LOGIN));
    rig.lines
}

#[test]
fn wire_golden_vectors_are_unchanged() {
    let lines = script();
    assert_eq!(lines, script(), "the script is deterministic");
    let text = lines.join("\n") + "\n";
    if let Ok(path) = std::env::var("FSD_WIRE_GOLDEN_WRITE") {
        std::fs::write(&path, &text).unwrap();
        return;
    }
    let golden: Vec<&str> = GOLDEN.lines().collect();
    assert_eq!(golden.len(), lines.len(), "frame count");
    for (got, want) in lines.iter().zip(&golden) {
        assert_eq!(got.as_str(), *want, "wire bytes changed");
    }
}

/// Every op in the script: the vectors cover the whole op table.
#[test]
fn wire_golden_vectors_cover_every_op() {
    let mut seen = std::collections::BTreeSet::new();
    for line in GOLDEN.lines() {
        let (label, frame) = line.split_once(' ').unwrap();
        if label.ends_with(".request") {
            let frame = unhex(frame);
            if let Some(&code) = body(&frame).first() {
                seen.insert(code);
            }
        }
    }
    let ops = [
        op::OPEN, op::CLOSE, op::READ_AT, op::WRITE_AT, op::SET_LEN, op::SYNC, op::FSTAT, op::STAT,
        op::SET_READONLY, op::SET_READONLY_PATH, op::MKDIR, op::RMDIR, op::UNLINK, op::RENAME, op::READ_DIR,
        op::CANONICAL, op::LOCK, op::MOUNTS, op::DERIVE, op::UNDERIVE, op::SPACE, op::COMMIT, op::VERSION,
        op::LOGGER_BEGIN, op::CONFIG, op::BIND, op::RELEASE, op::NOTICE, op::LEASE_CHILD, op::LEASE_ROOT,
        op::EFFECTS, op::REBIND, op::RECYCLE, op::LEASE_CUSTODY, op::HELPER, op::ATTACH, op::DETACH, op::FILE_USERS, op::VERSIONS, op::RECOVERY_LOGIN,
    ];
    for code in ops {
        assert!(seen.contains(&code), "op {code} has no vector");
    }
}
