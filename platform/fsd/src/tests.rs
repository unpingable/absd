//! Host tests of the dispatcher: what a binding lets a channel see and
//! change, isolation between channels, the binding checks, and durability.

use alloc::boxed::Box;
use alloc::format;
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use std::collections::BTreeMap;

use absd_fs::{Device, Error, Fs, Kind, OpenFlags, SECTOR};

use crate::proto::{self, Frame, Mount, Reader, derive, op, status};
use crate::{CONTROL, Inbox, PipeState, Server, Taken};

#[path = "effects_tests.rs"]
mod effects_tests;
use crate::access;

#[derive(Clone)]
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
        DEVICE_WRITES.with(|count| count.set(count.get() + 1));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

std::thread_local! {
    /// Sector writes on this thread's disks (a counter: no allocation).
    static DEVICE_WRITES: Cell<u64> = const { Cell::new(0) };
}
fn device_writes() -> u64 {
    DEVICE_WRITES.with(|count| count.get())
}

const SEED: &[u8] = b"0123456789abcdef0123456789abcdef";

fn put(fs: &mut Fs<Disk>, path: &[u8], data: &[u8]) {
    let flags = OpenFlags {
        read: true,
        write: true,
        create: true,
        create_new: false,
        truncate: true,
    };
    let handle = fs.open(path, flags).unwrap();
    fs.write_at(handle, 0, data).unwrap();
    fs.close(handle).unwrap();
}

fn image() -> Disk {
    let disk = Disk(Rc::new(RefCell::new(BTreeMap::new())));
    absd_fs::format(&mut disk.clone(), 7).unwrap();
    let mut fs = Fs::mount(disk.clone(), true).unwrap();
    for dir in [&b"/bin"[..], b"/etc", b"/ssh", b"/home"] {
        fs.mkdir(dir).unwrap();
    }
    put(&mut fs, b"/bin/ls", b"ELF ls");
    put(&mut fs, b"/etc/motd", b"hello\n");
    put(&mut fs, b"/ssh/host_ed25519_seed", SEED);
    fs.sync().unwrap();
    disk
}

#[test]
fn network_sample_day_count_is_bounded_and_preserves_startup_history() {
    use crate::net_status::{BYTES, Carrier, Listener, Origin, PERIOD_TICKS, Record, PATH};
    let disk=image();
    let mut fs=Fs::mount(disk.clone(),true).unwrap();
    fs.mkdir(b"/var").unwrap();fs.mkdir(b"/var/log").unwrap();
    let startup=b"- sshd: network 10.0.2.15/24 gateway 10.0.2.2\n- sshd: host key public fixture\n";
    put(&mut fs,b"/var/log/sshd",startup);
    put(&mut fs,PATH.as_bytes(),&[0;BYTES]);
    let handle=fs.open(PATH.as_bytes(),OpenFlags {read:true,write:true,..Default::default()}).unwrap();
    let objects=fs.object_count();let blocks=fs.free_blocks();
    let mut record=Record {boot:*b"0123456789abcdef0123456789abcdef",recovery:7,start:0,end:0,ipv4_source:crate::net_status::Ipv4Source::Requested,
        address:[10,0,2,15],prefix:24,gateway:Some([10,0,2,2]),carrier:Carrier::Up,
        disabled:Some(false),origin:Origin::Defaults,listener:Listener::Listening,port:22,appnet:None};
    let mut read=[0;BYTES];
    // 18,000 periodic writes plus readiness conservatively exceed 24h at
    // the pinned PIT divisor 1193 / 1193181.67 Hz. This is a publication-count
    // fixture, not native elapsed duration or timer-accuracy qualification.
    for publication in 0..=18_000 {
        let tick=publication*PERIOD_TICKS;
        record.start=tick;record.end=tick;
        let bytes=record.encode().unwrap();
        fs.write_at(handle,0,&bytes[..256]).unwrap();
        assert_eq!(fs.read_at(handle,0,&mut read).unwrap(),BYTES);
        assert!(Record::parse(&read).is_none(),"mixed version must refuse at tick {tick}");
        fs.write_at(handle,256,&bytes[256..]).unwrap();
        assert_eq!(fs.read_at(handle,0,&mut read).unwrap(),BYTES);
        assert_eq!(Record::parse(&read),Some(record));
        assert_eq!(fs.fstat(handle).unwrap().size,BYTES as u64);
        assert_eq!(fs.object_count(),objects);assert_eq!(fs.free_blocks(),blocks);
    }
    fs.close(handle).unwrap();fs.sync().unwrap();
    let mut h=Harness {server:Server::new(fs,6,vec![Mount::new(b"/var/log",true)]),pipes:quiet,now:1};
    assert_eq!(h.bind(1,&[],&[Mount::new(b"/var/log",false)]),0);
    assert_eq!(h.read_all(1,b"/var/log/sshd").unwrap(),startup);
    assert_eq!(Record::parse(&h.read_all(1,PATH.as_bytes()).unwrap()),Some(record));
    assert_eq!(h.open(1,2,PATH.as_bytes()),status::READ_ONLY);
    assert!(h.open(CONTROL,2,PATH.as_bytes())>0);
    assert_eq!(h.server.fs.stat(b"/var/log/sshd.0"),Err(Error::NotFound));
}

#[test]
fn sessions_can_read_the_recovery_projection_but_cannot_write_it_or_read_the_ledger() {
    let disk = image();
    let mut fs = Fs::mount(disk.clone(), true).unwrap();
    fs.mkdir(b"/var").unwrap();
    fs.mkdir(b"/var/log").unwrap();
    let boot = *b"0123456789abcdef0123456789abcdef";
    let (ledger, _) = crate::recovery::charge(&mut fs, &boot).unwrap();
    crate::recovery::publish_projection(&mut fs, &ledger).unwrap();
    let mut h = Harness {
        server: Server::new(fs, 6, vec![Mount::new(b"/var/log", true)]),
        pipes: quiet, now: 1,
    };
    assert_eq!(h.bind(1, &[], &[Mount::new(b"/var/log", false)]), 0);
    let path = crate::recovery::PROJECTION.as_bytes();
    let bytes = h.read_all(1, path).unwrap();
    assert_eq!(bytes.len(), crate::recovery::LEDGER_BYTES);
    assert_eq!(crate::recovery::parse_ledger(&bytes), Some(ledger));
    assert_eq!(h.open(1, 2, path), status::READ_ONLY);
    assert!(h.read_all(1, crate::recovery::LEDGER).is_err());
    assert!(h.open(CONTROL, 2, path) > 0);
}

fn server(disk: &Disk) -> Server<Disk> {
    let fs = Fs::mount(disk.clone(), true).unwrap();
    Server::new(
        fs,
        6,
        vec![Mount::new(b"/ssh", false), Mount::new(b"/bin", false)],
    )
}

fn session_mounts(name: &[u8]) -> Vec<Mount> {
    let mut tmp = b"/tmp/".to_vec();
    tmp.extend_from_slice(name);
    vec![
        Mount::new(b"/home/operator", true),
        Mount::new(&tmp, true),
        Mount::new(b"/bin", false),
        Mount::new(b"/etc", false),
    ]
}

/// Pipes as a quiet system shows them: only the keeper holds client ends.
fn quiet(_: usize) -> Option<PipeState> {
    Some(PipeState {
        request_available: 0,
        request_writers: 1,
        reply_available: 0,
        reply_readers: 1,
    })
}

struct Harness {
    server: Server<Disk>,
    pipes: fn(usize) -> Option<PipeState>,
    now: u64,
}

impl Harness {
    fn new(disk: &Disk) -> Self {
        Self {
            server: server(disk),
            pipes: quiet,
            now: 1,
        }
    }
    fn call(&mut self, channel: usize, request: Vec<u8>) -> (i64, Vec<u8>) {
        let pipes = self.pipes;
        let reply = self
            .server
            .dispatch(channel, body(&request), &pipes, self.now);
        let mut reader = Reader(body(&reply));
        let status = reader.i64().unwrap();
        (status, reader.rest().to_vec())
    }
    fn status(&mut self, channel: usize, request: Vec<u8>) -> i64 {
        self.call(channel, request).0
    }
    fn bind(&mut self, slot: u8, spares: &[u8], mounts: &[Mount]) -> i64 {
        let mut frame = Frame::request(op::BIND).u8(slot).u8(spares.len() as u8);
        for spare in spares {
            frame = frame.u8(*spare);
        }
        self.status(CONTROL, frame.mounts(mounts).finish())
    }
    fn open(&mut self, channel: usize, flags: u32, path: &[u8]) -> i64 {
        self.status(
            channel,
            Frame::request(op::OPEN).u32(flags).bytes(path).finish(),
        )
    }
    fn read_all(&mut self, channel: usize, path: &[u8]) -> Result<Vec<u8>, i64> {
        let handle = self.open(channel, 1, path);
        if handle < 0 {
            return Err(handle);
        }
        let (count, data) = self.call(
            channel,
            Frame::request(op::READ_AT)
                .u64(handle as u64)
                .u64(0)
                .u32(65536)
                .finish(),
        );
        assert!(count >= 0);
        assert_eq!(
            self.status(
                channel,
                Frame::request(op::CLOSE).u64(handle as u64).finish()
            ),
            0
        );
        Ok(data)
    }
    fn write_file(&mut self, channel: usize, path: &[u8], data: &[u8]) -> i64 {
        let handle = self.open(channel, 2 | 8 | 32, path);
        if handle < 0 {
            return handle;
        }
        let written = self.status(
            channel,
            Frame::request(op::WRITE_AT)
                .u64(handle as u64)
                .u64(0)
                .bytes(data)
                .finish(),
        );
        assert_eq!(written, data.len() as i64);
        self.status(
            channel,
            Frame::request(op::CLOSE).u64(handle as u64).finish(),
        )
    }
    fn names(&mut self, channel: usize, path: &[u8]) -> Result<Vec<Vec<u8>>, i64> {
        let (count, payload) =
            self.call(channel, Frame::request(op::READ_DIR).bytes(path).finish());
        if count < 0 {
            return Err(count);
        }
        let mut reader = Reader(&payload);
        let mut names = Vec::new();
        for _ in 0..count {
            let length = reader.u16().unwrap() as usize;
            names.push(reader.take(length).unwrap().to_vec());
            reader.take(crate::proto::ATTR_BYTES).unwrap();
        }
        Ok(names)
    }
    fn path_op(&mut self, channel: usize, code: u8, path: &[u8]) -> i64 {
        self.status(channel, Frame::request(code).bytes(path).finish())
    }
    fn rename(&mut self, channel: usize, from: &[u8], to: &[u8], noreplace: bool) -> i64 {
        let frame = Frame::request(op::RENAME)
            .u8(noreplace as u8)
            .u16(from.len() as u16)
            .bytes(from)
            .bytes(to);
        self.status(channel, frame.finish())
    }
}

fn names(list: &[&[u8]]) -> Vec<Vec<u8>> {
    list.iter().map(|name| name.to_vec()).collect()
}

/// A finished frame's body: what `dispatch` takes.
fn body(frame: &[u8]) -> &[u8] {
    &frame[proto::HEADER..frame.len() - proto::TRAILER]
}

#[test]
fn tmpdir_override_cannot_create_in_an_unmounted_existing_directory() {
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(h.bind(1, &[], &session_mounts(b"s1")), 0);
    let path = b"/ssh/std-tmpdir-7";
    assert_eq!(h.server.fs.stat(b"/ssh").unwrap().kind, Kind::Dir);
    // The helper uses write + create_new, exactly this request shape.
    assert_eq!(h.open(1, 2 | 16, path), status::NOT_FOUND);
    assert_eq!(h.server.fs.stat(path), Err(Error::NotFound));
    assert_eq!(h.read_all(CONTROL, b"/ssh/host_ed25519_seed").unwrap(), SEED);
    // A real owned scratch path is still writable under the same binding.
    assert!(h.open(1, 2 | 16, b"/tmp/s1/std-tmpdir-7") > 0);
}

#[test]
fn control_reads_the_host_key_and_sessions_never_see_it() {
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(
        h.read_all(CONTROL, b"/ssh/host_ed25519_seed").unwrap(),
        SEED
    );
    // The control channel cannot write even its own mounts.
    assert_eq!(
        h.open(CONTROL, 2, b"/ssh/host_ed25519_seed"),
        status::READ_ONLY
    );
    assert_eq!(h.bind(1, &[], &session_mounts(b"s1")), 0);
    for path in [
        &b"/ssh/host_ed25519_seed"[..],
        b"/home/operator/../../ssh/host_ed25519_seed",
        b"/tmp/s1/../../ssh/host_ed25519_seed",
        b"//ssh///host_ed25519_seed",
        b"/ssh",
    ] {
        assert_eq!(h.open(1, 1, path), status::NOT_FOUND, "{path:?}");
        assert_eq!(h.path_op(1, op::STAT, path), status::NOT_FOUND);
    }
    assert_eq!(h.names(1, b"/ssh"), Err(status::NOT_FOUND));
    assert_eq!(
        h.names(1, b"/").unwrap(),
        names(&[b"bin", b"etc", b"home", b"tmp"])
    );
    assert_eq!(h.names(1, b"/tmp").unwrap(), names(&[b"s1"]));
    assert_eq!(h.read_all(1, b"/etc/motd").unwrap(), b"hello\n");
    // A binding naming the reserved subtree, or all of `/`, is refused.
    for mounts in [
        vec![Mount::new(b"/ssh", false)],
        vec![Mount::new(b"/ssh/x", true)],
        vec![Mount::new(b"/", false)],
        vec![Mount::new(b"relative", true)],
        vec![Mount::new(b"/home/../ssh", false)],
    ] {
        assert_eq!(h.bind(2, &[], &mounts), status::INVALID);
    }
}

#[test]
fn a_session_writes_only_its_read_write_mounts() {
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(h.bind(1, &[], &session_mounts(b"s1")), 0);
    assert_eq!(h.write_file(1, b"/home/operator/notes", b"mine"), 0);
    assert_eq!(h.write_file(1, b"/tmp/s1/scratch", b"tmp"), 0);
    assert_eq!(h.path_op(1, op::MKDIR, b"/home/operator/dir"), 0);
    assert_eq!(
        h.rename(
            1,
            b"/home/operator/notes",
            b"/home/operator/dir/notes",
            true
        ),
        0
    );
    assert_eq!(h.read_all(1, b"/home/operator/dir/notes").unwrap(), b"mine");
    // Everything else is refused, and nothing changed.
    assert_eq!(h.write_file(1, b"/bin/ls", b"evil"), status::READ_ONLY);
    assert_eq!(h.write_file(1, b"/bin/new", b"evil"), status::READ_ONLY);
    assert_eq!(h.write_file(1, b"/etc/motd", b"evil"), status::READ_ONLY);
    // Outside every mount nothing exists, even beside a mount point.
    assert_eq!(h.write_file(1, b"/home/other", b"evil"), status::NOT_FOUND);
    assert_eq!(h.write_file(1, b"/rootfile", b"evil"), status::NOT_FOUND);
    assert_eq!(h.write_file(1, b"/tmp", b"evil"), status::READ_ONLY);
    assert_eq!(
        h.write_file(1, b"/ssh/host_ed25519_seed", b"evil"),
        status::NOT_FOUND
    );
    assert_eq!(h.path_op(1, op::UNLINK, b"/bin/ls"), status::READ_ONLY);
    assert_eq!(h.path_op(1, op::MKDIR, b"/var"), status::NOT_FOUND);
    assert_eq!(h.path_op(1, op::RMDIR, b"/home"), status::READ_ONLY);
    assert_eq!(h.path_op(1, op::RMDIR, b"/home/operator"), status::BUSY);
    assert_eq!(h.path_op(1, op::RMDIR, b"/tmp/s1"), status::BUSY);
    assert_eq!(
        h.rename(1, b"/home/operator/dir/notes", b"/bin/notes", false),
        status::READ_ONLY
    );
    assert_eq!(
        h.rename(1, b"/bin/ls", b"/home/operator/ls", false),
        status::READ_ONLY
    );
    assert_eq!(
        h.rename(1, b"/home/operator", b"/tmp/s1/op", false),
        status::BUSY
    );
    let set_ro = Frame::request(op::SET_READONLY_PATH)
        .u8(1)
        .bytes(b"/bin/ls")
        .finish();
    assert_eq!(h.status(1, set_ro), status::READ_ONLY);
    let ls = h.open(1, 1, b"/bin/ls");
    let write = Frame::request(op::WRITE_AT)
        .u64(ls as u64)
        .u64(0)
        .bytes(b"x")
        .finish();
    assert_eq!(h.status(1, write), status::DENIED);
    assert_eq!(h.read_all(1, b"/bin/ls").unwrap(), b"ELF ls");
    let mut fs = Fs::mount(disk.clone(), false).unwrap();
    let mut buffer = [0u8; 16];
    let handle = fs
        .open(
            b"/ssh/host_ed25519_seed",
            OpenFlags {
                read: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(fs.read_at(handle, 0, &mut buffer).unwrap(), 16);
    assert_eq!(&buffer, &SEED[..16]);
}

#[test]
fn two_sessions_share_one_coherent_namespace_with_separate_tables() {
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(h.bind(1, &[], &session_mounts(b"s1")), 0);
    assert_eq!(h.bind(2, &[], &session_mounts(b"s2")), 0);
    // Each session's tmp is its own.
    assert_eq!(h.names(1, b"/tmp").unwrap(), names(&[b"s1"]));
    assert_eq!(h.names(2, b"/tmp").unwrap(), names(&[b"s2"]));
    assert_eq!(h.write_file(2, b"/tmp/s1/intrude", b"x"), status::NOT_FOUND);
    // A write is visible to the other session at once.
    let handle = h.open(1, 2 | 8, b"/home/operator/shared");
    let write = |offset: u64, data: &[u8]| {
        Frame::request(op::WRITE_AT)
            .u64(handle as u64)
            .u64(offset)
            .bytes(data)
            .finish()
    };
    assert_eq!(h.status(1, write(0, b"aaaa")), 4);
    assert_eq!(h.read_all(2, b"/home/operator/shared").unwrap(), b"aaaa");
    // Overlapping writes: the later request wins for the bytes both cover.
    let other = h.open(2, 2, b"/home/operator/shared");
    let theirs = Frame::request(op::WRITE_AT)
        .u64(other as u64)
        .u64(2)
        .bytes(b"bbbb")
        .finish();
    assert_eq!(h.status(2, theirs), 4);
    assert_eq!(h.status(1, write(4, b"cc")), 2);
    assert_eq!(h.read_all(1, b"/home/operator/shared").unwrap(), b"aabbcc");
    // Handles are per channel: session 2 cannot use session 1's number.
    assert!(handle != other || handle == 1);
    let probe = Frame::request(op::READ_AT).u64(5).u64(0).u32(16).finish();
    assert_eq!(h.status(2, probe), status::BAD_HANDLE);
    // Competing create-new: exactly one wins.
    assert!(h.open(1, 2 | 16, b"/home/operator/race") > 0);
    assert_eq!(h.open(2, 2 | 16, b"/home/operator/race"), -17);
    // Competing rename onto one name: both succeed in order; the name ends
    // with the later one's file, and neither source remains.
    assert_eq!(h.write_file(1, b"/home/operator/one", b"from one"), 0);
    assert_eq!(h.write_file(2, b"/home/operator/two", b"from two"), 0);
    assert_eq!(
        h.rename(1, b"/home/operator/one", b"/home/operator/target", false),
        0
    );
    assert_eq!(
        h.rename(2, b"/home/operator/two", b"/home/operator/target", false),
        0
    );
    assert_eq!(
        h.read_all(1, b"/home/operator/target").unwrap(),
        b"from two"
    );
    assert_eq!(h.open(2, 1, b"/home/operator/one"), status::NOT_FOUND);
    // No-clobber rename refuses deterministically.
    assert_eq!(h.write_file(1, b"/home/operator/three", b"3"), 0);
    assert_eq!(
        h.rename(1, b"/home/operator/three", b"/home/operator/target", true),
        -17
    );
}

#[test]
fn bindings_need_quiescent_channels_and_release_withdraws_authority() {
    let disk = image();
    let mut h = Harness::new(&disk);
    // Before binding, a slot is served nothing.
    assert_eq!(h.open(1, 1, b"/bin/ls"), status::DENIED);
    assert_eq!(h.bind(1, &[], &session_mounts(b"s1")), 0);
    assert_eq!(h.bind(1, &[], &session_mounts(b"s1")), status::BUSY);
    // Only the control channel binds.
    let frame = Frame::request(op::BIND)
        .u8(2)
        .u8(0)
        .mounts(&session_mounts(b"x"))
        .finish();
    assert_eq!(h.status(1, frame), status::DENIED);
    assert_eq!(h.bind(0, &[], &session_mounts(b"x")), status::INVALID);
    assert_eq!(h.bind(7, &[], &session_mounts(b"x")), status::INVALID);
    // A slot some earlier holder still holds, or with a reply unread, is
    // refused.
    h.pipes = |_| {
        Some(PipeState {
            request_available: 0,
            request_writers: 2,
            reply_available: 0,
            reply_readers: 1,
        })
    };
    assert_eq!(h.bind(2, &[], &session_mounts(b"s2")), status::BUSY);
    h.pipes = |_| {
        Some(PipeState {
            request_available: 0,
            request_writers: 1,
            reply_available: 3,
            reply_readers: 1,
        })
    };
    assert_eq!(h.bind(2, &[], &session_mounts(b"s2")), status::BUSY);
    h.pipes = quiet;
    // Release closes the session's files (committing them) and leaves the
    // slot answering nothing.
    let handle = h.open(1, 2 | 8, b"/home/operator/kept");
    let write = Frame::request(op::WRITE_AT)
        .u64(handle as u64)
        .u64(0)
        .bytes(b"kept")
        .finish();
    assert_eq!(h.status(1, write), 4);
    h.server.resets.clear();
    assert_eq!(
        h.status(CONTROL, Frame::request(op::RELEASE).u8(1).finish()),
        1
    );
    // Nothing already sent on the channel is discarded by the release.
    assert!(h.server.resets.is_empty());
    assert_eq!(h.open(1, 1, b"/home/operator/kept"), status::DENIED);
    // Still read (and refused) while an earlier holder may be writing, until
    // only the keeper holds it.
    assert!(h.server.active(1) && h.server.draining(1));
    h.server.settle(
        1,
        Some(PipeState {
            request_available: 0,
            request_writers: 2,
            reply_available: 0,
            reply_readers: 2,
        }),
    );
    assert!(h.server.draining(1));
    h.server.settle(1, quiet(1));
    assert!(!h.server.active(1));
    assert_eq!(
        h.status(CONTROL, Frame::request(op::RELEASE).u8(1).finish()),
        status::INVALID
    );
    let fs = Fs::mount(disk.clone(), false).unwrap();
    assert_eq!(fs.stat(b"/home/operator/kept").unwrap().size, 4);
    // The slot binds again; what predates the new binding is discarded.
    assert_eq!(h.bind(1, &[], &session_mounts(b"s3")), 0);
    assert_eq!(h.server.resets, vec![1]);
    assert_eq!(h.read_all(1, b"/home/operator/kept").unwrap(), b"kept");
}

#[test]
fn production_channel_table_refuses_full_and_out_of_range_bind_then_reuses_slot() {
    let disk = image();
    // Production has one control channel and ten client channels.
    let mut h = Harness {
        server: Server::new(
            Fs::mount(disk.clone(), true).unwrap(),
            10,
            vec![Mount::new(b"/ssh", false), Mount::new(b"/bin", false)],
        ),
        pipes: quiet,
        now: 1,
    };
    assert_eq!(h.server.channels(), 11);
    for slot in 1..=10 {
        let name = format!("slot-{slot}");
        assert_eq!(h.bind(slot, &[], &session_mounts(name.as_bytes())), 0);
    }
    assert_eq!(h.server.capacity(), (10, 0, 0));

    let before = h.server.capacity();
    let resets = h.server.resets.clone();
    let objects = h.server.fs.object_count();
    let events = h.server.events.len();
    assert_eq!(h.bind(1, &[], &session_mounts(b"occupied")), status::BUSY);
    assert_eq!(h.server.events.len(), events + 1);
    assert_eq!(
        h.server.events.last(),
        Some(&crate::Event::BindRefused {
            slot: 1,
            status: status::BUSY,
        })
    );
    assert_eq!(
        h.bind(11, &[], &session_mounts(b"out-of-range")),
        status::INVALID
    );
    assert_eq!(h.server.events.len(), events + 1);
    assert_eq!(h.server.capacity(), before);
    assert_eq!(h.server.resets, resets);
    assert_eq!(h.server.fs.object_count(), objects);
    assert!((1..=10).all(|slot| h.server.active(slot)));

    h.server.resets.clear();
    assert_eq!(
        h.status(CONTROL, Frame::request(op::RELEASE).u8(10).finish()),
        0
    );
    assert!(h.server.draining(10));
    assert_eq!(h.server.capacity(), (9, 0, 1));
    assert!(h.server.settle(10, quiet(10)));
    assert!(!h.server.active(10));
    assert_eq!(h.bind(10, &[], &session_mounts(b"reused")), 0);
    assert_eq!(h.server.resets, vec![10]);
    assert_eq!(h.server.capacity(), (10, 0, 0));
}

#[derive(Clone)]
struct ReleaseWriteFailureDisk {
    disk: Disk,
    fail_next_write: Rc<Cell<bool>>,
    failures: Rc<Cell<usize>>,
}

impl Device for ReleaseWriteFailureDisk {
    fn sectors(&self) -> u64 {
        self.disk.sectors()
    }
    fn read(&mut self, sector: u64, buffer: &mut [u8; SECTOR]) -> Result<(), Error> {
        self.disk.read(sector, buffer)
    }
    fn write(&mut self, sector: u64, buffer: &[u8; SECTOR]) -> Result<(), Error> {
        if self.fail_next_write.replace(false) {
            self.failures.set(self.failures.get() + 1);
            return Err(Error::Device(status::IO));
        }
        self.disk.write(sector, buffer)
    }
    fn flush(&mut self) -> Result<(), Error> {
        self.disk.flush()
    }
}

#[test]
fn release_cleanup_write_failure_is_reported_before_success_event() {
    let disk = image();
    let fail_next_write = Rc::new(Cell::new(false));
    let failures = Rc::new(Cell::new(0));
    let device = ReleaseWriteFailureDisk {
        disk: disk.clone(),
        fail_next_write: fail_next_write.clone(),
        failures: failures.clone(),
    };
    let fs = Fs::mount(device, true).unwrap();
    let mut server = Server::new(fs, 6, vec![Mount::new(b"/ssh", false)]);
    let bind = Frame::request(op::BIND)
        .u8(1)
        .u8(0)
        .mounts(&session_mounts(b"release-error"))
        .finish();
    let reply = server.dispatch(CONTROL, body(&bind), &quiet, 1);
    assert_eq!(Reader(&reply[proto::HEADER..]).i64(), Some(0));
    assert!(
        Fs::mount(disk.clone(), false)
            .unwrap()
            .stat(b"/tmp/release-error")
            .is_ok()
    );

    server.events.clear();
    fail_next_write.set(true);
    let release = Frame::request(op::RELEASE).u8(1).finish();
    let reply = server.dispatch(CONTROL, body(&release), &quiet, 2);
    assert_eq!(Reader(&reply[proto::HEADER..]).i64(), Some(status::IO));
    assert_eq!(failures.get(), 1, "cleanup commit reached the device");
    assert!(server.events.is_empty(), "no successful RELEASE event");
    assert!(server.draining(1), "the old channel is not newly bound");
    assert!(
        Fs::mount(disk, false)
            .unwrap()
            .stat(b"/tmp/release-error")
            .is_ok(),
        "failed cleanup was not committed"
    );
}

#[test]
fn release_with_already_absent_scratch_completes_successfully() {
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(h.bind(1, &[], &session_mounts(b"release-absent")), 0);
    // This local substitution removes the declared scratch directory
    // before RELEASE, exercising its NotFound-as-already-clean branch.
    assert_eq!(h.server.fs.remove_tree(b"/tmp/release-absent", true), Ok(1));
    assert_eq!(
        h.server.fs.stat(b"/tmp/release-absent"),
        Err(Error::NotFound)
    );
    h.server.events.clear();
    assert_eq!(
        h.status(CONTROL, Frame::request(op::RELEASE).u8(1).finish()),
        0
    );
    assert_eq!(
        h.server.events,
        vec![crate::Event::Released {
            slot: 1,
            closed: 0,
            scratch: 0
        }]
    );
}

#[test]
fn a_session_mount_list_naming_the_recovery_state_is_refused_at_bind() {
    let disk = image();
    let mut server = server(&disk);
    for state in [b"/var/state".as_slice(), b"/var/state/recovery", b"/var/state/facts", b"/var/state.new",
        b"/var/recovery.guard", b"/var/recovery.guard/child", b"/var/recovery.resume",
        b"/var/recovery.resume/x", b"/var"] {
        let mut mounts = session_mounts(b"one");
        mounts.push(Mount::new(state, false));
        let frame = Frame::request(op::BIND).u8(1).u8(0).mounts(&mounts).finish();
        let reply = server.dispatch(CONTROL, body(&frame), &quiet, 1);
        assert_eq!(Reader(&reply[proto::HEADER..]).i64(), Some(status::INVALID), "{}", core::str::from_utf8(state).unwrap());
        assert!(!server.active(1));
    }
}

#[test]
fn queued_bind_refuses_departed_keeper_before_any_slot_sample() {
    let disk = image();
    let mut server = server(&disk);
    let reads = Cell::new(0);
    let pipes = |channel: usize| {
        reads.set(reads.get() + 1);
        Some(PipeState {
            request_available: 0,
            request_writers: u64::from(channel != CONTROL),
            reply_available: 0,
            reply_readers: 1,
        })
    };
    let frame = Frame::request(op::BIND)
        .u8(1)
        .u8(0)
        .mounts(&session_mounts(b"old-sole"))
        .finish();
    let reply = server.dispatch(CONTROL, body(&frame), &pipes, 1);
    assert_eq!(Reader(&reply[proto::HEADER..]).i64(), Some(status::BUSY));
    assert_eq!(
        reads.get(),
        1,
        "a dead keeper must fail before slot sampling"
    );
    assert!(!server.active(1));
    assert!(server.resets.is_empty());
}

#[test]
fn queued_bind_refuses_old_holder_if_keeper_departs_during_samples() {
    let disk = image();
    let mut server = server(&disk);
    let control_reads = Cell::new(0);
    let pipes = |channel: usize| {
        if channel == CONTROL {
            let previous = control_reads.get();
            control_reads.set(previous + 1);
            return Some(PipeState {
                request_available: 0,
                request_writers: u64::from(previous == 0),
                reply_available: 0,
                reply_readers: 1,
            });
        }
        // The first control sample saw sshd alive. It departs just before
        // this slot sample, leaving an older process as the sole endpoint
        // holder. Count one no longer identifies the keeper.
        Some(PipeState {
            request_available: 0,
            request_writers: 1,
            reply_available: 0,
            reply_readers: 1,
        })
    };
    let frame = Frame::request(op::BIND)
        .u8(1)
        .u8(0)
        .mounts(&session_mounts(b"old-holder"))
        .finish();
    let reply = server.dispatch(CONTROL, body(&frame), &pipes, 1);
    assert_eq!(Reader(&reply[proto::HEADER..]).i64(), Some(status::BUSY));
    assert_eq!(control_reads.get(), 2, "the final writer check must run");
    assert!(!server.active(1));
    assert!(server.resets.is_empty());
    assert_eq!(
        server.events,
        vec![crate::Event::BindRefused {
            slot: 1,
            status: status::BUSY,
        }]
    );
    let open = Frame::request(op::OPEN)
        .u32(1)
        .bytes(b"/home/operator/file")
        .finish();
    let denied = server.dispatch(1, body(&open), &pipes, 2);
    assert_eq!(Reader(&denied[proto::HEADER..]).i64(), Some(status::DENIED));
}

#[test]
fn bind_accepts_live_keeper_without_old_holder() {
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(h.bind(1, &[], &session_mounts(b"live-keeper")), 0);
    assert!(h.server.active(1));
    assert!(matches!(
        h.server.events[..],
        [crate::Event::Bound { slot: 1, .. }]
    ));
    assert!(h.read_all(1, b"/bin/ls").is_ok());
}

#[derive(Clone)]
struct KeeperDepartureDisk {
    disk: Disk,
    keeper_alive: Rc<Cell<bool>>,
    prep_writes: Rc<Cell<usize>>,
}

impl Device for KeeperDepartureDisk {
    fn sectors(&self) -> u64 {
        self.disk.sectors()
    }
    fn read(&mut self, sector: u64, buffer: &mut [u8; SECTOR]) -> Result<(), Error> {
        self.disk.read(sector, buffer)
    }
    fn write(&mut self, sector: u64, buffer: &[u8; SECTOR]) -> Result<(), Error> {
        self.prep_writes.set(self.prep_writes.get() + 1);
        self.keeper_alive.set(false);
        self.disk.write(sector, buffer)
    }
    fn flush(&mut self) -> Result<(), Error> {
        self.disk.flush()
    }
}

#[test]
fn bind_rechecks_keeper_after_directory_preparation() {
    let disk = image();
    let keeper_alive = Rc::new(Cell::new(true));
    let prep_writes = Rc::new(Cell::new(0));
    let device = KeeperDepartureDisk {
        disk,
        keeper_alive: keeper_alive.clone(),
        prep_writes: prep_writes.clone(),
    };
    let fs = Fs::mount(device, true).unwrap();
    let mut server = Server::new(fs, 6, vec![Mount::new(b"/ssh", false)]);
    // Ignore any initialization I/O. The first directory-preparation write
    // after the initial pipe samples terminates the keeper in this fixture.
    prep_writes.set(0);
    keeper_alive.set(true);
    let control_reads = Cell::new(0);
    let pipes = |channel: usize| {
        if channel == CONTROL {
            control_reads.set(control_reads.get() + 1);
            Some(PipeState {
                request_available: 0,
                request_writers: u64::from(keeper_alive.get()),
                reply_available: 0,
                reply_readers: 1,
            })
        } else {
            Some(PipeState {
                request_available: 0,
                request_writers: 1,
                reply_available: 0,
                reply_readers: 1,
            })
        }
    };
    let frame = Frame::request(op::BIND)
        .u8(1)
        .u8(0)
        .mounts(&session_mounts(b"during-prep"))
        .finish();
    let reply = server.dispatch(CONTROL, body(&frame), &pipes, 1);
    assert!(
        prep_writes.get() > 0,
        "directory preparation was not exercised"
    );
    assert_eq!(Reader(&reply[proto::HEADER..]).i64(), Some(status::BUSY));
    assert_eq!(control_reads.get(), 2, "the final writer check must run");
    assert!(!server.active(1));
    assert!(server.resets.is_empty());
    assert_eq!(
        server.events,
        vec![crate::Event::BindRefused {
            slot: 1,
            status: status::BUSY,
        }]
    );
}

#[test]
fn legacy_derivation_refuses_file_replacement_mounts() {
    let mut h = Harness::new(&image());
    assert_eq!(h.bind(1, &[3], &session_mounts(b"s1")), 0);
    assert_eq!(h.write_file(1, b"/home/operator/target", b"old"), 0);
    h.pipes = |_| Some(PipeState {
        request_available: 0, request_writers: 2, reply_available: 0, reply_readers: 2,
    });
    let derive = Frame::request(op::DERIVE).u8(1).u8(derive::LIST).mounts(&[
        Mount::replace_file(b"/home/operator/target"),
        Mount::new(b"/tmp/s1", true),
    ]).finish();
    assert_eq!(h.status(1, derive), status::DENIED);
    assert_eq!(h.read_all(3, b"/home/operator/target"), Err(status::DENIED));
}

#[test]
fn accounted_replacement_uses_the_registered_lease_and_refuses_readonly_derivation() {
    use crate::lease_request::Policy;

    let disk = image();
    let mut h = Harness { server: lease_server(&disk), pipes: quiet, now: 1 };
    h.server.enable_lease_mode().unwrap();
    let parent = lease_observation(0, 100, 11, 12, None);
    let root_replacement = vec![Mount::replace_file(b"/var/log/journal/current")];
    assert!(h.server.lease_mounts(CONTROL, None, &Policy::Root(root_replacement.clone())).is_err());
    assert!(h.server.install_lease(parent, root_replacement).is_err());
    let ceiling = vec![
        Mount::new(b"/home/operator", true),
        Mount::new(b"/home/operator/locked", false),
        Mount::new(b"/tmp/session-1", true),
    ];
    h.server.install_lease(parent, ceiling).unwrap();
    h.server.prepare_lease(parent.reference()).unwrap();
    h.server.activate_lease(lease_committed(parent)).unwrap();
    let target = b"/home/operator/target";
    let sibling = b"/home/operator/sibling";
    let protected = b"/home/operator/locked/target";
    let stage = b"/tmp/session-1/pkg";
    let temporary = b"/tmp/session-1/pkg/new";
    assert_eq!(h.write_file(1, target, b"old"), 0);
    assert_eq!(h.write_file(1, sibling, b"unchanged"), 0);
    assert_eq!(h.path_op(1, op::MKDIR, stage), 0);

    let child = lease_observation(1, 101, 12, 13, Some(parent.reference()));
    let unowned = vec![Mount::replace_file(protected)];
    assert_eq!(
        h.server.lease_mounts(1, Some(parent.reference()), &Policy::Mounts(unowned.clone())),
        Err(status::DENIED)
    );
    assert_eq!(h.server.install_lease(child, unowned), Err(status::DENIED));
    let granted = vec![Mount::replace_file(target), Mount::new(stage, true)];
    let selected = h.server.lease_mounts(1, Some(parent.reference()), &Policy::Mounts(granted)).unwrap();
    h.server.install_lease(child, selected).unwrap();
    h.server.prepare_lease(child.reference()).unwrap();
    h.server.activate_lease(lease_committed(child)).unwrap();
    assert_eq!(h.write_file(2, temporary, b"new"), 0);
    assert_eq!(h.rename(2, temporary, sibling, false), status::NOT_FOUND);
    assert_eq!(h.rename(2, temporary, target, true), status::DENIED);
    assert_eq!(h.rename(2, temporary, target, false), 0);
    assert_eq!(h.read_all(1, target).unwrap(), b"new");
    assert_eq!(h.read_all(1, sibling).unwrap(), b"unchanged");
    assert!(h.server.lease_mounts(2, Some(child.reference()),
        &Policy::Mounts(vec![Mount::new(target, false)])).is_err());
    assert_eq!(h.server.lease_mounts(2, Some(child.reference()), &Policy::ReadOnly),
        Ok(vec![Mount::new(stage, false)]));
    assert_eq!(h.path_op(1, op::UNLINK, target), 0);
    assert_eq!(h.path_op(1, op::MKDIR, target), 0);
    assert_eq!(h.write_file(1, b"/home/operator/target/hidden", b"private"), 0);
    assert_eq!(h.names(2, target), Err(status::DENIED));
    assert_eq!(h.read_all(2, b"/home/operator/target/hidden"), Err(status::NOT_FOUND));
    assert_eq!(h.server.fence_lease(child.reference()), Ok(true));
    assert_eq!(h.rename(2, temporary, target, false), status::DENIED);
}

#[test]
fn nested_mounts_pin_rename_endpoints_and_rmdir() {
    // A mount can name a currently absent subtree. Its namespace anchor
    // remains pinned, whether the nested mount is read-only or writable.
    // Writable bindings create their mount paths; absent mounts are read-only.
    for (writable, exists) in [(false, false), (false, true), (true, true)] {
        let disk = image();
        let mut h = Harness::new(&disk);
        assert_eq!(h.bind(1, &[], &session_mounts(b"s1")), 0);
        assert_eq!(h.path_op(1, op::MKDIR, b"/home/operator/a"), 0);
        assert_eq!(h.path_op(1, op::MKDIR, b"/home/operator/z"), 0);
        if exists {
            assert_eq!(h.path_op(1, op::MKDIR, b"/home/operator/a/b"), 0);
        }
        assert_eq!(h.bind(2, &[], &[
            Mount::new(b"/home/operator", true),
            Mount::new(b"/home/operator/a/b", writable),
        ]), 0);
        for noreplace in [false, true] {
            assert_eq!(h.rename(2, b"/home/operator/a", b"/home/operator/moved", noreplace), status::BUSY);
            assert_eq!(h.rename(2, b"/home/operator/z", b"/home/operator/a", noreplace), status::BUSY);
            // Both endpoints are normalized before checking ancestry.
            assert_eq!(h.rename(2, b"/home/operator/z/../a/.", b"/home/operator/moved", noreplace), status::BUSY);
            assert_eq!(h.rename(2, b"/home/operator/z", b"/home/operator/z/../a/.", noreplace), status::BUSY);
        }
        assert_eq!(h.path_op(2, op::RMDIR, b"/home/operator/a"), status::BUSY);
        assert_eq!(h.names(2, b"/home/operator").unwrap(), names(&[b"a", b"z"]));
    }
}

#[test]
fn nested_readonly_mount_does_not_freeze_writable_siblings() {
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(h.bind(1, &[], &session_mounts(b"s1")), 0);
    for path in [b"/home/operator/a".as_slice(), b"/home/operator/a/b", b"/home/operator/a/beside"] {
        assert_eq!(h.path_op(1, op::MKDIR, path), 0);
    }
    assert_eq!(h.write_file(1, b"/home/operator/a/b/secret", b"orig"), 0);
    assert_eq!(h.bind(2, &[], &[
        Mount::new(b"/home/operator", true),
        Mount::new(b"/home/operator/a/b", false),
    ]), 0);
    assert_eq!(h.write_file(2, b"/home/operator/a/b/secret", b"changed"), status::READ_ONLY);
    assert_eq!(h.rename(2, b"/home/operator/a/b", b"/home/operator/b", false), status::READ_ONLY);
    assert_eq!(h.path_op(2, op::RMDIR, b"/home/operator/a/b"), status::READ_ONLY);
    // A byte prefix is not a path ancestor; ordinary siblings still move.
    assert_eq!(h.rename(2, b"/home/operator/a/beside", b"/home/operator/a/beside2", false), 0);
    assert_eq!(h.path_op(2, op::RMDIR, b"/home/operator/a/beside2"), 0);
    assert_eq!(h.write_file(2, b"/home/operator/a/sibling", b"ok"), 0);
    assert_eq!(h.rename(2, b"/home/operator/a/sibling", b"/home/operator/a/other", false), 0);
    assert_eq!(h.read_all(2, b"/home/operator/a/other").unwrap(), b"ok");
    assert_eq!(h.read_all(2, b"/home/operator/a/b/secret").unwrap(), b"orig");
}

#[test]
fn deep_mount_ancestors_and_absent_destinations_stay_pinned() {
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(h.bind(1, &[], &session_mounts(b"s1")), 0);
    for path in [b"/home/operator/a".as_slice(), b"/home/operator/a/b", b"/home/operator/a/b/c", b"/home/operator/z"] {
        assert_eq!(h.path_op(1, op::MKDIR, path), 0);
    }
    assert_eq!(h.bind(2, &[], &[
        Mount::new(b"/home/operator", true),
        Mount::new(b"/home/operator/a/b/c", false),
        Mount::new(b"/home/operator/q/r", false),
    ]), 0);
    for from in [b"/home/operator/a".as_slice(), b"/home/operator/a/b", b"//home//operator/a/", b"//home//operator/a//b//"] {
        assert_eq!(h.rename(2, from, b"/home/operator/moved", false), status::BUSY);
        assert_eq!(h.path_op(2, op::RMDIR, from), status::BUSY);
    }
    for to in [b"/home/operator/q".as_slice(), b"//home//operator//q//"] {
        assert_eq!(h.rename(2, b"/home/operator/z", to, false), status::BUSY);
    }
    assert_eq!(h.names(2, b"/home/operator").unwrap(), names(&[b"a", b"z"]));
}

#[test]
fn a_derived_list_cannot_drop_a_parents_readonly_carveout() {
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(h.bind(1, &[], &session_mounts(b"seed")), 0);
    assert_eq!(h.path_op(1, op::MKDIR, b"/home/operator/a"), 0);
    assert_eq!(h.path_op(1, op::MKDIR, b"/home/operator/a/b"), 0);
    assert_eq!(h.write_file(1, b"/home/operator/a/b/secret", b"orig"), 0);
    assert_eq!(h.bind(3, &[4], &[
        Mount::new(b"/home/operator", true),
        Mount::new(b"/home/operator/a/b", false),
    ]), 0);
    assert_eq!(h.write_file(3, b"/home/operator/a/b/secret", b"parent"), status::READ_ONLY);
    h.pipes = |_| Some(PipeState {
        request_available: 0, request_writers: 2, reply_available: 0, reply_readers: 2,
    });
    let derive = |mounts: &[Mount]| Frame::request(op::DERIVE)
        .u8(1).u8(derive::LIST).mounts(mounts).finish();
    assert_eq!(h.status(3, derive(&[Mount::new(b"/home/operator", true)])), status::DENIED);
    assert_eq!(h.write_file(4, b"/home/operator/a/b/secret", b"child"), status::DENIED);
    assert_eq!(h.read_all(3, b"/home/operator/a/b/secret").unwrap(), b"orig");
}

#[test]
fn derived_lists_compare_effective_access_across_nested_mounts() {
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(h.bind(1, &[3], &[
        Mount::new(b"/home/operator", true),
        Mount::new(b"/home/operator/a/b", false),
        Mount::new(b"/home/operator/a/b/write", true),
    ]), 0);
    h.pipes = |_| Some(PipeState {
        request_available: 0, request_writers: 2, reply_available: 0, reply_readers: 2,
    });
    let derive = |mounts: &[Mount]| Frame::request(op::DERIVE)
        .u8(1).u8(derive::LIST).mounts(mounts).finish();
    // A wider read-only overlay may replace the exact carve-out. A child
    // may retain a nested writable island the parent really has.
    let narrowed = [
        Mount::new(b"/home/operator", true),
        Mount::new(b"/home/operator/a", false),
        Mount::new(b"/home/operator/a/b/write", true),
    ];
    assert_eq!(h.status(1, derive(&narrowed)), 0);
    assert_eq!(h.write_file(3, b"/home/operator/a/b/write/ok", b"ok"), 0);
    assert_eq!(h.write_file(3, b"/home/operator/a/b/secret", b"no"), status::READ_ONLY);
    for wider in [
        vec![Mount::new(b"/home/operator", true)],
        vec![Mount::new(b"/home/operator/a", true)],
        vec![Mount::new(b"/home/operator/a/b/secret", true)],
        vec![Mount::new(b"/home/operator", false), Mount::new(b"/home/operator/a/b", true)],
        vec![Mount::new(b"/home", false)],
    ] {
        assert_eq!(h.status(1, derive(&wider)), status::DENIED);
        // A refused replacement must not reset the old binding.
        assert_eq!(h.read_all(3, b"/home/operator/a/b/write/ok").unwrap(), b"ok");
        assert_eq!(h.write_file(3, b"/home/operator/a/b/secret", b"no"), status::READ_ONLY);
    }
    for allowed in [
        vec![Mount::new(b"/home/operator", false)],
        vec![Mount::new(b"/home/operator/a/b/write", true)],
        vec![Mount::new(b"/home/operator/a/beside", true)],
        vec![Mount::new(b"/home/operator/a/b", false), Mount::new(b"/home/operator", true)],
        vec![],
    ] {
        assert_eq!(h.status(1, derive(&allowed)), 0);
    }
}

#[test]
fn access_run_parser_preserves_argv_and_refuses_upgrade_or_missing_narrowing() {
    let run = access::parse_run(&["--ro", "project", "--", "cat", "one", "--rw", "two"]).unwrap();
    assert_eq!(run.program, "cat");
    assert_eq!(run.args, ["one", "--rw", "two"]);
    assert_eq!(run.selections, [access::Selection::ReadOnly("project".into())]);
    assert_eq!(access::program_path("cat"), "/bin/cat");
    assert_eq!(access::program_path("/bin/cat"), "/bin/cat");
    assert_eq!(access::program_path("tools/cat"), "tools/cat");
    for args in [
        vec!["--rw", "/home/operator", "--", "cat"],
        vec!["--ro", "/home/operator", "cat"],
        vec!["--ro", "/home/operator", "--"],
        vec!["--", "cat"],
        vec!["--hide"],
        vec!["--unknown", "x", "--", "cat"],
    ] {
        assert!(access::parse_run(&args).is_err(), "accepted {args:?}");
    }
}

#[test]
fn access_run_can_select_only_one_directory_with_inherited_access() {
    let parent = [
        Mount::new(b"/bin", false),
        Mount::new(b"/share", false),
        Mount::new(b"/home/operator", true),
        Mount::new(b"/home/operator/doom-dos/protected", false),
    ];
    let game = access::parse_run(&["--only", "/home/operator/game", "--", "dosbox"]).unwrap();
    let child = access::narrow(&parent, &game.selections, "/").unwrap();
    assert_eq!(child, [Mount::new(b"/home/operator/game", true)]);
    assert_eq!(
        access::visibility(&child, b"/home/operator/game/SMMU.CFG"),
        access::Visibility::ReadWrite
    );
    assert_eq!(
        access::visibility(&child, b"/home/operator/private"),
        access::Visibility::Hidden
    );
    assert_eq!(
        access::visibility(&child, b"/bin/dosbox"),
        access::Visibility::Hidden
    );
    let shared = access::parse_run(&["--only", "/share/data", "--", "dosbox"]).unwrap();
    assert_eq!(
        access::narrow(&parent, &shared.selections, "/").unwrap(),
        [Mount::new(b"/share/data", false)]
    );
    let wider = access::parse_run(&["--only", "/home/operator/doom-dos", "--", "dosbox"]).unwrap();
    assert!(access::narrow(&parent, &wider.selections, "/").is_err());
    let ancestor = access::parse_run(&["--only", "/home", "--", "dosbox"]).unwrap();
    assert!(access::narrow(&parent, &ancestor.selections, "/").is_err());
    assert!(access::parse_run(&["--only", "/share", "--ro", "/bin", "--", "dosbox"]).is_err());
}

#[test]
fn access_normalizes_and_projects_longest_path_visibility() {
    assert_eq!(access::normalize("a/./b/../c", "/home/operator").unwrap(), b"/home/operator/a/c");
    assert_eq!(access::normalize("/a//b/", "/ignored").unwrap(), b"/a/b");
    assert!(access::normalize("", "/home/operator").is_err());
    let mounts = [
        Mount::new(b"/home/operator", true),
        Mount::new(b"/home/operator/private", false),
        Mount::new(b"/bin", false),
    ];
    assert_eq!(access::visibility(&mounts, b"/home/operator/private/f"), access::Visibility::ReadOnly);
    assert_eq!(access::visibility(&mounts, b"/home/operator/other"), access::Visibility::ReadWrite);
    assert_eq!(access::visibility(&mounts, b"/home"), access::Visibility::TraverseOnly);
    assert_eq!(access::visibility(&mounts, b"/etc"), access::Visibility::Hidden);
    assert_eq!(access::visibility(&mounts, b"/home/operator/privateer"), access::Visibility::ReadWrite);
    let shown = access::render_mounts(&mounts);
    assert!(shown.contains("source: FSD MOUNTS on this process's own channel"));
    assert!(shown.contains("scope: this process only; longest normalized mount path wins"));
    assert!(shown.contains("object-read-only: separate per-object flag; use access show PATH"));
    assert!(shown.contains("visible-ancestor: /\n"), "{shown}");
    assert!(shown.contains("visible-ancestor: /home\n"), "{shown}");
    assert!(!shown.contains("visible-ancestor: /home/operator\n"), "{shown}");
    assert!(shown.contains("hidden: paths outside listed mounts and these ancestor directories"), "{shown}");
    let nested = shown.find("/home/operator/private ro").unwrap();
    let outer = shown.find("/home/operator rw").unwrap();
    assert!(nested < outer, "path precedence was not visible:\n{shown}");
}

#[test]
fn access_read_only_narrows_the_whole_region_and_preserves_siblings() {
    let parent = vec![
        Mount::new(b"/home/operator", true),
        Mount::new(b"/home/operator/a/b", false),
        Mount::new(b"/home/operator/a/b/write", true),
        Mount::new(b"/bin", false),
    ];
    let selections = [access::Selection::ReadOnly("/home/operator/a".into())];
    let child = access::narrow(&parent, &selections, "/").unwrap();
    assert_eq!(access::visibility(&child, b"/home/operator/a/b/write/f"), access::Visibility::ReadOnly);
    assert_eq!(access::visibility(&child, b"/home/operator/a/other"), access::Visibility::ReadOnly);
    assert_eq!(access::visibility(&child, b"/home/operator/sibling"), access::Visibility::ReadWrite);
    assert_eq!(access::visibility(&child, b"/bin/cat"), access::Visibility::ReadOnly);
    assert_eq!(child.len(), 5);
    assert!(child.iter().all(|mount| mount.path != b"/home/operator/a/b/write" || !mount.writable));

    let root = access::narrow(&parent, &[access::Selection::ReadOnly("/".into())], "/").unwrap();
    assert!(root.iter().all(|mount| !mount.writable));
}

#[test]
fn access_hide_removes_only_a_representable_top_level_mount_region() {
    let parent = vec![
        Mount::new(b"/home/operator", true),
        Mount::new(b"/home/operator/private", false),
        Mount::new(b"/bin", false),
    ];
    let child = access::narrow(&parent, &[access::Selection::Hide("/home/operator".into())], "/").unwrap();
    assert_eq!(child, [Mount::new(b"/bin", false)]);
    for path in ["/home/operator/private", "/home", "/etc"] {
        assert!(access::narrow(&parent, &[access::Selection::Hide(path.into())], "/").is_err(), "hid unsupported {path}");
    }
    let covered = [Mount::new(b"/home", true), Mount::new(b"/home/operator", true)];
    assert!(access::narrow(&covered, &[access::Selection::Hide("/home/operator".into())], "/").is_err());
    let hidden = access::narrow(&parent, &[access::Selection::Hide("/".into())], "/").unwrap();
    assert!(hidden.is_empty());
}

#[test]
fn access_narrowing_refuses_hidden_paths_and_mount_list_overflow() {
    let parent = [Mount::new(b"/bin", false)];
    for selection in [access::Selection::ReadOnly("/etc".into()), access::Selection::Hide("/etc".into())] {
        assert!(access::narrow(&parent, &[selection], "/").is_err());
    }
    let parent: Vec<Mount> = (0..proto::MAX_MOUNTS)
        .map(|index| Mount::new(format!("/m{index}").as_bytes(), true))
        .collect();
    let error = access::narrow(&parent, &[access::Selection::ReadOnly("/m0/new".into())], "/").unwrap_err();
    assert!(error.contains("at most 8"), "{error}");
}

#[test]
fn access_fsd_read_only_child_enforces_write_and_rename_denial_without_parent_or_sibling_change() {
    let disk = image();
    let mut h = Harness::new(&disk);
    let parent = vec![Mount::new(b"/home/operator", true), Mount::new(b"/bin", false)];
    assert_eq!(h.bind(1, &[2], &parent), 0);
    assert_eq!(h.bind(3, &[4], &parent), 0);
    assert_eq!(h.path_op(1, op::MKDIR, b"/home/operator/cports"), 0);
    assert_eq!(h.path_op(1, op::MKDIR, b"/home/operator/cports/posix"), 0);
    assert_eq!(h.write_file(1, b"/home/operator/cports/posix/access", b"parent-before"), 0);
    let child = access::narrow(&parent, &[access::Selection::ReadOnly("/home/operator/cports".into())], "/").unwrap();
    let derive = Frame::request(op::DERIVE).u8(1).u8(derive::LIST).mounts(&child).finish();
    assert_eq!(h.status(1, derive), 0);
    assert_eq!(h.read_all(2, b"/home/operator/cports/posix/access").unwrap(), b"parent-before");
    assert_eq!(h.write_file(2, b"/home/operator/cports/posix/access", b"child"), status::READ_ONLY);
    assert_eq!(h.rename(2, b"/home/operator/cports/posix/access", b"/home/operator/cports/posix/moved", false), status::READ_ONLY);
    assert_eq!(h.read_all(1, b"/home/operator/cports/posix/access").unwrap(), b"parent-before");
    assert_eq!(h.write_file(1, b"/home/operator/cports/posix/access", b"parent-after"), 0);
    assert_eq!(h.write_file(3, b"/home/operator/cports/posix/sibling", b"sibling"), 0);
    assert_eq!(h.read_all(2, b"/home/operator/cports/posix/access").unwrap(), b"parent-after");
    assert_eq!(h.read_all(3, b"/home/operator/cports/posix/sibling").unwrap(), b"sibling");
}

#[test]
fn access_fsd_nested_writable_island_is_read_only_after_region_narrowing() {
    let disk = image();
    let mut h = Harness::new(&disk);
    let parent = vec![
        Mount::new(b"/home/operator", true),
        Mount::new(b"/home/operator/cports", false),
        Mount::new(b"/home/operator/cports/posix", true),
    ];
    assert_eq!(h.bind(1, &[2], &parent), 0);
    assert_eq!(h.write_file(1, b"/home/operator/cports/posix/island", b"before"), 0);
    let child = access::narrow(&parent, &[access::Selection::ReadOnly("/home/operator/cports".into())], "/").unwrap();
    let derive = Frame::request(op::DERIVE).u8(1).u8(derive::LIST).mounts(&child).finish();
    assert_eq!(h.status(1, derive), 0);
    assert_eq!(h.read_all(2, b"/home/operator/cports/posix/island").unwrap(), b"before");
    assert_eq!(h.write_file(2, b"/home/operator/cports/posix/island", b"after"), status::READ_ONLY);
    assert_eq!(h.write_file(1, b"/home/operator/cports/posix/island", b"parent"), 0);
}

#[test]
fn access_fsd_broadening_refusal_preserves_binding_and_underive_cleans_up() {
    let disk = image();
    let mut h = Harness::new(&disk);
    let parent = vec![Mount::new(b"/etc", false)];
    assert_eq!(h.bind(1, &[2], &parent), 0);
    let read_only = Frame::request(op::DERIVE).u8(1).u8(derive::LIST).mounts(&parent).finish();
    assert_eq!(h.status(1, read_only), 0);
    assert_eq!(h.read_all(2, b"/etc/motd").unwrap(), b"hello\n");
    let broaden = Frame::request(op::DERIVE)
        .u8(1).u8(derive::LIST).mounts(&[Mount::new(b"/etc", true)]).finish();
    assert_eq!(h.status(1, broaden), status::DENIED);
    assert_eq!(h.read_all(2, b"/etc/motd").unwrap(), b"hello\n");
    assert_eq!(h.write_file(2, b"/etc/motd", b"no"), status::READ_ONLY);
    assert_eq!(h.status(1, Frame::request(op::UNDERIVE).u8(1).finish()), 0);
    assert_eq!(h.read_all(2, b"/etc/motd"), Err(status::DENIED));
    assert_eq!(h.read_all(1, b"/etc/motd").unwrap(), b"hello\n");
}

#[test]
fn access_fsd_hidden_region_is_unavailable_only_to_the_derived_child() {
    let disk = image();
    let mut h = Harness::new(&disk);
    let parent = vec![Mount::new(b"/home/operator", true), Mount::new(b"/bin", false)];
    assert_eq!(h.bind(1, &[2], &parent), 0);
    assert_eq!(h.bind(3, &[], &parent), 0);
    assert_eq!(h.path_op(1, op::MKDIR, b"/home/operator/cports"), 0);
    assert_eq!(h.path_op(1, op::MKDIR, b"/home/operator/cports/posix"), 0);
    assert_eq!(h.write_file(1, b"/home/operator/cports/posix/hidden", b"parent"), 0);
    let child = access::narrow(&parent, &[access::Selection::Hide("/home/operator".into())], "/").unwrap();
    let derive = Frame::request(op::DERIVE).u8(1).u8(derive::LIST).mounts(&child).finish();
    assert_eq!(h.status(1, derive), 0);
    assert_eq!(h.read_all(2, b"/home/operator/cports/posix/hidden"), Err(status::NOT_FOUND));
    assert_eq!(h.read_all(2, b"/bin/ls").unwrap(), b"ELF ls");
    assert_eq!(h.read_all(1, b"/home/operator/cports/posix/hidden").unwrap(), b"parent");
    assert_eq!(h.write_file(3, b"/home/operator/cports/posix/sibling", b"sibling"), 0);
}

#[test]
fn access_cli_and_path_report_distinguish_mount_access_from_object_read_only() {
    assert_eq!(access::parse_cli(&["show"]).unwrap(), access::Cli::Show(None));
    assert_eq!(access::parse_cli(&["show", "/etc/motd"]).unwrap(), access::Cli::Show(Some("/etc/motd".into())));
    assert!(matches!(access::parse_cli(&["run", "--ro", "/etc", "--", "cat"]), Ok(access::Cli::Run(_))));
    for args in [vec![], vec!["show", "one", "two"], vec!["unknown"]] {
        assert!(access::parse_cli(&args).is_err(), "accepted {args:?}");
    }
    let mounts = [Mount::new(b"/home/operator", true), Mount::new(b"/bin", false)];
    let report = access::render_path(&mounts, "file", "/home/operator", Some(false)).unwrap();
    assert!(report.contains("path: /home/operator/file\n"), "{report}");
    assert!(report.contains("session-access: read-write\n"), "{report}");
    assert!(report.contains("object-read-only: no\n"), "{report}");
    assert!(report.contains("source: FSD MOUNTS and STAT on this process's own channel"), "{report}");
    let flagged = access::render_path(&mounts, "/home/operator/file", "/", Some(true)).unwrap();
    assert!(flagged.contains("session-access: read-write\n"), "{flagged}");
    assert!(flagged.contains("object-read-only: yes\n"), "{flagged}");
    let hidden = access::render_path(&mounts, "/etc/motd", "/", None).unwrap();
    assert!(hidden.contains("session-access: hidden\n"), "{hidden}");
    assert!(hidden.contains("object-read-only: unknown (path is hidden)\n"), "{hidden}");
    assert!(access::render_path(&mounts, "/bin/cat", "/", None).is_err());
}

#[test]
fn a_child_binding_only_narrows_the_session() {
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(h.bind(1, &[3, 4], &session_mounts(b"s1")), 0);
    assert_eq!(h.write_file(1, b"/home/operator/a", b"a"), 0);
    assert_eq!(h.path_op(1, op::MKDIR, b"/home/operator/sub"), 0);
    // A spare serves nothing until the session derives it.
    assert_eq!(h.open(3, 1, b"/home/operator/a"), status::DENIED);
    // Spares of one session are not another's, and are not free slots.
    assert_eq!(h.bind(3, &[], &session_mounts(b"x")), status::BUSY);
    let derive_ro = Frame::request(op::DERIVE)
        .u8(1)
        .u8(derive::READ_ONLY)
        .finish();
    assert_eq!(h.status(1, derive_ro.clone()), 0);
    assert_eq!(h.read_all(3, b"/home/operator/a").unwrap(), b"a");
    assert_eq!(
        h.write_file(3, b"/home/operator/a", b"b"),
        status::READ_ONLY
    );
    assert_eq!(
        h.write_file(3, b"/home/operator/other", b"b"),
        status::READ_ONLY
    );
    // An explicit list inside the session's, never wider.
    let list = |mounts: &[Mount]| {
        Frame::request(op::DERIVE)
            .u8(2)
            .u8(derive::LIST)
            .mounts(mounts)
            .finish()
    };
    assert_eq!(
        h.status(1, list(&[Mount::new(b"/home/operator/sub", true)])),
        0
    );
    assert_eq!(h.write_file(4, b"/home/operator/sub/f", b"f"), 0);
    assert_eq!(
        h.write_file(4, b"/home/operator/a", b"no"),
        status::NOT_FOUND
    );
    assert_eq!(h.read_all(4, b"/etc/motd"), Err(status::NOT_FOUND));
    for wider in [
        vec![Mount::new(b"/bin", true)],
        vec![Mount::new(b"/tmp", false)],
        vec![Mount::new(b"/home", true)],
    ] {
        assert_eq!(h.status(1, list(&wider)), status::DENIED);
    }
    assert_eq!(
        h.status(1, list(&[Mount::new(b"/ssh", false)])),
        status::INVALID
    );
    // The recovery state and anything above it is never a session path,
    // however it is asked for.
    for state in [b"/var/state".as_slice(), b"/var/state/facts", b"/var/state.new",
        b"/var/recovery.guard", b"/var/recovery.guard/child", b"/var"] {
        assert_eq!(h.status(1, list(&[Mount::new(state, false)])), status::INVALID, "{}", core::str::from_utf8(state).unwrap());
    }
    // A spare still held by an earlier child's tree is refused.
    h.pipes = |_| {
        Some(PipeState {
            request_available: 0,
            request_writers: 3,
            reply_available: 0,
            reply_readers: 2,
        })
    };
    assert_eq!(h.status(1, derive_ro.clone()), status::BUSY);
    h.pipes = quiet;
    // Nothing but the owning session derives, and a spare cannot derive.
    assert_eq!(h.bind(2, &[], &session_mounts(b"s2")), 0);
    assert_eq!(h.status(2, derive_ro.clone()), status::INVALID);
    assert_eq!(h.status(3, derive_ro.clone()), status::DENIED);
    // Release of the session withdraws its spares too.
    assert_eq!(
        h.status(CONTROL, Frame::request(op::RELEASE).u8(1).finish()),
        0
    );
    assert_eq!(h.open(3, 1, b"/home/operator/a"), status::DENIED);
    assert_eq!(h.open(4, 1, b"/home/operator/sub/f"), status::DENIED);
}

#[test]
fn the_idle_commit_is_timed_from_the_first_pending_change_and_commit_restarts_it() {
    // P0's probe (src/bin/fsd_probe.rs `recovery-pending-observed`) relies
    // on this: its session's own log line starts the idle window, so an
    // overwrite soon after is committed with it early; a COMMIT first makes
    // the overwrite start a full window of its own.
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(h.bind(1, &[], &session_mounts(b"s1")), 0);
    let handle = h.open(1, 2 | 8, b"/home/operator/f");
    assert_eq!(
        h.status(1, Frame::request(op::CLOSE).u64(handle as u64).finish()),
        0
    );
    let committed_size = |disk: &Disk| {
        Fs::mount(disk.clone(), false)
            .unwrap()
            .stat(b"/home/operator/f")
            .unwrap()
            .size
    };
    let write_at = |h: &mut Harness, offset: u64| {
        let handle = h.open(1, 2, b"/home/operator/f");
        let write = Frame::request(op::WRITE_AT)
            .u64(handle as u64)
            .u64(offset)
            .bytes(b"abcd")
            .finish();
        assert_eq!(h.status(1, write), 4);
    };
    let commit = |h: &mut Harness| {
        let (code, _) = h.call(1, Frame::request(op::COMMIT).finish());
        assert_eq!(code, 0);
    };
    let window = crate::server::COMMIT_TICKS;
    // Without a commit: an earlier pending change at `start`, the write a
    // little later; the idle commit at `start + window` takes the write too.
    let start = h.now;
    h.server.note_write(start);
    h.now = start + window - 50;
    write_at(&mut h, 0);
    assert_eq!(committed_size(&disk), 0);
    assert!(h.server.idle_commit(start + window).unwrap());
    assert_eq!(committed_size(&disk), 4);
    // With a commit first: the write starts its own window.
    commit(&mut h);
    let start = h.now;
    h.server.note_write(start);
    h.now = start + window - 50;
    commit(&mut h);
    write_at(&mut h, 4);
    assert!(!h.server.idle_commit(start + window).unwrap());
    assert!(!h.server.idle_commit(h.now + window - 1).unwrap());
    assert_eq!(committed_size(&disk), 4);
    assert!(h.server.idle_commit(h.now + window).unwrap());
    assert_eq!(committed_size(&disk), 8);
}

#[test]
fn written_data_is_committed_on_close_or_after_the_idle_bound() {
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(h.bind(1, &[], &session_mounts(b"s1")), 0);
    let handle = h.open(1, 2 | 8, b"/home/operator/log");
    let write = Frame::request(op::WRITE_AT)
        .u64(handle as u64)
        .u64(0)
        .bytes(b"line\n")
        .finish();
    assert_eq!(h.status(1, write), 5);
    // Created (a namespace change, committed at once) but its length not yet.
    assert_eq!(
        Fs::mount(disk.clone(), false)
            .unwrap()
            .stat(b"/home/operator/log")
            .unwrap()
            .size,
        0
    );
    assert!(!h.server.idle_commit(h.now + 10).unwrap());
    assert!(
        h.server
            .idle_commit(h.now + crate::server::COMMIT_TICKS)
            .unwrap()
    );
    assert_eq!(
        Fs::mount(disk.clone(), false)
            .unwrap()
            .stat(b"/home/operator/log")
            .unwrap()
            .size,
        5
    );
    let write = Frame::request(op::WRITE_AT)
        .u64(handle as u64)
        .u64(5)
        .bytes(b"more\n")
        .finish();
    assert_eq!(h.status(1, write), 5);
    assert_eq!(
        h.status(1, Frame::request(op::CLOSE).u64(handle as u64).finish()),
        0
    );
    assert_eq!(
        Fs::mount(disk.clone(), false)
            .unwrap()
            .stat(b"/home/operator/log")
            .unwrap()
            .size,
        10
    );
}

#[test]
fn normalization_is_lexical_and_bounded() {
    use crate::proto::{normalize, within};
    assert_eq!(normalize(b"/a/./b//../c").unwrap(), b"/a/c");
    assert_eq!(normalize(b"/../..").unwrap(), b"/");
    assert_eq!(normalize(b"a/b"), None);
    assert_eq!(normalize(b"/a\0b"), None);
    assert!(within(b"/home/operator/x", b"/home/operator"));
    assert!(within(b"/home/operator", b"/home/operator"));
    assert!(!within(b"/home/operatorx", b"/home/operator"));
    assert!(within(b"/anything", b"/"));
}

#[test]
fn session_scratch_starts_empty_and_home_persists() {
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(h.bind(1, &[], &session_mounts(b"s1")), 0);
    assert_eq!(h.path_op(1, op::MKDIR, b"/tmp/s1/deep"), 0);
    assert_eq!(h.write_file(1, b"/tmp/s1/deep/f", b"scratch"), 0);
    assert_eq!(h.write_file(1, b"/home/operator/kept", b"home"), 0);
    assert_eq!(
        h.status(CONTROL, Frame::request(op::RELEASE).u8(1).finish()),
        0
    );
    // Released: the session's scratch is gone; a later session sees only its own.
    assert_eq!(h.bind(2, &[], &session_mounts(b"s2")), 0);
    assert_eq!(h.names(2, b"/tmp").unwrap(), names(&[b"s2"]));
    assert_eq!(
        h.status(CONTROL, Frame::request(op::RELEASE).u8(2).finish()),
        0
    );
    // A new server (a reboot) and a new session of the same name.
    let mut h = Harness::new(&disk);
    assert_eq!(h.bind(2, &[], &session_mounts(b"s1")), 0);
    assert_eq!(h.names(2, b"/tmp/s1").unwrap(), Vec::<Vec<u8>>::new());
    assert_eq!(h.read_all(2, b"/home/operator/kept").unwrap(), b"home");
}

#[test]
fn releasing_a_full_scratch_tree_is_one_commit() {
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(h.bind(1, &[], &session_mounts(b"s1")), 0);
    // Many empty files and a nested chain, as a session's tools leave them.
    for index in 0..800 {
        let path = std::format!("/tmp/s1/f{index}");
        let handle = h.open(1, 2 | 8, path.as_bytes());
        assert!(handle > 0, "{path}: {handle}");
        assert_eq!(
            h.status(1, Frame::request(op::CLOSE).u64(handle as u64).finish()),
            0
        );
    }
    let mut deep = b"/tmp/s1".to_vec();
    for _ in 0..100 {
        deep.extend_from_slice(b"/d");
        assert_eq!(h.path_op(1, op::MKDIR, &deep), 0);
    }
    let commits = h.server.fs.write_stats().commits;
    h.server.events.clear();
    h.server.resets.clear();
    assert_eq!(
        h.status(CONTROL, Frame::request(op::RELEASE).u8(1).finish()),
        0
    );
    assert!(h.server.resets.is_empty());
    assert_eq!(h.server.fs.write_stats().commits, commits + 1);
    assert_eq!(
        h.server.events,
        vec![crate::Event::Released {
            slot: 1,
            closed: 0,
            scratch: 1 + 800 + 100
        }]
    );
    assert_eq!(h.server.fs.stat(b"/tmp/s1"), Err(Error::NotFound));
    // Binding a name whose scratch an earlier boot left: emptied the same way.
    assert_eq!(h.bind(2, &[], &session_mounts(b"s2")), 0);
    for index in 0..50 {
        assert_eq!(
            h.write_file(2, std::format!("/tmp/s2/g{index}").as_bytes(), b"x"),
            0
        );
    }
    let mut h = Harness::new(&disk);
    let commits = h.server.fs.write_stats().commits;
    assert_eq!(h.bind(2, &[], &session_mounts(b"s2")), 0);
    assert_eq!(h.server.fs.write_stats().commits, commits + 1);
    assert_eq!(h.names(2, b"/tmp/s2").unwrap(), Vec::<Vec<u8>>::new());
}

#[test]
fn space_reports_the_format_and_commit_makes_accepted_writes_durable() {
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(h.bind(1, &[], &session_mounts(b"s1")), 0);
    // Unbound channels are refused like every other request.
    assert_eq!(
        h.status(2, Frame::request(op::SPACE).finish()),
        status::DENIED
    );
    assert_eq!(
        h.status(2, Frame::request(op::COMMIT).finish()),
        status::DENIED
    );
    let space = |h: &mut Harness| {
        let (code, payload) = h.call(1, Frame::request(op::SPACE).finish());
        assert_eq!((code, payload.len()), (0, proto::SPACE_BYTES));
        let mut reader = Reader(&payload);
        let block = reader.u32().unwrap();
        let blocks = reader.u32().unwrap();
        let free = reader.u32().unwrap();
        assert_eq!(reader.u32(), Some(0));
        let _fs_id = reader.u64().unwrap();
        (block, blocks, free, reader.u64().unwrap())
    };
    let (block, blocks, free, _) = space(&mut h);
    let fresh = Fs::mount(disk.clone(), false).unwrap();
    assert_eq!(
        (block as usize, blocks, free),
        (
            absd_fs::BLOCK,
            fresh.geometry().data_blocks,
            fresh.free_blocks()
        )
    );
    let handle = h.open(1, 2 | 8, b"/home/operator/log");
    let data = vec![7u8; 3 * absd_fs::BLOCK];
    let write = Frame::request(op::WRITE_AT)
        .u64(handle as u64)
        .u64(0)
        .bytes(&data)
        .finish();
    assert_eq!(h.status(1, write), data.len() as i64);
    // Accepted, not yet durable (open, and inside the idle bound).
    assert_eq!(
        Fs::mount(disk.clone(), false)
            .unwrap()
            .stat(b"/home/operator/log")
            .unwrap()
            .size,
        0
    );
    let (_, _, used_free, _) = space(&mut h);
    assert_eq!(used_free, free - 3);
    let (code, payload) = h.call(1, Frame::request(op::COMMIT).finish());
    assert_eq!(code, 0);
    let sequence = u64::from_le_bytes(payload.as_slice().try_into().unwrap());
    let durable = Fs::mount(disk.clone(), false).unwrap();
    assert_eq!(
        durable.stat(b"/home/operator/log").unwrap().size,
        data.len() as u64
    );
    assert_eq!(durable.sequence(), sequence);
    assert_eq!(space(&mut h).3, sequence);
    assert_eq!(
        h.status(1, Frame::request(op::CLOSE).u64(handle as u64).finish()),
        0
    );
}

#[test]
fn notices_come_from_the_control_channel_only_and_are_made_printable() {
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(h.bind(1, &[], &session_mounts(b"s1")), 0);
    h.server.events.clear();
    let notice = |text: &[u8]| Frame::request(op::NOTICE).bytes(text).finish();
    assert_eq!(h.status(1, notice(b"from a session")), status::DENIED);
    assert!(h.server.events.is_empty());
    assert_eq!(
        h.status(CONTROL, notice(b"host key 256 SHA256:x\x1b[2J\n")),
        0
    );
    assert_eq!(
        h.server.events,
        vec![crate::Event::Notice(b"host key 256 SHA256:x?[2J?".to_vec())]
    );
    assert_eq!(
        h.status(CONTROL, notice(&vec![b'a'; proto::MAX_NOTICE + 1])),
        status::INVALID
    );
}

#[test]
fn civil_time_matches_known_instants() {
    use crate::civil::Utc;
    let text = |s: u64| std::format!("{} | {}", Utc::from_unix(s), Utc::from_unix(s).iso());
    assert_eq!(
        text(0),
        "Thu Jan  1 00:00:00 UTC 1970 | 1970-01-01T00:00:00Z"
    );
    // 2000-02-29 (a leap day of a century leap year), 2100-03-01 (2100 is
    // not a leap year), and the day this was written.
    assert_eq!(
        text(951_782_400),
        "Tue Feb 29 00:00:00 UTC 2000 | 2000-02-29T00:00:00Z"
    );
    assert_eq!(
        text(4_107_542_400),
        "Mon Mar  1 00:00:00 UTC 2100 | 2100-03-01T00:00:00Z"
    );
    assert_eq!(
        text(1_790_487_252),
        "Sun Sep 27 05:34:12 UTC 2026 | 2026-09-27T05:34:12Z"
    );
    assert_eq!(
        text(1_790_553_599),
        "Sun Sep 27 23:59:59 UTC 2026 | 2026-09-27T23:59:59Z"
    );
}

#[test]
fn logs_are_bounded_by_rotation_and_count_dropped_lines() {
    use crate::log::{LIMIT, LogFile, MAX_LINE, line, must_rotate};
    assert_eq!(
        line(Some(0), "fsd", "ready"),
        b"1970-01-01T00:00:00Z fsd: ready\n"
    );
    assert_eq!(line(None, "sshd", "a\x07b"), b"- sshd: a?b\n");
    assert_eq!(line(None, "evil\x1b\n: kernel", "text"), b"- evil????kernel: text\n");
    assert_eq!(line(None, "sshd", &"x".repeat(2000)).len(), MAX_LINE);
    assert!(
        !must_rotate(0, 100) && !must_rotate(LIMIT - 100, 100) && must_rotate(LIMIT - 100, 101)
    );

    let disk = image();
    let mut fs = Fs::mount(disk.clone(), true).unwrap();
    fs.mkdir(b"/var").unwrap();
    fs.mkdir(b"/var/log").unwrap();
    let mut log = LogFile::new(b"/var/log/fsd", "fsd");
    let one = line(Some(0), "fsd", &"y".repeat(100));
    let per_file = (LIMIT / one.len() as u64) as usize;
    for _ in 0..per_file * 2 + 3 {
        log.append(&mut fs, Some(0), &one).unwrap();
    }
    let size = |fs: &Fs<Disk>, path: &[u8]| fs.stat(path).unwrap().size;
    // Two rotations: the current log holds the last three lines, `.0` a
    // full file; never more than 2 * LIMIT in all.
    assert_eq!(size(&fs, b"/var/log/fsd"), 3 * one.len() as u64);
    assert_eq!(size(&fs, b"/var/log/fsd.0"), (per_file * one.len()) as u64);
    // A refused write drops the line and says so with the next one.
    fs.set_readonly_path(b"/var/log/fsd", true).unwrap();
    assert!(log.append(&mut fs, Some(0), &one).is_err());
    assert!(log.append(&mut fs, Some(0), &one).is_err());
    assert_eq!(log.dropped, 2);
    fs.set_readonly_path(b"/var/log/fsd", false).unwrap();
    log.append(&mut fs, Some(0), &one).unwrap();
    assert_eq!(log.dropped, 0);
    let handle = fs
        .open(
            b"/var/log/fsd",
            OpenFlags {
                read: true,
                write: false,
                create: false,
                create_new: false,
                truncate: false,
            },
        )
        .unwrap();
    let mut data = vec![0u8; 4 * one.len() + 64];
    let count = fs.read_at(handle, 0, &mut data).unwrap();
    let mut want = one.repeat(3);
    want.extend_from_slice(b"1970-01-01T00:00:00Z fsd: log: 2 lines dropped\n");
    want.extend_from_slice(&one);
    assert_eq!(&data[..count], &want[..]);
}

/// What one look at a channel came to, as the loop would log or reply it.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    /// Not read: unbound and quiet.
    Skipped,
    /// Read, but no whole request there.
    Nothing,
    /// A request served, with the status replied.
    Replied(i64),
}

/// The loop of `ssh/src/fsd_server.rs` over fake pipes: a request queue,
/// a reply queue, and the loop's inbox per channel, taking the same
/// decisions in the same order. What no guest run can force, the order in
/// which the control channel's `RELEASE` and a released channel's bytes
/// are read, is fixed here by calling `serve` in that order.
struct Pipes {
    request: Vec<Vec<u8>>,
    reply: Vec<Vec<u8>>,
    inbox: Vec<Inbox>,
}

impl Pipes {
    fn new(channels: usize) -> Self {
        Self {
            request: vec![Vec::new(); channels],
            reply: vec![Vec::new(); channels],
            inbox: (0..channels).map(|_| Inbox::new()).collect(),
        }
    }
    /// A client writes `bytes` on its channel; nothing reads them yet.
    fn queue(&mut self, channel: usize, bytes: &[u8]) {
        self.request[channel].extend_from_slice(bytes);
    }
    /// The kernel's view (with the loop's own buffer counted as waiting,
    /// as the loop reports it): only the keeper holds client ends.
    fn state(&self, channel: usize) -> Option<PipeState> {
        Some(PipeState {
            request_available: (self.request[channel].len() + self.inbox[channel].len()) as u64,
            request_writers: 1,
            reply_available: self.reply[channel].len() as u64,
            reply_readers: 1,
        })
    }
    /// sshd, before a bind: a reply an earlier holder never read.
    fn drain_reply(&mut self, channel: usize) -> Vec<u8> {
        core::mem::take(&mut self.reply[channel])
    }
    fn replied_status(&self, channel: usize) -> Option<i64> {
        let reply = &self.reply[channel];
        (reply.len() >= proto::HEADER + 8 + proto::TRAILER)
            .then(|| Reader(&reply[proto::HEADER..]).i64().unwrap())
    }
    /// One look at `channel`, as the loop takes it.
    fn serve(&mut self, h: &mut Harness, channel: usize) -> Step {
        if !h.server.active(channel) {
            return Step::Skipped;
        }
        // Read what waits, up to a whole request (the loop reads in
        // transfers; the count does not matter here).
        while self.inbox[channel].wants_more() && !self.request[channel].is_empty() {
            let chunk: Vec<u8> = self.request[channel].drain(..).collect();
            self.inbox[channel].push(&chunk);
        }
        let mut taken = self.inbox[channel].take();
        if taken == Taken::Nothing && self.request[channel].is_empty() {
            // The pipe is quiet: a head that cannot complete is given up
            // for a whole frame behind it, as the loop does on a timeout.
            self.inbox[channel].idle();
            taken = self.inbox[channel].take();
        }
        match taken {
            Taken::Nothing => {
                if h.server.draining(channel) && self.request[channel].is_empty() {
                    // Quiet and released: what is left can never complete.
                    self.inbox[channel].discard();
                    h.server.settle(channel, self.state(channel));
                }
                Step::Nothing
            }
            Taken::Frame { seq, body } => {
                let lookup = |index: usize| self.state(index);
                let mut reply = h.server.dispatch(channel, &body, &lookup, h.now);
                proto::stamp_seq(&mut reply, seq);
                let status = Reader(&reply[proto::HEADER..]).i64().unwrap();
                for index in core::mem::take(&mut h.server.resets) {
                    self.inbox[index].discard();
                    self.request[index].clear();
                }
                // A live client reads its reply at once; a released
                // channel's client may be gone, and its reply waits.
                if h.server.draining(channel) {
                    self.reply[channel].extend_from_slice(&reply);
                }
                Step::Replied(status)
            }
        }
    }
}

/// The owner's rule for a released channel against a rebound one. A
/// release ends a binding and closes its files, but bytes accepted while
/// the binding was live are still consumed: a whole request is refused
/// (`-13`), bytes that are no frame are dropped, and the channel quiesces
/// after that. A bind discards everything that predates it, so no request of an
/// earlier binding runs under the new one; and a bind that arrives before
/// the released work is consumed (the request not yet read, or its
/// refusal not yet drained) waits (BUSY, `FSD BIND DEFERRED`) rather than
/// discard it. The bytes here are written before the `RELEASE` is served
/// and read only after it, the order a loaded guest produces sometimes
/// and this test always.
#[test]
fn release_answers_what_was_sent_and_bind_discards_what_predates_it() {
    let disk = image();
    let mut h = Harness::new(&disk);
    let mut pipes = Pipes::new(h.server.channels());
    let garbage = [0xffu8; 4]; // what `fsd-probe garbage` writes
    let mkdir = |path: &[u8]| Frame::request(op::MKDIR).bytes(path).finish();

    // A session on slot 1 with spare 2 (a child's channel) and a file open.
    pipes.queue(
        CONTROL,
        &Frame::request(op::BIND)
            .u8(1)
            .u8(1)
            .u8(2)
            .mounts(&session_mounts(b"s1"))
            .finish(),
    );
    assert_eq!(pipes.serve(&mut h, CONTROL), Step::Replied(0));
    pipes.queue(
        1,
        &Frame::request(op::DERIVE).u8(1).u8(derive::SAME).finish(),
    );
    assert_eq!(pipes.serve(&mut h, 1), Step::Replied(0));
    pipes.queue(
        1,
        &Frame::request(op::OPEN)
            .u32(2 | 8)
            .bytes(b"/home/operator/held")
            .finish(),
    );
    assert!(matches!(pipes.serve(&mut h, 1), Step::Replied(handle) if handle > 0));

    // The session writes on both channels and exits: four garbage bytes on
    // its own channel, a whole valid request on the child's, of which the
    // loop has read the first three bytes. Then sshd releases the slot,
    // and the release is served before either channel is read further.
    pipes.queue(1, &garbage);
    let late = mkdir(b"/home/operator/late");
    pipes.inbox[2].push(&late[..3]);
    pipes.queue(2, &late[3..]);
    pipes.queue(CONTROL, &Frame::request(op::RELEASE).u8(1).finish());
    h.server.events.clear();
    assert_eq!(pipes.serve(&mut h, CONTROL), Step::Replied(1));
    assert_eq!(
        h.server.events,
        vec![crate::Event::Released {
            slot: 1,
            closed: 1,
            scratch: 1
        }]
    );
    // Nothing was discarded: the bytes wait where they were.
    assert_eq!(pipes.request[1], garbage);
    assert_eq!(pipes.request[2], late[3..]);
    assert!(!pipes.inbox[2].is_empty());
    assert!(h.server.active(1) && h.server.active(2));
    // A bind for the slot arriving now, before that work is consumed,
    // waits rather than discard it: BUSY, deferred (not a leak), and the
    // bytes still where they were. The same for the spare alone.
    let rebind = Frame::request(op::BIND)
        .u8(1)
        .u8(1)
        .u8(2)
        .mounts(&session_mounts(b"s2"))
        .finish();
    h.server.events.clear();
    pipes.queue(CONTROL, &rebind);
    assert_eq!(pipes.serve(&mut h, CONTROL), Step::Replied(status::BUSY));
    assert_eq!(
        h.server.events,
        vec![crate::Event::BindDeferred { slot: 1 }]
    );
    assert_eq!(pipes.request[1], garbage);
    assert!(!pipes.inbox[2].is_empty() && pipes.request[2] == late[3..]);
    h.server.events.clear();
    pipes.queue(
        CONTROL,
        &Frame::request(op::BIND)
            .u8(2)
            .u8(0)
            .mounts(&session_mounts(b"s2"))
            .finish(),
    );
    assert_eq!(pipes.serve(&mut h, CONTROL), Step::Replied(status::BUSY));
    assert_eq!(
        h.server.events,
        vec![crate::Event::BindDeferred { slot: 2 }]
    );

    // Read after the release: the garbage is dropped and that channel is
    // quiet at once (the files were already closed), the request is
    // refused, not run, and the other channel quiesces only after its
    // bytes were consumed.
    assert_eq!(pipes.serve(&mut h, 1), Step::Nothing);
    assert!(pipes.request[1].is_empty() && pipes.inbox[1].is_empty());
    assert!(!h.server.active(1));
    assert_eq!(pipes.serve(&mut h, 2), Step::Replied(status::DENIED));
    assert_eq!(pipes.replied_status(2), Some(status::DENIED));
    assert_eq!(
        h.server.fs.stat(b"/home/operator/late"),
        Err(Error::NotFound)
    );
    assert!(pipes.request[2].is_empty());
    assert!(h.server.draining(2));
    assert_eq!(pipes.serve(&mut h, 2), Step::Nothing);
    // Its reply is unread: the channel is not quiet until sshd drains it,
    // and a bind before that drain is deferred too, not refused as a leak.
    assert!(h.server.draining(2));
    h.server.events.clear();
    pipes.queue(CONTROL, &rebind);
    assert_eq!(pipes.serve(&mut h, CONTROL), Step::Replied(status::BUSY));
    assert_eq!(
        h.server.events,
        vec![crate::Event::BindDeferred { slot: 1 }]
    );
    // A holder other than sshd, by contrast, is a leak and says so.
    h.server.events.clear();
    h.server.resets.clear();
    let dispatch = Frame::request(op::BIND)
        .u8(3)
        .u8(0)
        .mounts(&session_mounts(b"x"))
        .finish();
    let held = |_: usize| {
        Some(PipeState {
            request_available: 0,
            request_writers: 2,
            reply_available: 0,
            reply_readers: 1,
        })
    };
    assert_eq!(
        Reader(&h.server.dispatch(CONTROL, body(&dispatch), &held, 1)[proto::HEADER..]).i64(),
        Some(status::BUSY)
    );
    assert_eq!(
        h.server.events,
        vec![crate::Event::BindRefused {
            slot: 3,
            status: status::BUSY
        }]
    );
    pipes.drain_reply(2);
    assert_eq!(pipes.serve(&mut h, 2), Step::Nothing);
    assert!(!h.server.active(2));
    assert_eq!(pipes.serve(&mut h, 1), Step::Skipped);

    // Before the next binding, more arrives from nowhere good: a valid
    // request on the slot, garbage on the spare. The bind discards both
    // and runs nothing from before it.
    pipes.queue(1, &mkdir(b"/home/operator/stale"));
    pipes.queue(2, &garbage);
    h.server.events.clear();
    pipes.queue(CONTROL, &rebind);
    assert_eq!(pipes.serve(&mut h, CONTROL), Step::Replied(0));
    assert!(matches!(
        h.server.events[..],
        [crate::Event::Bound { slot: 1, .. }]
    ));
    assert!(pipes.request[1].is_empty() && pipes.request[2].is_empty());
    assert!(pipes.inbox[1].is_empty() && pipes.inbox[2].is_empty());
    assert_eq!(pipes.serve(&mut h, 1), Step::Nothing);
    assert_eq!(pipes.serve(&mut h, 2), Step::Skipped); // a spare not yet derived
    assert_eq!(
        h.server.fs.stat(b"/home/operator/stale"),
        Err(Error::NotFound)
    );
    // The new binding is served as usual.
    pipes.queue(1, &mkdir(b"/home/operator/fresh"));
    assert_eq!(pipes.serve(&mut h, 1), Step::Replied(0));
    assert!(h.server.fs.stat(b"/home/operator/fresh").is_ok());
}

/// Audit probe (2026-10-02, lane/architecture-audit-20261002): a session's
/// scratch is removed at RELEASE and emptied at the next BIND of the same
/// name, but a session that was bound when the machine reset (the served
/// recovery path) is never released. Its scratch tree survives the reboot
/// under a per-boot name (`/tmp/session-N`, N restarting at 1), counted in
/// the next boot's `fs_objects` baseline, invisible to every session, and
/// removed only if a later boot happens to bind the same name.
#[test]
fn scratch_of_an_unreleased_session_survives_a_reboot_until_its_name_is_rebound() {
    let disk = image();
    let mut h = Harness::new(&disk);
    let fresh = h.server.fs.object_count();
    assert_eq!(h.bind(1, &[], &session_mounts(b"session-3")), 0);
    assert_eq!(h.path_op(1, op::MKDIR, b"/tmp/session-3/deep"), 0);
    assert_eq!(h.write_file(1, b"/tmp/session-3/deep/f", b"residue"), 0);
    // The machine resets with the session still bound: no RELEASE. The next
    // boot mounts the same committed image.
    let mut h = Harness::new(&disk);
    let after_reset = h.server.fs.object_count();
    assert!(after_reset > fresh, "residue is in the new boot's baseline");
    let listed = h.server.fs.read_dir(b"/tmp").unwrap();
    assert!(listed.iter().any(|(name, _)| name == b"session-3"));
    // A new session of another name neither sees nor reaches it.
    assert_eq!(h.bind(1, &[], &session_mounts(b"session-1")), 0);
    assert_eq!(h.names(1, b"/tmp").unwrap(), names(&[b"session-1"]));
    assert_eq!(h.read_all(1, b"/tmp/session-3/deep/f"), Err(status::NOT_FOUND));
    assert_eq!(
        h.status(CONTROL, Frame::request(op::RELEASE).u8(1).finish()),
        0
    );
    // Releasing an unrelated session does not reclaim it either.
    assert!(h.server.fs.object_count() > fresh);
    // Only a later binding of the same name empties it.
    assert_eq!(h.bind(2, &[], &session_mounts(b"session-3")), 0);
    assert_eq!(h.names(2, b"/tmp/session-3").unwrap(), Vec::<Vec<u8>>::new());
}

// -- Framing v2: a frame is bound to the holder that sent it ----------------
//
// Repair of audit findings D5 and D6 (docs/architecture-audit-20261002 in
// the kernel): a request carries a magic, its holder's sequence word, and a
// check over the whole frame, so bytes a dead holder left behind can never
// be completed by the next holder's bytes, and the next holder's first
// whole request is found from a clean boundary.

fn body_of(frame: &[u8]) -> Vec<u8> {
    frame[proto::HEADER..frame.len() - proto::TRAILER].to_vec()
}

fn drain(inbox: &mut Inbox) -> Vec<(u64, Vec<u8>)> {
    let mut got = Vec::new();
    loop {
        match inbox.take() {
            Taken::Frame { seq, body } => got.push((seq, body)),
            Taken::Nothing => return got,
        }
    }
}

#[test]
fn frames_carry_magic_sequence_and_check() {
    let frame = Frame::request(op::STAT).bytes(b"/etc/motd").finish_seq(7);
    assert_eq!(&frame[..4], &proto::MAGIC);
    let (length, seq) = proto::parse_header(&frame[..proto::HEADER]).unwrap();
    assert_eq!(seq, 7);
    assert_eq!(length, frame.len() - proto::HEADER - proto::TRAILER);
    assert!(proto::verify(&frame));
    let mut flipped = frame.clone();
    flipped[proto::HEADER] ^= 1;
    assert!(!proto::verify(&flipped));
    let mut restamped = frame.clone();
    proto::stamp_seq(&mut restamped, 9);
    assert!(proto::verify(&restamped));
    assert_eq!(proto::parse_header(&restamped[..proto::HEADER]).unwrap().1, 9);
    // `finish` is `finish_seq(0)`.
    assert_eq!(Frame::request(op::STAT).bytes(b"/x").finish(), Frame::request(op::STAT).bytes(b"/x").finish_seq(0));
    // A header without the magic, a zero length, or a length over the
    // largest body is no header at all.
    let mut bad = frame[..proto::HEADER].to_vec();
    bad[0] ^= 1;
    assert_eq!(proto::parse_header(&bad), None);
    let zero = Frame::request(op::STAT).finish_seq(1);
    let mut zero_len = zero[..proto::HEADER].to_vec();
    zero_len[4..8].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(proto::parse_header(&zero_len), None);
    let mut huge = zero[..proto::HEADER].to_vec();
    huge[4..8].copy_from_slice(&((proto::MAX_BODY + 1) as u32).to_le_bytes());
    assert_eq!(proto::parse_header(&huge), None);
}

#[test]
fn a_dead_holders_partial_frame_never_completes_from_the_next_holders_bytes() {
    // Holder A (a child) is killed after `n` bytes of a 300-byte write; B
    // (its parent, the same channel) then sends a whole request. Whatever
    // `n`, A's request never surfaces and B's is taken exactly, from the
    // boundary B wrote it at, with B's sequence word.
    let a = Frame::request(op::WRITE_AT).u64(1).u64(0).bytes(&[b'A'; 300]).finish_seq(0x1_0000_0001);
    let b = Frame::request(op::STAT).bytes(b"/etc/motd").finish_seq(0x2_0000_0001);
    for n in 1..a.len() {
        let mut inbox = Inbox::new();
        inbox.push(&a[..n]);
        inbox.push(&b);
        let mut got = drain(&mut inbox);
        // The pipe went quiet (B waits for its reply): a head that can never
        // complete is given up and B is found behind it.
        inbox.idle();
        got.extend(drain(&mut inbox));
        assert_eq!(got, vec![(0x2_0000_0001, body_of(&b))], "prefix {n}");
        assert!(inbox.is_empty(), "prefix {n}");
    }
}

#[test]
fn a_slow_holder_is_never_given_up_on() {
    // The same prefixes, but the holder is merely slow: the pipe goes quiet
    // and nothing else arrives. Nothing is taken, nothing is dropped, and
    // the rest of the frame completes it.
    let a = Frame::request(op::WRITE_AT).u64(1).u64(0).bytes(&[b'A'; 300]).finish_seq(0x1_0000_0001);
    for n in 1..a.len() {
        let mut inbox = Inbox::new();
        inbox.push(&a[..n]);
        assert_eq!(drain(&mut inbox), vec![], "prefix {n}");
        inbox.idle();
        assert_eq!(drain(&mut inbox), vec![], "prefix {n}");
        assert_eq!(inbox.len(), n, "prefix {n}");
        inbox.push(&a[n..]);
        assert_eq!(drain(&mut inbox), vec![(0x1_0000_0001, body_of(&a))], "prefix {n}");
    }
}

#[test]
fn whole_frames_are_taken_in_order_and_garbage_between_them_is_dropped() {
    let a = Frame::request(op::STAT).bytes(b"/a").finish_seq(1);
    let b = Frame::request(op::STAT).bytes(b"/b").finish_seq(2);
    let mut inbox = Inbox::new();
    inbox.push(&a);
    inbox.push(&b);
    assert_eq!(drain(&mut inbox), vec![(1, body_of(&a)), (2, body_of(&b))]);
    // `fsd-probe garbage` writes four 0xff bytes; a zero length and a body
    // over the largest frame are garbage too. Each is dropped and the next
    // whole frame is taken, even when its magic is split across two reads.
    inbox.push(&[0xff; 4]);
    inbox.push(&[0, 0, 0, 0]);
    inbox.push(&((proto::MAX_BODY as u32 + 1).to_le_bytes()));
    inbox.push(&a[..2]);
    assert_eq!(drain(&mut inbox), vec![]);
    inbox.push(&a[2..]);
    assert_eq!(drain(&mut inbox), vec![(1, body_of(&a))]);
    assert!(inbox.is_empty());
    // A frame whose check fails (a hybrid of two holders' bytes) is dropped
    // and the whole frame inside it is found.
    let mut hybrid = a.clone();
    hybrid.truncate(a.len() - 3);
    hybrid.extend_from_slice(&b);
    inbox.push(&hybrid);
    inbox.push(&a[..3]);
    assert_eq!(drain(&mut inbox), vec![(2, body_of(&b))]);
    inbox.push(&a[3..]);
    assert_eq!(drain(&mut inbox), vec![(1, body_of(&a))]);
}

#[test]
fn a_reader_skips_replies_addressed_to_an_earlier_holder() {
    // The reply side: whole frames always, in order (the loop finishes one
    // reply before it reads the next request), but the first may be a dead
    // child's. The reader waits for its own sequence word.
    let stale = Frame::reply(0).bytes(b"old").finish_seq(0x1_0000_0003);
    let mine = Frame::reply(0).bytes(b"new").finish_seq(0x2_0000_0001);
    let mut inbox = Inbox::new();
    inbox.push(&stale);
    assert_eq!(inbox.take_for(0x2_0000_0001), None);
    inbox.push(&mine[..7]);
    assert_eq!(inbox.take_for(0x2_0000_0001), None);
    inbox.push(&mine[7..]);
    assert_eq!(inbox.take_for(0x2_0000_0001), Some(body_of(&mine)));
    assert!(inbox.is_empty());
}

/// Repair of audit finding C1: the file server sweeps `/tmp` before it
/// serves, so a session that was bound when the machine reset leaves
/// nothing for the next boot to count, and nothing that a later session
/// of the same per-boot name could meet.
#[test]
fn a_new_server_sweeps_stale_scratch_before_serving() {
    let disk = image();
    let mut h = Harness::new(&disk);
    let fresh = h.server.fs.object_count();
    assert_eq!(h.bind(1, &[], &session_mounts(b"session-3")), 0);
    assert_eq!(h.path_op(1, op::MKDIR, b"/tmp/session-3/deep"), 0);
    assert_eq!(h.write_file(1, b"/tmp/session-3/deep/f", b"residue"), 0);
    assert_eq!(h.write_file(1, b"/home/operator/kept", b"home"), 0);
    // The machine resets with the session still bound: no RELEASE.
    let mut h = Harness::new(&disk);
    assert!(h.server.fs.object_count() > fresh + 1);
    let swept = h.server.sweep_scratch().unwrap();
    assert_eq!(swept, 3, "the directory, its subdirectory, and the file");
    assert_eq!(h.server.fs.read_dir(b"/tmp").unwrap(), vec![]);
    // Left: `/tmp` and `/home/operator` (made at the first bind) and `kept`.
    assert_eq!(h.server.fs.object_count(), fresh + 3);
    assert_eq!(h.read_all(CONTROL, b"/home/operator/kept").err(), Some(status::NOT_FOUND));
    // Nothing to sweep is not an error, and home is untouched.
    assert_eq!(h.server.sweep_scratch().unwrap(), 0);
    assert_eq!(h.bind(1, &[], &session_mounts(b"session-1")), 0);
    assert_eq!(h.read_all(1, b"/home/operator/kept").unwrap(), b"home");
}

/// Repair of audit finding D4: a session fills the object budget and the
/// machine resets. The next boot still binds a session (the scratch
/// directory comes out of the reserve) and that session can delete.
#[test]
fn a_full_filesystem_still_binds_a_session_after_a_reboot() {
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(h.bind(1, &[], &session_mounts(b"session-1")), 0);
    let mut made = 0u32;
    loop {
        let name = format!("/home/operator/{made:012}");
        let handle = h.open(1, 2 | 16, name.as_bytes());
        if handle < 0 {
            assert_eq!(handle, -28, "no space, by name");
            break;
        }
        assert_eq!(h.status(1, Frame::request(op::CLOSE).u64(handle as u64).finish()), 0);
        made += 1;
    }
    assert!(made > 0);
    // Full: not even a directory of its own (a name longer than the slack
    // a few deleted records leave: three 52-byte records and the rest).
    let probe = [&b"/home/operator/"[..], &[b'd'; 200][..]].concat();
    assert_eq!(h.path_op(1, op::MKDIR, &probe), -28);
    // The machine resets with the session bound; the next boot sweeps and
    // then serves. Several sessions in a row bind, through more than one
    // scratch name.
    let mut h = Harness::new(&disk);
    h.server.sweep_scratch().unwrap();
    for id in 1..=3u32 {
        let name = format!("session-{id}");
        assert_eq!(h.bind(1, &[], &session_mounts(name.as_bytes())), 0, "session {id}");
        // Still full for ordinary creation...
        assert_eq!(h.path_op(1, op::MKDIR, &probe), -28);
        // ...but the session can delete, which is how the operator recovers.
        let victim = format!("/home/operator/{:012}", id - 1);
        assert_eq!(h.path_op(1, op::UNLINK, victim.as_bytes()), 0);
        assert_eq!(h.status(CONTROL, Frame::request(op::RELEASE).u8(1).finish()), 0);
    }
}

/// First publication after an upgrade is diagnostic: a full disk must
/// still let the operator bind and delete, then allow publication again.
#[test]
fn missing_recovery_projection_on_a_full_disk_does_not_prevent_session_repair() {
    let disk = image();
    let mut h = Harness::new(&disk);
    h.server.fs.mkdir(b"/var").unwrap();
    h.server.fs.mkdir(b"/var/log").unwrap();
    crate::recovery::charge(&mut h.server.fs, b"00000000000000000000000000000001").unwrap();
    assert_eq!(h.bind(1, &[], &session_mounts(b"session-fill")), 0);
    let handle = h.server.fs.open(b"/home/operator/filler", OpenFlags {
        write: true, create: true, create_new: true, ..OpenFlags::default()
    }).unwrap();
    let mut offset = 0;
    loop {
        match h.server.fs.write_at(handle, offset, &[0xa5; 4096]) {
            Ok(n) => offset += n as u64,
            Err(Error::NoSpace) => break,
            Err(error) => panic!("{error:?}"),
        }
    }
    h.server.fs.close(handle).unwrap();
    h.server.fs.sync().unwrap();
    assert_eq!(h.server.fs.free_blocks(), 0);
    drop(h);
    let mut h = Harness::new(&disk);
    h.server.sweep_scratch().unwrap();
    let (ledger, _) = crate::recovery::charge(&mut h.server.fs, b"00000000000000000000000000000002").unwrap();
    assert_eq!(crate::recovery::publish_projection(&mut h.server.fs, &ledger), Err(Error::NoSpace));
    assert_eq!(h.server.fs.stat(crate::recovery::PROJECTION.as_bytes()), Err(Error::NotFound));
    assert_eq!(h.bind(1, &[], &session_mounts(b"session-repair")), 0);
    assert_eq!(h.read_all(1, b"/bin/ls").unwrap(), b"ELF ls");
    assert_eq!(h.path_op(1, op::UNLINK, b"/home/operator/filler"), 0);
    assert!(h.server.fs.free_blocks() > 0);
    crate::recovery::publish_projection(&mut h.server.fs, &ledger).unwrap();
    let path = crate::recovery::PROJECTION.as_bytes();
    let handle = h.server.fs.open(path, OpenFlags { read: true, ..OpenFlags::default() }).unwrap();
    let mut bytes = [0; crate::recovery::LEDGER_BYTES];
    assert_eq!(h.server.fs.read_at(handle, 0, &mut bytes).unwrap(), bytes.len());
    h.server.fs.close(handle).unwrap();
    assert_eq!(crate::recovery::parse_ledger(&bytes), Some(ledger));
}

/// Heap attribution from the repair's 300-cycle churn (kernel
/// docs/architecture-audit-20261002/REPAIR.md): a channel's receive buffer
/// doubled from 64 KiB to 128 KiB the first time it carried a frame over
/// 64 KiB, one 33-page step per channel, as late as the channel's first
/// such frame. The inbox now grows to exactly what the head's header
/// announces and lets the buffer go once it is empty.
#[test]
fn an_inbox_holds_at_most_one_largest_frame_and_lets_the_buffer_go() {
    let frame = Frame::request(op::WRITE_AT).u64(1).u64(0).bytes(&[7u8; proto::MAX_IO]).finish_seq(1);
    assert!(frame.len() > 64 * 1024);
    let mut inbox = Inbox::new();
    for chunk in frame.chunks(256) {
        inbox.push(chunk);
        assert!(inbox.capacity() <= proto::MAX_FRAME, "capacity {}", inbox.capacity());
    }
    assert_eq!(inbox.capacity(), frame.len());
    assert!(matches!(inbox.take(), Taken::Frame { seq: 1, .. }));
    assert!(inbox.is_empty());
    assert!(inbox.capacity() < 4096, "the buffer is released once empty: {}", inbox.capacity());
    // Two frames in one read: the second stays buffered, within one frame.
    let small = Frame::request(op::STAT).bytes(b"/x").finish_seq(2);
    let mut both = frame.clone();
    both.extend_from_slice(&small);
    inbox.push(&both);
    assert!(matches!(inbox.take(), Taken::Frame { seq: 1, .. }));
    assert!(inbox.capacity() <= both.len());
    assert!(matches!(inbox.take(), Taken::Frame { seq: 2, .. }));
    assert!(inbox.capacity() < 4096);
}

/// The same attribution, second source: a 64 KiB `read_at` reply built by
/// doubling reached a 128 KiB buffer, and the loop kept each channel's
/// last reply until the next replaced it. Frames now reserve exactly what
/// they append (the loop releases a sent reply; `ssh/src/fsd_server.rs`).
#[test]
fn a_frame_reserves_exactly_what_it_carries() {
    let reply = Frame::reply(proto::MAX_IO as i64).bytes(&[9u8; proto::MAX_IO]).finish_seq(3);
    assert_eq!(reply.capacity(), reply.len(), "no doubling: {} for {}", reply.capacity(), reply.len());
    let request = Frame::request(op::WRITE_AT).u64(1).u64(0).bytes(&[9u8; proto::MAX_IO]).finish_seq(3);
    assert_eq!(request.capacity(), request.len());
    assert!(proto::verify(&reply) && proto::verify(&request));
}

// -- release identity (docs/RELEASE.md sections 2 and 3) ----------------------

fn mkdirs(fs: &mut Fs<Disk>, path: &[u8]) {
    let mut at = Vec::new();
    for part in path.split(|b| *b == b'/').filter(|p| !p.is_empty()) {
        at.push(b'/');
        at.extend_from_slice(part);
        if fs.stat(&at).is_err() {
            fs.mkdir(&at).unwrap();
        }
    }
}

/// The release layout: the commands and the manual only under
/// `/releases/<id>/`, the selection, and site state outside it.
fn release_image(id: &[u8], record: Option<&[u8]>, selected: Option<&[u8]>) -> Disk {
    let disk = Disk(Rc::new(RefCell::new(BTreeMap::new())));
    absd_fs::format(&mut disk.clone(), 7).unwrap();
    let mut fs = Fs::mount(disk.clone(), true).unwrap();
    let mut tree = b"/releases/".to_vec();
    tree.extend_from_slice(id);
    for dir in [&b"/etc"[..], b"/ssh", b"/home", b"/absd"] {
        fs.mkdir(dir).unwrap();
    }
    for below in [&b"/bin"[..], b"/share/man/man1"] {
        let mut path = tree.clone();
        path.extend_from_slice(below);
        mkdirs(&mut fs, &path);
    }
    let file = |below: &[u8]| {
        let mut path = tree.clone();
        path.extend_from_slice(below);
        path
    };
    put(&mut fs, &file(b"/bin/ls"), b"ELF release ls");
    put(&mut fs, &file(b"/share/man/man1/ls.1"), b".Dd ls");
    put(&mut fs, b"/etc/motd", b"hello\n");
    put(&mut fs, b"/ssh/host_ed25519_seed", SEED);
    if let Some(record) = record {
        put(&mut fs, &file(b"/release"), record);
    }
    if let Some(selected) = selected {
        put(&mut fs, b"/absd/selected", selected);
    }
    fs.sync().unwrap();
    disk
}

fn mine() -> absd_release::Record {
    absd_release::compiled()
}

fn select(disk: &Disk) -> Result<Vec<u8>, absd_release::Refusal> {
    let mut fs = Fs::mount(disk.clone(), true).unwrap();
    crate::release::select(&mut fs, &mine())
}

#[test]
fn the_release_record_check_names_each_reason() {
    use absd_release::Refusal;
    let id = mine().release;
    let mut selected = id.clone();
    selected.push(b'\n');
    let good = absd_release::encode(&mine());
    assert_eq!(select(&release_image(&id, Some(&good), Some(&selected))), Ok(id.clone()));
    // Without the trailing newline too.
    assert_eq!(select(&release_image(&id, Some(&good), Some(&id))), Ok(id.clone()));
    assert_eq!(
        select(&release_image(&id, Some(&good), None)),
        Err(Refusal::NoSelectedRelease)
    );
    for bad in [&b""[..], b"Dev\n", b"a\n\n", b"../etc\n", b"a b\n"] {
        assert_eq!(
            select(&release_image(&id, Some(&good), Some(bad))),
            Err(Refusal::MalformedSelected),
            "{bad:?}"
        );
    }
    // The selection names a release whose record is not on the disk.
    assert_eq!(
        select(&release_image(&id, Some(&good), Some(b"other\n"))),
        Err(Refusal::NoReleaseTree)
    );
    assert_eq!(
        select(&release_image(&id, None, Some(&selected))),
        Err(Refusal::NoReleaseTree)
    );
    // A valid record copied under a different tree name does not
    // authenticate that tree as the selected release.
    assert_ne!(id.as_slice(), b"other");
    assert_eq!(
        select(&release_image(b"other", Some(&good), Some(b"other\n"))),
        Err(Refusal::ReleaseMismatch)
    );
    let mut truncated = good.clone();
    truncated.pop();
    assert_eq!(
        select(&release_image(&id, Some(&truncated), Some(&selected))),
        Err(Refusal::MalformedRecord)
    );
    let mut damaged = good.clone();
    let at = damaged.iter().position(|b| *b == b'=').unwrap() + 1;
    damaged[at] = if damaged[at] == b'x' { b'y' } else { b'x' };
    assert_eq!(
        select(&release_image(&id, Some(&damaged), Some(&selected))),
        Err(Refusal::CheckMismatch)
    );
    // An oversized record is malformed, not read without bound.
    let mut huge = good.clone();
    huge.extend_from_slice(&[b'#'; 8192]);
    assert_eq!(
        select(&release_image(&id, Some(&huge), Some(&selected))),
        Err(Refusal::MalformedRecord)
    );
    type FieldChange = (fn(&mut absd_release::Record), Refusal);
    let fields: [FieldChange; 5] = [
        (|r| r.release = b"other".to_vec(), Refusal::ReleaseMismatch),
        (|r| r.kernel_abi += 1, Refusal::KernelAbiMismatch),
        (|r| r.fsd_protocol += 1, Refusal::FsdProtocolMismatch),
        (|r| r.fs_format -= 1, Refusal::FsFormatMismatch),
        (|r| r.app_abi += 1, Refusal::AppAbiMismatch),
    ];
    for (change, refusal) in fields {
        let mut theirs = mine();
        change(&mut theirs);
        // The tree is where the selection says, whatever the record claims.
        let record = absd_release::encode(&theirs);
        assert_eq!(
            select(&release_image(&id, Some(&record), Some(&selected))),
            Err(refusal)
        );
    }
}

fn bound_harness(disk: &Disk) -> Harness {
    let mut h = Harness::new(disk);
    let id = select(disk).unwrap();
    assert!(h.server.bind_release(&id));
    // Once per boot: a second binding is refused and changes nothing.
    assert!(!h.server.bind_release(b"other"));
    h
}

#[test]
fn bin_and_share_are_served_from_the_selected_release_and_releases_is_unreachable() {
    let id = mine().release;
    let mut selected = id.clone();
    selected.push(b'\n');
    let disk = release_image(&id, Some(&absd_release::encode(&mine())), Some(&selected));
    let mut h = bound_harness(&disk);
    // The control channel (sshd: /ssh and /bin read-only).
    assert_eq!(h.read_all(CONTROL, b"/bin/ls").unwrap(), b"ELF release ls");
    assert_eq!(h.names(CONTROL, b"/").unwrap(), names(&[b"bin", b"ssh"]));
    assert_eq!(h.names(CONTROL, b"/bin").unwrap(), names(&[b"ls"]));
    let mut mounts = session_mounts(b"s1");
    mounts.push(Mount::new(b"/share", false));
    assert_eq!(h.bind(1, &[], &mounts), 0);
    assert_eq!(h.read_all(1, b"/bin/ls").unwrap(), b"ELF release ls");
    assert_eq!(h.read_all(1, b"/share/man/man1/ls.1").unwrap(), b".Dd ls");
    assert_eq!(
        h.names(1, b"/").unwrap(),
        names(&[b"bin", b"etc", b"home", b"share", b"tmp"])
    );
    assert_eq!(h.path_op(1, op::STAT, b"/bin/ls"), 0);
    let (code, path) = h.call(1, Frame::request(op::CANONICAL).bytes(b"/bin/../bin/ls").finish());
    assert_eq!((code, path.as_slice()), (7, &b"/bin/ls"[..]));
    // The tree itself, by any spelling, on any channel.
    let mut tree = b"/releases/".to_vec();
    tree.extend_from_slice(&id);
    let mut tree_ls = tree.clone();
    tree_ls.extend_from_slice(b"/bin/ls");
    for channel in [CONTROL, 1] {
        for path in [
            &b"/releases"[..],
            &tree,
            &tree_ls,
            b"/home/operator/../../releases",
            b"/bin/../releases",
        ] {
            assert_eq!(h.open(channel, 1, path), status::NOT_FOUND, "{path:?}");
            assert_eq!(h.path_op(channel, op::STAT, path), status::NOT_FOUND);
            assert_eq!(h.names(channel, path), Err(status::NOT_FOUND));
            assert_eq!(
                h.status(channel, Frame::request(op::CANONICAL).bytes(path).finish()),
                status::NOT_FOUND
            );
        }
    }
    // Read-only, and nothing writes through a binding into /releases.
    assert_eq!(h.open(1, 2 | 8, b"/bin/new"), status::READ_ONLY);
    assert_eq!(h.path_op(1, op::UNLINK, b"/bin/ls"), status::READ_ONLY);
    assert_eq!(
        h.rename(1, b"/home/operator/x", b"/releases/x", false),
        status::NOT_FOUND
    );
    // No binding may name the tree, and no child narrows into it.
    for mounts in [
        vec![Mount::new(b"/releases", false)],
        vec![Mount::new(&tree, true)],
        vec![Mount::new(b"/releases/x/bin", false)],
    ] {
        assert_eq!(h.bind(2, &[], &mounts), status::INVALID);
    }
    assert_eq!(h.bind(3, &[4], &session_mounts(b"s3")), 0);
    let derive = Frame::request(op::DERIVE)
        .u8(1)
        .u8(derive::LIST)
        .mounts(&[Mount::new(&tree, false)])
        .finish();
    assert_eq!(h.status(3, derive), status::INVALID);
    // What the session writes lands in site state, outside the tree.
    assert_eq!(h.write_file(1, b"/home/operator/note", b"kept"), 0);
    let fs = Fs::mount(disk.clone(), false).unwrap();
    assert!(fs.stat(b"/home/operator/note").is_ok());
    assert!(fs.stat(b"/bin").is_err() && fs.stat(b"/share").is_err());
}

#[test]
fn the_selection_is_neither_visible_nor_writable_on_any_channel() {
    let id = mine().release;
    let mut selected = id.clone();
    selected.push(b'\n');
    let disk = release_image(&id, Some(&absd_release::encode(&mine())), Some(&selected));
    let mut h = bound_harness(&disk);
    let mut mounts = session_mounts(b"s1");
    mounts.push(Mount::new(b"/share", false));
    assert_eq!(h.bind(1, &[], &mounts), 0);
    for channel in [CONTROL, 1] {
        for path in [
            &b"/absd"[..],
            b"/absd/selected",
            b"/home/operator/../../absd/selected",
            b"/bin/../absd",
        ] {
            assert_eq!(h.open(channel, 1, path), status::NOT_FOUND, "{path:?}");
            assert_eq!(h.path_op(channel, op::STAT, path), status::NOT_FOUND);
            assert_eq!(h.names(channel, path), Err(status::NOT_FOUND));
            assert_eq!(
                h.status(channel, Frame::request(op::CANONICAL).bytes(path).finish()),
                status::NOT_FOUND
            );
        }
        let root = h.names(channel, b"/").unwrap();
        assert!(!root.iter().any(|name| name.as_slice() == b"absd"), "{root:?}");
    }
    // No write reaches it: not by creating, unlinking, or renaming onto it.
    assert_eq!(h.open(1, 2 | 8, b"/absd/selected"), status::NOT_FOUND);
    assert_eq!(h.path_op(1, op::UNLINK, b"/absd/selected"), status::NOT_FOUND);
    assert_eq!(h.write_file(1, b"/home/operator/sel", b"other\n"), 0);
    assert_eq!(
        h.rename(1, b"/home/operator/sel", b"/absd/selected", false),
        status::NOT_FOUND
    );
    // No binding or derived child may name it.
    for mounts in [
        vec![Mount::new(b"/absd", true)],
        vec![Mount::new(b"/absd", false)],
        vec![Mount::new(b"/absd/x", true)],
    ] {
        assert_eq!(h.bind(2, &[], &mounts), status::INVALID);
    }
    assert_eq!(h.bind(3, &[4], &session_mounts(b"s3")), 0);
    let derive = Frame::request(op::DERIVE)
        .u8(1)
        .u8(derive::LIST)
        .mounts(&[Mount::new(b"/absd", false)])
        .finish();
    assert_eq!(h.status(3, derive), status::INVALID);
    // The selection on the disk is untouched.
    let mut fs = Fs::mount(disk.clone(), false).unwrap();
    let handle = fs
        .open(b"/absd/selected", OpenFlags { read: true, write: false, create: false, create_new: false, truncate: false })
        .unwrap();
    let mut bytes = vec![0u8; 64];
    let count = fs.read_at(handle, 0, &mut bytes).unwrap();
    assert_eq!(&bytes[..count], &selected[..]);
}

#[test]
fn without_a_bound_release_paths_are_as_stored_and_releases_is_still_hidden() {
    let disk = image();
    let mut fs = Fs::mount(disk.clone(), true).unwrap();
    mkdirs(&mut fs, b"/releases/x/bin");
    put(&mut fs, b"/releases/x/bin/ls", b"hidden");
    fs.sync().unwrap();
    let mut h = Harness::new(&disk);
    assert_eq!(h.read_all(CONTROL, b"/bin/ls").unwrap(), b"ELF ls");
    assert_eq!(h.open(CONTROL, 1, b"/releases/x/bin/ls"), status::NOT_FOUND);
    assert_eq!(h.bind(1, &[], &session_mounts(b"s1")), 0);
    assert_eq!(
        h.names(1, b"/").unwrap(),
        names(&[b"bin", b"etc", b"home", b"tmp"])
    );
}

#[test]
fn version_answers_on_every_channel_with_the_compiled_identity() {
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(h.bind(1, &[2], &session_mounts(b"s1")), 0);
    // Control, a bound session, its unbound spare, a never-bound slot.
    for channel in [CONTROL, 1, 2, 5] {
        let (code, payload) = h.call(channel, Frame::request(op::VERSION).finish());
        assert_eq!(code, 0, "channel {channel}");
        let mut expected = Vec::new();
        expected.extend_from_slice(&absd_release::FSD_PROTOCOL.to_le_bytes());
        expected.extend_from_slice(&absd_release::FS_FORMAT.to_le_bytes());
        expected.extend_from_slice(&(absd_release::RELEASE_ID.len() as u16).to_le_bytes());
        expected.extend_from_slice(absd_release::RELEASE_ID.as_bytes());
        assert_eq!(payload, expected);
        let version = crate::version::decode(&payload).unwrap();
        assert_eq!(
            (version.fsd_protocol, version.fs_format, version.release.as_slice()),
            (3, 2, absd_release::RELEASE_ID.as_bytes())
        );
    }
    // A request with fields after the op is not a VERSION request.
    assert_eq!(
        h.status(1, Frame::request(op::VERSION).u8(0).finish()),
        status::INVALID
    );
    // The protocol generation is the frame magic's digit.
    assert_eq!(proto::MAGIC[3], b'0' + absd_release::FSD_PROTOCOL as u8);
}

#[test]
fn the_handshake_bound_covers_the_file_servers_own_startup() {
    use crate::version::{ANSWER_TICKS, Refusal, TIMEOUT, check};
    // Clients start together with the file server and their request waits
    // in the channel until the server's loop takes it, so the bound is a
    // bound on the server's startup: the kernel bounds one wedged device
    // operation at 20_000 ticks (ata POLL_LIMIT) and the startup is several
    // operations; a storage latency episode stretched a 0.6 s startup to
    // 11_168 ms (acceptance-7, 2026-10-31) and the former 5000-tick bound
    // refused the served worker pre-ready. Sixty seconds, no less.
    const {
        assert!(ANSWER_TICKS >= 60_000, "handshake bound shrank below the file server's startup allowance");
        assert!(ANSWER_TICKS >= 3 * 20_000);
        assert!(ANSWER_TICKS > 5 * 11_168);
    }
    // The kernel's timeout code still reads as the one-line no_answer refusal.
    assert_eq!(check(Err(TIMEOUT), false), Err(Refusal::NoAnswer));
    assert_eq!(check(Err(TIMEOUT), true), Err(Refusal::NoAnswer));
    assert_eq!(Refusal::NoAnswer.line(), "FSD PROTOCOL REFUSED reason=no_answer");
}

#[test]
fn the_client_check_refuses_every_wrong_answer_with_one_line() {
    use crate::version::{Refusal, check};
    let answer = |protocol: u32, release: &[u8]| {
        let mut payload = Vec::new();
        payload.extend_from_slice(&protocol.to_le_bytes());
        payload.extend_from_slice(&absd_release::FS_FORMAT.to_le_bytes());
        payload.extend_from_slice(&(release.len() as u16).to_le_bytes());
        payload.extend_from_slice(release);
        Ok((0i64, payload))
    };
    let me = absd_release::RELEASE_ID.as_bytes();
    assert!(check(answer(3, me), false).is_ok());
    assert!(check(answer(3, me), true).is_ok());
    // A client that does not ask for the release ignores it; sshd does.
    assert!(check(answer(3, b"other"), false).is_ok());
    type AnswerCase = (Result<(i64, Vec<u8>), i64>, bool, Refusal, &'static str);
    let cases: [AnswerCase; 7] = [
        (answer(2, me), false, Refusal::Protocol { server: 2 }, "FSD PROTOCOL REFUSED server=2 required=3"),
        (Err(-110), false, Refusal::NoAnswer, "FSD PROTOCOL REFUSED reason=no_answer"),
        (Err(-5), false, Refusal::NoServer(-5), "FSD PROTOCOL REFUSED reason=no_server status=-5"),
        (Ok((-95, Vec::new())), false, Refusal::Refused(-95), "FSD PROTOCOL REFUSED reason=refused status=-95"),
        (Ok((0, vec![2, 0, 0])), false, Refusal::Malformed, "FSD PROTOCOL REFUSED reason=malformed_answer"),
        (answer(3, b"Bad Id"), false, Refusal::Malformed, "FSD PROTOCOL REFUSED reason=malformed_answer"),
        (
            answer(3, b"other"),
            true,
            Refusal::Release { server: b"other".to_vec() },
            "",
        ),
    ];
    for (given, require_release, refusal, line) in cases {
        let refused = check(given, require_release).unwrap_err();
        assert_eq!(refused, refusal);
        if !line.is_empty() {
            assert_eq!(refused.line(), line);
        }
    }
    assert_eq!(
        Refusal::Release { server: b"other".to_vec() }.line(),
        format!("FSD PROTOCOL REFUSED server_release=other required_release={}", absd_release::RELEASE_ID)
    );
}

#[test]
fn an_unsupported_format_has_its_own_errno() {
    use crate::server::errno;
    assert_eq!(errno(Error::UnsupportedFormat), status::UNSUPPORTED);
    let others = [
        Error::NotFound, Error::Exists, Error::NotDir, Error::IsDir, Error::NotEmpty,
        Error::NoSpace, Error::ReadOnlyFs, Error::Denied, Error::Invalid, Error::WouldBlock,
        Error::BadHandle, Error::Device(-1), Error::Device(-5), Error::Poisoned,
        Error::Unformatted, Error::NotBlank, Error::Corrupt("x"),
    ];
    for other in others {
        assert_ne!(errno(other), status::UNSUPPORTED, "{other:?}");
    }
}

fn mtime_of(payload: &[u8]) -> u64 {
    assert_eq!(payload.len(), proto::ATTR_BYTES);
    u64::from_le_bytes(payload[40..48].try_into().unwrap())
}

#[test]
fn stat_carries_mtime_from_the_server_clock() {
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(proto::ATTR_BYTES, 48);
    assert_eq!(h.bind(1, &[], &session_mounts(b"s1")), 0);
    let (code, payload) = h.call(1, Frame::request(op::STAT).bytes(b"/etc/motd").finish());
    assert_eq!(code, 0);
    assert_eq!(mtime_of(&payload), 0, "the image was written without a clock");
    h.server.clock(5000, || Some(1_800_000_000));
    assert_eq!(h.write_file(1, b"/home/operator/f", b"one"), 0);
    let (_, payload) = h.call(1, Frame::request(op::STAT).bytes(b"/home/operator/f").finish());
    assert_eq!(mtime_of(&payload), 1_800_000_000);
    let handle = h.open(1, 1, b"/home/operator/f");
    let (_, payload) = h.call(1, Frame::request(op::FSTAT).u64(handle as u64).finish());
    assert_eq!(mtime_of(&payload), 1_800_000_000);
    let (count, payload) = h.call(1, Frame::request(op::READ_DIR).bytes(b"/home/operator").finish());
    assert_eq!(count, 1);
    assert_eq!(mtime_of(&payload[2 + 1..]), 1_800_000_000);
}

#[test]
fn the_server_clock_reads_the_wall_clock_at_most_every_bound() {
    let disk = image();
    let mut h = Harness::new(&disk);
    let reads = Cell::new(0);
    let read = |value: Option<u64>| {
        let reads = &reads;
        move || {
            reads.set(reads.get() + 1);
            value
        }
    };
    h.server.clock(1000, read(Some(100)));
    h.server.clock(1000 + crate::server::CLOCK_TICKS - 1, read(Some(999)));
    assert_eq!(reads.get(), 1, "a recent reading is reused");
    h.server.fs.mkdir(b"/a").unwrap();
    assert_eq!(h.server.fs.stat(b"/a").unwrap().mtime, 100);
    h.server.clock(1000 + crate::server::CLOCK_TICKS, read(None));
    assert_eq!(reads.get(), 2);
    h.server.fs.mkdir(b"/b").unwrap();
    assert_eq!(h.server.fs.stat(b"/b").unwrap().mtime, 0, "a refused reading is unknown");
    // Ticks that go backwards (a new boot's server) read again.
    h.server.clock(10, read(Some(200)));
    assert_eq!(reads.get(), 3);
}

#[test]
fn an_mtime_shows_as_a_minute_or_unknown() {
    use crate::civil::mtime_column;
    assert_eq!(mtime_column(0), "-", "0 is unknown, not 1970");
    assert_eq!(mtime_column(1), "1970-01-01 00:00");
    assert_eq!(mtime_column(1_790_487_252), "2026-09-27 05:34");
    assert_eq!(mtime_column(951_782_399), "2000-02-28 23:59");
}

/// A released channel leaves draining exactly once, counted, whichever way
/// it leaves: the loop seeing it quiet (`settle`) or a BIND taking it over
/// while it is already quiet. Found under KVM: the churn column's 300 shell
/// sessions settled 899 of 900 channels because a BIND for the next session
/// cleared a quiet spare's draining flag before the loop's quiet read.
#[test]
fn a_bind_that_takes_over_a_quiet_draining_channel_counts_its_settlement() {
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(h.server.settled(), 0);
    // A shell session: its slot and two spares.
    assert_eq!(h.bind(1, &[2, 3], &session_mounts(b"first")), 0);
    assert_eq!(
        h.status(CONTROL, Frame::request(op::RELEASE).u8(1).finish()),
        0
    );
    assert!(h.server.draining(1) && h.server.draining(2) && h.server.draining(3));
    // The loop sees the slot quiet and settles it.
    assert!(h.server.settle(1, quiet(1)));
    assert_eq!(h.server.settled(), 1);
    // The next session's BIND arrives before the loop reaches the spares,
    // which are already quiet: the bind succeeds and takes them over.
    assert_eq!(h.bind(1, &[2, 3], &session_mounts(b"second")), 0);
    assert!(!h.server.draining(2) && !h.server.draining(3));
    // Every channel the first session released is counted once.
    assert_eq!(h.server.settled(), 3);
    // A settle after the takeover finds nothing to settle and counts nothing.
    assert!(!h.server.settle(2, quiet(2)));
    assert_eq!(h.server.settled(), 3);
    // Releasing the second session and settling each channel counts three more.
    assert_eq!(
        h.status(CONTROL, Frame::request(op::RELEASE).u8(1).finish()),
        0
    );
    for channel in [1, 2, 3] {
        assert!(h.server.settle(channel, quiet(channel)));
    }
    assert_eq!(h.server.settled(), 6);
}

/// N6: on the server route `canonical` answers -22 only for a component over
/// `MAX_NAME` (255) bytes or a path over `MAX_PATH` (4096) bytes (as for an
/// empty path or a NUL, which `realpath` never sends); dot components are
/// normalized, not refused. The runtime adds -22 for a result over the
/// caller's capacity (storage.rs, not reachable on the host).
#[test]
fn canonical_refuses_invalid_only_for_long_names_and_long_paths() {
    let disk = image();
    let mut h = Harness::new(&disk);
    let mut canonical =
        |path: &[u8]| h.call(CONTROL, Frame::request(op::CANONICAL).bytes(path).finish());
    let mut name = b"/bin/".to_vec();
    name.extend(core::iter::repeat_n(b'a', 256));
    assert_eq!(canonical(&name).0, status::INVALID);
    name.pop();
    assert_eq!(canonical(&name).0, status::NOT_FOUND, "255 bytes is a valid name");
    let mut deep = b"/bin".to_vec();
    while deep.len() <= proto::MAX_PATH {
        deep.push(b'/');
        deep.extend(core::iter::repeat_n(b'b', 200));
    }
    assert_eq!(canonical(&deep).0, status::INVALID);
    assert_eq!(canonical(b"").0, status::INVALID);
    assert_eq!(canonical(b"/bin/./../bin//ls"), (7, b"/bin/ls".to_vec()));
}

#[test]
fn health_reads_this_boots_recovery_line_and_nothing_else() {
    use crate::log::{Generation, Unknown, generation, line};
    let a = "aa".repeat(16);
    let b = "bb".repeat(16);
    let log = |lines: &[(&str, &str)]| -> Vec<u8> {
        lines.iter().flat_map(|(program, text)| line(Some(1_792_052_576), program, text)).collect()
    };
    let boot_a = log(&[
        ("fsd", &format!("started: boot {a}, uptime 412 ms")),
        ("fsd", "FSD HOST KEY ed25519 path=/ssh/host_ed25519_seed"),
        ("fsd", "FSD RECOVERY seq=7 streak=0 previous=ended"),
        ("fsd", "FSD READY channels=11 slots=10 fs_seq=90 formatted=false fs_objects=84"),
    ]);
    let boot_b = log(&[
        ("fsd", &format!("started: boot {b}, uptime 405 ms")),
        ("fsd", "FSD RECOVERY seq=8 streak=1 previous=failed"),
    ]);
    let both: Vec<u8> = [boot_a.clone(), boot_b.clone()].concat();
    // This boot's line, never the other boot's.
    assert_eq!(generation(b"", &both, &b), Ok(Generation { seq: 8, streak: 1, previous: "failed" }));
    assert_eq!(generation(b"", &both, &a), Ok(Generation { seq: 7, streak: 0, previous: "ended" }));
    // Rotated between the start and the recovery line: still found.
    let (head, tail) = boot_b.split_at(boot_b.iter().position(|&c| c == b'\n').unwrap() + 1);
    assert_eq!(generation(head, tail, &b), Ok(Generation { seq: 8, streak: 1, previous: "failed" }));
    // Rotated out entirely, or never written.
    assert_eq!(generation(b"", &boot_a, &b), Err(Unknown::NoBootLine));
    assert_eq!(generation(b"", b"", &b), Err(Unknown::NoBootLine));
    // Started, but the recovery line was dropped; a later start does not lend its line.
    let dropped = log(&[("fsd", &format!("started: boot {b}, uptime 1 ms")), ("fsd", "log: 1 lines dropped")]);
    assert_eq!(generation(b"", &dropped, &b), Err(Unknown::NoRecoveryLine));
    let restarted = [dropped.clone(), log(&[("fsd", &format!("started: boot {b}, uptime 9 ms")),
                                            ("fsd", "FSD RECOVERY seq=9 streak=0 previous=none")])].concat();
    assert_eq!(generation(b"", &restarted, &b), Err(Unknown::NoRecoveryLine));
    // Malformed recovery lines are refused, not read.
    for bad in ["seq=8 streak=1 previous=maybe", "seq=8 streak=x previous=failed", "seq=8 streak=1",
                "seq=8 streak=1 previous=failed extra", "streak=1 seq=8 previous=failed", "seq= streak=1 previous=none"] {
        let text = log(&[("fsd", &format!("started: boot {b}, uptime 1 ms")), ("fsd", &format!("FSD RECOVERY {bad}"))]);
        assert_eq!(generation(b"", &text, &b), Err(Unknown::Malformed), "{bad}");
    }
    // Another program's lines and an unstamped line are not the file server's.
    let foreign = log(&[("sshd", &format!("started: boot {b}, uptime 1 ms")), ("sshd", "FSD RECOVERY seq=1 streak=0 previous=none")]);
    assert_eq!(generation(b"", &foreign, &b), Err(Unknown::NoBootLine));
    assert_eq!(generation(b"", format!("started: boot {b}, x\n").as_bytes(), &b), Err(Unknown::NoBootLine));
}

#[test]
fn civil_correction_generation_invalidates_the_real_filesystem_clock_cache() {
    let disk=image();let mut h=Harness::new(&disk);
    h.server.observe_clock_generation(1);h.server.clock(1000,||Some(1_800_000_000));
    h.server.fs.mkdir(b"/before").unwrap();assert_eq!(h.server.fs.stat(b"/before").unwrap().mtime,1_800_000_000);
    h.server.clock(1001,||Some(100));h.server.fs.mkdir(b"/cached").unwrap();assert_eq!(h.server.fs.stat(b"/cached").unwrap().mtime,1_800_000_000);
    h.server.observe_clock_generation(2);h.server.clock(1002,||Some(100));
    h.server.fs.mkdir(b"/after").unwrap();assert_eq!(h.server.fs.stat(b"/after").unwrap().mtime,100);
    h.server.forget_clock();h.server.clock(1003,||None);h.server.fs.mkdir(b"/unknown").unwrap();assert_eq!(h.server.fs.stat(b"/unknown").unwrap().mtime,0);
}

#[test]
fn journal_read_write_and_retention_authority_are_distinct() {
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(h.bind(1, &[], &[Mount::new(b"/var/log", true)]), status::INVALID);
    assert_eq!(h.bind(1, &[], &[Mount::new(b"/var", true)]), status::INVALID);
    assert_eq!(h.bind(1, &[], &[Mount::new(b"/var/log", false)]), 0);
    assert_eq!(h.write_file(1, b"/var/log/forged", b"kernel authentication accepted"), status::READ_ONLY);
    assert_eq!(h.path_op(1, op::UNLINK, b"/var/log/journal/current"), status::READ_ONLY);
    assert_eq!(h.bind(2, &[], &[Mount::new(b"/home/operator", false)]), 0);
    assert_eq!(h.open(2, 1, b"/var/log/journal/current"), status::NOT_FOUND);
}

#[test]
fn maintenance_channel_writes_the_report_directory_and_nothing_else() {
    let disk = image();
    let mut h = Harness::new(&disk);
    h.server.fs.mkdir(b"/var").unwrap();
    h.server.fs.mkdir(crate::maintenance::DIR).unwrap();
    assert!(h.server.attach_maintenance(6));
    assert!(!h.server.attach_maintenance(0));
    assert!(!h.server.attach_maintenance(6));
    assert_eq!(h.write_file(6, crate::maintenance::REPORT, b"ABSD_MAINTENANCE_REPORT v1\n"), 0);
    assert_eq!(h.open(6, 2, b"/ssh/host_ed25519_seed"), status::NOT_FOUND);
    assert_eq!(h.write_file(6, b"/home/operator/forged", b"x"), status::NOT_FOUND);
    assert_eq!(h.status(6, Frame::request(op::BIND).u8(2).u8(0).mounts(&[]).finish()), status::DENIED);
    assert_eq!(h.status(6, Frame::request(op::LOGGER_BEGIN).finish()), status::DENIED);
    // A session sees the report read-only and cannot replace it.
    assert_eq!(h.bind(1, &[], &[Mount::new(crate::maintenance::DIR, false)]), 0);
    assert_eq!(h.write_file(1, crate::maintenance::REPORT, b"forged"), status::READ_ONLY);
    assert_eq!(h.read_all(1, crate::maintenance::REPORT).unwrap(), b"ABSD_MAINTENANCE_REPORT v1\n");
}

/// Startup without the inspection selected leaves `/var/maintenance` alone,
/// whatever is there; selected, the directory is required or created.
#[test]
fn maintenance_directory_is_prepared_only_when_the_inspection_is_selected() {
    use crate::maintenance::{DIR, prepare};
    let disk = image();
    let mut fs = Fs::mount(disk.clone(), true).unwrap();
    fs.mkdir(b"/var").unwrap();
    // An ordinary boot: nothing is created.
    assert_eq!(prepare(&mut fs, false), Ok(()));
    assert_eq!(fs.stat(DIR).map(|a| a.kind), Err(Error::NotFound));
    // A regular file in the way stops nothing in an ordinary boot ...
    let handle = fs.open(DIR, OpenFlags { write: true, create: true, ..Default::default() }).unwrap();
    fs.close(handle).unwrap();
    assert_eq!(prepare(&mut fs, false), Ok(()));
    assert_eq!(fs.stat(DIR).map(|a| a.kind), Ok(Kind::File));
    // ... and is refused only when the inspection is selected.
    assert_eq!(prepare(&mut fs, true), Err(Error::NotDir));
    fs.unlink(DIR).unwrap();
    assert_eq!(prepare(&mut fs, true), Ok(()));
    assert_eq!(fs.stat(DIR).map(|a| a.kind), Ok(Kind::Dir));
    assert_eq!(prepare(&mut fs, true), Ok(()));
}

/// sshd asks for the report directory in every session; the server grants
/// it only in a boot whose init attached the inspector's channel.
#[test]
fn sessions_mount_the_report_directory_only_in_an_inspector_boot() {
    let disk = image();
    let mut h = Harness::new(&disk);
    h.server.fs.mkdir(b"/var").unwrap();
    h.server.fs.mkdir(crate::maintenance::DIR).unwrap();
    let mounts = [Mount::new(b"/home/operator", true), Mount::new(crate::maintenance::DIR, false)];
    // No inspector: the ceiling is dropped, the session's other mounts stand.
    assert_eq!(h.bind(1, &[], &mounts), 0);
    assert_eq!(h.write_file(1, b"/home/operator/note", b"ok"), 0);
    assert_eq!(h.open(1, 1, crate::maintenance::DIR), status::NOT_FOUND);
    assert_eq!(h.open(1, 1, crate::maintenance::REPORT), status::NOT_FOUND);
    // The inspector attached: a session bound afterwards sees the report.
    assert!(h.server.attach_maintenance(6));
    assert_eq!(h.write_file(6, crate::maintenance::REPORT, b"ABSD_MAINTENANCE_REPORT v1\n"), 0);
    assert_eq!(h.bind(2, &[], &mounts), 0);
    assert_eq!(h.read_all(2, crate::maintenance::REPORT).unwrap(), b"ABSD_MAINTENANCE_REPORT v1\n");
    assert_eq!(h.write_file(2, crate::maintenance::REPORT, b"forged"), status::READ_ONLY);
}

#[test]
fn dedicated_logger_channel_restarts_retire_opens_and_refuse_other_authority() {
    use crate::journal::Journal;
    use crate::journal_rpc::RpcStore;
    let disk=image();let mut h=Harness::new(&disk);
    h.server.fs.mkdir(b"/var").unwrap();h.server.fs.mkdir(b"/var/log").unwrap();
    assert!(h.server.attach_logger(6));
    assert!(!h.server.attach_logger(0));assert!(!h.server.attach_logger(6));
    assert_eq!(h.status(0,Frame::request(op::LOGGER_BEGIN).finish()),status::DENIED);
    assert_eq!(h.bind(1,&[],&[Mount::new(b"/var/log",false)]),0);
    assert_eq!(h.status(1,Frame::request(op::LOGGER_BEGIN).finish()),status::DENIED);
    assert_eq!(h.status(6,Frame::request(op::BIND).u8(2).u8(0).mounts(&[]).finish()),status::DENIED);
    assert_eq!(h.open(6,2,b"/ssh/host_ed25519_seed"),status::NOT_FOUND);
    assert_eq!(h.open(6,2,b"/var/log/fsd"),status::NOT_FOUND);
    assert_eq!(h.open(6,10,b"/var/log/not-a-journal-file"),status::NOT_FOUND);
    let boot=*b"0123456789abcdef0123456789abcdef";
    {
        let mut rpc=RpcStore::new(|frame|Ok(h.call(6,frame)));
        rpc.begin().unwrap();
        let mut j=Journal::new(boot);j.open(&mut rpc).unwrap();
        let r=j.capture(1,"service.sshd",3,Some(9),0,b"before collector crash").unwrap();j.persist(&mut rpc,&r);j.sync(&mut rpc).unwrap();
        // Leave live file handles, just as a dying process does.
    }
    assert!(h.server.capacity().1>0);
    {
        let mut rpc=RpcStore::new(|frame|Ok(h.call(6,frame)));
        rpc.begin().unwrap();let mut j=Journal::new(boot);j.open(&mut rpc).unwrap();assert_eq!(j.resumed_kernel,Some(9));
        let r=j.capture(2,"service.sshd",3,Some(10),0,b"after collector restart").unwrap();j.persist(&mut rpc,&r);j.sync(&mut rpc).unwrap();
    }
    assert_eq!(h.write_file(1,b"/var/log/journal/current",b"forged"),status::READ_ONLY);
    assert!(h.read_all(1,b"/var/log/journal/current").unwrap().windows(23).any(|w|w==b"after collector restart"));
}

#[test]
fn logger_handoff_drops_partial_old_request_and_ignores_old_replies() {
    let disk=image();let mut h=Harness::new(&disk);h.server.fs.mkdir(b"/var").unwrap();h.server.fs.mkdir(b"/var/log").unwrap();
    assert!(h.server.attach_logger(6));
    let old_seq=(100u64<<32)|7;let new_seq=(101u64<<32)|1;
    let mut old=Frame::request(op::WRITE_AT).u64(999).u64(0).bytes(b"not a completed old request").finish();proto::stamp_seq(&mut old,old_seq);
    let mut hello=Frame::request(op::LOGGER_BEGIN).finish();proto::stamp_seq(&mut hello,new_seq);
    let mut inbox=Inbox::new();inbox.push(&old[..proto::HEADER+3]);inbox.push(&hello);assert_eq!(inbox.take(),Taken::Nothing);inbox.idle();
    let Taken::Frame{seq,body}=inbox.take()else{panic!("new logger hello not recovered")};assert_eq!(seq,new_seq);
    let mut answer=h.server.dispatch(6,&body,&quiet,1);proto::stamp_seq(&mut answer,seq);
    let mut stale=Frame::reply(123).bytes(b"old reply").finish();proto::stamp_seq(&mut stale,old_seq);
    let mut replies=Inbox::new();replies.push(&stale);replies.push(&answer);
    let body=replies.take_for(new_seq).unwrap();assert_eq!(i64::from_le_bytes(body[..8].try_into().unwrap()),0);
    // Also recover a reader that died in a reply header, at the real
    // bounded transport's quiet/resynchronization boundary.
    let mut partial=Frame::reply(0).bytes(&[b'x';100]).finish();proto::stamp_seq(&mut partial,old_seq);
    let mut replies=Inbox::new();replies.push(&partial[..proto::HEADER+3]);replies.push(&answer);assert!(replies.take_for(new_seq).is_none());replies.idle();assert!(replies.take_for(new_seq).is_some());
}

#[test]
fn six_shell_groups_bind_all_eighteen_session_channels_without_touching_logger() {
    let disk=image();let fs=Fs::mount(disk,true).unwrap();
    let mut h=Harness{server:Server::new(fs,19,vec![Mount::new(b"/ssh",false),Mount::new(b"/bin",false)]),pipes:quiet,now:1};
    assert!(h.server.attach_logger(19));assert_eq!(h.server.channels(),20);
    for primary in [7u8,10,13,16,1,4] {
        let name=format!("session-{primary}");
        assert_eq!(h.bind(primary,&[primary+1,primary+2],&session_mounts(name.as_bytes())),0);
    }
    assert_eq!(h.server.capacity().0,6);
    assert_eq!(h.bind(19,&[],&session_mounts(b"logger-must-stay-private")),status::BUSY);
    assert_eq!(h.bind(7,&[8,9],&session_mounts(b"already-bound")),status::BUSY);
    assert!(h.status(CONTROL,Frame::request(op::RELEASE).u8(7).finish())>=0);
    assert_eq!(h.bind(7,&[8,9],&session_mounts(b"replacement")),0);
    assert_eq!(h.server.capacity().0,6);
}

#[test]
fn configuration_owner_admits_initial_snapshot_without_lending_session_write_rights() {
    let mut fs = Fs::mount(image(), true).unwrap();
    configuration_selection(&mut fs);
    let mut server = Server::new(fs, 1, vec![Mount::new(b"/etc", false)]);
    let mut request = Frame::request(25).u8(2).u64(0);
    for bytes in [b"address 10.0.2.15\nnetmask 255.255.255.0\n".as_slice(), b"port 22\n", b"ssh-ed25519 test-public-only\n", b"absd\n"] {
        request = request.u16(bytes.len() as u16).bytes(bytes);
    }
    let frame = request.finish();
    let body = &frame[proto::HEADER..frame.len()-proto::TRAILER];
    let reply = server.dispatch(CONTROL, body, &|_| None, 100);
    assert_eq!(i64::from_le_bytes(reply[proto::HEADER..proto::HEADER+8].try_into().unwrap()), 0,
               "configuration persistence belongs to FSD's existing control owner");
    let reply = server.dispatch(1, body, &|_| None, 100);
    assert_eq!(i64::from_le_bytes(reply[proto::HEADER..proto::HEADER+8].try_into().unwrap()), status::DENIED);
}

fn configuration_snapshot(label: &[u8])->crate::config::Snapshot {
    crate::config::Snapshot::ssh([label.to_vec(),b"port 22\n".to_vec(),b"public keys only\n".to_vec(),b"absd\n".to_vec()])
}
fn configuration_selection(fs:&mut Fs<Disk>){
    if fs.stat(b"/absd").is_err(){fs.mkdir(b"/absd").unwrap();}
    if fs.stat(crate::release::SELECTED).is_err(){put(fs,crate::release::SELECTED,b"dev\n");fs.sync().unwrap();}
}
fn configuration_init(store:&mut crate::config::Store, fs:&mut Fs<Disk>){
    configuration_selection(fs);
    let mut bytes=vec![crate::config::INIT];bytes.extend_from_slice(&0u64.to_le_bytes());configuration_snapshot(b"old").encode(&mut bytes);
    store.request(fs,&mut Reader(&bytes),100,&[]).unwrap();
}
fn configuration_leak_replacement_slots(fs: &mut Fs<Disk>, directory: &[u8]) {
    for index in 0..64 {
        let mut path = directory.to_vec();
        path.extend_from_slice(format!("/.absd-replace-{index:04}").as_bytes());
        put(fs, &path, b"interrupted temporary");
    }
    fs.sync().unwrap();
}
#[test]
fn configuration_collect_reclaims_all_orphan_slots_in_owned_directories() {
    let mut fs = Fs::mount(image(), true).unwrap();
    let mut store = crate::config::Store::default();
    configuration_init(&mut store, &mut fs);
    let good = store.selected().unwrap();
    let generation = format!("/absd/config/g{good:016x}");
    configuration_leak_replacement_slots(&mut fs, crate::config::ROOT);
    configuration_leak_replacement_slots(&mut fs, generation.as_bytes());
    // The same spelling outside config custody is not ours to collect.
    put(&mut fs, b"/home/.absd-replace-0000", b"unrelated");
    store.collect(&mut fs, &[]).unwrap();
    assert_eq!(fs.stat(b"/absd/config/.absd-replace-0000"), Err(Error::NotFound));
    assert_eq!(fs.stat(format!("{generation}/.absd-replace-0063").as_bytes()), Err(Error::NotFound));
    assert!(fs.stat(b"/home/.absd-replace-0000").is_ok());
    configuration_try(&mut store, &mut fs, 500);
    assert_eq!(store.state.unwrap().good, good);
}
#[test]
fn configuration_pending_recovery_reclaims_64_slots_before_selector_publication() {
    let disk = image();
    let mut fs = Fs::mount(disk.clone(), true).unwrap();
    let mut store = crate::config::Store::default();
    configuration_init(&mut store, &mut fs);
    let good = store.selected();
    configuration_try(&mut store, &mut fs, 500);
    configuration_leak_replacement_slots(&mut fs, crate::config::ROOT);
    drop(fs);
    let mut fs = Fs::mount(disk, true).unwrap();
    let mut recovered = crate::config::Store::default();
    recovered.recover(&mut fs).unwrap();
    assert_eq!(recovered.selected(), good);
    assert_eq!(recovered.state.unwrap().pending, 0);
    configuration_try(&mut recovered, &mut fs, 1000);
}

fn configuration_try(store:&mut crate::config::Store,fs:&mut Fs<Disk>,now:u64)->u64{
    let state=store.state.unwrap();let mut bytes=vec![crate::config::TRY];bytes.extend_from_slice(&state.revision.to_le_bytes());bytes.extend_from_slice(&5u16.to_le_bytes());configuration_snapshot(b"new").encode(&mut bytes);
    store.request(fs,&mut Reader(&bytes),now,&[]).unwrap();store.state.unwrap().pending
}
#[test]
fn configuration_pending_never_boots_and_no_confirmation_expires_monotonically(){
    let disk=image();let mut fs=Fs::mount(disk.clone(),true).unwrap();let mut store=crate::config::Store::default();configuration_init(&mut store,&mut fs);
    let old=store.state.unwrap();let pending=configuration_try(&mut store,&mut fs,500);
    assert_ne!(pending,old.good);assert_eq!(store.selected(),Some(pending));
    assert!(!store.expire(&mut fs,5499).unwrap());
    assert!(store.expire(&mut fs,5500).unwrap());assert_eq!(store.selected(),Some(old.good));
    let second=configuration_try(&mut store,&mut fs,6000);assert!(second>pending,"retired candidate IDs never revive");
    drop(fs);
    // Fresh mount models a new boot epoch, not a concurrent second writer.
    let mut recovered=crate::config::Store::default();let mut reboot=Fs::mount(disk,true).unwrap();recovered.recover(&mut reboot).unwrap();
    assert_eq!(recovered.selected(),Some(old.good));assert_eq!(recovered.state.unwrap().pending,0);
}
#[test]
fn configuration_authorization_trial_is_refused_at_store_boundary_before_writes() {
    let disk = image();
    let mut h = Harness::new(&disk);
    configuration_init(&mut h.server.config, &mut h.server.fs);
    let state = h.server.config.state.unwrap();
    let before = disk.0.borrow().clone();
    let mut candidate = configuration_snapshot(b"new transport");
    candidate.0[2] = b"new provisional authority\n".to_vec();
    let mut request = Frame::request(op::CONFIG).u8(crate::config::TRY).u64(state.revision).u16(5).0;
    candidate.encode(&mut request);
    assert_eq!(h.status(CONTROL, Frame(request).finish()), status::DENIED);
    assert_eq!(h.server.config.state, Some(state));
    assert_eq!(*disk.0.borrow(), before, "refusal must precede persistence and generation allocation");
    assert_eq!(h.server.config.selected(), Some(state.good));
}
#[test]
fn configuration_confirm_refuses_stale_revision_candidate_and_deadline(){
    let mut fs=Fs::mount(image(),true).unwrap();let mut store=crate::config::Store::default();configuration_init(&mut store,&mut fs);let old=store.state.unwrap();let id=configuration_try(&mut store,&mut fs,1000);let state=store.state.unwrap();
    let request=|revision:u64,candidate:u64,basis:u8|{let mut out=vec![crate::config::CONFIRM];out.extend_from_slice(&revision.to_le_bytes());out.extend_from_slice(&candidate.to_le_bytes());out.push(basis);out.extend_from_slice(&9u64.to_le_bytes());out};
    for (rev,candidate,basis) in [(old.revision,id,1),(state.revision,id-1,1),(state.revision,id,0)]{
        assert!(store.request(&mut fs,&mut Reader(&request(rev,candidate,basis)),1001,&[]).is_err());assert_eq!(store.state,Some(state));
    }
    assert!(store.request(&mut fs,&mut Reader(&request(state.revision,id,1)),6000,&[]).is_err());
    store.request(&mut fs,&mut Reader(&request(state.revision,id,2)),5999,&[]).unwrap();
    assert_eq!(store.state.unwrap().good,id);assert_eq!(store.state.unwrap().previous,old.good);
    let confirmation=crate::config::read(&mut fs,&format!("/absd/config/g{id:016x}/confirmation").into_bytes(),200).unwrap();
    assert!(confirmation.starts_with(b"basis=local-operator session=9"));
}
#[test]
fn configuration_bootstrap_reserves_ids_before_partial_staging_and_collects_only_owned_retirements(){
    use crate::config::{State,Store,SELECTOR,ROOT,directory};
    let mut fs=Fs::mount(image(),true).unwrap();fs.mkdir(b"/absd").unwrap();fs.mkdir(ROOT).unwrap();
    put(&mut fs,crate::release::SELECTED,&absd_release::selected_bytes(b"dev",true).unwrap());
    let legacy=State{revision:1,good:0,previous:0,pending:0,next:2};put(&mut fs,SELECTOR,&legacy.encode());fs.mkdir(&directory(1)).unwrap();fs.sync().unwrap();
    let mut store=Store::default();store.recover(&mut fs).unwrap();assert_eq!(store.selected(),None);
    let mut request=vec![crate::config::INIT];request.extend_from_slice(&1u64.to_le_bytes());configuration_snapshot(b"new").encode(&mut request);
    store.request(&mut fs,&mut Reader(&request),100,&[]).unwrap();assert_eq!(store.state.unwrap().good,2);assert_eq!(fs.stat(&directory(1)),Err(Error::NotFound));
    fs.mkdir(&directory(1)).unwrap();assert_eq!(store.collect(&mut fs,&[1]),Err(Error::WouldBlock));assert!(fs.stat(&directory(1)).is_ok());
    store.collect(&mut fs,&[]).unwrap();assert_eq!(fs.stat(&directory(1)),Err(Error::NotFound));
}

#[test]
fn configuration_selector_matches_shared_host_vectors(){
    for line in include_str!("../config-selector.vectors").lines().filter(|line|!line.starts_with('#')&&!line.is_empty()){
        let fields:Vec<_>=line.split('\t').collect();let text=fields[3].as_bytes();let bytes:Vec<u8>=text.chunks(2).map(|p|u8::from_str_radix(core::str::from_utf8(p).unwrap(),16).unwrap()).collect();
        let result=crate::config::State::decode(&bytes);
        if fields[1]=="valid" {let state=result.unwrap();assert_eq!(state.good,fields[2].parse::<u64>().unwrap(),"{}",fields[0]);assert_eq!(state.encode().as_slice(),bytes);}
        else {assert!(result.is_err(),"{}",fields[0]);}
    }
}

#[derive(Clone)]
struct ConfigurationFaultDisk {
    disk:Disk,
    at:Rc<Cell<Option<usize>>>,
    count:Rc<Cell<usize>>,
}
impl ConfigurationFaultDisk {
    fn event(&self)->Result<(),Error>{let index=self.count.get();self.count.set(index+1);if self.at.get()==Some(index){return Err(Error::Device(-5));}Ok(())}
}
impl Device for ConfigurationFaultDisk {
    fn sectors(&self)->u64{self.disk.sectors()}
    fn read(&mut self,sector:u64,bytes:&mut [u8;SECTOR])->Result<(),Error>{self.disk.read(sector,bytes)}
    fn write(&mut self,sector:u64,bytes:&[u8;SECTOR])->Result<(),Error>{self.event()?;self.disk.write(sector,bytes)}
    fn flush(&mut self)->Result<(),Error>{self.event()?;self.disk.flush()}
}
fn configuration_fault_copy(disk:&Disk)->ConfigurationFaultDisk {
    ConfigurationFaultDisk{disk:Disk(Rc::new(RefCell::new(disk.0.borrow().clone()))),at:Rc::new(Cell::new(None)),count:Rc::new(Cell::new(0))}
}
fn configuration_trial_bytes(state:crate::config::State)->Vec<u8>{let mut out=vec![crate::config::TRY];out.extend_from_slice(&state.revision.to_le_bytes());out.extend_from_slice(&5u16.to_le_bytes());configuration_snapshot(b"new").encode(&mut out);out}
#[test]
fn configuration_trial_every_write_or_flush_failure_keeps_known_good_on_reboot(){
    let base=image();let mut fs=Fs::mount(base.clone(),true).unwrap();let mut initial=crate::config::Store::default();configuration_init(&mut initial,&mut fs);let good=initial.state.unwrap().good;drop(fs);
    let probe=configuration_fault_copy(&base);let mut fs=Fs::mount(probe.clone(),true).unwrap();let mut store=crate::config::Store::default();store.recover(&mut fs).unwrap();probe.count.set(0);
    store.request(&mut fs,&mut Reader(&configuration_trial_bytes(store.state.unwrap())),100,&[]).unwrap();let boundaries=probe.count.get();drop(fs);
    assert!(boundaries>0);
    for failure in 0..boundaries {
        let disk=configuration_fault_copy(&base);let mut fs=Fs::mount(disk.clone(),true).unwrap();let mut store=crate::config::Store::default();store.recover(&mut fs).unwrap();disk.count.set(0);disk.at.set(Some(failure));
        let result=store.request(&mut fs,&mut Reader(&configuration_trial_bytes(store.state.unwrap())),100,&[]);assert!(result.is_err(),"failure {failure} was not observed");drop(fs);disk.at.set(None);
        let mut reboot=Fs::mount(disk,true).unwrap();let mut recovered=crate::config::Store::default();recovered.recover(&mut reboot).unwrap();
        assert_eq!(recovered.state.unwrap().good,good,"failure {failure}");assert_eq!(recovered.state.unwrap().pending,0);assert_eq!(recovered.snapshot(&mut reboot,good).unwrap().0[0],b"old");
    }
}
#[test]
fn configuration_confirm_failure_is_old_or_new_and_never_guessed_from_missing_ack(){
    let base=image();let mut fs=Fs::mount(base.clone(),true).unwrap();let mut initial=crate::config::Store::default();configuration_init(&mut initial,&mut fs);let candidate=configuration_try(&mut initial,&mut fs,100);drop(fs);
    let request=|state:crate::config::State|{let mut out=vec![crate::config::CONFIRM];out.extend_from_slice(&state.revision.to_le_bytes());out.extend_from_slice(&candidate.to_le_bytes());out.push(1);out.extend_from_slice(&7u64.to_le_bytes());out};
    let probe=configuration_fault_copy(&base);let mut fs=Fs::mount(probe.clone(),true).unwrap();let mut store=crate::config::Store{state:Some(crate::config::State::decode(&crate::config::read(&mut fs,crate::config::SELECTOR,crate::config::STATE_BYTES).unwrap()).unwrap()),deadline:Some(5100)};
    probe.count.set(0);store.request(&mut fs,&mut Reader(&request(store.state.unwrap())),101,&[]).unwrap();let boundaries=probe.count.get();drop(fs);let mut committed_despite_error=0;
    for failure in 0..boundaries {
        let disk=configuration_fault_copy(&base);let mut fs=Fs::mount(disk.clone(),true).unwrap();let state=crate::config::State::decode(&crate::config::read(&mut fs,crate::config::SELECTOR,crate::config::STATE_BYTES).unwrap()).unwrap();let mut store=crate::config::Store{state:Some(state),deadline:Some(5100)};
        disk.count.set(0);disk.at.set(Some(failure));assert!(store.request(&mut fs,&mut Reader(&request(state)),101,&[]).is_err());drop(fs);disk.at.set(None);
        let mut reboot=Fs::mount(disk,true).unwrap();let actual=crate::config::State::decode(&crate::config::read(&mut reboot,crate::config::SELECTOR,crate::config::STATE_BYTES).unwrap()).unwrap();
        if actual.good==candidate{committed_despite_error+=1;}
        let expected=actual.good;let mut recovered=crate::config::Store::default();recovered.recover(&mut reboot).unwrap();assert_eq!(recovered.state.unwrap().good,expected,"failure {failure}");assert_eq!(recovered.state.unwrap().pending,0);
    }
    assert!(committed_despite_error>0,"the negative control must witness a durable new selector despite a failed acknowledgement");
}

#[test]
fn configuration_retention_uses_actual_session_open_serials_and_denies_writes_through_aliases(){
    use crate::config;
    let disk=image();let mut h=Harness::new(&disk);configuration_init(&mut h.server.config,&mut h.server.fs);
    assert_eq!(h.bind(1,&[],&[Mount::new(b"/etc",false)]),0);
    let handle=h.open(1,1,b"/etc/network.conf");assert!(handle>0);
    assert_eq!(h.open(1,2,b"/etc/network.conf"),status::READ_ONLY);
    assert_eq!(h.open(1,1,b"/absd/config/selector"),status::NOT_FOUND);
    for _ in 0..2 {
        let id=configuration_try(&mut h.server.config,&mut h.server.fs,100);
        let state=h.server.config.state.unwrap();let body=Frame::request(op::CONFIG).u8(config::CONFIRM).u64(state.revision).u64(id).u8(3).u64(1).finish();
        assert_eq!(h.status(CONTROL,body),0);
    }
    let state=h.server.config.state.unwrap();let mut body=Frame::request(op::CONFIG).u8(config::TRY).u64(state.revision).u16(5).0;
    // Finish the body with the same typed snapshot used by the real owner.
    let mut fields=Vec::new();configuration_snapshot(b"next").encode(&mut fields);body.extend_from_slice(&fields);let request=Frame(body).finish();
    assert_eq!(h.status(CONTROL,request.clone()),status::AGAIN);
    assert_eq!(h.server.config.state,Some(state),"blocked retention cannot allocate another ID");
    assert_eq!(h.status(1,Frame::request(op::CLOSE).u64(handle as u64).finish()),0);
    assert_eq!(h.status(CONTROL,request),0);
    let names=h.server.fs.read_dir(config::ROOT).unwrap();assert!(names.iter().filter(|(name,_)|name.starts_with(b"g")).count()<=3);
}

#[test]
fn managed_configuration_refuses_legacy_enrollment_before_writable_admission_even_for_bad_selector(){
    let disk=image();let mut fs=Fs::mount(disk,true).unwrap();
    assert_eq!(crate::config::legacy_enrollment_allowed(&fs),Ok(()));
    fs.mkdir(b"/absd").unwrap();fs.mkdir(crate::config::ROOT).unwrap();
    let handle=fs.open(crate::config::SELECTOR,absd_fs::OpenFlags{write:true,create:true,..Default::default()}).unwrap();
    fs.write_at(handle,0,b"malformed selector").unwrap();fs.close(handle).unwrap();fs.sync().unwrap();
    let sequence=fs.sequence();assert_eq!(crate::config::legacy_enrollment_allowed(&fs),Err(absd_fs::Error::WouldBlock));assert_eq!(fs.sequence(),sequence);
}

#[test]
fn configuration_reader_fence_precedes_every_bootstrap_storage_boundary(){
    let base=image();let mut fs=Fs::mount(base.clone(),true).unwrap();configuration_selection(&mut fs);drop(fs);
    let mut request=vec![crate::config::INIT];request.extend_from_slice(&0u64.to_le_bytes());configuration_snapshot(b"initial").encode(&mut request);
    let disk=configuration_fault_copy(&base);let mut fs=Fs::mount(disk.clone(),true).unwrap();let mut store=crate::config::Store::default();disk.count.set(0);store.request(&mut fs,&mut Reader(&request),100,&[]).unwrap();let boundaries=disk.count.get();drop(fs);
    assert!(boundaries>0);
    for failure in 0..boundaries {
        let disk=configuration_fault_copy(&base);let mut fs=Fs::mount(disk.clone(),true).unwrap();let mut store=crate::config::Store::default();disk.count.set(0);disk.at.set(Some(failure));assert!(store.request(&mut fs,&mut Reader(&request),100,&[]).is_err());drop(fs);disk.at.set(None);
        let mut reboot=Fs::mount(disk,true).unwrap();let selected=crate::config::read(&mut reboot,crate::release::SELECTED,1024).unwrap();
        if reboot.stat(crate::config::SELECTOR).is_ok(){assert!(absd_release::parse_selection(&selected).unwrap().1,"managed selector without reader fence at failure {failure}");}
        let mut recovered=crate::config::Store::default();recovered.recover(&mut reboot).unwrap();
    }
}
#[test]
fn managed_recovery_refuses_a_removed_reader_fence_before_serving(){
    let disk=image();let mut fs=Fs::mount(disk.clone(),true).unwrap();let mut store=crate::config::Store::default();configuration_init(&mut store,&mut fs);put(&mut fs,crate::release::SELECTED,b"dev\n");fs.sync().unwrap();drop(fs);
    let mut reboot=Fs::mount(disk,true).unwrap();assert_eq!(crate::config::Store::default().recover(&mut reboot),Err(Error::Invalid));
}
#[test]
fn protocol_three_refuses_well_formed_protocol_two_frames_before_dispatch(){
    let mut old=Frame::request(op::VERSION).finish();old[3]=b'2';proto::stamp_seq(&mut old,7);
    assert!(proto::parse_header(&old).is_none());let mut inbox=Inbox::new();inbox.push(&old);assert_eq!(inbox.take(),Taken::Nothing);
    let current=Frame::request(op::VERSION).finish();assert_eq!(proto::parse_header(&current).unwrap().0,1);
}


#[test]
fn release_revokes_delegated_slot_effects_and_preserves_independent_binding() {
    let disk = image();
    let mut h = Harness::new(&disk);
    assert_eq!(h.bind(1, &[2, 3], &session_mounts(b"trial")), 0);
    assert_eq!(h.bind(4, &[5, 6], &session_mounts(b"independent")), 0);
    // A shell spends a spare on its command through the real DERIVE RPC.
    let derive = Frame::request(op::DERIVE).u8(1).u8(derive::LIST).mounts(&session_mounts(b"trial")).finish();
    assert_eq!(h.status(1, derive), 0);
    let child = h.open(2, 2 | 8, b"/home/operator/trial-child");
    let independent = h.open(4, 2 | 8, b"/home/operator/independent");
    assert!(child > 0 && independent > 0);
    let write = |handle, bytes: &[u8]| Frame::request(op::WRITE_AT)
        .u64(handle as u64).u64(0).bytes(bytes).finish();
    assert_eq!(h.status(2, write(child, b"before")), 6);
    assert_eq!(h.status(4, write(independent, b"before")), 6);
    assert!(h.status(CONTROL, Frame::request(op::RELEASE).u8(1).finish()) >= 0);
    // A surviving child cannot use its pre-release open or open a new file.
    assert_eq!(h.status(2, write(child, b"after")), status::DENIED);
    assert_eq!(h.open(2, 2, b"/home/operator/trial-child"), status::DENIED);
    assert_eq!(h.open(1, 1, b"/home/operator/trial-child"), status::DENIED);
    assert_eq!(h.open(3, 1, b"/bin/ls"), status::DENIED);
    // Keep an independent binding's old open live: release must be scoped.
    assert_eq!(h.status(4, write(independent, b"after!")), 6);
    assert!(h.open(4, 1, b"/home/operator/independent") > 0);
    assert_eq!(h.server.capacity().0, 1);
}

fn configuration_apply_bytes(state:crate::config::State)->Vec<u8>{
    let mut out=vec![6];out.extend_from_slice(&state.revision.to_le_bytes());out.push(2);out.extend_from_slice(&11u64.to_le_bytes());
    let mut snapshot=configuration_snapshot(b"immediate");snapshot.0[1]=b"port 2201\n".to_vec();snapshot.0[2]=b"new explicit authority\n".to_vec();snapshot.0[3]=b"new-host\n".to_vec();snapshot.encode(&mut out);out
}
#[test]
fn configuration_apply_control_selects_good_without_provisional_authority_or_timeout(){
    let disk=image();let mut h=Harness::new(&disk);configuration_init(&mut h.server.config,&mut h.server.fs);
    let old=h.server.config.state.unwrap();let body=configuration_apply_bytes(old);
    let request=Frame::request(op::CONFIG).bytes(&body).finish();
    assert_eq!(h.status(1,request.clone()),status::DENIED);
    assert_eq!(h.status(CONTROL,request),0,"explicit APPLY must commit without TRY");
    let state=h.server.config.state.unwrap();assert_eq!(state.good,old.next);assert_eq!(state.previous,old.good);assert_eq!(state.pending,0);assert_eq!(h.server.config.deadline,None);
    assert_eq!(h.server.config.snapshot(&mut h.server.fs,state.good).unwrap().0[2],b"new explicit authority\n");
    assert!(!h.server.config.expire(&mut h.server.fs,u64::MAX).unwrap());
    // Deterministic stale-cache negative control: GET must use the selected
    // file and not turn a lost response into a cached old-selector verdict.
    h.server.config.state=Some(old);
    assert_eq!(h.status(CONTROL,Frame::request(op::CONFIG).u8(crate::config::GET).finish()),0);
    assert_eq!(h.server.config.state,Some(state));
    let receipt=crate::config::read(&mut h.server.fs,&format!("/absd/config/g{:016x}/confirmation",state.good).into_bytes(),256).unwrap();
    assert!(receipt.starts_with(b"basis=explicit-local-operator session=11"));
    drop(h);let mut fs=Fs::mount(disk,true).unwrap();let mut reboot=crate::config::Store::default();reboot.recover(&mut fs).unwrap();assert_eq!(reboot.state.unwrap().good,state.good);assert_eq!(reboot.state.unwrap().pending,0);
}
#[test]
fn configuration_apply_faults_never_expose_pending_and_get_refuses_poisoned_storage(){
    let base=image();let mut fs=Fs::mount(base.clone(),true).unwrap();let mut initial=crate::config::Store::default();configuration_init(&mut initial,&mut fs);let good=initial.state.unwrap().good;drop(fs);
    let probe=configuration_fault_copy(&base);let mut fs=Fs::mount(probe.clone(),true).unwrap();let mut store=crate::config::Store::default();store.recover(&mut fs).unwrap();probe.count.set(0);
    store.request(&mut fs,&mut Reader(&configuration_apply_bytes(store.state.unwrap())),100,&[]).unwrap();let boundaries=probe.count.get();drop(fs);let mut committed=0;
    for failure in 0..boundaries {
        let disk=configuration_fault_copy(&base);let mut fs=Fs::mount(disk.clone(),true).unwrap();let mut store=crate::config::Store::default();store.recover(&mut fs).unwrap();let before=store.state.unwrap();disk.count.set(0);disk.at.set(Some(failure));
        assert!(store.request(&mut fs,&mut Reader(&configuration_apply_bytes(before)),100,&[]).is_err());
        assert_eq!(store.state.unwrap().pending,0);assert_eq!(store.deadline,None);disk.at.set(None);
        assert!(store.request(&mut fs,&mut Reader(&[crate::config::GET]),101,&[]).is_err(),"poisoned mount must not turn UNKNOWN into cached success");drop(fs);
        let mut reboot=Fs::mount(disk,true).unwrap();let mut recovered=crate::config::Store::default();recovered.recover(&mut reboot).unwrap();let state=recovered.state.unwrap();assert_eq!(state.pending,0);assert!(state.good==good||state.good==before.next);
        let selected=recovered.snapshot(&mut reboot,state.good).unwrap();
        if state.good==before.next {
            committed+=1;
            assert_eq!(selected,crate::config::Snapshot::ssh([b"immediate".to_vec(),b"port 2201\n".to_vec(),b"new explicit authority\n".to_vec(),b"new-host\n".to_vec()]));
        } else { assert_eq!(selected,configuration_snapshot(b"old")); }
    }
    assert!(committed>0,"must witness selection committed despite failed acknowledgment");
    std::println!("APPLY STORAGE BOUNDARIES tested={boundaries} committed-despite-error={committed}");
}

// Lease observations below stand in for the authenticated kernel adapter.
// Filesystem dispatch, mounts, opens and device effects are the real Server.
fn lease_observation(row:u64,issue:u64,constructor:u64,pid:u64,source:Option<crate::lease_status::Reservation>)->crate::lease_status::LeaseStatus {
    let mut words=[0u64;32];
    words[..10].copy_from_slice(&[row,issue,constructor,pid,pid+100,0,17,12,20,21]);
    if let Some(source)=source {let [row,issue]=source.words();words[10..14].copy_from_slice(&[1,row,issue,0]);}
    else {words[7]=pid;if pid!=12{words[5]=1;words[6]=18;}words[10..14].copy_from_slice(&[0,constructor,22,0]);}
    words[14]=17;words[15]=5000;words[22]=1;words[24..28].fill(4);
    crate::lease_status::LeaseStatus::from_words(words).unwrap()
}
fn lease_committed(status:crate::lease_status::LeaseStatus)->crate::lease_status::LeaseStatus {
    let mut words=status.words();words[16]=2;words[18]=1;words[20]=2;words[22]=2;words[23]=3;words[28..].copy_from_slice(&[100,101,102,103]);
    crate::lease_status::LeaseStatus::from_words(words).unwrap()
}
fn lease_retired(status:crate::lease_status::LeaseStatus)->crate::lease_status::LeaseStatus {
    let mut words=lease_committed(status).words();words[16]=4;words[19]=1;words[20]=0;
    crate::lease_status::LeaseStatus::from_words(words).unwrap()
}
fn lease_server(disk:&Disk)->Server<Disk>{Server::new(Fs::mount(disk.clone(),true).unwrap(),48,vec![Mount::new(b"/bin",false)])}
#[test]
fn lease_data_admission_requires_prepared_exact_committed_observation(){
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();
    let status=lease_observation(0,100,11,12,None);
    let mounts=server.lease_mounts(CONTROL,None,&crate::lease_request::Policy::Root(session_mounts(b"lease-a"))).unwrap();
    let channel=server.install_lease(status,mounts).unwrap();assert_eq!(channel,1);assert!(!server.active(channel));
    assert!(server.activate_lease(lease_committed(status)).is_err(),"namespace preparation cannot be skipped");
    server.prepare_lease(status.reference()).unwrap();assert!(!server.active(channel));
    assert!(server.activate_lease(status).is_err(),"PREPARING is never data admission");
    server.activate_lease(lease_committed(status)).unwrap();assert!(server.active(channel));
    assert_eq!(server.lease_source(channel),Some((status.reference(),12)));
    assert!(server.install_lease(lease_observation(0,101,11,22,None),session_mounts(b"other")).is_err());
}
#[test]
fn lease_mount_selection_uses_registered_source_and_longest_prefix_narrowing(){
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();
    let status=lease_observation(0,100,11,12,None);
    let mounts=vec![Mount::new(b"/home",true),Mount::new(b"/home/locked",false)];
    server.install_lease(status,mounts.clone()).unwrap();server.prepare_lease(status.reference()).unwrap();server.activate_lease(lease_committed(status)).unwrap();
    use crate::lease_request::Policy;
    assert_eq!(server.lease_mounts(1,Some(status.reference()),&Policy::Same),Ok(mounts));
    assert!(server.lease_mounts(1,Some(status.reference()),&Policy::ReadOnly).unwrap().iter().all(|m|!m.writable));
    assert!(server.lease_mounts(1,Some(status.reference()),&Policy::Mounts(vec![Mount::new(b"/home",true)])).is_err(),"omitted carve-out widens authority");
    assert!(server.lease_mounts(1,None,&Policy::Root(vec![Mount::new(b"/bin",false)])).is_err());
    assert!(server.lease_mounts(CONTROL,None,&Policy::Same).is_err());
    let foreign=crate::lease_status::Reservation::from_words([0,101]).unwrap();
    assert!(server.lease_mounts(1,Some(foreign),&Policy::Same).is_err());
}
#[test]
fn lease_root_scratch_settlement_waits_for_related_bindings_not_unrelated_leases(){
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();
    let root=lease_observation(0,100,11,12,None);let mounts=session_mounts(b"lease-root");
    server.install_lease(root,mounts.clone()).unwrap();server.prepare_lease(root.reference()).unwrap();server.activate_lease(lease_committed(root)).unwrap();
    let related=lease_observation(1,101,12,13,Some(root.reference()));
    server.install_lease(related,mounts).unwrap();server.prepare_lease(related.reference()).unwrap();server.activate_lease(lease_committed(related)).unwrap();
    let unrelated=lease_observation(2,102,12,14,Some(root.reference()));
    server.install_lease(unrelated,vec![Mount::new(b"/home/operator",true)]).unwrap();server.prepare_lease(unrelated.reference()).unwrap();server.activate_lease(lease_committed(unrelated)).unwrap();
    assert_eq!(server.fence_lease(root.reference()),Ok(false));assert!(!server.active(1));
    assert!(server.fs.stat(b"/tmp/lease-root").is_ok());
    assert_eq!(server.fence_lease(related.reference()),Ok(true));
    assert_eq!(server.fence_lease(root.reference()),Ok(true));assert_eq!(server.fs.stat(b"/tmp/lease-root"),Err(Error::NotFound));
    assert!(server.active(3),"Home-only sibling lease is independent");
    assert_eq!(server.forget_lease(lease_retired(root)),Ok(()));
    assert!(server.active(3),"forgetting Root transport does not require sibling physical/process settlement");
}
#[test]
fn lease_stale_retirement_cannot_touch_a_successor_scope(){
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();
    let old=lease_observation(0,100,11,12,None);
    server.install_lease(old,session_mounts(b"old-lease")).unwrap();server.prepare_lease(old.reference()).unwrap();server.activate_lease(lease_committed(old)).unwrap();
    assert_eq!(server.fence_lease(old.reference()),Ok(true));server.forget_lease(lease_retired(old)).unwrap();
    let mut words=lease_observation(0,101,11,22,None).words();words[5]=1;words[6]=18;let next=crate::lease_status::LeaseStatus::from_words(words).unwrap();
    server.install_lease(next,session_mounts(b"new-lease")).unwrap();server.prepare_lease(next.reference()).unwrap();server.activate_lease(lease_committed(next)).unwrap();
    assert!(server.fence_lease(old.reference()).is_err());assert!(server.forget_lease(lease_retired(old)).is_err());
    assert!(server.active(1));assert!(server.fs.stat(b"/tmp/new-lease").is_ok());
}
#[test]
fn lease_mode_refuses_legacy_binding_operations_and_overlapping_unsettled_scratch(){
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();
    let mut h=Harness{server,pipes:quiet,now:1};
    assert_eq!(h.bind(1,&[],&session_mounts(b"legacy-bypass")),status::UNSUPPORTED);
    let old=lease_observation(0,100,11,12,None);h.server.install_lease(old,session_mounts(b"exclusive")).unwrap();h.server.prepare_lease(old.reference()).unwrap();
    let next=lease_observation(1,101,11,22,None);
    assert!(h.server.install_lease(next,session_mounts(b"exclusive")).is_err());
    assert!(h.server.fs.stat(b"/tmp/exclusive").is_ok());
}
#[test]
fn lease_namespace_cleanup_failure_stays_unknown_after_opens_are_empty(){
    let disk=image();let fail_next_write=Rc::new(Cell::new(false));let failures=Rc::new(Cell::new(0));
    let device=ReleaseWriteFailureDisk{disk,fail_next_write:fail_next_write.clone(),failures:failures.clone()};
    let mut server=Server::new(Fs::mount(device,true).unwrap(),48,vec![Mount::new(b"/bin",false)]);server.enable_lease_mode().unwrap();
    let root=lease_observation(0,100,11,12,None);server.install_lease(root,session_mounts(b"unknown-lease")).unwrap();server.prepare_lease(root.reference()).unwrap();server.activate_lease(lease_committed(root)).unwrap();
    fail_next_write.set(true);assert!(server.fence_lease(root.reference()).is_err());assert_eq!(failures.get(),1);
    assert!(server.fs.poisoned());assert_eq!(server.capacity().1,0);
    assert!(server.fence_lease(root.reference()).is_err());assert!(server.forget_lease(lease_retired(root)).is_err());
}

#[test]
fn lease_local_fence_precedes_scratch_cleanup_and_refuses_late_writes(){
    let disk=image();let mut h=Harness{server:lease_server(&disk),pipes:quiet,now:1};h.server.enable_lease_mode().unwrap();
    let root=lease_observation(0,100,11,12,None);let mounts=session_mounts(b"lease-late");
    h.server.install_lease(root,mounts.clone()).unwrap();h.server.prepare_lease(root.reference()).unwrap();h.server.activate_lease(lease_committed(root)).unwrap();
    let child=lease_observation(1,101,12,13,Some(root.reference()));h.server.install_lease(child,mounts).unwrap();h.server.prepare_lease(child.reference()).unwrap();h.server.activate_lease(lease_committed(child)).unwrap();
    assert_eq!(h.server.fence_lease(root.reference()),Ok(false));
    assert!(h.server.activate_lease(lease_committed(root)).is_err(),"old observation cannot reopen a locally fenced source");
    let handle=h.open(2,2|8,b"/tmp/lease-late/data");assert!(handle>0);
    assert_eq!(h.status(2,Frame::request(op::WRITE_AT).u64(handle as u64).u64(0).bytes(b"accepted").finish()),8);
    assert!(h.server.fs.stat(b"/tmp/lease-late/data").is_ok());
    assert_eq!(h.server.fence_lease(child.reference()),Ok(true));
    assert_eq!(h.status(2,Frame::request(op::WRITE_AT).u64(handle as u64).u64(0).bytes(b"late").finish()),status::DENIED);
    assert_eq!(h.server.fence_lease(root.reference()),Ok(true));
    assert_eq!(h.server.fs.stat(b"/tmp/lease-late"),Err(Error::NotFound));
    assert_eq!(h.status(1,Frame::request(op::MKDIR).bytes(b"/tmp/lease-late/recreated").finish()),status::DENIED);
}
#[derive(Clone)]
struct LeaseFlushFailureDisk{disk:Disk,fail:Rc<Cell<bool>>}
impl Device for LeaseFlushFailureDisk {
    fn sectors(&self)->u64{self.disk.sectors()}
    fn read(&mut self,sector:u64,buffer:&mut[u8;SECTOR])->Result<(),Error>{self.disk.read(sector,buffer)}
    fn write(&mut self,sector:u64,buffer:&[u8;SECTOR])->Result<(),Error>{self.disk.write(sector,buffer)}
    fn flush(&mut self)->Result<(),Error>{if self.fail.get(){Err(Error::Device(status::IO))}else{self.disk.flush()}}
}
#[test]
fn lease_accepted_write_sync_failure_does_not_settle_an_empty_open_table(){
    let fail=Rc::new(Cell::new(false));let device=LeaseFlushFailureDisk{disk:image(),fail:fail.clone()};
    let mut server=Server::new(Fs::mount(device,true).unwrap(),48,vec![Mount::new(b"/bin",false)]);server.enable_lease_mode().unwrap();
    let root=lease_observation(0,100,11,12,None);server.install_lease(root,vec![Mount::new(b"/home/operator",true)]).unwrap();server.prepare_lease(root.reference()).unwrap();server.activate_lease(lease_committed(root)).unwrap();
    let mut reader=Reader(&[]);let frame=Frame::request(op::OPEN).u32(2|8).bytes(b"/home/operator/dirty").finish();
    let reply=server.dispatch(1,body(&frame),&quiet,1);reader.0=body(&reply);let handle=reader.i64().unwrap();assert!(handle>0);
    let frame=Frame::request(op::WRITE_AT).u64(handle as u64).u64(0).bytes(b"pending").finish();let reply=server.dispatch(1,body(&frame),&quiet,1);assert_eq!(Reader(body(&reply)).i64(),Some(7));
    fail.set(true);assert!(server.fence_lease(root.reference()).is_err());assert!(server.fs.poisoned());assert_eq!(server.capacity().1,0);
    fail.set(false);assert!(server.fence_lease(root.reference()).is_err());assert!(server.forget_lease(lease_retired(root)).is_err());
}

// Kernel effects are explicit host inputs here; filesystem operations below
// still use the actual Server and sector device, not a model dispatcher.
#[derive(Clone)]
struct LeaseServiceKernel(Rc<std::cell::RefCell<LeaseServiceFacts>>);
struct LeaseServiceFacts {
    observation:crate::lease_status::LeaseStatus,
    prepared:bool,pipes:usize,fail_pipe:usize,fail_close:bool,fail_status:bool,violate:bool,fail_cancel:bool,
    /// Kernel retire refused (RetirementPending), or accepted with the row still not retired.
    retire_pending:bool,retire_noop:bool,
    handles:std::collections::BTreeSet<u64>,events:Vec<&'static str>,
    /// Asked at `finish` and `retire`: whether the lease's filesystem
    /// effects are durable then (recorded as "durable" or "volatile").
    probe:Option<Box<dyn Fn()->bool>>,
}
impl crate::lease_service::Kernel for LeaseServiceKernel {
    fn prepare(&mut self,constructor:u64,token:u64,_:Option<crate::lease_status::Reservation>,_:u64,_:&[u8;32])->Result<(crate::lease_status::Reservation,bool),i64>{
        let mut f=self.0.borrow_mut();assert_eq!([constructor,token],[f.observation.words()[2],f.observation.words()[4]]);
        f.events.push("prepare");let fresh=!f.prepared;f.prepared=true;Ok((f.observation.reference(),fresh))
    }
    fn status(&mut self,_:u64)->Result<Option<crate::lease_status::LeaseStatus>,i64>{let f=self.0.borrow();if f.violate{Err(crate::lease_status::PRE_COMMIT_FENCED)}else if f.fail_status{Err(-9)}else{Ok(Some(f.observation))}}
    fn pipe(&mut self,_:crate::lease_status::Reservation)->Result<[u64;2],i64>{
        let mut f=self.0.borrow_mut();f.pipes+=1;f.events.push("pipe");if f.pipes==f.fail_pipe{return Err(-24);}
        let ends=[f.pipes as u64*2+100,f.pipes as u64*2+101];f.handles.extend(ends);Ok(ends)
    }
    fn finish(&mut self,_:crate::lease_status::Reservation,_:u64,_:u64,ends:[u64;4])->Result<(),i64>{
        let mut f=self.0.borrow_mut();if let Some(probe)=&f.probe{let durable=probe();f.events.push(if durable{"durable"}else{"volatile"});}f.events.push("finish");assert!(f.handles.remove(&ends[1]));assert!(f.handles.remove(&ends[2]));
        let mut w=f.observation.words();w[16]=1;w[20]=2;w[23]=3;w[28..32].copy_from_slice(&[100,101,102,103]);f.observation=crate::lease_status::LeaseStatus::from_words(w).unwrap();Ok(())
    }
    fn cancel(&mut self,_:crate::lease_status::Reservation)->Result<(),i64>{
        let mut f=self.0.borrow_mut();f.events.push("cancel");if f.fail_cancel{return Err(-5);}f.violate=false;let mut w=f.observation.words();if w[18]==0{w[16]=3;w[17]=1;w[19]=1;f.observation=crate::lease_status::LeaseStatus::from_words(w).unwrap();}Ok(())
    }
    fn fence(&mut self,_:crate::lease_status::Reservation)->Result<(),i64>{
        let mut f=self.0.borrow_mut();f.events.push("fence");let mut w=f.observation.words();w[19]=1;f.observation=crate::lease_status::LeaseStatus::from_words(w).unwrap();Ok(())
    }
    fn retire(&mut self,_:crate::lease_status::Reservation,settled:bool)->Result<(),i64>{
        let mut f=self.0.borrow_mut();if let Some(probe)=&f.probe{let durable=probe();f.events.push(if durable{"durable"}else{"volatile"});}f.events.push("retire");assert!(settled);assert!(f.handles.is_empty());if f.observation.words()[10]==0 && f.observation.words()[13]==0{assert!(!f.observation.process_settled());}
        if f.retire_pending{return Err(-11);}else if f.retire_noop{return Ok(());}
        let mut w=f.observation.words();w[16]=4;w[17]=0;w[20]=0;f.observation=crate::lease_status::LeaseStatus::from_words(w).unwrap();Ok(())
    }
    fn close(&mut self,handle:u64)->Result<(),i64>{
        let mut f=self.0.borrow_mut();f.events.push("close");if f.fail_close{return Err(-5);}assert!(f.handles.remove(&handle));Ok(())
    }
}
/// One management visit, then the commit cycles the loop would step in the
/// passes that follow (management-path tickets wait for them).
fn manage<K:crate::lease_service::Kernel,D:Device>(registry:&mut crate::lease_service::Registry<K>,server:&mut Server<D>)->Result<(),i64>{
    let result=registry.management(server);
    while server.commit_due(u64::MAX/4){if server.commit_step(u64::MAX/4).is_err(){break;}}
    result
}
fn lease_service_kernel()->(LeaseServiceKernel,Rc<std::cell::RefCell<LeaseServiceFacts>>){
    let facts=Rc::new(std::cell::RefCell::new(LeaseServiceFacts{observation:lease_observation(0,100,11,12,None),prepared:false,pipes:0,fail_pipe:usize::MAX,fail_close:false,fail_status:false,violate:false,fail_cancel:false,retire_pending:false,retire_noop:false,handles:Default::default(),events:vec![],probe:None}));
    (LeaseServiceKernel(facts.clone()),facts)
}
fn lease_service_request(cwd:Option<&[u8]>)->Vec<u8>{
    crate::lease_request::ReserveRequest{constructor:11,token:112,serial:1,policy:crate::lease_request::Policy::Root(session_mounts(b"registry")),cwd:cwd.map(|s|s.to_vec())}.frame().unwrap()
}
#[test]
fn lease_service_replay_does_not_reallocate_or_repeat_scratch_preparation(){
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();let (kernel,facts)=lease_service_kernel();let mut registry=crate::lease_service::Registry::new(kernel);
    let request=lease_service_request(None);let ready=registry.reserve(&mut server,CONTROL,body(&request)).unwrap();assert_eq!(ready.phase(),1);assert!(registry.endpoints(0).is_some());assert!(!server.active(1));
    let committed=lease_committed(ready);facts.borrow_mut().observation=committed;
    manage(&mut registry,&mut server).unwrap();assert!(server.active(1));
    let path=b"/tmp/registry/replay-marker";server.fs.mkdir(path).unwrap();
    assert_eq!(registry.reserve(&mut server,CONTROL,body(&request)).unwrap(),committed);
    assert!(server.fs.stat(path).is_ok());assert_eq!(facts.borrow().pipes,2);
    registry.mark_dead(&mut server,0);for _ in 0..49{manage(&mut registry,&mut server).unwrap();}
    assert_eq!(registry.endpoints(0),None);assert!(facts.borrow().handles.is_empty());assert!(!server.active(1));assert!(server.fs.stat(path).is_err());
    let f=facts.borrow();let fence=f.events.iter().position(|x|*x=="fence").unwrap();let close=f.events.iter().position(|x|*x=="close").unwrap();assert!(fence<close);assert_eq!(f.observation.phase(),4);
}
#[test]
fn lease_service_retires_a_ready_row_whose_target_the_constructor_aborted(){
    // #234: a resumable start cancelled after the server answered RESERVE
    // never commits. The kernel cancels the row when the aborted Created is
    // dropped (K 8e3e1d69 sched_staged.rs Unpublished::drop ->
    // fsd_escrow cancel_target -> Cancelled(TargetAborted), its pair dropped;
    // kernel test failed_commit_returns_both_references_and_exact_abort_cancels_them).
    // The server then settles it without any client exchange.
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();let (kernel,facts)=lease_service_kernel();let mut registry=crate::lease_service::Registry::new(kernel);
    let request=lease_service_request(None);let ready=registry.reserve(&mut server,CONTROL,body(&request)).unwrap();assert_eq!(ready.phase(),1);assert_eq!(registry.pending(),1);
    {let mut f=facts.borrow_mut();let mut w=f.observation.words();w[16]=3;w[17]=3;w[19]=1;f.observation=crate::lease_status::LeaseStatus::from_words(w).unwrap();}
    let before=facts.borrow().events.len();
    for _ in 0..48{manage(&mut registry,&mut server).unwrap();}
    let f=facts.borrow();
    assert_eq!(registry.pending(),0,"the aborted target's row stayed in custody");assert!(f.handles.is_empty(),"server-held ends leaked");
    assert_eq!(f.observation.phase(),4);assert!(!f.events[before..].contains(&"cancel"),"no cancel is needed: the kernel already cancelled it");
    assert!(f.events[before..].contains(&"retire"));assert!(!server.active(1));
}
#[test]
fn lease_service_partial_allocation_keeps_handles_until_cancelled_management(){
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();let (kernel,facts)=lease_service_kernel();facts.borrow_mut().fail_pipe=2;let mut registry=crate::lease_service::Registry::new(kernel);
    let request=lease_service_request(None);assert_eq!(registry.reserve(&mut server,CONTROL,body(&request)),Err(-24));assert_eq!(facts.borrow().handles.len(),2);assert_eq!(registry.endpoints(0),None);
    manage(&mut registry,&mut server).unwrap();assert!(facts.borrow().handles.is_empty());
    // Retirement waits for the commit of the fence's settlement: the next visit.
    manage(&mut registry,&mut server).unwrap();assert_eq!(facts.borrow().observation.phase(),4);
}
#[test]
fn lease_service_close_refusal_keeps_exact_handles_for_retry(){
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();let (kernel,facts)=lease_service_kernel();let mut registry=crate::lease_service::Registry::new(kernel);
    let request=lease_service_request(None);registry.reserve(&mut server,CONTROL,body(&request)).unwrap();registry.mark_dead(&mut server,0);facts.borrow_mut().fail_close=true;
    assert_eq!(manage(&mut registry,&mut server),Err(-5));assert_eq!(facts.borrow().handles.len(),2);assert_ne!(facts.borrow().observation.phase(),4);
    facts.borrow_mut().fail_close=false;for _ in 0..49{manage(&mut registry,&mut server).unwrap();}assert!(facts.borrow().handles.is_empty());assert_eq!(facts.borrow().observation.phase(),4);
}
#[test]
fn lease_service_shutdown_refuses_clean_stop_until_every_owned_row_settles(){
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();let(kernel,facts)=lease_service_kernel();let mut registry=crate::lease_service::Registry::new(kernel);
    let request=lease_service_request(None);let ready=registry.reserve(&mut server,CONTROL,body(&request)).unwrap();facts.borrow_mut().observation=lease_committed(ready);
    manage(&mut registry,&mut server).unwrap();assert!(server.active(1));registry.begin_shutdown(&mut server);
    assert_eq!(registry.pending(),1);assert_eq!(registry.endpoints(0),None);
    let events=facts.borrow().events.len();assert_eq!(registry.reserve(&mut server,CONTROL,body(&request)),Err(status::DENIED));assert_eq!(facts.borrow().events.len(),events);
    facts.borrow_mut().fail_close=true;for _ in 0..49{let _=manage(&mut registry,&mut server);}
    assert_eq!(crate::readiness::stop_ready(true,registry.pending(),1999),Ok(false));
    assert_eq!(crate::readiness::stop_ready(true,registry.pending(),2000),Err(-110));
    assert!(!facts.borrow().events.contains(&"retire"));
    facts.borrow_mut().fail_close=false;for _ in 0..49{manage(&mut registry,&mut server).unwrap();}
    assert_eq!(registry.pending(),0);assert_eq!(crate::readiness::stop_ready(true,registry.pending(),2000),Ok(true));
    assert!(!facts.borrow().observation.process_settled(),"shutdown does not wait for process record settlement");
}
/// A committed, served lease row (channel 1) on the real Registry and Server.
fn lease_service_served()->(Disk,Server<Disk>,crate::lease_service::Registry<LeaseServiceKernel>,Rc<std::cell::RefCell<LeaseServiceFacts>>){
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();let (kernel,facts)=lease_service_kernel();let mut registry=crate::lease_service::Registry::new(kernel);
    let ready=registry.reserve(&mut server,CONTROL,body(&lease_service_request(None))).unwrap();facts.borrow_mut().observation=lease_committed(ready);
    manage(&mut registry,&mut server).unwrap();assert!(server.active(1));assert!(registry.endpoints(0).is_some());
    (disk,server,registry,facts)
}
/// fsd_server's idle wait set for channel 1, after the visit's view refresh.
fn lease_service_idle_wait_set(server:&Server<Disk>,registry:&crate::lease_service::Registry<LeaseServiceKernel>)->Vec<u64>{
    lease_service_wait_set_for(server,registry.endpoints(0).unwrap_or([0,0])[0])
}
/// The idle wait set for channel 1 when its I/O view holds `request`.
fn lease_service_wait_set_for(server:&Server<Disk>,request:u64)->Vec<u64>{
    crate::readiness::WaitPlan::collect(core::iter::once(crate::readiness::Channel{
        request,active:server.active(1),reply_pending:false,buffered_work:false,request_ended:false,
    })).handles().to_vec()
}
/// diag-231 (fsd status 3): a dead row stays out of every active-channel use
/// from the death transition on, not from management's later fence.
fn lease_service_assert_withdrawn(server:&Server<Disk>,registry:&crate::lease_service::Registry<LeaseServiceKernel>){
    assert_eq!(registry.endpoints(0),None);
    assert!(!server.active(1),"a dead row is never served");
    assert_eq!(server.lease_source(1),None,"a dead row grants no child reservation");
    assert_eq!(lease_service_idle_wait_set(server,registry),Vec::<u64>::new(),"handle 0 never reaches wait_readable");
}
#[test]
fn lease_service_child_eof_withdraws_the_row_before_management(){
    let (_disk,mut server,mut registry,facts)=lease_service_served();
    registry.mark_dead(&mut server,0);lease_service_assert_withdrawn(&server,&registry);
    for _ in 0..49{manage(&mut registry,&mut server).unwrap();lease_service_assert_withdrawn(&server,&registry);}
    assert!(facts.borrow().handles.is_empty());assert_eq!(facts.borrow().observation.phase(),4);
}
#[test]
fn lease_service_withdrawn_row_excludes_its_stale_live_handle(){
    // Before the visit's refresh, the I/O view still holds the old, nonzero
    // request handle. Exclusion must come from `active`, not from handle 0.
    let (_disk,mut server,mut registry,_facts)=lease_service_served();
    let stale=registry.endpoints(0).unwrap()[0];assert_ne!(stale,0);
    assert_eq!(lease_service_wait_set_for(&server,stale),vec![stale],"a served row waits on its request");
    registry.mark_dead(&mut server,0);
    assert_eq!(lease_service_wait_set_for(&server,stale),Vec::<u64>::new(),"the stale live handle is excluded");
    lease_service_assert_withdrawn(&server,&registry);
}
#[test]
fn lease_service_fenced_pre_commit_row_is_recorded_and_ended_never_fatal(){
    // diag-231 H1a defence: the kernel reports a Ready row as fenced.
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();let (kernel,facts)=lease_service_kernel();let mut registry=crate::lease_service::Registry::new(kernel);
    let ready=registry.reserve(&mut server,CONTROL,body(&lease_service_request(None))).unwrap();assert_eq!(ready.phase(),1);
    facts.borrow_mut().violate=true;
    let code=registry.management(&mut server).unwrap_err();
    assert!(matches!(code,-5|-11|-16),"fsd_server tolerates the code, it is not fatal: {code}");
    assert_eq!(registry.take_violation(),Some(ready.reference()),"recorded with the row, never silent");
    assert_eq!(registry.take_violation(),None);
    assert_eq!(registry.endpoints(0),None,"handled as ended");assert!(!server.active(1));
    assert!(facts.borrow().events.contains(&"cancel"),"the row is cancelled through the kernel");
    // One more visit: retirement waits for the fence's cycle, then the row is taken out of turn.
    for _ in 0..49{manage(&mut registry,&mut server).unwrap();}
    assert_eq!(registry.take_violation(),None,"a coherent row is not a violation");
    assert!(facts.borrow().handles.is_empty());assert_eq!(facts.borrow().observation.phase(),4);assert_eq!(registry.pending(),0);
}
#[test]
fn lease_service_refused_cancel_of_a_fenced_pre_commit_row_retains_custody_and_retries(){
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();let (kernel,facts)=lease_service_kernel();let mut registry=crate::lease_service::Registry::new(kernel);
    let ready=registry.reserve(&mut server,CONTROL,body(&lease_service_request(None))).unwrap();
    let held=facts.borrow().handles.len();assert_ne!(held,0);
    facts.borrow_mut().violate=true;facts.borrow_mut().fail_cancel=true;
    for visit in 0..3{
        let code=registry.management(&mut server).unwrap_err();assert!(matches!(code,-5|-11|-16),"never fatal: {code}");
        assert_eq!(registry.take_violation(),Some(ready.reference()),"recorded again on visit {visit}");
        assert!(!server.active(1));assert_eq!(facts.borrow().handles.len(),held,"custody is retained");
        for _ in 1..48{manage(&mut registry,&mut server).unwrap();}
    }
    assert_eq!(facts.borrow().events.iter().filter(|e|**e=="cancel").count(),3,"each visit retries the cancel");
    facts.borrow_mut().fail_cancel=false;
    assert!(registry.management(&mut server).is_err());assert_eq!(registry.take_violation(),Some(ready.reference()));
    for _ in 0..49{manage(&mut registry,&mut server).unwrap();}
    assert_eq!(registry.take_violation(),None);
    assert!(facts.borrow().handles.is_empty());assert_eq!(facts.borrow().observation.phase(),4);assert_eq!(registry.pending(),0);
}
#[test]
fn lease_service_fenced_pre_commit_row_at_reserve_is_recorded_and_cancelled(){
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();let (kernel,facts)=lease_service_kernel();let mut registry=crate::lease_service::Registry::new(kernel);
    facts.borrow_mut().violate=true;let reference=facts.borrow().observation.reference();
    assert_eq!(registry.reserve(&mut server,CONTROL,body(&lease_service_request(None))).unwrap_err(),crate::lease_status::PRE_COMMIT_FENCED);
    assert_eq!(registry.take_violation(),Some(reference),"recorded at reserve");
    assert_eq!(facts.borrow().events,vec!["prepare","cancel"],"cancelled before any custody or pipe");
    assert_eq!(registry.pending(),0);assert_eq!(registry.endpoints(0),None);
}
#[test]
fn lease_service_shutdown_withdraws_every_served_row(){
    let (_disk,mut server,mut registry,_facts)=lease_service_served();
    registry.begin_shutdown(&mut server);lease_service_assert_withdrawn(&server,&registry);
    assert_eq!(registry.pending(),1,"withdrawal is not settlement");
}
#[test]
fn lease_service_refused_close_after_exit_withdraws_the_row(){
    let (_disk,mut server,mut registry,facts)=lease_service_served();
    // The child exits while the row is still served; the kernel refuses the close.
    let mut words=facts.borrow().observation.words();words[22]=3;
    facts.borrow_mut().observation=crate::lease_status::LeaseStatus::from_words(words).unwrap();facts.borrow_mut().fail_close=true;
    let mut refused=false;
    for _ in 0..49{if manage(&mut registry,&mut server)==Err(-5){refused=true;break;}}
    assert!(refused,"management reached the row and the close was refused");
    assert!(!facts.borrow().handles.is_empty(),"refused ends stay in custody");
    lease_service_assert_withdrawn(&server,&registry);
    facts.borrow_mut().fail_close=false;for _ in 0..49{manage(&mut registry,&mut server).unwrap();}
    assert!(facts.borrow().handles.is_empty());assert_eq!(facts.borrow().observation.phase(),4);
}
#[test]
fn lease_withdrawal_leaves_fencing_and_related_scratch_to_fence_lease(){
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();
    let root=lease_observation(0,100,11,12,None);let mounts=session_mounts(b"lease-withdrawn");
    server.install_lease(root,mounts.clone()).unwrap();server.prepare_lease(root.reference()).unwrap();server.activate_lease(lease_committed(root)).unwrap();
    let child=lease_observation(1,101,12,13,Some(root.reference()));
    server.install_lease(child,mounts).unwrap();server.prepare_lease(child.reference()).unwrap();server.activate_lease(lease_committed(child)).unwrap();
    server.withdraw_lease(child.reference());assert!(!server.active(2));assert!(server.active(1));
    assert_eq!(server.forget_lease(lease_retired(child)),Err(status::BUSY),"withdrawal is not a fence");
    assert_eq!(server.fence_lease(root.reference()),Ok(false),"a withdrawn, unfenced child still holds the related scratch");
    assert!(server.fs.stat(b"/tmp/lease-withdrawn").is_ok());
    assert_eq!(server.fence_lease(child.reference()),Ok(true));
    assert_eq!(server.fence_lease(root.reference()),Ok(true));assert_eq!(server.fs.stat(b"/tmp/lease-withdrawn"),Err(Error::NotFound));
    assert_eq!(server.forget_lease(lease_retired(child)),Ok(()));
}
#[test]
fn lease_withdrawal_is_terminal_at_the_server(){
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();
    let root=lease_observation(0,100,11,12,None);
    server.install_lease(root,session_mounts(b"lease-terminal")).unwrap();server.prepare_lease(root.reference()).unwrap();
    server.activate_lease(lease_committed(root)).unwrap();assert!(server.active(1));
    server.withdraw_lease(root.reference());assert!(!server.active(1));
    assert_eq!(server.activate_lease(lease_committed(root)),Err(status::DENIED),"a withdrawn lease is never served again");
    assert!(!server.active(1));assert_eq!(server.lease_source(1),None);
    // Withdrawal before activation is terminal too.
    let mut words=lease_observation(1,101,11,22,None).words();words[5]=1;words[6]=18;let early=crate::lease_status::LeaseStatus::from_words(words).unwrap();
    server.install_lease(early,session_mounts(b"lease-early")).unwrap();server.prepare_lease(early.reference()).unwrap();
    server.withdraw_lease(early.reference());assert_eq!(server.activate_lease(lease_committed(early)),Err(status::DENIED));
    // Fencing and retirement are unchanged, and a successor on the channel starts fresh.
    assert_eq!(server.fence_lease(root.reference()),Ok(true));server.forget_lease(lease_retired(root)).unwrap();
    let mut words=lease_observation(0,102,11,23,None).words();words[5]=1;words[6]=18;let next=crate::lease_status::LeaseStatus::from_words(words).unwrap();
    server.install_lease(next,session_mounts(b"lease-successor")).unwrap();server.prepare_lease(next.reference()).unwrap();
    server.activate_lease(lease_committed(next)).unwrap();assert!(server.active(1),"the successor is not withdrawn");
}
#[test]
fn lease_service_dead_is_written_only_by_withdraw(){
    // Whitespace-free source: any spelling of a write to `dead` is counted.
    let source:alloc::string::String=include_str!("lease_service.rs").chars().filter(|c|!c.is_whitespace()).collect();
    let writes=source.matches(".dead=").count()+source.matches(".dead|=").count()+source.matches("dead:true").count();
    assert_eq!(writes,1,"exactly one write of dead");
    let at=source.find("dead=true").expect("the death write");
    let withdraw=source.find("fnwithdraw<").expect("withdraw exists");
    let next_fn=withdraw+3+source[withdraw+3..].find("fn").unwrap();
    assert!(withdraw<at && at<next_fn,"the write is inside withdraw");
    assert!(source[at..next_fn].starts_with("dead=true;server.withdraw_lease(entry.reference);"),"withdraw sets dead and withdraws together");
}
#[test]
fn lease_service_cwd_is_checked_in_prepared_child_view_before_any_pipe(){
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();let (kernel,facts)=lease_service_kernel();let mut registry=crate::lease_service::Registry::new(kernel);
    let request=lease_service_request(Some(b"/ssh"));assert_eq!(registry.reserve(&mut server,CONTROL,body(&request)),Err(status::NOT_FOUND));assert_eq!(facts.borrow().pipes,0);manage(&mut registry,&mut server).unwrap();manage(&mut registry,&mut server).unwrap();assert_eq!(facts.borrow().observation.phase(),4);
}
#[test]
fn lease_exact_inbox_never_recovers_embedded_frame_from_partial_payload(){
    let nested=Frame::request(op::STAT).bytes(b"/bin").finish();let mut payload=vec![b'x';200];payload.extend_from_slice(&nested);
    let outer=Frame::request(op::WRITE_AT).bytes(&payload).finish();let mut inbox=Inbox::new();
    let cut=outer.len()-crate::proto::TRAILER-1;inbox.push(&outer[..cut]);assert_eq!(inbox.take_exact(),Ok(Taken::Nothing));
    inbox.push(&outer[cut..]);assert!(matches!(inbox.take_exact(),Ok(Taken::Frame{body:found,..})if found==body(&outer)));
}
#[test]
fn lease_exact_inbox_refuses_garbage_and_bad_checksum_without_header_scanning(){
    let nested=Frame::request(op::STAT).bytes(b"/bin").finish();let mut inbox=Inbox::new();inbox.push(b"stray header bytes");inbox.push(&nested);assert_eq!(inbox.take_exact(),Err(-74));
    let mut bad=nested.clone();*bad.last_mut().unwrap()^=1;bad.extend_from_slice(&nested);let mut inbox=Inbox::new();inbox.push(&bad);assert_eq!(inbox.take_exact(),Err(-74));
}

#[test]fn lease_service_lost_status_authority_fences_local_data_and_server_end_custody(){
 let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();let(kernel,facts)=lease_service_kernel();let mut registry=crate::lease_service::Registry::new(kernel);let request=lease_service_request(None);
 let ready=registry.reserve(&mut server,CONTROL,body(&request)).unwrap();facts.borrow_mut().observation=lease_committed(ready);manage(&mut registry,&mut server).unwrap();assert!(server.active(1));facts.borrow_mut().fail_status=true;
 let mut refused=false;for _ in 0..49{if manage(&mut registry,&mut server)==Err(-9){refused=true;}}
 assert!(refused);assert!(!server.active(1));assert_eq!(registry.endpoints(0),None);assert!(facts.borrow().handles.is_empty());assert!(!facts.borrow().events.contains(&"retire"));
}

/// The collector's transport as the kernel delivers it: a reply crosses a
/// 1024-byte pipe (kernel object.rs PIPE_CAPACITY) and the server refills it
/// from one idle wait a pass (readiness::IDLE_TICKS: up to two delivered
/// ticks plus scheduling). A client that reads ends that wait early
/// (readiness::drain_wait), by as little as one byte; this model charges a
/// wait that never ends early, two ticks per started KiB. A request that
/// outlives its allowance is abandoned and the runtime refuses the channel
/// from then on (runtime fsd.rs: fenced, or the private conversation's
/// pending exchange).
#[test]
fn logger_recovery_scan_of_a_rotated_journal_fits_each_request_allowance() {
    use crate::journal::{FILE_LIMIT, Journal, Record};
    use crate::journal_rpc::{RpcStore, bounded_request};
    let disk = image();
    let mut h = Harness::new(&disk);
    h.server.fs.mkdir(b"/var").unwrap();
    h.server.fs.mkdir(b"/var/log").unwrap();
    h.server.fs.mkdir(crate::journal::DIR).unwrap();
    // What one boot with a rotation leaves behind: a full `current.0` and a
    // partly filled `current`, as on the deck3 image (131057 and 66907 bytes).
    let previous_boot = *b"148609bc4fcda1f198dec44bd218bcca";
    let mut sequence = 0;
    let mut history = |limit: u64| {
        let mut bytes = Vec::new();
        loop {
            sequence += 1;
            let record = Record {
                boot: previous_boot,
                sequence,
                ticks: sequence,
                severity: 6,
                source: "service.sshd".into(),
                kernel_sequence: Some(sequence),
                flags: 0,
                message: "x".repeat(160),
            }
            .encode();
            if (bytes.len() + record.len()) as u64 > limit {
                return bytes;
            }
            bytes.extend_from_slice(&record);
        }
    };
    let rotated = history(FILE_LIMIT);
    let current = history(FILE_LIMIT / 2);
    assert!(rotated.len() > 120 * 1024);
    put(&mut h.server.fs, b"/var/log/journal/current.0", &rotated);
    put(&mut h.server.fs, b"/var/log/journal/current", &current);
    assert!(h.server.attach_logger(6));
    let now = Cell::new(0u64);
    let abandoned = Cell::new(None);
    let mut rpc = RpcStore::new(|frame: Vec<u8>| {
        if abandoned.get().is_some() {
            return Err(-116);
        }
        let opcode = frame[proto::HEADER];
        bounded_request(frame, now.get(), 4000, |frame, allowance| {
            let reply = h.call(6, frame);
            let wire = proto::HEADER + 8 + reply.1.len() + proto::TRAILER;
            let cost = 1 + 2 * wire.div_ceil(1024) as u64;
            now.set(now.get() + cost.min(allowance));
            if cost > allowance {
                abandoned.set(Some((opcode, wire)));
                return Err(-110);
            }
            Ok(reply)
        })
    });
    rpc.begin().unwrap();
    let mut journal = Journal::new(*b"0b3cfd152638d8274fba04db7bd957f0");
    let opened = journal.open(&mut rpc);
    assert_eq!(
        abandoned.get(),
        None,
        "(opcode, reply bytes) outlived its allowance at tick {}",
        now.get()
    );
    assert_eq!(opened, Ok(()));
    assert!(!rpc.needs_reattachment());
    // The whole scan and rollover stay far inside the 4000-tick pass.
    assert!(now.get() < 1000, "scan took {} ticks", now.get());
    let record = journal
        .capture(
            1,
            "service.sshd",
            6,
            Some(1),
            0,
            b"first record of the new boot",
        )
        .unwrap();
    assert_eq!(journal.flush_one(&mut rpc, 1), Ok(Some(record)));
    assert_eq!(
        h.server.logger_opens(),
        1,
        "only the journal's own append handle"
    );
    for (path, kept) in [
        (b"/var/log/journal/previous.0".as_slice(), &rotated),
        (b"/var/log/journal/previous".as_slice(), &current),
    ] {
        let fs = &mut h.server.fs;
        let handle = fs
            .open(
                path,
                OpenFlags {
                    read: true,
                    ..Default::default()
                },
            )
            .unwrap();
        let mut bytes = vec![0; kept.len() + 1];
        let count = fs.read_at(handle, 0, &mut bytes).unwrap();
        fs.close(handle).unwrap();
        assert!(
            bytes[..count] == kept[..],
            "{} holds the prior boot",
            alloc::string::String::from_utf8_lossy(path)
        );
    }
}

/// A legacy log whose size cannot be read must not keep its new handle:
/// each failed append would otherwise strand one server handle until the
/// channel's quota (MAX_OPEN) ends the collector generation.
#[test]
fn legacy_log_open_returns_its_handle_when_fstat_fails() {
    use crate::journal_rpc::RpcStore;
    let disk = image();
    let mut h = Harness::new(&disk);
    h.server.fs.mkdir(b"/var").unwrap();
    h.server.fs.mkdir(b"/var/log").unwrap();
    assert!(h.server.attach_logger(6));
    let opened = Cell::new(0usize);
    let closed = Cell::new(0usize);
    let mut rpc = RpcStore::new(|frame: Vec<u8>| {
        let opcode = frame[proto::HEADER];
        if opcode == op::FSTAT {
            return Err(-110);
        }
        let reply = h.call(6, frame);
        if reply.0 >= 0 {
            match opcode {
                op::OPEN => opened.set(opened.get() + 1),
                op::CLOSE => closed.set(closed.get() + 1),
                _ => {}
            }
        }
        Ok(reply)
    });
    rpc.begin().unwrap();
    let mut log = crate::log::LogFile::new(crate::journal::WORKER_LOG, crate::journal::WORKER_NAME);
    for attempt in 0..=crate::server::MAX_OPEN {
        assert_eq!(
            log.append(&mut rpc, None, b"test line\n"),
            Err(Error::Device(-110)),
            "attempt {attempt}"
        );
        assert_eq!(
            (opened.get(), closed.get()),
            (attempt + 1, attempt + 1),
            "attempt {attempt} left its handle open"
        );
        assert!(!rpc.needs_reattachment(), "attempt {attempt}");
    }
    assert_eq!(h.server.logger_opens(), 0);
}

// ---------------------------------------------------------------------------
// logd's private conversation with an FSD that is busy at boot.
//
// The actual dispatcher answers on the logger channel through the actual
// `exact_exchange::Client` (the private transport logd uses, runtime
// fsd.rs), over a wire whose server takes no request before `busy_until`:
// FSD serves one request at a time, and at boot it is still doing sshd's
// startup persistence work when the collector asks. A stalled server never
// answers. On every served boot before this, generation 1 reached the
// 100-tick ordinary allowance there, the abandoned conversation refused the
// next request, and the next OPEN or CLOSE ended the generation (exit 75).

const LOGGER: usize = 6;

struct BusyWire {
    h: Harness,
    now: u64,
    busy_until: u64,
    stalled: bool,
    wrong_sequence: bool,
    inbox: Inbox,
    reply: std::collections::VecDeque<u8>,
}
impl BusyWire {
    fn serve(&mut self) {
        while let Ok(Taken::Frame { seq, body }) = self.inbox.take_exact() {
            let pipes = self.h.pipes;
            let mut reply = self.h.server.dispatch(LOGGER, &body, &pipes, self.now);
            let seq = if self.wrong_sequence { seq ^ 1 } else { seq };
            proto::stamp_seq(&mut reply, seq);
            self.reply.extend(reply);
        }
    }
}
impl crate::exact_exchange::Transport for BusyWire {
    fn ticks(&mut self) -> u64 {
        self.now
    }
    fn write(&mut self, bytes: &[u8], _: u64) -> Result<usize, i64> {
        self.inbox.push(bytes);
        Ok(bytes.len())
    }
    fn read(&mut self, bytes: &mut [u8], ticks: u64) -> Result<usize, i64> {
        if self.reply.is_empty() {
            let end = self.now + ticks;
            if self.stalled || self.busy_until > end {
                self.now = end;
                return Err(-110);
            }
            self.now = self.now.max(self.busy_until);
            self.serve();
            if self.reply.is_empty() {
                self.now = end;
                return Err(-110);
            }
        }
        let n = bytes.len().min(self.reply.len());
        for byte in &mut bytes[..n] {
            *byte = self.reply.pop_front().unwrap();
        }
        Ok(n)
    }
}

struct BootFsd {
    client: crate::exact_exchange::Client,
    wire: BusyWire,
    seq: u64,
    /// logd's pass deadline (absd_logd.rs: 4000 ticks per pass).
    pass_end: u64,
    reconciles: usize,
    late: Vec<u64>,
}
impl BootFsd {
    fn new(disk: &Disk) -> RefCell<Self> {
        let mut h = Harness::new(disk);
        h.server.fs.mkdir(b"/var").unwrap();
        h.server.fs.mkdir(b"/var/log").unwrap();
        assert!(h.server.attach_logger(LOGGER));
        RefCell::new(Self {
            client: crate::exact_exchange::Client::new(),
            wire: BusyWire {
                h,
                now: 1000,
                busy_until: 0,
                stalled: false,
                wrong_sequence: false,
                inbox: Inbox::new(),
                reply: Default::default(),
            },
            seq: 0,
            pass_end: 5000,
            reconciles: 0,
            late: Vec::new(),
        })
    }
    /// Busy from now for `ticks`, and a new pass starts now.
    fn busy_for(&mut self, ticks: u64) {
        self.wire.busy_until = self.wire.now + ticks;
        self.pass_end = self.wire.now + 4000;
    }
}

/// logd's request closure (absd_logd.rs), with the model's clock and wire.
fn logd_call(model: &RefCell<BootFsd>, frame: Vec<u8>) -> Result<(i64, Vec<u8>), i64> {
    let deadline = model.borrow().pass_end;
    let (result, late) = crate::journal_rpc::settled_request(
        frame,
        || model.borrow().wire.now,
        deadline,
        |frame, ticks| {
            let m = &mut *model.borrow_mut();
            m.seq += 1;
            m.client.request(&mut m.wire, frame, m.seq, ticks)
        },
        |ticks| {
            let m = &mut *model.borrow_mut();
            m.reconciles += 1;
            m.client.reconcile(&mut m.wire, ticks)
        },
    );
    if let Some(waited) = late {
        model.borrow_mut().late.push(waited);
    }
    result
}

fn worker_startup() -> &'static [u8] {
    if cfg!(feature = "no-ssh") { b"served: network up\n" } else { b"sshd: network up\n" }
}

fn worker_log(model: &RefCell<BootFsd>) -> Vec<u8> {
    let fs = &mut model.borrow_mut().wire.h.server.fs;
    let handle = fs.open(crate::journal::WORKER_LOG, OpenFlags { read: true, ..Default::default() }).unwrap();
    let mut bytes = vec![0; 4096];
    let count = fs.read_at(handle, 0, &mut bytes).unwrap();
    fs.close(handle).unwrap();
    bytes.truncate(count);
    bytes
}

/// The svc-13 boot: the first OPEN of a pass meets FSD still busy for 300
/// ticks (past the 100-tick allowance, inside the persistence allowance).
#[test]
fn logd_settles_an_open_answered_late_by_a_busy_boot_fsd() {
    use crate::journal_rpc::RpcStore;
    let disk = image();
    let model = BootFsd::new(&disk);
    let mut rpc = RpcStore::new(|frame| logd_call(&model, frame));
    rpc.begin().unwrap();
    model.borrow_mut().busy_for(300);
    let start = model.borrow().wire.now;
    let mut log = crate::log::LogFile::new(crate::journal::WORKER_LOG, crate::journal::WORKER_NAME);
    assert_eq!(log.append(&mut rpc, None, worker_startup()), Ok(()));
    assert!(!rpc.needs_reattachment(), "a late reply is a known outcome");
    let m = model.borrow();
    assert_eq!(m.reconciles, 1);
    assert_eq!(m.late, vec![300]);
    assert_eq!(m.wire.now - start, 300);
    assert_eq!(m.wire.h.server.logger_opens(), 1, "the late OPEN's handle is the one in use");
    drop(m);
    assert_eq!(worker_log(&model), worker_startup());
}

/// A WRITE_AT answered late used to leave the conversation pending; the
/// next OPEN was then refused unsent (-116) and its outcome called unknown.
#[test]
fn logd_settles_a_late_write_so_the_next_open_is_sent() {
    use crate::journal_rpc::RpcStore;
    let disk = image();
    let model = BootFsd::new(&disk);
    let mut rpc = RpcStore::new(|frame| logd_call(&model, frame));
    rpc.begin().unwrap();
    let mut log = crate::log::LogFile::new(crate::journal::WORKER_LOG, crate::journal::WORKER_NAME);
    assert_eq!(log.append(&mut rpc, None, b"first\n"), Ok(()));
    model.borrow_mut().busy_for(250);
    assert_eq!(log.append(&mut rpc, None, b"second\n"), Ok(()));
    assert_eq!(
        crate::journal::read_bounded(&mut rpc, crate::journal::WORKER_LOG),
        Ok(b"first\nsecond\n".to_vec())
    );
    assert!(!rpc.needs_reattachment());
    assert_eq!(model.borrow().late, vec![250]);
}

/// A server that never answers is still an unknown outcome: the OPEN ends
/// the generation after exactly the persistence allowance, not later.
#[test]
fn logd_still_reattaches_after_the_settle_bound_when_fsd_is_stalled() {
    use crate::journal_rpc::{RpcStore, SETTLE_TICKS};
    for stall in [None, Some(SETTLE_TICKS + 500)] {
        let disk = image();
        let model = BootFsd::new(&disk);
        let mut rpc = RpcStore::new(|frame| logd_call(&model, frame));
        rpc.begin().unwrap();
        match stall {
            None => {
                model.borrow_mut().busy_for(0);
                model.borrow_mut().wire.stalled = true;
            }
            Some(ticks) => model.borrow_mut().busy_for(ticks),
        }
        let start = model.borrow().wire.now;
        let mut log = crate::log::LogFile::new(crate::journal::WORKER_LOG, crate::journal::WORKER_NAME);
        assert_eq!(log.append(&mut rpc, None, b"lost\n"), Err(Error::Device(-110)));
        assert!(rpc.needs_reattachment(), "{stall:?}: an unanswered OPEN is unknown");
        assert_eq!(model.borrow().wire.now - start, SETTLE_TICKS, "{stall:?}");
        assert!(model.borrow().late.is_empty());
        // Nothing more is sent before the generation is reaped.
        let before = model.borrow().wire.now;
        assert_eq!(log.append(&mut rpc, None, b"later\n"), Err(Error::Device(-110)));
        assert_eq!(model.borrow().wire.now, before);
    }
}

/// Settling never runs past logd's pass deadline (init's liveness bound).
#[test]
fn logd_settle_stops_at_the_pass_deadline() {
    use crate::journal_rpc::RpcStore;
    let disk = image();
    let model = BootFsd::new(&disk);
    let mut rpc = RpcStore::new(|frame| logd_call(&model, frame));
    rpc.begin().unwrap();
    model.borrow_mut().busy_for(600);
    let start = model.borrow().wire.now;
    model.borrow_mut().pass_end = start + 400;
    let mut log = crate::log::LogFile::new(crate::journal::WORKER_LOG, crate::journal::WORKER_NAME);
    assert_eq!(log.append(&mut rpc, None, b"late\n"), Err(Error::Device(-110)));
    assert!(rpc.needs_reattachment());
    assert_eq!(model.borrow().wire.now, start + 400);
}

/// Only a timeout is settled. A broken conversation (a reply for another
/// request) is refused at once, and a prompt reply needs no settling.
#[test]
fn logd_settles_only_timeouts() {
    use crate::journal_rpc::RpcStore;
    let disk = image();
    let model = BootFsd::new(&disk);
    let mut rpc = RpcStore::new(|frame| logd_call(&model, frame));
    rpc.begin().unwrap();
    let mut log = crate::log::LogFile::new(crate::journal::WORKER_LOG, crate::journal::WORKER_NAME);
    assert_eq!(log.append(&mut rpc, None, b"prompt\n"), Ok(()));
    assert_eq!(model.borrow().reconciles, 0);
    assert!(model.borrow().late.is_empty());
    model.borrow_mut().wire.wrong_sequence = true;
    assert_eq!(
        crate::journal::read_bounded(&mut rpc, crate::journal::WORKER_LOG),
        Err(Error::Device(-74))
    );
    assert!(rpc.needs_reattachment());
    assert_eq!(model.borrow().reconciles, 0);
}

/// A reply carrying another request's sequence word that arrives while the
/// late OPEN is being reconciled is never that OPEN's outcome. The server
/// did open a handle, so only the reattachment's LOGGER_BEGIN can retire it.
#[test]
fn logd_refuses_a_late_wrong_sequence_reply_during_settle() {
    use crate::journal_rpc::RpcStore;
    let disk = image();
    let model = BootFsd::new(&disk);
    let mut rpc = RpcStore::new(|frame| logd_call(&model, frame));
    rpc.begin().unwrap();
    model.borrow_mut().busy_for(300);
    model.borrow_mut().wire.wrong_sequence = true;
    let start = model.borrow().wire.now;
    let mut log = crate::log::LogFile::new(crate::journal::WORKER_LOG, crate::journal::WORKER_NAME);
    assert_eq!(log.append(&mut rpc, None, worker_startup()), Err(Error::Device(-74)));
    assert!(rpc.needs_reattachment());
    let m = model.borrow();
    assert_eq!(m.reconciles, 1, "the wrong reply arrived during reconciliation");
    assert_eq!(m.wire.now - start, 300);
    assert!(m.late.is_empty());
    assert_eq!(m.wire.h.server.logger_opens(), 1, "an unreachable handle the BEGIN retires");
}

// Composition audit 2026-11-20 #2, D3: fence settlement against the effects ledger.
fn d3_body(frame: &[u8]) -> Vec<u8> { frame[proto::HEADER..frame.len() - proto::TRAILER].to_vec() }
#[test]
fn fence_after_a_synchronous_mkdir_is_durable(){
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();
    let lease=lease_observation(0,100,11,12,None);
    server.install_lease(lease,vec![Mount::new(b"/home/operator",true)]).unwrap();
    server.prepare_lease(lease.reference()).unwrap();server.activate_lease(lease_committed(lease)).unwrap();
    server.dispatch(1,&d3_body(&Frame::request(op::MKDIR).bytes(b"/home/operator/x").finish()),&quiet,1);
    server.withdraw_lease(lease.reference());
    assert_eq!(server.fence_lease(lease.reference()),Ok(true));
    assert!(Fs::mount(disk.clone(),false).unwrap().stat(b"/home/operator/x").is_ok());
}
#[test]
fn fence_never_settles_while_the_ledger_lists_a_pending_truncate(){
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();
    server.enable_effect_records(b"boot",1);
    let lease=lease_observation(0,100,11,12,None);
    server.install_lease(lease,vec![Mount::new(b"/home/operator",true)]).unwrap();
    server.prepare_lease(lease.reference()).unwrap();server.activate_lease(lease_committed(lease)).unwrap();
    let h=server.fs.open(b"/home/operator/f",OpenFlags{write:true,create:true,..Default::default()}).unwrap();
    server.fs.write_at(h,0,&[7u8;4096]).unwrap();server.fs.close(h).unwrap();server.fs.sync().unwrap();
    // O_WRONLY|O_TRUNC, then CLOSE (handle did not "write": no sync).
    let r=server.dispatch(1,&d3_body(&Frame::request(op::OPEN).u32(2|32).bytes(b"/home/operator/f").finish()),&quiet,1);
    let handle=Reader(&r[proto::HEADER..]).i64().unwrap();assert!(handle>0);
    server.dispatch(1,&d3_body(&Frame::request(op::CLOSE).u64(handle as u64).finish()),&quiet,1);
    // Truncation is a write: its CLOSE commits it, records on or off.
    assert_eq!(Fs::mount(disk.clone(),false).unwrap().stat(b"/home/operator/f").unwrap().size,0,"durable at CLOSE");
    server.withdraw_lease(lease.reference());
    assert_eq!(server.fence_lease(lease.reference()),Ok(true));
    let listing=server.dispatch(CONTROL,&d3_body(&Frame::request(op::EFFECTS).finish()),&quiet,1);
    let text=std::string::String::from_utf8_lossy(&listing[proto::HEADER+8..]).into_owned();
    std::println!("AUDIT listing after fence Settled:\n{text}");
    let size=Fs::mount(disk.clone(),false).unwrap().stat(b"/home/operator/f").unwrap().size;
    std::println!("AUDIT durable size after fence={size}");
    assert_eq!(size,0,"fence settled (retire effects_settled=true follows) while the truncate is not durable");
    assert!(text.contains("state=committed") && !text.contains("state=pending"),"{text}");
}
/// A lease with no scratch on the real Registry: its fence commits nothing
/// by itself, so settlement turns on the ledger alone.
fn settle_fixture<D:Device>(mut server:Server<D>)->(Server<D>,crate::lease_service::Registry<LeaseServiceKernel>,Rc<std::cell::RefCell<LeaseServiceFacts>>){
    server.enable_lease_mode().unwrap();server.enable_effect_records(b"boot",1);
    let (kernel,facts)=lease_service_kernel();let mut registry=crate::lease_service::Registry::new(kernel);
    let request=crate::lease_request::ReserveRequest{constructor:11,token:112,serial:1,policy:crate::lease_request::Policy::Root(vec![Mount::new(b"/home/operator",true)]),cwd:None}.frame().unwrap();
    let ready=registry.reserve(&mut server,CONTROL,body(&request)).unwrap();facts.borrow_mut().observation=lease_committed(ready);
    registry.management(&mut server).unwrap();assert!(server.active(1));
    let h=server.fs.open(b"/home/operator/f",OpenFlags{write:true,create:true,..Default::default()}).unwrap();
    server.fs.write_at(h,0,&[7u8;4096]).unwrap();server.fs.close(h).unwrap();server.fs.sync().unwrap();
    let r=server.dispatch(1,&d3_body(&Frame::request(op::OPEN).u32(2|32).bytes(b"/home/operator/f").finish()),&quiet,1);
    let handle=Reader(&r[proto::HEADER..]).i64().unwrap();assert!(handle>0);
    // The requester dies with the truncating handle open: its CLOSE, which
    // would commit the truncation, never comes. Fence owns the commit.
    registry.mark_dead(&mut server,0);
    (server,registry,facts)
}
fn settle_listing<D:Device>(server:&mut Server<D>)->std::string::String{
    let listing=server.dispatch(CONTROL,&d3_body(&Frame::request(op::EFFECTS).finish()),&quiet,1);
    std::string::String::from_utf8_lossy(&listing[proto::HEADER+8..]).into_owned()
}
/// One management visit to every row (management visits one row per call);
/// the results of all 48 calls, for the caller to assert.
fn settle_round<D:Device>(registry:&mut crate::lease_service::Registry<LeaseServiceKernel>,server:&mut Server<D>)->Vec<Result<(),i64>>{
    (0..48).map(|_|registry.management(server)).collect()
}
fn settle_round_ok<D:Device>(registry:&mut crate::lease_service::Registry<LeaseServiceKernel>,server:&mut Server<D>){
    assert!(settle_round(registry,server).iter().all(|r|r.is_ok()),"management refused");
}
fn retired(facts:&Rc<std::cell::RefCell<LeaseServiceFacts>>)->bool{facts.borrow().events.contains(&"retire")}
std::thread_local!{static SETTLE_CALLS:Cell<u32>=const{Cell::new(0)};}
/// The first settle commit has not completed; later ones are `Server::sync`.
fn defer_once_then_sync<D:Device>(server:&mut Server<D>)->Result<(),Error>{
    if SETTLE_CALLS.with(|c|{let n=c.get();c.set(n+1);n})==0{Ok(())}else{server.sync()}
}
#[test]
fn fence_reports_a_pending_truncate_unknown_when_its_commit_fails(){
    let fail=Rc::new(Cell::new(false));let device=LeaseFlushFailureDisk{disk:image(),fail:fail.clone()};
    let (mut server,mut registry,facts)=settle_fixture(Server::new(Fs::mount(device,true).unwrap(),48,vec![Mount::new(b"/bin",false)]));
    let reference=facts.borrow().observation.reference();
    assert!(settle_listing(&mut server).contains("op=1.1 authority=12 lease=0.100 state=pending"));
    // Fence's first commit (for the written handle it closes) has not
    // completed; the ledger guard's own commit then fails.
    SETTLE_CALLS.with(|c|c.set(0));server.set_settle_commit(defer_once_then_sync);
    server.events.clear();fail.set(true);
    assert_eq!(server.fence_lease(reference),Err(status::IO),"the failed settling commit is an error, not settlement");
    assert_eq!(server.lease_effects_settled(reference),Some(false));
    // Per operation: the guard's observe after the failed commit settles op 1 unknown.
    let records:Vec<std::string::String>=server.events.iter().filter_map(|e|match e{crate::Event::Effect(r)=>Some(r.short()),_=>None}).collect();
    assert_eq!(records,["effect op=1 authority=12 event=unknown"]);
    let text=settle_listing(&mut server);
    assert!(text.contains("op=1.1 authority=12 lease=0.100 state=unknown"),"{text}");
    assert!(!text.contains("state=pending") && !text.contains("state=committed"),"{text}");
    // Management meets the same refusal for row 0, every round, and never retires.
    for _ in 0..3{
        let results=settle_round(&mut registry,&mut server);
        assert!(results.contains(&Err(status::IO)),"{results:?}");
        assert!(results.iter().all(|r|*r==Ok(())||*r==Err(status::IO)),"{results:?}");
    }
    assert!(!retired(&facts),"the kernel is never told effects_settled=true");
    assert_eq!(server.lease_effects_settled(reference),Some(false));
}
#[test]
fn a_commit_that_has_not_completed_leaves_the_lease_unsettled_until_it_does(){
    let disk=image();
    let (mut server,mut registry,facts)=settle_fixture(Server::new(Fs::mount(disk.clone(),true).unwrap(),48,vec![Mount::new(b"/bin",false)]));
    let reference=facts.borrow().observation.reference();
    server.set_settle_commit(|_|Ok(()));
    assert_eq!(server.fence_lease(reference),Ok(false),"pending after the requested commit");
    assert_eq!(server.lease_effects_settled(reference),Some(false));
    assert!(settle_listing(&mut server).contains("state=pending"));
    for _ in 0..2{settle_round_ok(&mut registry,&mut server);}
    assert!(!retired(&facts),"not retired while the truncate is pending");
    assert_eq!(server.lease_effects_settled(reference),Some(false));
    assert_eq!(Fs::mount(disk.clone(),false).unwrap().stat(b"/home/operator/f").unwrap().size,4096);
    server.set_settle_commit(Server::sync);
    assert_eq!(server.fence_lease(reference),Ok(true),"the retry after the commit completes settles");
    assert_eq!(server.lease_effects_settled(reference),Some(true));
    let text=settle_listing(&mut server);
    assert!(text.contains("state=committed") && !text.contains("state=pending"),"{text}");
    assert_eq!(Fs::mount(disk.clone(),false).unwrap().stat(b"/home/operator/f").unwrap().size,0);
    settle_round_ok(&mut registry,&mut server);
    assert!(retired(&facts),"and management then retires it");
}
/// The bound is the synchronous fence's: a deferred fence waits for its
/// ticket's cycle instead (next test).
#[test]
fn a_commit_that_never_completes_is_reported_unknown_after_the_bound(){
    let disk=image();
    let (mut server,_registry,facts)=settle_fixture(Server::new(Fs::mount(disk.clone(),true).unwrap(),48,vec![Mount::new(b"/bin",false)]));
    let reference=facts.borrow().observation.reference();
    server.set_settle_commit(|_|Ok(()));
    for _ in 0..crate::server::SETTLE_PASSES-1{assert_eq!(server.fence_lease(reference),Ok(false),"within the bound: unsettled");}
    assert!(settle_listing(&mut server).contains("state=pending"));
    assert_eq!(server.fence_lease(reference),Ok(true),"at the bound it settles on reported unknown");
    let text=settle_listing(&mut server);
    assert!(text.contains("state=unknown") && !text.contains("state=pending") && !text.contains("state=committed"),"{text}");
}
/// D1 with D3: on the management path the fence is deferred, so the commit
/// it asks for is a cycle the loop has not completed yet. However many
/// fence passes that takes, the pending ops are never settled `unknown` by
/// the pass bound; they read `committed` once their cycle completes, and
/// only then is the lease retired, over durable effects.
#[test]
fn a_deferred_fence_settles_pending_effects_on_its_cycle_not_the_pass_bound(){
    let disk=image();
    let (mut server,mut registry,facts)=settle_fixture(Server::new(Fs::mount(disk.clone(),true).unwrap(),48,vec![Mount::new(b"/bin",false)]));
    let probe=disk.clone();
    facts.borrow_mut().probe=Some(Box::new(move||Fs::mount(probe.clone(),false).unwrap().stat(b"/home/operator/f").unwrap().size==0));
    for _ in 0..=crate::server::SETTLE_PASSES{settle_round_ok(&mut registry,&mut server);}
    let text=settle_listing(&mut server);
    assert!(text.contains("op=1.1 authority=12 lease=0.100 state=pending") && !text.contains("state=unknown"),"past the bound, still pending: {text}");
    assert!(!retired(&facts),"not retired before its cycle completes");
    // The cycles the serving loop steps.
    while server.commit_due(u64::MAX/4){server.commit_step(u64::MAX/4).unwrap();}
    for _ in 0..2{settle_round_ok(&mut registry,&mut server);}
    let text=settle_listing(&mut server);
    assert!(text.contains("op=1.1 authority=12 lease=0.100 state=committed") && !text.contains("state=unknown"),"{text}");
    let f=facts.borrow();let retire=f.events.iter().position(|e|*e=="retire").expect("retired");
    assert_eq!(f.events[retire-1],"durable","retired only over durable effects: {:?}",f.events);
}
// Steward ruling 2026-11-20 (D3 residual): truncation is a write in every
// profile, so a CLOSE after an O_TRUNC that changed the size is a writing
// CLOSE and commits. Effect records off here.
fn otrunc_fixture(size:usize)->(Disk,Harness){
    let disk=image();let mut h=Harness::new(&disk);
    assert_eq!(h.bind(1,&[],&session_mounts(b"otrunc")),0);
    let fh=h.server.fs.open(b"/home/operator/t",OpenFlags{write:true,create:true,..Default::default()}).unwrap();
    if size>0{h.server.fs.write_at(fh,0,&vec![7u8;size]).unwrap();}
    h.server.fs.close(fh).unwrap();h.server.fs.sync().unwrap();
    (disk,h)
}
#[test]
fn a_close_after_a_size_changing_truncate_commits_it_with_records_off(){
    let (disk,mut h)=otrunc_fixture(4096);
    let handle=h.open(1,2|32,b"/home/operator/t");assert!(handle>0);
    assert_eq!(h.status(1,Frame::request(op::CLOSE).u64(handle as u64).finish()),0);
    // A crash now keeps what is durable: a fresh mount of the same disk.
    assert_eq!(Fs::mount(disk.clone(),false).unwrap().stat(b"/home/operator/t").unwrap().size,0,"the truncation is durable after its CLOSE");
}
#[derive(Clone)]
struct FlushCountingDisk{disk:Disk,flushes:Rc<Cell<u32>>}
impl Device for FlushCountingDisk {
    fn sectors(&self)->u64{self.disk.sectors()}
    fn read(&mut self,sector:u64,buffer:&mut[u8;SECTOR])->Result<(),Error>{self.disk.read(sector,buffer)}
    fn write(&mut self,sector:u64,buffer:&[u8;SECTOR])->Result<(),Error>{self.disk.write(sector,buffer)}
    fn flush(&mut self)->Result<(),Error>{self.flushes.set(self.flushes.get()+1);self.disk.flush()}
}
#[test]
fn a_truncate_of_an_empty_file_is_not_a_write(){
    let disk=image();let flushes=Rc::new(Cell::new(0));
    let mut server=Server::new(Fs::mount(FlushCountingDisk{disk,flushes:flushes.clone()},true).unwrap(),2,vec![Mount::new(b"/bin",false)]);
    let bind=Frame::request(op::BIND).u8(1).u8(0).mounts(&session_mounts(b"otrunc")).finish();
    assert_eq!(Reader(body(&server.dispatch(CONTROL,body(&bind),&quiet,1))).i64(),Some(0));
    let fh=server.fs.open(b"/home/operator/t",OpenFlags{write:true,create:true,..Default::default()}).unwrap();
    server.fs.close(fh).unwrap();server.fs.sync().unwrap();
    let (before,sequence)=(flushes.get(),server.fs.sequence());
    let open=server.dispatch(1,body(&Frame::request(op::OPEN).u32(2|32).bytes(b"/home/operator/t").finish()),&quiet,1);
    let handle=Reader(body(&open)).i64().unwrap();assert!(handle>0);
    let close=server.dispatch(1,body(&Frame::request(op::CLOSE).u64(handle as u64).finish()),&quiet,1);
    assert_eq!(Reader(body(&close)).i64(),Some(0));
    assert_eq!((flushes.get(),server.fs.sequence()),(before,sequence),"nothing changed: no commit and no flush");
    assert_eq!(server.idle_commit(1+crate::server::COMMIT_TICKS),Ok(false),"and no idle commit is armed");
}

/// Composition audit 2026-11-20 D2 (regression): a dead lease's deferred,
/// held effects are made durable before its fence reports it settled.
#[test]
fn fence_settles_a_dead_lease_only_once_its_deferred_effects_are_durable(){
    let body=|frame:&[u8]|frame[proto::HEADER..frame.len()-proto::TRAILER].to_vec();
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();
    let lease=lease_observation(0,100,11,12,None);
    server.install_lease(lease,vec![Mount::new(b"/home/operator",true)]).unwrap();
    server.prepare_lease(lease.reference()).unwrap();server.activate_lease(lease_committed(lease)).unwrap();
    assert!(server.serve(1,1,&body(&Frame::request(op::MKDIR).bytes(b"/home/operator/x").finish()),&quiet,1).is_none(),"held");
    server.withdraw_lease(lease.reference());assert!(!server.parked(1));
    // The synchronous form commits them before it returns.
    assert_eq!(server.fence_lease(lease.reference()),Ok(true));
    assert!(Fs::mount(disk.clone(),false).unwrap().stat(b"/home/operator/x").is_ok());
    // The deferred form returns a ticket for them instead.
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();
    server.install_lease(lease,vec![Mount::new(b"/home/operator",true)]).unwrap();
    server.prepare_lease(lease.reference()).unwrap();server.activate_lease(lease_committed(lease)).unwrap();
    assert!(server.serve(1,1,&body(&Frame::request(op::MKDIR).bytes(b"/home/operator/x").finish()),&quiet,1).is_none());
    server.withdraw_lease(lease.reference());
    let (settled,ticket)=server.fence_lease_deferred(lease.reference());
    assert_eq!(settled,Ok(true));let ticket=ticket.expect("pending effects take a ticket");
    assert!(Fs::mount(disk.clone(),false).unwrap().stat(b"/home/operator/x").is_err(),"not yet durable");
    while server.fs.cycles_completed()<ticket{server.commit_step(0).unwrap();}
    assert!(Fs::mount(disk.clone(),false).unwrap().stat(b"/home/operator/x").is_ok());
}

/// Phase 2 (contract 7a, Kimi r2): a lease reserve's scratch preparation is
/// deferred; the kernel calls that publish the lease (pipes, `finish`) wait
/// for the commit that makes it durable, and nothing on the way commits
/// synchronously: every device write is a bounded commit step.
#[test]
fn lease_publication_waits_for_its_durable_scratch_without_a_synchronous_commit(){
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();let (kernel,facts)=lease_service_kernel();
    let view=disk.clone();facts.borrow_mut().probe=Some(Box::new(move||Fs::mount(Disk(Rc::new(RefCell::new(view.0.borrow().clone()))),false).unwrap().stat(b"/tmp/registry").is_ok()));
    let mut registry=crate::lease_service::Registry::new(kernel);
    let request=lease_service_request(None);let writes=device_writes();
    let held=matches!(registry.reserve_deferred(&mut server,CONTROL,9,body(&request),1),crate::lease_service::Reserve::Held);
    assert!(held,"the reserve waits for its scratch preparation's commit");assert!(server.parked(CONTROL));
    assert_eq!(device_writes(),writes,"no synchronous commit at session start");
    assert_eq!(registry.advance(&mut server),0,"no kernel call before the commit");assert_eq!(facts.borrow().pipes,0);
    let mut steps=0;
    while server.commit_due(1){let before=device_writes();server.commit_step(1).unwrap();
        assert!(device_writes()-before<=16,"one bounded step");steps+=1;
        if server.fs.cycle_in_flight().is_some(){assert_eq!(registry.advance(&mut server),0);}}
    assert!(steps>1,"the commit was stepped");
    assert_eq!(registry.advance(&mut server),1);
    let f=facts.borrow();let finish=f.events.iter().position(|e|*e=="finish").unwrap();
    assert_eq!(f.events[finish-1],"durable","the lease is published only over a durable scratch: {:?}",f.events);drop(f);
    let released=server.take_released();assert_eq!(released.len(),1);assert_eq!(released[0].channel,CONTROL);
    assert_eq!(Reader(body(&released[0].frame)).i64(),Some(0));assert!(!server.parked(CONTROL));
}

/// Phase 2: retirement (kernel `retire(.., effects_settled=true)`) waits for
/// the commit of the fence's settlement, keeps its ticket across management
/// passes, and management itself never commits synchronously.
#[test]
fn lease_retirement_waits_for_its_durable_settlement_without_a_synchronous_commit(){
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();let (kernel,facts)=lease_service_kernel();
    let mut registry=crate::lease_service::Registry::new(kernel);
    let ready=registry.reserve(&mut server,CONTROL,body(&lease_service_request(None))).unwrap();
    facts.borrow_mut().observation=lease_committed(ready);manage(&mut registry,&mut server).unwrap();assert!(server.active(1));
    let view=disk.clone();facts.borrow_mut().probe=Some(Box::new(move||Fs::mount(Disk(Rc::new(RefCell::new(view.0.borrow().clone()))),false).unwrap().stat(b"/tmp/registry").is_err()));
    registry.mark_dead(&mut server,0);
    let writes=device_writes();
    // Management passes with no commit work in between: the fence takes a
    // ticket and retirement waits, visit after visit.
    for _ in 0..100{registry.management(&mut server).unwrap();}
    assert_eq!(device_writes(),writes,"no synchronous commit at session end");
    assert!(!facts.borrow().events.contains(&"retire"),"no retire before the settlement is durable");
    // The loop's passes: a bounded commit step, then a management visit.
    for _ in 0..100{
        if server.commit_due(1){let before=device_writes();server.commit_step(1).unwrap();assert!(device_writes()-before<=16);}
        registry.management(&mut server).unwrap();
        if facts.borrow().observation.phase()==4{break;}
    }
    let f=facts.borrow();let retire=f.events.iter().position(|e|*e=="retire").expect("retired");
    assert_eq!(f.events[retire-1],"durable","retired only over a durable settlement: {:?}",f.events);
    assert_eq!(registry.pending(),0);
}

/// Kimi r2: a replay of a reservation whose reserve is still pending (here a
/// reconnecting holder on CONTROL) is parked on the same completion; it gets
/// no success, and the lease is not published, before the preparation is
/// durable and the original reserve has completed.
#[test]
fn a_replay_of_a_pending_reserve_waits_for_the_same_completion(){
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();let (kernel,facts)=lease_service_kernel();
    let mut registry=crate::lease_service::Registry::new(kernel);
    let request=lease_service_request(None);
    assert!(matches!(registry.reserve_deferred(&mut server,CONTROL,9,body(&request),1),crate::lease_service::Reserve::Held));
    // The first holder is gone (a reconnect); the replay arrives.
    server.drop_held(CONTROL);
    let replay=registry.reserve_deferred(&mut server,CONTROL,10,body(&request),2);
    assert!(matches!(replay,crate::lease_service::Reserve::Held),"a replay of a pending reserve is not answered early");
    assert!(server.parked(CONTROL));assert_eq!(facts.borrow().pipes,0,"nothing published");
    assert!(server.take_released().is_empty());
    while server.commit_due(2){server.commit_step(2).unwrap();assert!(server.take_released().is_empty());}
    assert_eq!(registry.advance(&mut server),2,"the reserve and its replay");
    let released=server.take_released();assert_eq!(released.len(),1,"one live holder");
    let frame=&released[0].frame;assert_eq!(proto::parse_header(&frame[..proto::HEADER]).map(|h|h.1),Some(10),"the replay's own sequence word");
    let mut reader=Reader(body(frame));assert_eq!(reader.i64(),Some(0));
    let observed=crate::lease_status::LeaseStatus::from_bytes(reader.rest()).unwrap();
    assert!(observed.finish_digest().is_some(),"the replay sees the finished reservation");
    assert_eq!(facts.borrow().pipes,2,"published once");
}

/// Kimi r3: when the original reserve fails during completion (its working
/// directory check, or a pipe), a replay parked on it fails too; neither
/// requester reports success.
#[test]
fn a_replay_parked_on_a_reserve_that_fails_completion_fails_too(){
    for (cwd,fail_pipe) in [(Some(&b"/ssh"[..]),usize::MAX),(None,1),(None,2)]{
        let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();let (kernel,facts)=lease_service_kernel();
        facts.borrow_mut().fail_pipe=fail_pipe;
        let mut registry=crate::lease_service::Registry::new(kernel);
        let request=lease_service_request(cwd);
        assert!(matches!(registry.reserve_deferred(&mut server,CONTROL,9,body(&request),1),crate::lease_service::Reserve::Held));
        server.drop_held(CONTROL);
        // The replay arrives on CONTROL (a reconnect) while the reserve is pending.
        assert!(matches!(registry.reserve_deferred(&mut server,CONTROL,10,body(&request),2),crate::lease_service::Reserve::Held));
        while server.commit_due(2){server.commit_step(2).unwrap();}
        assert_eq!(registry.advance(&mut server),2);
        let released=server.take_released();assert_eq!(released.len(),1);
        let status=Reader(body(&released[0].frame)).i64().unwrap();
        assert!(status<0,"cwd={cwd:?} fail_pipe={fail_pipe}: the replay must not report success ({status})");
        assert!(!facts.borrow().events.contains(&"finish"),"never published");
    }
}
/// Composition audit 2026-11-20 #2, D1 (regression): the effects ledger
/// commits an op only once a cycle begun after it has completed (its
/// ticket), never from a cycle already in flight when it was accepted,
/// whose image was encoded without it.
#[test]
fn the_ledger_commits_an_op_only_from_a_cycle_begun_after_it(){
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();
    server.enable_effect_records(b"boot",1);
    for (slot,issue,pid) in [(0,100,12),(1,101,13)]{
        let lease=lease_observation(slot,issue,11,pid,None);
        server.install_lease(lease,vec![Mount::new(b"/home/operator",true)]).unwrap();
        server.prepare_lease(lease.reference()).unwrap();server.activate_lease(lease_committed(lease)).unwrap();
    }
    let mkdir=|path:&[u8]|d3_body(&Frame::request(op::MKDIR).bytes(path).finish());
    // Row 2's MKDIR is held and begins a cycle; row 1's MKDIR is served
    // while that cycle is in flight.
    assert!(server.serve(2,1,&mkdir(b"/home/operator/earlier"),&quiet,0).is_none());
    server.commit_step(1_000_000).unwrap();assert!(server.fs.cycle_in_flight().is_some());
    assert!(server.serve(1,1,&mkdir(b"/home/operator/x"),&quiet,1_000_001).is_none(),"held for the next cycle");
    let row=|text:&str,state:&str|text.lines().find(|l|l.contains("authority=12 ")).unwrap().contains(state);
    let durable=||Fs::mount(disk.clone(),false).unwrap().stat(b"/home/operator/x").is_ok();
    // Only the cycle begun before the MKDIR completes.
    while server.fs.cycle_in_flight().is_some(){server.commit_step(1_000_002).unwrap();}
    server.observe_effects();
    assert!(!durable(),"that cycle's image lacks /home/operator/x");
    let text=settle_listing(&mut server);
    assert!(row(&text,"state=pending"),"never committed from a cycle begun before it: {text}");
    // Its ticket's cycle: begun after it, and committed only once completed.
    server.commit_step(1_000_003).unwrap();assert!(server.fs.cycle_in_flight().is_some());
    let text=settle_listing(&mut server);
    assert!(row(&text,"state=pending"),"not while its cycle is only begun: {text}");
    while server.commit_due(1_000_003){server.commit_step(1_000_003).unwrap();}
    server.observe_effects();
    assert!(durable());
    let text=settle_listing(&mut server);
    assert!(row(&text,"state=committed"),"committed once its ticket completed: {text}");
}
/// A deferred fence over a pending op that left nothing dirty (an empty
/// write) still gets a cycle that settles it, before the idle timer: its
/// ticket covers the ledger's pending ops and is wanted at once.
#[test]
fn a_deferred_fence_wants_a_cycle_for_pending_effects_even_with_nothing_dirty(){
    let disk=image();let mut server=lease_server(&disk);server.enable_lease_mode().unwrap();
    server.enable_effect_records(b"boot",1);
    let lease=lease_observation(0,100,11,12,None);
    server.install_lease(lease,vec![Mount::new(b"/home/operator",true)]).unwrap();
    server.prepare_lease(lease.reference()).unwrap();server.activate_lease(lease_committed(lease)).unwrap();
    let h=server.fs.open(b"/home/operator/f",OpenFlags{write:true,create:true,..Default::default()}).unwrap();
    server.fs.close(h).unwrap();server.fs.sync().unwrap();
    let r=server.dispatch(1,&d3_body(&Frame::request(op::OPEN).u32(2).bytes(b"/home/operator/f").finish()),&quiet,1);
    let handle=Reader(&r[proto::HEADER..]).i64().unwrap();assert!(handle>0);
    let r=server.dispatch(1,&d3_body(&Frame::request(op::WRITE_AT).u64(handle as u64).u64(0).finish()),&quiet,1);
    assert_eq!(Reader(&r[proto::HEADER..]).i64(),Some(0));
    assert!(!server.fs.pending(),"nothing dirty");
    assert!(settle_listing(&mut server).contains("authority=12 lease=0.100 state=pending"));
    server.withdraw_lease(lease.reference());
    let (settled,ticket)=server.fence_lease_deferred(lease.reference());
    assert_eq!(settled,Ok(false),"pending: not settled yet");
    assert!(ticket.is_some(),"the ticket covers the pending op");
    // Well before the idle timer would ask for a cycle.
    while server.commit_due(2){server.commit_step(2).unwrap();}
    assert_eq!(server.fence_lease_deferred(lease.reference()).0,Ok(true));
    let text=settle_listing(&mut server);
    assert!(text.contains("authority=12 lease=0.100 state=committed") && !text.contains("state=pending"),"{text}");
}
// lane fsd-release-20261120, contract I1/I2/I7: a leased client that dies is
// released in place, in order, while the server keeps running.
#[test]
fn lease_client_death_releases_opens_writes_and_custody_in_order(){
    let (_disk,mut server,mut registry,facts)=lease_service_served();
    assert_eq!(registry.custody_rows(),vec![crate::control::CustodyRow{token:112,row:0,stage:1}]);
    let open=Frame::request(op::OPEN).u32(2|8).bytes(b"/tmp/registry/written").finish();
    let reply=server.dispatch(1,body(&open),&quiet,1);let handle=Reader(body(&reply)).i64().unwrap();assert!(handle>0);
    let write=Frame::request(op::WRITE_AT).u64(handle as u64).u64(0).bytes(b"kept").finish();
    assert_eq!(Reader(body(&server.dispatch(1,body(&write),&quiet,1))).i64(),Some(4));
    assert_eq!(server.capacity().1,1);
    // The kernel's process-end hook: the target process ended (status word 22).
    {let mut f=facts.borrow_mut();let mut w=f.observation.words();w[22]=4;f.observation=crate::lease_status::LeaseStatus::from_words(w).unwrap();}
    let commits=server.fs.write_stats().commits;
    // Split commit: the loop's passes, a bounded commit step then a
    // management visit; management itself never commits synchronously.
    for _ in 0..200{if server.commit_due(1){server.commit_step(1).unwrap();}registry.management(&mut server).unwrap();}
    assert_eq!(server.capacity().1,0,"opens closed");assert!(!server.active(1));
    assert!(server.fs.write_stats().commits>commits,"the written file was committed before release");
    assert_eq!(registry.custody_rows(),vec![],"custody ends only at retirement");assert_eq!(registry.pending(),0);
    let f=facts.borrow();let at=|e:&str|f.events.iter().position(|x|*x==e).unwrap();
    assert!(at("fence")<at("close")&&at("close")<at("retire"),"{:?}",f.events);assert_eq!(f.observation.phase(),4);
}
#[test]
fn lease_retirement_never_follows_an_unknown_settlement(){
    let fail=Rc::new(Cell::new(false));let device=LeaseFlushFailureDisk{disk:image(),fail:fail.clone()};
    let mut server=Server::new(Fs::mount(device,true).unwrap(),48,vec![Mount::new(b"/bin",false)]);server.enable_lease_mode().unwrap();
    let (kernel,facts)=lease_service_kernel();let mut registry=crate::lease_service::Registry::new(kernel);
    let ready=registry.reserve(&mut server,CONTROL,body(&lease_service_request(None))).unwrap();facts.borrow_mut().observation=lease_committed(ready);
    registry.management(&mut server).unwrap();
    let open=Frame::request(op::OPEN).u32(2|8).bytes(b"/tmp/registry/dirty").finish();
    let handle=Reader(body(&server.dispatch(1,body(&open),&quiet,1))).i64().unwrap();
    let write=Frame::request(op::WRITE_AT).u64(handle as u64).u64(0).bytes(b"x").finish();server.dispatch(1,body(&write),&quiet,1);
    registry.mark_dead(&mut server,0);fail.set(true);
    // Split commit: the settlement's cycle runs in the loop's commit steps,
    // and its failed flush leaves the settlement unknown for good.
    for _ in 0..96{let _=registry.management(&mut server);while server.commit_due(u64::MAX/4){if server.commit_step(u64::MAX/4).is_err(){break;}}}
    assert!(server.fs.poisoned(),"the settlement's commit failed");
    assert!(!facts.borrow().events.contains(&"retire"),"Unknown effects never retire");assert_eq!(registry.pending(),1);
    assert_eq!(registry.custody_rows()[0].stage,2);
}

// Test review I1/I2: the kernel may refuse or not yet complete retirement,
// and namespace cleanup may fail; nothing later in the order happens.
#[test]
fn lease_is_never_forgotten_before_the_kernel_reports_it_retired(){
    for noop in [false,true] {
        let (_disk,mut server,mut registry,facts)=lease_service_served();
        {let mut f=facts.borrow_mut();if noop{f.retire_noop=true;}else{f.retire_pending=true;}}
        registry.mark_dead(&mut server,0);
        let mut refused=false;
        // Two management rotations: the fence's settlement commits between
        // visits (split commit), so retirement is asked on a later one.
        for _ in 0..96{
            let result=manage(&mut registry,&mut server);
            // Not yet retired is an ordinary wait, never an attempt to forget;
            // a refused retire is reported (the loop retains the row).
            if noop{assert_eq!(result,Ok(()),"waiting for phase 4 is not an error");}else{refused|=result==Err(-11);}
        }
        assert!(noop||refused,"the kernel's refusal is reported, not swallowed");
        assert!(facts.borrow().events.contains(&"retire"),"retirement was asked");
        assert_ne!(facts.borrow().observation.phase(),4);
        assert_eq!(registry.pending(),1,"noop={noop}: custody kept until phase 4 is observed");
        assert_eq!(registry.custody_rows().len(),1);
        assert!(server.prepare_lease(facts.borrow().observation.reference()).is_err(),"the row is still the server's, fenced");
        {let mut f=facts.borrow_mut();f.retire_pending=false;f.retire_noop=false;}
        for _ in 0..96{manage(&mut registry,&mut server).unwrap();}
        assert_eq!(registry.pending(),0);assert_eq!(facts.borrow().observation.phase(),4);
    }
}
#[test]
fn lease_scratch_removal_failure_is_unknown_and_never_retired(){
    let disk=image();let fail_next_write=Rc::new(Cell::new(false));let failures=Rc::new(Cell::new(0));
    let device=ReleaseWriteFailureDisk{disk,fail_next_write:fail_next_write.clone(),failures:failures.clone()};
    let mut server=Server::new(Fs::mount(device,true).unwrap(),48,vec![Mount::new(b"/bin",false)]);server.enable_lease_mode().unwrap();
    let (kernel,facts)=lease_service_kernel();let mut registry=crate::lease_service::Registry::new(kernel);
    let ready=registry.reserve(&mut server,CONTROL,body(&lease_service_request(None))).unwrap();facts.borrow_mut().observation=lease_committed(ready);
    registry.management(&mut server).unwrap();
    // Nothing written: the only commit at release is the scratch tree's removal.
    registry.mark_dead(&mut server,0);fail_next_write.set(true);
    // Split commit: the removal commits in the loop's commit steps.
    for _ in 0..48{let _=registry.management(&mut server);while server.commit_due(u64::MAX/4){if server.commit_step(u64::MAX/4).is_err(){break;}}}
    assert!(failures.get()>=1,"the removal's commit failed");
    assert!(!facts.borrow().events.contains(&"retire"),"Unknown effects never retire");
    assert_eq!(registry.pending(),1);
    // The synchronous form (split commit keeps fence_lease for the stop
    // path) removes the scratch tree with an inline commit: its failure is
    // Unknown, never settled.
    let disk=image();let fail_next_write=Rc::new(Cell::new(false));let failures=Rc::new(Cell::new(0));
    let device=ReleaseWriteFailureDisk{disk,fail_next_write:fail_next_write.clone(),failures:failures.clone()};
    let mut server=Server::new(Fs::mount(device,true).unwrap(),48,vec![Mount::new(b"/bin",false)]);server.enable_lease_mode().unwrap();
    let (kernel,facts)=lease_service_kernel();let mut registry=crate::lease_service::Registry::new(kernel);
    let ready=registry.reserve(&mut server,CONTROL,body(&lease_service_request(None))).unwrap();facts.borrow_mut().observation=lease_committed(ready);
    registry.management(&mut server).unwrap();
    fail_next_write.set(true);
    assert_eq!(server.fence_lease(ready.reference()),Err(status::IO),"a failed inline removal is unknown");
    assert!(failures.get()>=1,"the inline removal's commit failed");
    assert_eq!(server.fence_lease(ready.reference()),Err(status::IO),"and stays unknown");
}

/// `proto::op`'s constants as (name, number), parsed from proto.rs, so that
/// an opcode added later is covered without editing a list.
fn declared_ops(source: &str) -> Vec<(&str, u8)> {
    let start = source.find("pub mod op {").expect("op module");
    let end = start + source[start..].find("\n}\n").expect("op module end");
    source[start..end]
        .lines()
        .filter_map(|line| {
            let (name, value) = line.trim().strip_prefix("pub const ")?.split_once(": u8 = ")?;
            Some((name, value.strip_suffix(';')?.parse().ok()?))
        })
        .collect()
}

fn shared_opcode<'a>(ops: &[(&'a str, u8)]) -> Option<(&'a str, &'a str, u8)> {
    ops.iter().enumerate().find_map(|(index, &(first, number))| {
        ops[index + 1..].iter().find(|&&(_, other)| other == number).map(|&(second, _)| (first, second, number))
    })
}

#[test]
fn every_fsd_opcode_names_one_operation() {
    // merge74: fsd-effects' EFFECTS and fsd-release's REBIND had both taken 37.
    let source = include_str!("proto.rs");
    let ops = declared_ops(source);
    let module = &source[source.find("pub mod op {").unwrap()..];
    assert_eq!(ops.len(), module[..module.find("\n}\n").unwrap()].matches("pub const ").count(), "every opcode parsed");
    assert!(ops.contains(&("LEASE_CUSTODY", op::LEASE_CUSTODY)) && ops.contains(&("EFFECTS", op::EFFECTS)));
    assert_eq!(shared_opcode(&ops), None);
    // Negative control: the merge74 collision itself is refused.
    let collided = source.replacen("pub const REBIND: u8 = 38;", "pub const REBIND: u8 = 37;", 1);
    assert_ne!(collided, source);
    assert_eq!(shared_opcode(&declared_ops(&collided)), Some(("EFFECTS", "REBIND", 37)));
}

// ---- the optional net-access component (slice 2a) ----

const NET_DEFAULT: &[u8] = b"absd-net-access/1\nresolver 10.0.2.3\nallow any 80 443 for remote\nallow any 80 443 for local\nbytes 67108864\n";
const NET_DENY: &[u8] = b"absd-net-access/1\n";

/// A snapshot as a peer built before the component existed writes it:
/// exactly four length-prefixed entries.
fn four_entry_bytes(files: [&[u8]; 4]) -> Vec<u8> {
    let mut out = Vec::new();
    for file in files {
        out.extend_from_slice(&(file.len() as u16).to_le_bytes());
        out.extend_from_slice(file);
    }
    out
}
/// The decoder such a peer has: four entries, and its callers refuse a tail.
fn four_entry_decode(bytes: &[u8]) -> Option<[Vec<u8>; 4]> {
    let mut r = Reader(bytes);
    let mut files: [Vec<u8>; 4] = core::array::from_fn(|_| Vec::new());
    for file in &mut files {
        let len = r.u16()? as usize;
        if len > crate::config::MAX_FILE {
            return None;
        }
        *file = r.take(len)?.to_vec();
    }
    r.0.is_empty().then_some(files)
}
fn configuration_with_net(label: &[u8], net: &[u8]) -> crate::config::Snapshot {
    let mut snapshot = configuration_snapshot(label);
    snapshot.0[crate::config::NET_ACCESS] = net.to_vec();
    snapshot
}
fn configuration_apply_snapshot(store: &mut crate::config::Store, fs: &mut Fs<Disk>, snapshot: &crate::config::Snapshot) -> Result<Vec<u8>, Error> {
    let state = store.state.unwrap();
    let mut out = vec![crate::config::APPLY];
    out.extend_from_slice(&state.revision.to_le_bytes());
    out.push(1);
    out.extend_from_slice(&7u64.to_le_bytes());
    snapshot.encode(&mut out);
    store.request(fs, &mut Reader(&out), 100, &[])
}

#[test]
fn component_declaration_keeps_wire_indices_while_ssh_becomes_optional() {
    use crate::config::{COMPONENTS, LABELS, NAMES, NET_ACCESS, PATHS, REQUIRED};
    #[cfg(feature = "no-ssh")]
    let (label, file, remote, keys) = ("remote", "remote.conf", &b"/accounts/remote.conf"[..], &b"/accounts/authorized_keys"[..]);
    #[cfg(not(feature = "no-ssh"))]
    let (label, file, remote, keys) = ("sshd", "sshd.conf", &b"/etc/sshd.conf"[..], &b"/ssh/authorized_keys"[..]);
    assert_eq!(LABELS, ["network", label, "authorized-keys", "hostname", "net-access"]);
    assert_eq!(NAMES, ["network.conf", file, "authorized_keys", "hostname", "net-access.conf"]);
    assert_eq!(PATHS[..4], [&b"/etc/network.conf"[..], remote, keys, b"/etc/hostname"]);
    assert_eq!(PATHS[NET_ACCESS], b"/etc/net-access.conf");
    assert_eq!((REQUIRED, NET_ACCESS), (2, 4));
    assert_eq!(COMPONENTS.iter().map(|c| c.optional).collect::<Vec<_>>(), [false, true, true, false, true]);
}

#[test]
fn no_ssh_snapshot_construction_preserves_the_legacy_four_entry_wire_form() {
    use crate::config::Snapshot;
    let snapshot = Snapshot::required([b"address x\n".to_vec(), b"absd\n".to_vec()]);
    assert_eq!(snapshot.0[1], b"");
    assert_eq!(snapshot.0[2], b"");
    assert_eq!(snapshot.0[3], b"absd\n");
    let expected = four_entry_bytes([b"address x\n", b"", b"", b"absd\n"]);
    let mut encoded = Vec::new();
    snapshot.encode(&mut encoded);
    assert_eq!(encoded, expected);
    assert_eq!(Snapshot::decode(&mut Reader(&encoded)).unwrap(), snapshot);
}

#[test]
fn snapshot_wire_is_the_four_entry_form_until_an_optional_component_is_present() {
    use crate::config::Snapshot;
    let files: [&[u8]; 4] = [b"address x\n", b"port 22\n", b"public keys only\n", b"absd\n"];
    let old = four_entry_bytes(files);
    // Old writer, new reader: the component is absent (empty).
    let decoded = Snapshot::decode(&mut Reader(&old)).unwrap();
    assert_eq!(decoded, Snapshot::ssh(files.map(<[u8]>::to_vec)));
    assert!(decoded.0[crate::config::NET_ACCESS].is_empty());
    // New writer with it absent, old reader: byte-for-byte what the old writer sends.
    let mut again = Vec::new();
    decoded.encode(&mut again);
    assert_eq!(again, old);
    assert_eq!(four_entry_decode(&again).unwrap(), files.map(<[u8]>::to_vec));
    // New writer with it present: one more entry, which an old reader refuses whole.
    let mut present = decoded.clone();
    present.0[crate::config::NET_ACCESS] = NET_DENY.to_vec();
    let mut bytes = Vec::new();
    present.encode(&mut bytes);
    let mut expected = old.clone();
    expected.extend_from_slice(&(NET_DENY.len() as u16).to_le_bytes());
    expected.extend_from_slice(NET_DENY);
    assert_eq!(bytes, expected);
    assert_eq!(four_entry_decode(&bytes), None, "an old reader must not take a five-entry snapshot as four");
    assert_eq!(Snapshot::decode(&mut Reader(&bytes)).unwrap(), present);
    // One encoding per snapshot: an empty fifth entry, a short one and an oversized one are refused.
    let mut empty_tail = old.clone();
    empty_tail.extend_from_slice(&0u16.to_le_bytes());
    assert_eq!(Snapshot::decode(&mut Reader(&empty_tail)), Err(Error::Invalid));
    for cut in 1..=2 + NET_DENY.len() - 1 {
        assert_eq!(Snapshot::decode(&mut Reader(&bytes[..old.len() + cut])), Err(Error::Invalid), "cut {cut}");
    }
    let mut oversized = old.clone();
    oversized.extend_from_slice(&((crate::config::MAX_FILE + 1) as u16).to_le_bytes());
    oversized.extend_from_slice(&vec![b'x'; crate::config::MAX_FILE + 1]);
    assert_eq!(Snapshot::decode(&mut Reader(&oversized)), Err(Error::Invalid));
    // Anything after the last known component is left for the caller, which refuses it.
    let mut six = bytes.clone();
    six.extend_from_slice(&[1, 0, b'x']);
    let mut r = Reader(&six);
    assert_eq!(Snapshot::decode(&mut r).unwrap(), present);
    assert_eq!(r.0, [1, 0, b'x']);
}

#[test]
fn store_refuses_a_snapshot_with_an_unknown_sixth_entry_before_any_effect() {
    let disk = image();
    let mut fs = Fs::mount(disk.clone(), true).unwrap();
    let mut store = crate::config::Store::default();
    configuration_init(&mut store, &mut fs);
    let state = store.state.unwrap();
    let before = disk.0.borrow().clone();
    let mut out = vec![crate::config::APPLY];
    out.extend_from_slice(&state.revision.to_le_bytes());
    out.push(1);
    out.extend_from_slice(&7u64.to_le_bytes());
    configuration_with_net(b"six", NET_DENY).encode(&mut out);
    out.extend_from_slice(&[1, 0, b'x']);
    assert_eq!(store.request(&mut fs, &mut Reader(&out), 100, &[]), Err(Error::Invalid));
    assert_eq!(store.state, Some(state));
    assert_eq!(*disk.0.borrow(), before);
}

#[test]
fn a_generation_staged_without_net_access_reads_absent_and_leaves_the_image_file_in_force() {
    use crate::config::{NET_ACCESS, path};
    for legacy in [true, false] {
        let disk = image();
        let mut h = Harness::new(&disk);
        // An installation older than the component, with or without its own policy file.
        if legacy {
            put(&mut h.server.fs, b"/etc/net-access.conf", NET_DENY);
        }
        assert_eq!(h.bind(1, &[], &[Mount::new(b"/etc", false)]), 0);
        // The four-entry INIT an older sshd sends.
        configuration_init(&mut h.server.config, &mut h.server.fs);
        let good = h.server.config.selected().unwrap();
        assert_eq!(h.server.fs.stat(&path(good, NET_ACCESS)), Err(Error::NotFound), "no file is invented");
        assert!(h.server.config.snapshot(&mut h.server.fs, good).unwrap().0[NET_ACCESS].is_empty());
        // The path is what it was before the component existed.
        let names = h.names(1, b"/etc").unwrap();
        if legacy {
            assert_eq!(h.read_all(1, b"/etc/net-access.conf").unwrap(), NET_DENY, "the installation keeps its policy");
        } else {
            assert_eq!(h.open(1, 1, b"/etc/net-access.conf"), status::NOT_FOUND);
        }
        assert_eq!(names.iter().filter(|n| n.as_slice() == b"net-access.conf").count(), usize::from(legacy), "{names:?}");
        assert_eq!(names.iter().any(|n| n == b"sshd.conf"), !cfg!(feature = "no-ssh"));
        assert!(!names.iter().any(|n| n == b"remote.conf" || n == b"authorized_keys"));
        for required in [&b"network.conf"[..], b"hostname"] {
            assert!(names.contains(&required.to_vec()), "{names:?}");
        }
        // A session cannot create or change it through the alias.
        assert_eq!(h.open(1, 2 | 8, b"/etc/net-access.conf"), status::READ_ONLY);
        assert_eq!(h.server.fs.stat(&path(good, NET_ACCESS)), Err(Error::NotFound));
        // The reply an old sshd reads back is still the four-entry form.
        let (code, payload) = h.call(CONTROL, Frame::request(op::CONFIG).u8(crate::config::GET).finish());
        assert_eq!(code, 0);
        assert!(four_entry_decode(&payload[1 + crate::config::STATE_BYTES + 8..]).is_some());
        // Once a policy is applied it is the generation's, and the image's file is no longer read.
        configuration_apply_snapshot(&mut h.server.config, &mut h.server.fs, &configuration_with_net(b"old", NET_DEFAULT)).unwrap();
        assert_eq!(h.read_all(1, b"/etc/net-access.conf").unwrap(), NET_DEFAULT);
        assert_eq!(h.names(1, b"/etc").unwrap().iter().filter(|n| n.as_slice() == b"net-access.conf").count(), 1);
        // And a recovery of that store accepts both generations as complete.
        drop(h);
        let mut fs = Fs::mount(disk, true).unwrap();
        let mut recovered = crate::config::Store::default();
        recovered.recover(&mut fs).unwrap();
        assert_eq!(recovered.state.unwrap().previous, good);
    }
}

#[test]
fn absent_ssh_components_have_no_files_and_survive_recovery() {
    use crate::config::{Snapshot, path};
    let disk = image();
    let mut h = Harness::new(&disk);
    configuration_selection(&mut h.server.fs);
    let snapshot = Snapshot::required([b"address 10.0.2.15\nnetmask 255.255.255.0\n".to_vec(), b"absd\n".to_vec()]);
    let mut request = vec![crate::config::INIT];
    request.extend_from_slice(&0u64.to_le_bytes());
    snapshot.encode(&mut request);
    h.server.config.request(&mut h.server.fs, &mut Reader(&request), 100, &[]).unwrap();
    let good = h.server.config.selected().unwrap();
    for index in [1, 2] {
        assert_eq!(h.server.fs.stat(&path(good, index)), Err(Error::NotFound));
    }
    assert_eq!(h.server.config.snapshot(&mut h.server.fs, good).unwrap(), snapshot);
    drop(h);
    let mut fs = Fs::mount(disk, true).unwrap();
    let mut recovered = crate::config::Store::default();
    recovered.recover(&mut fs).unwrap();
    assert_eq!(recovered.snapshot(&mut fs, good).unwrap(), snapshot);
}

#[test]
fn net_access_is_staged_selected_and_dropped_with_its_generation() {
    use crate::config::{NET_ACCESS, path};
    let disk = image();
    let mut h = Harness::new(&disk);
    configuration_init(&mut h.server.config, &mut h.server.fs);
    assert_eq!(h.bind(1, &[], &[Mount::new(b"/etc", false)]), 0);
    let first = h.server.config.selected().unwrap();
    configuration_apply_snapshot(&mut h.server.config, &mut h.server.fs, &configuration_with_net(b"old", NET_DEFAULT)).unwrap();
    let granted = h.server.config.selected().unwrap();
    assert_ne!(granted, first);
    assert_eq!(crate::config::read(&mut h.server.fs, &path(granted, NET_ACCESS), 4096).unwrap(), NET_DEFAULT);
    assert_eq!(h.read_all(1, b"/etc/net-access.conf").unwrap(), NET_DEFAULT);
    assert!(h.names(1, b"/etc").unwrap().contains(&b"net-access.conf".to_vec()));
    assert_eq!(h.open(1, 2, b"/etc/net-access.conf"), status::READ_ONLY);
    // The other four are what they were: the component rides beside them.
    let snapshot = h.server.config.snapshot(&mut h.server.fs, granted).unwrap();
    assert_eq!(snapshot.0[..4], configuration_snapshot(b"old").0[..4]);
    // Revocation is one more generation, selected last.
    configuration_apply_snapshot(&mut h.server.config, &mut h.server.fs, &configuration_with_net(b"old", NET_DENY)).unwrap();
    let revoked = h.server.config.selected().unwrap();
    assert_eq!(h.read_all(1, b"/etc/net-access.conf").unwrap(), NET_DENY);
    let state = h.server.config.state.unwrap();
    assert_eq!((state.good, state.previous, state.pending), (revoked, granted, 0));
    // A four-entry writer (an older sshd) cannot drop a stored policy: refused, nothing written.
    let before = disk.0.borrow().clone();
    let mut out = vec![crate::config::APPLY];
    out.extend_from_slice(&state.revision.to_le_bytes());
    out.push(1);
    out.extend_from_slice(&7u64.to_le_bytes());
    out.extend_from_slice(&four_entry_bytes([b"old", b"port 22\n", b"public keys only\n", b"renamed\n"]));
    assert_eq!(h.server.config.request(&mut h.server.fs, &mut Reader(&out), 100, &[]), Err(Error::Denied));
    assert_eq!(h.server.config.state, Some(state));
    assert_eq!(*disk.0.borrow(), before, "refused before any write");
    assert_eq!(h.read_all(1, b"/etc/net-access.conf").unwrap(), NET_DENY);
    assert_eq!(h.read_all(1, b"/etc/hostname").unwrap(), b"absd\n");
}

#[test]
fn net_access_cannot_change_in_a_timed_trial() {
    let disk = image();
    let mut h = Harness::new(&disk);
    configuration_init(&mut h.server.config, &mut h.server.fs);
    configuration_apply_snapshot(&mut h.server.config, &mut h.server.fs, &configuration_with_net(b"old", NET_DENY)).unwrap();
    let state = h.server.config.state.unwrap();
    let before = disk.0.borrow().clone();
    for net in [NET_DEFAULT, b""] {
        let mut request = Frame::request(op::CONFIG).u8(crate::config::TRY).u64(state.revision).u16(5).0;
        configuration_with_net(b"new transport", net).encode(&mut request);
        assert_eq!(h.status(CONTROL, Frame(request).finish()), status::DENIED);
        assert_eq!(h.server.config.state, Some(state));
        assert_eq!(*disk.0.borrow(), before, "refusal must precede persistence");
    }
    // The same trial with the policy unchanged is admitted.
    let mut request = Frame::request(op::CONFIG).u8(crate::config::TRY).u64(state.revision).u16(5).0;
    configuration_with_net(b"new transport", NET_DENY).encode(&mut request);
    assert_eq!(h.status(CONTROL, Frame(request).finish()), 0);
}

#[test]
fn an_open_net_access_file_holds_its_generation_like_the_other_four() {
    use crate::config;
    let disk = image();
    let mut h = Harness::new(&disk);
    configuration_init(&mut h.server.config, &mut h.server.fs);
    configuration_apply_snapshot(&mut h.server.config, &mut h.server.fs, &configuration_with_net(b"old", NET_DEFAULT)).unwrap();
    assert_eq!(h.bind(1, &[], &[Mount::new(b"/etc", false)]), 0);
    let held = h.server.config.selected().unwrap();
    let handle = h.open(1, 1, b"/etc/net-access.conf");
    assert!(handle > 0);
    // Two more generations retire `held`; the third change must collect it and cannot.
    for label in [&b"a"[..], b"b"] {
        let state = h.server.config.state.unwrap();
        let mut body = vec![config::APPLY];
        body.extend_from_slice(&state.revision.to_le_bytes());
        body.push(1);
        body.extend_from_slice(&7u64.to_le_bytes());
        configuration_with_net(label, NET_DENY).encode(&mut body);
        assert_eq!(h.status(CONTROL, Frame::request(op::CONFIG).bytes(&body).finish()), 0);
    }
    let state = h.server.config.state.unwrap();
    assert!(![state.good, state.previous].contains(&held));
    let mut body = vec![config::APPLY];
    body.extend_from_slice(&state.revision.to_le_bytes());
    body.push(1);
    body.extend_from_slice(&7u64.to_le_bytes());
    configuration_with_net(b"c", NET_DENY).encode(&mut body);
    let request = Frame::request(op::CONFIG).bytes(&body).finish();
    assert_eq!(h.status(CONTROL, request.clone()), status::AGAIN);
    assert_eq!(h.server.config.state, Some(state), "a held generation blocks allocation, as for the other four");
    assert_eq!(h.status(1, Frame::request(op::CLOSE).u64(handle as u64).finish()), 0);
    assert_eq!(h.status(CONTROL, request), 0);
    assert_eq!(h.server.fs.stat(&config::directory(held)), Err(Error::NotFound));
}

#[test]
fn a_revocation_interrupted_at_any_write_selects_the_whole_old_or_the_whole_new_snapshot() {
    let base = image();
    let mut fs = Fs::mount(base.clone(), true).unwrap();
    let mut initial = crate::config::Store::default();
    configuration_init(&mut initial, &mut fs);
    let granted = configuration_with_net(b"old", NET_DEFAULT);
    configuration_apply_snapshot(&mut initial, &mut fs, &granted).unwrap();
    fs.sync().unwrap();
    drop(fs);
    let mut revoked = configuration_with_net(b"old", NET_DENY);
    revoked.0[3] = b"renamed\n".to_vec();
    let probe = configuration_fault_copy(&base);
    let mut fs = Fs::mount(probe.clone(), true).unwrap();
    let mut store = crate::config::Store::default();
    store.recover(&mut fs).unwrap();
    probe.count.set(0);
    configuration_apply_fault(&mut store, &mut fs, &revoked).unwrap();
    let boundaries = probe.count.get();
    drop(fs);
    let (mut old, mut new) = (0, 0);
    for failure in 0..boundaries {
        let disk = configuration_fault_copy(&base);
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        let mut store = crate::config::Store::default();
        store.recover(&mut fs).unwrap();
        disk.count.set(0);
        disk.at.set(Some(failure));
        assert!(configuration_apply_fault(&mut store, &mut fs, &revoked).is_err());
        disk.at.set(None);
        drop(fs);
        let mut reboot = Fs::mount(disk, true).unwrap();
        let mut recovered = crate::config::Store::default();
        recovered.recover(&mut reboot).unwrap();
        let selected = recovered.snapshot(&mut reboot, recovered.selected().unwrap()).unwrap();
        // Never the new hostname with the old grant, nor the reverse.
        if selected == granted { old += 1 } else if selected == revoked { new += 1 } else { panic!("mixed snapshot at failure {failure}: {selected:?}") }
    }
    assert!(old > 0 && boundaries > 0);
    std::println!("NET-ACCESS APPLY STORAGE BOUNDARIES tested={boundaries} old={old} new={new}");
}
fn configuration_apply_fault(store: &mut crate::config::Store, fs: &mut Fs<ConfigurationFaultDisk>, snapshot: &crate::config::Snapshot) -> Result<Vec<u8>, Error> {
    let state = store.state.unwrap();
    let mut out = vec![crate::config::APPLY];
    out.extend_from_slice(&state.revision.to_le_bytes());
    out.push(1);
    out.extend_from_slice(&7u64.to_le_bytes());
    snapshot.encode(&mut out);
    store.request(fs, &mut Reader(&out), 100, &[])
}

#[test]
fn an_interrupted_first_net_access_apply_leaves_the_legacy_file_or_the_whole_new_policy() {
    // An installation older than the component, on its own policy file. The
    // first Apply of net-access is cut at every write and flush. After the
    // reboot the path a session and sshd read is the legacy file while the
    // old generation is selected, and the applied policy once the new one
    // is: never the default, never nothing, never a mixture.
    let legacy: &[u8] = b"absd-net-access/1\nresolver 10.0.2.3\nallow example.org 443 for remote\n";
    let base = image();
    let mut fs = Fs::mount(base.clone(), true).unwrap();
    put(&mut fs, b"/etc/net-access.conf", legacy);
    let mut initial = crate::config::Store::default();
    configuration_init(&mut initial, &mut fs);
    let old = initial.selected().unwrap();
    fs.sync().unwrap();
    drop(fs);
    let mut applied = configuration_with_net(b"old", NET_DENY);
    applied.0[3] = b"renamed\n".to_vec();
    let probe = configuration_fault_copy(&base);
    let mut fs = Fs::mount(probe.clone(), true).unwrap();
    let mut store = crate::config::Store::default();
    store.recover(&mut fs).unwrap();
    probe.count.set(0);
    configuration_apply_fault(&mut store, &mut fs, &applied).unwrap();
    let boundaries = probe.count.get();
    drop(fs);
    let (mut kept, mut replaced) = (0, 0);
    for failure in 0..=boundaries {
        let disk = configuration_fault_copy(&base);
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        let mut store = crate::config::Store::default();
        store.recover(&mut fs).unwrap();
        disk.count.set(0);
        // `boundaries` itself is the uninterrupted control.
        disk.at.set((failure < boundaries).then_some(failure));
        let outcome = configuration_apply_fault(&mut store, &mut fs, &applied);
        assert_eq!(outcome.is_err(), failure < boundaries);
        disk.at.set(None);
        drop(fs);
        // The machine after the power loss: a new file server over the same sectors.
        let mut h = Harness::new(&disk.disk);
        h.server.recover_config().unwrap();
        assert_eq!(h.bind(1, &[], &[Mount::new(b"/etc", false)]), 0);
        let selected = h.server.config.selected().unwrap();
        let policy = h.read_all(1, b"/etc/net-access.conf").unwrap();
        let hostname = h.read_all(1, b"/etc/hostname").unwrap();
        if selected == old {
            kept += 1;
            assert_eq!(policy, legacy, "failure {failure}: the legacy policy is in force until the Apply commits");
            assert_eq!(hostname, b"absd\n", "failure {failure}");
        } else {
            replaced += 1;
            assert_eq!(policy, NET_DENY, "failure {failure}");
            assert_eq!(hostname, b"renamed\n", "failure {failure}");
        }
        assert_eq!(h.names(1, b"/etc").unwrap().iter().filter(|n| n.as_slice() == b"net-access.conf").count(), 1);
    }
    assert!(kept > 0 && replaced > 0, "kept={kept} replaced={replaced}");
    std::println!("LEGACY NET-ACCESS APPLY BOUNDARIES tested={boundaries} legacy={kept} applied={replaced}");
}

/// The file server's read cache (`Fs::set_read_cache`, enabled by the
/// serving binary): READ_AT answers are the same bytes with it, a re-read
/// is served from it, and a write by another session is seen at once.
#[test]
fn read_at_through_the_read_cache_is_coherent_across_sessions() {
    let mut cached = Harness::new(&image());
    let mut plain = Harness::new(&image());
    cached.server.fs.set_read_cache(8);
    let first: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
    let second: Vec<u8> = (0..20_000u32).map(|i| (i % 241) as u8).collect();
    for h in [&mut cached, &mut plain] {
        assert_eq!(h.bind(1, &[], &session_mounts(b"s1")), 0);
        assert_eq!(h.bind(2, &[], &session_mounts(b"s2")), 0);
        assert_eq!(h.write_file(1, b"/home/operator/big", &first), 0);
        assert_eq!(h.read_all(2, b"/home/operator/big").unwrap(), first);
        assert_eq!(h.read_all(2, b"/home/operator/big").unwrap(), first);
    }
    let stats = cached.server.fs.read_cache_stats();
    assert!(stats.hits >= 5 && stats.blocks <= 8, "{stats:?}");
    assert_eq!(plain.server.fs.read_cache_stats(), absd_fs::ReadCacheStats::default());
    for h in [&mut cached, &mut plain] {
        let handle = h.open(1, 2, b"/home/operator/big");
        let write = Frame::request(op::WRITE_AT).u64(handle as u64).u64(3_000).bytes(&second[..9_000]).finish();
        assert_eq!(h.status(1, write), 9_000);
        let mut want = first.clone();
        want[3_000..12_000].copy_from_slice(&second[..9_000]);
        assert_eq!(h.read_all(2, b"/home/operator/big").unwrap(), want);
        assert_eq!(h.path_op(1, op::UNLINK, b"/home/operator/big"), 0);
        assert_eq!(h.write_file(1, b"/home/operator/other", &second), 0);
        assert_eq!(h.read_all(2, b"/home/operator/other").unwrap(), second);
    }
}

#[cfg(feature = "no-ssh")]
const LOGIN_DIR: &[u8] = crate::accounts::DIR;
#[cfg(not(feature = "no-ssh"))]
const LOGIN_DIR: &[u8] = b"/ssh";

fn login_disk() -> Disk {
    let disk = image();
    #[cfg(feature = "no-ssh")]
    {
        let mut fs = Fs::mount(disk.clone(), true).unwrap();
        fs.mkdir(LOGIN_DIR).unwrap();
        fs.sync().unwrap();
    }
    disk
}

fn login_harness(disk: &Disk) -> Harness {
    let fs = Fs::mount(disk.clone(), true).unwrap();
    Harness {
        server: Server::new(fs, 6, vec![Mount::new(LOGIN_DIR, false), Mount::new(b"/bin", false)]),
        pipes: quiet,
        now: 1,
    }
}

#[test]
fn passwd_replaces_the_open_password_object() {
    use crate::write_guard::{LOCAL_PATH, local_record};
    let mut h = login_harness(&login_disk());
    let old = local_record(&[21; 48]);
    let new = local_record(&[42; 48]);
    put(&mut h.server.fs, LOCAL_PATH, &old);
    let held = h.open(CONTROL, 1, LOCAL_PATH);
    assert!(held >= 0);

    let request = Frame::request(op::PASSWD).bytes(&old).bytes(&new).finish();
    assert_eq!(h.status(CONTROL, request), 0);
    assert_eq!(h.read_all(CONTROL, LOCAL_PATH).unwrap(), new);

    let read = Frame::request(op::READ_AT)
        .u64(held as u64)
        .u64(0)
        .u32(old.len() as u32)
        .finish();
    let (count, held_bytes) = h.call(CONTROL, read);
    assert_eq!(count, old.len() as i64);
    assert_eq!(held_bytes, old, "the open reader must retain the old object");
}

#[test]
fn passwd_readonly_refusal_attests_no_replacement() {
    use crate::write_guard::{LOCAL_PATH, local_record};
    let mut h = login_harness(&login_disk());
    let old = local_record(&[21; 48]);
    let new = local_record(&[42; 48]);
    put(&mut h.server.fs, LOCAL_PATH, &old);
    h.server.fs.set_readonly_path(LOCAL_PATH, true).unwrap();
    let request = Frame::request(op::PASSWD).bytes(&old).bytes(&new).finish();
    assert_eq!(
        h.call(CONTROL, request),
        (status::DENIED, proto::PASSWD_REFUSED.to_vec())
    );
    assert_eq!(h.read_all(CONTROL, LOCAL_PATH).unwrap(), old);
}

#[test]
fn passwd_private_compare_and_replace_survives_every_write_and_flush() {
    use crate::write_guard::{LOCAL_PATH, LOCAL_PENDING, enrollment_pending, local_record};
    let base = login_disk();
    let mut fs = Fs::mount(base.clone(), true).unwrap();
    let old = local_record(&[21; 48]);
    let new = local_record(&[42; 48]);
    put(&mut fs, LOCAL_PATH, &old);
    fs.sync().unwrap();
    drop(fs);
    let request = |from: &[u8], to: &[u8]| Frame::request(op::PASSWD).bytes(from).bytes(to).finish();
    let frame = request(&old, &new);
    let mut h = login_harness(&base);
    assert_eq!(h.bind(1, &[], &session_mounts(b"one")), 0);
    assert_eq!(h.status(1, frame.clone()), status::DENIED);
    assert_eq!(
        h.call(CONTROL, request(&new, &old)),
        (status::DENIED, proto::PASSWD_REFUSED.to_vec())
    );
    assert!(h.status(CONTROL, request(&old, LOCAL_PENDING)) < 0);
    assert_eq!(h.read_all(CONTROL, LOCAL_PATH).unwrap(), old);
    drop(h);

    let run = |cut: Option<usize>| {
        let disk = configuration_fault_copy(&base);
        let fs = Fs::mount(disk.clone(), true).unwrap();
        let mut server = Server::new(fs, 6, vec![Mount::new(LOGIN_DIR, false)]);
        disk.count.set(0);
        disk.at.set(cut);
        let reply = server.serve(CONTROL, 1, body(&frame), &quiet, 1).unwrap();
        let mut reply = Reader(body(&reply));
        let status = reply.i64().unwrap();
        assert_eq!(status == 0, cut.is_none(), "cut {cut:?}");
        assert!(reply.rest().is_empty(), "unexpected payload at cut {cut:?}");
        drop(server);
        let count = disk.count.get();
        disk.at.set(None);
        let mut reboot = login_harness(&disk.disk);
        let saved = reboot.read_all(CONTROL, LOCAL_PATH).unwrap();
        assert!(saved == old || saved == new, "cut {cut:?}");
        assert!(!enrollment_pending(&mut reboot.server.fs));
        if cut.is_none() {
            assert_eq!(saved, new);
            assert!(reboot.status(CONTROL, request(&old, &old)) < 0);
        }
        count
    };
    let count = run(None);
    assert!(count > 0);
    for cut in 0..count {
        run(Some(cut));
    }
    std::println!("passwd interrupted at {count} write/flush boundaries");
}
#[path = "settlement_tests.rs"]
mod settlement_tests;

#[test]
fn personal_history_survives_unlink_and_remount() {
    let disk = image();
    crate::personal_history::test_persistence(&mut Fs::mount(disk.clone(), true).unwrap());
    crate::personal_history::test_reboot(&mut Fs::mount(disk, true).unwrap());
}

#[test]
fn personal_history_at_dispatch() {
    use crate::personal_history::{provision, versions};
    let disk = image();
    let mut h = Harness::new(&disk);
    h.server.fs.mkdir(b"/var").unwrap();
    h.server.fs.mkdir(b"/home/operator").unwrap();
    provision(&mut h.server.fs).unwrap();
    assert_eq!(h.bind(1, &[], &session_mounts(b"s1")), 0);
    let path = b"/home/operator/Documents/note";
    assert_eq!(h.write_file(1, path, b"one"), 0);
    assert_eq!(h.write_file(1, path, b"two"), 0);
    assert_eq!(versions(&mut h.server.fs), [b"one"]);
    let ro = h.open(1, 1, path) as u64;
    let write = |id| Frame::request(op::WRITE_AT).u64(id).u64(0).bytes(b"a").finish();
    assert!(h.status(1,write(ro))<0);
    assert_eq!(versions(&mut h.server.fs), [b"one"]);
    let rw = h.open(1, 3, path) as u64;
    assert_eq!(h.status(1,write(rw)),1);
    assert_eq!(h.status(1,write(rw)),1);
    assert_eq!(versions(&mut h.server.fs), [b"one", b"two"]);
    assert_eq!(h.path_op(1, op::UNLINK, path), 0);
    assert_eq!(versions(&mut h.server.fs), [b"one", b"two", b"awo"]);
    assert!(h.read_all(1,b"/var/personal-history/versions").is_err());
}

#[test]
fn personal_history_selective_restore_requires_current_preview_and_scope() {
    let disk = image();
    let mut h = Harness::new(&disk);
    h.server.fs.mkdir(b"/var").unwrap();
    h.server.fs.mkdir(b"/home/operator").unwrap();
    crate::personal_history::provision(&mut h.server.fs).unwrap();
    assert_eq!(h.bind(1, &[], &session_mounts(b"s1")), 0);
    assert_eq!(h.bind(2, &[], &[Mount::new(b"/home/operator",false)]),0);
    let a = b"/home/operator/Documents/a";
    let b = b"/home/operator/Documents/b";
    let request = |args: &[&[u8]]| Frame::request(op::VERSIONS).bytes(&args.join(&0)).finish();
    let preview = || request(&[b"preview", b"1", a]);
    for path in [a,b] { assert_eq!(h.write_file(1, path, b"first"),0); }
    assert_eq!(h.status(1,request(&[b"save",b"friday",a,b])),0);
    assert_eq!(h.status(2,preview()),status::DENIED);
    assert_eq!(h.write_file(1,a,b"second"),0);
    assert_eq!(h.path_op(1,op::UNLINK,b),0);
    let restore = |report: Vec<u8>| {
        let text = alloc::string::String::from_utf8(report).unwrap();
        request(&[b"restore",b"1",a,text.lines().last().unwrap().as_bytes()])
    };
    let stale = restore(h.call(1,preview()).1);
    assert_eq!(h.write_file(1,a,b"third"),0);
    assert_eq!(h.status(1,stale),status::AGAIN);
    assert_eq!(h.read_all(1,a).unwrap(),b"third");
    let confirmed = restore(h.call(1,preview()).1);
    assert_eq!(h.status(1,confirmed),0);
    assert_eq!(h.read_all(1,a).unwrap(),b"first");
    assert!(h.read_all(1,b).is_err());
    assert!(crate::personal_history::versions(&mut h.server.fs).contains(&b"third".to_vec()));
    let purge = |report: Vec<u8>| {
        let text = alloc::string::String::from_utf8(report).unwrap();
        request(&[b"purge",a,text.lines().last().unwrap().as_bytes()])
    };
    let stale = purge(h.call(1,request(&[b"purge",a])).1);
    assert_eq!(h.write_file(1,a,b"later"),0);
    assert_eq!(h.status(1,stale),status::AGAIN);
    let confirmed = purge(h.call(1,request(&[b"purge",a])).1);
    assert_eq!(h.status(1,confirmed),0);
    assert_eq!(h.status(1,preview()),status::NOT_FOUND);
    assert_eq!(h.call(1,request(&[b"show",b"1",b])),(0,b"first".to_vec()));
}

#[test]
fn personal_history_readonly_unlink_preserves_contents() {
    let disk = image();
    let mut h = Harness::new(&disk);
    h.server.fs.mkdir(b"/var").unwrap();
    h.server.fs.mkdir(b"/home/operator").unwrap();
    crate::personal_history::provision(&mut h.server.fs).unwrap();
    assert_eq!(h.bind(1, &[], &session_mounts(b"s1")), 0);
    let path = b"/home/operator/Documents/locked";
    assert_eq!(h.write_file(1, path, b"protected"), 0);
    h.server.fs.set_readonly_path(path, true).unwrap();
    assert_eq!(h.path_op(1, op::UNLINK, path), 0);
    assert_eq!(crate::personal_history::versions(&mut h.server.fs), [b"protected"]);
}

#[test]
fn personal_history_large_payload() {
    crate::personal_history::test_large(&mut Fs::mount(image(), true).unwrap());
}

#[test]
fn control_mount_report_does_not_expand_grant_requests() {
    let mut mounts: Vec<_> = (0..8)
        .map(|i| Mount::new(format!("/base/{i}").as_bytes(), false))
        .collect();
    for path in ["notebook-a", "notebook-b", "absd_publish"] {
        mounts.push(Mount::new(format!("/home/operator/Services/bin/{path}").as_bytes(), false));
    }
    for count in [11, 12, 13] {
        let frame = Frame::reply(0).mounts(&mounts).finish();
        let mut reader = Reader(body(&frame));
        assert_eq!(reader.i64(), Some(0));
        assert!(Reader(reader.0).mounts().is_none());
        assert_eq!(reader.mount_reply(), (count <= 12).then(|| mounts.clone()));
        mounts.push(Mount::new(b"/enrollment", true));
    }
}

/// One populated sector identifies the live object, the other its saved copy.
/// Disturb only the latter, outside Fs, as after a successful earlier read.
fn damaged_saved_sector(size: usize, capacity: usize) {
    let disk = image();
    let mut h = Harness::new(&disk);
    h.server.fs.set_read_cache(capacity);
    h.server.fs.mkdir(b"/var").unwrap();
    h.server.fs.mkdir(b"/home/operator").unwrap();
    crate::personal_history::provision(&mut h.server.fs).unwrap();
    assert_eq!(h.bind(1, &[], &session_mounts(b"s1")), 0);
    let path = b"/home/operator/Documents/retry";
    let mut bytes = vec![0; size];
    let marker = b"only intact copy of this note";
    bytes[..marker.len()].copy_from_slice(marker);
    let locate = || {
        disk.0
            .borrow()
            .iter()
            .filter_map(|(&sector, data)| {
                data.windows(marker.len())
                    .position(|w| w == marker)
                    .map(|i| (sector, i))
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(h.write_file(1, path, &bytes), 0);
    let live = locate();
    assert_eq!(live.len(), 1);
    // First attempt stops after saving the preimage, before changing the file.
    crate::personal_history::capture(&mut h.server.fs, path).unwrap();
    assert_eq!(
        crate::personal_history::versions(&mut h.server.fs),
        [bytes.clone()]
    );
    let saved: Vec<_> = locate().into_iter().filter(|s| !live.contains(s)).collect();
    assert_eq!(saved.len(), 1);
    let (sector, index) = saved[0];
    disk.0.borrow_mut().get_mut(&sector).unwrap()[index] ^= 1;
    assert_eq!(h.open(1, 2 | 32, path), -74);
    let hits = h.server.fs.read_cache_stats().hits;
    assert_eq!(h.read_all(1, path).unwrap(), bytes);
    if capacity > 0 {
        // Discarding stale evidence should not flush an unrelated live file.
        assert!(h.server.fs.read_cache_stats().hits > hits);
    }
    assert_eq!(h.server.fs.read_cache_stats().capacity, capacity);
    if size > 32 * 1024 {
        let repair = Frame::request(op::VERSIONS)
            .bytes(b"repair\x001\x00/home/operator/Documents/retry")
            .finish();
        assert_eq!(h.status(1, repair), 0);
        assert_eq!(h.write_file(1, path, b"edited"), 0);
        assert_eq!(crate::personal_history::versions(&mut h.server.fs), [bytes]);
    }
}

#[test]
fn personal_history_cached_blob_cannot_authorize_truncation() {
    damaged_saved_sector(36 * 1024, 0);
    damaged_saved_sector(36 * 1024, 128);
}

#[test]
fn personal_history_cached_index_cannot_authorize_truncation() {
    damaged_saved_sector(8 * 1024, 0);
    damaged_saved_sector(8 * 1024, 128);
}
