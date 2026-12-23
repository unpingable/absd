//! Actual endpoint/supervisor and cohort host controls. The I/O facade
//! substitutes bounded pipe syscalls; child liveness uses real short-lived
//! local cat processes, always killed/reaped by their owning wrapper.
#![allow(dead_code, unused_imports)]
extern crate self as absd_runtime;
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    process::{Command, Stdio},
    sync::Mutex,
};
#[path = "../runtime/src/keyboard_wire.rs"]
mod key_wire;
#[path = "../src/sh_foreground.rs"]
mod sh_foreground;
#[path = "../src/sh_keyboard.rs"]
mod sh_keyboard;
use key_wire::{Direction, Frame, InputKind, Kind, Provenance, Refusal};
use sh_foreground::{Endpoint, Pipeline};
use sh_keyboard::{Counter, Route};

#[derive(Clone, Copy)]
struct Handle {
    pipe: u64,
    read: bool,
}
struct Pipe {
    bytes: VecDeque<u8>,
    capacity: usize,
    readers: u64,
    writers: u64,
}
#[derive(Default)]
struct World {
    next: u64,
    handles: BTreeMap<u64, Handle>,
    pipes: BTreeMap<u64, Pipe>,
    child_ends: Option<(u64, u64)>,
    writes: Vec<(u64, usize, u64)>,
    partial: bool,
    now: u64,
    display: bool,
    drawn: bool,
    raw: bool,
    redrawn: bool,
}
static WORLD: Mutex<World> = Mutex::new(World {
    next: 100,
    handles: BTreeMap::new(),
    pipes: BTreeMap::new(),
    child_ends: None,
    writes: Vec::new(),
    partial: false,
    now: 0,
    display: false,
    drawn: false,
    raw: false,
    redrawn: false,
});
impl World {
    fn pipe(&mut self, capacity: usize) -> (u64, u64) {
        self.next += 1;
        let read = self.next;
        self.next += 1;
        let write = self.next;
        self.pipes.insert(
            read,
            Pipe {
                bytes: VecDeque::new(),
                capacity,
                readers: 1,
                writers: 1,
            },
        );
        self.handles.insert(
            read,
            Handle {
                pipe: read,
                read: true,
            },
        );
        self.handles.insert(
            write,
            Handle {
                pipe: read,
                read: false,
            },
        );
        (read, write)
    }
    fn info(&self, handle: u64) -> Result<[u64; 4], i64> {
        let h = self.handles.get(&handle).ok_or(-9)?;
        let p = &self.pipes[&h.pipe];
        Ok([
            p.bytes.len() as u64,
            p.capacity.saturating_sub(p.bytes.len()) as u64,
            p.readers,
            p.writers,
        ])
    }
}
pub mod process {
    pub fn account_mode() -> Result<bool, i64> {
        Ok(false)
    }
}
pub mod child_endpoints {
    // This fixture exercises legacy pipes, so it never creates accounted endpoints.
    pub enum Ticket<const N: usize> {}

    impl<const N: usize> Ticket<N> {
        pub fn finish(self) -> Result<Parents<N>, i64> {
            match self {}
        }
    }

    pub enum Parents<const N: usize> {}

    impl<const N: usize> Parents<N> {
        pub fn into_pairs(self) -> ([(u64, u64); N], usize) {
            match self {}
        }
    }
}
pub mod foreground {
    pub fn arm_next_child() -> Result<super::child_endpoints::Ticket<1>, i64> {
        unreachable!("accounted endpoints are outside this fixture")
    }

    pub fn give_next_child() -> Result<(u64, u64), i64> {
        let mut world = super::WORLD.lock().unwrap();
        let (er, ew) = world.pipe(1024);
        let (rr, rw) = world.pipe(1024);
        world.child_ends = Some((er, rw));
        Ok((ew, rr))
    }
}
mod graphics {
    pub struct Reservation;
    impl Reservation {
        pub fn revoke(self) -> Result<(), i64> { Ok(()) }
        pub fn revoke_with_input(self, events: u64) -> Result<(), i64> {
            self.revoke()?;
            super::close(events)
        }
        pub fn activate(&self, child: u64) -> Result<(), i64> {
            assert!(child > 0);
            let mut world = super::WORLD.lock().unwrap();
            assert!(world.raw);
            world.display = true;
            Ok(())
        }
    }
    impl Drop for Reservation {
        fn drop(&mut self) {
            super::WORLD.lock().unwrap().display = false;
        }
    }
}

fn draw() -> Result<(), i64> {
    let mut world = WORLD.lock().unwrap();
    if !world.display { return Err(-116); }
    world.drawn = true;
    Ok(())
}

pub mod fsd {
    pub fn pipe_info(handle: u64) -> Result<[u64; 4], i64> {
        super::WORLD.lock().unwrap().info(handle)
    }
}
pub fn read_within(handle: u64, out: &mut [u8], timeout: u64) -> Result<usize, i64> {
    assert_eq!(timeout, 1);
    let mut world = WORLD.lock().unwrap();
    let h = *world.handles.get(&handle).ok_or(-9)?;
    assert!(h.read);
    let p = world.pipes.get_mut(&h.pipe).unwrap();
    match p.bytes.pop_front() {
        Some(byte) => {
            out[0] = byte;
            Ok(1)
        }
        None if p.writers == 0 => Ok(0),
        None => Err(-110),
    }
}
pub fn write_within(handle: u64, bytes: &[u8], timeout: u64) -> Result<usize, i64> {
    assert_eq!(timeout, 1);
    let mut world = WORLD.lock().unwrap();
    let h = *world.handles.get(&handle).ok_or(-9)?;
    assert!(!h.read);
    let partial = world.partial;
    world.partial = false;
    let p = world.pipes.get_mut(&h.pipe).unwrap();
    if p.readers == 0 {
        return Err(-32);
    }
    if p.capacity - p.bytes.len() < bytes.len() {
        return Err(-110);
    }
    let count = if partial {
        bytes.len() - 1
    } else {
        bytes.len()
    };
    p.bytes.extend(bytes[..count].iter().copied());
    world.writes.push((handle, count, timeout));
    Ok(count)
}
pub fn close(handle: u64) -> Result<(), i64> {
    let mut world = WORLD.lock().unwrap();
    let h = world.handles.remove(&handle).ok_or(-9)?;
    let p = world.pipes.get_mut(&h.pipe).unwrap();
    if h.read {
        p.readers -= 1;
    } else {
        p.writers -= 1;
    }
    Ok(())
}
pub fn ticks() -> u64 {
    WORLD.lock().unwrap().now
}
pub fn standard_stream_handles() -> (u64, u64) {
    (1, 0)
}

struct Child(std::process::Child);
impl Child {
    fn id(&self) -> u32 { self.0.id() }

    fn live() -> Self {
        Self(
            Command::new("/bin/cat")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        )
    }
    fn try_wait(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        self.0.try_wait()
    }
    fn kill(&mut self) -> io::Result<()> {
        self.0.kill()
    }
    fn wait(&mut self) -> io::Result<std::process::ExitStatus> {
        self.0.wait()
    }
}
impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
enum Exit {
    Code(i32),
}
struct Ran {
    exit: io::Result<Exit>,
}
#[derive(Default)]
struct Control {
    prompt_cancelled: bool,
    foreground_retired: u64,
    asked: Vec<Frame>,
    refuse_prepare: Option<Refusal>,
    refuse_commit: Option<Refusal>,
    wrong_reply: Option<Kind>,
    graphical: bool,
}
impl Control {
    // Only a terminal mode change can meet keys before its reply, and no
    // case here requests one, so this facade never has a key to deliver.
    fn ask_foreground_with_keys(
        &mut self,
        request: &Frame,
        _: impl FnMut(Frame) -> io::Result<()>,
    ) -> io::Result<Frame> {
        self.ask_foreground(request)
    }

    fn ask_foreground(&mut self, request: &Frame) -> io::Result<Frame> {
        // Validate the actual supervisor-produced message using its real
        // encoder/decoder; this facade models only the owner response.
        let bytes = sh_foreground::encoded(request)?;
        let mut decoder = key_wire::Decoder::new(Direction::OwnerToProducer);
        let mut decoded = None;
        for byte in bytes {
            if let Some(frame) = decoder
                .push(byte)
                .map_err(|_| io::Error::other("invalid supervisor producer message"))?
            {
                decoded = Some(frame);
            }
        }
        assert_eq!(decoded, Some(*request));
        self.asked.push(*request);
        if request.kind == Kind::PrepareGraphics {
            self.graphical = true;
        } else if self.graphical && request.kind == Kind::Commit {
            WORLD.lock().unwrap().raw = true;
        } else if self.graphical && request.kind == Kind::Retire {
            let mut world = WORLD.lock().unwrap();
            if world.display {
                return Err(io::Error::other("producer restored while the child still had presentation"));
            }
            world.raw = false;
            world.redrawn = true;
            self.graphical = false;
        }
        let refusal = if request.kind == Kind::Prepare {
            self.refuse_prepare.take()
        } else if request.kind == Kind::Commit {
            self.refuse_commit.take()
        } else {
            None
        };
        let kind = self.wrong_reply.take().unwrap_or_else(|| {
            if refusal.is_some() {
                Kind::Refused
            } else {
                match request.kind {
                    Kind::Prepare | Kind::PrepareGraphics => Kind::Prepared,
                    Kind::Commit => Kind::Ready,
                    Kind::Retire => Kind::Restored,
                    _ => panic!("unexpected request"),
                }
            }
        });
        let payload = refusal.map(|reason| vec![reason as u8]).unwrap_or_default();
        Ok(Frame::new(
            kind,
            request.child_id,
            request.lease,
            request.request_id,
            &payload,
        )
        .unwrap())
    }
}
#[derive(Clone, Copy)]
struct Peer {
    events: u64,
    requests: u64,
}
fn reset() {
    let mut world = WORLD.lock().unwrap();
    *world = World {
        next: 100,
        ..World::default()
    };
    world.pipes.insert(
        1,
        Pipe {
            bytes: VecDeque::new(),
            capacity: 1024,
            readers: 1,
            writers: 1,
        },
    );
    world.handles.insert(
        1,
        Handle {
            pipe: 1,
            read: true,
        },
    );
}
const TERMINAL: Provenance = Provenance {
    stdin: InputKind::Terminal,
    stdout_terminal: true,
    stderr_terminal: false,
};
const STREAM: Provenance = Provenance {
    stdin: InputKind::Stream,
    stdout_terminal: true,
    stderr_terminal: false,
};
const TERMINAL_ROUTE: Route = Route {
    terminal_input: true,
    terminal_output: true,
};
const UPSTREAM: Route = Route {
    terminal_input: true,
    terminal_output: false,
};
const PAGER: Route = Route {
    terminal_input: false,
    terminal_output: true,
};
fn arm(id: u64, p: Provenance) -> (Endpoint, Peer) {
    let endpoint = Endpoint::arm(id, p).unwrap();
    let (er, rw) = WORLD.lock().unwrap().child_ends.take().unwrap();
    (
        endpoint,
        Peer {
            events: er,
            requests: rw,
        },
    )
}
fn raw_write(handle: u64, bytes: &[u8]) {
    let mut world = WORLD.lock().unwrap();
    let h = world.handles[&handle];
    world.pipes.get_mut(&h.pipe).unwrap().bytes.extend(bytes);
}
fn send(peer: Peer, id: u64, kind: Kind, lease: u64, request: u64, payload: &[u8]) {
    raw_write(
        peer.requests,
        &sh_foreground::encoded(&Frame::new(kind, id, lease, request, payload).unwrap()).unwrap(),
    );
}
fn drain(peer: Peer) -> Vec<Frame> {
    let mut world = WORLD.lock().unwrap();
    let h = world.handles[&peer.events];
    let bytes: Vec<_> = world
        .pipes
        .get_mut(&h.pipe)
        .unwrap()
        .bytes
        .drain(..)
        .collect();
    drop(world);
    let mut decoder = key_wire::Decoder::new(Direction::OwnerToChild);
    let frames = bytes
        .into_iter()
        .filter_map(|b| decoder.push(b).unwrap())
        .collect();
    assert!(!decoder.is_partial());
    frames
}
fn capacity(handle: u64, capacity: usize) {
    let mut world = WORLD.lock().unwrap();
    let h = world.handles[&handle];
    world.pipes.get_mut(&h.pipe).unwrap().capacity = capacity;
}
fn ran(n: usize) -> Vec<Ran> {
    (0..n)
        .map(|_| Ran {
            exit: Ok(Exit::Code(0)),
        })
        .collect()
}

#[test]
fn actual_endpoint_hello_and_fragmented_requests() {
    reset();
    let (mut ep, peer) = arm(8, TERMINAL);
    let hello = drain(peer);
    assert_eq!(hello.len(), 1);
    assert_eq!(hello[0].kind, Kind::Hello);
    assert_eq!(hello[0].child_id, 8);
    let frame = Frame::new(Kind::Declare, 8, 0, 1, &[1]).unwrap();
    let bytes = sh_foreground::encoded(&frame).unwrap();
    for byte in &bytes[..bytes.len() - 1] {
        raw_write(peer.requests, &[*byte]);
        assert!(ep.receive().unwrap().is_none());
    }
    raw_write(peer.requests, &bytes[bytes.len() - 1..]);
    assert_eq!(ep.receive().unwrap(), Some(frame));
    send(peer, 8, Kind::Acquire, 0, 2, &[1]);
    send(peer, 8, Kind::Acquire, 0, 3, &[1]);
    assert_eq!(ep.receive().unwrap().unwrap().request_id, 2);
    assert_eq!(ep.receive().unwrap().unwrap().request_id, 3);
}
#[test]
fn wrong_child_stale_request_and_partial_eof_refuse() {
    for malformed in 0..3 {
        reset();
        let (mut ep, peer) = arm(8, TERMINAL);
        drain(peer);
        send(peer, 8, Kind::Declare, 0, 1, &[1]);
        ep.receive().unwrap();
        match malformed {
            0 => send(peer, 9, Kind::Acquire, 0, 2, &[1]),
            1 => send(peer, 8, Kind::Acquire, 0, 1, &[1]),
            _ => {
                raw_write(peer.requests, &[1, 2, 1]);
                close(peer.requests).unwrap();
            }
        }
        assert!(ep.receive().is_err());
    }
}
#[test]
fn graceful_endpoint_eof_is_distinct_from_partial_frame() {
    reset();
    let (mut ep, peer) = arm(8, TERMINAL);
    drain(peer);
    close(peer.requests).unwrap();
    assert_eq!(
        ep.receive().unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
}
#[test]
fn keys_count_headers_queued_and_pipe_bytes_against_512() {
    reset();
    let (mut ep, peer) = arm(8, TERMINAL);
    drain(peer);
    capacity(ep.events, 1024);
    let key = Frame::new(Kind::Key, 8, 7, 2, &[b'x'; 32]).unwrap();
    for _ in 0..4 {
        ep.queue(key).unwrap();
    }
    ep.flush().unwrap();
    for _ in 0..4 {
        ep.queue(key).unwrap();
    }
    let short = Frame::new(Kind::Key, 8, 7, 2, &[b'x'; 4]).unwrap();
    ep.queue(short).unwrap();
    assert!(
        ep.queue(Frame::new(Kind::Key, 8, 7, 2, b"x").unwrap())
            .is_err()
    );
    ep.flush().unwrap();
    let frames = drain(peer);
    assert_eq!(frames.iter().map(Frame::encoded_len).sum::<usize>(), 512);
}
#[test]
fn control_reserve_and_unique_writer_are_checked_before_transfer() {
    reset();
    let (mut ep, peer) = arm(8, TERMINAL);
    drain(peer);
    capacity(ep.events, 123);
    ep.queue(Frame::new(Kind::Key, 8, 7, 2, &[b'x'; 32]).unwrap())
        .unwrap();
    let before = WORLD.lock().unwrap().writes.len();
    assert!(!ep.flush().unwrap());
    assert_eq!(WORLD.lock().unwrap().writes.len(), before);
    ep.queue(Frame::new(Kind::Restored, 8, 7, 3, &[]).unwrap())
        .unwrap();
    assert!(ep.flush().unwrap());
    assert_eq!(drain(peer)[0].kind, Kind::Restored);
    let h = WORLD.lock().unwrap().handles[&ep.events];
    WORLD
        .lock()
        .unwrap()
        .pipes
        .get_mut(&h.pipe)
        .unwrap()
        .writers = 2;
    assert!(ep.flush().is_err());
    assert!(
        WORLD
            .lock()
            .unwrap()
            .writes
            .iter()
            .all(|(_, _, ticks)| *ticks == 1)
    );
}
#[test]
fn discard_removes_only_matching_generation_keys() {
    reset();
    let (mut ep, peer) = arm(8, TERMINAL);
    drain(peer);
    capacity(ep.events, 0);
    ep.queue(Frame::new(Kind::Key, 8, 7, 2, b"old").unwrap())
        .unwrap();
    ep.queue(Frame::new(Kind::Key, 8, 8, 3, b"new").unwrap())
        .unwrap();
    ep.discard_queued_keys(7);
    capacity(ep.events, 1024);
    ep.flush().unwrap();
    let frames = drain(peer);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].lease, 8);
}
#[test]
fn pending_control_replies_preserve_request_order() {
    reset();
    let (mut ep, peer) = arm(8, TERMINAL);
    drain(peer);
    capacity(ep.events, 0);
    ep.queue(Frame::new(Kind::Declared, 8, 0, 1, &[]).unwrap())
        .unwrap();
    ep.queue(Frame::new(Kind::Ready, 8, 7, 2, &[]).unwrap())
        .unwrap();
    capacity(ep.events, 1024);
    ep.flush().unwrap();
    assert_eq!(
        drain(peer)
            .iter()
            .map(|frame| frame.request_id)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
}
#[test]
fn an_unexpected_partial_write_permanently_poison_endpoint() {
    reset();
    let (mut ep, peer) = arm(8, TERMINAL);
    drain(peer);
    ep.queue(Frame::new(Kind::Key, 8, 7, 2, b"q").unwrap())
        .unwrap();
    WORLD.lock().unwrap().partial = true;
    assert!(ep.flush().is_err());
    let before = WORLD.lock().unwrap().writes.len();
    assert!(ep.flush().is_err());
    assert_eq!(WORLD.lock().unwrap().writes.len(), before);
}

#[test]
fn actual_pipeline_declares_acquires_keys_and_releases() {
    reset();
    let (ep, peer) = arm(8, STREAM);
    drain(peer);
    let mut leases = Counter::new();
    let mut requests = Counter::new();
    let mut control = Control::default();
    let mut children = vec![Some(Child::live())];
    let mut outcomes = ran(1);
    let mut p = Pipeline::new(
        vec![Some(ep)],
        vec![PAGER],
        vec![STREAM],
        &mut leases,
        &mut requests,
    );
    send(peer, 8, Kind::Declare, 0, 1, &[2]);
    p.poll(&mut control, &mut children, &mut outcomes).unwrap();
    assert_eq!(drain(peer)[0].kind, Kind::Declared);
    send(peer, 8, Kind::Acquire, 0, 2, &[2]);
    p.poll(&mut control, &mut children, &mut outcomes).unwrap();
    let ready = drain(peer)[0];
    assert_eq!(ready.kind, Kind::Ready);
    assert_eq!(
        control.asked.iter().map(|f| f.kind).collect::<Vec<_>>(),
        vec![Kind::Prepare, Kind::Commit]
    );
    let producer_request = control.asked[1].request_id;
    p.event(
        Frame::new(Kind::Key, 8, ready.lease, producer_request, b"q").unwrap(),
        &mut control,
    )
    .unwrap();
    p.poll(&mut control, &mut children, &mut outcomes).unwrap();
    let key = drain(peer)[0];
    assert_eq!(key.kind, Kind::Key);
    assert_eq!(key.request_id, 2);
    send(peer, 8, Kind::Release, ready.lease, 3, &[]);
    p.poll(&mut control, &mut children, &mut outcomes).unwrap();
    let restored = drain(peer)[0];
    assert_eq!(restored.kind, Kind::Restored);
    assert_eq!(restored.request_id, 3);
    assert_eq!(control.foreground_retired, ready.lease);
}
#[test]
fn actual_pipeline_intent_settles_in_both_arrival_orders_without_upstream_exit() {
    for declare_first in [true, false] {
        reset();
        let (up, up_peer) = arm(
            8,
            Provenance {
                stdout_terminal: false,
                ..TERMINAL
            },
        );
        let (pager, pager_peer) = arm(9, STREAM);
        drain(up_peer);
        drain(pager_peer);
        let mut leases = Counter::new();
        let mut requests = Counter::new();
        let mut control = Control::default();
        let mut children = vec![Some(Child::live()), Some(Child::live())];
        let mut outcomes = ran(2);
        let mut p = Pipeline::new(
            vec![Some(up), Some(pager)],
            vec![UPSTREAM, PAGER],
            vec![TERMINAL, STREAM],
            &mut leases,
            &mut requests,
        );
        if declare_first {
            send(up_peer, 8, Kind::Declare, 0, 1, &[1]);
            p.poll(&mut control, &mut children, &mut outcomes).unwrap();
            drain(up_peer);
        }
        send(pager_peer, 9, Kind::Acquire, 0, 1, &[2]);
        p.poll(&mut control, &mut children, &mut outcomes).unwrap();
        if !declare_first {
            assert!(control.asked.is_empty());
            assert!(drain(pager_peer).is_empty());
            send(up_peer, 8, Kind::Declare, 0, 1, &[1]);
            p.poll(&mut control, &mut children, &mut outcomes).unwrap();
            drain(up_peer);
        }
        assert_eq!(drain(pager_peer)[0].kind, Kind::Ready);
        assert!(children[0].as_mut().unwrap().try_wait().unwrap().is_none());
        p.cancel(&mut control).unwrap();
    }
}
#[test]
fn unresolved_intent_timeout_is_known_refusal_without_prepare() {
    reset();
    let (up, up_peer) = arm(8, TERMINAL);
    let (pager, peer) = arm(9, STREAM);
    drain(up_peer);
    drain(peer);
    let mut leases = Counter::new();
    let mut requests = Counter::new();
    let mut control = Control::default();
    let mut children = vec![Some(Child::live()), Some(Child::live())];
    let mut outcomes = ran(2);
    let mut p = Pipeline::new(
        vec![Some(up), Some(pager)],
        vec![UPSTREAM, PAGER],
        vec![TERMINAL, STREAM],
        &mut leases,
        &mut requests,
    );
    send(peer, 9, Kind::Acquire, 0, 1, &[2]);
    p.poll(&mut control, &mut children, &mut outcomes).unwrap();
    WORLD.lock().unwrap().now = 5000;
    p.poll(&mut control, &mut children, &mut outcomes).unwrap();
    let reply = drain(peer)[0];
    assert_eq!(reply.kind, Kind::Refused);
    assert_eq!(reply.payload(), &[Refusal::IntentUnresolved as u8]);
    assert!(control.asked.is_empty());
    assert_eq!(control.foreground_retired, 0);
}
#[test]
fn a_nonreading_recipient_cannot_block_upstream_retirement() {
    reset();
    let (ep, peer) = arm(8, STREAM);
    let events = ep.events;
    drain(peer);
    let mut leases = Counter::new();
    let mut requests = Counter::new();
    let mut control = Control::default();
    let mut children = vec![Some(Child::live())];
    let mut outcomes = ran(1);
    let mut p = Pipeline::new(
        vec![Some(ep)],
        vec![PAGER],
        vec![STREAM],
        &mut leases,
        &mut requests,
    );
    send(peer, 8, Kind::Acquire, 0, 1, &[2]);
    p.poll(&mut control, &mut children, &mut outcomes).unwrap();
    let ready = drain(peer)[0];
    let producer_request = control.asked[1].request_id;
    for _ in 0..8 {
        p.event(
            Frame::new(Kind::Key, 8, ready.lease, producer_request, &[b'x'; 32]).unwrap(),
            &mut control,
        )
        .unwrap();
    }
    // Move all480framedbytes into the pipe; child deliberately reads none.
    p.poll(&mut control, &mut children, &mut outcomes).unwrap();
    assert_eq!(fsd::pipe_info(events).unwrap()[0], 480);
    p.event(
        Frame::new(Kind::Key, 8, ready.lease, producer_request, &[b'x'; 32]).unwrap(),
        &mut control,
    )
    .unwrap();
    assert_eq!(control.asked.last().unwrap().kind, Kind::Retire);
    assert_eq!(control.foreground_retired, ready.lease);
    assert!(!control.prompt_cancelled);
    assert!(fsd::pipe_info(events).is_err());
    assert!(children[0].as_mut().unwrap().try_wait().unwrap().is_none());
}
#[test]
fn intent_only_exit_does_not_retire_another_childs_lease() {
    reset();
    let (up, up_peer) = arm(
        8,
        Provenance {
            stdout_terminal: false,
            ..TERMINAL
        },
    );
    let (pager, peer) = arm(9, STREAM);
    drain(up_peer);
    drain(peer);
    let mut leases = Counter::new();
    let mut requests = Counter::new();
    let mut control = Control::default();
    let mut children = vec![Some(Child::live()), Some(Child::live())];
    let mut outcomes = ran(2);
    let mut p = Pipeline::new(
        vec![Some(up), Some(pager)],
        vec![UPSTREAM, PAGER],
        vec![TERMINAL, STREAM],
        &mut leases,
        &mut requests,
    );
    send(up_peer, 8, Kind::Declare, 0, 1, &[1]);
    send(peer, 9, Kind::Acquire, 0, 1, &[2]);
    p.poll(&mut control, &mut children, &mut outcomes).unwrap();
    drain(up_peer);
    let ready = drain(peer)[0];
    children[0].as_mut().unwrap().kill().unwrap();
    children[0].as_mut().unwrap().wait().unwrap();
    p.child_ended(0, &mut control).unwrap();
    children[0] = None;
    assert_eq!(control.foreground_retired, 0);
    assert_eq!(control.asked.len(), 2);
    children[1].as_mut().unwrap().kill().unwrap();
    children[1].as_mut().unwrap().wait().unwrap();
    p.child_ended(1, &mut control).unwrap();
    children[1] = None;
    assert_eq!(control.foreground_retired, ready.lease);
    assert_eq!(control.asked.last().unwrap().kind, Kind::Retire);
    p.event(
        Frame::new(Kind::Ready, 9, ready.lease, 99, &[]).unwrap(),
        &mut control,
    )
    .unwrap();
    assert_eq!(control.asked.len(), 3);
}
#[test]
fn selected_exit_retires_immediately_while_another_stage_lives() {
    reset();
    let (up, up_peer) = arm(
        8,
        Provenance {
            stdout_terminal: false,
            ..TERMINAL
        },
    );
    let (pager, peer) = arm(9, STREAM);
    drain(up_peer);
    drain(peer);
    let mut leases = Counter::new();
    let mut requests = Counter::new();
    let mut control = Control::default();
    let mut children = vec![Some(Child::live()), Some(Child::live())];
    let mut outcomes = ran(2);
    let mut p = Pipeline::new(
        vec![Some(up), Some(pager)],
        vec![UPSTREAM, PAGER],
        vec![TERMINAL, STREAM],
        &mut leases,
        &mut requests,
    );
    send(up_peer, 8, Kind::Declare, 0, 1, &[1]);
    send(peer, 9, Kind::Acquire, 0, 1, &[2]);
    p.poll(&mut control, &mut children, &mut outcomes).unwrap();
    drain(up_peer);
    let ready = drain(peer)[0];
    children[1].as_mut().unwrap().kill().unwrap();
    children[1].as_mut().unwrap().wait().unwrap();
    p.child_ended(1, &mut control).unwrap();
    children[1] = None;
    assert_eq!(control.foreground_retired, ready.lease);
    assert_eq!(control.asked.last().unwrap().kind, Kind::Retire);
    assert!(children[0].as_mut().unwrap().try_wait().unwrap().is_none());
}
#[test]
fn closed_unknown_reader_stays_unknown_until_process_exit() {
    reset();
    let (up, up_peer) = arm(8, TERMINAL);
    let (pager, peer) = arm(9, STREAM);
    drain(up_peer);
    drain(peer);
    let mut leases = Counter::new();
    let mut requests = Counter::new();
    let mut control = Control::default();
    let mut children = vec![Some(Child::live()), Some(Child::live())];
    let mut outcomes = ran(2);
    let mut p = Pipeline::new(
        vec![Some(up), Some(pager)],
        vec![UPSTREAM, PAGER],
        vec![TERMINAL, STREAM],
        &mut leases,
        &mut requests,
    );
    close(up_peer.requests).unwrap();
    send(peer, 9, Kind::Acquire, 0, 1, &[2]);
    p.poll(&mut control, &mut children, &mut outcomes).unwrap();
    assert!(control.asked.is_empty());
    assert!(drain(peer).is_empty());
    children[0].as_mut().unwrap().kill().unwrap();
    children[0].as_mut().unwrap().wait().unwrap();
    p.child_ended(0, &mut control).unwrap();
    children[0] = None;
    p.poll(&mut control, &mut children, &mut outcomes).unwrap();
    assert_eq!(drain(peer)[0].kind, Kind::Ready);
    p.cancel(&mut control).unwrap();
}

#[test]
fn strict_protocol_failure_keeps_all_children_for_the_batch_intent_barrier() {
    reset();
    let (first, first_peer) = arm(8, TERMINAL);
    let (second, second_peer) = arm(9, TERMINAL);
    drain(first_peer); drain(second_peer);
    let mut leases = Counter::new(); let mut requests = Counter::new();
    let mut control = Control::default();
    let mut children = vec![Some(Child::live()), Some(Child::live())];
    let mut outcomes = ran(2);
    let mut pipeline = Pipeline::new(
        vec![Some(first), Some(second)], vec![UPSTREAM, UPSTREAM],
        vec![TERMINAL, TERMINAL], &mut leases, &mut requests,
    );
    pipeline.use_strict_cleanup();
    assert!(pipeline.strict_cleanup());
    // Correct frame shape, wrong endpoint identity: actual receive refuses.
    send(first_peer, 99, Kind::Declare, 0, 1, &[1]);
    assert!(pipeline.poll(&mut control, &mut children, &mut outcomes).is_err());
    assert!(outcomes[0].exit.is_err());
    for child in &mut children {
        assert!(child.as_mut().unwrap().try_wait().unwrap().is_none(),
                "foreground poll must defer kill/reap to the batch owner");
    }
    // The existing owning Child wrapper kills/reaps these local cats on Drop.
}


#[test]
fn killed_graphical_child_with_a_held_key_loses_both_paths_before_redraw() {
    reset();
    let (mut endpoint, peer) = arm(8, TERMINAL);
    endpoint.graphics = Some(graphics::Reservation);
    drain(peer);
    let mut leases = Counter::new();
    let mut requests = Counter::new();
    let mut control = Control::default();
    let mut children = vec![Some(Child::live())];
    let mut outcomes = ran(1);
    let mut pipeline = Pipeline::new(
        vec![Some(endpoint)], vec![TERMINAL_ROUTE], vec![TERMINAL], &mut leases, &mut requests,
    );
    assert_eq!(draw(), Err(-116));
    send(peer, 8, Kind::AcquireGraphics, 0, 1, &[]);
    pipeline.poll(&mut control, &mut children, &mut outcomes).unwrap();
    let ready = drain(peer)[0];
    assert_eq!(ready.kind, Kind::Ready);
    assert_eq!(draw(), Ok(()));
    let press = Frame::new(Kind::RawKey, 8, ready.lease, control.asked[1].request_id, &[1, 26, 0, 0]).unwrap();
    pipeline.event(press, &mut control).unwrap();
    pipeline.poll(&mut control, &mut children, &mut outcomes).unwrap();
    assert_eq!(drain(peer)[0].payload(), &[1, 26, 0, 0]);

    let child = children[0].as_mut().unwrap();
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());
    pipeline.child_ended(0, &mut control).unwrap();
    assert_eq!(draw(), Err(-116));
    pipeline.event(press, &mut control).unwrap();
    assert!(drain(peer).is_empty());
    let world = WORLD.lock().unwrap();
    assert!(world.drawn && !world.raw && world.redrawn);
}
