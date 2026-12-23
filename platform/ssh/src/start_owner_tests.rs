//! #234 integration: real encrypted Connection pumps, the real start owner
//! (start_owner.rs, which absd.rs's ServedOwner uses), and the real runtime
//! stage machine (runtime/src/spawn_stages.rs). Only the kernel and the file
//! server's channel are modelled; their state is checked after each outcome.
use crate::conn::*;
use crate::session_owner::Queued;
use crate::tty::Terminal;
use crate::spawn_stages::{self as stages, Delivery, Exchange, Ops, Request};
use crate::start_owner::{Construction, Retire, Starts, Step};
use std::cell::RefCell;
use std::io;
use std::rc::Rc;
use std::time::{Duration, Instant};
use sunset::{ChanData, ChanHandle, CliEvent, Event, PubKey, Runner, SignKey};

/// The kernel and file-server side, modelled from K 8e3e1d69 / fsd.
#[derive(Default)]
struct Model {
    now: u64,
    hold: bool,
    hold_reserve: bool,
    refuse_close: bool,
    fail_open: bool,
    /// As the runtime: the query that sees a settled retirement frees the
    /// job, and later queries find none (std's cache is not modelled).
    release_on_settle: bool,
    retirement_reads: u64,
    hold_read: bool,
    flight: Option<(Request, u64)>,
    timed_out: bool,
    staged: bool,
    row_ready: bool,
    row_cancelled: bool,
    handles: Vec<u64>,
    begins: Vec<Request>,
    /// What an in-place rebind settled the unreconciled request as (lane fsd-release).
    rebound: Option<Result<(i64, Vec<u8>), i64>>,
}
impl Model {
    fn clean(&self) -> bool { !self.staged && !self.row_ready && self.handles.is_empty() && self.flight.is_none() }
}
#[derive(Clone)]
struct Kernel(Rc<RefCell<Model>>);
const IMAGE: usize = (64 << 10) + 100;
impl Ops for Kernel {
    fn now(&mut self) -> u64 { self.0.borrow().now }
    fn begin(&mut self, request: Request, deadline: u64) -> Result<(), i64> {
        let mut m = self.0.borrow_mut();
        assert!(m.flight.is_none());
        if let Request::Close(_) = request && m.refuse_close { return Err(-116); }
        if let Request::Reserve(_) = request && m.staged { m.row_ready = true; }
        m.begins.push(request); m.flight = Some((request, deadline)); m.timed_out = false; Ok(())
    }
    fn step(&mut self) -> Exchange {
        let mut m = self.0.borrow_mut();
        let (request, deadline) = m.flight.expect("step without a request");
        if m.now >= deadline { m.timed_out = true; return Exchange::Done(Err(-110)); }
        if m.hold || (m.hold_reserve && matches!(request, Request::Reserve(_))) || (m.hold_read && matches!(request, Request::ReadAt { .. })) { return Exchange::Idle; }
        m.flight = None; drop(m); Exchange::Done(self.answer(request))
    }
    fn reconcile(&mut self) -> Exchange {
        let mut m = self.0.borrow_mut();
        assert!(m.timed_out);
        if let Some(outcome) = m.rebound.take() {
            let (request, _) = m.flight.take().unwrap(); m.timed_out = false;
            if let (Request::Close(handle), Err(_)) = (request, &outcome) { let _ = handle; }
            return Exchange::Done(outcome);
        }
        if m.hold { return Exchange::Idle; }
        let (request, _) = m.flight.take().unwrap(); m.timed_out = false; drop(m); Exchange::Done(self.answer(request))
    }
    fn construct(&mut self, _: &[u8], length: u64) -> Result<u64, i64> { assert_eq!(length, IMAGE as u64); self.0.borrow_mut().staged = true; Ok(77) }
    fn load(&mut self, _: u64, _: u64, _: &[u8]) -> Result<(), i64> { Ok(()) }
    fn commit(&mut self, _: u64, _: &[u8]) -> Result<u64, i64> {
        let mut m = self.0.borrow_mut(); assert!(m.staged && m.row_ready); m.staged = false; m.row_ready = false; Ok(9)
    }
    fn abort(&mut self, _: u64) {
        let mut m = self.0.borrow_mut(); assert!(m.staged); m.staged = false;
        // Unpublished::drop -> cancel_target: a Ready row of this target is cancelled.
        if m.row_ready { m.row_ready = false; m.row_cancelled = true; }
    }
    fn published(&mut self, _: u64) {}
    fn deliver(&mut self) -> Result<Delivery, i64> { Ok(Delivery::Done) }
    fn identify(&mut self, child: u64) -> Result<[u64; 5], i64> { Ok([child, 5, 1, 2, 3]) }
    fn retain_failed(&mut self, _: u64, _: i64) {}
}
impl Kernel {
    fn answer(&self, request: Request) -> Result<(i64, Vec<u8>), i64> {
        let mut m = self.0.borrow_mut();
        Ok(match request {
            Request::Open if m.fail_open => (-2, vec![]),
            Request::Open => { m.handles.push(40); (40, vec![]) }
            Request::Fstat(_) => { let mut attr = vec![0u8; 48]; attr[0] = 1; attr[8..16].copy_from_slice(&(IMAGE as u64).to_le_bytes()); (0, attr) }
            Request::ReadAt { offset, length, .. } => { let n = (IMAGE - offset as usize).min(length as usize); (n as i64, vec![7; n]) }
            Request::Reserve(_) => (0, vec![1]),
            Request::Close(handle) => { m.handles.retain(|h| *h != handle); (0, vec![]) }
            // The aborted child's row has left the server's custody.
            Request::Custody(_) => (0, vec![0, 0]),
        })
    }
}

/// The runtime construction as std's PendingChild presents it.
struct Stage { job: RefCell<stages::Construction>, kernel: Kernel, released: std::cell::Cell<bool> }
fn retire(state: Option<stages::Retirement>) -> Option<Retire> {
    state.map(|state| match state {
        stages::Retirement::Retiring => Retire::Retiring,
        stages::Retirement::NothingStarted => Retire::NothingStarted,
        stages::Retirement::Aborted => Retire::Aborted,
        stages::Retirement::AbortedFsdUnreconciled => Retire::Unreconciled,
        stages::Retirement::PublishedFailedStart => Retire::PublishedFailedStart,
        stages::Retirement::FencedUnconfirmed => Retire::FencedUnconfirmed,
    })
}
impl Construction for Stage {
    type Started = Child;
    fn poll(&mut self) -> Step {
        match self.job.borrow_mut().poll(&mut self.kernel) {
            stages::Poll::Pending { moved } => Step::Pending(moved),
            stages::Poll::Ready => Step::Ready,
            stages::Poll::Failed(code) => Step::Failed(io::Error::other(format!("construction refused {code}"))),
        }
    }
    fn complete(self) -> io::Result<Child> {
        self.job.borrow_mut().complete().map(|_| Child::new(b"started\n")).map_err(|code| io::Error::other(format!("complete {code}")))
    }
    fn cancel(&mut self) -> Option<Retire> { let mut job = self.job.borrow_mut(); job.cancel(&mut self.kernel); retire(job.retirement()) }
    fn retirement(&self) -> Option<Retire> {
        let release = { let mut m = self.kernel.0.borrow_mut(); m.retirement_reads += 1; m.release_on_settle };
        if self.released.get() { return None; }
        let mut job = self.job.borrow_mut();
        let mut kernel = self.kernel.clone();
        if job.retirement().is_some() { job.poll(&mut kernel); }
        let state = retire(job.retirement());
        // As the runtime: a settled job frees its slot; a fenced one is held.
        if release && job.settled() && state.is_some() { self.released.set(true); }
        state
    }
    fn rebound(&mut self) {
        let mut job = self.job.borrow_mut();
        if job.fenced() { let outcome = self.kernel.0.borrow_mut().rebound.take(); job.rebound(outcome); }
        job.poll(&mut self.kernel);
    }
}

struct Child { out: Vec<u8>, repeat: Option<Vec<u8>> }
impl Child {
    fn new(out: &[u8]) -> Self { Self { out: out.to_vec(), repeat: None } }
    /// Output on every read: an existing session that keeps working.
    fn repeating(out: &[u8]) -> Self { Self { out: Vec::new(), repeat: Some(out.to_vec()) } }
}
impl SessionChild for Child {
    fn read_stdout(&mut self, bytes: &mut [u8]) -> io::Result<Option<usize>> {
        if let Some(line) = &self.repeat { let n = line.len().min(bytes.len()); bytes[..n].copy_from_slice(&line[..n]); return Ok(Some(n)); }
        if self.out.is_empty() { return Ok(None); }
        let n = self.out.len().min(bytes.len()); bytes[..n].copy_from_slice(&self.out[..n]); self.out.drain(..n); Ok(Some(n))
    }
    fn read_stderr(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { Ok(None) }
    fn write_stdin(&mut self, bytes: &[u8]) -> io::Result<Option<usize>> { Ok(Some(bytes.len())) }
    fn close_stdin(&mut self) {}
    fn try_wait(&mut self) -> io::Result<Option<Exit>> { Ok(None) }
    fn terminate(&mut self) {}
}

type Owner = Starts<Stage, (), Child, Command>;
/// Shaped like ServedOwner: one owner, a terminal hold refused before
/// admission, a busy owner queueing (DESIGN-B1.md), and the synchronous
/// paths refused while a construction is outstanding or queued.
struct Spawn { starts: Rc<RefCell<Owner>>, kernel: Kernel, limit: Duration, promoted: Vec<u64>,
    /// Added to the owner's clock in `drive` and `spawn_local` (LOCAL_DUE_GRACE tests).
    skew: Duration, local_started: usize }
impl Spawner for Spawn {
    type Child = Child;
    fn machine_request(&mut self, _: MachineRequest) -> Result<String, String> { panic!("not requested") }
    fn spawn(&mut self, _: &Command, _: Option<&Terminal>) -> io::Result<Child> {
        if let Some(refusal) = self.starts.borrow().refusal() { return Err(refusal); }
        Ok(Child::repeating(b"tick\n"))
    }
    fn cancel_local_start(&mut self) { self.starts.borrow_mut().local_cancelled(); }
    /// As ServedOwner::spawn_session for Origin::Local (#288 R2-2).
    fn spawn_local(&mut self, _: &Command, _: Option<&Terminal>) -> io::Result<Child> {
        if let Some(refusal) = self.starts.borrow_mut().local_refusal(Instant::now() + self.skew) { return Err(refusal); }
        self.starts.borrow_mut().local_taken();
        self.local_started += 1;
        Ok(Child::repeating(b"local\n"))
    }
    fn start(&mut self, command: &Command, terminal: Option<&Terminal>, _: crate::launch::RemoteSession) -> io::Result<Start<Child>> {
        if matches!(command, Command::Exec(text) if text == "existing") { return self.spawn(command, terminal).map(Start::Ready); }
        if let Some(hold) = self.starts.borrow().hold() { return Err(hold); }
        if self.starts.borrow().remote_must_queue(Instant::now() + self.skew) { return Ok(Start::Pending(Owner::queue(&self.starts, command.clone()))); }
        Ok(Start::Pending(Owner::admit(&self.starts, (), self.stage())))
    }
}
impl Spawn {
    fn stage(&self) -> Stage {
        let now = self.kernel.0.borrow().now;
        Stage { job: RefCell::new(stages::Construction::new(now, stages::CONSTRUCTION_TICKS)), kernel: self.kernel.clone(), released: std::cell::Cell::new(false) }
    }
    fn drive(&mut self) -> bool {
        let mut moved = false;
        if let Some((id, command)) = Owner::promote(&self.starts, Instant::now() + self.skew, self.limit) {
            self.promoted.push(id);
            if matches!(&command, Command::Exec(text) if text == "unpreparable") {
                Owner::refuse_as(&self.starts, id, Err(io::Error::other("preparation refused")));
            } else {
                Owner::admit_as(&self.starts, id, (), self.stage());
            }
            moved = true;
        }
        moved | Owner::drive(&self.starts, |(), started| started)
    }
}

struct Pair {
    server: Connection<Child>, client: Runner<'static, sunset::Client>, key: Option<SignKey>,
    channel: Option<ChanHandle>, command: &'static str, stdout: Vec<u8>, stderr: Vec<u8>, status: Option<u32>,
}
impl Pair {
    fn new(id: u64, command: &'static str) -> Self {
        Self { server: Connection::new(id, Instant::now()), client: Runner::new_client_owned(),
            key: Some(SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&[8; 32]))),
            channel: None, command, stdout: vec![], stderr: vec![], status: None }
    }
    fn step(&mut self, spawn: &mut impl Spawner<Child = Child>, identity: &Identity, limits: &Limits) {
        let mut authenticated = false;
        loop {
            match self.client.progress().unwrap() {
                Event::None => break,
                Event::Cli(CliEvent::Hostkey(h)) => h.accept().unwrap(),
                Event::Cli(CliEvent::Username(u)) => u.username("operator").unwrap(),
                Event::Cli(CliEvent::Password(p)) => p.skip().unwrap(),
                Event::Cli(CliEvent::Pubkey(p)) => match self.key.take() { Some(k) => p.pubkey(k).unwrap(), None => p.skip().unwrap() },
                Event::Cli(CliEvent::Authenticated) => authenticated = true,
                Event::Cli(CliEvent::SessionOpened(mut o)) => o.exec(self.command).unwrap(),
                Event::Cli(CliEvent::SessionExit(sunset::CliSessionExit::Status(code))) => self.status = Some(code),
                Event::Cli(CliEvent::Defunct) => panic!("client defunct"),
                _ => {}
            }
        }
        if authenticated { self.channel = Some(self.client.open_client_session().unwrap()); }
        let out = self.client.output_buf();
        if !out.is_empty() && self.server.wants_input() { let n = out.len(); self.server.push_input(out, Instant::now()); self.client.consume_output(n); }
        self.server.pump(spawn, identity, limits, Instant::now());
        while self.server.output_pending() {
            let n = self.client.input(self.server.output()).unwrap();
            if n == 0 { break; } self.server.consume_output(n, Instant::now());
        }
        if let Some(channel) = self.channel.as_ref() {
            let mut bytes = [0; 512];
            while let Ok(n) = self.client.read_channel(channel, ChanData::Normal, &mut bytes) { if n == 0 { break; } self.stdout.extend_from_slice(&bytes[..n]); }
            while let Ok(n) = self.client.read_channel(channel, ChanData::Stderr, &mut bytes) { if n == 0 { break; } self.stderr.extend_from_slice(&bytes[..n]); }
        }
    }
}
struct World { spawn: Spawn, host: SignKey, authorized: [[u8; 32]; 1], limits: Limits }
impl World {
    fn new() -> Self {
        let user = SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&[8; 32]));
        let PubKey::Ed25519(public) = user.pubkey() else { unreachable!() };
        World { spawn: Spawn { starts: Rc::default(), kernel: Kernel(Rc::default()), limit: crate::start_owner::WAIT_LIMIT, promoted: Vec::new(),
            skew: Duration::ZERO, local_started: 0 },
            host: SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&[7; 32])), authorized: [public.key.0],
            limits: Limits { auth_timeout: Duration::from_secs(30), idle_timeout: Duration::from_secs(45), max_auth_failures: 3 } }
    }
    /// One loop pass, as absd.rs's: a new connection's banner, every
    /// session, then the owner's drive. Returns the pass duration.
    fn pass(&mut self, pairs: &mut [&mut Pair]) -> (Duration, bool) {
        let started = Instant::now();
        let identity = Identity { host_key: &self.host, authorized: &self.authorized };
        let mut fresh = Connection::<Child>::new(99, Instant::now());
        fresh.pump(&mut self.spawn, &identity, &self.limits, Instant::now());
        let banner = fresh.output().starts_with(b"SSH-2.0-");
        for pair in pairs.iter_mut() { pair.step(&mut self.spawn, &identity, &self.limits); }
        self.spawn.drive();
        (started.elapsed(), banner)
    }
    fn model(&self) -> std::cell::RefMut<'_, Model> { self.spawn.kernel.0.borrow_mut() }
    fn kernel_model(&self) -> Rc<RefCell<Model>> { self.spawn.kernel.0.clone() }
}
fn admitted(world: &World) -> bool { !world.spawn.starts.borrow().idle() }
fn settled(world: &World) -> (u64, Option<&'static str>) {
    let owner = world.spawn.starts.borrow(); (owner.settled_count, owner.last_settled.map(|(_, word)| word))
}

#[test]
fn real_stage_machine_pending_start_keeps_the_loop_and_other_sessions_live() {
    let mut world = World::new();
    let mut existing = Pair::new(1, "existing");
    for _ in 0..400 { world.pass(&mut [&mut existing]); if existing.stdout.ends_with(b"tick\n") { break; } }
    assert!(existing.stdout.ends_with(b"tick\n"), "the existing session never produced output");
    world.model().hold = true;
    let mut pending = Pair::new(2, "slow");
    let mut longest = Duration::ZERO;
    let (mut held_passes, mut progressed_passes, mut gap, mut longest_gap) = (0, 0, 0, 0);
    for _ in 0..400 {
        let before = existing.stdout.len();
        let (took, banner) = world.pass(&mut [&mut existing, &mut pending]);
        assert!(banner, "the listener's new connection got no banner while a start was pending");
        longest = longest.max(took);
        if admitted(&world) && !world.model().begins.is_empty() {
            held_passes += 1;
            if existing.stdout.len() > before { progressed_passes += 1; gap = 0; } else { gap += 1; longest_gap = longest_gap.max(gap); }
        }
    }
    assert!(held_passes > 300, "the start was not held long enough to observe ({held_passes} passes)");
    // Output alternates with the client's reads, so the bound is on gaps:
    // never two passes in a row without new existing-session output.
    assert!(longest_gap <= 1, "the existing session made no progress for {longest_gap} passes with a start pending");
    assert!(progressed_passes * 3 >= held_passes, "existing session progressed in only {progressed_passes} of {held_passes} passes");
    assert!(pending.server.child_mut().is_none() && pending.stdout.is_empty());
    assert!(longest < Duration::from_millis(60), "a loop pass took {longest:?} with a construction pending");
    world.model().hold = false;
    for _ in 0..400 { world.pass(&mut [&mut existing, &mut pending]); if pending.stdout == b"started\n" { break; } }
    assert_eq!(pending.stdout, b"started\n", "the completed child was not installed");
    assert!(world.spawn.starts.borrow().idle()); assert!(world.model().clean());
    for _ in 0..20 { world.pass(&mut [&mut existing, &mut pending]); }
    assert_eq!(settled(&world), (1, Some("ready")), "SETTLED once, as ready");
}

#[test]
fn real_stage_machine_refused_close_is_terminal_and_latches_the_named_refusal() {
    let mut world = World::new();
    world.model().hold_read = true;
    let mut pending = Pair::new(2, "slow");
    for _ in 0..400 {
        world.pass(&mut [&mut pending]);
        if world.model().begins.iter().any(|r| matches!(r, Request::ReadAt { .. })) { break; }
    }
    assert_eq!(world.model().handles, vec![40]);
    pending.server.input_closed(InputClose::Eof);
    for _ in 0..5 { world.pass(&mut [&mut pending]); }
    { let mut m = world.model(); m.refuse_close = true; m.hold_read = false; }
    for _ in 0..50 { world.pass(&mut []); }
    assert!(world.spawn.starts.borrow().idle(), "a refused CLOSE kept the retirement open");
    assert_eq!(settled(&world), (1, Some("uncertain")), "a fenced retirement settled as cancelled or refused");
    let closes = world.model().begins.iter().filter(|r| matches!(r, Request::Close(_))).count();
    assert_eq!(closes, 0, "the fake refuses at begin; nothing was written");
    let refusal = world.spawn.starts.borrow().refusal().map(|e| e.to_string());
    assert!(refusal.as_deref().is_some_and(|t| t.contains("file-server channel failed")), "{refusal:?}");
    assert_eq!(world.model().handles, vec![40], "the unclosed handle is not pretended away");
}

#[test]
fn real_stage_machine_deadline_refuses_late_and_holds_new_starts_until_reconciled() {
    let mut world = World::new();
    world.model().hold = true;
    let mut pending = Pair::new(2, "slow --flag");
    for _ in 0..400 { world.pass(&mut [&mut pending]); if admitted(&world) && !world.model().begins.is_empty() { break; } }
    world.model().now += stages::CONSTRUCTION_TICKS + 1;
    for _ in 0..400 { world.pass(&mut [&mut pending]); if pending.status.is_some() { break; } }
    assert!(String::from_utf8_lossy(&pending.stderr).starts_with("sshd: slow: construction refused -110"), "{:?}", String::from_utf8_lossy(&pending.stderr));
    assert_eq!(pending.status, Some(126));
    // The OPEN is unanswered past its deadline: new starts refuse, by name.
    let mut next = Pair::new(3, "next");
    for _ in 0..400 { world.pass(&mut [&mut next]); if next.status.is_some() { break; } }
    assert!(String::from_utf8_lossy(&next.stderr).contains("the file server has not answered an earlier session start"), "{:?}", String::from_utf8_lossy(&next.stderr));
    assert_eq!(next.status, Some(126));
    assert!(world.spawn.spawn(&Command::Shell, None).is_err(), "a synchronous start ran during retirement");
    assert_eq!(settled(&world), (1, Some("uncertain")), "an unanswered request settles as uncertain");
    world.model().hold = false;
    for _ in 0..50 { world.pass(&mut []); }
    assert_eq!(settled(&world), (1, Some("uncertain")), "a later reply never relabels or repeats SETTLED");
    assert!(world.spawn.starts.borrow().idle()); assert!(world.model().clean(), "late OPEN reply's handle was not closed");
    assert!(world.spawn.spawn(&Command::Shell, None).is_ok());
}

#[test]
fn real_stage_machine_cancel_on_connection_end_retires_with_evidence() {
    // Cancel at OPEN (late reply), and at RESERVE (late success).
    for hold_at_reserve in [false, true] {
        let mut world = World::new();
        if hold_at_reserve { world.model().hold_reserve = true; } else { world.model().hold = true; }
        let mut pending = Pair::new(2, "slow");
        for _ in 0..400 {
            world.pass(&mut [&mut pending]);
            let m = world.model();
            if m.begins.iter().any(|r| if hold_at_reserve { matches!(r, Request::Reserve(_)) } else { *r == Request::Open }) { break; }
        }
        assert_eq!(world.model().row_ready, hold_at_reserve);
        pending.server.input_closed(InputClose::Eof);
        for _ in 0..5 { world.pass(&mut [&mut pending]); }
        assert!(pending.server.ended().is_some());
        assert!(!world.spawn.starts.borrow().idle(), "retirement was assumed instead of observed");
        assert!(world.spawn.spawn(&Command::Shell, None).is_err());
        if hold_at_reserve { assert!(world.model().row_cancelled, "abort did not revoke the reserved row"); }
        world.model().hold = false; world.model().hold_reserve = false;
        for _ in 0..50 { world.pass(&mut []); }
        assert!(world.spawn.starts.borrow().idle(), "retirement never completed");
        assert_eq!(settled(&world), (1, Some("cancelled")));
        let m = world.model(); assert!(m.clean(), "charged state survived the cancel: staged={} row={} handles={:?}", m.staged, m.row_ready, m.handles);
    }
}

#[test]
fn a_refused_start_settles_once_as_refused() {
    let mut world = World::new();
    world.model().fail_open = true;
    let mut pending = Pair::new(2, "missing");
    for _ in 0..400 { world.pass(&mut [&mut pending]); if pending.status.is_some() { break; } }
    assert_eq!(pending.status, Some(126));
    for _ in 0..20 { world.pass(&mut [&mut pending]); }
    assert!(world.spawn.starts.borrow().idle());
    assert_eq!(settled(&world), (1, Some("refused")));
}

/// Review (native r2): a census or refusal read between passes neither
/// advances nor consumes the retirement; the fence still latches and the
/// start still settles as uncertain, with a runtime that frees its job on
/// the query that sees it settle.
#[test]
fn a_fenced_result_survives_census_reads() {
    let mut world = World::new();
    { let mut m = world.model(); m.hold_read = true; m.release_on_settle = true; }
    let mut pending = Pair::new(2, "slow");
    for _ in 0..400 {
        world.pass(&mut [&mut pending]);
        if world.model().begins.iter().any(|r| matches!(r, Request::ReadAt { .. })) { break; }
    }
    pending.server.input_closed(InputClose::Eof);
    for _ in 0..5 { world.pass(&mut [&mut pending]); }
    { let mut m = world.model(); m.refuse_close = true; m.hold_read = false; }
    for _ in 0..50 {
        let reads = world.model().retirement_reads;
        for _ in 0..3 {
            let owner = world.spawn.starts.borrow();
            let _ = owner.refusal(); let _ = owner.condition(); let _ = owner.idle();
        }
        assert_eq!(world.model().retirement_reads, reads, "a census read queried the retirement");
        world.pass(&mut []);
    }
    assert_eq!(settled(&world), (1, Some("uncertain")));
    let owner = world.spawn.starts.borrow();
    assert!(owner.refusal().is_some_and(|e| e.to_string().contains("file-server channel failed")), "the fence was lost");
    assert_eq!(owner.condition().map(|(word, _)| word), Some("fenced"));
    let status = owner.status(Instant::now());
    assert!(status.starts_with("held fenced for ") && status.ends_with("until an administrator runs fsd-rebind"), "{status}");
}

#[test]
fn an_unreconciled_start_is_shown_with_its_age_and_never_lifted_by_time() {
    let mut world = World::new();
    world.model().hold = true;
    let mut pending = Pair::new(2, "slow");
    for _ in 0..400 { world.pass(&mut [&mut pending]); if admitted(&world) && !world.model().begins.is_empty() { break; } }
    world.model().now += stages::CONSTRUCTION_TICKS + 1;
    for _ in 0..400 { world.pass(&mut [&mut pending]); if pending.status.is_some() { break; } }
    for _ in 0..5 { world.pass(&mut []); }
    let (word, at) = world.spawn.starts.borrow().condition().expect("held back");
    assert_eq!(word, "unreconciled");
    world.model().now += 100 * stages::CONSTRUCTION_TICKS;
    std::thread::sleep(Duration::from_millis(5));
    for _ in 0..20 { world.pass(&mut []); }
    let owner = world.spawn.starts.borrow();
    assert_eq!(owner.condition().map(|(w, a)| (w, a == at)), Some(("unreconciled", true)), "time lifted or restarted the hold");
    assert!(at.elapsed() >= Duration::from_millis(5));
    let status = owner.status(at + Duration::from_millis(1234));
    assert_eq!(status, "held unreconciled for 1234 ms; new sessions are refused until the file server answers or an administrator runs fsd-rebind");
    assert!(owner.refusal().is_some_and(|e| e.to_string().contains("has not answered")));
    drop(owner);
    world.model().hold = false;
    for _ in 0..50 { world.pass(&mut []); }
    assert_eq!(world.spawn.starts.borrow().condition(), None, "the late reply lifts it");
    assert_eq!(world.spawn.starts.borrow().status(Instant::now()), "idle");
}

#[test]
fn a_moving_or_outstanding_start_never_sleeps_the_idle_cadence() {
    use crate::start_owner::pass_wait;
    assert_eq!(pass_wait(false, true, false, true, 10), None, "a start that moved runs the next pass at once");
    assert_eq!(pass_wait(false, false, false, true, 10), Some(1), "an outstanding start wakes after one tick");
    assert_eq!(pass_wait(true, false, false, false, 10), None);
    assert_eq!(pass_wait(false, false, true, false, 10), Some(1));
    assert_eq!(pass_wait(false, false, false, false, 10), Some(10));
}

/// A cancelled start's request that later outlives its deadline: the hold
/// and its age follow what drive observes after the hand-over, not the
/// state seen when it was handed over.
#[test]
fn a_retirement_that_becomes_unreconciled_is_held_as_unreconciled() {
    let mut world = World::new();
    world.model().hold = true;
    let mut pending = Pair::new(2, "slow");
    for _ in 0..400 { world.pass(&mut [&mut pending]); if world.model().begins.contains(&Request::Open) { break; } }
    pending.server.input_closed(InputClose::Eof);
    for _ in 0..5 { world.pass(&mut [&mut pending]); }
    assert_eq!(world.spawn.starts.borrow().condition(), None, "a retiring start is not yet unreconciled");
    world.model().now += stages::CONSTRUCTION_TICKS + 1;
    for _ in 0..5 { world.pass(&mut []); }
    let owner = world.spawn.starts.borrow();
    assert_eq!(owner.condition().map(|(word, _)| word), Some("unreconciled"));
    assert!(owner.refusal().is_some_and(|e| e.to_string().contains("has not answered")));
    drop(owner);
    world.model().hold = false;
    for _ in 0..50 { world.pass(&mut []); }
    assert!(world.spawn.starts.borrow().idle());
    assert_eq!(settled(&world), (1, Some("uncertain")));
}

// lane fsd-release-20261120 (RELEASE-CONTRACT.md 2.3, 3.5): `fsd-rebind`.
// The construction is always the real stage machine. The recovery stands in
// for the runtime only at its boundary: it replaces the model's transport
// (the channel no longer refuses) and hands over the record's settlement.
use crate::start_owner::{RecoveryError, Rebound};
struct FakeRecovery {
    rebind: Option<Result<Rebound, RecoveryError>>, listed: bool, recycle_ok: bool, orphans: Vec<usize>, calls: Vec<&'static str>,
    model: Option<Rc<RefCell<Model>>>, settle_as: Option<Result<(i64, Vec<u8>), i64>>,
}
impl FakeRecovery {
    fn new(rebind: Result<Rebound, RecoveryError>) -> Self {
        FakeRecovery { rebind: Some(rebind), listed: true, recycle_ok: false, orphans: vec![], calls: vec![], model: None, settle_as: None }
    }
    fn on(mut self, world: &World) -> Self { self.model = Some(world.kernel_model()); self }
}
impl crate::start_owner::Recovery for FakeRecovery {
    fn rebind(&mut self) -> Result<Rebound, RecoveryError> {
        self.calls.push("rebind");
        let result = self.rebind.take().expect("one rebind");
        if result.is_ok() && let Some(model) = &self.model {
            let mut m = model.borrow_mut();
            m.refuse_close = false;
            if let Some(outcome) = self.settle_as.take() { m.rebound = Some(outcome); }
        }
        result
    }
    fn recycle(&mut self) -> Result<u64, String> { self.calls.push("recycle"); if self.recycle_ok { Ok(3) } else { Err("busy".into()) } }
    fn custody_listed(&mut self, _: u64) -> Result<bool, String> { self.calls.push("custody"); Ok(self.listed) }
    fn close_orphans(&mut self) -> usize { self.calls.push("orphans"); if self.orphans.is_empty() { 0 } else { self.orphans.remove(0) } }
}
fn rebound(custody: Vec<u64>, recycled: Option<u64>) -> Rebound {
    Rebound { generation: 2, outcome: "executed (reconciled)", custody, recycled, orphans_open: 0 }
}
fn fenced_world() -> World {
    let mut world = World::new();
    { let mut m = world.model(); m.hold_read = true; m.release_on_settle = true; }
    let mut pending = Pair::new(2, "slow");
    for _ in 0..400 {
        world.pass(&mut [&mut pending]);
        if world.model().begins.iter().any(|r| matches!(r, Request::ReadAt { .. })) { break; }
    }
    pending.server.input_closed(InputClose::Eof);
    for _ in 0..5 { world.pass(&mut [&mut pending]); }
    { let mut m = world.model(); m.refuse_close = true; m.hold_read = false; }
    for _ in 0..50 { world.pass(&mut []); }
    assert_eq!(world.spawn.starts.borrow().condition().map(|(w, _)| w), Some("fenced"));
    assert_eq!(world.model().handles, vec![40], "the fenced retirement could not close its image handle");
    world
}
#[test]
fn fsd_rebind_is_refused_unless_starts_are_held() {
    let world = World::new();
    let mut recovery = FakeRecovery::new(Ok(rebound(vec![], Some(3))));
    let (text, code) = world.spawn.starts.borrow_mut().rebind(&mut recovery, Instant::now());
    assert_eq!(code, 1); assert!(text.contains("not held"), "{text}"); assert!(recovery.calls.is_empty(), "nothing was sent");
}
#[test]
fn fsd_rebind_settles_a_fenced_start_end_to_end_on_the_real_construction() {
    let mut world = fenced_world();
    let mut recovery = FakeRecovery::new(Ok(rebound(vec![], Some(3)))).on(&world);
    let (text, code) = world.spawn.starts.borrow_mut().rebind(&mut recovery, Instant::now());
    assert_eq!(code, 0, "{text}");
    for _ in 0..20 { world.pass(&mut []); }
    // The refused CLOSE was never sent: it is sent again on the new channel.
    assert!(world.model().handles.is_empty(), "the image handle is closed on the new channel");
    assert!(world.model().clean());
    let owner = world.spawn.starts.borrow();
    assert_eq!(owner.condition(), None); assert!(owner.refusal().is_none());
    assert_eq!(settled(&world), (1, Some("uncertain")), "settled once, never relabelled");
}
#[test]
fn fsd_rebind_lifts_a_fence_and_holds_starts_until_custody_releases_the_reservation() {
    let mut world = fenced_world();
    let now = Instant::now();
    let mut recovery = FakeRecovery::new(Ok(rebound(vec![77], None))).on(&world);
    let (text, code) = world.spawn.starts.borrow_mut().rebind(&mut recovery, now);
    assert_eq!(code, 0, "{text}"); assert!(text.contains("generation 2"), "{text}");
    for _ in 0..20 { world.pass(&mut []); }
    let mut owner = world.spawn.starts.borrow_mut();
    assert_eq!(owner.condition().map(|(w, _)| w), Some("settling"), "Settling, not Retired");
    assert!(owner.refusal().is_some_and(|e| e.to_string().contains("reservation")));
    assert!(!owner.maintain(&mut recovery, now));
    assert!(!owner.maintain(&mut recovery, now + Duration::from_millis(10)), "throttled");
    assert_eq!(recovery.calls.iter().filter(|c| **c == "custody").count(), 1);
    recovery.listed = false; recovery.recycle_ok = true;
    assert!(owner.maintain(&mut recovery, now + crate::start_owner::MAINTAIN_EVERY * 2));
    assert!(owner.refusal().is_none(), "custody released: starts resume");
    assert!(recovery.calls.contains(&"recycle"), "the standby is recycled");
}
#[test]
fn unclosed_orphans_keep_starts_refused() {
    let mut world = fenced_world();
    let now = Instant::now();
    let mut recovery = FakeRecovery::new(Ok(Rebound { orphans_open: 2, ..rebound(vec![], Some(3)) })).on(&world);
    recovery.orphans = vec![1, 0];
    let (text, code) = world.spawn.starts.borrow_mut().rebind(&mut recovery, now);
    assert_eq!(code, 0); assert!(text.contains("2 old handle(s)"), "{text}");
    for _ in 0..20 { world.pass(&mut []); }
    let mut owner = world.spawn.starts.borrow_mut();
    assert_eq!(owner.condition().map(|(w, _)| w), Some("settling"));
    assert!(owner.refusal().is_some_and(|e| e.to_string().contains("confirmed closed")));
    assert!(owner.maintain(&mut recovery, now + crate::start_owner::MAINTAIN_EVERY));
    assert!(owner.refusal().is_some(), "one still unconfirmed");
    assert!(owner.maintain(&mut recovery, now + crate::start_owner::MAINTAIN_EVERY * 3));
    assert!(owner.refusal().is_none(), "every orphan confirmed closed");
}
#[test]
fn fsd_rebind_settles_an_unreconciled_start_from_the_servers_record() {
    let mut world = World::new();
    world.model().hold = true;
    let mut pending = Pair::new(2, "slow");
    for _ in 0..400 { world.pass(&mut [&mut pending]); if admitted(&world) && !world.model().begins.is_empty() { break; } }
    world.model().now += stages::CONSTRUCTION_TICKS + 1;
    for _ in 0..400 { world.pass(&mut [&mut pending]); if pending.status.is_some() { break; } }
    for _ in 0..5 { world.pass(&mut []); }
    assert_eq!(world.spawn.starts.borrow().condition().map(|(w, _)| w), Some("unreconciled"));
    let mut recovery = FakeRecovery::new(Ok(Rebound { outcome: "never executed", ..rebound(vec![], Some(3)) })).on(&world);
    recovery.settle_as = Some(Err(stages::NOT_EXECUTED));
    let (text, code) = world.spawn.starts.borrow_mut().rebind(&mut recovery, Instant::now());
    assert_eq!(code, 0, "{text}");
    // The file server stays silent: only the rebind's record settles it.
    for _ in 0..20 { world.pass(&mut []); }
    let owner = world.spawn.starts.borrow();
    assert_eq!(owner.condition(), None, "the record settled the held start");
    assert!(owner.refusal().is_none());
}
#[test]
fn a_contradicting_rebind_latches_starts_refused() {
    let world = fenced_world();
    let mut recovery = FakeRecovery::new(Err(crate::start_owner::recovery_error(crate::start_owner::CONTRADICTION)));
    let (text, code) = world.spawn.starts.borrow_mut().rebind(&mut recovery, Instant::now());
    assert_eq!(code, 1, "{text}");
    let mut owner = world.spawn.starts.borrow_mut();
    assert_eq!(owner.condition().map(|(w, _)| w), Some("contradicted"));
    assert!(owner.refusal().is_some());
    let mut again = FakeRecovery::new(Ok(rebound(vec![], Some(3))));
    let (text, code) = owner.rebind(&mut again, Instant::now());
    assert_eq!(code, 1); assert!(text.contains("restart"), "{text}"); assert!(again.calls.is_empty(), "no second rebind");
}
#[test]
fn runtime_codes_map_to_typed_recovery_errors() {
    use crate::start_owner::{recovery_error, CONTRADICTION};
    assert_eq!(CONTRADICTION, absd_fsd::control::CONTRADICTION, "the runtime's code");
    assert!(matches!(recovery_error(CONTRADICTION), RecoveryError::Contradiction(_)), "an old-generation report latches");
    for code in [-2, -16, -110, -11, -116, -5] { assert!(matches!(recovery_error(code), RecoveryError::Refused(_)), "{code}"); }
}
#[test]
fn a_fence_is_rebound_automatically_once_and_then_only_by_an_administrator() {
    let world = fenced_world();
    let now = Instant::now();
    let mut recovery = FakeRecovery::new(Err(RecoveryError::Refused("the file server refused the rebind (-116)".into())));
    let mut owner = world.spawn.starts.borrow_mut();
    assert!(owner.maintain(&mut recovery, now));
    assert_eq!(recovery.calls, vec!["rebind"], "one automatic rebind");
    assert_eq!(owner.condition().map(|(w, _)| w), Some("fenced"), "a refused rebind changes nothing");
    let mut again = FakeRecovery::new(Ok(rebound(vec![], Some(3)))).on(&world);
    assert!(!owner.maintain(&mut again, now + crate::start_owner::MAINTAIN_EVERY * 5));
    assert!(again.calls.is_empty(), "never retried automatically");
    assert_eq!(owner.rebind(&mut again, now).1, 0, "an administrator can");
}

// DESIGN-B1: concurrent starts queue behind the one in flight instead of
// being refused, in arrival order, bounded by WAIT_LIMIT, and still refused
// at once (or while waiting) on a terminal hold.

fn queued(world: &World) -> bool { world.spawn.starts.borrow().outstanding() && world.spawn.starts.borrow().idle() }

#[test]
fn n_concurrent_starts_all_start_one_at_a_time_in_arrival_order() {
    let mut world = World::new();
    world.model().hold = true;
    let mut pairs: Vec<Pair> = (0..4).map(|i| Pair::new(10 + i, "slow")).collect();
    // All four requests arrive while the first construction is held.
    for _ in 0..400 {
        let mut refs: Vec<&mut Pair> = pairs.iter_mut().collect();
        world.pass(&mut refs);
        if world.spawn.starts.borrow().status(Instant::now()).contains("3 more queued") { break; }
    }
    assert!(world.spawn.starts.borrow().status(Instant::now()).contains("3 more queued"), "{}", world.spawn.starts.borrow().status(Instant::now()));
    assert!(pairs.iter().all(|p| p.status.is_none() && p.stderr.is_empty()), "a concurrent start was refused instead of queued");
    assert!(world.spawn.spawn(&Command::Shell, None).is_err(), "a synchronous start overtook the queue");
    world.model().hold = false;
    for _ in 0..2000 {
        let mut refs: Vec<&mut Pair> = pairs.iter_mut().collect();
        world.pass(&mut refs);
        if pairs.iter().all(|p| p.stdout == b"started\n") { break; }
    }
    for p in &pairs { assert_eq!(p.stdout, b"started\n", "a queued start never started: {:?}", String::from_utf8_lossy(&p.stderr)); }
    let promoted = world.spawn.promoted.clone();
    assert_eq!(promoted.len(), 3, "the first started at once, three were promoted");
    assert!(promoted.windows(2).all(|w| w[0] < w[1]), "promotion out of arrival order: {promoted:?}");
    assert_eq!(world.spawn.starts.borrow().settled_count, 4, "one SETTLED per start");
    assert!(!world.spawn.starts.borrow().outstanding()); assert!(world.model().clean());
}

#[test]
fn a_hold_refuses_queued_starts_by_name_and_new_ones_at_once() {
    let mut world = World::new();
    world.model().hold = true;
    let mut first = Pair::new(2, "slow");
    let mut waiting = Pair::new(3, "next");
    for _ in 0..400 { world.pass(&mut [&mut first, &mut waiting]); if world.spawn.starts.borrow().status(Instant::now()).contains("1 more queued") { break; } }
    assert!(world.spawn.starts.borrow().status(Instant::now()).contains("1 more queued"));
    // The first start's OPEN goes unanswered past its deadline: unreconciled, a terminal hold.
    world.model().now += stages::CONSTRUCTION_TICKS + 1;
    for _ in 0..400 { world.pass(&mut [&mut first, &mut waiting]); if waiting.status.is_some() { break; } }
    assert!(String::from_utf8_lossy(&waiting.stderr).contains("the file server has not answered an earlier session start"), "{:?}", String::from_utf8_lossy(&waiting.stderr));
    assert_eq!(waiting.status, Some(126));
    assert!(world.spawn.promoted.is_empty(), "a waiting start was constructed during a hold");
    let mut late = Pair::new(4, "late");
    for _ in 0..400 { world.pass(&mut [&mut late]); if late.status.is_some() { break; } }
    assert!(String::from_utf8_lossy(&late.stderr).contains("the file server has not answered"), "a new start was queued during a hold");
    assert!(!world.spawn.starts.borrow().outstanding() || world.spawn.starts.borrow().hold().is_some());
}

#[test]
fn a_queued_start_is_refused_after_the_wait_limit() {
    let mut world = World::new();
    world.spawn.limit = Duration::ZERO;
    world.model().hold = true;
    let mut first = Pair::new(2, "slow");
    let mut waiting = Pair::new(3, "next");
    for _ in 0..400 { world.pass(&mut [&mut first, &mut waiting]); if waiting.status.is_some() { break; } }
    assert!(String::from_utf8_lossy(&waiting.stderr).contains("no session start slot within 0 s; try again"), "{:?}", String::from_utf8_lossy(&waiting.stderr));
    assert_eq!(waiting.status, Some(126));
    assert!(first.status.is_none(), "the start in flight was disturbed");
    world.model().hold = false;
    for _ in 0..400 { world.pass(&mut [&mut first]); if first.stdout == b"started\n" { break; } }
    assert_eq!(first.stdout, b"started\n");
}

#[test]
fn closing_a_queued_session_leaves_the_queue_and_builds_nothing() {
    let mut world = World::new();
    world.model().hold = true;
    let mut first = Pair::new(2, "slow");
    let mut waiting = Pair::new(3, "next");
    for _ in 0..400 { world.pass(&mut [&mut first, &mut waiting]); if world.spawn.starts.borrow().status(Instant::now()).contains("1 more queued") { break; } }
    waiting.server.input_closed(InputClose::Eof);
    for _ in 0..5 { world.pass(&mut [&mut first, &mut waiting]); }
    assert!(waiting.server.ended().is_some());
    assert_eq!(settled(&world), (1, Some("cancelled")), "the dequeued start settles once, as cancelled");
    world.model().hold = false;
    for _ in 0..400 { world.pass(&mut [&mut first]); if first.stdout == b"started\n" { break; } }
    assert_eq!(first.stdout, b"started\n");
    assert!(world.spawn.promoted.is_empty(), "the closed session's start was constructed");
    assert!(!world.spawn.starts.borrow().outstanding() && !queued(&world));
}

#[test]
fn a_promoted_start_refused_at_preparation_reports_and_frees_the_owner() {
    let mut world = World::new();
    world.model().hold = true;
    let mut first = Pair::new(2, "slow");
    let mut waiting = Pair::new(3, "unpreparable");
    let mut after = Pair::new(4, "after");
    for _ in 0..400 { world.pass(&mut [&mut first, &mut waiting]); if world.spawn.starts.borrow().status(Instant::now()).contains("1 more queued") { break; } }
    world.model().hold = false;
    for _ in 0..400 { world.pass(&mut [&mut first, &mut waiting]); if waiting.status.is_some() { break; } }
    assert!(String::from_utf8_lossy(&waiting.stderr).contains("preparation refused"), "{:?}", String::from_utf8_lossy(&waiting.stderr));
    assert_eq!(waiting.status, Some(126));
    for _ in 0..400 { world.pass(&mut [&mut first, &mut waiting, &mut after]); if after.stdout == b"started\n" { break; } }
    assert_eq!(after.stdout, b"started\n", "the owner stayed busy after a refused promotion");
}

// #288 R2-2: a local console start waits only for the construction or
// retirement in flight, never for queued remote starts, and is taken before
// any waiter at the next idle point.

/// One loop pass as absd.rs runs it with a console waiting: the console's
/// start first (local_step is at the top of the pass), then the sessions,
/// then the owner's drive. Returns whether the local start ran this pass;
/// when it does, no queued remote start has been promoted before it.
fn pass_with_console(world: &mut World, pairs: &mut [&mut Pair], due: &mut bool) -> bool {
    let mut ran = false;
    if *due {
        match world.spawn.spawn_local(&Command::Shell, None) {
            Ok(_) => {
                assert!(world.spawn.promoted.is_empty(), "a queued remote start was promoted before the due local start: {:?}", world.spawn.promoted);
                *due = false; ran = true;
            }
            Err(error) => assert!(crate::local_console::start_busy(&error), "a local start was refused other than as busy: {error}"),
        }
    }
    world.pass(pairs);
    ran
}

#[test]
fn a_local_start_overtakes_queued_remote_starts_at_the_next_idle_point() {
    let mut world = World::new();
    world.model().hold = true;
    let mut pairs: Vec<Pair> = (0..4).map(|i| Pair::new(10 + i, "remote")).collect();
    for _ in 0..400 {
        let mut refs: Vec<&mut Pair> = pairs.iter_mut().collect();
        world.pass(&mut refs);
        if world.spawn.starts.borrow().status(Instant::now()).contains("3 more queued") { break; }
    }
    assert!(world.spawn.starts.borrow().status(Instant::now()).contains("3 more queued"));
    // The console authenticates while one remote start is in flight and three wait.
    let error = world.spawn.spawn_local(&Command::Shell, None).err().expect("a local start ran during a construction");
    assert!(crate::local_console::start_busy(&error), "{error}");
    assert!(world.spawn.starts.borrow().local_pending(Instant::now()));
    let mut due = true;
    world.model().hold = false;
    let mut first_started_at = None;
    let mut local_at = None;
    for n in 0..2000 {
        let mut refs: Vec<&mut Pair> = pairs.iter_mut().collect();
        if pass_with_console(&mut world, &mut refs, &mut due) { local_at = Some(n); }
        if first_started_at.is_none() && pairs[0].stdout == b"started\n" { first_started_at = Some(n); }
        if pairs.iter().all(|p| p.stdout == b"started\n") { break; }
    }
    let (first, local) = (first_started_at.expect("the start in flight never started"), local_at.expect("the local start never ran"));
    assert!(local <= first + 2, "the local start ran {} passes after the in-flight start settled", local - first);
    assert_eq!(world.spawn.local_started, 1);
    for p in &pairs { assert_eq!(p.stdout, b"started\n", "a queued remote start never ran after the local one"); }
    let promoted = world.spawn.promoted.clone();
    assert_eq!(promoted.len(), 3);
    assert!(promoted.windows(2).all(|w| w[0] < w[1]), "remote starts out of arrival order after the local one: {promoted:?}");
    assert!(!world.spawn.starts.borrow().local_pending(Instant::now()));
    assert!(!world.spawn.starts.borrow().outstanding()); assert!(world.model().clean());
}

#[test]
fn a_new_remote_start_queues_behind_a_due_local_start() {
    let mut world = World::new();
    world.model().hold = true;
    let mut first = Pair::new(2, "slow");
    for _ in 0..400 { world.pass(&mut [&mut first]); if admitted(&world) { break; } }
    assert!(world.spawn.spawn_local(&Command::Shell, None).is_err());
    // The start in flight settles; a remote start arriving now must not take the idle point.
    world.model().hold = false;
    for _ in 0..400 { world.pass(&mut [&mut first]); if first.stdout == b"started\n" { break; } }
    assert_eq!(first.stdout, b"started\n");
    let mut late = Pair::new(3, "late");
    // The owner is idle, but the local start is due: the remote start queues.
    for _ in 0..400 { world.pass(&mut [&mut first, &mut late]); if queued(&world) { break; } }
    assert!(queued(&world), "a remote start did not queue behind the due local start");
    assert!(late.stdout.is_empty(), "a remote start took the idle point of a due local start");
    let mut due = true;
    assert!(pass_with_console(&mut world, &mut [&mut first, &mut late], &mut due), "the due local start did not run at the idle point");
    for _ in 0..400 { world.pass(&mut [&mut first, &mut late]); if late.stdout == b"started\n" { break; } }
    assert_eq!(late.stdout, b"started\n");
}

#[test]
fn a_due_local_start_lapses_when_its_console_stops_asking() {
    let mut world = World::new();
    world.model().hold = true;
    let mut first = Pair::new(2, "slow");
    let mut waiting = Pair::new(3, "next");
    for _ in 0..400 { world.pass(&mut [&mut first, &mut waiting]); if world.spawn.starts.borrow().status(Instant::now()).contains("1 more queued") { break; } }
    assert!(world.spawn.spawn_local(&Command::Shell, None).is_err());
    world.model().hold = false;
    for _ in 0..400 { world.pass(&mut [&mut first, &mut waiting]); if first.stdout == b"started\n" { break; } }
    // The console never asks again: within the grace the waiter is held back...
    for _ in 0..20 { world.pass(&mut [&mut first, &mut waiting]); }
    assert!(world.spawn.promoted.is_empty(), "the due local start did not hold the idle point");
    // ...and after it the waiter proceeds.
    world.spawn.skew = crate::start_owner::LOCAL_DUE_GRACE + Duration::from_millis(1);
    for _ in 0..400 { world.pass(&mut [&mut first, &mut waiting]); if waiting.stdout == b"started\n" { break; } }
    assert_eq!(waiting.stdout, b"started\n", "a lapsed local start kept holding remote starts back");
    assert_eq!(world.spawn.local_started, 0);
}

#[test]
fn a_hold_refuses_a_local_start_by_name_not_as_busy() {
    let mut world = World::new();
    world.model().hold = true;
    let mut first = Pair::new(2, "slow");
    for _ in 0..400 { world.pass(&mut [&mut first]); if admitted(&world) { break; } }
    world.model().now += stages::CONSTRUCTION_TICKS + 1;
    for _ in 0..400 { world.pass(&mut [&mut first]); if world.spawn.starts.borrow().hold().is_some() { break; } }
    let error = world.spawn.spawn_local(&Command::Shell, None).err().expect("a local start ran during a hold");
    assert!(!crate::local_console::start_busy(&error), "a hold was reported as busy");
    assert!(error.to_string().contains("the file server has not answered"), "{error}");
    assert!(!world.spawn.starts.borrow().local_pending(Instant::now()), "a hold made a local start due");
}

#[test]
fn an_idle_owner_runs_a_local_start_at_once() {
    let mut world = World::new();
    assert!(world.spawn.spawn_local(&Command::Shell, None).is_ok());
    assert!(!world.spawn.starts.borrow().local_pending(Instant::now()));
}

/// Review F2: a console that gives its due start up releases the turn at
/// once; a waiting remote start does not sit out the grace.
#[test]
fn a_cancelled_local_start_releases_the_turn_at_once() {
    let mut world = World::new();
    world.model().hold = true;
    let mut first = Pair::new(2, "slow");
    let mut waiting = Pair::new(3, "next");
    for _ in 0..400 { world.pass(&mut [&mut first, &mut waiting]); if world.spawn.starts.borrow().status(Instant::now()).contains("1 more queued") { break; } }
    assert!(world.spawn.spawn_local(&Command::Shell, None).is_err());
    world.spawn.cancel_local_start();
    assert!(!world.spawn.starts.borrow().local_pending(Instant::now()));
    world.model().hold = false;
    for _ in 0..400 { world.pass(&mut [&mut first, &mut waiting]); if first.stdout == b"started\n" { break; } }
    assert_eq!(first.stdout, b"started\n");
    // Without the cancel the next turn stays held for LOCAL_DUE_GRACE (2 s); passes take milliseconds.
    for _ in 0..3 { world.pass(&mut [&mut first, &mut waiting]); }
    assert_eq!(world.spawn.promoted.len(), 1, "a cancelled local start held remote starts back");
    for _ in 0..400 { world.pass(&mut [&mut first, &mut waiting]); if waiting.stdout == b"started\n" { break; } }
    assert_eq!(waiting.stdout, b"started\n");
}

fn capture_ordinary_start(pair: &mut Pair, world: &World) -> crate::session_owner::Queued {
    use crate::capacity::Class;
    use crate::launch::RemoteSession;

    #[derive(Default)]
    struct Capture(Option<Queued>);

    impl Spawner for Capture {
        type Child = Child;

        fn machine_request(&mut self, _: MachineRequest) -> Result<String, String> {
            panic!("the fixture only requests an ordinary exec")
        }

        fn start(
            &mut self,
            command: &Command,
            terminal: Option<&Terminal>,
            session: RemoteSession,
        ) -> io::Result<Start<Child>> {
            assert!(self.0.is_none());
            let mut owner=absd_fsd::session::Owner::new(Some(test_generation()));
            let reserved=crate::session_owner::Reserved::reserve(&mut owner,crate::launch::Source::Remote(session))?;
            self.0 = Some(Queued { command: command.clone(), terminal: terminal.cloned(), reserved });
            Err(io::Error::other("start captured for queue fixture"))
        }
    }

    let identity = Identity { host_key: &world.host, authorized: &world.authorized };
    let mut spawner = Capture::default();
    for _ in 0..400 {
        pair.step(&mut spawner, &identity, &world.limits);
        if let Some(request) = spawner.0.take() {
            assert!(pair.server.is_authenticated());
            assert_eq!(pair.server.class(), Some(Class::Ordinary));
            return request;
        }
    }
    panic!("verified SSH exec never reached Spawner::start");
}

#[test]
fn promoted_start_requires_its_own_live_authenticated_context() {
    use crate::launch::{Profile, RemoteSession, Role};

    let world = World::new();
    let capture = |pair: &mut Pair| capture_ordinary_start(pair, &world);

    let mut live = Pair::new(7, "make");
    let mut unrelated = Pair::new(8, "make");
    let mut retired = Pair::new(9, "make");
    let mut absent = capture(&mut live);
    let crate::launch::Source::Remote(session)=&mut absent.reserved.source else {unreachable!()};
    session.replace_context(RemoteSession::default());
    let mut different_owner = Pair::new(11, "make");
    let mut different = capture(&mut different_owner);
    let crate::launch::Source::Remote(session)=&mut different.reserved.source else {unreachable!()};
    let crate::launch::Source::Remote(other)=capture(&mut unrelated).reserved.source else {unreachable!()};
    session.replace_context(other);
    let stale = capture(&mut retired);
    let mut wrong_interface_owner = Pair::new(12, "make");
    let mut wrong_interface = capture(&mut wrong_interface_owner);
    wrong_interface.command = Command::Sftp;

    type Queue = Starts<Stage, (), crate::launch::Launch, Queued>;
    let starts = Rc::new(RefCell::new(Queue::default()));
    let mut accepted_owner = Pair::new(13, "make");
    let cases = [
        ("absent", absent, Some("missing authenticated session context")),
        ("different", different, Some("session context does not belong to the live connection")),
        ("retired", stale, Some("session context does not belong to the live connection")),
        ("wrong interface", wrong_interface, Some("session context does not match the requested interface")),
        ("verified ordinary", capture(&mut accepted_owner), None),
    ];
    let tickets = cases.map(|(label, request, expected)| (label, Queue::queue(&starts, request), expected));
    retired.server.end_shutdown();

    let mut failures = Vec::new();
    for (label, mut ticket, expected) in tickets {
        assert!(ticket.poll().is_none(), "{label} unexpectedly settled before promotion");
        let mut preparations = 0;
        assert!(Queue::promote_remote(
            &starts,
            Instant::now(),
            &mut preparations,
            |_, _, terminal| {
                assert!(terminal.is_none());
                Ok((Vec::new(), Profile { accounted: true, nic: true, ..Profile::default() }))
            },
            |preparations, _, _, _, launch| {
                *preparations += 1;
                Ok(Err(Ok(launch.launch)))
            },
        ), "next queued request");

        let outcome = ticket.poll().expect("promoted request must settle");
        let passed = match expected {
            Some(reason) => matches!(outcome, Err(error)
                if error.kind() == io::ErrorKind::PermissionDenied && error.to_string() == reason)
                && preparations == 0,
            None => matches!(outcome, Ok(launch) if launch.role == Role::Foreground && launch.spawn && !launch.network)
                && preparations == 1,
        };
        if !passed {
            failures.push((label, preparations));
        }
        assert!(starts.borrow().idle(), "{label} held the construction turn");
    }
    assert!(failures.is_empty(), "wrong launch outcome or preparation count: {failures:?}");
    assert!(!starts.borrow().outstanding());
}

fn slot_reuse_refuses_the_stale_start(drop_a: bool) {
    use crate::launch::{Launch, Profile};

    type Queue = Starts<Stage, Launch, Launch, Queued>;
    let world = World::new();
    let starts = Rc::new(RefCell::new(Queue::default()));
    let mut a = Some(Pair::new(9, "make"));
    let connection_a = a.as_mut().unwrap();
    let mut ticket_a = Queue::queue(&starts, capture_ordinary_start(connection_a, &world));
    connection_a.server.end_shutdown();
    if drop_a {
        drop(a.take());
    }

    let mut b = Pair::new(9, "make next");
    let mut ticket_b = Queue::queue(&starts, capture_ordinary_start(&mut b, &world));
    let mut preparations = Vec::new();
    let promote = |preparations: &mut Vec<String>, expected: &str| {
        assert!(Queue::promote_remote(
            &starts,
            Instant::now(),
            preparations,
            |_, command, terminal| {
                assert!(matches!(command, Command::Exec(text) if text == expected));
                assert!(terminal.is_none());
                Ok((Vec::new(), Profile { accounted: true, ..Profile::default() }))
            },
            |preparations, command, _, _, launch| {
                let Command::Exec(text) = command else { panic!("expected an exec") };
                preparations.push(text.clone());
                Ok(Ok((launch.launch, world.spawn.stage())))
            },
        ), "queued start should have the turn");
    };

    assert!(ticket_a.poll().is_none());
    promote(&mut preparations, "make");
    assert!(preparations.is_empty(), "A reached preparation");
    let error = ticket_a.poll().expect("A should settle").expect_err("A reached preparation");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(error.to_string(), "session context does not belong to the live connection");

    assert!(ticket_b.poll().is_none());
    promote(&mut preparations, "make next");
    let mut outcome_b = None;
    for _ in 0..100 {
        Queue::drive(&starts, |launch, started| started.map(|_| launch));
        if let Some(outcome) = ticket_b.poll() {
            outcome_b = Some(outcome);
            break;
        }
    }
    assert!(outcome_b.expect("B should settle").is_ok());
    assert_eq!(preparations, ["make next"]);
    assert!(!starts.borrow().outstanding());
    assert!(starts.borrow().idle());
}

#[test]
fn slot_reuse_refuses_retained_connection_start() {
    slot_reuse_refuses_the_stale_start(false);
}

#[test]
fn slot_reuse_refuses_dropped_connection_start() {
    slot_reuse_refuses_the_stale_start(true);
}

fn test_generation()->absd_fsd::generation::Generation{
    absd_fsd::generation::Generation{boot:[1;32],service:1,number:1}
}
#[test]
fn remote_fence_blocks_promotion_and_delivery_but_preserves_local_admission(){
    use crate::launch::{Source,Profile};
    use crate::session_owner::{Guarded,Reserved};
    use crate::conn::PendingStart;
    let world=World::new();
    let mut owner=absd_fsd::session::Owner::new(Some(test_generation()));
    let mut pair=Pair::new(1,"make");
    let Queued{command,reserved,..}=capture_ordinary_start(&mut pair,&world);
    let remote=Reserved::reserve(&mut owner,reserved.source).unwrap();
    let local=Reserved::reserve(&mut owner,Source::Console).unwrap();
    let starts=Rc::new(RefCell::new(Starts::<Stage,(),(),()>::default()));
    let ticket=Starts::queue(&starts,());
    let (id,())=Starts::promote(&starts,Instant::now(),crate::start_owner::WAIT_LIMIT).unwrap();
    Starts::refuse_as(&starts,id,Ok(()));
    let mut guarded=Guarded(remote.permit.clone(),ticket);
    assert!(owner.fence(test_generation()));
    assert!(guarded.poll().unwrap().is_err());
    assert!(remote.prepare(&command,Profile::default(),|_| -> io::Result<()> {panic!("late launch")}).is_err());
    local.prepare(&Command::Shell,Profile{accounted:true,..Profile::default()},|a|{
        assert_eq!(a.origin,crate::session_pool::Origin::Local);
        assert!(a.launch.accounted);
        a.permit.commit().unwrap();
        Ok(())
    }).unwrap();
}

#[test]
fn settlement_rebind_uses_the_existing_custody_and_orphan_owner() {
    let world = World::new();
    let mut answer = rebound(vec![112], None);
    answer.orphans_open = 1;
    let mut recovery = FakeRecovery::new(Ok(answer));
    let mut starts = world.spawn.starts.borrow_mut();
    let now = Instant::now();
    assert_eq!(starts.rebind_for_settlement(&mut recovery, now), Ok(()));
    assert!(starts.refusal().is_some());
    recovery.listed = false;
    recovery.recycle_ok = true;
    starts.maintain(&mut recovery, now);
    assert_eq!(recovery.calls, ["rebind", "custody", "orphans", "recycle"]);
    assert!(starts.refusal().is_none());
}
