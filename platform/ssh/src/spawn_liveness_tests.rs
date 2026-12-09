//! #234: actual encrypted Connection pumps (and, for the liveness cases, a
//! loopback listener). Only the child-start primitive is controlled; no
//! guest, process or credential file is used.
use super::*;
use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::rc::Rc;
use std::sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}, mpsc};
use sunset::CliEvent;

// ---- Part A: one stalled start, the listener and another session ------

struct Child { available: Arc<AtomicBool>, existing: bool, sent: bool }
impl SessionChild for Child {
    fn read_stdout(&mut self, bytes: &mut [u8]) -> io::Result<Option<usize>> {
        if self.existing && !self.sent && self.available.load(Ordering::SeqCst) {
            bytes[..6].copy_from_slice(b"alive\n"); self.sent = true; return Ok(Some(6));
        }
        Ok(None)
    }
    fn read_stderr(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { Ok(None) }
    fn write_stdin(&mut self, bytes: &[u8]) -> io::Result<Option<usize>> { Ok(Some(bytes.len())) }
    fn close_stdin(&mut self) {}
    fn try_wait(&mut self) -> io::Result<Option<Exit>> { Ok(None) }
    fn terminate(&mut self) {}
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// The pre-#234 shape: the start primitive itself waits (the control).
    Synchronous,
    /// Admitted at once; construction completes in later non-waiting polls.
    Pending,
    /// The negative control: the same wait split into short blocking polls.
    ChunkedBlocking,
}
struct Gate { released: Arc<AtomicBool>, available: Arc<AtomicBool>, chunk: Duration }
impl PendingStart<Child> for Gate {
    fn poll(&mut self) -> Option<io::Result<Child>> {
        if !self.chunk.is_zero() { std::thread::sleep(self.chunk); }
        self.released.load(Ordering::SeqCst).then(|| Ok(Child { available: self.available.clone(), existing: false, sent: false }))
    }
    fn cancel(&mut self) -> Cancelled { Cancelled::Retired }
}
struct Spawn {
    mode: Mode, available: Arc<AtomicBool>, released: Arc<AtomicBool>,
    entered: mpsc::Sender<()>, release: mpsc::Receiver<()>,
}
impl Spawner for Spawn {
    type Child = Child;
    fn machine_request(&mut self, _: MachineRequest) -> Result<String, String> { panic!("not requested") }
    fn spawn(&mut self, command: &Command, _: Option<&Terminal>) -> io::Result<Child> {
        let existing = matches!(command, Command::Exec(text) if text == "existing");
        if !existing {
            self.entered.send(()).unwrap();
            self.release.recv_timeout(Duration::from_secs(5)).map_err(io::Error::other)?;
        }
        Ok(Child { available: self.available.clone(), existing, sent: false })
    }
    fn start(&mut self, command: &Command, terminal: Option<&Terminal>, _: crate::launch::RemoteSession) -> io::Result<Start<Child>> {
        let existing = matches!(command, Command::Exec(text) if text == "existing");
        if existing || self.mode == Mode::Synchronous { return self.spawn(command, terminal).map(Start::Ready); }
        self.entered.send(()).unwrap();
        let chunk = if self.mode == Mode::ChunkedBlocking { Duration::from_millis(120) } else { Duration::ZERO };
        Ok(Start::Pending(Box::new(Gate { released: self.released.clone(), available: self.available.clone(), chunk })))
    }
}
struct Pair {
    server: Connection<Child>, client: Runner<'static, sunset::Client>,
    key: Option<SignKey>, channel: Option<ChanHandle>, command: &'static str, opened: bool,
}
impl Pair {
    fn new(id: u64, command: &'static str, now: Instant) -> Self {
        Self { server: Connection::new(id, now), client: Runner::new_client_owned(),
            key: Some(SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&[8;32]))),
            channel: None, command, opened: false }
    }
    fn step(&mut self, spawn: &mut Spawn, identity: &Identity, limits: &Limits, delivered: &AtomicBool) {
        let mut authenticated = false;
        loop {
            match self.client.progress().unwrap() {
                Event::None => break,
                Event::Cli(CliEvent::Hostkey(h)) => h.accept().unwrap(),
                Event::Cli(CliEvent::Username(u)) => u.username("operator").unwrap(),
                Event::Cli(CliEvent::Password(p)) => p.skip().unwrap(),
                Event::Cli(CliEvent::Pubkey(p)) => match self.key.take() { Some(k) => p.pubkey(k).unwrap(), None => p.skip().unwrap() },
                Event::Cli(CliEvent::Authenticated) => authenticated = true,
                Event::Cli(CliEvent::SessionOpened(mut o)) => { o.exec(self.command).unwrap(); self.opened = true; },
                Event::Cli(CliEvent::Defunct) => panic!("client defunct"),
                _ => {}
            }
        }
        if authenticated { self.channel = Some(self.client.open_client_session().unwrap()); }
        let bytes = self.client.output_buf();
        if !bytes.is_empty() && self.server.wants_input() {
            let n = bytes.len(); self.server.push_input(bytes, Instant::now()); self.client.consume_output(n);
        }
        self.server.pump(spawn, identity, limits, Instant::now());
        assert!(self.server.ended().is_none(), "connection ended: {:?}", self.server.ended());
        while self.server.output_pending() {
            let n = self.client.input(self.server.output()).unwrap();
            if n == 0 { break; } self.server.consume_output(n, Instant::now());
        }
        if let Some(channel) = self.channel.as_ref().filter(|_| self.opened) {
            let mut bytes = [0; 64];
            let n = self.client.read_channel(channel, ChanData::Normal, &mut bytes).unwrap();
            if n > 0 { assert_eq!(&bytes[..n], b"alive\n"); delivered.store(true, Ordering::SeqCst); }
        }
    }
}
struct Observed { listener_held: bool, session_held: bool, longest_pass: Duration, pending_installed: bool }

/// The loop owner of the RED (11-16): an existing session, a second whose
/// start is held, and new TCP peers, all served by one thread.
fn observe(mode: Mode) -> Observed {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap(); listener.set_nonblocking(true).unwrap();
    let available = Arc::new(AtomicBool::new(false));
    let delivered = Arc::new(AtomicBool::new(false));
    let released = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let longest = Arc::new(Mutex::new(Duration::ZERO));
    let installed = Arc::new(AtomicBool::new(false));
    let (entered_tx, entered_rx) = mpsc::channel(); let (release_tx, release_rx) = mpsc::channel();
    let (worker_available, worker_delivered, worker_stop, worker_released, worker_longest, worker_installed) =
        (available.clone(), delivered.clone(), stop.clone(), released.clone(), longest.clone(), installed.clone());
    let worker = std::thread::spawn(move || {
        let host = SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&[7;32]));
        let user = SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&[8;32]));
        let PubKey::Ed25519(public) = user.pubkey() else { unreachable!() };
        let authorized = [public.key.0]; let identity = Identity {host_key: &host, authorized: &authorized};
        let limits = Limits {auth_timeout: Duration::from_secs(30), idle_timeout: Duration::from_secs(45), max_auth_failures: 3};
        let mut spawn = Spawn {mode, available: worker_available, released: worker_released, entered: entered_tx, release: release_rx};
        let mut existing = Pair::new(1, "existing", Instant::now());
        for _ in 0..2000 { existing.step(&mut spawn, &identity, &limits, &worker_delivered); if existing.server.child_mut().is_some() { break; } }
        assert!(existing.server.child_mut().is_some());
        let mut pending = Pair::new(2, "pending", Instant::now());
        while !worker_stop.load(Ordering::SeqCst) {
            let pass = Instant::now();
            if let Ok((mut socket, _)) = listener.accept() {
                let mut fresh = Connection::<Child>::new(3, Instant::now());
                fresh.pump(&mut spawn, &identity, &limits, Instant::now());
                assert!(fresh.output().starts_with(b"SSH-2.0-")); socket.write_all(fresh.output()).unwrap();
            }
            existing.step(&mut spawn, &identity, &limits, &worker_delivered);
            pending.step(&mut spawn, &identity, &limits, &worker_delivered);
            if pending.server.child_mut().is_some() { worker_installed.store(true, Ordering::SeqCst); }
            let took = pass.elapsed();
            let mut longest = worker_longest.lock().unwrap(); if took > *longest { *longest = took; } drop(longest);
            std::thread::yield_now();
        }
    });
    entered_rx.recv_timeout(Duration::from_secs(5)).expect("actual session start was not reached");
    *longest.lock().unwrap() = Duration::ZERO;
    available.store(true, Ordering::SeqCst);
    let mut client = TcpStream::connect_timeout(&address, Duration::from_secs(1)).unwrap();
    client.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    let mut banner = [0; 256];
    let listener_held = client.read(&mut banner).is_ok_and(|n| banner[..n].starts_with(b"SSH-2.0-"));
    let session_end = Instant::now() + Duration::from_millis(300);
    while !delivered.load(Ordering::SeqCst) && Instant::now() < session_end { std::thread::yield_now(); }
    let session_held = delivered.load(Ordering::SeqCst);
    let longest_pass = *longest.lock().unwrap();
    // Always release and reconcile the original worker before reporting.
    released.store(true, Ordering::SeqCst); release_tx.send(()).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let listener_after = listener_held || client.read(&mut banner).is_ok_and(|n| banner[..n].starts_with(b"SSH-2.0-"));
    let end = Instant::now() + Duration::from_secs(3);
    while !(delivered.load(Ordering::SeqCst) && (mode == Mode::Synchronous || installed.load(Ordering::SeqCst))) && Instant::now() < end { std::thread::yield_now(); }
    stop.store(true, Ordering::SeqCst); worker.join().unwrap();
    assert!(listener_after && delivered.load(Ordering::SeqCst), "control did not resume after release");
    Observed { listener_held, session_held, longest_pass, pending_installed: installed.load(Ordering::SeqCst) }
}

/// No loop pass may take this long while a start is pending.
const PASS_BOUND: Duration = Duration::from_millis(60);

#[test]
fn pending_spawn_keeps_listener_and_existing_session_live() {
    let seen = observe(Mode::Pending);
    eprintln!("while start held: listener={} existing_session={} longest_pass={:?}", seen.listener_held, seen.session_held, seen.longest_pass);
    assert!(seen.listener_held && seen.session_held, "one pending start stalled the listener or an existing session");
    assert!(seen.longest_pass < PASS_BOUND, "a loop pass took {:?} while a start was pending", seen.longest_pass);
    assert!(seen.pending_installed, "the released start never installed its child");
}

#[test]
fn synchronous_start_control_still_shows_the_stall() {
    let seen = observe(Mode::Synchronous);
    assert!(!(seen.listener_held && seen.session_held), "the detector no longer sees a held synchronous start");
}

#[test]
fn splitting_the_wait_into_short_blocking_polls_is_detected() {
    let seen = observe(Mode::ChunkedBlocking);
    assert!(seen.longest_pass >= PASS_BOUND, "chunked blocking polls passed the bound: {:?}", seen.longest_pass);
}

// ---- Part B: what a pending start does to its own session -------------

#[derive(Default)]
struct JobState {
    /// None: pending. Some(Ok): ready. Some(Err(kind)): refused after admission.
    outcome: Option<Result<(), io::ErrorKind>>,
    cancels: usize,
    cancel_reply: Option<Cancelled>,
    stdin: Vec<u8>,
    resized: Vec<(u32, u32)>,
    admitted: usize,
}
struct Job(Rc<RefCell<JobState>>, bool);
impl PendingStart<Recorder> for Job {
    fn poll(&mut self) -> Option<io::Result<Recorder>> {
        if self.1 { return None; }
        let outcome = self.0.borrow().outcome?;
        self.1 = true;
        Some(outcome.map(|()| Recorder(self.0.clone())).map_err(|kind| io::Error::new(kind, "file server refused")))
    }
    fn cancel(&mut self) -> Cancelled {
        let mut state = self.0.borrow_mut(); state.cancels += 1; state.cancel_reply.unwrap_or(Cancelled::Retired)
    }
}
struct Recorder(Rc<RefCell<JobState>>);
impl SessionChild for Recorder {
    fn read_stdout(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { Ok(None) }
    fn read_stderr(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { Ok(None) }
    fn write_stdin(&mut self, bytes: &[u8]) -> io::Result<Option<usize>> { self.0.borrow_mut().stdin.extend_from_slice(bytes); Ok(Some(bytes.len())) }
    fn close_stdin(&mut self) {}
    fn try_wait(&mut self) -> io::Result<Option<Exit>> { Ok(None) }
    fn terminate(&mut self) {}
    fn terminal_changed(&mut self, terminal: &Terminal) -> io::Result<()> {
        self.0.borrow_mut().resized.push((terminal.size.columns, terminal.size.rows)); Ok(())
    }
}
struct Starter(Rc<RefCell<JobState>>);
impl Spawner for Starter {
    type Child = Recorder;
    fn machine_request(&mut self, _: MachineRequest) -> Result<String, String> { panic!("not requested") }
    fn spawn(&mut self, _: &Command, _: Option<&Terminal>) -> io::Result<Recorder> { panic!("a pending backend never spawns synchronously") }
    fn start(&mut self, _: &Command, _: Option<&Terminal>, _: crate::launch::RemoteSession) -> io::Result<Start<Recorder>> {
        self.0.borrow_mut().admitted += 1;
        Ok(Start::Pending(Box::new(Job(self.0.clone(), false))))
    }
}
#[derive(Clone, Copy)]
enum Ask { Exec, Shell, Sftp }
struct Session {
    server: Connection<Recorder>, client: Runner<'static, sunset::Client>, channel: Option<ChanHandle>,
    spawn: Starter, host: SignKey, authorized: [[u8; 32]; 1], limits: Limits, start: Instant,
    stdout: Vec<u8>, stderr: Vec<u8>, status: Option<u32>,
}
impl Session {
    fn open(pty: bool, ask: Ask) -> Self {
        let host = SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&[7; 32]));
        let user = SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&[8; 32]));
        let PubKey::Ed25519(public) = user.pubkey() else { unreachable!() };
        let start = Instant::now();
        let mut s = Session { server: Connection::new(234, start), client: Runner::new_client_owned(), channel: None,
            spawn: Starter(Rc::new(RefCell::new(JobState::default()))), host, authorized: [public.key.0],
            limits: Limits { auth_timeout: Duration::from_secs(30), idle_timeout: Duration::from_secs(45), max_auth_failures: 3 },
            start, stdout: vec![], stderr: vec![], status: None };
        let mut key = Some(user);
        for _ in 0..2000 {
            s.exchange(&mut key, pty, ask);
            if s.server.session.pending.is_some() { assert!(s.channel.is_some()); return s; }
        }
        panic!("start was never admitted");
    }
    fn exchange(&mut self, key: &mut Option<SignKey>, pty: bool, ask: Ask) {
        let mut authenticated = false;
        loop {
            match self.client.progress().unwrap() {
                Event::None => break,
                Event::Cli(CliEvent::Hostkey(h)) => h.accept().unwrap(),
                Event::Cli(CliEvent::Username(u)) => u.username("operator").unwrap(),
                Event::Cli(CliEvent::Password(p)) => p.skip().unwrap(),
                Event::Cli(CliEvent::Pubkey(p)) => match key.take() { Some(k) => p.pubkey(k).unwrap(), None => p.skip().unwrap() },
                Event::Cli(CliEvent::Authenticated) => authenticated = true,
                Event::Cli(CliEvent::SessionOpened(mut o)) => {
                    if pty { o.pty(sunset::Pty { term: "xterm".try_into().unwrap(), cols: 80, rows: 24, width: 0, height: 0, modes: Default::default() }).unwrap(); }
                    match ask { Ask::Exec => o.exec("make all").unwrap(), Ask::Shell => o.shell().unwrap(), Ask::Sftp => o.subsystem("sftp").unwrap() }
                }
                Event::Cli(CliEvent::SessionExit(sunset::CliSessionExit::Status(code))) => self.status = Some(code),
                Event::Cli(CliEvent::Defunct) => panic!("client defunct"),
                _ => {}
            }
        }
        if authenticated { self.channel = Some(self.client.open_client_session().unwrap()); }
        let out = self.client.output_buf();
        if !out.is_empty() && self.server.wants_input() {
            let n = out.len(); self.server.push_input(out, self.start); self.client.consume_output(n);
        }
        let identity = Identity { host_key: &self.host, authorized: &self.authorized };
        self.server.pump(&mut self.spawn, &identity, &self.limits, self.start);
        while self.server.output_pending() {
            let n = self.client.input(self.server.output()).unwrap();
            if n == 0 { break; } self.server.consume_output(n, self.start);
        }
        if let Some(channel) = self.channel.as_ref() {
            let mut bytes = [0; 512];
            while let Ok(n) = self.client.read_channel(channel, ChanData::Normal, &mut bytes) { if n == 0 { break; } self.stdout.extend_from_slice(&bytes[..n]); }
            while let Ok(n) = self.client.read_channel(channel, ChanData::Stderr, &mut bytes) { if n == 0 { break; } self.stderr.extend_from_slice(&bytes[..n]); }
        }
    }
    fn run(&mut self, rounds: usize) { for _ in 0..rounds { self.exchange(&mut None, false, Ask::Exec); } }
    fn send(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        for _ in 0..1000 {
            if rest.is_empty() { return; }
            if let Ok(n) = self.client.write_channel(self.channel.as_ref().unwrap(), ChanData::Normal, rest) { rest = &rest[n..]; }
            self.run(1);
        }
        panic!("client could not send");
    }
    fn closed(&self) -> bool { self.channel.as_ref().is_some_and(|c| self.client.is_channel_closed(c)) }
}

#[test]
fn late_refusal_of_an_admitted_start_reports_stderr_status_126_and_closes() {
    for (ask, word) in [(Ask::Exec, "make"), (Ask::Shell, "shell"), (Ask::Sftp, "sftp")] {
        let mut s = Session::open(false, ask);
        s.run(5); assert!(s.server.session.pending.is_some() && s.status.is_none());
        s.spawn.0.borrow_mut().outcome = Some(Err(io::ErrorKind::TimedOut));
        s.run(50);
        let text = String::from_utf8_lossy(&s.stderr).into_owned();
        assert!(text.starts_with(&format!("sshd: {word}: ")), "{text:?}");
        assert_eq!(s.status, Some(126)); assert!(s.closed(), "channel left open");
        assert!(s.server.session.child.is_none() && s.server.session.pending.is_none());
    }
}

#[test]
fn input_sent_while_pending_reaches_the_child_once_in_order_within_one_chunk() {
    let mut s = Session::open(false, Ask::Exec);
    let bytes: Vec<u8> = (0..3 * CHUNK).map(|n| (n % 251) as u8).collect();
    let mut offset = 0;
    for _ in 0..200 {
        if offset < bytes.len() && let Ok(n) = s.client.write_channel(s.channel.as_ref().unwrap(), ChanData::Normal, &bytes[offset..]) { offset += n; }
        s.run(1);
        assert!(s.server.session.stdin.len() <= CHUNK, "buffered {} bytes", s.server.session.stdin.len());
    }
    assert!(s.server.session.pending.is_some()); assert!(s.spawn.0.borrow().stdin.is_empty());
    s.spawn.0.borrow_mut().outcome = Some(Ok(()));
    for _ in 0..400 {
        if offset < bytes.len() && let Ok(n) = s.client.write_channel(s.channel.as_ref().unwrap(), ChanData::Normal, &bytes[offset..]) { offset += n; }
        s.run(1);
    }
    assert_eq!(s.spawn.0.borrow().stdin, bytes, "input lost, duplicated or reordered");
}

#[test]
fn input_typed_on_a_terminal_while_pending_is_echoed_and_delivered_once() {
    let mut s = Session::open(true, Ask::Shell);
    s.send(b"ls\r"); s.run(5);
    assert!(s.stdout.ends_with(b"ls\r\n"), "no echo while pending: {:?}", String::from_utf8_lossy(&s.stdout));
    s.spawn.0.borrow_mut().outcome = Some(Ok(())); s.run(20);
    assert_eq!(s.spawn.0.borrow().stdin, b"ls\n");
}

#[test]
fn resize_while_pending_reaches_the_child_once_with_the_last_size() {
    let mut s = Session::open(true, Ask::Shell);
    for (cols, rows) in [(100, 30), (132, 43)] {
        s.client.term_window_change(s.channel.as_ref().unwrap(), &sunset::packets::WinChange { cols, rows, width: 0, height: 0 }).unwrap(); s.run(5);
    }
    assert!(s.spawn.0.borrow().resized.is_empty());
    s.spawn.0.borrow_mut().outcome = Some(Ok(())); s.run(10);
    assert_eq!(s.spawn.0.borrow().resized, vec![(132, 43)]);
}

#[test]
fn interrupt_while_pending_cancels_and_names_the_outcome() {
    for (reply, text) in [(Cancelled::Retired, "session start cancelled\r\n"),
        (Cancelled::Pending, "its retirement is in progress\r\n"),
        (Cancelled::Uncertain, "outcome uncertain: the file server has not answered\r\n")] {
        let mut s = Session::open(true, Ask::Exec);
        s.spawn.0.borrow_mut().cancel_reply = Some(reply);
        s.send(b"\x03"); s.run(20);
        assert_eq!(s.spawn.0.borrow().cancels, 1);
        assert!(String::from_utf8_lossy(&s.stderr).ends_with(text), "{:?}", String::from_utf8_lossy(&s.stderr));
        assert_eq!(s.status, Some(130)); assert!(s.closed());
        // A completion arriving later is never installed.
        s.spawn.0.borrow_mut().outcome = Some(Ok(())); s.run(5);
        assert!(s.server.session.child.is_none());
    }
}

#[test]
fn every_end_of_a_pending_session_cancels_its_start_once() {
    let mut s = Session::open(false, Ask::Exec);
    // sunset's client cannot send a channel close; the peer closing its
    // connection is the same end through finish().
    s.server.input_closed(InputClose::Eof); s.run(10);
    assert!(s.server.ended().is_some()); assert_eq!(s.spawn.0.borrow().cancels, 1, "peer closed");
    let mut s = Session::open(false, Ask::Shell);
    s.server.force_end(); s.run(5);
    assert_eq!(s.spawn.0.borrow().cancels, 1, "shutdown grace");
    let mut s = Session::open(false, Ask::Sftp);
    s.server.begin_shutdown("going down"); assert_eq!(s.spawn.0.borrow().cancels, 1, "shutdown");
    let s = Session::open(false, Ask::Exec);
    let state = s.spawn.0.clone(); drop(s);
    assert_eq!(state.borrow().cancels, 1, "connection dropped");
    let mut s = Session::open(false, Ask::Exec);
    s.server.pump(&mut Starter(s.spawn.0.clone()), &Identity { host_key: &s.host, authorized: &s.authorized }, &s.limits, s.start + Duration::from_secs(46));
    assert_eq!(s.spawn.0.borrow().cancels, 0, "a pending start is not idle");
    s.spawn.0.borrow_mut().outcome = Some(Ok(())); s.run(5); assert!(s.server.session.child.is_some());
}
