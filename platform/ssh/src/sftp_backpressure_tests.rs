//! absd-coord #227: a pipelining SFTP client keeps the worker's stdin full
//! while the worker writes a long reply and reads no requests. A real
//! sunset client drives the real `Connection` through an `sftp` subsystem;
//! the child is the ABSD backend's pipe discipline over modelled kernel
//! pipes (1 KiB, at most 256 bytes per transfer), whose timed write on a
//! full pipe is the one-tick wait the native capture measured.
use super::*;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use sunset::{CliEvent, KeyType};

const PIPE: usize = 1024;
const TRANSFER: usize = 256;
const REQUEST: usize = 33;
/// More request bytes than the stdin pipe and one worker read hold (1280),
/// so stdin saturates. sunset's own client has a 1000-byte receive window,
/// and its server holds one input packet: request bytes sshd cannot absorb
/// park the client's window adjust behind unread channel data, which a
/// real OpenSSH client's 2 MiB window does not meet. 52 sits in the range
/// (40 to 60) that saturates without parking.
const REQUESTS: usize = 52;
const REPLY: usize = 4096;

#[derive(Default)]
struct Kernel {
    stdin: VecDeque<u8>,
    stdout: VecDeque<u8>,
    /// Worker: request bytes read, and reply bytes still to write.
    request: Vec<u8>,
    replying: usize,
    replied: usize,
    /// Timed writes made on a full stdin: each one a tick on ABSD.
    timed_waits: usize,
    /// Stdin writes attempted on a full pipe while output was waiting.
    saturated_attempts: usize,
    /// Output fragments read since the last stdin attempt, and the most
    /// between two attempts made on a saturated stdin (one bridge call).
    run: usize,
    longest_run: usize,
    /// `AbsdChild::output_moved`.
    moved: bool,
}

impl Kernel {
    /// The worker's turn (sshd sleeping): finish the reply before reading
    /// the next request, as `absd-sftp` does; stop when blocked.
    fn worker(&mut self) {
        loop {
            if self.replying > 0 {
                let room = PIPE - self.stdout.len();
                if room == 0 {
                    return;
                }
                let n = room.min(TRANSFER).min(self.replying);
                for _ in 0..n {
                    self.stdout.push_back(reply_byte(self.replied));
                    self.replied += 1;
                }
                self.replying -= n;
            } else if self.request.len() >= REQUEST {
                self.request.drain(..REQUEST);
                self.replying = REPLY;
            } else if self.stdin.is_empty() {
                return;
            } else {
                let n = self.stdin.len().min(TRANSFER);
                self.request.extend(self.stdin.drain(..n));
            }
        }
    }
}

fn reply_byte(i: usize) -> u8 {
    (i % 251) as u8
}

struct Worker(Rc<RefCell<Kernel>>);
impl SessionChild for Worker {
    fn read_stdout(&mut self, bytes: &mut [u8]) -> io::Result<Option<usize>> {
        let k = &mut *self.0.borrow_mut();
        let mut pipe = Some(());
        let info = [k.stdout.len() as u64, (PIPE - k.stdout.len()) as u64, 1, 1];
        let got = crate::pipe_read::read(
            &mut pipe,
            bytes,
            |_| Ok(info),
            |_, out| {
                let n = out.len().min(TRANSFER).min(k.stdout.len());
                for (o, b) in out.iter_mut().zip(k.stdout.drain(..n)) {
                    *o = b;
                }
                Ok(n)
            },
        );
        if matches!(got, Ok(Some(n)) if n > 0) {
            k.run += 1;
            k.moved = true;
        }
        got
    }
    fn read_stderr(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
        Ok(None)
    }
    fn write_stdin(&mut self, bytes: &[u8]) -> io::Result<Option<usize>> {
        let k = &mut *self.0.borrow_mut();
        let room = PIPE - k.stdin.len();
        if room == 0 && (k.replying > 0 || !k.stdout.is_empty()) {
            k.saturated_attempts += 1;
            k.longest_run = k.longest_run.max(k.run);
        }
        k.run = 0;
        let info = [k.stdin.len() as u64, room as u64, 1, 1];
        let piped = [k.stdout.len() as u64, (PIPE - k.stdout.len()) as u64, 1, 1];
        let mut moved = k.moved;
        let got = crate::pipe_write::stdin(
            &mut moved,
            || crate::pipe_write::holds(Ok(piped)),
            bytes,
            || Ok(info),
            |b| {
                if room == 0 {
                    k.timed_waits += 1;
                    return Err(-110);
                }
                let n = b.len().min(TRANSFER).min(room);
                k.stdin.extend(&b[..n]);
                Ok(n)
            },
        );
        k.moved = moved;
        got
    }
    fn close_stdin(&mut self) {}
    fn try_wait(&mut self) -> io::Result<Option<Exit>> {
        Ok(None)
    }
    fn terminate(&mut self) {}
}

struct Spawn(Option<Worker>);
impl Spawner for Spawn {
    type Child = Worker;
    fn machine_request(&mut self, _: MachineRequest) -> Result<String, String> {
        panic!("no machine request")
    }
    fn spawn(&mut self, command: &Command, _: Option<&Terminal>) -> io::Result<Worker> {
        assert!(matches!(command, Command::Sftp));
        Ok(self.0.take().expect("one sftp worker"))
    }
}

#[test]
fn saturated_worker_stdin_does_not_wait_and_drains_whole_pipe() {
    let kernel = Rc::new(RefCell::new(Kernel::default()));
    let host = SignKey::generate(KeyType::Ed25519, None).unwrap();
    let user = SignKey::generate(KeyType::Ed25519, None).unwrap();
    let PubKey::Ed25519(public) = user.pubkey() else {
        unreachable!()
    };
    let authorized = [public.key.0];
    let identity = Identity {
        host_key: &host,
        authorized: &authorized,
    };
    let limits = Limits {
        auth_timeout: Duration::from_secs(600),
        idle_timeout: Duration::from_secs(600),
        max_auth_failures: 3,
    };
    let mut spawner = Spawn(Some(Worker(kernel.clone())));
    let mut server = Connection::<Worker>::new(227, Instant::now());
    let mut client = sunset::Runner::new_client_owned();
    let requests = vec![b'r'; REQUEST * REQUESTS];
    let mut sent = 0;
    let mut received = Vec::new();
    let mut chan = None;
    let mut opened = false;
    let mut key = Some(user);
    let mut pumps = 0;
    while received.len() < REQUESTS * REPLY {
        pumps += 1;
        assert!(
            pumps < 20_000,
            "no progress: {} bytes received",
            received.len()
        );
        let mut authenticated = false;
        loop {
            match client.progress().unwrap() {
                Event::None => break,
                Event::Cli(CliEvent::Hostkey(h)) => h.accept().unwrap(),
                Event::Cli(CliEvent::Username(u)) => u.username("operator").unwrap(),
                Event::Cli(CliEvent::Password(p)) => p.skip().unwrap(),
                Event::Cli(CliEvent::Pubkey(p)) => match key.take() {
                    Some(k) => p.pubkey(k).unwrap(),
                    None => p.skip().unwrap(),
                },
                Event::Cli(CliEvent::Authenticated) => authenticated = true,
                Event::Cli(CliEvent::SessionOpened(mut o)) => {
                    o.subsystem("sftp").unwrap();
                    opened = true;
                }
                Event::Cli(CliEvent::Defunct) => panic!("client defunct"),
                _ => {}
            }
        }
        if authenticated {
            chan = Some(client.open_client_session().unwrap());
        }
        if let Some(c) = chan.as_ref().filter(|_| opened) {
            if sent < requests.len() {
                sent += client
                    .write_channel(c, ChanData::Normal, &requests[sent..])
                    .unwrap();
            }
            let mut buf = [0u8; 4096];
            loop {
                let n = client.read_channel(c, ChanData::Normal, &mut buf).unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
            }
        }
        let out = client.output_buf();
        if !out.is_empty() && server.wants_input() {
            let n = out.len();
            server.push_input(out, Instant::now());
            client.consume_output(n);
        }
        // Two pumps per child turn: `service` pumps again in its next round
        // after a send moved, before the child has run (one vCPU).
        for _ in 0..2 {
            server.pump(&mut spawner, &identity, &limits, Instant::now());
            assert!(server.end.is_none(), "connection ended: {:?}", server.end);
            while server.output_pending() {
                let n = client.input(server.output()).unwrap();
                if n == 0 {
                    break;
                }
                server.consume_output(n, Instant::now());
            }
        }
        kernel.borrow_mut().worker();
    }
    assert!(
        received
            .iter()
            .enumerate()
            .all(|(i, &b)| b == reply_byte(i))
    );
    let k = kernel.borrow();
    assert!(
        k.saturated_attempts > 0,
        "the scenario never saturated stdin"
    );
    assert_eq!(
        k.timed_waits, 0,
        "sshd waited on a full stdin with output pending"
    );
    // Bounded by the client's window as well as the pipe, so at least
    // two: the old bridge moved exactly one per call.
    assert!(
        k.longest_run >= 2,
        "one bridge call moved {} fragment",
        k.longest_run
    );
    drop(k);

    // Sanity, not a distinguishing check (the old timed write also ends in
    // "not now"): with stdin full, the worker stalled and no output, the
    // pump reports no progress, which is what lets the service loop idle.
    {
        let mut k = kernel.borrow_mut();
        let fill = PIPE - k.stdin.len();
        k.stdin.extend(std::iter::repeat_n(0, fill));
    }
    server.session.stdin.extend_from_slice(b"pending");
    let mut settled = false;
    for _ in 0..4 {
        if !server.pump(&mut spawner, &identity, &limits, Instant::now()) {
            settled = true;
            break;
        }
        while server.output_pending() {
            let n = client.input(server.output()).unwrap();
            server.consume_output(n, Instant::now());
        }
        while !matches!(client.progress().unwrap(), Event::None) {}
    }
    assert!(settled, "pump kept reporting progress with nothing to move");
    assert_eq!(kernel.borrow().timed_waits, 0);
}
