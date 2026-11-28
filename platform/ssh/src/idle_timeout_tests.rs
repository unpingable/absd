//! Real encrypted client/server and Connection pump; only child primitives and
//! time are controlled. No socket, process, credential file or wall-clock wait.
use super::*;
use std::cell::RefCell;
use std::rc::Rc;
use sunset::CliEvent;

#[derive(Default)]
struct State {
    request: Option<ControlRequest>,
    exit: Option<Exit>,
    controlled: bool,
    terminated: bool,
    output: Vec<u8>,
    spawned: u32,
    eof: bool,
    stdin_closed: bool,
    control_reply: Option<(u8, String)>,
}
struct Child(Rc<RefCell<State>>);
impl SessionChild for Child {
    // Keep streams open even after exit, as an inherited pipe can be. This
    // makes the post-exit idle bound observable before transport teardown.
    fn read_stdout(&mut self, bytes: &mut [u8]) -> io::Result<Option<usize>> {
        let mut state = self.0.borrow_mut();
        let n = bytes.len().min(state.output.len());
        if n == 0 { return Ok(state.eof.then_some(0)); }
        bytes[..n].copy_from_slice(&state.output[..n]);
        state.output.drain(..n);
        Ok(Some(n))
    }
    fn read_stderr(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { Ok(self.0.borrow().eof.then_some(0)) }
    fn write_stdin(&mut self, b: &[u8]) -> io::Result<Option<usize>> { Ok(Some(b.len())) }
    fn close_stdin(&mut self) { self.0.borrow_mut().stdin_closed = true; }
    fn try_wait(&mut self) -> io::Result<Option<Exit>> { Ok(self.0.borrow().exit) }
    fn terminate(&mut self) { self.0.borrow_mut().terminated = true; }
    fn has_input_controller(&self) -> bool { self.0.borrow().controlled }
    fn control_request(&mut self, _: Instant) -> Result<Option<ControlRequest>, String> {
        Ok(self.0.borrow_mut().request.take())
    }
    fn control_reply(&mut self, status: u8, text: &str) {
        self.0.borrow_mut().control_reply = Some((status, text.to_owned()));
    }
}
struct Spawn(Rc<RefCell<State>>);
impl Spawner for Spawn {
    type Child = Child;
    fn machine_request(&mut self, _: MachineRequest) -> Result<String, String> { panic!("not a machine request") }
    fn spawn(&mut self, _: &Command, _: Option<&Terminal>) -> io::Result<Child> {
        self.0.borrow_mut().spawned += 1;
        Ok(Child(self.0.clone()))
    }
    fn configuration_request(&mut self, origin: crate::config_owner::Origin, bytes: &[u8]) -> Result<String, String> {
        assert_eq!(origin.session, 234);
        assert!(matches!(crate::config_request::Request::decode(bytes)?, crate::config_request::Request::Try { .. }));
        Ok("configuration trial 2 persisted\n".into())
    }
}
struct Fixture {
    server: Connection<Child>,
    host: SignKey,
    authorized: [[u8; 32]; 1],
    spawn: Spawn,
    limits: Limits,
    start: Instant,
}
impl Fixture {
    fn pump(&mut self, seconds: u64) {
        let identity = Identity { host_key: &self.host, authorized: &self.authorized };
        self.server.pump(&mut self.spawn, &identity, &self.limits, self.start + Duration::from_secs(seconds));
    }
    fn mode(&mut self, mode: u8, seconds: u64) {
        self.spawn.0.borrow_mut().request = Some(ControlRequest::InputMode(mode, Vec::new()));
        self.pump(seconds);
    }
    fn alive(&self) {
        assert!(self.server.ended().is_none(), "unexpected end: {:?}", self.server.ended());
        assert!(!self.spawn.0.borrow().terminated, "live foreground was reclaimed");
    }
    fn idle_end(&self) { assert_eq!(self.server.ended(), Some("idle timeout")); }
    fn new(pty: bool, exec: bool, controlled: bool) -> Self {
        Self::new_session(pty, exec, controlled, false)
    }
    fn new_session(pty: bool, exec: bool, controlled: bool, sftp: bool) -> Self {
        Self::connected(pty, exec, controlled, sftp).0
    }
    fn connected(pty: bool, exec: bool, controlled: bool, sftp: bool) -> (Self, Runner<'static, sunset::Client>, ChanHandle) {
        let host = SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&[7; 32]));
        let user = SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&[8; 32]));
        let PubKey::Ed25519(public) = user.pubkey() else { unreachable!() };
        let start = Instant::now();
        let state = Rc::new(RefCell::new(State { controlled, ..State::default() }));
        let mut f = Self { server: Connection::new(234, start), host, authorized: [public.key.0],
            spawn: Spawn(state), limits: Limits { auth_timeout: Duration::from_secs(30),
                idle_timeout: Duration::from_secs(45), max_auth_failures: 3 }, start };
        let mut client = sunset::Runner::new_client_owned();
        let mut key = Some(user);
        let mut channel = None;
        for _ in 0..2000 {
            let mut authenticated = false;
            loop {
                match client.progress().unwrap() {
                    Event::None => break,
                    Event::Cli(CliEvent::Hostkey(h)) => h.accept().unwrap(),
                    Event::Cli(CliEvent::Username(u)) => u.username("operator").unwrap(),
                    Event::Cli(CliEvent::Password(p)) => p.skip().unwrap(),
                    Event::Cli(CliEvent::Pubkey(p)) => match key.take() { Some(k) => p.pubkey(k).unwrap(), None => p.skip().unwrap() },
                    Event::Cli(CliEvent::Authenticated) => authenticated = true,
                    Event::Cli(CliEvent::SessionOpened(mut o)) => {
                        if pty { o.pty(sunset::Pty { term: "xterm".try_into().unwrap(), cols: 80, rows: 24,
                            width: 0, height: 0, modes: Default::default() }).unwrap(); }
                        if sftp { o.subsystem("sftp").unwrap(); }
                        else if exec { o.exec("silent-command").unwrap(); }
                        else { o.shell().unwrap(); }
                    }
                    Event::Cli(CliEvent::Defunct) => panic!("client defunct"),
                    _ => {}
                }
            }
            if authenticated { channel = Some(client.open_client_session().unwrap()); }
            let out = client.output_buf();
            if !out.is_empty() && f.server.wants_input() {
                let n = out.len(); f.server.push_input(out, start); client.consume_output(n);
            }
            f.pump(0);
            f.alive();
            while f.server.output_pending() {
                let n = client.input(f.server.output()).unwrap();
                if n == 0 { break; }
                f.server.consume_output(n, start);
            }
            if f.server.session.child.is_some() {
                assert_eq!(f.server.session.tty.is_some(), pty);
                assert_eq!(f.server.session.exec, exec || sftp);
                return (f, client, channel.unwrap());
            }
        }
        panic!("SSH session never started");
    }
}

#[test]
fn configuration_reply_flushes_stdout_eof_status_and_close_before_tcp_retirement() {
    let (mut f, mut client, channel) = Fixture::connected(false, true, false, false);
    let request = crate::config_request::Request::Try {
        revision: 1, component: 1, seconds: 5, bytes: b"port 2222\n".to_vec(),
    };
    f.spawn.0.borrow_mut().request = Some(ControlRequest::Configuration(request.encode()));
    f.pump(0);
    let (status, text) = f.spawn.0.borrow_mut().control_reply.take().unwrap();
    assert_eq!((status, text.as_str()), (0, "configuration trial 2 persisted\n"));
    let deadline = f.start + Duration::from_secs(2);
    f.server.begin_configuration_reply_drain();
    assert!(f.spawn.0.borrow().stdin_closed);
    f.alive();
    assert_eq!(f.server.configuration_reply_retirement(f.start, deadline), ConfigurationReplyRetirement::Wait);
    {
        let mut child = f.spawn.0.borrow_mut();
        child.output = text.into_bytes();
        child.exit = Some(Exit::Code(0));
        child.eof = true;
    }
    let mut stdout = Vec::new();
    let mut exit = None;
    for _ in 0..256 {
        f.pump(1);
        if f.server.output_pending() {
            assert_eq!(f.server.configuration_reply_retirement(f.start, deadline), ConfigurationReplyRetirement::Wait);
            let bytes = f.server.output();
            let n = client.input(&bytes[..bytes.len().min(3)]).unwrap();
            f.server.consume_output(n, f.start + Duration::from_secs(1));
        }
        if client.read_channel_ready().is_some() {
            let mut bytes = [0u8; 32];
            let n = client.read_channel(&channel, ChanData::Normal, &mut bytes).unwrap();
            stdout.extend_from_slice(&bytes[..n]);
        }
        let status = match client.progress().unwrap() {
            Event::Cli(CliEvent::SessionExit(sunset::CliSessionExit::Status(code))) => Some(code),
            _ => None,
        };
        if let Some(code) = status {
            assert_eq!(stdout, b"configuration trial 2 persisted\n");
            assert!(client.is_channel_eof(&channel));
            assert!(exit.replace(code).is_none());
        }
        if client.is_channel_closed(&channel) {
            assert_eq!(exit, Some(0));
            assert_eq!(f.server.configuration_reply_retirement(f.start, deadline), ConfigurationReplyRetirement::Graceful);
            return;
        }
    }
    panic!("initiating command did not close: stdout={stdout:?} exit={exit:?}");
}

#[test]
fn configuration_reply_wait_is_bounded_when_the_child_or_peer_stalls() {
    let mut f = Fixture::new(false, true, false);
    let deadline = f.start + Duration::from_secs(2);
    f.server.begin_configuration_reply_drain();
    assert_eq!(f.server.configuration_reply_retirement(f.start, deadline), ConfigurationReplyRetirement::Wait);
    assert_eq!(f.server.configuration_reply_retirement(deadline, deadline), ConfigurationReplyRetirement::Abort);
    f.server.end_configuration_transition();
    assert!(f.spawn.0.borrow().terminated);

    let mut f = Fixture::new(false, true, false);
    f.server.begin_configuration_reply_drain();
    f.server.input_closed(InputClose::Eof);
    f.pump(0);
    assert!(f.server.ended().is_some());
    assert_eq!(f.server.configuration_reply_retirement(f.start, deadline), ConfigurationReplyRetirement::Graceful);
}

#[test]
fn silent_exec_survives_multiple_idle_bounds_with_and_without_pty() {
    for pty in [false, true] {
        let mut f = Fixture::new(pty, true, false);
        for second in [44, 45, 46, 90, 180] {
            f.pump(second); f.alive();
            assert!(f.server.deadline(&f.limits) > f.start + Duration::from_secs(second));
        }
    }
}
#[test]
fn controlled_prompt_and_continuation_still_expire_at_the_exact_idle_bound() {
    for mode in [1, 2] {
        let mut f = Fixture::new(true, false, true);
        f.mode(mode, 0); f.pump(44); f.alive();
        f.pump(45); f.idle_end();
        assert!(f.spawn.0.borrow().terminated, "idle shell must still be reaped");
    }
}
#[test]
fn silent_controlled_foreground_restarts_clock_at_return_to_prompt() {
    for pty in [false, true] {
        let mut f = Fixture::new(pty, false, true);
        f.mode(1, 0); f.mode(3, 1); f.mode(0, 1);
        f.pump(90); f.alive();
        f.mode(1, 180); f.alive();
        f.pump(224); f.alive();
        f.pump(225); f.idle_end();
    }
}
#[test]
fn direct_exit_on_the_old_deadline_gets_a_full_new_idle_window() {
    for pty in [false, true] {
        let mut f = Fixture::new(pty, true, false);
        f.spawn.0.borrow_mut().exit = Some(Exit::Code(0));
        f.pump(45); f.alive();
        assert_eq!(f.server.session.exit, Some(Exit::Code(0)));
        f.pump(89); f.alive();
        f.pump(90); f.idle_end();
        assert!(!f.spawn.0.borrow().terminated, "already exited child must not be killed");
    }
}
#[test]
fn prompt_return_on_the_old_deadline_gets_a_full_new_idle_window() {
    let mut f = Fixture::new(true, false, true);
    f.mode(0, 0); f.mode(1, 45); f.alive();
    f.pump(89); f.alive(); f.pump(90); f.idle_end();
}
#[test]
fn unauthenticated_peer_still_expires_at_the_login_grace_bound() {
    let mut f = Fixture::new(false, true, false);
    f.server = Connection::new(235, f.start);
    f.pump(29); assert!(f.server.ended().is_none()); f.pump(30);
    assert_eq!(f.server.ended(), Some("authentication timeout"));
}


#[test]
fn idle_sftp_still_expires_at_the_traffic_bound() {
    let mut f = Fixture::new_session(false, false, false, true);
    f.pump(44); f.alive();
    f.pump(45); f.idle_end();
    assert!(f.spawn.0.borrow().terminated);
}
#[test]
fn sftp_output_moves_the_deadline_then_silence_expires() {
    let mut f = Fixture::new_session(false, false, false, true);
    for second in [44, 88, 132] {
        f.spawn.0.borrow_mut().output.extend_from_slice(b"transfer");
        f.pump(second); f.alive();
        assert!(f.spawn.0.borrow().output.is_empty(), "real bridge must consume the payload");
        assert_eq!(f.server.deadline(&f.limits), f.start + Duration::from_secs(second + 45));
    }
    f.pump(176); f.alive();
    f.pump(177); f.idle_end();
}
#[test]
fn uncontrolled_linux_shell_keeps_its_existing_idle_policy() {
    for pty in [false, true] {
        let mut f = Fixture::new(pty, false, false);
        f.pump(44); f.alive(); f.pump(45); f.idle_end();
    }
}
#[test]
fn read_ack_then_continuation_restarts_the_idle_clock() {
    let mut f = Fixture::new(true, false, true);
    f.mode(1, 0); f.mode(3, 40); f.mode(2, 45); f.alive();
    f.pump(89); f.alive(); f.pump(90); f.idle_end();
}
#[test]
fn recovery_input_wait_still_expires() {
    let mut f = Fixture::new(true, false, true);
    f.mode(4, 0); f.pump(44); f.alive(); f.pump(45); f.idle_end();
}

/// #134 authorization evidence: a real sunset client that has finished key
/// exchange but not authentication opens a session channel and asks for a
/// shell. The server must refuse the session packets (sunset accepts the
/// `Sess` category only once authenticated), so no shell, and therefore no
/// session control channel that could carry SERVICE, ever exists.
#[test]
fn a_session_opened_before_authentication_never_gets_a_shell_or_control_channel() {
    let host = SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&[7; 32]));
    // The client's key is not the authorized one, so authentication never succeeds.
    let user = SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&[8; 32]));
    let start = Instant::now();
    let state = Rc::new(RefCell::new(State::default()));
    let mut f = Fixture { server: Connection::new(235, start), host, authorized: [[9; 32]],
        spawn: Spawn(state), limits: Limits { auth_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(45), max_auth_failures: 3 }, start };
    let mut client = sunset::Runner::new_client_owned();
    let mut key = Some(user);
    let mut opened_early = false;
    let mut shell_asked = false;
    for _ in 0..2000 {
        let mut in_auth = false;
        loop {
            let event = match client.progress() {
                Ok(event) => event,
                Err(_) => break,
            };
            match event {
                Event::None => break,
                Event::Cli(CliEvent::Hostkey(h)) => h.accept().unwrap(),
                Event::Cli(CliEvent::Username(u)) => { u.username("operator").unwrap(); in_auth = true; }
                Event::Cli(CliEvent::Password(p)) => p.skip().unwrap(),
                Event::Cli(CliEvent::Pubkey(p)) => { in_auth = true; match key.take() { Some(k) => p.pubkey(k).unwrap(), None => p.skip().unwrap() } }
                Event::Cli(CliEvent::Authenticated) => panic!("an unauthorized key authenticated"),
                Event::Cli(CliEvent::SessionOpened(mut o)) => { o.shell().unwrap(); shell_asked = true; }
                Event::Cli(CliEvent::Defunct) => break,
                _ => {}
            }
        }
        // Past key exchange, before authentication: open the session now.
        if in_auth && !opened_early {
            client.open_client_session().unwrap();
            opened_early = true;
        }
        let out = client.output_buf();
        if !out.is_empty() && f.server.wants_input() {
            let n = out.len(); f.server.push_input(out, start); client.consume_output(n);
        }
        f.pump(0);
        assert!(f.server.session.child.is_none(), "a pre-auth session got a child");
        while f.server.output_pending() {
            let n = client.input(f.server.output()).unwrap_or_default();
            if n == 0 { break; }
            f.server.consume_output(n, start);
        }
        if f.server.ended().is_some() { break; }
    }
    assert!(opened_early, "the client never reached authentication");
    assert!(!shell_asked, "the server confirmed a pre-auth session channel");
    assert!(!f.server.is_authenticated());
    assert_eq!(f.spawn.0.borrow().spawned, 0, "nothing was started, so no control channel exists");
    assert!(f.server.session.child.is_none());
    // The refusal is sunset's pre-auth gate, not an accident of pacing.
    assert_eq!(f.server.ended(), Some("protocol: SSHProto"));
}
