//! #234 management credential class and no-spawn control, over real
//! encrypted Connection pumps. The spawner panics if anything starts.
use super::*;
use crate::capacity::Class;
use crate::management::{Census, Managed};
use std::rc::Rc;
use sunset::CliEvent;

struct NoChild;
impl SessionChild for NoChild {
    fn read_stdout(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { Ok(None) }
    fn read_stderr(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> { Ok(None) }
    fn write_stdin(&mut self, b: &[u8]) -> io::Result<Option<usize>> { Ok(Some(b.len())) }
    fn close_stdin(&mut self) {}
    fn try_wait(&mut self) -> io::Result<Option<Exit>> { Ok(None) }
    fn terminate(&mut self) {}
}
struct NeverSpawn;
impl Spawner for NeverSpawn {
    type Child = NoChild;
    fn machine_request(&mut self, _: MachineRequest) -> Result<String, String> { panic!("a machine request reached the spawner") }
    fn spawn(&mut self, _: &Command, _: Option<&Terminal>) -> io::Result<NoChild> { panic!("a management or refused connection spawned") }
    fn start(&mut self, _: &Command, _: Option<&Terminal>, _: crate::launch::RemoteSession) -> io::Result<Start<NoChild>> { panic!("a management or refused connection started") }
}

const ORDINARY: [u8; 32] = [8; 32];
const ADMIN: [u8; 32] = [9; 32];
fn public(seed: [u8; 32]) -> [u8; 32] {
    let PubKey::Ed25519(public) = SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&seed)).pubkey() else { unreachable!() };
    public.key.0
}

/// How the client answers sunset's agent-signing request for an agent key.
#[derive(Clone, Copy, PartialEq)]
enum Agent { Skip, BadSignature, GoodSignature }

struct Client {
    server: Connection<NoChild>, client: Runner<'static, sunset::Client>, key: Option<SignKey>,
    /// Offered after `key` (or after the agent key is skipped).
    next_key: Option<SignKey>, agent: Option<Agent>, subsystem: bool,
    command: Option<&'static str>, shell: bool, channel: Option<ChanHandle>,
    stdout: Vec<u8>, stderr: Vec<u8>, status: Option<u32>, host: SignKey, authorized: [[u8; 32]; 1], start: Instant,
}
impl Client {
    fn new(id: u64, seed: [u8; 32], command: Option<&'static str>) -> Self {
        let mut server = Connection::new(id, Instant::now());
        server.admin_keys(Rc::from(vec![public(ADMIN)]));
        Client { server, client: Runner::new_client_owned(), key: Some(SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&seed))),
            next_key: None, agent: None, subsystem: false,
            command, shell: command.is_none(), channel: None, stdout: vec![], stderr: vec![], status: None,
            host: SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&[7; 32])), authorized: [public(ORDINARY)], start: Instant::now() }
    }
    fn step(&mut self, at: Instant) {
        let mut authenticated = false;
        loop {
            let Ok(event) = self.client.progress() else { break };
            match event {
                Event::None => break,
                Event::Cli(CliEvent::Hostkey(h)) => h.accept().unwrap(),
                Event::Cli(CliEvent::Username(u)) => u.username("operator").unwrap(),
                Event::Cli(CliEvent::Password(p)) => { let _ = p.skip(); }
                Event::Cli(CliEvent::Pubkey(p)) => { let _ = match self.key.take().or_else(|| self.next_key.take()) { Some(k) => p.pubkey(k), None => p.skip() }; }
                Event::Cli(CliEvent::AgentSign(sign)) => { let _ = match self.agent {
                    // A well-formed signature by a different key over the real message.
                    Some(agent @ (Agent::BadSignature | Agent::GoodSignature)) => {
                        let other = sunset::ed25519_dalek::SigningKey::from_bytes(if agent == Agent::GoodSignature { &ADMIN } else { &[3; 32] });
                        let message = sign.message().map(|m| { let mut out = Vec::new(); let _ = sunset::sshwire::ssh_push_vec(&mut out, &m); out }).unwrap_or_default();
                        use sunset::ed25519_dalek::Signer;
                        sign.signed(&sunset::OwnedSig::Ed25519(other.sign(&message).to_bytes()))
                    }
                    _ => sign.skip(),
                }; }
                Event::Cli(CliEvent::Authenticated) => authenticated = true,
                Event::Cli(CliEvent::SessionOpened(mut o)) => if self.subsystem { o.subsystem("sftp").unwrap() } else if self.shell { o.shell().unwrap() } else { o.exec(self.command.unwrap()).unwrap() },
                Event::Cli(CliEvent::SessionExit(sunset::CliSessionExit::Status(code))) => self.status = Some(code),
                Event::Cli(CliEvent::Defunct) => {}
                _ => {}
            }
        }
        if authenticated { self.channel = Some(self.client.open_client_session().unwrap()); }
        let out = self.client.output_buf();
        if !out.is_empty() && self.server.wants_input() { let n = out.len(); self.server.push_input(out, at); self.client.consume_output(n); }
        let identity = Identity { host_key: &self.host, authorized: &self.authorized };
        let limits = Limits { auth_timeout: Duration::from_secs(30), idle_timeout: Duration::from_secs(45), max_auth_failures: 3 };
        self.server.pump(&mut NeverSpawn, &identity, &limits, at);
        while self.server.output_pending() { let n = self.client.input(self.server.output()).unwrap(); if n == 0 { break; } self.server.consume_output(n, at); }
        if let Some(channel) = self.channel.as_ref() {
            let mut bytes = [0; 1024];
            while let Ok(n) = self.client.read_channel(channel, ChanData::Normal, &mut bytes) { if n == 0 { break; } self.stdout.extend_from_slice(&bytes[..n]); }
            while let Ok(n) = self.client.read_channel(channel, ChanData::Stderr, &mut bytes) { if n == 0 { break; } self.stderr.extend_from_slice(&bytes[..n]); }
        }
    }
    fn run(&mut self, rounds: usize) { for _ in 0..rounds { self.step(self.start); } }
}
fn census() -> Census { Census { max_connections: 4, starts: "idle".into(), endings: 0 } }

#[test]
fn the_class_is_the_verified_keys_and_a_query_never_binds_one() {
    let mut admin = Client::new(1, ADMIN, Some("status")); admin.run(200);
    assert_eq!(admin.server.class(), Some(Class::Management));
    let mut ordinary = Client::new(2, ORDINARY, Some("status"));
    for _ in 0..200 { ordinary.run(1); if ordinary.server.is_authenticated() { break; } }
    assert_eq!(ordinary.server.class(), Some(Class::Ordinary));
    let mut stranger = Client::new(3, [5; 32], Some("status")); stranger.run(200);
    assert_eq!(stranger.server.class(), None); assert!(!stranger.server.is_authenticated());
    // The binding rule itself: a query (no verified signature) never binds.
    assert_eq!(verified_class(Class::Management, false, None), None);
    assert_eq!(verified_class(Class::Management, false, Some(Class::Ordinary)), Some(Class::Ordinary));
    assert_eq!(verified_class(Class::Ordinary, true, Some(Class::Management)), Some(Class::Ordinary));
    assert_eq!(key_class(&[public(ADMIN)], &[public(ADMIN)], &public(ADMIN)), Some(Class::Management));
}

#[test]
fn management_words_are_answered_by_sshd_without_a_child() {
    let mut admin = Client::new(1, ADMIN, Some("status"));
    for _ in 0..200 { admin.run(1); if admin.server.management_request.is_some() { break; } }
    let mut ordinary = Client::new(2, ORDINARY, Some("true")); // never pumped past its banner
    {
        let mut conns: Vec<&mut dyn Managed> = vec![&mut admin.server, &mut ordinary.server];
        assert!(crate::management::serve(&mut conns, &census(), Instant::now()));
    }
    admin.run(50);
    let text = String::from_utf8_lossy(&admin.stdout).into_owned();
    assert!(text.starts_with("ordinary 0/4 management 1/1 pre-auth 1 sockets 2/5"), "{text:?}");
    assert_eq!(admin.status, Some(0));
}

#[test]
fn a_management_session_never_gets_a_shell_or_another_program() {
    for command in [None, Some("sh"), Some("reclaim 7")] {
        let mut admin = Client::new(1, ADMIN, command); admin.run(300);
        assert!(String::from_utf8_lossy(&admin.stderr).contains("management sessions run:"), "{command:?}: {:?}", String::from_utf8_lossy(&admin.stderr));
        assert_eq!(admin.status, Some(126));
    }
}

#[test]
fn an_ordinary_session_over_capacity_is_refused_readably_and_ends() {
    let mut ordinary = Client::new(2, ORDINARY, Some("make"));
    for _ in 0..200 { ordinary.run(1); if ordinary.server.is_authenticated() { break; } }
    ordinary.server.refuse_capacity("sshd: ordinary session capacity is full (4)\n".into(), ordinary.start + Duration::from_secs(5));
    ordinary.run(100);
    assert!(String::from_utf8_lossy(&ordinary.stderr).contains("capacity is full"));
    assert_eq!(ordinary.status, Some(126));
    ordinary.step(ordinary.start + Duration::from_secs(6));
    assert!(ordinary.server.ended().is_some(), "an over-capacity connection kept its socket");
}

#[test]
fn reclaim_through_a_real_connection_ends_the_exact_target() {
    let mut target = Client::new(5, ORDINARY, None);
    for _ in 0..200 { target.run(1); if target.server.is_authenticated() { break; } }
    let incarnation = target.server.incarnation.unwrap();
    let mut admin = Client::new(1, ADMIN, Some(Box::leak(format!("reclaim 5 {incarnation:08x}").into_boxed_str())));
    for _ in 0..200 { admin.run(1); if admin.server.management_request.is_some() { break; } }
    {
        let mut conns: Vec<&mut dyn Managed> = vec![&mut admin.server, &mut target.server];
        crate::management::serve(&mut conns, &census(), Instant::now());
    }
    admin.run(50);
    assert!(String::from_utf8_lossy(&admin.stdout).contains("session 5 end requested"), "{:?}", String::from_utf8_lossy(&admin.stdout));
    assert_eq!(target.server.ended(), Some("ended by management reclaim"));
}

#[test]
fn class_capacity_is_claimed_at_authentication_before_any_start() {
    use std::cell::RefCell;
    let ledger = Rc::new(RefCell::new(crate::capacity::Ledger::new(4)));
    for id in 100..104 { assert_eq!(ledger.borrow_mut().claim(id, Class::Ordinary), crate::capacity::Verdict::Keep); }
    // A fifth ordinary login with its exec pipelined behind authentication.
    let mut fifth = Client::new(2, ORDINARY, Some("make"));
    fifth.server.capacity_ledger(ledger.clone());
    fifth.run(300);
    assert!(String::from_utf8_lossy(&fifth.stderr).contains("ordinary session capacity is full (4)"), "{:?}", String::from_utf8_lossy(&fifth.stderr));
    assert_eq!(fifth.status, Some(126));
    assert_eq!(ledger.borrow().holding(Class::Ordinary), 4, "the refused login took a slot");
    assert!(fifth.server.capacity_refused());
    fifth.server.yield_socket();
    assert!(fifth.server.ended().is_some(), "a capacity-refused login kept its socket from an arrival");
    // The management slot is still there for the administrator.
    let mut admin = Client::new(1, ADMIN, Some("status"));
    admin.server.capacity_ledger(ledger.clone());
    for _ in 0..200 { admin.run(1); if admin.server.management_request.is_some() { break; } }
    assert_eq!(admin.server.class(), Some(Class::Management)); assert!(admin.server.capacity_refusal.is_none());
    assert_eq!(ledger.borrow().holding(Class::Management), 1);
    drop(admin);
    assert_eq!(ledger.borrow().holding(Class::Management), 0, "an ended management session kept its slot");
}


/// sunset only raises a `real_sig` pubkey event after `verify_sig` succeeds
/// (servauth.rs `request_pubkey`: an invalid signature returns
/// `DispatchEvent::None` first). These drive it through a real Connection.
fn agent_admin(id: u64, agent: Agent) -> Client {
    let mut client = Client::new(id, ORDINARY, Some("status"));
    let admin = sunset::ed25519_dalek::SigningKey::from_bytes(&ADMIN).verifying_key();
    client.key = Some(SignKey::AgentEd25519(admin));
    client.agent = Some(agent);
    client
}

#[test]
fn a_key_query_alone_never_authenticates_or_binds_management() {
    let mut query = agent_admin(1, Agent::Skip); query.run(300);
    assert!(!query.server.is_authenticated()); assert_eq!(query.server.class(), None);
    assert_eq!(query.server.verified, None, "a query bound a class");
}

#[test]
fn an_invalid_signature_with_a_management_key_never_authenticates() {
    let mut forged = agent_admin(1, Agent::BadSignature); forged.run(300);
    assert!(!forged.server.is_authenticated()); assert_eq!(forged.server.class(), None);
    assert_eq!(forged.server.verified, None);
}

#[test]
fn a_management_key_query_then_an_ordinary_signature_is_ordinary() {
    let mut mixed = agent_admin(1, Agent::Skip);
    mixed.next_key = Some(SignKey::Ed25519(sunset::ed25519_dalek::SigningKey::from_bytes(&ORDINARY)));
    for _ in 0..300 { mixed.run(1); if mixed.server.is_authenticated() { break; } }
    assert_eq!(mixed.server.class(), Some(Class::Ordinary), "the earlier management query decided the class");
}

#[test]
fn a_management_subsystem_request_starts_nothing() {
    let mut admin = Client::new(1, ADMIN, None); admin.subsystem = true; admin.run(300);
    assert!(String::from_utf8_lossy(&admin.stderr).contains("management sessions run:"), "{:?}", String::from_utf8_lossy(&admin.stderr));
    assert_eq!(admin.status, Some(126));
}

#[test]
fn the_agent_path_is_live_a_valid_agent_signature_is_management() {
    // Control for the two refusals above: the same path with a correct
    // signature authenticates, so they are not vacuous.
    let mut good = agent_admin(1, Agent::GoodSignature);
    for _ in 0..300 { good.run(1); if good.server.is_authenticated() { break; } }
    assert_eq!(good.server.class(), Some(Class::Management));
}

#[test]
fn a_connection_without_entropy_for_its_incarnation_is_refused() {
    assert_eq!(entropy_incarnation(7, |w: &mut [u8]| { w.copy_from_slice(&[1, 2, 3, 4]); Ok::<(), String>(()) }), Some(0x0403_0201));
    assert_eq!(entropy_incarnation(7, |_: &mut [u8]| Err("no entropy".to_string())), None, "a deterministic fallback was used");
    let mut client = Client::new(1, ADMIN, Some("status"));
    client.server.incarnation = None;
    client.run(50);
    assert_eq!(client.server.ended(), Some("refused: no entropy for the connection incarnation"));
    assert!(!client.server.is_authenticated());
}
