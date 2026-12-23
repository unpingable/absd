//! Actual shell -> private control/codec -> Owner -> FSD composition.
//! Only file input and the pipe/device syscalls use host in-memory adapters.
use crate::{
    config_owner::{self, Info, Origin, Owner, Store},
    config_request::Request,
    control,
};
use absd_fs::{Device, Error, Fs, OpenFlags, SECTOR};
use absd_fsd::{
    CONTROL, Server,
    config::{self, Snapshot},
    proto::{self, Frame, Reader, op},
};
use absd_sh::{Host, Mode, Ran, SessionRequest, Shell, Stage};
use base64::Engine;
use std::{cell::RefCell, collections::BTreeMap, io, rc::Rc};

#[derive(Clone, Default)]
pub(crate) struct Disk(Rc<RefCell<BTreeMap<u64, [u8; SECTOR]>>>);
impl Device for Disk {
    fn sectors(&self) -> u64 {
        16384
    }
    fn read(&mut self, at: u64, out: &mut [u8; SECTOR]) -> Result<(), Error> {
        *out = self.0.borrow().get(&at).copied().unwrap_or([0; SECTOR]);
        Ok(())
    }
    fn write(&mut self, at: u64, bytes: &[u8; SECTOR]) -> Result<(), Error> {
        self.0.borrow_mut().insert(at, *bytes);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}
pub(crate) struct RealStore {
    pub(crate) server: Server<Disk>,
    calls: usize,
    lose_ack: bool,
}
impl RealStore {
    pub(crate) fn new() -> Self {
        let disk = Disk::default();
        absd_fs::format(&mut disk.clone(), 7).unwrap();
        let mut fs = Fs::mount(disk, true).unwrap();
        fs.mkdir(b"/absd").unwrap();
        let h = fs
            .open(
                b"/absd/selected",
                OpenFlags {
                    write: true,
                    create: true,
                    ..Default::default()
                },
            )
            .unwrap();
        fs.write_at(h, 0, b"dev\n").unwrap();
        fs.close(h).unwrap();
        fs.sync().unwrap();
        Self {
            server: Server::new(fs, 0, vec![]),
            calls: 0,
            lose_ack: false,
        }
    }
}
impl Store for RealStore {
    fn call(&mut self, command: &[u8]) -> Result<Info, String> {
        self.calls += 1;
        let request = Frame::request(op::CONFIG).bytes(command).finish();
        assert!(proto::verify(&request));
        let reply = self.server.dispatch(
            CONTROL,
            &request[proto::HEADER..request.len() - proto::TRAILER],
            &|_| None,
            100,
        );
        assert!(proto::verify(&reply));
        let mut r = Reader(&reply[proto::HEADER..reply.len() - proto::TRAILER]);
        let status = r.i64().unwrap();
        if status < 0 {
            return Err(format!("FSD refused {status}"));
        }
        if command[0] == config::APPLY && std::mem::take(&mut self.lose_ack) {
            return Err("actual FSD Apply acknowledgement lost".into());
        }
        config_owner::decode_info(r.rest())
    }
}
pub(crate) fn valid() -> Snapshot {
    let key = base64::engine::general_purpose::STANDARD.encode(crate::keys::public_blob(&[7; 32]));
    Snapshot::ssh([
        b"address 10.0.2.15\nnetmask 255.255.255.0\n".to_vec(),
        b"port 22\n".to_vec(),
        format!("ssh-ed25519 {key}\n").into_bytes(),
        b"absd\n".to_vec(),
    ])
}

#[test]
fn transport_reply_belongs_to_exact_successful_remote_command() {
    for local in [false, true] {
        let mut store = RealStore::new();
        let mut owner = Owner::open(&mut store, valid());
        let origin = Origin { session: 11, generation: owner.active_id, local };
        let request = Request::Try {
            revision: owner.state.unwrap().revision,
            component: 1,
            seconds: 5,
            bytes: b"port 2222\n".to_vec(),
        };
        let response = owner.request(&mut store, origin, request, 100, false).unwrap();
        assert!(response.contains("persisted"));
        let (id, _) = owner.target().unwrap();
        assert!(!owner.ssh_admission());
        let other = Origin { session: 12, ..origin };
        owner.request(&mut store, other, Request::Show(None), 100, false).unwrap();
        assert_eq!(owner.transport_reply_session(id), (!local).then_some(11));
        assert_eq!(owner.transport_reply_session(id), None);
    }
}

#[test]
fn explicit_rollback_reply_is_retained_but_trial_expiry_does_not_reuse_it() {
    for explicit in [false, true] {
        let mut store = RealStore::new();
        let mut owner = Owner::open(&mut store, valid());
        let mut origin = Origin { session: 11, generation: owner.active_id, local: false };
        let request = Request::Try {
            revision: owner.state.unwrap().revision,
            component: 1,
            seconds: 5,
            bytes: b"port 2222\n".to_vec(),
        };
        owner.request(&mut store, origin, request, 100, false).unwrap();
        let (candidate, _) = owner.target().unwrap();
        if explicit {
            assert_eq!(owner.transport_reply_session(candidate), Some(11));
            owner.applied(candidate);
            origin.session = 12;
            origin.generation = candidate;
            owner.request(&mut store, origin, Request::Rollback(candidate), 101, false).unwrap();
        } else {
            owner.tick(&mut store, owner.deadline.unwrap());
        }
        let (restore, snapshot) = owner.target().unwrap();
        assert_eq!(restore, 1);
        assert_eq!(snapshot.0[1], b"port 22\n");
        assert_eq!(owner.transport_reply_session(restore), explicit.then_some(12));
        owner.applied(restore);
        assert!(owner.ssh_admission());
        assert_eq!(owner.state.unwrap().pending, 0);
    }
}
struct Operator {
    owner: Owner,
    store: RealStore,
    files: BTreeMap<String, Vec<u8>>,
    requests: usize,
    origin: Origin,
    advance_during_read: bool,
    partial_read_error: bool,
}
impl Operator {
    fn cold() -> Self {
        let mut store = RealStore::new();
        let mut bad = valid();
        bad.0[0] = b"address invalid\n".to_vec();
        bad.0[1] = b"port invalid\n".to_vec();
        let mut owner = Owner::open(&mut store, bad);
        owner.runtime_available = false;
        let files = [
            ("/tmp/network".into(), valid().0[0].clone()),
            ("/tmp/sshd".into(), valid().0[1].clone()),
        ]
        .into();
        Self {
            owner,
            store,
            files,
            requests: 0,
            advance_during_read: false,
            partial_read_error: false,
            origin: Origin {
                session: 11,
                generation: 0,
                local: true,
            },
        }
    }
}
enum InputFile {
    Good(io::Cursor<Vec<u8>>),
    FailedAfterByte(bool),
}
impl io::Read for InputFile {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Good(input) => io::Read::read(input, out),
            Self::FailedAfterByte(sent) if !*sent && !out.is_empty() => {
                *sent = true;
                out[0] = b'p';
                Ok(1)
            }
            Self::FailedAfterByte(_) => {
                Err(io::Error::other("second input failed after a partial read"))
            }
        }
    }
}
impl Host for Operator {
    type Source = InputFile;
    type Sink = Vec<u8>;
    fn open_read(&mut self, p: &str) -> io::Result<Self::Source> {
        if p == "/tmp/sshd" && self.advance_during_read {
            self.advance_during_read = false;
            let revision = self.owner.state.unwrap().revision;
            self.owner
                .request(
                    &mut self.store,
                    Origin {
                        session: 12,
                        ..self.origin
                    },
                    Request::Apply {
                        revision,
                        replacements: vec![(3, b"other-host\n".to_vec())],
                    },
                    99,
                    false,
                )
                .unwrap();
            self.owner.applied(self.owner.state.unwrap().good);
        }
        if p == "/tmp/sshd" && self.partial_read_error {
            return Ok(InputFile::FailedAfterByte(false));
        }
        self.files
            .get(p)
            .cloned()
            .map(|bytes| InputFile::Good(io::Cursor::new(bytes)))
            .ok_or(io::ErrorKind::NotFound.into())
    }
    fn open_write(&mut self, _: &str, _: bool) -> io::Result<Self::Sink> {
        panic!("no output file authority needed")
    }
    fn run(&mut self, _: Vec<Stage<Self::Source, Self::Sink>>) -> Vec<Ran> {
        panic!("configuration must stay a builtin")
    }
    fn is_dir(&mut self, _: &str) -> io::Result<bool> {
        Ok(true)
    }
    fn session_request(&mut self, request: SessionRequest) -> io::Result<(i32, String)> {
        let SessionRequest::Configuration(bytes) = request else {
            panic!("only config request")
        };
        self.requests += 1;
        let frame = control::encode(control::CONFIG, bytes)
            .map_err(|_| io::Error::other("oversize CONFIG"))?;
        let mut decoder = control::Decoder::new(control::REQUESTS);
        for chunk in frame.chunks(256) {
            decoder.push(chunk);
        }
        let Some(control::Frame::Configuration(bytes)) = decoder.next().unwrap() else {
            panic!("complete CONFIG")
        };
        let request = Request::decode(&bytes).map_err(io::Error::other)?;
        Ok(
            match self
                .owner
                .request(&mut self.store, self.origin, request, 100, false)
            {
                Ok(s) => (0, s),
                Err(s) => (1, s),
            },
        )
    }
}
fn command(operator: Operator, line: &str) -> (i32, Operator, String) {
    let mut shell = Shell::new(operator, "/".into());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = absd_sh::session(
        &mut shell,
        Mode::Command(line.into()),
        &mut "".as_bytes(),
        &mut out,
        &mut err,
    );
    (status, shell.host, String::from_utf8(err).unwrap())
}
#[test]
fn shell_repairs_two_invalid_fields_with_one_real_fsd_apply() {
    let operator = Operator::cold();
    let before = operator.store.server.config.state.unwrap();
    let calls = operator.store.calls;
    let revision = before.revision;
    let (status, operator, _) = command(
        operator,
        &format!("config apply {revision} network /tmp/network"),
    );
    assert_ne!(status, 0);
    assert_eq!(operator.store.calls, calls);
    let (status, mut operator, err) = command(
        operator,
        &format!("config apply {revision} network /tmp/network sshd /tmp/sshd"),
    );
    assert_eq!(status, 0, "ordinary shell multi-repair refused: {err}");
    assert_eq!(operator.store.calls, calls + 1);
    let selected = operator.store.server.config.state.unwrap();
    assert_eq!(selected.good, before.next);
    assert_eq!(selected.pending, 0);
    assert_eq!(
        operator
            .store
            .server
            .config
            .snapshot(&mut operator.store.server.fs, selected.good)
            .unwrap(),
        valid()
    );
    assert!(!operator.owner.runtime_available);
    assert_eq!(operator.owner.active_id, 0);
    assert!(operator.owner.target().is_none());
}

#[test]
fn shell_second_read_or_profile_error_keeps_actual_store_and_desired_unchanged() {
    for missing in [false, true] {
        let mut operator = Operator::cold();
        if missing {
            operator.files.remove("/tmp/sshd");
        } else {
            operator
                .files
                .insert("/tmp/sshd".into(), b"port invalid\n".to_vec());
        }
        let before = operator.store.server.config.state.unwrap();
        let desired = operator.owner.desired.clone();
        let calls = operator.store.calls;
        let (status, operator, _) = command(
            operator,
            &format!(
                "config apply {} network /tmp/network sshd /tmp/sshd",
                before.revision
            ),
        );
        assert_ne!(status, 0);
        assert_eq!(operator.store.calls, calls);
        assert_eq!(operator.store.server.config.state, Some(before));
        assert_eq!(operator.owner.desired, desired);
        if missing {
            assert_eq!(operator.requests, 0);
        }
    }
}
fn live(local: bool) -> Operator {
    let mut store = RealStore::new();
    let owner = Owner::open(&mut store, valid());
    let key = base64::engine::general_purpose::STANDARD.encode(crate::keys::public_blob(&[8; 32]));
    Operator {
        owner,
        store,
        files: [
            (
                "/tmp/keys".into(),
                format!("ssh-ed25519 {key}\n").into_bytes(),
            ),
            ("/tmp/sshd".into(), b"port 2201\n".to_vec()),
        ]
        .into(),
        requests: 0,
        advance_during_read: false,
        partial_read_error: false,
        origin: Origin {
            session: 11,
            generation: 1,
            local,
        },
    }
}
#[test]
fn actual_multi_apply_lost_ack_and_activation_failure_never_restore_old_authority() {
    for local in [false, true] {
        let mut operator = live(local);
        let before = operator.store.server.config.state.unwrap();
        let old = valid();
        let calls = operator.store.calls;
        let mut expected = old.clone();
        expected.0[1] = operator.files["/tmp/sshd"].clone();
        expected.0[2] = operator.files["/tmp/keys"].clone();
        operator.store.lose_ack = true;
        let (status, mut operator, _) = command(
            operator,
            &format!(
                "config apply {} authorized-keys /tmp/keys sshd /tmp/sshd",
                before.revision
            ),
        );
        assert_ne!(status, 0);
        assert_eq!(operator.store.calls, calls + 1);
        assert_eq!(operator.owner.phase, config_owner::Phase::UnknownApply);
        assert!(!operator.owner.ssh_admission());
        assert!(!operator.owner.new_network_admission());
        assert_eq!(operator.owner.active, old);
        let selected = operator.store.server.config.state.unwrap();
        assert_eq!(selected.good, before.next);
        assert_eq!(selected.pending, 0);
        assert_eq!(
            operator
                .store
                .server
                .config
                .snapshot(&mut operator.store.server.fs, selected.good)
                .unwrap(),
            expected
        );
        operator.owner.tick(&mut operator.store, 101);
        assert_eq!(operator.owner.phase, config_owner::Phase::Apply);
        assert!(!operator.owner.ssh_admission());
        let calls = operator.store.calls;
        assert!(operator.owner.activation_failed(
            &mut operator.store,
            102,
            "policy activation refused"
        ));
        assert!(
            !operator
                .owner
                .activation_failed(&mut operator.store, 103, "again")
        );
        assert_eq!(operator.store.calls, calls);
        assert!(operator.owner.admission_blocked);
        assert!(!operator.owner.runtime_available);
        assert_eq!(operator.store.server.config.state, Some(selected));
        assert_eq!(
            operator
                .store
                .server
                .config
                .snapshot(&mut operator.store.server.fs, selected.good)
                .unwrap(),
            expected
        );
    }
}
#[test]
fn actual_store_revision_race_does_not_publish_the_stale_multi_profile() {
    let mut operator = live(false);
    let revision = operator.owner.state.unwrap().revision;
    let mut other = Owner::open(&mut operator.store, valid());
    other
        .request(
            &mut operator.store,
            operator.origin,
            Request::Apply {
                revision,
                replacements: vec![(3, b"other-host\n".to_vec())],
            },
            100,
            false,
        )
        .unwrap();
    let selected = operator.store.server.config.state.unwrap();
    let expected = operator
        .store
        .server
        .config
        .snapshot(&mut operator.store.server.fs, selected.good)
        .unwrap();
    let (status, mut operator, _) = command(
        operator,
        &format!("config apply {revision} authorized-keys /tmp/keys sshd /tmp/sshd"),
    );
    assert_ne!(status, 0);
    assert_eq!(operator.owner.phase, config_owner::Phase::UnknownApply);
    assert!(!operator.owner.ssh_admission());
    assert_eq!(operator.store.server.config.state, Some(selected));
    assert_eq!(
        operator
            .store
            .server
            .config
            .snapshot(&mut operator.store.server.fs, selected.good)
            .unwrap(),
        expected
    );
}

#[test]
fn shell_whole_large_apply_crosses_old_limit_without_selecting_a_valid_prefix() {
    for second_length in [4096, 4081] {
        let mut operator = Operator::cold();
        let before = operator.store.server.config.state.unwrap();
        let calls = operator.store.calls;
        let mut expected = valid();
        expected.0[0].resize(4096, b'\n');
        expected.0[1].resize(second_length, b'\n');
        operator
            .files
            .insert("/tmp/network".into(), expected.0[0].clone());
        operator
            .files
            .insert("/tmp/sshd".into(), expected.0[1].clone());
        let extra = if second_length == 4081 {
            expected.0[3] = b"x".to_vec();
            operator.files.insert("/tmp/hostname".into(), b"x".to_vec());
            " hostname /tmp/hostname"
        } else {
            ""
        };
        let (status, mut operator, err) = command(
            operator,
            &format!(
                "config apply {} network /tmp/network sshd /tmp/sshd{extra}",
                before.revision
            ),
        );
        assert_eq!(status, 0, "{err}");
        assert_eq!(operator.store.calls, calls + 1);
        let selected = operator.store.server.config.state.unwrap();
        assert_eq!(selected.good, before.next);
        assert_eq!(selected.pending, 0);
        assert_eq!(
            operator
                .store
                .server
                .config
                .snapshot(&mut operator.store.server.fs, selected.good)
                .unwrap(),
            expected
        );
    }
}

#[test]
fn original_revision_survives_another_session_apply_between_file_reads() {
    let mut operator = live(true);
    let original = operator.owner.state.unwrap();
    let calls = operator.store.calls;
    operator.advance_during_read = true;
    let (status, mut operator, err) = command(
        operator,
        &format!(
            "config apply {} authorized-keys /tmp/keys sshd /tmp/sshd",
            original.revision
        ),
    );
    assert_ne!(status, 0);
    assert!(err.contains("stale configuration revision"), "{err}");
    assert_eq!(
        operator.store.calls,
        calls + 1,
        "only the other session may reach FSD"
    );
    let selected = operator.store.server.config.state.unwrap();
    assert_eq!(selected.good, original.next);
    assert_eq!(operator.owner.state, Some(selected));
    let mut expected = valid();
    expected.0[3] = b"other-host\n".to_vec();
    assert_eq!(
        operator
            .store
            .server
            .config
            .snapshot(&mut operator.store.server.fs, selected.good)
            .unwrap(),
        expected
    );
}
#[test]
fn partial_second_file_read_error_never_sends_any_configuration_request() {
    let mut operator = Operator::cold();
    let before = operator.store.server.config.state.unwrap();
    let calls = operator.store.calls;
    operator.partial_read_error = true;
    let (status, operator, err) = command(
        operator,
        &format!(
            "config apply {} network /tmp/network sshd /tmp/sshd",
            before.revision
        ),
    );
    assert_ne!(status, 0);
    assert!(err.contains("partial read"), "{err}");
    assert_eq!(operator.requests, 0);
    assert_eq!(operator.store.calls, calls);
    assert_eq!(operator.store.server.config.state, Some(before));
}

// ---- the net-access component and the interactive default (slice 2a) ----
// The shell's `config`, the control codec, the Owner, the real FSD store and
// the policy the issuer would read, composed as sshd composes them.
pub(crate) mod net_access {
    use super::*;
    use crate::appnet_session::{POLICY_PATH, administrative_drain, policy_of, policy_source};
    use crate::config_request::NET_ACCESS;
    use absd_fsd::config::State;
    use absd_fsd::net_status::AppPolicy;
    use absd_net::appnet::{Context, QEMU_USER_RESOLVER, Refusal, interactive_default};

    pub(crate) const DENY: &[u8] = b"absd-net-access/1\n";
    const EXACT: &[u8] = b"absd-net-access/1\nresolver 10.0.2.3\nallow example.org 443\n";

    pub(crate) fn default_text() -> Vec<u8> {
        interactive_default(Some(QEMU_USER_RESOLVER)).into_bytes()
    }
    fn operator(mut store: RealStore, owner: Owner) -> Operator {
        store.calls = 0;
        Operator {
            origin: Origin { session: 11, generation: owner.active_id, local: false },
            owner,
            store,
            files: [
                ("/tmp/deny".into(), DENY.to_vec()),
                ("/tmp/default".into(), default_text()),
                ("/tmp/bad".into(), b"absd-net-access/1\nallow *.example 443\n".to_vec()),
                ("/tmp/host".into(), b"renamed\n".to_vec()),
            ]
            .into(),
            requests: 0,
            advance_during_read: false,
            partial_read_error: false,
        }
    }
    #[test]
    fn bootstrap_dns() {
        let profile = Some(QEMU_USER_RESOLVER);
        for resolver in [None, profile] {
            let mut store = RealStore::new();
            let owner = Owner::open_network_machine(&mut store, valid(), false, resolver);
            assert_eq!(owner.net_access(), interactive_default(resolver).as_bytes());
            let mut dhcp = valid();
            dhcp.0[0] = b"address dhcp\n".to_vec();
            let reopened = Owner::open_network_machine(&mut store, dhcp.clone(), false, resolver);
            assert_eq!(reopened.net_access(), owner.net_access());
            let fresh = Owner::open_network_machine(&mut RealStore::new(), dhcp.clone(), false, resolver);
            assert_eq!(fresh.net_access(), absd_net::appnet::interactive_default_dhcp().as_bytes());
            dhcp.0[NET_ACCESS] = DENY.to_vec();
            let explicit = Owner::open_network_machine(&mut RealStore::new(), dhcp, true, resolver);
            assert_eq!(explicit.net_access(), DENY);
        }
    }
    fn interactive() -> Operator {
        let mut store = RealStore::new();
        let owner = Owner::open_interactive(&mut store, valid(), &default_text());
        operator(store, owner)
    }
    /// One shell command; its status and everything it printed.
    fn run(operator: Operator, line: &str) -> (i32, Operator, String) {
        let mut shell = Shell::new(operator, "/".into());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let status = absd_sh::session(&mut shell, Mode::Command(line.into()), &mut "".as_bytes(), &mut out, &mut err);
        out.extend_from_slice(&err);
        (status, shell.host, String::from_utf8(out).unwrap())
    }
    fn stored(store: &mut RealStore) -> (State, Snapshot) {
        let info = store.call(&[config::GET]).unwrap();
        (info.state.unwrap(), info.snapshot.unwrap())
    }
    /// What sshd's loop does with a committed change that keeps the transport.
    fn activate(operator: &mut Operator) -> u64 {
        let (target, snapshot) = operator.owner.target().map(|(id, s)| (id, s.clone())).expect("a committed change awaits activation");
        assert!(!operator.owner.transport_changes(&snapshot), "sessions are retained");
        operator.owner.applied(target);
        target
    }

    #[test]
    fn the_component_is_the_policy_path_and_keeps_the_first_four_in_place() {
        assert_eq!(config::PATHS[NET_ACCESS], POLICY_PATH.as_bytes());
        // The second component keeps its number; a no-SSH image calls it
        // `remote` (fsd/src/config_components.rs).
        let second = if cfg!(feature = "no-ssh") { "remote" } else { "sshd" };
        assert_eq!(config::LABELS, ["network", second, "authorized-keys", "hostname", "net-access"]);
        assert_eq!(config::REQUIRED, 2);
    }

    #[test]
    fn a_fresh_machine_stores_the_interactive_default_and_shows_it() {
        let mut operator = interactive();
        assert_eq!(operator.owner.net_access(), default_text());
        let (state, snapshot) = stored(&mut operator.store);
        assert_eq!(snapshot.0[NET_ACCESS], default_text(), "the grant is a stored component, not an ambient fallback");
        assert_eq!(snapshot.0[..4], valid().0[..4]);
        assert_eq!(operator.owner.active_id, state.good);
        let (policy, note) = policy_of(operator.owner.net_access(), None);
        assert!(policy.installed() && note.is_empty());
        for session in [Context::Remote, Context::Local] {
            assert_eq!(policy.check_name("www.example.org", session), Ok(()));
        }
        for other in [Context::Service, Context::Boot] {
            assert_eq!(policy.check_name("www.example.org", other), Err(Refusal::HostDenied));
        }
        assert_eq!(policy_source(operator.owner.net_access()), AppPolicy::Default);
        let (status, _, text) = run(operator, "config show net-access");
        assert_eq!(status, 0);
        assert!(text.contains("net-access desired input:\nabsd-net-access/1\nresolver 10.0.2.3\nallow any 80 443 for remote\nallow any 80 443 for local\n"), "{text}");
    }

    #[test]
    fn an_image_policy_file_replaces_the_default_whole() {
        for (file, allowed) in [(EXACT, true), (DENY, false)] {
            let mut store = RealStore::new();
            let mut legacy = valid();
            legacy.0[NET_ACCESS] = file.to_vec();
            let owner = Owner::open_interactive(&mut store, legacy, &default_text());
            assert_eq!(owner.net_access(), file);
            assert_eq!(stored(&mut store).1.0[NET_ACCESS], file);
            assert_eq!(policy_source(owner.net_access()), AppPolicy::File);
            let (policy, _) = policy_of(owner.net_access(), None);
            assert!(policy.installed());
            assert_eq!(policy.check_name("example.org", Context::Remote).is_ok(), allowed);
            // Nothing of the default is merged in.
            assert_eq!(policy.check_name("www.example.org", Context::Remote), Err(Refusal::HostDenied));
        }
    }

    /// A machine configured before the component existed: four files.
    fn older_installation() -> RealStore {
        let mut store = RealStore::new();
        let earlier = Owner::open(&mut store, valid());
        assert!(earlier.net_access().is_empty());
        assert!(stored(&mut store).1.0[NET_ACCESS].is_empty());
        store
    }

    #[test]
    fn a_generation_without_the_component_denies_and_is_never_given_the_default() {
        let mut store = older_installation();
        let before = stored(&mut store);
        let owner = Owner::open_interactive(&mut store, valid(), &default_text());
        assert!(owner.net_access().is_empty(), "absent stays absent: no grant by upgrade");
        assert_eq!(stored(&mut store), before, "and nothing is written to make one");
        let (policy, note) = policy_of(owner.net_access(), None);
        assert!(!policy.installed());
        assert_eq!(policy.check_name("www.example.org", Context::Remote), Err(Refusal::NoPolicy));
        assert!(note.contains("every request refused"), "{note}");
        assert_eq!(policy_source(owner.net_access()), AppPolicy::None);
    }

    #[test]
    fn an_older_installation_keeps_its_own_policy_file_as_it_is() {
        // Its image brought a policy; the upgrade neither drops nor replaces it.
        for file in [EXACT, DENY] {
            let mut store = older_installation();
            let before = stored(&mut store);
            let mut legacy = valid();
            legacy.0[NET_ACCESS] = file.to_vec();
            let owner = Owner::open_interactive(&mut store, legacy, &default_text());
            assert_eq!(owner.net_access(), file);
            assert_eq!(stored(&mut store), before, "kept without rewriting the configuration");
            assert_eq!(policy_source(owner.net_access()), AppPolicy::File);
            let (policy, _) = policy_of(owner.net_access(), None);
            assert!(policy.installed());
            assert_eq!(policy.check_name("example.org", Context::Remote).is_ok(), file == EXACT);
            assert_eq!(policy.check_name("www.example.org", Context::Remote), Err(Refusal::HostDenied));
            let operator = operator(store, owner);
            let revision = operator.owner.state.unwrap().revision;
            let (status, operator, text) = run(operator, "config show net-access");
            assert!(status == 0 && text.contains("this machine's own /etc/net-access.conf is in force:\nabsd-net-access/1\n"), "{text}");
            // Migration never replaces it, the refusing one included.
            let (status, mut operator, text) = run(operator, &format!("config migrate {revision} net-access"));
            assert!(status != 0 && text.contains("migrate never replaces one"), "{status} {text}");
            assert_eq!(stored(&mut operator.store), before);
            assert_eq!(operator.owner.net_access(), file);
            // An Apply makes the policy the configuration's own.
            let (status, mut operator, text) = run(operator, &format!("config apply {revision} net-access /tmp/default"));
            assert_eq!(status, 0, "{text}");
            activate(&mut operator);
            assert_eq!((operator.owner.net_access(), operator.owner.net_access_epoch), (&default_text()[..], 1));
        }
    }

    /// An older installation on its own policy file, as the new sshd finds it.
    fn on_legacy(file: &[u8]) -> Operator {
        let mut store = older_installation();
        let mut legacy = valid();
        legacy.0[NET_ACCESS] = file.to_vec();
        let owner = Owner::open_interactive(&mut store, legacy, &default_text());
        assert_eq!(owner.net_access(), file);
        let mut operator = operator(store, owner);
        operator.files.insert("/tmp/exact".into(), EXACT.to_vec());
        operator
    }
    /// What a machine can reach under `bytes`, over names and ports that
    /// tell the default, an exact-host policy and a refusal apart.
    fn reach(bytes: &[u8]) -> Vec<(&'static str, u16, bool)> {
        let (policy, _) = policy_of(bytes, None);
        let mut out = Vec::new();
        for name in ["example.org", "www.example.org", "other.example"] {
            for port in [80, 443, 8080] {
                out.push((name, port, policy.check_name(name, Context::Remote).is_ok() && policy.allows_port(name, port, Context::Remote)));
            }
        }
        out
    }

    #[test]
    fn a_more_restrictive_legacy_policy_is_never_widened_by_upgrade_or_migration() {
        let default_reach = reach(&default_text());
        for file in [EXACT, DENY] {
            // What the installation could reach before the upgrade is what its file says.
            let before = reach(file);
            assert!(before.iter().zip(&default_reach).all(|(old, new)| !old.2 || new.2), "the fixture is no wider than the default");
            assert_ne!(before, default_reach, "and it is narrower");
            let operator = on_legacy(file);
            // After the upgrade: exactly that, parsed from exactly those bytes.
            assert_eq!(reach(operator.owner.net_access()), before);
            assert_eq!(policy_of(operator.owner.net_access(), None).0, absd_net::appnet::Policy::parse(file).unwrap());
            // Migration refuses, and what can be reached is still exactly that.
            let revision = operator.owner.state.unwrap().revision;
            let (status, mut operator, text) = run(operator, &format!("config migrate {revision} net-access"));
            assert!(status != 0 && text.contains("migrate never replaces one"), "{status} {text}");
            assert_eq!(reach(operator.owner.net_access()), before);
            assert!(stored(&mut operator.store).1.0[NET_ACCESS].is_empty(), "nothing was stored either");
            assert_eq!(operator.owner.net_access_epoch, 0);
            // A new sshd on the same disk: the same again, not the default.
            let mut store = operator.store;
            let mut legacy = valid();
            legacy.0[NET_ACCESS] = file.to_vec();
            let again = Owner::open_interactive(&mut store, legacy, &default_text());
            assert_eq!(reach(again.net_access()), before);
        }
    }

    /// A store that refuses the next Apply before any effect.
    struct RefusesApply(RealStore);
    impl Store for RefusesApply {
        fn call(&mut self, command: &[u8]) -> Result<Info, String> {
            if command[0] == config::APPLY {
                return Err("FSD refused -5".into());
            }
            self.0.call(command)
        }
    }

    #[test]
    fn the_legacy_policy_stays_in_force_until_a_net_access_apply_commits() {
        // Refused before the store: an invalid candidate, a stale revision, a timed trial.
        let operator = on_legacy(EXACT);
        let revision = operator.owner.state.unwrap().revision;
        let mut operator = operator;
        operator.store.calls = 0;
        for line in [
            format!("config apply {revision} net-access /tmp/bad"),
            format!("config apply {} net-access /tmp/deny", revision + 1),
            format!("config try {revision} net-access /tmp/deny 30"),
            format!("config migrate {revision} net-access"),
        ] {
            let (status, after, text) = run(operator, &line);
            assert!(status != 0, "{line}: {text}");
            assert_eq!((after.owner.net_access(), after.owner.net_access_epoch), (EXACT, 0), "{line}");
            assert_eq!(after.store.calls, 0, "{line}");
            assert!(after.owner.new_network_admission(), "{line}: no transition was started");
            operator = after;
        }
        // Refused by the store, outcome unknown to sshd: admission is withdrawn,
        // and when the selector is read back the legacy policy is what stands.
        let Operator { owner, store, origin, .. } = operator;
        let (mut owner, mut store) = (owner, RefusesApply(store));
        assert!(owner.request(&mut store, origin, Request::Apply { revision, replacements: vec![(NET_ACCESS, DENY.to_vec())] }, 100, false).is_err());
        assert_eq!(owner.net_access(), EXACT, "not the candidate");
        assert!(!owner.new_network_admission(), "nothing new is admitted while the outcome is unknown");
        owner.tick(&mut store, 101);
        assert_eq!((owner.net_access(), owner.net_access_epoch), (EXACT, 0));
        assert!(owner.new_network_admission() && owner.error.is_none(), "{:?}", owner.error);
        assert!(stored(&mut store.0).1.0[NET_ACCESS].is_empty());
        // Committed, acknowledgment lost: still the legacy policy until the
        // commit is observed and activated, then the applied one, whole.
        let mut store = store.0;
        store.lose_ack = true;
        assert!(owner.request(&mut store, origin, Request::Apply { revision, replacements: vec![(NET_ACCESS, DENY.to_vec())] }, 102, false).is_err());
        assert_eq!(owner.net_access(), EXACT);
        assert!(!owner.new_network_admission());
        owner.tick(&mut store, 103);
        assert_eq!(owner.net_access(), EXACT, "observed, not yet activated");
        let target = owner.target().expect("the committed generation awaits activation").0;
        owner.applied(target);
        assert_eq!((owner.net_access(), owner.net_access_epoch), (DENY, 1));
        assert_eq!(stored(&mut store).1.0[NET_ACCESS], DENY);
    }

    #[test]
    fn an_empty_policy_file_is_an_explicit_refusal_not_a_missing_file() {
        // Before the component an empty file failed to parse and refused
        // everything. It still does, on a fresh machine and on an older one.
        for fresh in [true, false] {
            let mut store = if fresh { RealStore::new() } else { older_installation() };
            let owner = Owner::open_machine(&mut store, valid(), true, &default_text());
            assert!(owner.net_access().is_empty(), "fresh={fresh}: the default does not take an empty file's place");
            assert!(owner.error.is_none() && owner.active_id == 1, "fresh={fresh}: {:?}", owner.error);
            let before = stored(&mut store);
            assert!(before.1.0[NET_ACCESS].is_empty());
            assert_eq!(before.1.0[..4], valid().0[..4]);
            assert!(!policy_of(owner.net_access(), None).0.installed());
            let operator = operator(store, owner);
            let revision = operator.owner.state.unwrap().revision;
            let (status, operator, text) = run(operator, "config show net-access");
            assert!(status == 0 && text.contains("/etc/net-access.conf is empty or too large to be a policy; every application network request is refused"), "{text}");
            assert!(!text.contains("config migrate"), "{text}");
            let (status, mut operator, text) = run(operator, &format!("config migrate {revision} net-access"));
            assert!(status != 0 && text.contains("migrate never replaces one"), "fresh={fresh}: {status} {text}");
            assert_eq!(stored(&mut operator.store), before);
            // The same after sshd starts again on that disk.
            let mut store = operator.store;
            let again = Owner::open_machine(&mut store, valid(), true, &default_text());
            assert!(again.net_access().is_empty());
            assert_eq!(stored(&mut store), before);
        }
        // Control: no file at all on a fresh machine is what gets the default.
        let mut store = RealStore::new();
        assert_eq!(Owner::open_machine(&mut store, valid(), false, &default_text()).net_access(), default_text());
    }

    #[test]
    fn migrate_refuses_an_empty_or_oversized_legacy_file() {
        for oversized in [true, false] {
            let mut store = older_installation();
            let before = stored(&mut store);
            let mut legacy = valid();
            if oversized {
                legacy.0[NET_ACCESS] = vec![b'#'; config::MAX_FILE + 1];
            }
            let owner = Owner::open_machine(&mut store, legacy, true, &default_text());
            assert!(owner.net_access().is_empty(), "it refuses everything, as it always did");
            let operator = operator(store, owner);
            let revision = operator.owner.state.unwrap().revision;
            let (status, mut operator, text) = run(operator, &format!("config migrate {revision} net-access"));
            assert!(status != 0 && text.contains("this machine's /etc/net-access.conf is its policy; migrate never replaces one"), "oversized={oversized}: {status} {text}");
            assert_eq!(stored(&mut operator.store), before, "oversized={oversized}");
            assert!(operator.owner.net_access().is_empty());
        }
    }

    #[test]
    fn migrate_installs_the_default_only_where_there_is_no_policy_at_all() {
        let mut store = older_installation();
        let owner = Owner::open_interactive(&mut store, valid(), &default_text());
        let operator = operator(store, owner);
        let revision = operator.owner.state.unwrap().revision;
        // A migration is a change: it takes part in the drain like any Apply.
        assert!(crate::appnet_session::configuration_holds(&Request::Migrate { revision, component: NET_ACCESS }.encode()));
        // No policy is its own state, and says how to leave it.
        let (status, operator, text) = run(operator, "config show net-access");
        assert!(status == 0 && text.contains("net-access: no policy; every application network request is refused; config migrate REV net-access installs the interactive default"), "{text}");
        assert!(!text.contains("desired input"), "{text}");
        // Only net-access has a default; a stale revision is refused like any change.
        let (status, operator, text) = run(operator, &format!("config migrate {revision} hostname"));
        assert!(status != 0 && text.contains("only net-access"), "{status} {text}");
        let (status, mut operator, text) = run(operator, &format!("config migrate {} net-access", revision + 1));
        assert!(status != 0 && text.contains("stale configuration revision"), "{status} {text}");
        assert!(stored(&mut operator.store).1.0[NET_ACCESS].is_empty());
        let (status, mut operator, text) = run(operator, &format!("config migrate {revision} net-access"));
        assert_eq!(status, 0, "{text}");
        assert!(text.contains("the interactive default is installed") && text.contains("immediate apply committed"), "{text}");
        activate(&mut operator);
        assert_eq!(operator.owner.net_access(), default_text());
        assert_eq!(stored(&mut operator.store).1.0[NET_ACCESS], default_text());
        assert_eq!(policy_source(operator.owner.net_access()), AppPolicy::Default);
        // Done once: the default is now a policy like any other.
        let revision = operator.owner.state.unwrap().revision;
        let (status, _, text) = run(operator, &format!("config migrate {revision} net-access"));
        assert!(status != 0 && text.contains("already has a policy"), "{status} {text}");
    }

    #[test]
    fn migrate_refuses_an_explicit_refusal_and_never_overwrites_a_policy() {
        // "No policy" and "a policy that refuses everything" both refuse the
        // network. Only the first may be migrated.
        for file in ["/tmp/deny", "/tmp/exact"] {
            let mut operator = interactive();
            operator.files.insert("/tmp/exact".into(), EXACT.to_vec());
            let revision = operator.owner.state.unwrap().revision;
            let (status, mut operator, text) = run(operator, &format!("config apply {revision} net-access {file}"));
            assert_eq!(status, 0, "{text}");
            activate(&mut operator);
            let explicit = operator.owner.net_access().to_vec();
            let before = stored(&mut operator.store);
            assert_eq!(before.1.0[NET_ACCESS], explicit, "an explicit refusal is stored bytes, not absence");
            let (status, operator, text) = run(operator, "config show net-access");
            assert!(status == 0 && text.contains("net-access policy (explicit; it decides every application network request):\nnet-access desired input:\nabsd-net-access/1\n"), "{text}");
            assert!(!text.contains("no policy"), "{text}");
            let (status, mut operator, text) = run(operator, &format!("config migrate {} net-access", before.0.revision));
            assert!(status != 0 && text.contains("migrate never replaces one, including one that refuses everything"), "{status} {text}");
            assert_eq!(stored(&mut operator.store), before, "nothing written");
            assert_eq!(operator.owner.net_access(), explicit);
            assert_eq!(operator.owner.net_access_epoch, 1);
            assert!(operator.owner.new_network_admission(), "a refused migration starts no transition");
        }
        // The same on a fresh machine's stored default, and across a restart of sshd on a revoked machine.
        let operator = interactive();
        let revision = operator.owner.state.unwrap().revision;
        let (status, mut operator, _) = run(operator, &format!("config apply {revision} net-access /tmp/deny"));
        assert_eq!(status, 0);
        activate(&mut operator);
        let mut store = operator.store;
        let owner = Owner::open_interactive(&mut store, valid(), &default_text());
        assert_eq!(owner.net_access(), DENY, "a new sshd does not give the default back");
        let operator = super::net_access::operator(store, owner);
        let revision = operator.owner.state.unwrap().revision;
        let (status, operator, text) = run(operator, &format!("config migrate {revision} net-access"));
        assert!(status != 0 && text.contains("including one that refuses everything"), "{status} {text}");
        assert_eq!(operator.owner.net_access(), DENY);
    }

    struct Broken;
    impl Store for Broken {
        fn call(&mut self, _: &[u8]) -> Result<Info, String> {
            Err("configuration channel: -5".into())
        }
    }
    /// An FSD built before the component existed: a snapshot is exactly four
    /// entries, and a request that carries more is refused whole.
    struct OlderFsd(RealStore);
    impl Store for OlderFsd {
        fn call(&mut self, command: &[u8]) -> Result<Info, String> {
            let at = match command[0] {
                config::INIT => Some(9),
                config::TRY => Some(11),
                config::APPLY => Some(18),
                _ => None,
            };
            if let Some(at) = at {
                let mut r = Reader(&command[at..]);
                for _ in 0..4 {
                    let length = r.u16().ok_or("short")? as usize;
                    r.take(length).ok_or("short")?;
                }
                if !r.0.is_empty() {
                    return Err("FSD refused -22".into());
                }
            }
            self.0.call(command)
        }
    }

    #[test]
    fn storage_that_does_not_take_the_default_leaves_no_grant() {
        let owner = Owner::open_interactive(&mut Broken, valid(), &default_text());
        assert!(owner.error.is_some() && owner.state.is_none());
        for snapshot in [&owner.desired, &owner.active, &owner.good] {
            assert!(snapshot.0[NET_ACCESS].is_empty(), "a grant that cannot be revoked is not offered");
        }
        assert!(!policy_of(owner.net_access(), None).0.installed());
        // A policy the image brought is the operator's own and is kept, as before the component.
        let mut legacy = valid();
        legacy.0[NET_ACCESS] = EXACT.to_vec();
        assert_eq!(Owner::open_interactive(&mut Broken, legacy, &default_text()).net_access(), EXACT);
        // Configuration administration unavailable: likewise no default.
        assert!(Owner::unavailable(valid(), "noncanonical authorization path".into()).net_access().is_empty());
    }

    #[test]
    fn an_older_fsd_keeps_the_first_four_working_and_gets_no_default() {
        // The four-entry requests are what they were, so the existing four interoperate.
        let mut old = OlderFsd(RealStore::new());
        let mut owner = Owner::open(&mut old, valid());
        assert!(owner.error.is_none() && owner.active_id == 1);
        let origin = Origin { session: 11, generation: owner.active_id, local: false };
        let revision = owner.state.unwrap().revision;
        owner
            .request(&mut old, origin, Request::Apply { revision, replacements: vec![(3, b"renamed\n".to_vec())] }, 100, false)
            .unwrap();
        assert_eq!(stored(&mut old.0).1.0[3], b"renamed\n");
        owner.applied(owner.state.unwrap().good);
        // It cannot store the fifth: an apply of net-access is refused, and no success is claimed.
        let revision = owner.state.unwrap().revision;
        let before = stored(&mut old.0);
        assert!(owner.request(&mut old, origin, Request::Apply { revision, replacements: vec![(NET_ACCESS, DENY.to_vec())] }, 101, false).is_err());
        assert_eq!(stored(&mut old.0), before);
        // A fresh machine on such an FSD: the default is not taken, so there is none.
        let mut old = OlderFsd(RealStore::new());
        let owner = Owner::open_interactive(&mut old, valid(), &default_text());
        assert!(owner.net_access().is_empty() && owner.error.is_some());
    }

    #[test]
    fn the_snapshot_wire_reads_and_writes_the_four_entry_form() {
        let four = |snapshot: &Snapshot| {
            let mut out = Vec::new();
            for file in &snapshot.0[..4] {
                out.extend_from_slice(&(file.len() as u16).to_le_bytes());
                out.extend_from_slice(file);
            }
            out
        };
        // Written with the component absent: exactly what an older peer writes and reads.
        let mut bytes = Vec::new();
        valid().encode(&mut bytes);
        assert_eq!(bytes, four(&valid()));
        // An older FSD's reply decodes, with the component absent.
        let state = State { revision: 2, good: 1, previous: 0, pending: 0, next: 2 };
        let mut reply = vec![1];
        reply.extend_from_slice(&state.encode());
        reply.extend_from_slice(&0u64.to_le_bytes());
        reply.extend_from_slice(&four(&valid()));
        let info = config_owner::decode_info(&reply).unwrap();
        assert_eq!(info.snapshot, Some(valid()));
        // Present: one more entry. An empty or cut fifth entry is not a snapshot.
        let mut present = valid();
        present.0[NET_ACCESS] = DENY.to_vec();
        let mut longer = Vec::new();
        present.encode(&mut longer);
        assert_eq!(longer.len(), bytes.len() + 2 + DENY.len());
        assert_eq!(Snapshot::decode(&mut Reader(&longer)), Ok(present));
        let mut empty_fifth = bytes.clone();
        empty_fifth.extend_from_slice(&[0, 0]);
        assert!(Snapshot::decode(&mut Reader(&empty_fifth)).is_err());
        assert!(Snapshot::decode(&mut Reader(&longer[..longer.len() - 1])).is_err());
        let mut with_reply = reply.clone();
        with_reply.extend_from_slice(&[0, 0]);
        assert!(config_owner::decode_info(&with_reply).is_err());
    }

    #[test]
    fn the_shell_revokes_the_default_through_the_fence_and_the_real_store() {
        let mut operator = interactive();
        let (first, before) = stored(&mut operator.store);
        let (status, mut operator, text) = run(operator, &format!("config apply {} net-access /tmp/deny", first.revision));
        assert_eq!(status, 0, "{text}");
        assert!(text.contains("immediate apply committed"), "{text}");
        // Committed and not yet active: admission is withdrawn, so the issuer
        // drains and fences; a scope would still read the old policy, which is
        // why the fence comes first.
        assert!(!operator.owner.new_network_admission());
        assert!(administrative_drain(false, false, operator.owner.new_network_admission()));
        assert_eq!(operator.owner.net_access(), default_text());
        assert_eq!(operator.owner.net_access_epoch, 0);
        let target = activate(&mut operator);
        assert_eq!(operator.owner.net_access(), DENY);
        assert_eq!(operator.owner.net_access_epoch, 1, "the issuer retires scopes of the old policy on this count");
        assert!(operator.owner.new_network_admission());
        let (policy, _) = policy_of(operator.owner.net_access(), None);
        assert!(policy.installed());
        assert_eq!(policy.check_name("www.example.org", Context::Remote), Err(Refusal::HostDenied));
        assert_eq!(policy_source(operator.owner.net_access()), AppPolicy::File);
        // One generation, selected whole; the other four are untouched.
        let (state, after) = stored(&mut operator.store);
        assert_eq!((state.good, state.previous, state.pending), (target, first.good, 0));
        assert_eq!(after.0[..4], before.0[..4]);
        assert_eq!(after.0[NET_ACCESS], DENY);
        // A change to another component carries the policy along and is not a policy change.
        let (status, mut operator, text) = run(operator, &format!("config apply {} hostname /tmp/host", state.revision));
        assert_eq!(status, 0, "{text}");
        activate(&mut operator);
        assert_eq!((operator.owner.net_access(), operator.owner.net_access_epoch), (DENY, 1));
        assert_eq!(stored(&mut operator.store).1.0[NET_ACCESS], DENY);
        // Granting again is the same act in the other direction.
        let revision = operator.owner.state.unwrap().revision;
        let (status, mut operator, text) = run(operator, &format!("config apply {revision} net-access /tmp/default"));
        assert_eq!(status, 0, "{text}");
        activate(&mut operator);
        assert_eq!((operator.owner.net_access(), operator.owner.net_access_epoch), (&default_text()[..], 2));
    }

    #[test]
    fn net_access_changes_are_checked_and_never_trialled() {
        let mut operator = interactive();
        let before = stored(&mut operator.store);
        let revision = before.0.revision;
        operator.store.calls = 0;
        let (status, operator, text) = run(operator, "config check net-access /tmp/bad");
        assert!(status != 0 && text.contains("net-access: line 2 invalid"), "{status} {text}");
        let (status, operator, text) = run(operator, "config check net-access /tmp/deny");
        assert!(status == 0 && text.contains("configuration net-access valid; no changes made"), "{status} {text}");
        let (status, operator, text) = run(operator, &format!("config apply {revision} net-access /tmp/bad"));
        assert!(status != 0 && text.contains("net-access: line 2 invalid"), "{status} {text}");
        let (status, mut operator, text) = run(operator, &format!("config try {revision} net-access /tmp/deny 30"));
        assert!(status != 0 && text.contains("application network policy changes cannot use a timed trial"), "{status} {text}");
        assert_eq!(operator.store.calls, 0, "refused before the store");
        assert_eq!(stored(&mut operator.store), before);
        assert_eq!(operator.owner.net_access(), default_text());
    }

    #[test]
    fn a_policy_cannot_give_any_a_private_range() {
        // `any` keeps the public-answers filter: no rule form opts it out by range.
        let text = b"absd-net-access/1\nresolver 10.0.2.3\nallow any 443 in 10.0.0.0/8\n";
        let (policy, note) = policy_of(text, None);
        assert!(!policy.installed() && note.contains("line 3: invalid"), "{note}");
        assert_eq!(policy_source(text), AppPolicy::Invalid);
        let mut operator = interactive();
        operator.files.insert("/tmp/any-range".into(), text.to_vec());
        let revision = operator.owner.state.unwrap().revision;
        let (status, operator, text) = run(operator, &format!("config apply {revision} net-access /tmp/any-range"));
        assert!(status != 0 && text.contains("net-access: line 3 invalid"), "{status} {text}");
        assert_eq!(operator.owner.net_access(), default_text());
    }

    #[test]
    fn an_invalid_image_policy_denies_and_is_reported_invalid() {
        // `config` never stores one, but an image can bring one.
        let bad = b"absd-net-access/1\nallow *.example 443\n";
        let mut store = RealStore::new();
        let mut legacy = valid();
        legacy.0[NET_ACCESS] = bad.to_vec();
        let owner = Owner::open_interactive(&mut store, legacy, &default_text());
        assert_eq!(owner.net_access(), bad, "kept for the operator to read and repair, not replaced by the default");
        let (policy, note) = policy_of(owner.net_access(), None);
        assert!(!policy.installed());
        assert_eq!(policy.check_name("www.example.org", Context::Remote), Err(Refusal::NoPolicy));
        assert!(note.contains("line 2: invalid; every request refused"), "{note}");
        assert_eq!(policy_source(owner.net_access()), AppPolicy::Invalid);
        // It refuses the network and nothing else: the machine runs its
        // generation, and a remote operator can still administer it.
        assert!(owner.error.is_none() && !owner.validation_error && owner.active_id == 1, "{:?}", owner.error);
        assert!(owner.ssh_admission());
        let operator = operator(store, owner);
        let revision = operator.owner.state.unwrap().revision;
        assert!(!operator.origin.local);
        let (status, operator, text) = run(operator, "config show net-access");
        assert!(status == 0 && text.contains("allow *.example 443") && text.contains("storage=ok"), "{text}");
        // Any change must leave a whole valid profile, so the repair comes first or along.
        let (status, operator, text) = run(operator, &format!("config apply {revision} hostname /tmp/host"));
        assert!(status != 0 && text.contains("net-access: line 2 invalid"), "{status} {text}");
        let (status, mut operator, text) = run(operator, &format!("config apply {revision} hostname /tmp/host net-access /tmp/deny"));
        assert_eq!(status, 0, "{text}");
        activate(&mut operator);
        assert_eq!(operator.owner.net_access(), DENY);
        assert_eq!(policy_source(operator.owner.net_access()), AppPolicy::File);
    }

    #[test]
    fn an_oversized_image_policy_is_left_out_and_does_not_break_the_other_four() {
        let mut store = RealStore::new();
        let mut legacy = valid();
        legacy.0[NET_ACCESS] = vec![b'#'; config::MAX_FILE + 1];
        let owner = Owner::open_interactive(&mut store, legacy, &default_text());
        // Not the default in its place, and not a failed configuration either.
        assert!(owner.net_access().is_empty());
        assert!(owner.error.is_none() && owner.active_id == 1, "{:?}", owner.error);
        let (_, snapshot) = stored(&mut store);
        assert!(snapshot.0[NET_ACCESS].is_empty());
        assert_eq!(snapshot.0[..4], valid().0[..4]);
        assert!(!policy_of(owner.net_access(), None).0.installed());
        assert_eq!(policy_source(owner.net_access()), AppPolicy::None);
    }

    #[test]
    fn the_store_itself_refuses_a_trial_that_changes_net_access() {
        let mut operator = interactive();
        let before = stored(&mut operator.store);
        let mut candidate = before.1.clone();
        candidate.0[1] = b"port 2222\n".to_vec();
        for net in [DENY, b""] {
            candidate.0[NET_ACCESS] = net.to_vec();
            let mut request = vec![config::TRY];
            request.extend_from_slice(&before.0.revision.to_le_bytes());
            request.extend_from_slice(&5u16.to_le_bytes());
            candidate.encode(&mut request);
            assert!(operator.store.call(&request).is_err());
            assert_eq!(stored(&mut operator.store), before);
        }
    }
}

#[test]
fn hostname_shell_imports_installer_slot_and_renames_only_the_saved_name() {
    for local in [true, false] {
        let mut operator = live(local);
        let mut setup = valid();
        setup.0[3] = format!("{:<63}\n", "lab-1.home").into_bytes();
        operator.store = RealStore::new();
        operator.owner = Owner::open(&mut operator.store, setup);
        let mut expected = valid();
        expected.0[3] = b"lab-1.home\n".to_vec();
        assert_eq!(operator.owner.desired, expected);

        let mut shell = Shell::new(operator, "/".into());
        let mut run = |line: &str| {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let status = absd_sh::session(&mut shell, Mode::Command(line.into()),
                &mut "".as_bytes(), &mut out, &mut err);
            (status, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
        };
        assert_eq!(run("hostname"), (0, "lab-1.home\n".into(), String::new()));
        assert_ne!(run("hostname invalid_").0, 0);
        assert_eq!(run("hostname").1, "lab-1.home\n");
        let (status, text, error) = run("hostname new-lab");
        assert_eq!(status, 0, "{error}");
        assert!(text.contains("Computer name saved"));
        expected.0[3] = b"new-lab\n".to_vec();
        let reopened = Owner::open(&mut shell.host.store, valid());
        assert_eq!(reopened.desired, expected);
    }
}
