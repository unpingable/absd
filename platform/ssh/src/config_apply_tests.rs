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
struct Disk(Rc<RefCell<BTreeMap<u64, [u8; SECTOR]>>>);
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
struct RealStore {
    server: Server<Disk>,
    calls: usize,
    lose_ack: bool,
}
impl RealStore {
    fn new() -> Self {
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
fn valid() -> Snapshot {
    let key = base64::engine::general_purpose::STANDARD.encode(crate::keys::public_blob(&[7; 32]));
    Snapshot([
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
