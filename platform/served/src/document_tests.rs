use crate::{
    Config, ExecMode,
    conn::Command,
    document::{Lease, next_port, peer},
};

fn admitted(command: &Command, config: &Config, terminal: bool) -> std::io::Result<bool> {
    let argv = config.argv(command).map_err(std::io::Error::other)?;
    crate::document::admitted(command, &argv, config, terminal)
}

fn config() -> Config {
    let mut config = Config::defaults();
    config.exec_mode = ExecMode::Argv;
    config
}
fn command() -> String {
    "/bin/https-document --boot 0123456789abcdef0123456789abcdef --pit-ms 123 --rtc 456 --utc-ms 456000 --uncertainty 1000".into()
}
fn exec(text: impl Into<String>) -> Command {
    Command::Exec(text.into())
}

#[test]
fn exact_direct_attestation_is_admitted() {
    assert!(admitted(&exec(command()), &config(), false).unwrap());
}
#[test]
fn sample_never_requests_network_authority() {
    for terminal in [false, true] {
        for mode in [ExecMode::Argv, ExecMode::Shell] {
            let mut config = config();
            config.exec_mode = mode;
            assert!(!admitted(&exec("/bin/https-document --sample"), &config, terminal).unwrap());
        }
    }
}
#[test]
fn ordinary_commands_and_shell_remain_unselected() {
    for command in [
        Command::Shell,
        exec("echo ok"),
        exec("https-document --sample"),
    ] {
        assert!(!admitted(&command, &config(), false).unwrap());
    }
}
#[test]
fn pty_and_shell_mode_cannot_issue_document_grants() {
    assert!(admitted(&exec(command()), &config(), true).is_err());
    let mut shell = config();
    shell.exec_mode = ExecMode::Shell;
    assert!(admitted(&exec(command()), &shell, false).is_err());
}
#[test]
fn shell_syntax_and_non_space_separators_refuse() {
    for suffix in [" | cat", "; true", " > /tmp/f", " &", "\n", "\t"] {
        assert!(admitted(&exec(format!("{}{suffix}", command())), &config(), false).is_err());
    }
}
#[test]
fn unknown_duplicate_extra_and_parent_expiry_arguments_refuse() {
    for text in [
        command().replace("--rtc", "--pit-ms"),
        command().replace("--rtc", "--unknown"),
        format!("{} --grant-expiry 999", command()),
        format!("{} extra", command()),
        "/bin/https-document".into(),
        "/bin/https-document --sample extra".into(),
    ] {
        assert!(admitted(&exec(text), &config(), false).is_err());
    }
}
#[test]
fn attestation_integer_boundaries_are_canonical() {
    for value in ["0", "18446744073709551615"] {
        assert!(
            admitted(
                &exec(command().replace("--pit-ms 123", &format!("--pit-ms {value}"))),
                &config(),
                false
            )
            .unwrap()
        );
    }
    for value in ["00", "0123", "+123", "-1", "1.0", "18446744073709551616"] {
        assert!(
            admitted(
                &exec(command().replace("--pit-ms 123", &format!("--pit-ms {value}"))),
                &config(),
                false
            )
            .is_err()
        );
    }
}
#[test]
fn boot_identity_requires_exact_lowercase_hex() {
    for value in [
        "0123456789ABCDEF0123456789abcdef",
        "0123456789abcdef",
        "g123456789abcdef0123456789abcdef",
    ] {
        assert!(
            admitted(
                &exec(command().replace("0123456789abcdef0123456789abcdef", value)),
                &config(),
                false
            )
            .is_err()
        );
    }
}
#[test]
fn command_length_is_bounded_before_admission() {
    assert!(
        admitted(
            &exec(format!("{}{}", command(), " ".repeat(257))),
            &config(),
            false
        )
        .is_err()
    );
}
#[test]
fn peer_is_first_line_only_and_port_boundaries_are_exact() {
    for port in [1, 65535] {
        assert_eq!(
            peer(format!("peer=192.0.2.1:{port}\nname=example.test\n").as_bytes()).unwrap(),
            ([192, 0, 2, 1], port)
        );
    }
    assert!(peer(b"name=example.test\npeer=192.0.2.1:443\n").is_err());
}
#[test]
fn peer_rejects_noncanonical_and_unbounded_input() {
    for text in [
        "peer=192.000.2.1:443",
        "peer=192.0.2.1:0443",
        "peer=192.0.2.1:0",
        "peer=192.0.2.1:65536",
        "peer=example.test:443",
        "peer=[::1]:443",
        "peer=192.0.2.1:443\r\n",
        " peer=192.0.2.1:443",
        "peer=192.0.2.1:+443",
    ] {
        assert!(peer(text.as_bytes()).is_err(), "{text}");
    }
    assert!(peer(&[b'x'; 4097]).is_err());
    assert!(peer(b"peer=192.0.2.1:443\n\xff").is_err());
}
#[test]
fn original_expiry_is_exclusive_and_cannot_be_renewed() {
    let mut lease = Lease::new(100, 15100);
    assert!(lease.observe(15099, true));
    assert!(!lease.observe(15100, true));
    assert!(!lease.observe(101, true));
}
#[test]
fn cancellation_link_refusal_and_clock_regression_are_sticky() {
    let mut cancelled = Lease::new(100, 15100);
    assert!(!cancelled.observe(101, false));
    assert!(!cancelled.observe(102, true));
    let mut rewind = Lease::new(100, 15100);
    assert!(rewind.observe(101, true));
    assert!(!rewind.observe(100, true));
    assert!(!rewind.observe(102, true));
}

#[test]
fn resolved_document_aliases_refuse_caller_expiry_and_attestation() {
    for path in [
        "https-document",
        "/bin//https-document",
        "/bin/./https-document",
        "bin/https-document",
        "/bin/../bin/https-document",
        "///bin/https-document/",
    ] {
        for text in [
            command().replacen("/bin/https-document", path, 1),
            format!(
                "{} --grant-expiry 15100",
                command().replacen("/bin/https-document", path, 1)
            ),
        ] {
            assert!(admitted(&exec(text), &config(), false).is_err(), "{path}");
        }
        assert!(!admitted(&exec(format!("{path} --sample")), &config(), false).unwrap());
    }
}
#[test]
fn shell_resolution_cannot_send_the_reserved_program_to_ordinary_stdio() {
    for path in [
        "https-document",
        "/bin//https-document",
        "/bin/./https-document",
    ] {
        let mut shell = config();
        shell.exec_mode = ExecMode::Shell;
        assert!(
            admitted(
                &exec(command().replacen("/bin/https-document", path, 1)),
                &shell,
                false
            )
            .is_err()
        );
        assert!(
            admitted(
                &exec(format!(
                    "{} | cat",
                    command().replacen("/bin/https-document", path, 1)
                )),
                &config(),
                false
            )
            .is_err()
        );
    }
}
#[test]
fn unrelated_configured_program_name_is_not_reserved() {
    let mut config = config();
    config.bin_dir = "/tools".into();
    assert!(!admitted(&exec("https-document other arguments"), &config, false).unwrap());
}
#[test]
fn issuer_ephemeral_cursor_advances_and_wraps_within_range() {
    let mut cursor = 0;
    assert_eq!(next_port(&mut cursor), 49152);
    assert_eq!(next_port(&mut cursor), 49153);
    cursor = 16383;
    assert_eq!(next_port(&mut cursor), 65535);
    assert_eq!(next_port(&mut cursor), 49152);
    cursor = u16::MAX;
    assert_eq!(next_port(&mut cursor), 65535);
    assert_eq!(next_port(&mut cursor), 49152);
}

// The former separate time-restore runner's actual issuer/endpoint controls.
mod configuration_leases {
use crate::{config_owner, config_request, document, keys};
use std::{cell::Cell,sync::Mutex};
thread_local! { static NOW:Cell<u64>=const{Cell::new(0)}; }
static SERIAL:Mutex<()>=Mutex::new(());
fn ticks()->u64{NOW.with(Cell::get)}
fn boot_millis()->u64{ticks()}
struct Wire;
impl absd_net::Link for Wire {
    fn mac(&self) -> [u8; 6] {
        [2, 0, 0, 0, 0, 15]
    }
    // The production setting on the default NIC: the full receive burst.
    fn backend(&self) -> absd_net::NicBackend {
        absd_net::NicBackend::E1000
    }
    fn send(&mut self, _: &[u8]) -> Result<(), i64> {
        Ok(())
    }
    fn receive(&mut self, _: &mut [u8; absd_net::FRAME_MAX], _: u64) -> Result<Option<usize>, i64> {
        Ok(None)
    }
    fn now_ms(&self) -> u64 {
        boot_millis()
    }
    fn pause(&self, _: u64) {}
    fn fill_entropy(&mut self, bytes: &mut [u8]) -> Result<(), i64> {
        // PREDICTABLE: this host test link has no entropy source.
        bytes.fill(0x5a);
        Ok(())
    }
}
use absd_net::serve::Host as _;
fn stack() -> absd_netstack::adapter::NativeStack<Wire> {
    absd_netstack::adapter::NativeStack::open_net_with(Wire, absd_net::Config::qemu_user(), absd_netstack::Secret::from_test_seed(0x156)).unwrap()
}
struct Store {
    state: absd_fsd::config::State,
    good: absd_fsd::config::Snapshot,
    candidate: absd_fsd::config::Snapshot,
    deadline: Option<u64>,
}
impl Store {
    fn new() -> Self {
        use base64::Engine;
        let key = base64::engine::general_purpose::STANDARD.encode(keys::public_blob(&[7; 32]));
        let good = absd_fsd::config::Snapshot::ssh([
            b"address 10.0.2.15\nnetmask 255.255.255.0\n".to_vec(),
            b"port 22\n".to_vec(),
            format!("ssh-ed25519 {key}\n").into_bytes(),
            b"absd\n".to_vec(),
        ]);
        Self {
            state: absd_fsd::config::State {
                revision: 2,
                good: 1,
                previous: 0,
                pending: 0,
                next: 2,
            },
            candidate: good.clone(),
            good,
            deadline: None,
        }
    }
}
impl config_owner::Store for Store {
    fn call(&mut self, bytes: &[u8]) -> Result<config_owner::Info, String> {
        use absd_fsd::{config, proto::Reader};
        let mut r = Reader(bytes);
        let op = r.u8().unwrap();
        if op != config::GET {
            assert_eq!(r.u64(), Some(self.state.revision));
            match op {
                config::TRY => {
                    let seconds = r.u16().unwrap();
                    self.candidate = config::Snapshot::decode(&mut r).unwrap();
                    self.state.pending = self.state.next;
                    self.state.next += 1;
                    self.state.revision += 2;
                    self.deadline = Some(ticks() + u64::from(seconds) * 1000);
                }
                config::ROLLBACK => {
                    assert_eq!(r.u64(), Some(self.state.pending));
                    self.state.pending = 0;
                    self.state.revision += 1;
                    self.deadline = None;
                }
                _ => panic!("unexpected FSD control op"),
            }
            assert!(r.0.is_empty());
        }
        Ok(config_owner::Info {
            state: Some(self.state),
            deadline: self.deadline,
            snapshot: Some(if self.state.pending != 0 {
                self.candidate.clone()
            } else {
                self.good.clone()
            }),
        })
    }
}
fn store_good()->absd_fsd::config::Snapshot{Store::new().good}
fn document_admission_case(phase: config_owner::Phase, transport: bool, allowed: bool) {
    let _serial = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut store = Store::new();
    let mut owner = config_owner::Owner::open(&mut store, store_good());
    owner.phase = phase;
    if transport {
        owner.active.0[0] = b"address 10.0.2.17\nnetmask 255.255.255.0\n".to_vec();
    }
    let mut stack = stack();
    let issuer = document::Issuer::<()>::default();
    let endpoint = issuer.prepare_with(owner.new_network_admission(), || {
        document_grant(&mut stack, 51000)
    });
    assert_eq!(endpoint.is_ok(), allowed);
    assert_eq!(stack.configuration_busy(), allowed);
}
#[test]
fn production_document_transport_trial_cannot_grant_an_endpoint() {
    document_admission_case(config_owner::Phase::Trial, true, false)
}
#[test]
fn production_document_nontransport_trial_and_stable_allow_network() {
    document_admission_case(config_owner::Phase::Trial, false, true);
    document_admission_case(config_owner::Phase::Stable, false, true)
}
#[test]
fn production_document_restore_and_unknown_cannot_start_new_leases() {
    for phase in [
        config_owner::Phase::Drain,
        config_owner::Phase::Restore,
        config_owner::Phase::UnknownConfirm,
        config_owner::Phase::Apply,
        config_owner::Phase::UnknownApply,
    ] {
        document_admission_case(phase, false, false);
    }
}
fn existing_lease_survives_fenced_admission(phase:config_owner::Phase) {
    let _serial = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut stack = stack();
    let mut store = Store::new();
    let mut owner = config_owner::Owner::open(&mut store, store_good());
    let mut issuer = document::Issuer::default();
    let mut channel = issuer
        .prepare_with(owner.new_network_admission(), || {
            document_grant(&mut stack, 51001)
        })
        .unwrap();
    let lease = std::rc::Rc::new(std::cell::RefCell::new(document::Lease::new(0, 15000)));
    issuer.attach_active(lease.clone());
    owner.phase = phase;
    assert_eq!(
        issuer
            .prepare_with(owner.new_network_admission(), || Ok(()))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(!issuer.idle());
    assert!(lease.borrow_mut().observe(1000, true));
    assert!(stack.configuration_busy());
    NOW.with(|n| n.set(1000));
    assert!(channel.poll(&mut stack, &mut IdlePipe));
    assert!(!lease.borrow_mut().observe(15000, true));
    channel.revoke(&mut stack);
    assert!(!stack.configuration_busy());
}

#[test]
fn production_document_unknown_and_apply_preserve_existing_lease_and_endpoint() {
    for phase in [config_owner::Phase::UnknownConfirm,config_owner::Phase::Apply,config_owner::Phase::UnknownApply] {
        existing_lease_survives_fenced_admission(phase);
    }
}

fn document_grant(
    stack: &mut absd_netstack::adapter::NativeStack<Wire>,
    port: u16,
) -> std::io::Result<absd_net::stream::channel::Channel> {
    absd_net::stream::channel::Channel::grant(
        stack,
        absd_net::stream::Grant {
            local_port: port,
            peer: absd_net::datagram::Address {
                ip: [10, 0, 2, 2],
                port: 443,
            },
            connect_timeout_ms: 5000,
            lifetime_ms: 15000,
        },
    )
    .map_err(|e| std::io::Error::other(format!("{e:?}")))
}
struct IdlePipe;
impl absd_net::datagram::channel::Pipe for IdlePipe {
    fn read(&mut self, _: &mut [u8]) -> Result<Option<usize>, i64> {
        Ok(None)
    }
    fn write(&mut self, bytes: &[u8]) -> Result<Option<usize>, i64> {
        Ok(Some(bytes.len()))
    }
    fn now_ms(&self) -> u64 {
        boot_millis()
    }
}

#[test]
fn production_document_same_pass_admission_cannot_cross_transport_try() {
    let _serial = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut store = Store::new();
    let mut owner = config_owner::Owner::open(&mut store, store_good());
    let mut stack = stack();
    let mut issuer = document::Issuer::<()>::default();
    issuer
        .prepare_with(owner.new_network_admission(), || Ok(()))
        .unwrap();
    issuer.attach_active(());
    assert!(!stack.configuration_busy());
    let request = || config_request::Request::Try {
        revision: 2,
        component: 0,
        seconds: 5,
        bytes: b"address 10.0.2.17\nnetmask 255.255.255.0\n".to_vec(),
    };
    let origin = config_owner::Origin {
        session: 1,
        generation: 0,
        local: true,
    };
    assert!(
        owner
            .request(
                &mut store,
                origin,
                request(),
                0,
                stack.configuration_busy() || !issuer.idle()
            )
            .unwrap_err()
            .contains("busy")
    );
    assert_eq!(store.state.pending, 0);
    let issuer = document::Issuer::<()>::default();
    owner
        .request(&mut store, origin, request(), 0, false)
        .unwrap();
    for _ in 0..8 {
        assert_eq!(
            issuer
                .prepare_with(owner.new_network_admission(), || document_grant(
                    &mut stack, 51002
                ))
                .err()
                .unwrap()
                .kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
    assert!(!stack.configuration_busy());
}
#[test]
fn production_document_port_trial_and_immediate_policy_transitions_refuse_new_leases() {
    let mut store=Store::new();let mut owner=config_owner::Owner::open(&mut store,store_good());
    owner.phase=config_owner::Phase::Trial;owner.active.0[1]=b"port 2201\n".to_vec();
    assert!(!owner.new_network_admission());
    for phase in [config_owner::Phase::Apply,config_owner::Phase::UnknownApply] {
        document_admission_case(phase,false,false);
    }
}

}
