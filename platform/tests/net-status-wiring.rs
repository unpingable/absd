//! The actual served diagnostics module with a local NetWatch input fixture.
//! This covers its projection/wiring, not NIC reads or the runtime loop.
extern crate self as absd_net;

#[derive(Clone, Copy)]
pub enum Carrier {
    Unknown,
    Down,
    Up,
}
pub struct NetWatch {
    carrier: Carrier,
    disabled: Option<bool>,
}
impl NetWatch {
    pub fn new() -> Self { Self { carrier: Carrier::Unknown, disabled: None } }
    pub fn carrier(&self) -> Carrier {
        self.carrier
    }
    pub fn disabled_reading(&self) -> Option<bool> {
        self.disabled
    }
    pub fn disabled(&self) -> bool {
        self.disabled == Some(true)
    }
}
pub mod serve {
    #[derive(Clone, Copy)]
    pub enum Ipv4Source {
        Static,
        Dhcp,
        Unconfigured,
    }
    pub struct Ipv4State {
        pub address: [u8; 4],
        pub prefix: u8,
        pub gateway: Option<[u8; 4]>,
    }
}
mod oplog {
    std::thread_local! { static NOTICES: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) }; }
    pub fn notice(text: &str) {
        NOTICES.with(|v| v.borrow_mut().push(text.into()));
    }
    pub fn take() -> Vec<String> {
        NOTICES.with(|v| std::mem::take(&mut *v.borrow_mut()))
    }
}
// The stock image's name for the worker (served-core/src/presentation.rs).
mod presentation {
    pub const COMPONENT: &str = "sshd";
}
// 51ef7ac3e builds the SSH worker separately. Its lease deadlines
// (adaa5e713) are distinct from the neutral worker's IPv4 source.
#[path = "../ssh/src/net_diagnostics.rs"]
mod ssh_diagnostics;
#[path = "../served/src/net_diagnostics.rs"]
mod diagnostics;
use absd_fsd::net_status::{Carrier as SampleCarrier, Listener, Record};

fn owner() -> diagnostics::Diagnostics {
    oplog::take();
    diagnostics::Diagnostics::new(*b"0123456789abcdef0123456789abcdef", 7, false, 22)
}

fn observation(start: u64, end: u64, changed: bool, draining: bool) -> diagnostics::Sample {
    diagnostics::Sample {
        lease: None,
        start,
        end,
        device_changed: changed,
        listener: Listener::Listening,
        draining,
        ipv4_source: serve::Ipv4Source::Static,
        ipv4: Some(serve::Ipv4State {
            address: [10, 0, 2, 15],
            prefix: 24,
            gateway: Some([10, 0, 2, 2]),
        }),
    }
}
fn directory(name: &str) -> std::path::PathBuf {
    let path =
        std::env::temp_dir().join(format!("absd-net-wiring-{}-{}", name, std::process::id()));
    std::fs::create_dir(&path).unwrap();
    path
}
#[test]
fn draining_precedes_disabled_fault_in_actual_diagnostics_projection() {
    let dir = directory("draining");
    let path = dir.join("sample");
    let mut diagnostics = owner();
    let watch = NetWatch {
        carrier: Carrier::Down,
        disabled: Some(true),
    };
    diagnostics.fresh_to(&path, &watch, observation(1000, 1001, true, true));
    let record = Record::parse(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(record.listener, Listener::Draining);
    assert_eq!(record.carrier, SampleCarrier::Down);
    assert_eq!(record.disabled, Some(true));
    assert!(oplog::take().is_empty());
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
#[test]
fn actual_diagnostics_forwards_device_changed_and_keeps_notice_across_skipped_pass() {
    let dir = directory("changed");
    let parent = dir.join("missing");
    let path = parent.join("sample");
    let watch = NetWatch {
        carrier: Carrier::Up,
        disabled: Some(false),
    };
    let mut diagnostics = owner();
    diagnostics.fresh_to(&path, &watch, observation(1000, 1000, false, false)); // failed open: first notice
    diagnostics.fresh_to(&path, &watch, observation(1001, 1001, false, false)); // skipped: must not clear notice
    diagnostics.fresh_to(&path, &watch, observation(1002, 1002, true, false)); // forwarded change forces failed retry
    assert_eq!(oplog::take().len(), 1);
    std::fs::create_dir(&parent).unwrap();
    diagnostics.fresh_to(&path, &watch, observation(1003, 1003, true, false)); // forwarded change forces success
    assert_eq!(
        Record::parse(&std::fs::read(&path).unwrap()).unwrap().end,
        1003
    );
    diagnostics.fresh_to(&path, &watch, observation(1004, 1004, false, false));
    assert_eq!(
        Record::parse(&std::fs::read(&path).unwrap()).unwrap().end,
        1003
    );
    assert!(oplog::take().is_empty());
    // An invalid module-boundary fixture exercises a new error after success.
    // The real NetWatch never returns this inconsistent carrier/flag pair.
    let malformed = NetWatch {
        carrier: Carrier::Up,
        disabled: None,
    };
    diagnostics.fresh_to(&path, &malformed, observation(1005, 1005, true, false));
    assert_eq!(oplog::take().len(), 1); // Ok(true) cleared the previous streak
    assert_eq!(
        Record::parse(&std::fs::read(&path).unwrap()).unwrap().end,
        1003
    );
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(parent).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn owner_readback_change_republishes_and_unknown_clears_prior_binding() {
    use absd_fsd::net_status::Ipv4Source;
    let dir = directory("effective");
    let path = dir.join("sample");
    let mut diagnostics = owner();
    let watch = NetWatch {
        carrier: Carrier::Up,
        disabled: Some(false),
    };
    diagnostics.fresh_to(&path, &watch, observation(1000, 1000, false, false));
    let mut next = observation(1001, 1001, false, false);
    next.ipv4.as_mut().unwrap().gateway = None;
    diagnostics.fresh_to(&path, &watch, next);
    let record = Record::parse(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(record.ipv4_source, Ipv4Source::Engine);
    assert_eq!(record.gateway, None);
    assert_eq!(record.end, 1001);
    let mut next = observation(1002, 1002, false, false);
    next.ipv4 = None;
    next.ipv4_source = serve::Ipv4Source::Unconfigured;
    next.listener = Listener::Fault;
    diagnostics.fresh_to(&path, &watch, next);
    let record = Record::parse(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(record.ipv4_source, Ipv4Source::Unknown);
    assert_eq!(record.address, [0; 4]);
    assert_eq!(record.listener, Listener::Fault);
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn dhcp_binding_is_published_as_leased_engine_state() {
    use absd_fsd::net_status::Ipv4Source;
    let dir = directory("dhcp");
    let path = dir.join("sample");
    let mut diagnostics = owner();
    let watch = NetWatch { carrier: Carrier::Up, disabled: Some(false) };
    let mut sample = observation(1000, 1000, false, false);
    sample.ipv4_source = serve::Ipv4Source::Dhcp;
    diagnostics.fresh_to(&path, &watch, sample);
    assert_eq!(Record::parse(&std::fs::read(&path).unwrap()).unwrap().ipv4_source, Ipv4Source::Dhcp);
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn no_remote_transport_is_absent_not_a_listener_fault() {
    let dir = directory("absent");
    let path = dir.join("sample");
    let mut diagnostics = diagnostics::Diagnostics::new(*b"0123456789abcdef0123456789abcdef", 7, false, 0);
    let watch = NetWatch { carrier: Carrier::Down, disabled: Some(true) };
    let mut sample = observation(1000, 1000, false, false);
    sample.listener = Listener::Absent;
    diagnostics.fresh_to(&path, &watch, sample);
    let record = Record::parse(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(record.listener, Listener::Absent);
    assert_eq!(record.port, 0);
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn application_standing_is_published_at_once_for_policy_and_bounded_for_grant_counts() {
    use absd_fsd::net_status::{AppPolicy, Appnet};
    use diagnostics::GRANT_COUNT_TICKS;
    let dir = directory("appnet");
    let path = dir.join("sample");
    let watch = NetWatch {
        carrier: Carrier::Up,
        disabled: Some(false),
    };
    let read = |path: &std::path::Path| Record::parse(&std::fs::read(path).unwrap()).unwrap();
    let standing = |policy, generation, live| Appnet { policy, generation, live, capacity: 6 };
    let mut diagnostics = owner();
    // Never told: the version 2 record, as before.
    diagnostics.fresh_to(&path, &watch, observation(1000, 1000, false, false));
    assert_eq!(&std::fs::read(&path).unwrap()[..8], b"ABSDNET2");
    assert_eq!(read(&path).appnet, None);
    // Told: the next fresh sample carries it, without waiting for the hourly period.
    diagnostics.set_appnet(standing(AppPolicy::Default, 1, 0));
    diagnostics.fresh_to(&path, &watch, observation(1001, 1001, false, false));
    assert_eq!(&std::fs::read(&path).unwrap()[..8], b"ABSDNET3");
    assert_eq!((read(&path).end, read(&path).appnet), (1001, Some(standing(AppPolicy::Default, 1, 0))));
    // Unchanged standing: nothing is written.
    diagnostics.fresh_to(&path, &watch, observation(1002, 1002, false, false));
    assert_eq!(read(&path).end, 1001);
    // A grant count alone waits out its bound, then is published.
    diagnostics.set_appnet(standing(AppPolicy::Default, 1, 1));
    diagnostics.fresh_to(&path, &watch, observation(1001 + GRANT_COUNT_TICKS - 1, 1001 + GRANT_COUNT_TICKS - 1, false, false));
    assert_eq!((read(&path).end, read(&path).appnet.unwrap().live), (1001, 0));
    diagnostics.fresh_to(&path, &watch, observation(1001 + GRANT_COUNT_TICKS, 1001 + GRANT_COUNT_TICKS, false, false));
    assert_eq!((read(&path).end, read(&path).appnet.unwrap().live), (1001 + GRANT_COUNT_TICKS, 1));
    // A revocation is not held back by that bound, even one tick later.
    let revoked = standing(AppPolicy::File, 2, 0);
    diagnostics.set_appnet(revoked);
    diagnostics.fresh_to(&path, &watch, observation(1002 + GRANT_COUNT_TICKS, 1002 + GRANT_COUNT_TICKS, false, false));
    assert_eq!((read(&path).end, read(&path).appnet), (1002 + GRANT_COUNT_TICKS, Some(revoked)));
    // A publication made for another reason carries the current count with it.
    diagnostics.set_appnet(standing(AppPolicy::File, 2, 1));
    diagnostics.fresh_to(&path, &watch, observation(1003 + GRANT_COUNT_TICKS, 1003 + GRANT_COUNT_TICKS, true, false));
    assert_eq!(read(&path).appnet.unwrap().live, 1);
    assert!(oplog::take().is_empty());
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn a_failed_application_publication_is_retried_by_the_file_bound_not_every_sample() {
    use absd_fsd::net_status::{AppPolicy, Appnet};
    let dir = directory("appnet-failed");
    let parent = dir.join("missing");
    let path = parent.join("sample");
    let watch = NetWatch {
        carrier: Carrier::Up,
        disabled: Some(false),
    };
    let mut diagnostics = owner();
    diagnostics.set_appnet(Appnet { policy: AppPolicy::Default, generation: 1, live: 0, capacity: 6 });
    diagnostics.fresh_to(&path, &watch, observation(1000, 1000, false, false)); // fails: no directory
    assert_eq!(oplog::take().len(), 1);
    std::fs::create_dir(&parent).unwrap();
    // The standing has not changed since the attempt, so it does not force another write.
    diagnostics.fresh_to(&path, &watch, observation(1001, 1001, false, false));
    assert!(!path.exists());
    // The file's own five-second retry writes it.
    diagnostics.fresh_to(&path, &watch, observation(6000, 6000, false, false));
    let record = Record::parse(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(record.appnet.map(|a| a.policy), Some(AppPolicy::Default));
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(parent).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn same_binding_refresh_publishes_a_new_deadline_before_the_heartbeat() {
    use absd_fsd::net_status::{Dhcp, Origin};
    let dir = directory("lease");
    let path = dir.join("sample");
    let watch = NetWatch { carrier: Carrier::Up, disabled: Some(false) };
    let mut diagnostics = ssh_diagnostics::Diagnostics::new(
        *b"0123456789abcdef0123456789abcdef", 7, false, 22,
    );
    for (tick, phase, expiry) in [(1, Dhcp::Bound, 50000), (2, Dhcp::Bound, 80000),
                                  (3, Dhcp::Rebinding, 80000), (4, Dhcp::Expired, 0)] {
        diagnostics.set_lease(Some((phase, expiry)));
        let sample = ssh_diagnostics::Sample {
            start: tick,
            end: tick,
            device_changed: false,
            ipv4: observation(tick, tick, false, false).ipv4.filter(|_| expiry != 0),
            listening: expiry != 0,
            draining: false,
        };
        diagnostics.fresh_to(&path, &watch, sample);
        let record = Record::parse(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(record.origin, Origin::Dhcp(phase, expiry));
        assert_eq!(record.end, tick);
    }
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
