use super::*;
use crate::config_apply_tests::{RealStore, valid};
use crate::config_owner::Origin;
use crate::config_request::Request;

const IP: Ipv4State = Ipv4State {
    address: [192, 0, 2, 9],
    prefix: 24,
    gateway: Some([192, 0, 2, 1]),
};

#[test]
fn network_keeps_link_address_and_router_evidence_separate() {
    let owner = Owner::open(&mut RealStore::new(), valid());
    let mut net = Network::default();
    assert_eq!(
        net.describe(&owner, 0),
        "Network: service unavailable. No IPv4 address.\n"
    );

    net.observe(Carrier::Up, false, Some(IP), true);
    assert_eq!(
        net.describe(&owner, 0),
        "Network: connected (cable plugged in). Address 192.0.2.9/24. Router answered: not confirmed.\n"
    );

    net.observe(Carrier::Down, false, Some(IP), true);
    assert_eq!(
        net.describe(&owner, 0),
        "Network: link down (check the cable; restart after changing network ports). Address 192.0.2.9/24. Router answered: not confirmed.\n"
    );

    net.observe(Carrier::Unknown, false, None, true);
    assert_eq!(
        net.describe(&owner, 0),
        "Network: link not confirmed. IPv4 address not confirmed. Router answered: not confirmed.\n"
    );

    net.observe(Carrier::Up, true, Some(IP), true);
    assert_eq!(
        net.describe(&owner, 0),
        "Network: disabled. Address 192.0.2.9/24. Router answered: not confirmed.\n"
    );

    net.observe(
        Carrier::Up,
        false,
        Some(Ipv4State {
            address: [0; 4],
            prefix: 0,
            gateway: None,
        }),
        true,
    );
    assert_eq!(
        net.describe(&owner, 0),
        "Network: connected (cable plugged in). No IPv4 address. Router answered: not confirmed.\n"
    );

    net.observe(
        Carrier::Up,
        false,
        Some(Ipv4State {
            gateway: None,
            ..IP
        }),
        true,
    );
    assert_eq!(
        net.describe(&owner, 0),
        "Network: connected (cable plugged in). Address 192.0.2.9/24. No router configured.\n"
    );
}

const ZERO: Ipv4State = Ipv4State {
    address: [0; 4],
    prefix: 0,
    gateway: None,
};

#[test]
fn local_only_explains_the_boot_decision() {
    let owner = Owner::open(&mut RealStore::new(), valid());
    for (off, card, reason) in [
        (true, true, "turned off by configuration"),
        (true, false, "turned off by configuration"),
        (false, false, "no usable network card available at boot"),
        (false, true, "service unavailable"),
    ] {
        assert_eq!(
            Network::local_only(off, card).describe(&owner, 0),
            format!("Network: {reason}. No IPv4 address.\n")
        );
    }
}

#[test]
fn network_reports_lease_loss_and_link_down_without_guessing() {
    let owner = Owner::open(&mut RealStore::new(), valid());
    let mut net = Network::default();
    net.observe(Carrier::Up, false, Some(ZERO), true);
    for (phase, reason) in [
        (Dhcp::Nak, "DHCP server refused the address"),
        (Dhcp::Expired, "DHCP lease expired"),
        (Dhcp::TooShort(20), "DHCP lease was too short"),
        (Dhcp::Conflict, "another device is using the address"),
        (Dhcp::LinkDown, "waiting for the network link"),
    ] {
        net.observe_dhcp(Some(phase), 0);
        let text = net.describe(&owner, 0);
        assert!(text.contains(reason) && !text.contains("Getting"), "{text}");
    }
    net.observe_dhcp(Some(Dhcp::Acquiring), 0);
    net.observe(Carrier::Down, false, Some(ZERO), false);
    let text = net.describe(&owner, 0);
    assert!(
        text.contains("restart after changing network ports") && !text.contains("Getting"),
        "{text}"
    );
}

#[test]
fn network_says_a_lease_is_in_progress_and_the_router_unchecked() {
    let owner = Owner::open(&mut RealStore::new(), valid());
    let mut net = Network::default();
    net.observe(Carrier::Up, false, Some(ZERO), true);
    net.observe_dhcp(Some(Dhcp::Acquiring), 1_000);
    assert_eq!(
        net.describe(&owner, 1_000),
        "Network: connected (cable plugged in). Getting an address from DHCP. Router answered: not yet checked.\n"
    );
    // Still pending just inside the reporting bound, even if the engine
    // has not yet published any address state.
    net.observe(Carrier::Up, false, None, true);
    assert!(net.describe(&owner, 60_999).contains("Getting an address"));
    // The bound is measured from the first acquiring sample.
    net.observe_dhcp(Some(Dhcp::Acquiring), 30_000);
    assert!(net.describe(&owner, 60_999).contains("Getting an address"));
    net.observe(Carrier::Up, false, Some(ZERO), true);
    assert_eq!(
        net.describe(&owner, 61_000),
        "Network: connected (cable plugged in). No IPv4 address. Still waiting for DHCP to provide a usable address. Router answered: not confirmed.\n"
    );
}

#[test]
fn network_pending_ends_when_the_lease_installs_or_fails() {
    let owner = Owner::open(&mut RealStore::new(), valid());
    let mut net = Network::default();
    net.observe(Carrier::Up, false, Some(ZERO), true);
    net.observe_dhcp(Some(Dhcp::Acquiring), 0);
    // A bound address wins even if a stale acquiring flag lingers.
    net.observe(Carrier::Up, false, Some(IP), true);
    assert_eq!(
        net.describe(&owner, 10),
        "Network: connected (cable plugged in). Address 192.0.2.9/24. Router answered: not confirmed.\n"
    );
    // Refusal, conflict, expiry, lost link and static or absent
    // addressing are not acquiring.
    net.observe(Carrier::Up, false, Some(ZERO), true);
    net.observe_dhcp(None, 20);
    assert_eq!(
        net.describe(&owner, 20),
        "Network: connected (cable plugged in). No IPv4 address. Router answered: not confirmed.\n"
    );
    // A later acquisition restarts the bound.
    net.observe_dhcp(Some(Dhcp::Acquiring), 100_000);
    assert!(net.describe(&owner, 100_001).contains("Getting an address"));
    // Never started: no pending wording.
    assert!(!Network::default().describe(&owner, 0).contains("Getting"));
}

#[test]
fn network_says_why_an_offered_address_was_not_used() {
    let owner = Owner::open(&mut RealStore::new(), valid());
    let mut net = Network::default();
    net.observe(Carrier::Up, false, Some(ZERO), true);
    net.observe_dhcp(Some(Dhcp::Acquiring), 0);
    net.refusal = Some("its router address is unusable");
    // The refusal is a definite answer and replaces "Getting an address".
    assert_eq!(
        net.describe(&owner, 1_000),
        "Network: connected (cable plugged in). DHCP offered an address this system cannot use yet (its router address is unusable). Router answered: not confirmed.\n"
    );
    // With no engine reading at all the sentence still holds.
    net.observe(Carrier::Up, false, None, true);
    assert!(net.describe(&owner, 1_000).contains("cannot use yet"));
    // A bound address always wins over a stale reason.
    net.observe(Carrier::Up, false, Some(IP), true);
    assert_eq!(
        net.describe(&owner, 1_000),
        "Network: connected (cable plugged in). Address 192.0.2.9/24. Router answered: not confirmed.\n"
    );
    // No refusal, no acquiring: the bare sentence stays.
    net.refusal = None;
    net.observe(Carrier::Up, false, Some(ZERO), true);
    net.observe_dhcp(None, 2_000);
    assert!(net.describe(&owner, 2_000).contains("No IPv4 address."));
}

#[test]
fn a_new_offer_after_long_refusals_reads_as_getting_an_address() {
    let owner = Owner::open(&mut RealStore::new(), valid());
    let mut net = Network::default();
    net.observe(Carrier::Up, false, Some(ZERO), true);
    net.observe_dhcp(Some(Dhcp::Acquiring), 0);
    net.observe_refusal(Some("its router address is unusable"));
    // Refused for far longer than the sixty-second bound.
    assert!(net.describe(&owner, 120_000).contains("cannot use yet"));
    // The offer is now accepted and its conflict check runs.
    net.observe_refusal(None);
    net.observe_dhcp(Some(Dhcp::Acquiring), 120_000);
    assert!(net.describe(&owner, 121_000).contains("Getting an address"));
    // Without a refusal in between the original bound still applies.
    let mut plain = Network::default();
    plain.observe(Carrier::Up, false, Some(ZERO), true);
    plain.observe_dhcp(Some(Dhcp::Acquiring), 0);
    plain.observe_refusal(None);
    assert!(plain.describe(&owner, 121_000).contains("No IPv4 address."));
}

#[test]
fn each_refusal_has_its_own_plain_words() {
    use absd_net::dhcp::managed::Refusal::*;
    let words = [
        InvalidRouter,
        RouterIsOurAddress,
        BadRoutes,
        OnLinkSubnet,
        InvalidConfig,
        TooManyRoutes,
        Other,
    ]
    .map(crate::ssh_transport::refusal_reason);
    for (i, a) in words.iter().enumerate() {
        assert!(!a.is_empty() && !a.contains(['.', '(', ')']), "{a}");
        for b in &words[i + 1..] {
            assert_ne!(a, b);
        }
    }
    assert_eq!(words[0], "its router address is unusable");
}

#[test]
fn network_names_each_router_outcome() {
    assert_eq!(
        router_sentence(Some(IP), Answer::Yes),
        "Router answered: yes."
    );
    assert_eq!(
        router_sentence(Some(IP), Answer::No),
        "Router answered: no."
    );
    assert_eq!(
        router_sentence(Some(IP), Answer::NotConfirmed),
        "Router answered: not confirmed."
    );
}

#[test]
fn network_reports_only_actual_saved_changes() {
    let mut store = RealStore::new();
    let mut owner = Owner::open(&mut store, valid());
    let net = Network::default();
    owner.runtime_available = false;
    let origin = Origin {
        session: 0,
        generation: 0,
        local: true,
    };
    let line = "Network: service unavailable. No IPv4 address.";
    assert_eq!(net.describe(&owner, 0), format!("{line}\n"));

    let address = b"address 192.0.2.10\nnetmask 255.255.255.0\ngateway 192.0.2.1\n";
    let revision = owner.state.unwrap().revision;
    owner
        .request(
            &mut store,
            origin,
            Request::Try {
                revision,
                component: 0,
                bytes: address.to_vec(),
                seconds: 60,
            },
            1,
            false,
        )
        .unwrap();
    assert_eq!(
        net.describe(&owner, 1),
        format!("{line} Saved settings are awaiting confirmation.\n")
    );
    let pending = owner.state.unwrap().pending;
    owner
        .request(&mut store, origin, Request::Rollback(pending), 2, false)
        .unwrap();
    assert_eq!(net.describe(&owner, 2), format!("{line}\n"));
    let revision = owner.state.unwrap().revision;
    owner
        .request(
            &mut store,
            origin,
            Request::Apply {
                revision,
                replacements: vec![(0, address.to_vec())],
            },
            3,
            false,
        )
        .unwrap();
    assert_eq!(
        net.describe(&owner, 3),
        format!("{line} New settings take effect after restart.\n")
    );

    let mut restarted = Owner::open(&mut store, valid());
    restarted.runtime_available = false;
    assert_eq!(net.describe(&restarted, 4), format!("{line}\n"));

    owner.phase = Phase::UnknownApply;
    assert_eq!(net.describe(&owner, 4), format!("{line}\n"));
}
