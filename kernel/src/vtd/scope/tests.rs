//! Host tests of VT-d target admission over synthetic facts: the shapes of
//! an Intel client's root-complex functions, an NVMe function behind a root
//! port, and what each refusal needs.

extern crate std;
use super::*;
use crate::amdvi::scope::{SiblingFacts, UpstreamPort};
use crate::mcfg::{ExtError, ExtFacts};

const QUIET: ExtFacts = ExtFacts {
    ats_enabled: false,
    pasid_enabled: false,
    pri_enabled: false,
    sriov_vfs_enabled: false,
};

const THERMAL: SiblingFacts = SiblingFacts {
    function: 2,
    vendor: 0x8086,
    device: 0x9d31,
    class: 0x11_8000,
    bus_master: false,
    decode: true,
    bars_zero: false,
};

/// A root-complex function: bus 0, no PCIe capability, other devices beside
/// it, other functions in its device.
fn pch(vendor: u16, device: u16, class: u32) -> ScopeFacts {
    ScopeFacts {
        vendor,
        device,
        subsystem: 0x2245_17aa,
        class,
        revision: 0x21,
        header_type: 0x80,
        bus: 0,
        express_type: None,
        phantom_supported: 0,
        phantom_enabled: false,
        upstream: None,
        peers: true,
        siblings: [Some(THERMAL), None, None, None, None, None, None],
        extended: Err(ExtError::Unreadable),
    }
}

/// An NVMe function alone on the bus below a root port.
fn nvme() -> ScopeFacts {
    ScopeFacts {
        vendor: 0x144d,
        device: 0xa808,
        subsystem: 0xa801_144d,
        class: 0x01_0802,
        revision: 0,
        header_type: 0,
        bus: 4,
        express_type: Some(EXPRESS_ENDPOINT),
        phantom_supported: 0,
        phantom_enabled: false,
        upstream: Some(UpstreamPort {
            express_type: Some(EXPRESS_ROOT_PORT),
            secondary: 4,
            subordinate: 4,
            claimants: 1,
            root_bus: 0,
            acs_capability: Some(crate::mcfg::ACS_NEEDED),
        }),
        peers: false,
        siblings: [None; 7],
        extended: Ok(QUIET),
    }
}

#[test]
fn each_name_admits_its_kind_of_function_and_no_other() {
    let xhci = pch(0x8086, 0x9d2f, 0x0c_0330);
    let sata = pch(0x8086, 0x9d03, 0x01_0601);
    let eth = pch(0x8086, 0x15d8, 0x02_0000);
    let shapes = [
        (Name::Xhci, xhci),
        (Name::Ahci, sata),
        (Name::IntelEth, eth),
        (Name::Nvme, nvme()),
    ];
    for (name, facts) in &shapes {
        let scope = admit(*name, facts).unwrap();
        assert_eq!(
            usize::from(scope.siblings()),
            facts.siblings.iter().flatten().count()
        );
        // The same facts again are the same scope; a changed fact is not.
        assert_eq!(admit(*name, facts), Ok(scope));
        let moved = ScopeFacts {
            revision: facts.revision + 1,
            ..*facts
        };
        assert_ne!(admit(*name, &moved), Ok(scope));
        for (other, _) in &shapes {
            if other != name {
                assert_eq!(admit(*other, facts), Err(Refusal::Identity), "{other:?}");
            }
        }
        assert_eq!(admit(Name::Rtl8125, facts), Err(Refusal::Identity));
    }
    // The Intel Ethernet name is Intel's Ethernet class, whatever the
    // device identifier: the driver's own match decides which it drives.
    assert!(admit(Name::IntelEth, &pch(0x8086, 0x15b7, 0x02_0000)).is_ok());
    assert_eq!(
        admit(Name::IntelEth, &pch(0x10ec, 0x8168, 0x02_0000)),
        Err(Refusal::Identity)
    );
    // RTL8125 keeps its pinned identity and revision.
    let rtl = ScopeFacts {
        vendor: 0x10ec,
        device: 0x8125,
        class: 0x02_0000,
        revision: 5,
        ..nvme()
    };
    assert!(admit(Name::Rtl8125, &rtl).is_ok());
    let other_revision = ScopeFacts { revision: 4, ..rtl };
    assert_eq!(
        admit(Name::Rtl8125, &other_revision),
        Err(Refusal::Identity)
    );
    // Nothing answers.
    let absent = ScopeFacts {
        vendor: 0xffff,
        ..nvme()
    };
    assert_eq!(admit(Name::Nvme, &absent), Err(Refusal::Identity));
}

#[test]
fn below_bus_zero_the_function_must_be_alone_under_a_root_port() {
    let base = nvme();
    assert!(admit(Name::Nvme, &base).is_ok());
    for (facts, refusal) in [
        (
            ScopeFacts {
                express_type: None,
                ..base
            },
            Refusal::PortType,
        ),
        (
            ScopeFacts {
                express_type: Some(1),
                ..base
            },
            Refusal::PortType,
        ),
        (
            ScopeFacts {
                upstream: None,
                ..base
            },
            Refusal::Path,
        ),
        (
            // A switch port, or a conventional bridge: not a root port.
            ScopeFacts {
                upstream: Some(UpstreamPort {
                    express_type: Some(6),
                    secondary: 4,
                    subordinate: 4,
                    claimants: 1,
                    root_bus: 0,
                    acs_capability: Some(crate::mcfg::ACS_NEEDED),
                }),
                ..base
            },
            Refusal::Path,
        ),
        (
            ScopeFacts {
                upstream: Some(UpstreamPort {
                    express_type: Some(EXPRESS_ROOT_PORT),
                    secondary: 4,
                    subordinate: 6,
                    claimants: 1,
                    root_bus: 0,
                    acs_capability: Some(crate::mcfg::ACS_NEEDED),
                }),
                ..base
            },
            Refusal::Path,
        ),
        (
            ScopeFacts {
                peers: true,
                ..base
            },
            Refusal::Peers,
        ),
    ] {
        assert_eq!(admit(Name::Nvme, &facts), Err(refusal));
    }
    // Composition (bind-migrate r6 with vtd-contain be4807c4): two bridges
    // claiming the bus, or a root port off the root bus, is no path.
    for (claimants, root_bus) in [(2, 0), (0, 0), (1, 3)] {
        let port = base.upstream.map(|port| UpstreamPort {
            claimants,
            root_bus,
            ..port
        });
        let facts = ScopeFacts {
            upstream: port,
            ..base
        };
        assert_eq!(
            admit(Name::Nvme, &facts),
            Err(Refusal::Path),
            "{claimants} {root_bus}"
        );
    }
    // On bus 0 none of that is asked: the function is the root complex's.
    let on_root = ScopeFacts {
        bus: 0,
        upstream: None,
        peers: true,
        ..base
    };
    assert!(admit(Name::Nvme, &on_root).is_ok());
}

#[test]
fn extra_requester_identities_and_translated_traffic_refuse_on_any_bus() {
    for base in [nvme(), ScopeFacts { bus: 0, ..nvme() }] {
        for (facts, refusal) in [
            (
                ScopeFacts {
                    header_type: 1,
                    ..base
                },
                Refusal::Header,
            ),
            (
                ScopeFacts {
                    phantom_supported: 1,
                    ..base
                },
                Refusal::Requester,
            ),
            (
                ScopeFacts {
                    phantom_enabled: true,
                    ..base
                },
                Refusal::Requester,
            ),
            (
                ScopeFacts {
                    extended: Err(ExtError::Unreadable),
                    ..base
                },
                Refusal::ExtendedUnreadable,
            ),
            (
                ScopeFacts {
                    extended: Ok(ExtFacts {
                        ats_enabled: true,
                        ..QUIET
                    }),
                    ..base
                },
                Refusal::Translated,
            ),
            (
                ScopeFacts {
                    extended: Ok(ExtFacts {
                        pasid_enabled: true,
                        ..QUIET
                    }),
                    ..base
                },
                Refusal::Translated,
            ),
            (
                ScopeFacts {
                    extended: Ok(ExtFacts {
                        pri_enabled: true,
                        ..QUIET
                    }),
                    ..base
                },
                Refusal::Translated,
            ),
            (
                ScopeFacts {
                    extended: Ok(ExtFacts {
                        sriov_vfs_enabled: true,
                        ..QUIET
                    }),
                    ..base
                },
                Refusal::Sriov,
            ),
        ] {
            assert_eq!(admit(Name::Nvme, &facts), Err(refusal));
        }
    }
    // Without a PCIe capability there are no extended capabilities to read.
    assert!(admit(Name::Xhci, &pch(0x8086, 0x9d2f, 0x0c_0330)).is_ok());
    let words = [
        Refusal::Identity,
        Refusal::Header,
        Refusal::PortType,
        Refusal::Requester,
        Refusal::Path,
        Refusal::Peers,
        Refusal::Translated,
        Refusal::Sriov,
        Refusal::ExtendedUnreadable,
    ]
    .map(Refusal::word);
    for (index, word) in words.iter().enumerate() {
        assert!(!words[..index].contains(word));
    }
}

/// VT-d parity (lane generic-contain-consolidate-20261204): a function below
/// bus 0 whose root port lacks the ACS redirect controls is refused, as on
/// AMD-Vi; the root complex's own functions on bus 0 have no port to ask.
/// At 6cb1e9d0 the port's ACS was not consulted on VT-d (this test fails
/// there: `Refusal::PeerRouting` does not exist).
#[test]
fn a_function_below_a_root_port_without_acs_redirect_is_refused() {
    let base = nvme();
    for capability in [None, Some(crate::mcfg::ACS_NEEDED & !1), Some(0)] {
        let facts = ScopeFacts {
            upstream: base.upstream.map(|port| UpstreamPort {
                acs_capability: capability,
                ..port
            }),
            ..base
        };
        assert_eq!(
            admit(Name::Nvme, &facts),
            Err(Refusal::PeerRouting),
            "{capability:?}"
        );
    }
    assert!(admit(Name::Nvme, &base).is_ok());
    let source = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/vtd_contain.rs"),
    )
    .unwrap();
    let take = &source[source.find("pub fn take(").unwrap()..];
    let take = &take[..take.find("\n}\n").unwrap()];
    let redirect = take
        .find("amd::enable_peer_redirect(function.bus)?;")
        .unwrap();
    assert!(redirect < take.find("pci::disable_dma(function);").unwrap());
}

#[test]
fn hda_uses_vtd_endpoint_scope() {
    let hda = pch(0x8086, 0x2668, 0x04_0300);
    assert!(admit(Name::Hda, &hda).is_ok());
    assert_eq!(
        admit(Name::Hda, &pch(0x8086, 0x2668, 0x04_0100)),
        Err(Refusal::Identity)
    );
    assert_eq!(
        admit(
            Name::Hda,
            &ScopeFacts {
                phantom_supported: 1,
                ..hda
            }
        ),
        Err(Refusal::Requester)
    );
}
