extern crate std;
use super::*;
use crate::amdvi::DeviceRefusal;
use crate::mcfg::{ExtError, ExtFacts};

const QUIET: ExtFacts = ExtFacts {
    ats_enabled: false,
    pasid_enabled: false,
    pri_enabled: false,
    sriov_vfs_enabled: false,
};

const DUMMY: SiblingFacts = SiblingFacts {
    function: 0,
    vendor: 0x1022,
    device: 0x145a,
    class: 0x13_0000,
    bus_master: false,
    decode: false,
    bars_zero: true,
};

fn ahci_shaped() -> ScopeFacts {
    ScopeFacts {
        vendor: 0x1022,
        device: 0x7901,
        subsystem: 0x7901_1022,
        class: 0x01_0601,
        revision: 0x81,
        header_type: 0x80,
        bus: 5,
        express_type: Some(EXPRESS_ENDPOINT),
        phantom_supported: 0,
        phantom_enabled: false,
        upstream: Some(UpstreamPort {
            express_type: Some(EXPRESS_ROOT_PORT),
            secondary: 5,
            subordinate: 5,
            claimants: 1,
            root_bus: 0,
            acs_capability: Some(mcfg::ACS_NEEDED),
        }),
        peers: false,
        siblings: [Some(DUMMY), None, None, None, None, None, None],
        extended: Ok(QUIET),
    }
}

fn nic_shaped() -> ScopeFacts {
    ScopeFacts {
        vendor: 0x10ec,
        device: 0x8125,
        subsystem: 0,
        class: 0x02_0000,
        revision: 0x05,
        header_type: 0,
        bus: 1,
        upstream: Some(UpstreamPort {
            express_type: Some(EXPRESS_ROOT_PORT),
            secondary: 1,
            subordinate: 1,
            claimants: 1,
            root_bus: 0,
            acs_capability: Some(mcfg::ACS_NEEDED),
        }),
        siblings: [None; 7],
        ..ahci_shaped()
    }
}

const OWN: Result<(), DeviceRefusal> = Ok(());

fn ahci(f: impl FnOnce(&mut ScopeFacts)) -> Result<Scope, ScopeRefusal> {
    let mut facts = ahci_shaped();
    f(&mut facts);
    admit_scope(Driver::Ahci, &facts, OWN)
}

fn nic(f: impl FnOnce(&mut ScopeFacts)) -> Result<Scope, ScopeRefusal> {
    let mut facts = nic_shaped();
    f(&mut facts);
    admit_scope(Driver::Rtl8125, &facts, OWN)
}

#[test]
fn the_expected_shapes_are_admitted() {
    let scope = ahci(|_| {}).unwrap();
    assert!(scope.siblings().next().is_some());
    assert!(nic(|_| {}).unwrap().siblings().next().is_none());
}

#[test]
fn identity_is_per_driver() {
    assert_eq!(ahci(|f| f.device = 0x7904), Err(ScopeRefusal::Identity));
    assert_eq!(ahci(|f| f.vendor = 0x8086), Err(ScopeRefusal::Identity));
    assert_eq!(ahci(|f| f.class = 0x01_0400), Err(ScopeRefusal::Identity));
    assert_eq!(nic(|f| f.device = 0x8168), Err(ScopeRefusal::Identity));
    assert_eq!(
        admit_scope(Driver::Ahci, &nic_shaped(), OWN),
        Err(ScopeRefusal::Identity)
    );
}

#[test]
fn rtl8125_needs_revision_05() {
    assert_eq!(nic(|f| f.revision = 0x04), Err(ScopeRefusal::Revision));
}

#[test]
fn a_bridge_header_refuses() {
    assert_eq!(ahci(|f| f.header_type = 0x81), Err(ScopeRefusal::Header));
    assert_eq!(nic(|f| f.header_type = 0x01), Err(ScopeRefusal::Header));
}

#[test]
fn only_an_endpoint_is_admitted() {
    assert_eq!(
        ahci(|f| f.express_type = Some(9)),
        Err(ScopeRefusal::PortType)
    );
    assert_eq!(ahci(|f| f.express_type = None), Err(ScopeRefusal::PortType));
}

#[test]
fn phantom_functions_refuse() {
    assert_eq!(
        ahci(|f| f.phantom_supported = 1),
        Err(ScopeRefusal::Requester)
    );
    assert_eq!(
        ahci(|f| f.phantom_enabled = true),
        Err(ScopeRefusal::Requester)
    );
}

#[test]
fn the_path_must_be_one_root_port_covering_only_this_bus() {
    assert_eq!(ahci(|f| f.upstream = None), Err(ScopeRefusal::Path));
    let port = |express_type, secondary, subordinate| {
        Some(UpstreamPort {
            express_type,
            secondary,
            subordinate,
            claimants: 1,
            root_bus: 0,
            acs_capability: Some(mcfg::ACS_NEEDED),
        })
    };
    assert_eq!(
        ahci(|f| f.upstream = port(Some(6), 5, 5)),
        Err(ScopeRefusal::Path)
    );
    assert_eq!(
        ahci(|f| f.upstream = port(None, 5, 5)),
        Err(ScopeRefusal::Path)
    );
    assert_eq!(
        ahci(|f| f.upstream = port(Some(EXPRESS_ROOT_PORT), 4, 5)),
        Err(ScopeRefusal::Path)
    );
    assert_eq!(
        ahci(|f| f.upstream = port(Some(EXPRESS_ROOT_PORT), 5, 6)),
        Err(ScopeRefusal::Path)
    );
}

#[test]
fn another_device_on_the_bus_refuses() {
    assert_eq!(ahci(|f| f.peers = true), Err(ScopeRefusal::Peers));
}

#[test]
fn translated_traffic_refuses() {
    for set in [
        (|e: &mut ExtFacts| e.ats_enabled = true) as fn(&mut ExtFacts),
        |e| e.pasid_enabled = true,
        |e| e.pri_enabled = true,
    ] {
        let mut ext = QUIET;
        set(&mut ext);
        assert_eq!(
            ahci(|f| f.extended = Ok(ext)),
            Err(ScopeRefusal::Translated)
        );
    }
}

#[test]
fn enabled_virtual_functions_refuse() {
    let ext = ExtFacts {
        sriov_vfs_enabled: true,
        ..QUIET
    };
    assert_eq!(ahci(|f| f.extended = Ok(ext)), Err(ScopeRefusal::Sriov));
}

#[test]
fn unreadable_extended_space_refuses() {
    for error in [ExtError::Unreadable, ExtError::Malformed] {
        assert_eq!(
            ahci(|f| f.extended = Err(error)),
            Err(ScopeRefusal::ExtendedUnreadable)
        );
    }
}

#[test]
fn an_ivrs_refusal_refuses() {
    assert_eq!(
        admit_scope(Driver::Ahci, &ahci_shaped(), Err(DeviceRefusal::Iommu)),
        Err(ScopeRefusal::Ivrs(DeviceRefusal::Iommu))
    );
}

#[test]
fn sibling_hold_clears_command_and_requires_a_valid_deny_all_entry() {
    // Exercise both halves on an inherited function with decode and BME on.
    let command = hold_command(0x0407);
    let dte = hold_entry();
    assert!(hold_verified(command, dte));
    assert_eq!(command, 0x0400);
    for command_bit in [1, 2, 4] {
        assert!(!hold_verified(command | command_bit, dte));
    }
    for (word, bit) in [(0, 1), (0, 1 << 61), (0, 1 << 62), (2, 1), (2, 1 << 61)] {
        let mut bad = dte;
        bad[word] ^= bit;
        assert!(!hold_verified(command, bad));
    }
}

#[test]
fn scope_retains_every_sibling_without_requiring_firmware_quiescence() {
    let other = SiblingFacts {
        function: 3,
        vendor: 0xabcd,
        device: 0x1234,
        class: 0x0c0330,
        bus_master: true,
        decode: true,
        bars_zero: false,
    };
    let observed =
        xhci(|f| f.siblings = [Some(DUMMY), Some(other), None, None, None, None, None]).unwrap();
    assert_eq!(observed.siblings().collect::<std::vec::Vec<_>>(), [0, 3]);
    let reread = xhci(|f| {
        f.siblings = [
            Some(DUMMY),
            Some(SiblingFacts {
                bus_master: false,
                decode: false,
                ..other
            }),
            None,
            None,
            None,
            None,
            None,
        ]
    })
    .unwrap();
    assert_eq!(observed, reread);
}

#[test]
fn ordering_bits_refuse_separately_from_scope() {
    assert_eq!(admit_ordering(0x2000), Ok(()));
    assert_eq!(admit_ordering(1 << 4), Err(ScopeRefusal::Ordering));
    assert_eq!(admit_ordering(1 << 11), Err(ScopeRefusal::Ordering));
}

#[test]
fn scope_ignores_ordering_so_a_correction_is_not_a_change() {
    assert_eq!(ahci(|_| {}), ahci(|_| {}));
    assert_ne!(ahci(|_| {}).unwrap(), nic(|_| {}).unwrap());
}

fn qemu_shaped() -> ScopeFacts {
    ScopeFacts {
        vendor: 0x8086,
        device: 0x2922,
        subsystem: 0x1100_1af4,
        class: 0x01_0601,
        revision: 2,
        header_type: 0,
        bus: 0,
        express_type: None,
        upstream: None,
        peers: true,
        siblings: [None; 7],
        extended: Err(ExtError::Unreadable),
        ..ahci_shaped()
    }
}

#[cfg(not(feature = "contain-qemu-fixture"))]
#[test]
fn without_the_fixture_feature_the_qemu_form_refuses() {
    assert_eq!(
        admit_scope(Driver::Ahci, &qemu_shaped(), OWN),
        Err(ScopeRefusal::PortType)
    );
}

#[cfg(feature = "contain-qemu-fixture")]
#[test]
fn the_fixture_feature_admits_only_the_exact_qemu_form() {
    assert!(admit_scope(Driver::Ahci, &qemu_shaped(), OWN).is_ok());
    let mut wrong = qemu_shaped();
    wrong.subsystem = 0;
    assert_eq!(
        admit_scope(Driver::Ahci, &wrong, OWN),
        Err(ScopeRefusal::PortType)
    );
    let mut off_bus = qemu_shaped();
    off_bus.bus = 1;
    assert_eq!(
        admit_scope(Driver::Ahci, &off_bus, OWN),
        Err(ScopeRefusal::Path)
    );
    assert_eq!(
        admit_scope(Driver::Ahci, &qemu_shaped(), Err(DeviceRefusal::Iommu)),
        Err(ScopeRefusal::Ivrs(DeviceRefusal::Iommu))
    );
}

#[test]
fn the_real_controller_on_bus_zero_never_takes_the_fixture_form() {
    assert_eq!(
        ahci(|f| {
            f.bus = 0;
            f.express_type = None;
            f.upstream = None;
        }),
        Err(ScopeRefusal::PortType)
    );
}

#[test]
fn no_physical_build_carries_the_fixture_feature() {
    let makefile = include_str!("../../../Makefile");
    let recipe = makefile
        .lines()
        .skip_while(|line| !line.starts_with("physical-build:"))
        .nth(1)
        .unwrap();
    assert!(recipe.contains("--features block-read-only"));
    assert!(!recipe.contains("contain-qemu-fixture"));
    let manifest = include_str!("../../../Cargo.toml");
    assert!(
        !manifest
            .lines()
            .any(|l| l.starts_with("default") && l.contains("contain-qemu-fixture"))
    );
}

#[test]
fn custody_steps_run_only_in_order() {
    use CustodyStep::*;
    let mut c = CustodySequence::NEW;
    assert!(!c.advance(Exposed));
    assert!(!c.advance(BusMasterClear));
    for step in [
        Eligible,
        BusMasterClear,
        OrderingChecked,
        SurfaceReady,
        Exposed,
        Admitted,
    ] {
        assert!(c.advance(step), "{step:?}");
    }
    assert!(!c.advance(Eligible));
    assert!(!c.advance(Admitted));
}

#[test]
fn exposure_needs_the_bus_master_clear_first() {
    use CustodyStep::*;
    let mut c = CustodySequence::NEW;
    assert!(c.advance(Eligible));
    assert!(!c.advance(Exposed));
    assert!(!c.exposed());
    assert!(c.advance(BusMasterClear));
    assert!(c.advance(OrderingChecked));
    assert!(c.advance(SurfaceReady));
    assert!(c.advance(Exposed));
    assert!(c.exposed());
}

#[test]
fn the_refusal_path_keeps_only_the_named_exceptions() {
    assert!(refusal_exempt(0x0806, false, false));
    assert!(refusal_exempt(0x0600, false, false));
    assert!(refusal_exempt(0x0300, true, false));
    assert!(refusal_exempt(0x0604, false, true));
    // A bridge that is not above the display is cleared.
    assert!(!refusal_exempt(0x0604, false, false));
    assert!(!refusal_exempt(0x0106, false, false));
    assert!(!refusal_exempt(0x0200, false, false));
}

/// Not a unit test: what the admission code says about a real machine's dumped
/// tables and configuration space. `ABSD_REAL_CONFIG` names a private directory:
/// cfg-BB:DD.F.bin, IVRS.bin, MCFG.bin, efr.txt, counters.txt, and which functions
/// to judge: iommu.txt, display.txt, functions.txt (every function on the machine)
/// and targets.txt (`driver function upstream-port` per line). Nothing from it
/// is committed, and every fact comes from it.
/// Run with `cargo test --lib real_machine -- --ignored --nocapture`.
#[test]
#[ignore]
fn real_machine_tables_and_scope() {
    extern crate std;
    use crate::amdvi::{self, Live};
    use crate::ivrs::{self, Entries, Unit};
    use crate::mcfg;
    use std::boxed::Box;
    use std::println;
    use std::vec::Vec;

    let dir = std::env::var("ABSD_REAL_CONFIG").expect("ABSD_REAL_CONFIG");
    let read_file = |name: &str| std::fs::read(std::format!("{dir}/{name}")).unwrap();
    let cfg = |bdf: &str| read_file(&std::format!("cfg-{bdf}.bin"));
    let d32 = |c: &[u8], at: usize| u32::from_le_bytes([c[at], c[at + 1], c[at + 2], c[at + 3]]);
    let express = |c: &[u8]| -> Option<usize> {
        let mut at = c[0x34] as usize & 0xfc;
        for _ in 0..48 {
            if at < 0x40 {
                return None;
            }
            if c[at] == 0x10 {
                return Some(at);
            }
            at = c[at + 1] as usize & 0xfc;
        }
        None
    };
    let express_type = |c: &[u8]| express(c).map(|at| (d32(c, at) >> 20) as u8 & 0xf);

    let bytes = read_file("IVRS.bin");
    let mut unit: Box<Unit> = Box::new(Unit::EMPTY);
    let mut scratch: Box<Entries> = Box::new(Entries::EMPTY);
    let validation = ivrs::parse(&bytes, &mut unit, &mut scratch);
    println!(
        "IVRS parse: {:?}",
        validation.as_ref().map(|v| v.deviations)
    );
    let validation = validation.unwrap();
    println!(
        "unit devid={:#06x} base={:#x} window={:#x} findings={}",
        unit.devid,
        unit.base,
        unit.window(),
        unit.findings.items().len()
    );
    for finding in unit.findings.items() {
        println!(
            "  finding block={:02x}h field={} {}",
            finding.block,
            finding.field.name(),
            finding.detail
        );
    }
    let text = |name: &str| std::string::String::from_utf8(read_file(name)).unwrap();
    let iommu = cfg(text("iommu.txt").trim());
    let [header_at, ..] = unit.capability_registers().unwrap();
    let efr = u64::from_str_radix(
        std::str::from_utf8(&read_file("efr.txt"))
            .unwrap()
            .trim()
            .trim_start_matches("0x"),
        16,
    )
    .unwrap();
    let live = Live {
        cap_header: d32(&iommu, header_at as usize),
        efr,
        counters: read_file("counters.txt")
            .get(..)
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(|t| u64::from_str_radix(t.trim().trim_start_matches("0x"), 16).ok()),
    };
    println!(
        "live cap={:#010x} efr={:#x} counters={:x?}",
        live.cap_header, live.efr, live.counters
    );
    println!(
        "admit_table: {:?}",
        amdvi::admit_table(&unit, &validation, &live).map(|a| a.quirked)
    );
    for finding in unit.findings.items() {
        println!(
            "  quirk {:?}",
            amdvi::quirk_for(&unit, finding, &live).map(|q| q.name)
        );
    }
    let regions = mcfg::parse(&read_file("MCFG.bin"));
    println!("MCFG parse ok={}", regions.is_ok());

    let hex2 = |s: &str| u8::from_str_radix(s, 16).unwrap();
    let parts = |bdf: &str| {
        let (b, rest) = bdf.split_once(':').unwrap();
        let (d, f) = rest.split_once('.').unwrap();
        (hex2(b), hex2(d), hex2(f))
    };
    let dev = |bdf: &str| {
        let (b, d, f) = parts(bdf);
        (u16::from(b) << 8) | (u16::from(d) << 3) | u16::from(f)
    };
    let functions = text("functions.txt");
    let functions: Vec<&str> = functions.split_whitespace().collect();
    let facts_of = |bdf: &str, port: &str| -> ScopeFacts {
        let c = cfg(bdf);
        let p = cfg(port);
        let at = express(&c).unwrap();
        let (bus, device, function) = parts(bdf);
        let mut siblings = [None; 7];
        let mut count = 0;
        let mut peers = false;
        for other in &functions {
            let (b, d, f) = parts(other);
            if b != bus {
                continue;
            }
            if d != device {
                peers = true;
            } else if f != function {
                let x = cfg(other);
                siblings[count] = Some(SiblingFacts {
                    function: f,
                    vendor: u16::from_le_bytes([x[0], x[1]]),
                    device: u16::from_le_bytes([x[2], x[3]]),
                    class: d32(&x, 8) >> 8,
                    bus_master: x[4] & 4 != 0,
                    decode: x[4] & 3 != 0,
                    bars_zero: (0..6).all(|n| d32(&x, 0x10 + n * 4) == 0),
                });
                count += 1;
            }
        }
        ScopeFacts {
            vendor: u16::from_le_bytes([c[0], c[1]]),
            device: u16::from_le_bytes([c[2], c[3]]),
            subsystem: d32(&c, 0x2c),
            class: d32(&c, 8) >> 8,
            revision: c[8],
            header_type: c[0x0e],
            bus,
            express_type: express_type(&c),
            phantom_supported: ((d32(&c, at + 4) >> 3) & 3) as u8,
            phantom_enabled: d32(&c, at + 8) & (1 << 9) != 0,
            upstream: Some(UpstreamPort {
                express_type: express_type(&p),
                secondary: p[0x19],
                subordinate: p[0x1a],
                claimants: 1,
                root_bus: 0,
                // The root port's own ACS capability, when the capture
                // holds its extended space.
                acs_capability: (p.len() > 0x100)
                    .then(|| mcfg::acs(|at| d32(&p, at as usize)).ok().flatten())
                    .flatten()
                    .map(|acs| acs.capability),
            }),
            peers,
            siblings,
            extended: mcfg::extended_facts(|o| d32(&c, o as usize)),
        }
    };
    for line in text("targets.txt").lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let driver = if fields[0] == "ahci" {
            Driver::Ahci
        } else {
            Driver::Rtl8125
        };
        let facts = facts_of(fields[1], fields[2]);
        let verdict = admit_scope(driver, &facts, amdvi::admit_device(&unit, dev(fields[1])));
        println!(
            "{} {}: peers={} scope={:?} devctl-ordering={:?} ext={:?}",
            fields[0],
            fields[1],
            facts.peers,
            verdict.map(|s| s.siblings().next().is_some()),
            admit_ordering(d32(&cfg(fields[1]), express(&cfg(fields[1])).unwrap() + 8) as u16),
            facts.extended
        );
    }
    let display = text("display.txt");
    let display = display.trim();
    println!(
        "display {display}: ivrs={:?} class={:#08x}",
        amdvi::admit_device(&unit, dev(display)),
        d32(&cfg(display), 8) >> 8
    );
}

/// The planner's read-only question (`precheck`): every refusal the
/// conventional facts show is the operator's refusal too, and nothing that
/// needs ECAM is judged before the operator maps it.
#[test]
fn the_precheck_refuses_what_admission_refuses_without_ecam() {
    let ok = Ok::<(), DeviceRefusal>(());
    // Igner's shapes pass both.
    assert!(precheck(Driver::Ahci, &ahci_shaped(), ok).is_ok());
    assert!(precheck(Driver::Rtl8125, &nic_shaped(), ok).is_ok());
    // Outside the admitted identity: refused, as admission refuses it.
    let mut other = ahci_shaped();
    (other.vendor, other.device) = (0x1b21, 0x1166);
    assert_eq!(
        precheck(Driver::Ahci, &other, ok),
        Err(ScopeRefusal::Identity)
    );
    assert_eq!(
        admit_scope(Driver::Ahci, &other, ok).map(|_| ()),
        Err(ScopeRefusal::Identity)
    );
    // Path, peers, port type and the unit's admission: the same.
    for (change, why) in [
        (
            (|f: &mut ScopeFacts| f.upstream = None) as fn(&mut ScopeFacts),
            ScopeRefusal::Path,
        ),
        (|f| f.peers = true, ScopeRefusal::Peers),
        (|f| f.express_type = None, ScopeRefusal::PortType),
    ] {
        let mut facts = ahci_shaped();
        change(&mut facts);
        assert_eq!(precheck(Driver::Ahci, &facts, ok), Err(why));
        assert_eq!(admit_scope(Driver::Ahci, &facts, ok).map(|_| ()), Err(why));
    }
    let ivrs = Err(DeviceRefusal::Undescribed);
    assert!(precheck(Driver::Ahci, &ahci_shaped(), ivrs).is_err());
    // ECAM unread: the precheck leaves it to admission, which refuses it.
    let mut unread = ahci_shaped();
    unread.extended = Err(ExtError::Unreadable);
    assert!(precheck(Driver::Ahci, &unread, ok).is_ok());
    assert_eq!(
        admit_scope(Driver::Ahci, &unread, ok).map(|_| ()),
        Err(ScopeRefusal::ExtendedUnreadable)
    );
}

fn xhci_shaped() -> ScopeFacts {
    ScopeFacts {
        vendor: 0x1912,
        device: 0x0015,
        subsystem: 0,
        class: 0x0c_0330,
        revision: 2,
        ..nic_shaped()
    }
}

#[test]
fn trusted_keyboard_preserves_device_checks_without_requiring_peer_isolation() {
    let mut facts = xhci_shaped();
    facts.siblings[0] = Some(SiblingFacts {
        class: 0x03_0000,
        bus_master: true,
        decode: true,
        ..DUMMY
    });
    facts.peers = true;
    assert_eq!(
        admit_scope(Driver::Xhci, &facts, OWN),
        Err(ScopeRefusal::Peers)
    );
    assert_eq!(trusted_keyboard(&facts).unwrap().siblings().next(), Some(0));
    facts.extended = Ok(ExtFacts {
        ats_enabled: true,
        ..QUIET
    });
    assert_eq!(trusted_keyboard(&facts), Err(ScopeRefusal::Translated));
    assert_eq!(
        trusted_keyboard(&ahci_shaped()),
        Err(ScopeRefusal::Identity)
    );
}

fn xhci(f: impl FnOnce(&mut ScopeFacts)) -> Result<Scope, ScopeRefusal> {
    let mut facts = xhci_shaped();
    f(&mut facts);
    admit_scope(Driver::Xhci, &facts, OWN)
}

#[test]
fn any_xhci_alone_behind_its_root_port_is_admitted_by_class() {
    assert_eq!(xhci(|_| {}).unwrap().driver(), Driver::Xhci);
    assert!(xhci(|f| (f.vendor, f.device) = (0x1022, 0x15b6)).is_ok());
    // EHCI, OHCI and a USB device-mode function are not xHCI.
    for class in [0x0c_0320, 0x0c_0310, 0x0c_03fe, 0x01_0601] {
        assert_eq!(xhci(|f| f.class = class), Err(ScopeRefusal::Identity));
    }
    assert_eq!(xhci(|f| f.peers = true), Err(ScopeRefusal::Peers));
    assert_eq!(xhci(|f| f.express_type = None), Err(ScopeRefusal::PortType));
}

#[test]
fn only_the_xhci_may_grant_past_the_ordinary_limit() {
    assert_eq!(Driver::Ahci.grant_limit(), crate::amdvi::MAX_GRANT);
    assert_eq!(Driver::Rtl8125.grant_limit(), crate::amdvi::MAX_GRANT);
    assert_eq!(Driver::Xhci.grant_limit(), 102);
    assert_eq!(Driver::Xhci.owner(), "xhci");
}

#[cfg(not(feature = "contain-qemu-fixture"))]
#[test]
fn without_the_fixture_feature_qemu_xhci_refuses() {
    let mut facts = qemu_shaped();
    (facts.vendor, facts.device, facts.class) = (0x1b36, 0x000d, 0x0c_0330);
    assert_eq!(
        admit_scope(Driver::Xhci, &facts, OWN),
        Err(ScopeRefusal::PortType)
    );
}

#[cfg(feature = "contain-qemu-fixture")]
#[test]
fn the_fixture_feature_admits_qemu_xhci_on_bus_zero_only() {
    let mut facts = qemu_shaped();
    (facts.vendor, facts.device, facts.class) = (0x1b36, 0x000d, 0x0c_0330);
    assert!(admit_scope(Driver::Xhci, &facts, OWN).is_ok());
    // The AHCI fixture form is not an xHCI fixture, nor the reverse.
    assert_eq!(
        admit_scope(Driver::Xhci, &qemu_shaped(), OWN),
        Err(ScopeRefusal::Identity)
    );
    assert!(admit_scope(Driver::Ahci, &facts, OWN).is_err());
    facts.bus = 1;
    assert_eq!(
        admit_scope(Driver::Xhci, &facts, OWN),
        Err(ScopeRefusal::Path)
    );
}

#[test]
fn a_failure_after_the_take_hands_custody_back() {
    let mut custody = CustodySequence::NEW;
    assert_eq!(custody.cleanup(), Cleanup::Nothing);
    for (step, want) in [
        (CustodyStep::Eligible, Cleanup::DropTarget),
        (CustodyStep::BusMasterClear, Cleanup::DropTarget),
        (CustodyStep::OrderingChecked, Cleanup::DropTarget),
        (CustodyStep::SurfaceReady, Cleanup::DropTarget),
        (CustodyStep::Exposed, Cleanup::Retire),
        (CustodyStep::Admitted, Cleanup::Retire),
    ] {
        assert!(custody.advance(step));
        assert_eq!(custody.cleanup(), want, "{step:?}");
    }
}

// ---- Lane nvme-contain-20261203: the NVMe target ------------------------

/// An NVMe controller in an M.2 slot: alone behind its own root port.
fn nvme_shaped() -> ScopeFacts {
    ScopeFacts {
        vendor: 0x144d,
        device: 0xa808,
        subsystem: 0xa801_144d,
        class: 0x01_0802,
        revision: 0,
        header_type: 0,
        bus: 2,
        upstream: Some(UpstreamPort {
            express_type: Some(EXPRESS_ROOT_PORT),
            secondary: 2,
            subordinate: 2,
            claimants: 1,
            root_bus: 0,
            acs_capability: Some(mcfg::ACS_NEEDED),
        }),
        siblings: [None; 7],
        ..ahci_shaped()
    }
}

fn nvme(f: impl FnOnce(&mut ScopeFacts)) -> Result<Scope, ScopeRefusal> {
    let mut facts = nvme_shaped();
    f(&mut facts);
    admit_scope(Driver::Nvme, &facts, OWN)
}

/// The NVMe driver is generic: any vendor's controller of the NVMe class,
/// and nothing else, under the same physical shape as every target.
#[test]
fn an_nvme_is_admitted_by_its_class_and_its_shape() {
    assert!(nvme(|_| {}).is_ok());
    assert!(nvme(|f| (f.vendor, f.device) = (0x15b7, 0x5006)).is_ok());
    assert_eq!(nvme(|f| f.class = 0x01_0601), Err(ScopeRefusal::Identity));
    assert_eq!(nvme(|f| f.class = 0x01_0801), Err(ScopeRefusal::Identity));
    // The AHCI and NIC identities are not NVMe ones, and the reverse.
    assert_eq!(
        admit_scope(Driver::Nvme, &ahci_shaped(), OWN),
        Err(ScopeRefusal::Identity)
    );
    assert_eq!(
        admit_scope(Driver::Ahci, &nvme_shaped(), OWN),
        Err(ScopeRefusal::Identity)
    );
    assert_eq!(nvme(|f| f.express_type = None), Err(ScopeRefusal::PortType));
    assert_eq!(
        nvme(|f| f.phantom_enabled = true),
        Err(ScopeRefusal::Requester)
    );
    assert_eq!(
        nvme(|f| {
            if let Some(port) = f.upstream.as_mut() {
                port.subordinate = 3;
            }
        }),
        Err(ScopeRefusal::Path)
    );
    assert_eq!(nvme(|f| f.peers = true), Err(ScopeRefusal::Peers));
    assert_eq!(
        nvme(|f| {
            f.extended = Ok(ExtFacts {
                sriov_vfs_enabled: true,
                ..QUIET
            })
        }),
        Err(ScopeRefusal::Sriov)
    );
    assert_eq!(
        nvme(|f| {
            f.extended = Ok(ExtFacts {
                ats_enabled: true,
                ..QUIET
            })
        }),
        Err(ScopeRefusal::Translated)
    );
    assert_eq!(
        admit_scope(Driver::Nvme, &nvme_shaped(), Err(DeviceRefusal::Iommu)),
        Err(ScopeRefusal::Ivrs(DeviceRefusal::Iommu))
    );
    // The planner's precheck says the same without the extended space.
    let mut unread = nvme_shaped();
    unread.extended = Err(ExtError::Unreadable);
    assert_eq!(precheck(Driver::Nvme, &unread, OWN), Ok(()));
    assert_eq!(
        admit_scope(Driver::Nvme, &unread, OWN),
        Err(ScopeRefusal::ExtendedUnreadable)
    );
    assert_eq!(Driver::Nvme.owner(), "nvme");
}

/// QEMU's `nvme` on bus 0: refused as a physical target; admitted only in
/// a fixture build, and only in its exact form.
#[test]
fn the_qemu_nvme_takes_only_the_fixture_form() {
    let qemu = ScopeFacts {
        vendor: 0x1b36,
        device: 0x0010,
        subsystem: 0x1100_1af4,
        class: 0x01_0802,
        ..qemu_shaped()
    };
    let admitted = admit_scope(Driver::Nvme, &qemu, OWN);
    if cfg!(feature = "contain-qemu-fixture") {
        assert!(admitted.is_ok());
        let mut off_bus = qemu;
        off_bus.bus = 1;
        assert_eq!(
            admit_scope(Driver::Nvme, &off_bus, OWN),
            Err(ScopeRefusal::Path)
        );
    } else {
        assert_eq!(admitted, Err(ScopeRefusal::PortType));
    }
    // The AHCI fixture form is never an NVMe one.
    assert!(admit_scope(Driver::Nvme, &qemu_shaped(), OWN).is_err());
}

/// Codex bind-migrate r5 blocking 2: two bridges claiming the target's bus
/// produced the same facts as one (the last match was kept). A path is
/// unique and starts on the root complex, or the target is refused.
#[test]
fn an_ambiguous_or_indirect_upstream_path_refuses() {
    let port = |claimants, root_bus| {
        Some(UpstreamPort {
            express_type: Some(EXPRESS_ROOT_PORT),
            secondary: 5,
            subordinate: 5,
            claimants,
            root_bus,
            acs_capability: Some(mcfg::ACS_NEEDED),
        })
    };
    assert!(ahci(|f| f.upstream = port(1, 0)).is_ok());
    assert_eq!(ahci(|f| f.upstream = port(2, 0)), Err(ScopeRefusal::Path));
    assert_eq!(ahci(|f| f.upstream = port(0, 0)), Err(ScopeRefusal::Path));
    assert_eq!(ahci(|f| f.upstream = port(1, 3)), Err(ScopeRefusal::Path));
}

/// Codex bind-migrate r6 blocking 1: two endpoints on separate root ports
/// pass the path and peer checks, but whether the root complex sends their
/// peer traffic through the unit is unknown. The target's root port must
/// implement ACS Source Validation, P2P Request and Completion Redirect
/// and Upstream Forwarding, and the control written must read back.
#[test]
fn peer_routing_must_be_verified_on_the_root_port() {
    let acs = |capability| {
        Some(UpstreamPort {
            express_type: Some(EXPRESS_ROOT_PORT),
            secondary: 5,
            subordinate: 5,
            claimants: 1,
            root_bus: 0,
            acs_capability: capability,
        })
    };
    assert!(ahci(|f| f.upstream = acs(Some(mcfg::ACS_NEEDED))).is_ok());
    assert_eq!(
        ahci(|f| f.upstream = acs(None)),
        Err(ScopeRefusal::PeerRouting)
    );
    for missing in [1u16, 1 << 2, 1 << 3, 1 << 4] {
        assert_eq!(
            ahci(|f| f.upstream = acs(Some(mcfg::ACS_NEEDED & !missing))),
            Err(ScopeRefusal::PeerRouting),
            "{missing:#x}"
        );
    }
    assert!(acs_latched(mcfg::ACS_NEEDED | 0x40));
    assert!(!acs_latched(mcfg::ACS_NEEDED & !(1 << 3)));
    assert!(!acs_latched(0));
}

#[test]
fn hda_admits_only_the_named_analog_controller_shape() {
    let mut facts = ahci_shaped();
    facts.vendor = 0x1022;
    facts.device = 0x15e3;
    facts.class = 0x04_0300;
    facts.siblings = [None; 7];
    assert!(admit_scope(Driver::Hda, &facts, Ok(())).is_ok());
    facts.siblings[0] = Some(DUMMY);
    assert_eq!(
        admit_scope(Driver::Hda, &facts, Ok(())),
        Err(ScopeRefusal::Sibling)
    );
    facts.siblings = [None; 7];
    facts.device = 0x1637;
    facts.vendor = 0x1002;
    assert_eq!(
        admit_scope(Driver::Hda, &facts, Ok(())),
        Err(ScopeRefusal::Identity)
    );
}

#[test]
fn console_peer_trust_never_replaces_a_requester_or_translation_check() {
    let mut facts = ahci_shaped();
    assert!(trusted_console_keyboard(&facts, OWN).is_err());
    facts.class = CLASS_XHCI;
    facts.peers = true;
    assert!(admit_scope(Driver::Xhci, &facts, OWN).is_err());
    assert!(trusted_console_keyboard(&facts, OWN).is_ok());
    assert!(trusted_console_keyboard(&facts, Err(DeviceRefusal::SharedRequester(12))).is_err());
    facts.phantom_enabled = true;
    assert!(trusted_console_keyboard(&facts, OWN).is_err());
    facts.phantom_enabled = false;
    facts.extended.as_mut().unwrap().ats_enabled = true;
    assert!(trusted_console_keyboard(&facts, OWN).is_err());
}

#[test]
fn ahci_class_on_another_slot_still_needs_a_safe_requester() {
    let mut f = ahci_shaped();
    f.vendor = 0x1b21;
    f.device = 0x1166;
    f.bus = 31;
    f.upstream.as_mut().unwrap().secondary = f.bus;
    f.upstream.as_mut().unwrap().subordinate = f.bus;
    f.siblings = [None; 7];
    assert!(admit_scope(Driver::Ahci, &f, OWN).is_ok());
    f.siblings[0] = Some(DUMMY);
    assert!(admit_scope(Driver::Ahci, &f, OWN).is_err());
    f.siblings = [None; 7];
    f.class = 0x01_0600;
    assert!(admit_scope(Driver::Ahci, &f, OWN).is_err());
}
#[test]
fn portable_ahci_keeps_physical_path_checks() {
    let mut facts = ahci_shaped();
    facts.vendor = 0x1b21;
    facts.device = 0x1166;
    assert!(storage_ahci(&facts, OWN, true).is_ok());
    assert_eq!(
        admit_scope(Driver::Ahci, &facts, OWN),
        Err(ScopeRefusal::Identity)
    );
    facts.peers = true;
    assert_eq!(storage_ahci(&facts, OWN, true), Err(ScopeRefusal::Peers));
    facts.class = 0x010400;
    assert_eq!(storage_ahci(&facts, OWN, true), Err(ScopeRefusal::Identity));
}

#[test]
fn storage_direct_conventional_ahci_needs_a_private_requester() {
    let mut f = ahci_shaped();
    f.bus = 0;
    f.express_type = None;
    f.upstream = None;
    f.peers = true;
    f.siblings = [None; 7];
    assert!(storage_ahci(&f, OWN, true).is_ok());
    assert!(storage_ahci(&f, Err(DeviceRefusal::Undescribed), true).is_err());
    f.bus = 3;
    assert!(storage_ahci(&f, OWN, true).is_err());
    f.bus = 0;
    f.phantom_enabled = true;
    assert!(storage_ahci(&f, OWN, true).is_err());
}

#[test]
fn storage_downstream_conventional_ahci_checks_the_port_not_spare_bus_numbers() {
    let mut f = ahci_shaped();
    f.express_type = None;
    f.siblings = [None; 7];
    f.upstream.as_mut().unwrap().subordinate += 3;
    assert!(storage_ahci(&f, OWN, false).is_ok());
    assert!(storage_ahci(&f, OWN, true).is_ok());
    assert!(admit_scope(Driver::Ahci, &f, OWN).is_err());
    f.upstream.as_mut().unwrap().acs_capability = None;
    assert_eq!(storage_ahci(&f, OWN, true), Err(ScopeRefusal::PeerRouting));
    f.upstream.as_mut().unwrap().claimants = 2;
    assert_eq!(storage_ahci(&f, OWN, false), Err(ScopeRefusal::Path));
}

#[test]
fn storage_root_nvme_still_needs_translation_and_private_requester() {
    let mut f = nvme_shaped();
    f.bus = 0;
    f.upstream = None;
    f.peers = true;
    assert!(storage_nvme(&f, OWN, false).is_ok());
    assert!(storage_nvme(&f, OWN, true).is_ok());
    assert!(admit_scope(Driver::Nvme, &f, OWN).is_err());
    assert!(storage_nvme(&f, Err(DeviceRefusal::SharedRequester(5)), true).is_err());
    f.extended = Err(ExtError::Unreadable);
    assert_eq!(
        storage_nvme(&f, OWN, true),
        Err(ScopeRefusal::ExtendedUnreadable)
    );
    f.extended = Ok(ExtFacts {
        ats_enabled: true,
        ..QUIET
    });
    assert_eq!(storage_nvme(&f, OWN, true), Err(ScopeRefusal::Translated));
    f.express_type = Some(EXPRESS_ROOT_PORT);
    assert_eq!(storage_nvme(&f, OWN, false), Err(ScopeRefusal::PortType));
}

#[test]
fn unused_requester_requires_initial_deny_and_no_master_or_alias() {
    let blocked = hold_entry();
    for command in 0..8 {
        assert_eq!(unused_requester(command, blocked, true, false), command < 4);
    }
    assert!(!unused_requester(0, blocked, false, false));
    assert!(!unused_requester(0, blocked, true, true));
    for bit in 0..256 {
        let mut changed = blocked;
        changed[bit / 64] ^= 1 << (bit % 64);
        assert!(!unused_requester(0, changed, true, false));
    }
}
