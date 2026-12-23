extern crate std;
use super::*;
use crate::disk_select::{self, Disk};
use std::string::{String, ToString};
use std::vec::Vec;

const AHCI: Bdf = Bdf {
    bus: 5,
    device: 0,
    function: 1,
};
const NIC: Bdf = Bdf {
    bus: 1,
    device: 0,
    function: 0,
};

#[test]
fn none_is_a_census_naming_no_driver() {
    let word = parse(b"none").unwrap();
    assert_eq!(word, Word::NONE);
    assert!(word.is_census());
}

#[test]
fn named_drivers_parse_in_either_order() {
    let want = Word {
        ahci: Some(AHCI),
        rtl8125: Some(NIC),
        xhci: None,
        nvme: None,
        hda: None,
    };
    assert_eq!(parse(b"ahci@05:00.1,rtl8125@01:00.0"), Ok(want));
    assert_eq!(parse(b"rtl8125@01:00.0,ahci@05:00.1"), Ok(want));
    assert!(!want.is_census());
}

#[test]
fn one_driver_alone_parses() {
    assert_eq!(
        parse(b"rtl8125@01:00.0"),
        Ok(Word {
            rtl8125: Some(NIC),
            ..Word::NONE
        })
    );
}

#[test]
fn each_malformed_word_has_its_own_refusal() {
    assert_eq!(parse(b""), Err(WordRefusal::Empty));
    assert_eq!(parse(b"ahci@05:00.1,"), Err(WordRefusal::UnknownDriver));
    assert_eq!(parse(b"edu@05:00.0"), Err(WordRefusal::UnknownDriver));
    assert_eq!(parse(b"none,ahci@05:00.1"), Err(WordRefusal::UnknownDriver));
    assert_eq!(parse(b"ahci"), Err(WordRefusal::UnknownDriver));
    assert_eq!(parse(b"ahci@05:20.0"), Err(WordRefusal::Address));
    assert_eq!(parse(b"ahci@05:00.8"), Err(WordRefusal::Address));
    assert_eq!(parse(b"ahci@5:00.1"), Err(WordRefusal::Address));
    assert_eq!(parse(b"ahci@05:00"), Err(WordRefusal::Address));
    assert_eq!(parse(b"ahci@zz:00.1"), Err(WordRefusal::Address));
    assert_eq!(
        parse(b"ahci@05:00.1,ahci@05:00.2"),
        Err(WordRefusal::DuplicateDriver)
    );
    assert_eq!(
        parse(b"ahci@05:00.1,rtl8125@05:00.1"),
        Err(WordRefusal::SameFunction)
    );
}

fn with<'a>(present: &'a [&'a [u8]]) -> impl Fn(&[u8]) -> bool + 'a {
    move |word| present.contains(&word)
}

/// The line's one resolved disk, as `bind_admit::parse` computes it.
fn disk(present: &[&[u8]]) -> Disk {
    disk_select::select(present.iter().copied())
}

fn check(word: &Word, present: &[&[u8]]) -> Result<(), WordRefusal> {
    check_options(word, with(present), with(present), disk(present))
}

/// A word in a position its consumer does not read has selected nothing.
#[test]
fn a_prerequisite_must_be_what_its_consumer_reads() {
    let ahci = parse(b"ahci@05:00.1").unwrap();
    assert_eq!(
        check_options(&ahci, with(&[b"ahci-disk="]), with(&[]), Disk::Default),
        Err(WordRefusal::NeedsDisk)
    );
    let nic = parse(b"rtl8125@01:00.0").unwrap();
    assert_eq!(
        check_options(
            &nic,
            with(&[b"net-rtl8125", b"net"]),
            with(&[b"net"]),
            Disk::Default
        ),
        Err(WordRefusal::NeedsNetBackend)
    );
    assert_eq!(
        check_options(
            &nic,
            with(&[b"net-rtl8125", b"net"]),
            with(&[b"net-rtl8125"]),
            Disk::Default
        ),
        Err(WordRefusal::NeedsNetProbe)
    );
}

#[test]
fn a_conflict_counts_wherever_it_appears() {
    let census = parse(b"none").unwrap();
    assert_eq!(
        check_options(&census, with(&[b"smp-cpus="]), with(&[]), Disk::Default),
        Err(WordRefusal::Conflict)
    );
}

#[cfg(not(feature = "runtime-memory-smp-test"))]
#[test]
fn missing_ack_word_does_not_change_default_dma_containment() {
    assert_eq!(
        check(&parse(b"none").unwrap(), &[b"runtime-memory-missing-ack"]),
        Ok(())
    );
}

#[cfg(feature = "runtime-memory-smp-test")]
#[test]
fn missing_ack_word_conflicts_only_in_its_test_build() {
    assert_eq!(
        check(&parse(b"none").unwrap(), &[b"runtime-memory-missing-ack"]),
        Err(WordRefusal::Conflict)
    );
}

#[test]
fn modes_reaching_other_devices_conflict() {
    let census = parse(b"none").unwrap();
    for word in [
        b"smp-cpus=".as_slice(),
        b"smp-kernel-only",
        b"amdvi-enforce-test",
        b"amdvi-oracle=1",
        b"batch-import",
        b"vtd-enforce-test",
        b"nvme-write=",
        b"whole-ram-test",
        b"ahci-census",
        b"native-install",
        b"install-consent=",
        b"i219-init",
        b"survey",
        b"rtl8125-probe",
        b"usb-keyboard",
        b"usb-pointer=",
        b"xhci-probe",
        b"net-i219",
    ] {
        assert_eq!(
            check(&census, &[word]),
            Err(WordRefusal::Conflict),
            "{}",
            String::from_utf8_lossy(word)
        );
    }
}

#[test]
fn named_drivers_need_the_options_that_start_them() {
    let ahci = parse(b"ahci@05:00.1").unwrap();
    assert_eq!(check(&ahci, &[]), Err(WordRefusal::NeedsDisk));
    assert_eq!(check(&ahci, &[b"ahci-disk="]), Ok(()));
    assert_eq!(check(&ahci, &[b"ahci-write="]), Ok(()));

    let nic = parse(b"rtl8125@01:00.0").unwrap();
    assert_eq!(check(&nic, &[]), Err(WordRefusal::NeedsNetBackend));
    assert_eq!(
        check(&nic, &[b"net-rtl8125"]),
        Err(WordRefusal::NeedsNetProbe)
    );
    assert_eq!(check(&nic, &[b"net-rtl8125", b"net"]), Ok(()));
    assert_eq!(check(&nic, &[b"net-rtl8125", b"net-probe"]), Ok(()));

    let xhci = parse(b"xhci@00:08.0").unwrap();
    assert_eq!(
        check(&xhci, &[b"usb-pointer="]),
        Err(WordRefusal::NeedsUsbKeyboard)
    );
    assert_eq!(check(&xhci, &[b"usb-keyboard", b"usb-pointer="]), Ok(()));

    assert_eq!(check(&parse(b"none").unwrap(), &[]), Ok(()));
}

#[test]
fn a_census_refuses_disk_and_network_options() {
    let census = parse(b"none").unwrap();
    for word in [b"ahci-disk=".as_slice(), b"ahci-write=", b"net-rtl8125"] {
        assert_eq!(check(&census, &[word]), Err(WordRefusal::Conflict));
    }
}

// The installed storage grammar is exercised by installed_line_accepts_console_diag_once.
#[test]
fn recovery_modes_are_not_legacy_dma_options() {
    let ahci = parse(b"ahci@05:00.1").unwrap();
    assert_eq!(check(&ahci, &[b"ahci-disk="]), Ok(()));
    for mode in [b"safe-mode".as_slice(), b"rescue-media"] {
        assert_eq!(
            check(&ahci, &[b"ahci-disk=", mode]),
            Err(WordRefusal::Conflict)
        );
    }
}

/// A tripwire, not a proof: every boot-word-shaped byte string in main.rs must
/// be classified, so a new device-reaching word cannot slip into contain mode
/// unnoticed. Computed names would evade it.
#[test]
fn every_boot_word_in_main_is_classified() {
    let source = include_str!("../main.rs");
    let mut missing: Vec<String> = Vec::new();
    let mut rest = source;
    while let Some(at) = rest.find("b\"") {
        rest = &rest[at + 2..];
        let Some(end) = rest.find('"') else { break };
        let word = &rest[..end];
        rest = &rest[end + 1..];
        let shaped = word.len() >= 3
            && word
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'=');
        if !shaped {
            continue;
        }
        let bytes = word.as_bytes();
        let classified = COMPATIBLE_WORDS
            .iter()
            .chain(REFUSED_WORDS)
            .chain(RUNTIME_MEMORY_TEST_WORDS)
            .chain(INSTALL_WORDS)
            .any(|name| bytes == *name || (name.ends_with(b"=") && bytes.starts_with(name)));
        if !classified {
            missing.push(word.to_string());
        }
    }
    assert!(missing.is_empty(), "unclassified: {missing:?}");
}

#[test]
fn no_word_is_both_compatible_and_refused() {
    for word in COMPATIBLE_WORDS {
        assert!(!REFUSED_WORDS.contains(word));
        assert!(!INSTALL_WORDS.contains(word));
    }
    for word in INSTALL_WORDS {
        assert!(!REFUSED_WORDS.contains(word));
    }
}

/// The RAM profile: a NIC target with the module, no AHCI anywhere.
#[test]
fn a_block_module_runs_beside_a_nic_target_and_never_a_disk() {
    let nic = parse(b"rtl8125@01:00.0").unwrap();
    assert_eq!(
        check(&nic, &[b"net-rtl8125", b"net", b"block-module"]),
        Ok(())
    );
    assert_eq!(check(&parse(b"none").unwrap(), &[b"block-module"]), Ok(()));
    let both = parse(b"ahci@05:00.1,rtl8125@01:00.0").unwrap();
    assert_eq!(
        check(
            &both,
            &[b"net-rtl8125", b"net", b"ahci-write=", b"block-module"]
        ),
        Err(WordRefusal::ModuleWithDisk)
    );
    let ahci = parse(b"ahci@05:00.1").unwrap();
    assert_eq!(
        check(&ahci, &[b"ahci-disk=", b"block-module"]),
        Err(WordRefusal::ModuleWithDisk)
    );
    // The disk option alone, even with no AHCI target, is still a disk.
    assert_eq!(
        check(
            &nic,
            &[b"net-rtl8125", b"net", b"ahci-write=", b"block-module"]
        ),
        Err(WordRefusal::ModuleWithDisk)
    );
    assert_eq!(WordRefusal::ModuleWithDisk.word(), "block-module-with-ahci");
}

/// The RAM profile with one read-only maintenance target (absd-coord #63):
/// `ahci@` is admitted beside the module for the target alone, never as a
/// disk selection.
#[test]
fn a_block_module_admits_an_ahci_target_only_for_maintenance() {
    let both = parse(b"ahci@05:00.1,rtl8125@01:00.0").unwrap();
    assert_eq!(
        check(
            &both,
            &[
                b"net-rtl8125",
                b"net",
                b"block-module",
                b"maintenance-target=",
                b"maintenance-partition="
            ]
        ),
        Ok(())
    );
    assert_eq!(
        check(&both, &[b"net-rtl8125", b"net", b"block-module"]),
        Err(WordRefusal::NeedsDisk)
    );
    assert_eq!(
        check(
            &both,
            &[
                b"net-rtl8125",
                b"net",
                b"block-module",
                b"ahci-disk=",
                b"maintenance-target=",
                b"maintenance-partition="
            ]
        ),
        Err(WordRefusal::ModuleWithDisk)
    );
}

#[test]
fn the_check_needs_an_ahci_target() {
    let nic = parse(b"rtl8125@01:00.0").unwrap();
    assert_eq!(
        check(&nic, &[b"net-rtl8125", b"net", b"dma-contain-check"]),
        Err(WordRefusal::CheckNeedsDisk)
    );
    let census = parse(b"none").unwrap();
    assert_eq!(
        check(&census, &[b"dma-contain-check"]),
        Err(WordRefusal::CheckNeedsDisk)
    );
    let ahci = parse(b"ahci@05:00.1").unwrap();
    assert_eq!(check(&ahci, &[b"ahci-disk=", b"dma-contain-check"]), Ok(()));
}

// --- The extended grammar (#117, OQ-3) -------------------------------------

const NVME: Bdf = Bdf {
    bus: 4,
    device: 0,
    function: 0,
};
const XHCI: Bdf = Bdf {
    bus: 0,
    device: 0x14,
    function: 0,
};
const ETH: Bdf = Bdf {
    bus: 0,
    device: 0x1f,
    function: 6,
};

/// Every word the tests above parse, and more in the same grammar.
const BASE_WORDS: &[&[u8]] = &[
    b"",
    b"none",
    b"ahci@05:00.1",
    b"rtl8125@01:00.0",
    b"ahci@05:00.1,rtl8125@01:00.0",
    b"rtl8125@01:00.0,ahci@05:00.1",
    b"ahci@05:00.1,",
    b"none,ahci@05:00.1",
    b"ahci",
    b"ahci@05:20.0",
    b"ahci@05:00.8",
    b"ahci@5:00.1",
    b"ahci@05:00",
    b"ahci@zz:00.1",
    b"ahci@05:00.1,ahci@05:00.2",
    b"ahci@05:00.1,rtl8125@05:00.1",
    b"e1000@00:03.0",
    b"AHCI@05:00.1",
    b"ahci@05:00.1 ",
    b",",
    b"@05:00.1",
];

#[test]
fn the_extended_parser_agrees_with_the_word_on_everything_the_word_has() {
    for word in BASE_WORDS {
        assert_eq!(
            parse_named(word).map(|named| named.word),
            parse(word),
            "{:?}",
            core::str::from_utf8(word)
        );
        if let Ok(named) = parse_named(word) {
            assert!(!named.extended());
            assert_eq!(named.intel_eth, None);
            assert_eq!(named.is_census(), named.word.is_census());
        }
    }
}

#[test]
fn extended_names_parse_only_in_the_extended_grammar() {
    // `xhci@` and `nvme@` are part of the AMD-Vi word since lanes
    // xhci-contain-20261203 and nvme-contain-20261203.
    for word in [&b"i219@00:1f.6"[..], b"ahci@05:00.1,i219@00:1f.6"] {
        // The AMD-Vi word is unchanged: these are unknown drivers to it.
        assert_eq!(parse(word), Err(WordRefusal::UnknownDriver));
        assert!(parse_named(word).unwrap().extended());
    }
    let named = parse_named(b"nvme@04:00.0,xhci@00:14.0,i219@00:1f.6").unwrap();
    assert_eq!(
        (named.word.nvme, named.word.xhci, named.intel_eth),
        (Some(NVME), Some(XHCI), Some(ETH))
    );
    assert!(named.extended() && !named.is_census());
    assert!(!parse_named(b"xhci@00:14.0").unwrap().extended());
    assert!(!parse_named(b"nvme@04:00.0").unwrap().extended());
    let targets: Vec<(Name, Bdf)> = named.targets().collect();
    assert_eq!(
        targets,
        [
            (Name::Nvme, NVME),
            (Name::Xhci, XHCI),
            (Name::IntelEth, ETH)
        ]
    );
    assert_eq!(
        parse_named(b"nvme@04:00.0,nvme@05:00.0"),
        Err(WordRefusal::DuplicateDriver)
    );
    assert_eq!(
        parse_named(b"nvme@04:00.0,ahci@04:00.0"),
        Err(WordRefusal::SameFunction)
    );
    assert_eq!(
        parse_named(b"xhci@00:14.0,i219@00:14.0"),
        Err(WordRefusal::SameFunction)
    );
    assert_eq!(parse_named(b"i219@00:1f.8"), Err(WordRefusal::Address));
    assert_eq!(
        parse_named(b"e1000e@00:1f.6"),
        Err(WordRefusal::UnknownDriver)
    );
    // The registration owner is the driver's declaration owner.
    use crate::dma_policy;
    for (name, declaration) in [
        (Name::Ahci, &dma_policy::AHCI_BLOCK),
        (Name::Rtl8125, &dma_policy::RTL8125_CONTAINED),
        (Name::Nvme, &dma_policy::NVME),
        (Name::Xhci, &dma_policy::XHCI),
        (Name::IntelEth, &dma_policy::I219),
    ] {
        assert_eq!(name.owner(), declaration.owner);
        // Each arms only through a live registered domain: the declared
        // state alone is refused under `Enforced`, a domain makes it armable.
        assert!(dma_policy::admit(dma_policy::Profile::Enforced, declaration, None).is_err());
        let contained = dma_policy::Declaration {
            state: dma_policy::effective_state(declaration.state, Some(2)),
            ..*declaration
        };
        assert_eq!(
            dma_policy::admit(dma_policy::Profile::Enforced, &contained, None),
            Ok(())
        );
    }
}

/// Owner ruling 2026-12-04: `nvme@`, `xhci@` and `i219@` are
/// backend-independent syntax. The same word parses to the same targets on
/// every machine; a name the routed backend has no path for is refused by
/// that name, never read as an unknown driver on one backend only.
#[test]
fn extended_names_mean_the_same_on_every_backend() {
    use Backend::{AmdVi, Vtd};
    let i219 = parse_named(b"i219@00:1f.6").unwrap();
    let xhci = parse_named(b"xhci@00:14.0").unwrap();
    let nvme = parse_named(b"nvme@04:00.0").unwrap();
    let base = parse_named(b"ahci@05:00.1,rtl8125@01:00.0").unwrap();
    assert_eq!(admit_names(&i219, Vtd), Ok(()));
    assert_eq!(
        admit_names(&i219, AmdVi),
        Err((WordRefusal::NotOnBackend, Name::IntelEth))
    );
    assert_eq!(admit_names(&xhci, AmdVi), Ok(()));
    assert_eq!(
        admit_names(&xhci, Vtd),
        Err((WordRefusal::NotOnBackend, Name::Xhci))
    );
    // A supported name beside an unsupported one does not carry it.
    let mixed = parse_named(b"nvme@04:00.0,i219@00:1f.6").unwrap();
    assert_eq!(
        admit_names(&mixed, AmdVi),
        Err((WordRefusal::NotOnBackend, Name::IntelEth))
    );
    for backend in [AmdVi, Vtd] {
        assert_eq!(admit_names(&nvme, backend), Ok(()));
        assert_eq!(admit_names(&base, backend), Ok(()));
        assert_eq!(admit_names(&parse_named(b"none").unwrap(), backend), Ok(()));
    }
    // The refusal is named, never `unknown-driver`.
    assert_eq!(WordRefusal::NotOnBackend.word(), "driver-not-on-backend");
    assert!(parse_named(b"i219@00:1f.6").is_ok());
}

#[test]
fn hda_name_reaches_both_remappers() {
    let hda = parse_named(b"hda@00:09.0").unwrap();
    let mixed = parse_named(b"nvme@00:07.0,hda@00:09.0").unwrap();
    for backend in [Backend::Vtd, Backend::AmdVi] {
        assert_eq!(admit_names(&hda, backend), Ok(()));
        assert_eq!(admit_names(&mixed, backend), Ok(()));
    }
}

#[test]
fn a_word_without_extended_names_gets_the_same_option_answer() {
    let lines: &[&[&[u8]]] = &[
        &[],
        &[b"ahci-disk="],
        &[b"net-rtl8125", b"net"],
        &[b"ahci-disk=", b"net-rtl8125", b"net"],
        &[b"ahci-disk=", b"net-i219"],
        &[b"ahci-disk=", b"usb-keyboard"],
        &[b"dma-contain-check"],
        &[b"block-module", b"ahci-disk="],
        &[b"maintenance-target="],
        &[b"smp-cpus=2"],
    ];
    for word in [
        &b"none"[..],
        b"ahci@05:00.1",
        b"rtl8125@01:00.0",
        b"ahci@05:00.1,rtl8125@01:00.0",
    ] {
        let named = parse_named(word).unwrap();
        for line in lines {
            assert_eq!(
                check_named_options(&named, with(line), with(line), disk(line)),
                check(&named.word, line)
            );
        }
    }
}

#[test]
fn an_extended_name_admits_only_the_word_that_starts_its_own_driver() {
    let named_check = |word: &[u8], line: &[&[u8]]| {
        check_named_options(
            &parse_named(word).unwrap(),
            with(line),
            with(line),
            disk(line),
        )
    };
    // NVMe needs no word, is refused when another device is the disk, and
    // admits `nvme-write=` (lane nvme-contain-20261203's rule, one word).
    assert_eq!(named_check(b"nvme@04:00.0", &[]), Ok(()));
    assert_eq!(
        named_check(b"nvme@04:00.0", &[b"ahci-disk="]),
        Err(WordRefusal::NvmeNotTheDisk)
    );
    assert_eq!(named_check(b"nvme@04:00.0", &[b"nvme-write="]), Ok(()));
    // The Intel Ethernet name needs its backend word and a NIC boot, and
    // makes `net-i219` (refused in every other contain boot) admissible.
    assert_eq!(
        named_check(b"i219@00:1f.6", &[b"net"]),
        Err(WordRefusal::NeedsIntelNet)
    );
    assert_eq!(
        named_check(b"i219@00:1f.6", &[b"net-i219"]),
        Err(WordRefusal::NeedsNetProbe)
    );
    assert_eq!(named_check(b"i219@00:1f.6", &[b"net-i219", b"net"]), Ok(()));
    assert_eq!(
        named_check(b"nvme@04:00.0", &[b"net-i219", b"net"]),
        Err(WordRefusal::Conflict)
    );
    assert_eq!(
        named_check(
            b"i219@00:1f.6,rtl8125@01:00.0",
            &[b"net-i219", b"net-rtl8125", b"net"]
        ),
        Err(WordRefusal::Conflict)
    );
    // The named xHCI admits keyboard, keyboard recovery and its boot mouse.
    // Observation and hardware qualification modes still conflict.
    assert_eq!(
        named_check(b"xhci@00:14.0", &[]),
        Err(WordRefusal::NeedsUsbKeyboard)
    );
    assert_eq!(
        named_check(b"xhci@00:14.0", &[b"usb-keyboard", b"usb-audio"]),
        Ok(())
    );
    assert_eq!(
        named_check(b"xhci@00:14.0", &[b"usb-audio"]),
        Err(WordRefusal::NeedsUsbKeyboard)
    );
    assert_eq!(
        named_check(b"i219@00:1f.6", &[b"net-i219", b"net", b"usb-audio"]),
        Err(WordRefusal::Conflict)
    );
    assert_eq!(named_check(b"xhci@00:14.0", &[b"usb-keyboard"]), Ok(()));
    assert_eq!(
        named_check(b"xhci@00:14.0", &[b"usb-keyboard", b"usb-pointer="]),
        Ok(())
    );
    assert_eq!(
        named_check(b"i219@00:1f.6", &[b"net-i219", b"net", b"usb-keyboard"]),
        Err(WordRefusal::Conflict)
    );
    for refused in [&b"usb-keyboard-observe"[..], b"xhci-probe", b"smp-cpus=2"] {
        assert_eq!(
            named_check(b"xhci@00:14.0", &[b"usb-keyboard", refused]),
            Err(WordRefusal::Conflict)
        );
    }
    // Every other refused word is still refused beside any extended name.
    for refused in REFUSED_WORDS {
        if matches!(
            *refused,
            b"net-i219"
                | b"usb-keyboard"
                | b"usb-keyboard-recover"
                | b"usb-pointer="
                | b"usb-audio"
                | b"nvme-write="
        ) {
            continue;
        }
        assert_eq!(
            named_check(
                b"nvme@04:00.0,xhci@00:14.0,i219@00:1f.6",
                &[b"net-i219", b"net", b"usb-keyboard", refused]
            ),
            Err(WordRefusal::Conflict),
            "{:?}",
            core::str::from_utf8(refused)
        );
    }
    assert_eq!(WordRefusal::NeedsIntelNet.word(), "needs-net-i219");
    assert_eq!(WordRefusal::NeedsUsbKeyboard.word(), "needs-usb-keyboard");
}

const XHCI_AT_0C: Bdf = Bdf {
    bus: 0x0c,
    device: 0,
    function: 3,
};

#[test]
fn an_xhci_is_named_like_the_other_drivers() {
    let word = parse(b"xhci@0c:00.3").unwrap();
    assert_eq!(
        word,
        Word {
            ahci: None,
            rtl8125: None,
            xhci: Some(XHCI_AT_0C),
            nvme: None,
            hda: None,
        }
    );
    assert!(!word.is_census());
    assert_eq!(
        parse(b"ahci@05:00.1,xhci@0c:00.3,rtl8125@01:00.0")
            .unwrap()
            .xhci,
        Some(XHCI_AT_0C)
    );
    assert_eq!(
        parse(b"xhci@0c:00.3,xhci@0c:00.3"),
        Err(WordRefusal::DuplicateDriver)
    );
    assert_eq!(
        parse(b"xhci@05:00.1,ahci@05:00.1"),
        Err(WordRefusal::SameFunction)
    );
    assert_eq!(
        parse(b"rtl8125@01:00.0,xhci@01:00.0"),
        Err(WordRefusal::SameFunction)
    );
    assert_eq!(parse(b"xhci@0c:00.8"), Err(WordRefusal::Address));
}

#[test]
fn a_named_xhci_admits_keyboard_recovery_but_not_fault_fixtures() {
    let word = parse(b"xhci@0c:00.3").unwrap();
    assert_eq!(check(&word, &[]), Err(WordRefusal::NeedsUsbKeyboard));
    assert_eq!(WordRefusal::NeedsUsbKeyboard.word(), "needs-usb-keyboard");
    assert_eq!(check(&word, &[b"usb-keyboard"]), Ok(()));
    assert_eq!(
        check(&word, &[b"shell", b"usb-keyboard", b"usb-keyboard-recover"]),
        Ok(())
    );
    assert_eq!(
        check(&word, &[b"shell", b"usb-keyboard-recover"]),
        Err(WordRefusal::NeedsUsbKeyboard)
    );
    // Every other USB and xHCI qualification word still conflicts.
    for other in [
        b"usb-keyboard-test".as_slice(),
        b"usb-keyboard-recovery-test=",
        b"usb-keyboard-fault=",
        b"xhci-probe",
        b"xhci-controller",
        b"xhci-quiesce",
        b"xhci-firmware=",
    ] {
        assert_eq!(
            check(&word, &[b"usb-keyboard", other]),
            Err(WordRefusal::Conflict),
            "{}",
            String::from_utf8_lossy(other)
        );
    }
    // Without the xHCI named, usb-keyboard is the conflict it always was.
    let ahci = parse(b"ahci@05:00.1").unwrap();
    assert_eq!(
        check(&ahci, &[b"ahci-disk=", b"usb-keyboard"]),
        Err(WordRefusal::Conflict)
    );
    assert_eq!(
        check(&ahci, &[b"ahci-disk=", b"usb-keyboard-recover"]),
        Err(WordRefusal::Conflict)
    );
}

const NVME_AT_02: Bdf = Bdf {
    bus: 2,
    device: 0,
    function: 0,
};

#[test]
fn an_nvme_target_parses_beside_the_others_never_on_their_function() {
    assert_eq!(
        parse(b"nvme@02:00.0"),
        Ok(Word {
            nvme: Some(NVME_AT_02),
            ..Word::NONE
        })
    );
    let all = parse(b"rtl8125@01:00.0,nvme@02:00.0,ahci@05:00.1").unwrap();
    assert_eq!(
        all,
        Word {
            ahci: Some(AHCI),
            rtl8125: Some(NIC),
            xhci: None,
            nvme: Some(NVME_AT_02),
            hda: None,
        }
    );
    assert!(!all.is_census());
    assert!(!parse(b"nvme@02:00.0").unwrap().is_census());
    assert_eq!(
        parse(b"nvme@02:00.0,nvme@03:00.0"),
        Err(WordRefusal::DuplicateDriver)
    );
    for word in [
        b"nvme@05:00.1,ahci@05:00.1".as_slice(),
        b"rtl8125@01:00.0,nvme@01:00.0",
    ] {
        assert_eq!(parse(word), Err(WordRefusal::SameFunction));
    }
}

/// The NVMe needs no word to start (a boot with no storage selection reads
/// it); a selection that makes another device the disk refuses the target.
#[test]
fn an_nvme_target_is_the_disk_only_when_nothing_else_is() {
    let nvme = parse(b"nvme@02:00.0").unwrap();
    assert_eq!(check(&nvme, &[]), Ok(()));
    assert_eq!(check(&nvme, &[b"shell", b"durable=", b"fsd"]), Ok(()));
    for other in [b"ahci-disk=".as_slice(), b"ahci-write=", b"block-module"] {
        assert_eq!(
            check(&nvme, &[other]),
            Err(WordRefusal::NvmeNotTheDisk),
            "{}",
            String::from_utf8_lossy(other)
        );
    }
    // A maintenance target is an additional AHCI identity, not the disk.
    let both = parse(b"nvme@02:00.0,ahci@05:00.1").unwrap();
    assert_eq!(
        check(&both, &[b"maintenance-target=", b"maintenance-partition="]),
        Ok(())
    );
    assert_eq!(WordRefusal::NvmeNotTheDisk.word(), "nvme-not-the-disk");
}

/// `nvme-write=` concerns only the NVMe: with an `nvme@` target it is the
/// contained namespace's write selection, without one still a conflict.
#[test]
fn nvme_write_runs_only_beside_an_nvme_target() {
    let nvme = parse(b"nvme@02:00.0").unwrap();
    assert_eq!(check(&nvme, &[b"nvme-write="]), Ok(()));
    let ahci = parse(b"ahci@05:00.1").unwrap();
    assert_eq!(
        check(&ahci, &[b"ahci-disk=", b"nvme-write="]),
        Err(WordRefusal::Conflict)
    );
    assert_eq!(
        check(&parse(b"none").unwrap(), &[b"nvme-write="]),
        Err(WordRefusal::Conflict)
    );
    // Every other refused word stays refused beside an NVMe target.
    for word in REFUSED_WORDS.iter().filter(|w| **w != b"nvme-write=") {
        assert_eq!(
            check(&nvme, &[word]),
            Err(WordRefusal::Conflict),
            "{}",
            String::from_utf8_lossy(word)
        );
    }
}

/// Kimi r1b item 2: `block::probe` takes a named virtio disk before the
/// NVMe. An explicit `nvme@` beside one is refused: by the generic
/// conflict (#232, a virtio disk never runs in a contain boot), which
/// already held at d38b81d5, so this pins it rather than fixing it.
#[test]
fn an_nvme_target_is_refused_beside_a_virtio_disk() {
    let nvme = parse(b"nvme@02:00.0").unwrap();
    for other in [b"virtio-blk=".as_slice(), b"virtio-blk-write="] {
        assert_eq!(
            check(&nvme, &[other]),
            Err(WordRefusal::Conflict),
            "{}",
            String::from_utf8_lossy(other)
        );
    }
}

/// One resolved disk decides "another device is the disk" for the
/// explicit word and the automatic path (and the plan: bind_plan tests).
#[test]
fn the_explicit_and_automatic_paths_share_one_disk_value() {
    let nvme = parse(b"nvme@02:00.0").unwrap();
    for (other, _) in disk_select::WORDS {
        assert!(!disk(&[other]).nvme());
        // Refused on the explicit path (the virtio words by the earlier
        // generic conflict as well).
        assert!(check(&nvme, &[other]).is_err());
        let [_, _, (driver, started), _] =
            crate::bind_admit::started_drivers(disk(&[other]), with(&[other]));
        assert_eq!((driver, started), ("nvme", false));
    }
    // The explicit check consumes the value it is given, not the words.
    assert_eq!(
        check_options(&nvme, with(&[]), with(&[]), Disk::Virtio),
        Err(WordRefusal::NvmeNotTheDisk)
    );
    assert_eq!(
        check_options(&nvme, with(&[]), with(&[]), Disk::Default),
        Ok(())
    );
    let [_, _, (_, started), _] = crate::bind_admit::started_drivers(Disk::Default, with(&[]));
    assert!(started);
}

/// Audit #13: a contain boot's driver touches only the function the word
/// names, decided before any claim or reset; the I219 probe resolves it
/// first. At 6cb1e9d0 `target` did not exist and the I219 probe claimed and
/// reset the first device it found (does not compile there).
#[test]
fn a_contain_boot_resolves_the_named_function_before_any_reset() {
    assert_eq!(target(false, None::<u8>, Some(3)), Ok(Some(3)));
    assert_eq!(target(false, None::<u8>, None), Ok(None));
    assert_eq!(target(true, Some(3u8), None), Ok(Some(3)));
    assert_eq!(target(true, Some(3u8), Some(3)), Ok(Some(3)));
    assert!(target(true, Some(3u8), Some(4)).is_err());
    assert!(target(true, None::<u8>, None).is_err());
    let source = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/i219_device.rs"),
    )
    .unwrap();
    let init = &source[source.find("fn initialize_device(").unwrap()..];
    let resolved = init.find("absd_kernel::dma_contain::target(").unwrap();
    assert!(resolved < init.find("pci::claim(function").unwrap());
    assert!(resolved < init.find("pci::find_ids(").unwrap());
    // The NVMe probe already resolved the word first at 6cb1e9d0.
    let nvme = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/nvme.rs"),
    )
    .unwrap();
    let probe = &nvme[nvme.find("pub fn probe_set(").unwrap()..];
    assert!(
        probe.find("crate::contain::named(Driver::Nvme)").unwrap()
            < probe.find("pci::claim(").unwrap()
    );
}

// Igner install plan seam S1: `native-install` in a containment boot.

/// The install line as Igner's installer GRUB entry writes it: `has` and
/// `selected` agree, `native-install` is the mode.
fn install(named: &Named, present: &[&[u8]], writes: usize) -> Result<(), WordRefusal> {
    check_boot(named, with(present), with(present), disk(present), writes)
}

const INSPECT: &[&[u8]] = &[
    b"native-install",
    b"ahci-write=",
    b"install-payload=",
    b"halt-on-exit",
];
const COMMIT: &[&[u8]] = &[
    b"native-install",
    b"ahci-write=",
    b"install-payload=",
    b"install-overwrite=",
    b"halt-on-exit",
];

#[test]
fn explicit_install_checks_roles_and_leaves_location_to_the_planner() {
    let mut line = COMMIT.to_vec();
    line.extend_from_slice(&[b"net-rtl8125".as_slice(), b"net"]);
    for (storage, nic) in [("02:03.0", "09:04.2"), ("19:01.3", "02:03.0")] {
        let disk = std::format!("ahci@{storage}");
        let single = parse_named(disk.as_bytes()).unwrap();
        assert_eq!(install(&single, INSPECT, 1), Ok(()));
        assert_eq!(install(&single, COMMIT, 1), Ok(()));
        let both = parse_named(std::format!("{disk},rtl8125@{nic}").as_bytes()).unwrap();
        assert_eq!(install(&both, &line, 1), Ok(()));
        assert_eq!(install(&both, COMMIT, 1), Err(WordRefusal::NeedsNetBackend));
    }
    for other in [
        "none",
        "rtl8125@09:04.2",
        "nvme@02:03.0",
        "ahci@02:03.0,nvme@09:04.2",
    ] {
        assert_eq!(
            install(&parse_named(other.as_bytes()).unwrap(), COMMIT, 1),
            Err(WordRefusal::InstallTarget)
        );
    }
}

#[test]
fn the_protected_installer_rejects_a_usb_bdf_override() {
    let xhci = parse_named(b"ahci@05:00.1,xhci@00:08.0").unwrap();
    let ahci = parse_named(b"ahci@05:00.1").unwrap();
    let mut line = INSPECT.to_vec();
    line.push(b"usb-keyboard");
    assert_eq!(install(&xhci, &line, 1), Err(WordRefusal::InstallWord));
    assert_eq!(install(&xhci, INSPECT, 1), Err(WordRefusal::InstallWord));
    assert_eq!(install(&ahci, INSPECT, 1), Ok(()));
}

#[test]
fn fixture_build_does_not_change_the_install_grammar() {
    for slot in 1..=31 {
        let disk = std::format!("ahci@00:{slot:02x}.0");
        assert_eq!(
            install(&parse_named(disk.as_bytes()).unwrap(), INSPECT, 1),
            Ok(())
        );
    }
}

#[test]
fn an_install_needs_exactly_one_selected_write_disk() {
    let exact = parse_named(b"ahci@05:00.1").unwrap();
    assert_eq!(install(&exact, COMMIT, 0), Err(WordRefusal::InstallDisk));
    assert_eq!(install(&exact, COMMIT, 2), Err(WordRefusal::InstallDisk));
    let read_only: &[&[u8]] = &[b"native-install", b"ahci-disk=", b"install-overwrite="];
    assert_eq!(install(&exact, read_only, 0), Err(WordRefusal::InstallDisk));
    // `ahci-write=` as the mode word selects nothing.
    assert_eq!(
        check_boot(
            &exact,
            with(COMMIT),
            with(&[b"native-install"]),
            disk(COMMIT),
            1
        ),
        Err(WordRefusal::InstallDisk)
    );
}

#[test]
fn native_install_must_be_the_boot_mode() {
    let exact = parse_named(b"ahci@05:00.1").unwrap();
    // Present but in an option position: its consumer never reads it.
    assert_eq!(
        check_boot(
            &exact,
            with(COMMIT),
            with(&[b"ahci-write=", b"install-overwrite="]),
            disk(COMMIT),
            1
        ),
        Err(WordRefusal::InstallWord)
    );
    // The token alone is an install word without an install.
    let token_only: &[&[u8]] = &[b"ahci-write=", b"install-overwrite=", b"block-probe"];
    assert_eq!(
        install(&exact, token_only, 1),
        Err(WordRefusal::InstallWord)
    );
}

#[test]
fn every_other_compatible_word_is_refused_beside_an_install() {
    let exact = parse_named(b"ahci@05:00.1").unwrap();
    let mut admitted = 0;
    for word in COMPATIBLE_WORDS {
        let mut line = COMMIT.to_vec();
        line.push(word);
        if INSTALL_COMPANIONS.contains(word) {
            admitted += 1;
            continue;
        }
        // A word that makes another device the disk is refused for that
        // first (`disk_select`'s value), before it counts as a stray word.
        let expected = if disk(&line) == Disk::Ahci {
            WordRefusal::InstallWord
        } else {
            WordRefusal::InstallDisk
        };
        assert_eq!(
            install(&exact, &line, 1),
            Err(expected),
            "{}",
            String::from_utf8_lossy(word)
        );
    }
    assert_eq!(admitted, INSTALL_COMPANIONS.len());
    for word in INSTALL_COMPANIONS {
        assert!(COMPATIBLE_WORDS.contains(word));
    }
}

#[test]
fn every_refused_word_stays_refused_beside_an_install() {
    let exact = parse_named(b"ahci@05:00.1").unwrap();
    assert!(REFUSED_WORDS.contains(&b"install-consent=".as_slice()));
    for word in REFUSED_WORDS {
        let mut line = COMMIT.to_vec();
        line.push(word);
        let expected = if disk(&line) == Disk::Ahci {
            WordRefusal::Conflict
        } else {
            WordRefusal::InstallDisk
        };
        assert_eq!(
            install(&exact, &line, 1),
            Err(expected),
            "{}",
            String::from_utf8_lossy(word)
        );
    }
}

#[test]
fn install_words_fail_closed_outside_check_boot() {
    let exact = parse_named(b"ahci@05:00.1").unwrap();
    for word in INSTALL_WORDS {
        assert_eq!(
            check(&exact.word, &[b"ahci-write=", word]),
            Err(WordRefusal::Conflict)
        );
    }
    // Without an install word, check_boot is check_options.
    for line in [
        &[b"ahci-write=".as_slice()][..],
        &[b"ahci-disk=", b"dma-contain-check"],
        &[],
        &[b"smp-cpus="],
        &[b"block-module", b"ahci-disk="],
    ] {
        assert_eq!(
            check_boot(&exact, with(line), with(line), disk(line), 1),
            check(&exact.word, line)
        );
    }
}

#[test]
fn install_refusals_have_their_own_words() {
    assert_eq!(WordRefusal::InstallTarget.word(), "install-target");
    assert_eq!(WordRefusal::InstallDisk.word(), "install-disk");
    assert_eq!(WordRefusal::InstallWord.word(), "install-word");
}

/// The installer's write path admits exactly the disk `disk_select`
/// resolves (rebase onto W2 2e6ebada): over every combination of the
/// selection words, an install is admitted only on the line whose one
/// resolved disk is the AHCI disk named by `ahci-write=` alone, with
/// `disk_select::ahci_identity` holding; a line whose resolved disk is
/// another device is refused as `install-disk`, never as a stray word.
/// Cannot compile on 6cb1e9d0 (no `check_boot`); fails on 2e6ebada, where
/// the installer read its own `ahci-write=` count and a virtio or module
/// line was refused only as `install-word`.
#[test]
fn the_installer_disk_is_the_lines_one_resolved_selection() {
    let exact = parse_named(b"ahci@05:00.1").unwrap();
    let selections: Vec<&[u8]> = disk_select::WORDS
        .iter()
        .map(|(word, _)| *word)
        .chain(disk_select::AHCI_IDENTITY_WORDS)
        .fold(Vec::new(), |mut all, word| {
            if !all.contains(&word) {
                all.push(word);
            }
            all
        });
    let mut admitted = 0;
    for set in 0u32..(1 << selections.len()) {
        let mut line: Vec<&[u8]> = std::vec![
            b"native-install",
            b"install-payload=",
            b"install-overwrite=",
            b"halt-on-exit",
        ];
        let chosen: Vec<&[u8]> = (0..selections.len())
            .filter(|bit| set & (1 << bit) != 0)
            .map(|bit| selections[bit])
            .collect();
        line.extend_from_slice(&chosen);
        let writes = chosen.iter().filter(|w| **w == b"ahci-write=").count();
        let resolved = disk(&line);
        let verdict = install(&exact, &line, writes);
        if verdict.is_ok() {
            admitted += 1;
            assert_eq!(resolved, Disk::Ahci);
            assert!(disk_select::ahci_identity(with(&line)));
            assert_eq!(chosen, [b"ahci-write=".as_slice()]);
        } else if resolved != Disk::Ahci {
            assert_eq!(verdict, Err(WordRefusal::InstallDisk), "{set:#b}");
        }
    }
    assert_eq!(admitted, 1);
}

#[test]
fn an_injection_is_read_only_in_a_fixture_build() {
    // Production (`contain-qemu-fixture` off): every kind is refused,
    // overflow included (mutant `inject_in_production`).
    for kind in [
        &b"overflow"[..],
        b"check-retire",
        b"target-fault",
        b"unit-error",
        b"x",
    ] {
        assert_eq!(inject(kind, false), None, "{kind:?}");
    }
    assert_eq!(inject(b"overflow", true), Some(Inject::Overflow));
    assert_eq!(inject(b"check-retire", true), Some(Inject::CheckRetire));
    assert_eq!(inject(b"target-fault", true), Some(Inject::TargetFault));
    assert_eq!(inject(b"port-retire", true), Some(Inject::PortRetire));
    assert_eq!(inject(b"unit-error", true), Some(Inject::UnitError));
    assert_eq!(inject(b"overflowx", true), Some(Inject::Other));
}

#[test]
fn an_install_names_an_ahci_controller_at_any_address() {
    let exact = parse_named(b"ahci@05:00.1").unwrap();
    assert!(discover_ahci([]).is_err());
    assert!(discover_ahci([AHCI, NIC]).is_err());
    assert_eq!(discover_ahci([AHCI]), Ok(AHCI));
    assert_eq!(automatic_ahci(b"ahci@auto"), Ok(None));
    assert!(automatic_ahci(b"ahci@auto,rtl8125@bad").is_err());

    assert_eq!(install(&exact, INSPECT, 1), Ok(()));
    assert_eq!(install(&exact, COMMIT, 1), Ok(()));
    for other in [
        b"ahci@05:00.0".as_slice(),
        b"ahci@05:00.2",
        b"ahci@04:00.1",
        b"ahci@00:07.0",
        b"ahci@01:00.0",
    ] {
        assert_eq!(install(&parse_named(other).unwrap(), COMMIT, 1), Ok(()));
    }
    for other in [b"rtl8125@01:00.0".as_slice(), b"none"] {
        assert_eq!(
            install(&parse_named(other).unwrap(), COMMIT, 1),
            Err(WordRefusal::InstallTarget),
            "{}",
            String::from_utf8_lossy(other)
        );
    }
}

#[test]
fn an_install_may_also_name_a_started_rtl8125() {
    let mut legacy = COMMIT.to_vec();
    legacy.extend_from_slice(&[b"net-82540".as_slice(), b"net"]);
    let disk = parse_named(b"ahci@05:00.1").unwrap();
    assert_eq!(install(&disk, &legacy, 1), Err(WordRefusal::InstallWord));
    let mut line = COMMIT.to_vec();
    line.extend_from_slice(&[b"net-rtl8125".as_slice(), b"net"]);
    let both = parse_named(b"ahci@05:00.1,rtl8125@01:00.0").unwrap();
    assert_eq!(install(&both, &line, 1), Ok(()));
    // Named, so it must be started like any RTL8125 target.
    assert_eq!(install(&both, COMMIT, 1), Err(WordRefusal::NeedsNetBackend));
    for other in [
        b"ahci@05:00.1,rtl8125@02:00.0".as_slice(),
        b"ahci@05:00.1,rtl8125@01:00.1",
    ] {
        assert_eq!(install(&parse_named(other).unwrap(), &line, 1), Ok(()));
    }
}

#[test]
fn diagnostic_address_placeholders_refuse_before_binding() {
    for word in [b"ahci@ADDRESS".as_slice(), b"rtl8125@ADDRESS"] {
        assert!(matches!(
            super::parse_named(word),
            Err(super::WordRefusal::Address)
        ));
    }
    for word in [b"ahci@02:03.1".as_slice(), b"rtl8125@07:01.2"] {
        assert!(!super::parse_named(word).unwrap().is_census());
    }
}
