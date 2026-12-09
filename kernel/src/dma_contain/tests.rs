extern crate std;
use super::*;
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
    assert_eq!(
        word,
        Word {
            ahci: None,
            rtl8125: None
        }
    );
    assert!(word.is_census());
}

#[test]
fn named_drivers_parse_in_either_order() {
    let want = Word {
        ahci: Some(AHCI),
        rtl8125: Some(NIC),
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
            ahci: None,
            rtl8125: Some(NIC)
        })
    );
}

#[test]
fn each_malformed_word_has_its_own_refusal() {
    assert_eq!(parse(b""), Err(WordRefusal::Empty));
    assert_eq!(parse(b"ahci@05:00.1,"), Err(WordRefusal::UnknownDriver));
    assert_eq!(parse(b"nvme@05:00.0"), Err(WordRefusal::UnknownDriver));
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

fn check(word: &Word, present: &[&[u8]]) -> Result<(), WordRefusal> {
    check_options(word, with(present), with(present))
}

/// A word in a position its consumer does not read has selected nothing.
#[test]
fn a_prerequisite_must_be_what_its_consumer_reads() {
    let ahci = parse(b"ahci@05:00.1").unwrap();
    assert_eq!(
        check_options(&ahci, with(&[b"ahci-disk="]), with(&[])),
        Err(WordRefusal::NeedsDisk)
    );
    let nic = parse(b"rtl8125@01:00.0").unwrap();
    assert_eq!(
        check_options(&nic, with(&[b"net-rtl8125", b"net"]), with(&[b"net"])),
        Err(WordRefusal::NeedsNetBackend)
    );
    assert_eq!(
        check_options(
            &nic,
            with(&[b"net-rtl8125", b"net"]),
            with(&[b"net-rtl8125"])
        ),
        Err(WordRefusal::NeedsNetProbe)
    );
}

#[test]
fn a_conflict_counts_wherever_it_appears() {
    let census = parse(b"none").unwrap();
    assert_eq!(
        check_options(&census, with(&[b"smp-cpus="]), with(&[])),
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
        b"nvme-write=",
        b"whole-ram-test",
        b"ahci-census",
        b"native-install",
        b"install-consent=",
        b"i219-init",
        b"survey",
        b"rtl8125-probe",
        b"usb-keyboard",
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

    assert_eq!(check(&parse(b"none").unwrap(), &[]), Ok(()));
}

#[test]
fn a_census_refuses_disk_and_network_options() {
    let census = parse(b"none").unwrap();
    for word in [b"ahci-disk=".as_slice(), b"ahci-write=", b"net-rtl8125"] {
        assert_eq!(check(&census, &[word]), Err(WordRefusal::Conflict));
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

// Igner install plan seam S1: `native-install` in a containment boot.

/// The install line as Igner's installer GRUB entry writes it: `has` and
/// `selected` agree, `native-install` is the mode.
fn install(word: &Word, present: &[&[u8]], writes: usize) -> Result<(), WordRefusal> {
    check_boot(word, with(present), with(present), writes)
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
fn an_install_is_admitted_only_on_igners_sata_controller() {
    let exact = parse(b"ahci@05:00.1").unwrap();
    assert_eq!(INSTALL_AHCI, AHCI);
    assert_eq!(install(&exact, INSPECT, 1), Ok(()));
    assert_eq!(install(&exact, COMMIT, 1), Ok(()));
    for other in [
        b"ahci@05:00.0".as_slice(),
        b"ahci@05:00.2",
        b"ahci@04:00.1",
        b"ahci@00:07.0",
        b"ahci@01:00.0",
        b"rtl8125@01:00.0",
        b"none",
    ] {
        assert_eq!(
            install(&parse(other).unwrap(), COMMIT, 1),
            Err(WordRefusal::InstallTarget),
            "{}",
            String::from_utf8_lossy(other)
        );
    }
}

#[test]
fn an_install_may_name_igners_rtl8125_and_no_other() {
    let mut line = COMMIT.to_vec();
    line.extend_from_slice(&[b"net-rtl8125".as_slice(), b"net"]);
    let both = parse(b"ahci@05:00.1,rtl8125@01:00.0").unwrap();
    assert_eq!(install(&both, &line, 1), Ok(()));
    // Named, so it must be started like any RTL8125 target.
    assert_eq!(install(&both, COMMIT, 1), Err(WordRefusal::NeedsNetBackend));
    for other in [
        b"ahci@05:00.1,rtl8125@02:00.0".as_slice(),
        b"ahci@05:00.1,rtl8125@01:00.1",
    ] {
        assert_eq!(
            install(&parse(other).unwrap(), &line, 1),
            Err(WordRefusal::InstallTarget)
        );
    }
}

#[test]
fn an_install_needs_exactly_one_selected_write_disk() {
    let exact = parse(b"ahci@05:00.1").unwrap();
    assert_eq!(install(&exact, COMMIT, 0), Err(WordRefusal::InstallDisk));
    assert_eq!(install(&exact, COMMIT, 2), Err(WordRefusal::InstallDisk));
    let read_only: &[&[u8]] = &[b"native-install", b"ahci-disk=", b"install-overwrite="];
    assert_eq!(install(&exact, read_only, 0), Err(WordRefusal::InstallDisk));
    // `ahci-write=` as the mode word selects nothing.
    assert_eq!(
        check_boot(&exact, with(COMMIT), with(&[b"native-install"]), 1),
        Err(WordRefusal::InstallDisk)
    );
}

#[test]
fn native_install_must_be_the_boot_mode() {
    let exact = parse(b"ahci@05:00.1").unwrap();
    // Present but in an option position: its consumer never reads it.
    assert_eq!(
        check_boot(
            &exact,
            with(COMMIT),
            with(&[b"ahci-write=", b"install-overwrite="]),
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
    let exact = parse(b"ahci@05:00.1").unwrap();
    let mut admitted = 0;
    for word in COMPATIBLE_WORDS {
        let mut line = COMMIT.to_vec();
        line.push(word);
        if INSTALL_COMPANIONS.contains(word) {
            admitted += 1;
            continue;
        }
        assert_eq!(
            install(&exact, &line, 1),
            Err(WordRefusal::InstallWord),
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
    let exact = parse(b"ahci@05:00.1").unwrap();
    assert!(REFUSED_WORDS.contains(&b"install-consent=".as_slice()));
    for word in REFUSED_WORDS {
        let mut line = COMMIT.to_vec();
        line.push(word);
        assert_eq!(
            install(&exact, &line, 1),
            Err(WordRefusal::Conflict),
            "{}",
            String::from_utf8_lossy(word)
        );
    }
}

#[test]
fn install_words_fail_closed_outside_check_boot() {
    let exact = parse(b"ahci@05:00.1").unwrap();
    for word in INSTALL_WORDS {
        assert_eq!(
            check(&exact, &[b"ahci-write=", word]),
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
            check_boot(&exact, with(line), with(line), 1),
            check(&exact, line)
        );
    }
}

#[test]
fn install_refusals_have_their_own_words() {
    assert_eq!(WordRefusal::InstallTarget.word(), "install-target");
    assert_eq!(WordRefusal::InstallDisk.word(), "install-disk");
    assert_eq!(WordRefusal::InstallWord.word(), "install-word");
}
