extern crate std;
use super::*;
use crate::dma_contain;
use crate::dma_policy::Witness;
use crate::xhci_irq;
use std::fs;
use std::path::Path as FsPath;
use std::string::String;
use std::vec::Vec;

fn source(name: &str) -> String {
    fs::read_to_string(FsPath::new(env!("CARGO_MANIFEST_DIR")).join(name)).unwrap()
}

// ---- The table against the rest of the kernel -------------------------

#[test]
fn every_dma_declaration_has_exactly_one_row_and_every_dma_row_a_declaration() {
    for declaration in dma_policy::DECLARATIONS {
        let rows = TABLE
            .iter()
            .filter(|row| {
                row.declaration
                    .is_some_and(|d| d.owner == declaration.owner)
            })
            .count();
        assert_eq!(rows, 1, "declaration {}", declaration.owner);
    }
    for row in TABLE {
        match row.declaration {
            Some(declaration) => {
                assert!(row.dma, "{} declares DMA and says dma=false", row.driver);
                assert!(
                    dma_policy::DECLARATIONS.contains(&declaration),
                    "{} names a declaration outside DECLARATIONS",
                    row.driver
                );
            }
            None => assert!(!row.dma, "{} does DMA with no declaration", row.driver),
        }
    }
    let dma_rows = TABLE.iter().filter(|row| row.dma).count();
    assert_eq!(dma_rows, dma_policy::DECLARATIONS.len());
}

#[test]
fn driver_names_are_distinct() {
    for (index, row) in TABLE.iter().enumerate() {
        assert!(
            TABLE[..index]
                .iter()
                .all(|other| other.driver != row.driver),
            "{}",
            row.driver
        );
    }
}

#[test]
fn contained_paths_are_the_ones_dma_contain_accepts() {
    for row in TABLE {
        let mut word: Vec<u8> = row.contain.unwrap_or(row.driver).as_bytes().to_vec();
        word.extend_from_slice(b"@01:00.0");
        match row.contain {
            Some(_) => assert!(dma_contain::parse(&word).is_ok(), "{}", row.driver),
            // xhci-contain's `xhci@` is an explicit word only: bind-migrate's
            // step 6 (the xHCI row's contained path) is documented, not built.
            None if row.driver == "xhci" => assert!(dma_contain::parse(&word).is_ok()),
            None => assert_eq!(
                dma_contain::parse(&word),
                Err(dma_contain::WordRefusal::UnknownDriver),
                "{} has a dma-contain path the table does not state",
                row.driver
            ),
        }
    }
    assert_eq!(
        TABLE
            .iter()
            .find(|row| row.driver == "rtl8125")
            .unwrap()
            .contain,
        Some(dma_policy::RTL8125_CONTAINED.owner)
    );
}

#[test]
fn vm_envelope_rows_are_the_declarations_that_need_the_witness() {
    for row in TABLE.iter().filter(|row| row.dma) {
        let witness = row.declaration.unwrap().witness == Witness::VmEnvelopeObserved;
        assert_eq!(
            matches!(row.bare, Bare::VmEnvelope),
            witness,
            "{}",
            row.driver
        );
    }
}

#[test]
fn boot_words_and_features_exist_in_the_kernel() {
    let main = source("src/main.rs");
    for row in TABLE {
        // The 8042 keyboard driver and its word come with lane/ps2-keyboard;
        // this branch carries only the row (lane/bind-plan-fix-20261203).
        if row.driver == PS2_DRIVER {
            continue;
        }
        if let Some(word) = row.word {
            if matches!(row.driver, "i219" | "rtl8125") {
                // These explicit family words are consumed by the shared
                // discovery routine. Check dispatch as well as the words.
                let dispatch: String = main.split_whitespace().collect();
                assert!(dispatch.contains(concat!(
                    "nic_device::discover(multiboot_info,total_sizeasusize,|name|{",
                    "boot_word_selected(multiboot_info,total_sizeasusize,name)"
                )));
                assert!(main.contains("nic_device::select(backend);"));
                assert!(
                    source("src/nic_device.rs")
                        .contains("bind_plan::network_backend(functions, selected)")
                );
                assert!(
                    source("src/bind_plan.rs").contains(&std::format!("selected(b\"{word}\")"))
                );
            } else {
                assert!(
                    main.contains(&std::format!("b\"{word}\"")),
                    "{}: main.rs does not read `{word}`",
                    row.driver
                );
            }
        }
        if let Some(feature) = row.feature {
            assert!(
                source("Cargo.toml").contains(&std::format!("\n{feature} = ")),
                "{feature}"
            );
        }
    }
    // The rows with no word are reached by a boot with none: the default
    // block probe tries NVMe, then legacy ATA, each only where the planner
    // binds it (`bind_admit::tests`).
    let block = source("src/block.rs");
    assert!(block.contains("match nvme::probe(selection, refusals) {"));
    assert!(block.contains("let sectors = ata::probe()?;"));
}

/// The drivers below live in the kernel binary, where this library cannot
/// name their constants. Their match rules are restated in [`TABLE`]; this
/// fails when the driver's own text stops saying the same thing.
#[test]
fn restated_match_rules_still_agree_with_the_drivers() {
    let nvme = source("src/nvme.rs");
    for line in [
        "const CLASS_MASS_STORAGE: u8 = 0x01;",
        "const SUBCLASS_NVM: u8 = 0x08;",
        "const INTERFACE_NVME: u8 = 0x02;",
        "pci::find(CLASS_MASS_STORAGE, SUBCLASS_NVM, INTERFACE_NVME)",
    ] {
        assert!(nvme.contains(line), "nvme.rs: {line}");
    }
    let ahci = source("src/ahci.rs");
    for line in [
        "const SUBCLASS_SATA: u8 = 0x06;",
        "const INTERFACE_AHCI: u8 = 0x01;",
    ] {
        assert!(ahci.contains(line), "ahci.rs: {line}");
    }
    assert!(source("src/pci_selection.rs").contains("code >> 8 == 0x0c0330"));
    let e1000 = source("src/e1000.rs");
    assert!(e1000.contains("const VENDOR_INTEL: u16 = 0x8086;"));
    assert!(e1000.contains("const DEVICE_82540EM: u16 = 0x100e;"));
    assert_eq!(survey_facts::E1000_IDS, (0x8086, 0x100e));
    let virtio = source("src/virtio_blk_pci.rs");
    assert!(virtio.contains("const VENDOR: u16 = 0x1af4;"));
    assert!(virtio.contains("const DEVICE_IDS: [u16; 2] = [0x1042, 0x1001];"));
    assert!(source("src/virtio_sound.rs").contains("pci::find_id(0x1af4, 0x1059)"));
    assert!(source("src/ata.rs").contains("pci::find_id(0x8086, 0x7010)"));
}

/// The xHCI row's interrupt rule is the driver's transport order
/// (`xhci_irq::transport`): refused exactly when neither MSI-X nor MSI is
/// present. (lane/bind-plan-fix-20261203 also checks it against
/// `xhci_irq::select`, which this branch's base does not have.)
#[test]
fn the_xhci_interrupt_rule_is_the_drivers_transport_order() {
    let row = TABLE.iter().find(|row| row.driver == "xhci").unwrap();
    assert_eq!(row.interrupt, Interrupt::MsixOrMsi);
    for msix in [true, false] {
        for msi in [true, false] {
            let driver = xhci_irq::transport(msix.then_some(Ok(())), msi.then_some(()));
            let plan = planned(
                &[caps(
                    function(0, 0x14, 0, 0x8086, 0x9d2f, 0x0c0330),
                    msi,
                    msix,
                )],
                BARE,
            );
            let entry = plan.at(0, 0x14, 0);
            let refused = entry.decision == Decision::Refused(Reason::NeedsMsi);
            assert_eq!(refused, driver.is_err(), "msi={msi} msix={msix}");
            assert_eq!(refused, !msi && !msix);
            if refused {
                assert_eq!(plan.summary.usb_input, Path::No("needs-msi"));
            } else {
                assert_eq!(entry.decision, Decision::ExperimentalUncontained);
            }
        }
    }
}

/// Codex review of bind-plan (MSI): an MSI-only xHCI whose MSI capability
/// holds a reserved Multiple Message Capable encoding is refused in the
/// plan as the driver's MSI validation refuses it.
#[test]
fn a_reserved_msi_encoding_is_refused_as_the_driver_refuses_it() {
    for encoding in 0..8u8 {
        let mut f = caps(function(0, 0x14, 0, 0x8086, 0x9d2f, 0x0c0330), true, false);
        f.caps = Caps::Read {
            msi: true,
            msix: false,
            msi_capable: encoding,
        };
        let plan = planned(&[f], BARE);
        let driver = xhci_irq::msi_capable(u32::from(encoding) << xhci_irq::MSI_CAPABLE_SHIFT);
        let refused = plan.at(0, 0x14, 0).decision == Decision::Refused(Reason::MsiUnusable);
        assert_eq!(refused, driver.is_err(), "encoding {encoding}");
        assert_eq!(refused, encoding > 5);
    }
    // With MSI-X present the MSI encoding is not consulted.
    let mut f = function(0, 0x14, 0, 0x8086, 0x9d2f, 0x0c0330);
    f.caps = Caps::Read {
        msi: true,
        msix: true,
        msi_capable: 7,
    };
    assert_eq!(
        planned(&[f], BARE).at(0, 0x14, 0).decision,
        Decision::ExperimentalUncontained
    );
}

/// Owner ruling 2026-12-04 (P2), with Codex review of bind-plan, item 3. A
/// storage controller with a containment path that cannot be contained
/// here (no backend) binds uncontained only by the explicit experimental
/// route: the profile word and that exact function selected. The route
/// rests on the driver's admission of the function, the same for a
/// physical controller and for QEMU's emulated identity with the
/// hypervisor bit clear; the identity never stands in for the selection.
#[test]
fn a_contained_path_driver_arms_uncontained_only_by_exact_selection() {
    let mut emulated = function(0, 0x1f, 2, 0x8086, 0x2922, 0x010601);
    emulated.subsystem = 0x1100_1af4;
    let physical = function(0, 0x1f, 2, 0x8086, 0x8c02, 0x010601);
    let nvme = function(0, 0x1f, 2, 0x144d, 0xa808, 0x010802);
    for (driver, found) in [("ahci", emulated), ("ahci", physical), ("nvme", nvme)] {
        let exact = [Selected {
            driver,
            at: found.at,
        }];
        let elsewhere = [Selected {
            driver,
            at: Function {
                bus: 5,
                device: 0,
                function: 1,
            },
        }];
        let decision = |experimental, selected: &[Selected<'_>]| {
            let request = Request {
                experimental,
                dev_vm: false,
                selected,
                disk: crate::disk_select::Disk::Default,
            };
            let plan = planned_request(TABLE, &[found], BARE, 8, request);
            let entry = plan.at(0, 0x1f, 2);
            assert_eq!(entry.driver(), driver);
            (entry.decision, entry.today)
        };
        assert_eq!(
            decision(true, &exact),
            (
                Decision::ExperimentalSelected,
                if driver == "ahci" {
                    Today::Word("ahci-disk=")
                } else {
                    Today::Default
                }
            ),
            "{driver} {found:?}"
        );
        // The profile alone, another function selected, or the selection
        // without the profile: offered, not bound.
        for (experimental, selected) in
            [(true, &[][..]), (true, &elsewhere[..]), (false, &exact[..])]
        {
            assert_eq!(
                decision(experimental, selected),
                (Decision::ExperimentalUncontained, Today::Refuses),
                "{driver} experimental={experimental} {selected:?}"
            );
        }
    }
    // An operable backend that refused the function: never bare, selected
    // or not.
    let amd = Platform {
        ivrs: Ivrs::Valid,
        ..BARE
    };
    let mut refused = physical;
    refused.contain = ContainCheck::Refused("identity");
    let selected = [Selected {
        driver: "ahci",
        at: refused.at,
    }];
    let request = Request {
        experimental: true,
        dev_vm: false,
        selected: &selected,
        disk: crate::disk_select::Disk::Default,
    };
    let plan = planned_request(TABLE, &[refused], amd, 8, request);
    assert_eq!(
        plan.at(0, 0x1f, 2).decision,
        Decision::Refused(Reason::NotContainable)
    );
}

/// Codex review of bind-plan, item 2: a valid IVRS and a row with a
/// contained path are not containment. An AHCI controller the operator
/// refuses (here outside its admitted identity), or that it was not asked
/// about, is refused by name: never `Contained`, `Auto` or an install
/// candidate, and never the uncontained route.
#[test]
fn a_parsed_ivrs_alone_contains_nothing() {
    let amd = Platform {
        ivrs: Ivrs::Valid,
        ..BARE
    };
    for check in [ContainCheck::Refused("identity"), ContainCheck::Unchecked] {
        let mut ahci = fw(caps(
            function(2, 0, 0, 0x1b21, 0x1166, 0x010601),
            true,
            false,
        ));
        ahci.contain = check;
        let plan = planned(&[ahci], amd);
        let entry = plan.at(2, 0, 0);
        assert_eq!(entry.driver(), "ahci");
        assert_eq!(entry.containment, Containment::Uncontained, "{check:?}");
        assert_eq!(entry.decision, Decision::Refused(Reason::NotContainable));
        assert_eq!(plan.summary.install_candidate, None);
        assert!(plan.screen(None).contains("not-containable"), "{check:?}");
    }
    // The same controller the operator accepts: containable.
    let ahci = checked(fw(caps(
        function(2, 0, 0, 0x1b21, 0x1166, 0x010601),
        true,
        false,
    )));
    let plan = planned(&[ahci], amd);
    assert_eq!(
        plan.at(2, 0, 0).containment,
        Containment::Containable("amd-vi")
    );
}

#[test]
fn identity_rows_use_the_drivers_own_rules() {
    let row = |driver: &str| TABLE.iter().find(|row| row.driver == driver).unwrap();
    let matched = |driver: &str, vendor, device, class| {
        row_matches(row(driver), &function(0, 0, 0, vendor, device, class))
    };
    // Every ID the Intel PCH Ethernet driver admits (lane intel-eth-nvm),
    // and no other: 15b7 (the ID it was written for), 15d7 (the laptop
    // fixture's I219-LM (4)) and 153a (the Haswell fixture's I217-LM)
    // among them.
    for device in &i219_pci::DEVICES {
        assert!(matched("i219", i219_pci::VENDOR, device.id, 0x020000));
    }
    for id in [0x15b7, 0x15d7, 0x153a] {
        assert!(matched("i219", 0x8086, id, 0x020000));
    }
    assert!(!matched("i219", 0x8086, 0x100e, 0x020000));
    assert!(!matched("i219", 0x8086, 0x24fd, 0x028000));
    assert!(!matched("i219", 0x10ec, 0x15b7, 0x020000));
    assert!(matched("e1000", 0x8086, 0x100e, 0x020000));
    assert!(matched("rtl8125", 0x10ec, 0x8125, 0x020000));
    assert!(matched("ata-bmide", 0x8086, 0x7010, 0x010180));
    assert!(!matched("ata-bmide", 0x8086, 0x7010, 0x010185));
    assert!(matched("virtio-blk", 0x1af4, 0x1042, 0x010000));
    assert!(matched("virtio-blk", 0x1af4, 0x1001, 0x010000));
    assert!(matched("virtio-sound", 0x1af4, 0x1059, 0x040100));
    assert!(matched("nvme", 0x144d, 0xa808, 0x010802));
    assert!(!matched("nvme", 0x144d, 0xa808, 0x010801));
    assert!(matched("xhci", 0x8086, 0x9d2f, 0x0c0330));
    assert!(!matched("xhci", 0x8086, 0x8c2d, 0x0c0320));
    // Non-PCI rows match no PCI function.
    for driver in ["fbcon", "serial", "usb-keyboard"] {
        assert!(!matched(driver, 0x8086, 0x100e, 0x020000));
    }
}

#[test]
fn nothing_claims_physical_evidence_and_family_members_say_so() {
    // No retained record supports the physical tier for any driver today.
    // An observation is not that tier.
    for (vendor, device, class) in [
        (0x8086u16, 0x100eu16, 0x020000u32),
        (0x8086, 0x15b7, 0x020000),
        (0x10ec, 0x8125, 0x020000),
        (0x1b36, 0x0010, 0x010802),
        (0x144d, 0xa808, 0x010802),
        (0x1b36, 0x000d, 0x0c0330),
        (0x8086, 0x9d2f, 0x0c0330),
        (0x8086, 0x2922, 0x010601),
        (0x1022, 0x7901, 0x010601),
        (0x1af4, 0x1042, 0x010000),
    ] {
        let f = function(0, 1, 0, vendor, device, class);
        let row = supporting_row(TABLE, &f).unwrap();
        assert_ne!((row.tier)(&f, &IGNER), Tier::Physical, "{}", row.driver);
    }
    for row in TABLE {
        assert_ne!(
            (row.tier)(&PciFunction::EMPTY, &IGNER),
            Tier::Physical,
            "{}",
            row.driver
        );
    }
    let tier = |vendor, device, class, subsystem| {
        let mut f = function(0, 1, 0, vendor, device, class);
        f.subsystem = subsystem;
        (supporting_row(TABLE, &f).unwrap().tier)(&f, &BARE)
    };
    assert_eq!(tier(0x1b36, 0x0010, 0x010802, 0), Tier::Emulated);
    assert_eq!(tier(0x144d, 0xa808, 0x010802, 0), Tier::Family);
    assert_eq!(tier(0x1b36, 0x000d, 0x0c0330, 0), Tier::Emulated);
    assert_eq!(tier(0x8086, 0x9d2f, 0x0c0330, 0), Tier::Family);
    assert_eq!(tier(0x8086, 0x2922, 0x010601, 0x1100_1af4), Tier::Emulated);
    // The emulated controller's ID on a real ICH9 has a different subsystem.
    assert_eq!(tier(0x8086, 0x2922, 0x010601, 0x1234_8086), Tier::Family);
    assert_eq!(tier(0x8086, 0x8c02, 0x010601, 0), Tier::Family);
    // The I219 driver's own status: the written-for ID has host tests, the
    // rest of the family has none.
    assert_eq!(
        i219_pci::status(0x8086, 0x15b7),
        Some(i219_pci::Status::UnqualifiedTarget)
    );
    assert_eq!(tier(0x8086, 0x15b7, 0x020000, 0), Tier::Emulated);
    for id in [0x15d7, 0x153a, 0x57b8] {
        assert_eq!(
            i219_pci::status(0x8086, id),
            Some(i219_pci::Status::UnqualifiedFamily)
        );
        assert_eq!(tier(0x8086, id, 0x020000, 0), Tier::Family);
    }
}

fn function(bus: u8, device: u8, func: u8, vendor: u16, id: u16, class: u32) -> PciFunction {
    PciFunction {
        at: Function {
            bus,
            device,
            function: func,
        },
        vendor,
        device: id,
        class,
        header: 0,
        subsystem: 0,
        bus_master_as_found: false,
        caps: Caps::Read {
            msi: false,
            msix: false,
            msi_capable: 0,
        },
        contain: ContainCheck::Unchecked,
    }
}

// ---- Fixtures ------------------------------------------------------------

fn caps(mut f: PciFunction, msi: bool, msix: bool) -> PciFunction {
    f.caps = Caps::Read {
        msi,
        msix,
        msi_capable: 0,
    };
    f
}

/// The containment operator's read-only checks passed for `f` (what the
/// kernel's collector records on Igner for its RTL8125 and AHCI).
fn checked(mut f: PciFunction) -> PciFunction {
    f.contain = ContainCheck::Containable;
    f
}

fn fw(mut f: PciFunction) -> PciFunction {
    f.bus_master_as_found = true;
    f
}

fn bridge(mut f: PciFunction) -> PciFunction {
    if f.class >> 8 == 0x0604 {
        f.header = 0x01;
    }
    f.caps = Caps::Unread;
    f
}

const BARE: Platform = Platform {
    firmware: Firmware::Efi,
    hypervisor: false,
    framebuffer: true,
    serial: false,
    acpi: Acpi::Read,
    ivrs: Ivrs::Absent,
    dmar: false,
    dmar_valid: false,
    hpet: true,
    i8042: Some(true),
    legacy_fadt: false,
    cpus: Some(4),
    ioapics: Some(1),
    machine: None,
};

struct Planned {
    summary: Summary,
    entries: Vec<Entry>,
}

impl Planned {
    fn at(&self, bus: u8, device: u8, func: u8) -> &Entry {
        self.entries
            .iter()
            .find(|entry| {
                entry.function.at
                    == Function {
                        bus,
                        device,
                        function: func,
                    }
            })
            .unwrap()
    }
}

fn planned_with(
    table: &'static [Row],
    functions: &[PciFunction],
    platform: Platform,
    capacity: usize,
) -> Planned {
    // A fixture under a hypervisor is booted as the repository's QEMU
    // boots are, with `dev-vm`; without the word see
    // `the_development_profile_needs_the_word_a_hypervisor_and_an_emulated_identity`.
    let request = if platform.hypervisor {
        Request::DEV_VM
    } else {
        Request::NONE
    };
    planned_request(table, functions, platform, capacity, request)
}

fn planned_request(
    table: &'static [Row],
    functions: &[PciFunction],
    platform: Platform,
    capacity: usize,
    request: Request<'_>,
) -> Planned {
    let mut out = std::vec![Entry::EMPTY; capacity];
    let summary = plan(
        &Snapshot {
            functions,
            seen: functions.len(),
            platform,
            request,
        },
        table,
        &mut out,
    );
    out.truncate(summary.planned);
    Planned {
        summary,
        entries: out,
    }
}

fn planned(functions: &[PciFunction], platform: Platform) -> Planned {
    planned_with(TABLE, functions, platform, 128)
}

/// (i) QEMU q35 as the repository's profiles build it: e1000, NVMe,
/// virtio-blk, the ICH9 AHCI controller, a serial port, SeaBIOS.
fn qemu_q35() -> Planned {
    let mut ahci = function(0, 0x1f, 2, 0x8086, 0x2922, 0x010601);
    ahci.subsystem = 0x1100_1af4;
    planned(
        &[
            bridge(function(0, 0, 0, 0x8086, 0x29c0, 0x060000)),
            function(0, 1, 0, 0x1234, 0x1111, 0x030000),
            function(0, 2, 0, 0x8086, 0x100e, 0x020000),
            caps(function(0, 3, 0, 0x1b36, 0x0010, 0x010802), false, true),
            caps(function(0, 4, 0, 0x1af4, 0x1042, 0x010000), false, true),
            bridge(function(0, 0x1f, 0, 0x8086, 0x2918, 0x060100)),
            caps(ahci, true, false),
            function(0, 0x1f, 3, 0x8086, 0x2930, 0x0c0500),
        ],
        Platform {
            firmware: Firmware::Bios,
            hypervisor: true,
            serial: true,
            cpus: Some(1),
            ..BARE
        },
    )
}

/// (ii) An AMD mini-PC shaped like the AMD reference: a valid IVRS, an
/// RTL8125 at 01:00.0, FCH AHCI, an AMD xHCI with MSI-X, no serial port.
fn amd_mini_pc() -> Planned {
    planned(
        &[
            bridge(function(0, 0, 0, 0x1022, 0x14d8, 0x060000)),
            function(0, 0, 2, 0x1022, 0x14d9, 0x080600),
            fw(bridge(function(0, 2, 1, 0x1022, 0x14ee, 0x060400))),
            fw(bridge(function(0, 8, 1, 0x1022, 0x14dd, 0x060400))),
            bridge(function(0, 0x14, 3, 0x1022, 0x790e, 0x060100)),
            checked(caps(
                function(1, 0, 0, 0x10ec, 0x8125, 0x020000),
                true,
                true,
            )),
            fw(checked(caps(
                function(5, 0, 1, 0x1022, 0x7901, 0x010601),
                true,
                false,
            ))),
            fw(function(4, 0, 0, 0x1002, 0x15bf, 0x030000)),
            fw(caps(
                function(4, 0, 3, 0x1022, 0x15b9, 0x0c0330),
                true,
                true,
            )),
            function(4, 0, 6, 0x1022, 0x15e3, 0x040300),
        ],
        Platform {
            ivrs: Ivrs::Valid,
            machine: Some(Machine::Igner),
            i8042: Some(false),
            cpus: Some(16),
            ioapics: Some(2),
            ..BARE
        },
    )
}

/// (iii) An Intel laptop: DMAR and no backend, an I219-LM (4), an xHCI with
/// MSI and no MSI-X, NVMe, Wi-Fi, HD audio, a vendor-class card reader, an
/// 8042, no serial port. Firmware left the xHCI, the NVMe controller, the
/// Wi-Fi card and one root port bus-mastering.
fn intel_laptop() -> Planned {
    planned(
        &[
            bridge(function(0, 0, 0, 0x8086, 0x5904, 0x060000)),
            function(0, 2, 0, 0x8086, 0x5916, 0x030000),
            fw(caps(
                function(0, 0x14, 0, 0x8086, 0x9d2f, 0x0c0330),
                true,
                false,
            )),
            fw(bridge(function(0, 0x1c, 0, 0x8086, 0x9d10, 0x060400))),
            bridge(function(0, 0x1c, 4, 0x8086, 0x9d14, 0x060400)),
            bridge(function(0, 0x1f, 0, 0x8086, 0x9d4e, 0x060100)),
            function(0, 0x1f, 3, 0x8086, 0x9d71, 0x040300),
            function(0, 0x1f, 4, 0x8086, 0x9d23, 0x0c0500),
            caps(function(0, 0x1f, 6, 0x8086, 0x15d7, 0x020000), true, false),
            function(2, 0, 0, 0x10ec, 0x522a, 0xff0000),
            fw(caps(
                function(3, 0, 0, 0x8086, 0x24fd, 0x028000),
                true,
                false,
            )),
            fw(caps(
                function(4, 0, 0, 0x144d, 0xa808, 0x010802),
                true,
                true,
            )),
        ],
        Platform {
            dmar: true,
            dmar_valid: true,
            ..BARE
        },
    )
}

/// (iv) An Intel Haswell desktop: DMAR, an I217-LM, AHCI, an MSI-only
/// xHCI, two EHCI controllers, a serial header.
fn haswell_desktop() -> Planned {
    planned(
        &[
            bridge(function(0, 0, 0, 0x8086, 0x0c00, 0x060000)),
            fw(function(0, 2, 0, 0x8086, 0x0412, 0x030000)),
            fw(caps(
                function(0, 0x14, 0, 0x8086, 0x8c31, 0x0c0330),
                true,
                false,
            )),
            caps(function(0, 0x19, 0, 0x8086, 0x153a, 0x020000), true, false),
            fw(function(0, 0x1a, 0, 0x8086, 0x8c2d, 0x0c0320)),
            fw(function(0, 0x1d, 0, 0x8086, 0x8c26, 0x0c0320)),
            bridge(function(0, 0x1f, 0, 0x8086, 0x8c4e, 0x060100)),
            fw(caps(
                function(0, 0x1f, 2, 0x8086, 0x8c02, 0x010601),
                true,
                false,
            )),
            function(0, 0x1f, 3, 0x8086, 0x8c22, 0x0c0500),
        ],
        Platform {
            dmar: true,
            serial: true,
            ..BARE
        },
    )
}

// ---- Decisions -----------------------------------------------------------

/// Owner 2026-12-03: the QEMU development profile is distinct. Its devices
/// are host-mediated and never contained, and installing onto a virtual
/// disk is a candidate there, still behind the operator's authorization.
#[test]
fn qemu_q35_is_the_development_profile_host_mediated_never_contained() {
    let plan = qemu_q35();
    let e1000 = plan.at(0, 2, 0);
    assert_eq!(e1000.driver(), "e1000");
    assert_eq!(e1000.containment, Containment::HostMediated);
    assert_eq!(e1000.decision, Decision::Development);
    assert!(matches!(
        e1000.binding,
        Binding::Bind {
            under: Under::HostMediated,
            ..
        }
    ));
    assert_eq!(e1000.today, Today::Word("net"));
    assert!(!e1000.differs);
    // The emulated NVMe and AHCI models belong to the profile by identity,
    // although their declarations are not VM assumptions.
    let nvme = plan.at(0, 3, 0);
    assert_eq!(nvme.tier, Some(Tier::Emulated));
    assert_eq!(nvme.containment, Containment::HostMediated);
    assert_eq!(nvme.decision, Decision::Development);
    assert_eq!(nvme.today, Today::Default);
    assert!(!nvme.differs);
    assert_eq!(plan.at(0, 4, 0).decision, Decision::Development);
    assert_eq!(plan.at(0, 4, 0).today, Today::Word("virtio-blk="));
    let ahci = plan.at(0, 0x1f, 2);
    assert_eq!(ahci.driver(), "ahci");
    assert_eq!(ahci.decision, Decision::Development);
    assert_eq!(ahci.today, Today::Word("ahci-disk="));
    assert_eq!(plan.at(0, 1, 0).decision, Decision::NoDriver);
    assert_eq!(plan.at(0, 0, 0).decision, Decision::NotADevice);
    assert_eq!(plan.summary.backend, Backend::NoTable);
    // Never counted as contained.
    assert_eq!(plan.summary.contained, 0);
    assert_eq!(plan.summary.host_mediated, 4);
    for entry in &plan.entries {
        assert!(!matches!(entry.containment, Containment::Containable(_)));
    }
    assert_eq!(plan.summary.ram_session, Ok(("framebuffer", "serial")));
    assert_eq!(
        plan.summary.install_candidate,
        Some((
            Function {
                bus: 0,
                device: 3,
                function: 0
            },
            Under::HostMediated
        ))
    );
    assert_eq!(plan.summary.usb_input, Path::No("no-xhci"));
    let text = plan.screen(None);
    assert!(
        text.contains("drv=nvme tier=emu dma=y cont=assumed bm=-\n"),
        "{text}"
    );
    assert!(text.contains("PLAN   policy=dev-vm(isolation-assumed) today=default\n"));
    assert!(text.contains("PLAN ISOLATION host-assumed=4 (dev-vm: an assumption, not ABSD's)\n"));
    assert!(text.ends_with(
        "PLAN INSTALL candidate storage=00:03.0 profile=dev-vm isolation=assumed\n\
         PLAN INSTALL still requires operator authorization of the exact target disk\n"
    ));
    assert!(!text.contains("cont=amd-vi") && !text.contains("contained is necessary"));
}

/// The profile is the hypervisor's: the same devices with no hypervisor
/// observed are not host-mediated, and a passed-through device that is not
/// an emulated identity is not in the profile.
#[test]
fn the_development_profile_needs_the_word_a_hypervisor_and_an_emulated_identity() {
    let functions = [
        caps(function(0, 3, 0, 0x1b36, 0x0010, 0x010802), false, true),
        caps(function(0, 4, 0, 0x144d, 0xa808, 0x010802), true, true),
    ];
    let bare = planned(&functions, BARE);
    assert_eq!(bare.at(0, 3, 0).decision, Decision::ExperimentalUncontained);
    assert_eq!(bare.summary.install_candidate, None);
    let vm = planned(
        &functions,
        Platform {
            hypervisor: true,
            ..BARE
        },
    );
    assert_eq!(vm.at(0, 3, 0).decision, Decision::Development);
    assert_eq!(vm.at(0, 4, 0).containment, Containment::Uncontained);
    assert_eq!(vm.at(0, 4, 0).decision, Decision::ExperimentalUncontained);
    // The hypervisor bit without the word: nothing is in the profile and
    // no install line is offered. The bit is printed, as a fact.
    let bit_only = planned_request(
        TABLE,
        &functions,
        Platform {
            hypervisor: true,
            ..BARE
        },
        8,
        Request::NONE,
    );
    assert_eq!(
        bit_only.at(0, 3, 0).decision,
        Decision::ExperimentalUncontained
    );
    assert_eq!(bit_only.summary.host_mediated, 0);
    assert_eq!(bit_only.summary.install_candidate, None);
    assert!(bit_only.screen(None).contains("hypervisor=yes"));
    // The word without the bit: the same.
    let word_only = planned_request(TABLE, &functions, BARE, 8, Request::DEV_VM);
    assert_eq!(
        word_only.at(0, 3, 0).decision,
        Decision::ExperimentalUncontained
    );
    assert_eq!(word_only.summary.host_mediated, 0);
}

#[test]
fn amd_mini_pc_contains_only_the_drivers_with_a_domain_path() {
    let plan = amd_mini_pc();
    assert_eq!(
        plan.summary.backend,
        Backend::Operable {
            table: "ivrs",
            name: "amd-vi"
        }
    );
    let nic = plan.at(1, 0, 0);
    assert_eq!(nic.driver(), "rtl8125");
    assert_eq!(nic.containment, Containment::Containable("amd-vi"));
    assert_eq!(nic.decision, Decision::Auto);
    assert_eq!(nic.today, Today::AutoContained("net-rtl8125"));
    // Migrated: the kernel asks the planner, so it cannot differ from it.
    assert!(!nic.differs);
    assert_eq!(nic.tier, Some(Tier::Observed(&IGNER_RTL8125)));
    let ahci = plan.at(5, 0, 1);
    assert_eq!(ahci.tier, Some(Tier::Observed(&IGNER_AHCI)));
    assert_eq!(ahci.containment, Containment::Containable("amd-vi"));
    assert_eq!(ahci.decision, Decision::Auto);
    assert_eq!(ahci.today, Today::AutoContained("ahci-disk="));
    // xHCI has MSI-X here and no domain path in the kernel: an operable
    // backend does not contain a driver that cannot use it.
    let xhci = plan.at(4, 0, 3);
    assert_eq!(xhci.containment, Containment::Uncontained);
    assert_eq!(xhci.decision, Decision::ExperimentalUncontained);
    // Migrated: `usb-keyboard` alone no longer binds it.
    assert_eq!(xhci.today, Today::Refuses);
    assert!(!xhci.differs);
    // Review S2: containable is not contained; a plan has no live domain.
    assert_eq!(plan.summary.contained, 0);
    assert_eq!(plan.summary.containable, 2);
    assert_eq!(plan.summary.usb_input, Path::Experimental);
    assert_eq!(plan.summary.ram_session, Err("input-experimental-only"));
    // No install line: the AHCI function is containable, not contained.
    assert_eq!(plan.summary.install_candidate, None);
    assert_eq!(
        plan.summary.containable_storage,
        Some(Function {
            bus: 5,
            device: 0,
            function: 1
        })
    );
    // Five left bus-mastering, and no live domain holds any of them: the
    // containable AHCI function is counted with the others.
    assert_eq!(plan.summary.bus_master_as_found, 5);
    assert_eq!(plan.summary.bus_master_bridges, 2);
    assert_eq!(plan.summary.bus_master_uncontained, 5);
}

#[test]
fn intel_laptop_lists_refused_hda_and_has_no_install() {
    let plan = intel_laptop();
    assert_eq!(
        plan.summary.backend,
        Backend::Operable {
            table: "dmar",
            name: "vt-d"
        }
    );
    let audio = plan.at(0, 0x1f, 3);
    assert_eq!(audio.driver(), "hda");
    assert_eq!(audio.decision, Decision::Refused(Reason::NotContainable));
    assert_eq!(audio.today, Today::Refuses);
    // MSI and no MSI-X: the driver's transport order falls back to MSI
    // (`xhci_irq::transport`), so the controller is admitted, and with no
    // usable backend it is uncontained and binds only if selected.
    let xhci = plan.at(0, 0x14, 0);
    assert_eq!(xhci.driver(), "xhci");
    assert_eq!(xhci.containment, Containment::Uncontained);
    assert_eq!(xhci.decision, Decision::ExperimentalUncontained);
    assert_eq!(xhci.today, Today::Refuses);
    assert!(!xhci.differs);
    let nvme = plan.at(4, 0, 0);
    assert_eq!(nvme.tier, Some(Tier::Family));
    assert_eq!(nvme.decision, Decision::ExperimentalUncontained);
    // The NVMe row is migrated: a boot with no word no longer binds it,
    // so today's kernel and the policy agree.
    assert_eq!(nvme.today, Today::Refuses);
    assert!(!nvme.differs);
    // The I219-LM (4) is a family member of the Intel PCH Ethernet driver
    // (lane intel-eth-nvm): supported, no evidence for this ID,
    // uncontained, and (a migrated row) not bound without its word.
    let nic = plan.at(0, 0x1f, 6);
    assert_eq!(nic.driver(), "i219");
    assert_eq!(nic.tier, Some(Tier::Family));
    assert_eq!(nic.containment, Containment::Uncontained);
    assert_eq!(nic.decision, Decision::ExperimentalUncontained);
    assert_eq!(nic.today, Today::Refuses);
    assert!(!nic.differs);
    for (bus, device, func) in [(3, 0, 0), (2, 0, 0)] {
        let entry = plan.at(bus, device, func);
        assert_eq!(entry.decision, Decision::NoDriver);
        assert!(entry.row.is_none() && entry.tier.is_none());
        assert_eq!(entry.containment, Containment::NotApplicable);
    }
    assert_eq!(plan.at(2, 0, 0).label, "vend");
    assert_eq!(plan.at(3, 0, 0).label, "wlan");
    assert_eq!(plan.summary.usb_input, Path::Experimental);
    assert_eq!(plan.summary.serial_input, Path::No("no-uart"));
    // The 8042 keyboard driver does no DMA and the FADT lists an 8042.
    assert_eq!(plan.summary.ps2_input, Path::Yes);
    assert_eq!(plan.summary.ram_session, Ok(("framebuffer", "ps2")));
    assert_eq!(plan.summary.install_candidate, None);
    assert_eq!(plan.summary.bus_master_as_found, 4);
    assert_eq!(plan.summary.bus_master_bridges, 1);
    assert_eq!(plan.summary.bus_master_uncontained, 4);
    assert_eq!(plan.summary.differing, 0);
}

#[test]
fn haswell_desktop_refuses_ahci_for_the_absent_backend() {
    let plan = haswell_desktop();
    let ahci = plan.at(0, 0x1f, 2);
    assert_eq!(ahci.driver(), "ahci");
    assert_eq!(ahci.containment, Containment::Uncontained);
    // P2 (owner ruling 2026-12-04): offered only by exact selection.
    assert_eq!(ahci.decision, Decision::ExperimentalUncontained);
    assert_eq!(ahci.today, Today::Refuses);
    assert!(!ahci.differs);
    // The MSI-only xHCI is admitted and uncontained.
    let xhci = plan.at(0, 0x14, 0);
    assert_eq!(xhci.decision, Decision::ExperimentalUncontained);
    assert_eq!(xhci.today, Today::Refuses);
    // The I217-LM is an I219 family member (lane intel-eth-nvm).
    let nic = plan.at(0, 0x19, 0);
    assert_eq!(nic.driver(), "i219");
    assert_eq!(nic.tier, Some(Tier::Family));
    assert_eq!(nic.decision, Decision::ExperimentalUncontained);
    assert_eq!(nic.today, Today::Refuses);
    for device in [0x1a, 0x1d] {
        assert_eq!(plan.at(0, device, 0).decision, Decision::NoDriver);
    }
    assert_eq!(plan.at(0, 0x1a, 0).label, "ehci");
    assert_eq!(plan.summary.usb_input, Path::Experimental);
    assert_eq!(plan.summary.ps2_input, Path::Yes);
    assert_eq!(plan.summary.ram_session, Ok(("framebuffer", "serial")));
    assert_eq!(plan.summary.install_candidate, None);
    assert_eq!(plan.summary.differing, 0);
}

/// No remapping table: nothing contains the AHCI, so (P2) it is offered
/// only by the explicit experimental route, never bound by default.
#[test]
fn ahci_without_any_remapping_table_needs_containment() {
    let sata = caps(function(0, 0x1f, 2, 0x8086, 0x8c02, 0x010601), true, false);
    let plan = planned(&[sata], BARE);
    assert_eq!(
        plan.at(0, 0x1f, 2).decision,
        Decision::ExperimentalUncontained
    );
    assert_eq!(plan.at(0, 0x1f, 2).today, Today::Refuses);
    // A refused IVRS is not an operable backend.
    let plan = planned(
        &[sata],
        Platform {
            ivrs: Ivrs::Invalid,
            ..BARE
        },
    );
    assert_eq!(
        plan.summary.backend,
        Backend::Unusable {
            table: "ivrs",
            reason: "ivrs-refused"
        }
    );
    assert_eq!(plan.at(0, 0x1f, 2).containment, Containment::Uncontained);
    // Tables that were never read establish nothing, whatever the fields say.
    let plan = planned(
        &[sata],
        Platform {
            acpi: Acpi::Refused,
            ivrs: Ivrs::Valid,
            ..BARE
        },
    );
    assert_eq!(plan.summary.backend, Backend::NoTable);
    assert_eq!(plan.at(0, 0x1f, 2).containment, Containment::Uncontained);
}

#[test]
fn vm_only_drivers_are_refused_on_bare_metal_and_e1000_is_not() {
    let functions = [
        function(0, 2, 0, 0x8086, 0x100e, 0x020000),
        function(0, 3, 0, 0x1af4, 0x1042, 0x010000),
        function(0, 4, 0, 0x10ec, 0x8125, 0x020000),
        function(0, 5, 0, 0x8086, 0x7010, 0x010180),
    ];
    let plan = planned(&functions, BARE);
    // The e1000 row is migrated: an 82540 on bare metal is selectable, not
    // emulated-only, and `net` alone no longer arms it.
    assert_eq!(plan.at(0, 2, 0).decision, Decision::ExperimentalUncontained);
    assert_eq!(plan.at(0, 2, 0).today, Today::Refuses);
    assert!(!plan.at(0, 2, 0).differs);
    assert_eq!(plan.at(0, 3, 0).decision, Decision::Refused(Reason::VmOnly));
    assert_eq!(plan.at(0, 3, 0).today, Today::Refuses);
    assert_eq!(
        plan.at(0, 4, 0).decision,
        Decision::Refused(Reason::NeedsContainment)
    );
    assert_eq!(plan.at(0, 5, 0).decision, Decision::Refused(Reason::VmOnly));
    // A DMAR machine names the missing backend instead.
    let plan = planned(&functions, Platform { dmar: true, ..BARE });
    assert_eq!(
        plan.at(0, 4, 0).decision,
        Decision::Refused(Reason::BackendAbsent)
    );
}

#[test]
fn an_unread_capability_list_is_not_read_as_no_msix() {
    let mut xhci = function(0, 0x14, 0, 0x8086, 0x9d2f, 0x0c0330);
    xhci.caps = Caps::Unread;
    let plan = planned(&[xhci], BARE);
    assert_eq!(
        plan.at(0, 0x14, 0).decision,
        Decision::Refused(Reason::CapabilitiesUnread)
    );
    assert_eq!(plan.summary.usb_input, Path::No("caps-unread"));
}

#[test]
fn the_best_usb_controller_decides_the_input_path() {
    let plan = planned(
        &[
            caps(function(0, 0x14, 0, 0x8086, 0x9d2f, 0x0c0330), true, false),
            caps(function(5, 0, 0, 0x1b21, 0x2142, 0x0c0330), true, true),
        ],
        BARE,
    );
    assert_eq!(plan.summary.usb_input, Path::Experimental);
}

static PS2_TABLE: [Row; 1] = [Row {
    driver: PS2_DRIVER,
    provider: Provider::Native,
    vm_identity: None,
    matches: Match::Platform,
    role: Role::Input,
    binds: true,
    dma: false,
    declaration: None,
    contain: None,
    bare: Bare::Arms,
    word: Some("ps2-keyboard"),
    feature: None,
    tier: |_, _| Tier::Emulated,
    interrupt: Interrupt::Legacy8259,
    planner_decides: false,
    stop: Stop::None,
}];

#[test]
fn a_ps2_row_turns_the_8042_flag_into_an_input_path() {
    assert_eq!(
        planned_with(&[], &[], BARE, 8).summary.ps2_input,
        Path::No("no-driver")
    );
    // The kernel's table has the row, the same as this one-row table.
    let row = TABLE.iter().find(|row| row.driver == PS2_DRIVER).unwrap();
    assert!(matches!(row.matches, Match::Platform));
    assert_eq!(
        (row.role, row.dma, row.binds, row.word),
        (Role::Input, false, true, Some("ps2-keyboard"))
    );
    assert_eq!(planned(&[], BARE).summary.ps2_input, Path::Yes);
    let with = |i8042| planned_with(&PS2_TABLE, &[], Platform { i8042, ..BARE }, 8).summary;
    assert_eq!(with(Some(true)).ps2_input, Path::Yes);
    assert_eq!(with(Some(true)).ram_session, Ok(("framebuffer", "ps2")));
    assert_eq!(with(Some(false)).ps2_input, Path::No("no-8042"));
    assert_eq!(with(None).ps2_input, Path::No("8042-unknown"));
    assert_eq!(with(None).ram_session, Err("no-input"));
}

#[test]
fn no_console_is_no_ram_session() {
    let summary = planned(
        &[],
        Platform {
            framebuffer: false,
            ..BARE
        },
    )
    .summary;
    assert_eq!(summary.ram_session, Err("no-console"));
}

// ---- Hostile inputs --------------------------------------------------------

#[test]
fn zero_devices_plan_to_nothing() {
    let plan = planned(&[], BARE);
    assert_eq!(plan.summary.planned, 0);
    assert_eq!(plan.summary.dropped, 0);
    assert_eq!(plan.summary.bridges, Bridges::default());
    // The framebuffer and the 8042 keyboard need no PCI function.
    assert_eq!(plan.summary.ram_session, Ok(("framebuffer", "ps2")));
    let plan = planned(
        &[],
        Platform {
            i8042: Some(false),
            ..BARE
        },
    );
    assert_eq!(plan.summary.ram_session, Err("no-input"));
}

/// Every function of every device of all 256 buses, all of them NVMe.
fn every_function() -> Vec<PciFunction> {
    let mut functions = Vec::new();
    for bus in 0..=255u8 {
        for device in 0..32u8 {
            for func in 0..8u8 {
                functions.push(caps(
                    function(bus, device, func, 0x144d, 0xa808, 0x010802),
                    true,
                    true,
                ));
            }
        }
    }
    functions
}

#[test]
fn more_functions_than_storage_are_dropped_and_counted_never_a_panic() {
    let functions = every_function();
    assert_eq!(functions.len(), 65536);
    for capacity in [0, 1, 64, 128] {
        let plan = planned_with(TABLE, &functions, BARE, capacity);
        assert_eq!(plan.summary.planned, capacity);
        assert_eq!(plan.summary.dropped, 65536 - capacity);
        assert_eq!(plan.summary.seen, 65536);
        assert_eq!(plan.entries.len(), capacity);
    }
    // The collector can also be the one that ran out of room.
    let mut out = [Entry::EMPTY; 4];
    let summary = plan(
        &Snapshot {
            functions: &functions[..4],
            seen: 300,
            platform: BARE,
            request: Request::NONE,
        },
        TABLE,
        &mut out,
    );
    assert_eq!(
        (summary.planned, summary.dropped, summary.seen),
        (4, 296, 300)
    );
}

#[test]
fn a_repeated_bdf_keeps_its_first_row_and_is_reported() {
    let plan = planned(
        &[
            caps(function(4, 0, 0, 0x144d, 0xa808, 0x010802), true, true),
            function(4, 0, 0, 0x8086, 0x100e, 0x020000),
            function(4, 0, 0, 0x8086, 0x24fd, 0x028000),
        ],
        BARE,
    );
    assert_eq!(plan.summary.planned, 1);
    assert_eq!(plan.summary.duplicates, 2);
    assert_eq!(plan.at(4, 0, 0).driver(), "nvme");
}

#[test]
fn entries_come_out_in_bdf_order_whatever_order_they_came_in() {
    let mut functions = [
        function(4, 0, 0, 0x144d, 0xa808, 0x010802),
        function(0, 0x1f, 6, 0x8086, 0x15d7, 0x020000),
        // A multi-function device: functions 0, 3 and 7.
        function(0, 0x14, 7, 0x8086, 0x9d31, 0x118000),
        function(0, 0x14, 0, 0x8086, 0x9d2f, 0x0c0330),
        function(0, 0x14, 3, 0x8086, 0x9d35, 0x078000),
    ];
    functions[3].header = 0x80;
    let forward = planned(&functions, BARE);
    functions.reverse();
    let backward = planned(&functions, BARE);
    let order = |plan: &Planned| -> Vec<(u8, u8, u8)> {
        plan.entries
            .iter()
            .map(|e| {
                (
                    e.function.at.bus,
                    e.function.at.device,
                    e.function.at.function,
                )
            })
            .collect()
    };
    assert_eq!(
        order(&forward),
        [
            (0, 0x14, 0),
            (0, 0x14, 3),
            (0, 0x14, 7),
            (0, 0x1f, 6),
            (4, 0, 0)
        ]
    );
    assert_eq!(order(&forward), order(&backward));
    // Each function of the multi-function device is planned on its own.
    assert_eq!(forward.at(0, 0x14, 0).driver(), "xhci");
    assert_eq!(forward.at(0, 0x14, 3).label, "comm");
    assert_eq!(forward.at(0, 0x14, 7).label, "dsp");
}

static TWO_ROWS: [Row; 3] = [
    Row {
        driver: "census",
        provider: Provider::Native,
        vm_identity: None,
        matches: Match::Class {
            class: 0x01,
            subclass: 0x06,
            interface: None,
        },
        role: Role::Storage,
        binds: false,
        dma: true,
        declaration: Some(&dma_policy::AHCI),
        contain: None,
        bare: Bare::Arms,
        word: Some("ahci-census"),
        feature: None,
        tier: |_, _| Tier::Emulated,
        interrupt: Interrupt::Polled,
        planner_decides: false,
        stop: Stop::None,
    },
    Row {
        driver: "first",
        provider: Provider::Native,
        vm_identity: None,
        matches: Match::Class {
            class: 0x01,
            subclass: 0x06,
            interface: Some(0x01),
        },
        role: Role::Storage,
        binds: true,
        dma: true,
        declaration: Some(&dma_policy::AHCI_BLOCK),
        contain: None,
        bare: Bare::Arms,
        word: Some("ahci-disk="),
        feature: None,
        tier: |_, _| Tier::Family,
        interrupt: Interrupt::Polled,
        planner_decides: false,
        stop: Stop::None,
    },
    Row {
        driver: "second",
        provider: Provider::Native,
        vm_identity: None,
        matches: Match::Class {
            class: 0x01,
            subclass: 0x06,
            interface: None,
        },
        role: Role::Storage,
        binds: true,
        dma: false,
        declaration: None,
        contain: None,
        bare: Bare::Arms,
        word: None,
        feature: None,
        tier: |_, _| Tier::Emulated,
        interrupt: Interrupt::None,
        planner_decides: false,
        stop: Stop::None,
    },
];

#[test]
fn a_class_two_rows_match_takes_the_first_binding_row() {
    let sata = function(0, 0x1f, 2, 0x8086, 0x8c02, 0x010601);
    let plan = planned_with(&TWO_ROWS, &[sata], BARE, 8);
    // Not the census (it never binds), not the later row.
    assert_eq!(plan.at(0, 0x1f, 2).driver(), "first");
    assert_eq!(plan.at(0, 0x1f, 2).tier, Some(Tier::Family));
    // The real table has the same shape: the block backend and the census.
    let matching = TABLE.iter().filter(|row| row_matches(row, &sata)).count();
    assert_eq!(matching, 2);
    assert_eq!(supporting_row(TABLE, &sata).unwrap().driver, "ahci");
    // A function only the later row matches still reaches it.
    let other = function(0, 0x1f, 5, 0x8086, 0x8c08, 0x010600);
    let plan = planned_with(&TWO_ROWS, &[other], BARE, 8);
    assert_eq!(plan.at(0, 0x1f, 5).driver(), "second");
}

// ---- Rendering -------------------------------------------------------------

impl Planned {
    fn screen(&self, screen: Option<Screen>) -> String {
        let mut text = String::new();
        render(&self.summary, &self.entries, screen, &mut text).unwrap();
        text
    }

    fn records(&self) -> String {
        let mut text = String::new();
        render_records(&self.entries, &mut text).unwrap();
        text
    }
}

fn fixtures() -> [(&'static str, Planned); 4] {
    [
        ("qemu-q35", qemu_q35()),
        ("amd-mini-pc", amd_mini_pc()),
        ("intel-laptop", intel_laptop()),
        ("haswell-desktop", haswell_desktop()),
    ]
}

const SMALL: Screen = Screen {
    columns: 80,
    rows: 25,
};

#[test]
fn every_line_fits_eighty_columns_and_carries_the_prefix() {
    for (name, plan) in fixtures() {
        for screen in [
            None,
            Some(SMALL),
            Some(Screen {
                columns: 80,
                rows: 8,
            }),
        ] {
            let text = plan.screen(screen);
            let mut lines = text.lines();
            assert_eq!(lines.next(), Some(HEADER), "{name}");
            for line in lines {
                assert!(line.len() <= 80, "{name}: {} columns: {line}", line.len());
                assert!(line.starts_with("PLAN "), "{name}: {line}");
            }
        }
        for line in plan.records().lines() {
            assert!(line.starts_with("RECORD PLAN "), "{name}: {line}");
        }
    }
}

#[test]
fn a_bounded_screen_keeps_the_verdicts_on_it() {
    for (name, plan) in fixtures() {
        for rows in [25, 30, 36, 59] {
            let text = plan.screen(Some(Screen { columns: 80, rows }));
            assert!(
                text.lines().count() + TRAILING_ROWS <= rows,
                "{name} at {rows} rows:\n{text}"
            );
            let last: Vec<&str> = text.lines().rev().take(2).collect();
            assert!(last[0].starts_with("PLAN INSTALL "), "{name}");
            assert!(
                last.iter()
                    .any(|line| line.starts_with("PLAN RAM-SESSION "))
                    || last[1].starts_with("PLAN INSTALL candidate"),
                "{name}"
            );
        }
    }
}

#[test]
fn rendering_is_deterministic() {
    for (_, plan) in fixtures() {
        assert_eq!(plan.screen(Some(SMALL)), plan.screen(Some(SMALL)));
        assert_eq!(plan.records(), plan.records());
    }
    assert_eq!(intel_laptop().screen(None), intel_laptop().screen(None));
}

/// Containment is reported, never rendered as permission: no line about a
/// storage function says, in any form, that it may be written or installed
/// to, and the one line that names an install candidate is followed by the
/// operator-authorization requirement.
#[test]
fn no_storage_line_implies_permission_to_write() {
    const IMPLIES: [&str; 12] = [
        "writ", "install", "safe", "allow", "permit", "authoriz", "grant", "approved", "ready",
        "may ", "can ", " ok",
    ];
    for (name, plan) in fixtures() {
        let storage: Vec<String> = plan
            .entries
            .iter()
            .filter(|entry| entry.function.class >> 16 == 0x01)
            .map(|entry| {
                std::format!(
                    "{:02x}:{:02x}.{:x} ",
                    entry.function.at.bus,
                    entry.function.at.device,
                    entry.function.at.function
                )
            })
            .collect();
        assert!(!storage.is_empty(), "{name}");
        let screen = plan.screen(None);
        let records = plan.records();
        let lines: Vec<&str> = screen.lines().chain(records.lines()).collect();
        for (index, line) in lines.iter().enumerate() {
            let about_storage = storage.iter().any(|bdf| line.contains(bdf.as_str()))
                // The policy line that follows a storage device's line.
                || (line.starts_with("PLAN   policy=")
                    && storage.iter().any(|bdf| lines[index - 1].contains(bdf.as_str())));
            // The install verdict is checked on its own below.
            if !about_storage || line.starts_with("PLAN INSTALL ") {
                continue;
            }
            let lower = line.to_lowercase();
            for word in IMPLIES {
                assert!(!lower.contains(word), "{name}: `{word}` in: {line}");
            }
        }
    }
    // A plan offers a candidate only under the development profile, as an
    // assumption; a containable disk is not offered (no live domain).
    assert!(
        amd_mini_pc()
            .screen(Some(SMALL))
            .contains("PLAN INSTALL not-offered reason=no-live-domain containable=05:00.1\n")
    );
    let text = qemu_q35().screen(Some(SMALL));
    let lines: Vec<&str> = text.lines().collect();
    let at = lines
        .iter()
        .position(|line| line.starts_with("PLAN INSTALL candidate"))
        .unwrap();
    assert!(lines[at].contains("isolation=assumed"));
    assert_eq!(
        lines[at + 1],
        "PLAN INSTALL still requires operator authorization of the exact target disk"
    );
    // The development profile's candidate carries the same requirement and
    // says whose isolation it is.
    let text = qemu_q35().screen(Some(SMALL));
    let lines: Vec<&str> = text.lines().collect();
    let at = lines
        .iter()
        .position(|line| line.starts_with("PLAN INSTALL candidate"))
        .unwrap();
    assert!(lines[at].ends_with("profile=dev-vm isolation=assumed"));
    assert_eq!(
        lines[at + 1],
        "PLAN INSTALL still requires operator authorization of the exact target disk"
    );
    // Every candidate line, on every fixture, is followed by it.
    for (name, plan) in fixtures() {
        let text = plan.screen(None);
        let lines: Vec<&str> = text.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            if line.starts_with("PLAN INSTALL candidate") {
                assert!(
                    lines.get(index + 1).is_some_and(|next| next
                        .starts_with("PLAN INSTALL still requires operator authorization")),
                    "{name}"
                );
            }
        }
    }
    // With no contained and no development-profile storage nothing is
    // offered at all.
    for plan in [intel_laptop(), haswell_desktop()] {
        assert!(
            plan.screen(None)
                .ends_with("PLAN INSTALL not-offered reason=no-contained-storage\n")
        );
    }
}

#[test]
fn nothing_identifying_a_unit_is_in_the_snapshot_or_the_output() {
    // The snapshot type has no field that could hold a MAC address or a
    // serial number: identity is BDF, vendor:device, class and subsystem.
    let PciFunction {
        at: _,
        vendor: _,
        device: _,
        class: _,
        header: _,
        subsystem: _,
        bus_master_as_found: _,
        caps: _,
        contain: _,
    } = PciFunction::EMPTY;
    // The subsystem ID is used for matching and never printed.
    let mut ahci = function(0, 0x1f, 2, 0x8086, 0x2922, 0x010601);
    ahci.subsystem = 0x1100_1af4;
    let plan = planned(&[ahci], BARE);
    for text in [plan.screen(None), plan.records()] {
        assert!(!text.contains("1af4") && !text.contains("1100"), "{text}");
    }
}

const LAPTOP_UNBOUNDED: &str = "\
ABSD BIND PLAN v1: read-only; nothing bound, claimed, reset or written
PLAN PLATFORM firmware=efi hypervisor=no acpi=read cpus=4
PLAN IOMMU table=dmar backend=vt-d(table-valid,unit-untouched) contained=0
PLAN TIMER kernel-uses=pit+8259 advertised-unused: hpet=yes ioapic=1
PLAN INPUT serial=no(no-uart) usb=experimental ps2=yes 8042=yes
PLAN CONSOLE framebuffer=yes serial=no(no-uart)
PLAN 00:14.0 8086:9d2f usb   drv=xhci tier=fam dma=y cont=none bm=fw
PLAN   policy=experimental-uncontained today=refuses
PLAN 00:1f.3 8086:9d71 audio drv=hda tier=fam dma=y cont=none bm=-
PLAN   policy=refused:not-containable today=refuses
PLAN 00:1f.6 8086:15d7 net   drv=i219 tier=fam dma=y cont=none bm=-
PLAN   policy=experimental-uncontained today=refuses
PLAN 04:00.0 144d:a808 nvme  drv=nvme tier=fam dma=y cont=none bm=fw
PLAN   policy=experimental-uncontained today=refuses
PLAN 00:02.0 8086:5916 disp  drv=none bm=- policy=no-driver
PLAN 00:1f.4 8086:9d23 smbus drv=none bm=- policy=no-driver
PLAN 02:00.0 10ec:522a vend  drv=none bm=- policy=no-driver
PLAN 03:00.0 8086:24fd wlan  drv=none bm=fw policy=no-driver
PLAN BRIDGES host=1 isa=1 pci=2 other=0 (not devices; not planned)
PLAN FW-BUS-MASTER as-found=4 bridges=1 (boot dispositions not computed)
PLAN POLICY-VS-TODAY differs=0 (lines marked DIFFERS)
PLAN ISOLATION DEGRADED uncontained-dma=3 sel=0 boot=0 fw-bm=3 host=0
PLAN RAM-SESSION yes console=framebuffer input=ps2
PLAN INSTALL not-offered reason=no-contained-storage
";

/// The small screen prioritizes xHCI and the refused HDA row. It uses
/// compact cells for the unsupported devices and counts the other rows.
const LAPTOP_SMALL: &str = "\
ABSD BIND PLAN v1: read-only; nothing bound, claimed, reset or written
PLAN PLATFORM firmware=efi hypervisor=no acpi=read cpus=4
PLAN IOMMU table=dmar backend=vt-d(table-valid,unit-untouched) contained=0
PLAN TIMER kernel-uses=pit+8259 advertised-unused: hpet=yes ioapic=1
PLAN INPUT serial=no(no-uart) usb=experimental ps2=yes 8042=yes
PLAN CONSOLE framebuffer=yes serial=no(no-uart)
PLAN 00:14.0 8086:9d2f usb   drv=xhci tier=fam dma=y cont=none bm=fw
PLAN   policy=experimental-uncontained today=refuses
PLAN 00:1f.3 8086:9d71 audio drv=hda tier=fam dma=y cont=none bm=-
PLAN   policy=refused:not-containable today=refuses
PLAN +2 supported devices not shown (serial RECORD PLAN lines)
PLAN NO-DRV 03:00.0 8086:24fd wlan* 00:02.0 8086:5916 disp
PLAN NO-DRV 00:1f.4 8086:9d23 smbus 02:00.0 10ec:522a vend
PLAN BRIDGES host=1 isa=1 pci=2 other=0 (not devices; not planned)
PLAN FW-BUS-MASTER as-found=4 bridges=1 (boot dispositions not computed)
PLAN POLICY-VS-TODAY differs=0 (lines marked DIFFERS)
PLAN ISOLATION DEGRADED uncontained-dma=3 sel=0 boot=0 fw-bm=3 host=0
PLAN RAM-SESSION yes console=framebuffer input=ps2
PLAN INSTALL not-offered reason=no-contained-storage
";

const LAPTOP_RECORDS: &str = "\
RECORD PLAN 00:00.0 8086:5904 class=060000 header=00 label=brdg drv=none prov=- tier=- evidence=- irq=- dma=? cont=n/a bm=- msi=? msix=? policy=not-a-device binding=leave today=- differs=no identity=ids also=-
RECORD PLAN 00:02.0 8086:5916 class=030000 header=00 label=disp drv=none prov=- tier=- evidence=- irq=- dma=? cont=n/a bm=- msi=no msix=no policy=no-driver binding=leave today=- differs=no identity=ids also=-
RECORD PLAN 00:14.0 8086:9d2f class=0c0330 header=00 label=usb drv=xhci prov=native tier=fam evidence=- irq=msix-or-msi dma=y cont=none bm=fw msi=yes msix=no policy=experimental-uncontained binding=refuse today=refuses differs=no identity=ids also=-
RECORD PLAN 00:1c.0 8086:9d10 class=060400 header=01 label=brdg drv=none prov=- tier=- evidence=- irq=- dma=? cont=n/a bm=fw msi=? msix=? policy=not-a-device binding=leave today=- differs=no identity=ids also=-
RECORD PLAN 00:1c.4 8086:9d14 class=060400 header=01 label=brdg drv=none prov=- tier=- evidence=- irq=- dma=? cont=n/a bm=- msi=? msix=? policy=not-a-device binding=leave today=- differs=no identity=ids also=-
RECORD PLAN 00:1f.0 8086:9d4e class=060100 header=00 label=brdg drv=none prov=- tier=- evidence=- irq=- dma=? cont=n/a bm=- msi=? msix=? policy=not-a-device binding=leave today=- differs=no identity=ids also=-
RECORD PLAN 00:1f.3 8086:9d71 class=040300 header=00 label=audio drv=hda prov=native tier=fam evidence=- irq=polled dma=y cont=none bm=- msi=no msix=no policy=refused:not-containable binding=refuse today=refuses differs=no identity=ids also=-
RECORD PLAN 00:1f.4 8086:9d23 class=0c0500 header=00 label=smbus drv=none prov=- tier=- evidence=- irq=- dma=? cont=n/a bm=- msi=no msix=no policy=no-driver binding=leave today=- differs=no identity=ids also=-
RECORD PLAN 00:1f.6 8086:15d7 class=020000 header=00 label=net drv=i219 prov=native tier=fam evidence=- irq=polled dma=y cont=none bm=- msi=yes msix=no policy=experimental-uncontained binding=refuse today=refuses differs=no identity=ids also=i219-init:bind
RECORD PLAN 02:00.0 10ec:522a class=ff0000 header=00 label=vend drv=none prov=- tier=- evidence=- irq=- dma=? cont=n/a bm=- msi=no msix=no policy=no-driver binding=leave today=- differs=no identity=ids also=-
RECORD PLAN 03:00.0 8086:24fd class=028000 header=00 label=wlan drv=none prov=- tier=- evidence=- irq=- dma=? cont=n/a bm=fw msi=yes msix=no policy=no-driver binding=leave today=- differs=no identity=ids also=-
RECORD PLAN 04:00.0 144d:a808 class=010802 header=00 label=nvme drv=nvme prov=native tier=fam evidence=- irq=polled dma=y cont=none bm=fw msi=yes msix=yes policy=experimental-uncontained binding=refuse today=refuses differs=no identity=ids also=-
";

#[test]
fn golden_intel_laptop() {
    let plan = intel_laptop();
    assert_eq!(plan.screen(None), LAPTOP_UNBOUNDED);
    assert_eq!(plan.screen(Some(SMALL)), LAPTOP_SMALL);
    assert_eq!(plan.records(), LAPTOP_RECORDS);
    // A tall screen shows the same thing as no bound.
    assert_eq!(
        plan.screen(Some(Screen {
            columns: 80,
            rows: 36
        })),
        LAPTOP_UNBOUNDED
    );
}

const HASWELL: &str = "\
ABSD BIND PLAN v1: read-only; nothing bound, claimed, reset or written
PLAN PLATFORM firmware=efi hypervisor=no acpi=read cpus=4
PLAN IOMMU table=dmar backend=absent contained=0
PLAN TIMER kernel-uses=pit+8259 advertised-unused: hpet=yes ioapic=1
PLAN INPUT serial=yes usb=experimental ps2=yes 8042=yes
PLAN CONSOLE framebuffer=yes serial=yes
PLAN 00:14.0 8086:8c31 usb   drv=xhci tier=fam dma=y cont=none bm=fw
PLAN   policy=experimental-uncontained today=refuses
PLAN 00:19.0 8086:153a net   drv=i219 tier=fam dma=y cont=none bm=-
PLAN   policy=experimental-uncontained today=refuses
PLAN 00:1f.2 8086:8c02 sata  drv=ahci tier=fam dma=y cont=none bm=fw
PLAN   policy=experimental-uncontained today=refuses
PLAN 00:02.0 8086:0412 disp  drv=none bm=fw policy=no-driver
PLAN 00:1a.0 8086:8c2d ehci  drv=none bm=fw policy=no-driver
PLAN 00:1d.0 8086:8c26 ehci  drv=none bm=fw policy=no-driver
PLAN 00:1f.3 8086:8c22 smbus drv=none bm=- policy=no-driver
PLAN BRIDGES host=1 isa=1 pci=0 other=0 (not devices; not planned)
PLAN FW-BUS-MASTER as-found=5 bridges=0 (boot dispositions not computed)
PLAN POLICY-VS-TODAY differs=0 (lines marked DIFFERS)
PLAN ISOLATION DEGRADED uncontained-dma=5 sel=0 boot=0 fw-bm=5 host=0
PLAN RAM-SESSION yes console=framebuffer input=serial
PLAN INSTALL not-offered reason=no-contained-storage
";

/// The Haswell plan on 27 rows: the I219 family line (lane intel-eth-nvm)
/// leaves no room for the four unsupported devices one per line.
const HASWELL_27: &str = "\
ABSD BIND PLAN v1: read-only; nothing bound, claimed, reset or written
PLAN PLATFORM firmware=efi hypervisor=no acpi=read cpus=4
PLAN IOMMU table=dmar backend=absent contained=0
PLAN TIMER kernel-uses=pit+8259 advertised-unused: hpet=yes ioapic=1
PLAN INPUT serial=yes usb=experimental ps2=yes 8042=yes
PLAN CONSOLE framebuffer=yes serial=yes
PLAN 00:14.0 8086:8c31 usb   drv=xhci tier=fam dma=y cont=none bm=fw
PLAN   policy=experimental-uncontained today=refuses
PLAN 00:19.0 8086:153a net   drv=i219 tier=fam dma=y cont=none bm=-
PLAN   policy=experimental-uncontained today=refuses
PLAN 00:1f.2 8086:8c02 sata  drv=ahci tier=fam dma=y cont=none bm=fw
PLAN   policy=experimental-uncontained today=refuses
PLAN NO-DRV 00:02.0 8086:0412 disp* 00:1a.0 8086:8c2d ehci*
PLAN NO-DRV 00:1d.0 8086:8c26 ehci* 00:1f.3 8086:8c22 smbus
PLAN BRIDGES host=1 isa=1 pci=0 other=0 (not devices; not planned)
PLAN FW-BUS-MASTER as-found=5 bridges=0 (boot dispositions not computed)
PLAN POLICY-VS-TODAY differs=0 (lines marked DIFFERS)
PLAN ISOLATION DEGRADED uncontained-dma=5 sel=0 boot=0 fw-bm=5 host=0
PLAN RAM-SESSION yes console=framebuffer input=serial
PLAN INSTALL not-offered reason=no-contained-storage
";

const HASWELL_SMALL: &str = "\
ABSD BIND PLAN v1: read-only; nothing bound, claimed, reset or written
PLAN PLATFORM firmware=efi hypervisor=no acpi=read cpus=4
PLAN IOMMU table=dmar backend=absent contained=0
PLAN TIMER kernel-uses=pit+8259 advertised-unused: hpet=yes ioapic=1
PLAN INPUT serial=yes usb=experimental ps2=yes 8042=yes
PLAN CONSOLE framebuffer=yes serial=yes
PLAN 00:14.0 8086:8c31 usb   drv=xhci tier=fam dma=y cont=none bm=fw
PLAN   policy=experimental-uncontained today=refuses
PLAN 00:19.0 8086:153a net   drv=i219 tier=fam dma=y cont=none bm=-
PLAN   policy=experimental-uncontained today=refuses
PLAN 00:1f.2 8086:8c02 sata  drv=ahci tier=fam dma=y cont=none bm=fw
PLAN   policy=experimental-uncontained today=refuses
PLAN NO-DRV +4 not shown (serial RECORD PLAN lines; *=bm=fw)
PLAN BRIDGES host=1 isa=1 pci=0 other=0 (not devices; not planned)
PLAN FW-BUS-MASTER as-found=5 bridges=0 (boot dispositions not computed)
PLAN POLICY-VS-TODAY differs=0 (lines marked DIFFERS)
PLAN ISOLATION DEGRADED uncontained-dma=5 sel=0 boot=0 fw-bm=5 host=0
PLAN RAM-SESSION yes console=framebuffer input=serial
PLAN INSTALL not-offered reason=no-contained-storage
";

#[test]
fn golden_haswell_desktop() {
    let plan = haswell_desktop();
    assert_eq!(plan.screen(None), HASWELL);
    // Twenty-three lines and the trailing six need 29 rows; on 27 the
    // unsupported devices are packed.
    assert_eq!(
        plan.screen(Some(Screen {
            columns: 80,
            rows: 29
        })),
        HASWELL
    );
    assert_eq!(
        plan.screen(Some(Screen {
            columns: 80,
            rows: 27
        })),
        HASWELL_27
    );
    // On 80x25 the unsupported devices are counted.
    assert_eq!(plan.screen(Some(SMALL)), HASWELL_SMALL);
}

#[test]
fn a_screen_too_small_for_the_supported_devices_says_how_many_it_dropped() {
    let plan = amd_mini_pc();
    let text = plan.screen(Some(Screen {
        columns: 80,
        rows: 23,
    }));
    assert!(text.contains("PLAN +3 supported devices not shown (serial RECORD PLAN lines)\n"));
    // The unsupported devices are packed into the rows that remain.
    assert!(
        text.contains("PLAN NO-DRV 04:00.0 1002:15bf disp* 00:00.2 1022:14d9 sys\n"),
        "{text}"
    );
    assert!(text.contains("PLAN INSTALL not-offered reason=no-live-domain containable=05:00.1"));
    // The serial record still has every function.
    assert_eq!(plan.records().lines().count(), plan.entries.len());
}

#[test]
fn zero_devices_render() {
    let plan = planned(&[], BARE);
    let text = plan.screen(Some(SMALL));
    assert!(text.starts_with(HEADER));
    assert!(text.contains("PLAN BRIDGES host=0 isa=0 pci=0 other=0"));
    assert!(text.contains("PLAN INSTALL not-offered reason=no-contained-storage\n"));
    assert!(!text.contains(TRUNCATED));
    assert_eq!(plan.records(), "");
}

#[test]
fn a_truncated_plan_says_so_by_name_on_any_screen() {
    let functions = every_function();
    for capacity in [0, 1, 64, 128] {
        let plan = planned_with(TABLE, &functions, BARE, capacity);
        let line = std::format!(
            "{TRUNCATED} functions-seen=65536 planned={capacity} not-planned={}\n",
            65536 - capacity
        );
        for rows in [8, 25, 60] {
            let text = plan.screen(Some(Screen { columns: 80, rows }));
            assert!(text.contains(&line), "{text}");
            // Never more than the screen holds, down to the fixed lines.
            assert!(text.lines().count() <= rows.max(6 + 8), "{rows}: {text}");
        }
        assert!(plan.screen(None).contains(&line));
    }
}

#[test]
fn a_repeated_bdf_is_reported_on_the_screen() {
    let nvme = function(4, 0, 0, 0x144d, 0xa808, 0x010802);
    let plan = planned(&[nvme, nvme, nvme], BARE);
    assert!(
        plan.screen(None)
            .contains("PLAN ANOMALY duplicate-bdf=2 (first kept)\n")
    );
}

#[test]
fn the_rendering_does_not_depend_on_enumeration_order() {
    let mut functions = [
        function(4, 0, 0, 0x144d, 0xa808, 0x010802),
        function(0, 0x1f, 6, 0x8086, 0x15d7, 0x020000),
        function(0, 0x14, 0, 0x8086, 0x9d2f, 0x0c0330),
        bridge(function(0, 0, 0, 0x8086, 0x5904, 0x060000)),
    ];
    let forward = planned(&functions, BARE);
    functions.reverse();
    let backward = planned(&functions, BARE);
    assert_eq!(forward.screen(None), backward.screen(None));
    assert_eq!(forward.records(), backward.records());
}

#[test]
fn the_plan_word_is_read_by_the_kernel() {
    assert!(source("src/main.rs").contains("b\"bind-plan\""));
    assert!(source("src/bind.rs").contains("bind_plan::TABLE"));
}

#[test]
fn the_fadt_8042_flag_is_read_only_from_tables_that_carry_it() {
    use crate::acpi::{IAPC_8042, fadt_boot_architecture};
    let mut fadt = std::vec![0u8; 116];
    fadt[..4].copy_from_slice(b"FACP");
    fadt[8] = 3;
    fadt[109] = 0x02;
    assert_eq!(
        fadt_boot_architecture(&fadt).map(|f| f & IAPC_8042 != 0),
        Some(true)
    );
    fadt[109] = 0x01;
    assert_eq!(
        fadt_boot_architecture(&fadt).map(|f| f & IAPC_8042 != 0),
        Some(false)
    );
    // ACPI 1.0: the bytes are reserved.
    fadt[8] = 1;
    fadt[109] = 0x02;
    assert_eq!(fadt_boot_architecture(&fadt), None);
    fadt[8] = 3;
    assert_eq!(fadt_boot_architecture(&fadt[..115]), None);
    fadt[0] = b'X';
    assert_eq!(fadt_boot_architecture(&fadt), None);
}

// ---- Provider -------------------------------------------------------

#[test]
fn every_row_is_native_today() {
    for row in TABLE {
        assert_eq!(row.provider, Provider::Native, "{}", row.driver);
    }
}

/// The same row supplied by the upstream-driver host plans identically and
/// differs only in the record's `prov=` field.
#[test]
fn a_hosted_row_plans_the_same_and_says_hosted() {
    let mut hosted: Vec<Row> = TABLE.to_vec();
    for row in &mut hosted {
        if row.driver == "nvme" {
            row.provider = Provider::Hosted;
        }
    }
    let hosted: &'static [Row] = std::boxed::Box::leak(hosted.into_boxed_slice());
    let functions = [
        fw(caps(
            function(0, 0x14, 0, 0x8086, 0x9d2f, 0x0c0330),
            true,
            false,
        )),
        fw(caps(
            function(4, 0, 0, 0x144d, 0xa808, 0x010802),
            true,
            true,
        )),
    ];
    let native = planned(&functions, BARE);
    let other = planned_with(hosted, &functions, BARE, 128);
    assert_eq!(native.screen(None), other.screen(None));
    assert_eq!(native.screen(Some(SMALL)), other.screen(Some(SMALL)));
    for (a, b) in native.entries.iter().zip(other.entries.iter()) {
        assert_eq!(
            (a.decision, a.containment, a.tier, a.today, a.differs),
            (b.decision, b.containment, b.tier, b.today, b.differs)
        );
    }
    let records = other.records();
    assert!(
        records.contains(" drv=nvme prov=hosted tier=fam evidence=- "),
        "{records}"
    );
    assert!(records.contains(" drv=xhci prov=native tier=fam evidence=- "));
    assert_eq!(
        native
            .records()
            .replace("drv=nvme prov=native", "drv=nvme prov=hosted"),
        records
    );
}

// ---- The experimental route (owner 2026-12-03) ------------------------

const NVME_AT: Function = Function {
    bus: 4,
    device: 0,
    function: 0,
};

fn laptop_functions() -> [PciFunction; 3] {
    [
        fw(caps(
            function(4, 0, 0, 0x144d, 0xa808, 0x010802),
            true,
            true,
        )),
        caps(function(5, 0, 0, 0x1b21, 0x2142, 0x0c0330), true, true),
        function(0, 2, 0, 0x8086, 0x100e, 0x020000),
    ]
}

fn requested(experimental: bool, selected: &[Selected<'_>]) -> Planned {
    planned_request(
        TABLE,
        &laptop_functions(),
        BARE,
        128,
        Request {
            dev_vm: false,
            experimental,
            selected,
            disk: crate::disk_select::Disk::Default,
        },
    )
}

/// "Explicit experimental boot profile, individually selected devices":
/// an uncontained DMA device binds only with both, and only that device.
#[test]
fn an_uncontained_device_binds_only_with_the_profile_and_its_own_selection() {
    let nvme = [Selected {
        driver: "nvme",
        at: NVME_AT,
    }];
    // Nothing asked: nothing uncontained binds.
    let plan = requested(false, &[]);
    for entry in &plan.entries {
        assert_eq!(entry.decision, Decision::ExperimentalUncontained);
        assert!(matches!(
            entry.binding,
            Binding::Refuse {
                reason: Reason::NotSelected,
                ..
            }
        ));
    }
    // The profile alone selects nothing.
    let plan = requested(true, &[]);
    assert!(
        plan.entries
            .iter()
            .all(|entry| entry.decision == Decision::ExperimentalUncontained)
    );
    // A selection without the profile is not a selection.
    let plan = requested(false, &nvme);
    assert_eq!(plan.at(4, 0, 0).decision, Decision::ExperimentalUncontained);
    // Both: that device, and no other.
    let plan = requested(true, &nvme);
    assert_eq!(plan.at(4, 0, 0).decision, Decision::ExperimentalSelected);
    assert!(matches!(
        plan.at(4, 0, 0).binding,
        Binding::Bind {
            under: Under::ExperimentalSelected,
            ..
        }
    ));
    assert_eq!(plan.at(4, 0, 0).containment, Containment::Uncontained);
    assert_eq!(plan.at(5, 0, 0).decision, Decision::ExperimentalUncontained);
    assert_eq!(plan.at(0, 2, 0).decision, Decision::ExperimentalUncontained);
    // The selection names a driver and an address; either wrong selects
    // nothing.
    for wrong in [
        Selected {
            driver: "xhci",
            at: NVME_AT,
        },
        Selected {
            driver: "nvme",
            at: Function {
                bus: 4,
                device: 0,
                function: 1,
            },
        },
    ] {
        let plan = requested(true, &[wrong]);
        assert!(
            plan.entries
                .iter()
                .all(|entry| entry.decision == Decision::ExperimentalUncontained)
        );
    }
    let text = requested(true, &nvme).screen(None);
    assert!(text.contains("PLAN   policy=experimental-selected today=default\n"));
}

/// "No automatic fallback": a driver with a contained path whose backend is
/// missing, absent or refused is never bound uncontained by default. The
/// RTL8125 (no bare route) is refused, selected or not; the AHCI (P2, the
/// owner's ruling of 2026-12-04, as the NVMe) binds only when the profile
/// selects its exact function.
#[test]
fn nothing_falls_back_to_uncontained_when_containment_is_unavailable() {
    let functions = [
        caps(function(1, 0, 0, 0x10ec, 0x8125, 0x020000), true, true),
        caps(function(3, 0, 0, 0x1022, 0x7901, 0x010601), true, false),
    ];
    let selected = [
        Selected {
            driver: "rtl8125",
            at: Function {
                bus: 1,
                device: 0,
                function: 0,
            },
        },
        Selected {
            driver: "ahci",
            at: Function {
                bus: 3,
                device: 0,
                function: 0,
            },
        },
    ];
    for (platform, reason) in [
        (BARE, Reason::NeedsContainment),
        (Platform { dmar: true, ..BARE }, Reason::BackendAbsent),
        (
            Platform {
                ivrs: Ivrs::Invalid,
                ..BARE
            },
            Reason::NeedsContainment,
        ),
    ] {
        for request in [
            Request::NONE,
            Request {
                dev_vm: false,
                experimental: true,
                selected: &selected,
                disk: crate::disk_select::Disk::Default,
            },
        ] {
            let plan = planned_request(TABLE, &functions, platform, 8, request);
            let rtl = plan.at(1, 0, 0);
            assert_eq!(rtl.decision, Decision::Refused(reason));
            assert!(matches!(rtl.binding, Binding::Refuse { .. }));
            let ahci = plan.at(3, 0, 0);
            if request.experimental {
                assert_eq!(ahci.decision, Decision::ExperimentalSelected);
                assert_eq!(plan.summary.isolation.selected, 1);
            } else {
                assert_eq!(ahci.decision, Decision::ExperimentalUncontained);
                assert!(matches!(ahci.binding, Binding::Refuse { .. }));
                assert_eq!(plan.summary.isolation.selected, 0);
            }
        }
    }
    // Where the backend is operable and the operator's checks accept them
    // they are contained, and a selection does not make them uncontained.
    let functions = functions.map(checked);
    let plan = planned_request(
        TABLE,
        &functions,
        Platform {
            ivrs: Ivrs::Valid,
            ..BARE
        },
        8,
        Request {
            dev_vm: false,
            experimental: true,
            selected: &selected,
            disk: crate::disk_select::Disk::Default,
        },
    );
    for entry in &plan.entries {
        assert_eq!(entry.decision, Decision::Auto);
        assert!(matches!(
            entry.binding,
            Binding::Bind {
                under: Under::Contained("amd-vi"),
                ..
            }
        ));
    }
}

/// No `Bind` is ever uncontained except by selection, on any fixture.
#[test]
fn only_a_selection_binds_uncontained() {
    for (name, plan) in fixtures() {
        for entry in &plan.entries {
            if let Binding::Bind { under, .. } = entry.binding {
                assert_ne!(under, Under::ExperimentalSelected, "{name}");
                assert_ne!(entry.containment, Containment::Uncontained, "{name}");
            }
        }
    }
}

/// The request words are read by the kernel, through one parser, and the
/// document that defines them names the same words.
#[test]
fn the_request_words_are_read_by_the_kernel() {
    let main = source("src/main.rs");
    assert!(main.contains("bind::read_words(boot_words(multiboot_info, total_size as usize));"));
    assert!(source("src/bind.rs").contains("bind_admit::parse(words, bind_plan::TABLE)"));
    // The plan boot plans with the words on its own line, not without them.
    assert!(!source("src/bind_plan_boot.rs").contains("Request::NONE"));
    assert!(!source("src/bind.rs").contains("Request::NONE"));
    for word in [PROFILE_WORD, SELECT_WORD] {
        assert!(
            dma_contain::REFUSED_WORDS.contains(&word.as_bytes()),
            "{word}: not refused beside dma-contain"
        );
    }
    let doc = source("docs/GENERIC-X86.md");
    assert!(doc.contains(&std::format!("| `{PROFILE_WORD}` |")));
    assert!(doc.contains(&std::format!("| `{SELECT_WORD}<driver>@BB:DD.F` |")));
    assert!(!doc.contains("**Proposed words, not implemented.**"));
}

// ---- The system-wide isolation line -----------------------------------

fn isolation_line(plan: &Planned) -> String {
    let text = plan.screen(None);
    let line = text
        .lines()
        .find(|line| line.starts_with("PLAN ISOLATION "))
        .unwrap();
    String::from(line)
}

#[test]
fn a_selected_uncontained_device_degrades_the_claim_for_the_whole_system() {
    let functions = [caps(
        function(4, 0, 0, 0x144d, 0xa808, 0x010802),
        true,
        true,
    )];
    // Not selected and found quiet: no boot binds it any more (the NVMe
    // row is migrated), so nothing is degraded by it.
    let plan = planned(&functions, BARE);
    assert_eq!(plan.summary.isolation, Isolation::default());
    assert_eq!(
        isolation_line(&plan),
        "PLAN ISOLATION nothing-uncontained-found (not a containment claim)"
    );
    // An unmigrated driver a default boot binds uncontained is counted.
    let mut unmigrated: Vec<Row> = TABLE.to_vec();
    for row in &mut unmigrated {
        row.planner_decides = false;
    }
    let unmigrated: &'static [Row] = std::boxed::Box::leak(unmigrated.into_boxed_slice());
    let plan = planned_with(unmigrated, &functions, BARE, 128);
    assert_eq!(
        plan.summary.isolation,
        Isolation {
            uncontained: 1,
            selected: 0,
            default_boot: 1,
            firmware_bus_master: 0
        }
    );
    assert_eq!(
        isolation_line(&plan),
        "PLAN ISOLATION DEGRADED uncontained-dma=1 sel=0 boot=1 fw-bm=0 host=0"
    );
    // An xHCI is bound by no default boot: unselected and quiet, it does
    // not degrade anything; selected, it does.
    let xhci = [caps(
        function(5, 0, 0, 0x1b21, 0x2142, 0x0c0330),
        true,
        true,
    )];
    let plan = planned(&xhci, BARE);
    assert!(!plan.summary.isolation.degraded());
    assert_eq!(
        isolation_line(&plan),
        "PLAN ISOLATION nothing-uncontained-found (not a containment claim)"
    );
    let plan = planned_request(
        TABLE,
        &xhci,
        BARE,
        8,
        Request {
            dev_vm: false,
            experimental: true,
            selected: &[Selected {
                driver: "xhci",
                at: Function {
                    bus: 5,
                    device: 0,
                    function: 0,
                },
            }],
            disk: crate::disk_select::Disk::Default,
        },
    );
    assert_eq!(
        isolation_line(&plan),
        "PLAN ISOLATION DEGRADED uncontained-dma=1 sel=1 boot=0 fw-bm=0 host=0"
    );
}

/// "Merely declining to bind a driver doesn't establish a safe DMA
/// environment": a function left bus-mastering degrades the claim whether
/// it has a driver, is refused, or has none; a bridge and a contained
/// function do not count.
#[test]
fn firmware_left_bus_mastering_degrades_the_claim_with_or_without_a_driver() {
    let quiet = [
        function(0, 2, 0, 0x8086, 0x5916, 0x030000),
        caps(function(0, 0x14, 0, 0x8086, 0x9d2f, 0x0c0330), false, false),
        bridge(function(0, 0x1c, 0, 0x8086, 0x9d10, 0x060400)),
    ];
    assert!(!planned(&quiet, BARE).summary.isolation.degraded());
    // No driver at all.
    let plan = planned(&[fw(quiet[0])], BARE);
    assert_eq!(plan.at(0, 2, 0).decision, Decision::NoDriver);
    assert_eq!(plan.summary.isolation.firmware_bus_master, 1);
    assert!(plan.summary.isolation.degraded());
    // A driver the policy refuses.
    let plan = planned(&[fw(quiet[1])], BARE);
    assert!(matches!(plan.at(0, 0x14, 0).decision, Decision::Refused(_)));
    assert!(plan.summary.isolation.degraded());
    assert_eq!(
        isolation_line(&plan),
        "PLAN ISOLATION DEGRADED uncontained-dma=1 sel=0 boot=0 fw-bm=1 host=0"
    );
    // A bridge forwards; it is reported on its own line and not counted.
    let plan = planned(&[fw(quiet[2])], BARE);
    assert_eq!(plan.summary.bus_master_bridges, 1);
    assert!(!plan.summary.isolation.degraded());
    // The fixtures: the laptop's NVMe is counted for the bus mastering
    // firmware left on it, though no boot binds it now; so is the AMD
    // machine's containable AHCI function (review S2: only a live domain
    // excludes a master, and a plan has none).
    assert_eq!(
        intel_laptop().summary.isolation,
        Isolation {
            uncontained: 3,
            selected: 0,
            default_boot: 0,
            firmware_bus_master: 3
        }
    );
    assert_eq!(
        amd_mini_pc().summary.isolation,
        Isolation {
            uncontained: 3,
            selected: 0,
            default_boot: 0,
            firmware_bus_master: 3
        }
    );
}

/// The line sits with the verdicts and fits 80 columns at the largest
/// counts a plan can hold.
#[test]
fn the_isolation_line_sits_with_the_verdicts_and_fits() {
    for (name, plan) in fixtures() {
        for screen in [None, Some(SMALL)] {
            let text = plan.screen(screen);
            let lines: Vec<&str> = text.lines().collect();
            let at = lines
                .iter()
                .position(|line| line.starts_with("PLAN ISOLATION "))
                .unwrap_or_else(|| panic!("{name}: no isolation line"));
            assert!(lines[at - 1].starts_with("PLAN POLICY-VS-TODAY "), "{name}");
            assert!(lines[at + 1].starts_with("PLAN RAM-SESSION "), "{name}");
            assert_eq!(
                lines
                    .iter()
                    .filter(|line| line.starts_with("PLAN ISOLATION "))
                    .count(),
                1
            );
        }
    }
    let mut summary = intel_laptop().summary;
    summary.isolation = Isolation {
        uncontained: 128,
        selected: 128,
        default_boot: 128,
        firmware_bus_master: 128,
    };
    summary.host_mediated = 128;
    let mut text = String::new();
    render(&summary, &[], None, &mut text).unwrap();
    let line = text
        .lines()
        .find(|line| line.starts_with("PLAN ISOLATION "))
        .unwrap();
    assert!(line.len() <= 80, "{}: {line}", line.len());
}

// ---- Bounded physical observations ------------------------------------

const OBSERVATIONS: [&Observation; 3] = [&IGNER_RTL8125, &IGNER_AHCI, &IGNER_CONSOLE];

/// The tier is assigned only where the tree holds the record, and the
/// record says what the observation says.
#[test]
fn every_observation_cites_a_record_the_repository_holds() {
    for observation in OBSERVATIONS {
        assert!(observation.record.starts_with("docs/"));
        let text = source(observation.record);
        assert!(text.contains("observed"), "{}", observation.record);
        assert!(text.contains("Igner"), "{}", observation.record);
        assert!(!observation.machine.is_empty() && !observation.bounds.is_empty());
    }
    let record = source(IGNER_RTL8125.record);
    assert!(
        record.contains("RTL8125 in its own AMD-Vi domain was **demonstrated in development**")
    );
    assert!(record.contains("on Igner on 2026-11-07"));
    assert!(record.contains("DMA containment is not"));
    assert!(record.contains("The census, AMD-Vi deny-by-default, AHCI I/O"));
    assert!(record.contains("on 2026-11-04 at kernel `636828f`"));
    assert!(record.contains("Display stays alive with its DMA blocked"));
    // The AHCI observation is for the controller the tree names as the
    // physical target, and no other.
    assert!(source("docs/hardware/SATA-AHCI-BLOCK.md").contains("`1022:7901`"));
    assert_eq!(AMD_FCH_AHCI_ID, (0x1022, 0x7901));
}

/// The platform of the machine the observation records describe.
const IGNER: Platform = Platform {
    ivrs: Ivrs::Valid,
    machine: Some(Machine::Igner),
    ..BARE
};

#[test]
fn observations_are_assigned_only_where_a_record_exists() {
    let tier = |driver: &str, vendor, device, class| {
        let f = function(0, 1, 0, vendor, device, class);
        let row = TABLE.iter().find(|row| row.driver == driver).unwrap();
        (row.tier)(&f, &IGNER)
    };
    assert_eq!(
        tier("rtl8125", 0x10ec, 0x8125, 0x020000),
        Tier::Observed(&IGNER_RTL8125)
    );
    assert_eq!(
        tier("ahci", 0x1022, 0x7901, 0x010601),
        Tier::Observed(&IGNER_AHCI)
    );
    assert_eq!(tier("fbcon", 0, 0, 0), Tier::Observed(&IGNER_CONSOLE));
    // A sibling AHCI controller is not covered by the observation.
    assert_eq!(tier("ahci", 0x1022, 0x7904, 0x010601), Tier::Family);
    assert_eq!(tier("ahci", 0x8086, 0x8c02, 0x010601), Tier::Family);
    // No record in the tree: serial, NVMe, xHCI, the Intel NICs.
    for (driver, vendor, device, class) in [
        ("serial", 0u16, 0u16, 0u32),
        ("nvme", 0x144d, 0xa808, 0x010802),
        ("nvme", 0x1b36, 0x0010, 0x010802),
        ("xhci", 0x1022, 0x15b9, 0x0c0330),
        ("e1000", 0x8086, 0x100e, 0x020000),
        ("i219", 0x8086, 0x15b7, 0x020000),
        ("virtio-blk", 0x1af4, 0x1042, 0x010000),
    ] {
        assert!(
            !matches!(tier(driver, vendor, device, class), Tier::Observed(_)),
            "{driver}"
        );
    }
}

#[test]
fn matching_pci_layout_does_not_identify_a_machine() {
    for bus in [3, 5, 17] {
        let devices = [
            function(1, 0, 0, 0x10ec, 0x8125, 0x020000),
            function(bus, 0, 1, 0x1022, 0x7901, 0x010601),
        ];
        let plan = planned(
            &devices,
            Platform {
                ivrs: Ivrs::Valid,
                ..BARE
            },
        );
        assert_eq!(plan.at(1, 0, 0).tier, Some(Tier::Family));
        assert_eq!(plan.at(bus, 0, 1).tier, Some(Tier::Family));
    }
}

/// An observation is never presented as qualification: its own token, not
/// the physical tier's, no qualification wording anywhere, and nothing
/// about the observed unit beyond the repository path.
#[test]
fn an_observation_is_never_rendered_as_qualification() {
    assert_eq!(Tier::Observed(&IGNER_AHCI).name(), "obs");
    assert_ne!(Tier::Observed(&IGNER_AHCI), Tier::Physical);
    assert_ne!(Tier::Observed(&IGNER_AHCI).name(), Tier::Physical.name());
    assert_eq!(Tier::Physical.record(), "-");
    assert_eq!(Tier::Emulated.record(), "-");
    let plan = amd_mini_pc();
    let screen = plan.screen(None);
    assert!(screen.contains(
        "PLAN 01:00.0 10ec:8125 net   drv=rtl8125 tier=obs dma=y cont=would:amd-vi bm=-\n"
    ));
    assert!(screen.contains(
        "PLAN 05:00.1 1022:7901 sata  drv=ahci tier=obs dma=y cont=would:amd-vi bm=fw\n"
    ));
    let records = plan.records();
    assert!(records.contains(
        " drv=rtl8125 prov=native tier=obs evidence=docs/hardware/IGNER-CONTAINMENT.md "
    ));
    for text in [screen, records] {
        let lower = text.to_lowercase();
        for word in ["phys", "qualif", "certif", "supported=", "verified"] {
            assert!(!lower.contains(word), "`{word}` in:\n{text}");
        }
    }
    // Nothing that identifies a unit: no MAC-shaped or address-shaped text.
    for observation in OBSERVATIONS {
        for text in [observation.machine, observation.record, observation.bounds] {
            let bytes = text.as_bytes();
            for window in bytes.windows(5) {
                let hex = |b: u8| b.is_ascii_hexdigit();
                assert!(
                    !(hex(window[0])
                        && hex(window[1])
                        && window[2] == b':'
                        && hex(window[3])
                        && hex(window[4])),
                    "{text}"
                );
            }
            assert!(
                !text.contains("192.168.") && !text.contains("serial="),
                "{text}"
            );
        }
    }
}

// ---- The decision as data a boot path consumes --------------------------

/// `resolve` alone gives everything `plan` records for a function, and the
/// binding is a function of the decision: bind, refuse with a reason, or
/// leave.
#[test]
fn resolve_is_the_whole_decision_and_plan_adds_nothing_to_it() {
    let machines: [(&[PciFunction], Platform); 2] = [
        (&laptop_functions(), BARE),
        (
            &laptop_functions(),
            Platform {
                hypervisor: true,
                ivrs: Ivrs::Valid,
                ..BARE
            },
        ),
    ];
    let request = Request {
        dev_vm: false,
        experimental: true,
        selected: &[Selected {
            driver: "nvme",
            at: NVME_AT,
        }],
        disk: crate::disk_select::Disk::Default,
    };
    for (functions, platform) in machines {
        let plan = planned_request(TABLE, functions, platform, 128, request);
        for function in functions {
            let resolved = resolve(function, &platform, &request, TABLE);
            let entry = plan.at(function.at.bus, function.at.device, function.at.function);
            assert_eq!(
                (
                    resolved.tier,
                    resolved.containment,
                    resolved.decision,
                    resolved.today
                ),
                (entry.tier, entry.containment, entry.decision, entry.today)
            );
            assert_eq!(resolved.binding.name(), entry.binding.name());
            assert_eq!(
                resolved.row.map(|row| row.driver),
                entry.row.map(|row| row.driver)
            );
        }
    }
}

#[test]
fn every_decision_maps_to_exactly_one_action() {
    let mut plans: Vec<Planned> = fixtures().into_iter().map(|(_, plan)| plan).collect();
    plans.push(requested(
        true,
        &[Selected {
            driver: "nvme",
            at: NVME_AT,
        }],
    ));
    let mut seen = [false; 3];
    for plan in &plans {
        for entry in &plan.entries {
            match (entry.decision, entry.binding) {
                (Decision::Auto, Binding::Bind { driver, under }) => {
                    assert!(matches!(under, Under::NoDma | Under::Contained(_)));
                    assert_eq!(driver.driver, entry.driver());
                    seen[0] = true;
                }
                (Decision::Development, Binding::Bind { under, .. }) => {
                    assert_eq!(under, Under::HostMediated)
                }
                (Decision::ExperimentalSelected, Binding::Bind { under, .. }) => {
                    assert_eq!(under, Under::ExperimentalSelected)
                }
                (Decision::ExperimentalUncontained, Binding::Refuse { reason, .. }) => {
                    assert_eq!(reason, Reason::NotSelected);
                    seen[1] = true;
                }
                (Decision::Refused(why), Binding::Refuse { reason, .. }) => {
                    assert_eq!(why, reason)
                }
                (Decision::NoDriver, Binding::Leave(Left::NoDriver))
                | (Decision::NotADevice, Binding::Leave(Left::Bridge)) => seen[2] = true,
                (decision, binding) => panic!("{decision:?} -> {binding:?}"),
            }
        }
    }
    assert_eq!(seen, [true; 3]);
    // An `Auto` that is not contained must not bind, whatever produced it.
    let row = TABLE.iter().find(|row| row.driver == "nvme").unwrap();
    assert!(matches!(
        binding(row, Containment::Uncontained, Decision::Auto),
        Binding::Refuse { .. }
    ));
}

/// The plan an Igner-shaped machine prints (IVRS valid, both targets
/// accepted by the operator's read-only checks). NATIVE-PLAN quotes it.
const IGNER_PLAN: &str = "\
ABSD BIND PLAN v1: read-only; nothing bound, claimed, reset or written
PLAN PLATFORM firmware=efi hypervisor=no acpi=read cpus=16
PLAN IOMMU table=ivrs backend=amd-vi(table-valid,unit-untouched) contained=0
PLAN TIMER kernel-uses=pit+8259 advertised-unused: hpet=yes ioapic=2
PLAN INPUT serial=no(no-uart) usb=experimental ps2=no(no-8042) 8042=no
PLAN CONSOLE framebuffer=yes serial=no(no-uart)
PLAN 01:00.0 10ec:8125 net   drv=rtl8125 tier=obs dma=y cont=would:amd-vi bm=-
PLAN   policy=auto today=word:net-rtl8125(contained)
PLAN 04:00.3 1022:15b9 usb   drv=xhci tier=fam dma=y cont=none bm=fw
PLAN   policy=experimental-uncontained today=refuses
PLAN 04:00.6 1022:15e3 audio drv=hda tier=fam dma=y cont=none bm=-
PLAN   policy=refused:not-containable today=refuses
PLAN 05:00.1 1022:7901 sata  drv=ahci tier=obs dma=y cont=would:amd-vi bm=fw
PLAN   policy=auto today=word:ahci-disk=(contained)
PLAN 00:00.2 1022:14d9 sys   drv=none bm=- policy=no-driver
PLAN 04:00.0 1002:15bf disp  drv=none bm=fw policy=no-driver
PLAN BRIDGES host=1 isa=1 pci=2 other=0 (not devices; not planned)
PLAN FW-BUS-MASTER as-found=5 bridges=2 (boot dispositions not computed)
PLAN POLICY-VS-TODAY differs=0 (lines marked DIFFERS)
PLAN ISOLATION DEGRADED uncontained-dma=3 sel=0 boot=0 fw-bm=3 host=0
PLAN RAM-SESSION no reason=input-experimental-only
PLAN INSTALL not-offered reason=no-live-domain containable=05:00.1
";
const IGNER_RECORDS: &str = "\
RECORD PLAN 00:00.0 1022:14d8 class=060000 header=00 label=brdg drv=none prov=- tier=- evidence=- irq=- dma=? cont=n/a bm=- msi=? msix=? policy=not-a-device binding=leave today=- differs=no identity=ids also=-
RECORD PLAN 00:00.2 1022:14d9 class=080600 header=00 label=sys drv=none prov=- tier=- evidence=- irq=- dma=? cont=n/a bm=- msi=no msix=no policy=no-driver binding=leave today=- differs=no identity=ids also=-
RECORD PLAN 00:02.1 1022:14ee class=060400 header=01 label=brdg drv=none prov=- tier=- evidence=- irq=- dma=? cont=n/a bm=fw msi=? msix=? policy=not-a-device binding=leave today=- differs=no identity=ids also=-
RECORD PLAN 00:08.1 1022:14dd class=060400 header=01 label=brdg drv=none prov=- tier=- evidence=- irq=- dma=? cont=n/a bm=fw msi=? msix=? policy=not-a-device binding=leave today=- differs=no identity=ids also=-
RECORD PLAN 00:14.3 1022:790e class=060100 header=00 label=brdg drv=none prov=- tier=- evidence=- irq=- dma=? cont=n/a bm=- msi=? msix=? policy=not-a-device binding=leave today=- differs=no identity=ids also=-
RECORD PLAN 01:00.0 10ec:8125 class=020000 header=00 label=net drv=rtl8125 prov=native tier=obs evidence=docs/hardware/IGNER-CONTAINMENT.md irq=polled dma=y cont=would:amd-vi bm=- msi=yes msix=yes policy=auto binding=bind today=word:net-rtl8125(contained) differs=no identity=ids also=rtl8125-diag:bind
RECORD PLAN 04:00.0 1002:15bf class=030000 header=00 label=disp drv=none prov=- tier=- evidence=- irq=- dma=? cont=n/a bm=fw msi=no msix=no policy=no-driver binding=leave today=- differs=no identity=ids also=-
RECORD PLAN 04:00.3 1022:15b9 class=0c0330 header=00 label=usb drv=xhci prov=native tier=fam evidence=- irq=msix-or-msi dma=y cont=none bm=fw msi=yes msix=yes policy=experimental-uncontained binding=refuse today=refuses differs=no identity=ids also=-
RECORD PLAN 04:00.6 1022:15e3 class=040300 header=00 label=audio drv=hda prov=native tier=fam evidence=- irq=polled dma=y cont=none bm=- msi=no msix=no policy=refused:not-containable binding=refuse today=refuses differs=no identity=ids also=-
RECORD PLAN 05:00.1 1022:7901 class=010601 header=00 label=sata drv=ahci prov=native tier=obs evidence=docs/hardware/IGNER-CONTAINMENT.md irq=polled dma=y cont=would:amd-vi bm=fw msi=yes msix=no policy=auto binding=bind today=word:ahci-disk=(contained) differs=no identity=ids also=ahci-census:refuse
";

#[test]
fn golden_igner() {
    let plan = amd_mini_pc();
    assert_eq!(plan.screen(None), IGNER_PLAN);
    assert_eq!(plan.records(), IGNER_RECORDS);
}

/// Lane nvme-contain-20261203: under AMD-Vi an NVMe the operator's
/// read-only checks accept binds contained with no word; one they refuse
/// is refused and never offered the bare route, selected or not.
#[test]
fn an_nvme_binds_contained_by_default_under_amd_vi() {
    let amd = Platform {
        ivrs: Ivrs::Valid,
        ..BARE
    };
    let nvme = checked(fw(function(2, 0, 0, 0x144d, 0xa808, 0x010802)));
    let plan = planned(&[nvme], amd);
    let entry = plan.at(2, 0, 0);
    assert_eq!(entry.driver(), "nvme");
    assert_eq!(entry.containment, Containment::Containable("amd-vi"));
    assert_eq!(entry.decision, Decision::Auto);
    assert_eq!(entry.today, Today::DefaultContained);
    assert!(!entry.differs);
    let screen = plan.screen(None);
    assert!(
        screen.contains(
            "PLAN 02:00.0 144d:a808 nvme  drv=nvme tier=fam dma=y cont=would:amd-vi bm=fw\n\
             PLAN   policy=auto today=default(contained)\n"
        ),
        "{screen}"
    );
    // A plan has no live domain: nothing counted as contained.
    assert_eq!(plan.summary.contained, 0);
    for check in [ContainCheck::Refused("path"), ContainCheck::Unchecked] {
        let mut refused = fw(function(2, 0, 0, 0x144d, 0xa808, 0x010802));
        refused.contain = check;
        let selected = [Selected {
            driver: "nvme",
            at: refused.at,
        }];
        for request in [
            Request::NONE,
            Request {
                experimental: true,
                dev_vm: false,
                selected: &selected,
                disk: crate::disk_select::Disk::Default,
            },
        ] {
            let plan = planned_request(TABLE, &[refused], amd, 8, request);
            let entry = plan.at(2, 0, 0);
            assert_eq!(entry.containment, Containment::Uncontained, "{check:?}");
            assert_eq!(
                entry.decision,
                Decision::Refused(Reason::NotContainable),
                "{check:?}"
            );
            assert_eq!(entry.today, Today::Refuses);
        }
    }
    // No backend: the explicit experimental route, as before this lane.
    let bare = fw(function(2, 0, 0, 0x144d, 0xa808, 0x010802));
    let plan = planned(&[bare], BARE);
    assert_eq!(plan.at(2, 0, 0).decision, Decision::ExperimentalUncontained);
}

/// Kimi r1b item 1: beside another named disk the boot's automatic path
/// leaves the NVMe out (`bind_admit::started_drivers`), so the plan must
/// not say it is contained by default. At d38b81d5 it printed
/// `today=default(contained)` for every such line.
#[test]
fn the_plan_leaves_the_nvme_out_beside_another_disk() {
    let amd = Platform {
        ivrs: Ivrs::Valid,
        ..BARE
    };
    let nvme = checked(fw(function(2, 0, 0, 0x144d, 0xa808, 0x010802)));
    let request = |line: &'static str| {
        crate::bind_admit::parse(line.split(' ').map(str::as_bytes), TABLE).unwrap()
    };
    for line in [
        "shell ahci-disk=absd",
        "shell block-module",
        "shell ahci-write=absd",
        "shell virtio-blk=absd",
        "shell virtio-blk-write=absd",
    ] {
        let words = request(line);
        let plan = planned_request(TABLE, &[nvme], amd, 8, words.request());
        assert_ne!(plan.at(2, 0, 0).today, Today::DefaultContained, "{line}");
        let screen = plan.screen(None);
        assert!(
            screen.contains("PLAN   policy=auto today=unbound(other-disk)\n"),
            "{line}: {screen}"
        );
    }
    // With no other disk the line keeps it.
    let words = request("shell net net-rtl8125");
    let plan = planned_request(TABLE, &[nvme], amd, 8, words.request());
    assert_eq!(plan.at(2, 0, 0).today, Today::DefaultContained);
}

/// `dev-vm` is inert on bare metal: with the hypervisor bit clear the word
/// changes no entry and no summary field, alone or beside an experimental
/// selection. The shipped operator media carry the word on every boot line
/// (Makefile durable-iso), so this is what a physical machine such as Igner
/// boots under.
#[test]
fn the_dev_vm_word_changes_nothing_without_the_hypervisor_bit() {
    let mut ahci = function(0, 0x1f, 2, 0x8086, 0x2922, 0x010601);
    ahci.subsystem = 0x1100_1af4;
    let emulated = [
        bridge(function(0, 0, 0, 0x8086, 0x29c0, 0x060000)),
        function(0, 1, 0, 0x1234, 0x1111, 0x030000),
        function(0, 2, 0, 0x8086, 0x100e, 0x020000),
        caps(function(0, 3, 0, 0x1b36, 0x0010, 0x010802), false, true),
        caps(function(0, 4, 0, 0x1af4, 0x1042, 0x010000), false, true),
        caps(ahci, true, false),
    ];
    let physical = [
        bridge(function(0, 0, 0, 0x1022, 0x14d8, 0x060000)),
        caps(function(1, 0, 0, 0x10ec, 0x8125, 0x020000), true, true),
        caps(function(2, 0, 0, 0x144d, 0xa808, 0x010802), true, true),
        caps(function(0, 0x11, 0, 0x1022, 0x7901, 0x010601), true, false),
    ];
    let selected = [
        Selected {
            driver: "rtl8125",
            at: physical[1].at,
        },
        Selected {
            driver: "nvme",
            at: physical[2].at,
        },
    ];
    for (name, functions) in [("emulated", &emulated[..]), ("physical", &physical[..])] {
        for (label, base) in [
            ("no words", Request::NONE),
            (
                "experimental selection",
                Request {
                    experimental: true,
                    selected: &selected,
                    ..Request::NONE
                },
            ),
        ] {
            let without = planned_request(TABLE, functions, BARE, 32, base);
            let with = planned_request(
                TABLE,
                functions,
                BARE,
                32,
                Request {
                    dev_vm: true,
                    ..base
                },
            );
            assert_eq!(with.summary, without.summary, "{name}, {label}: summary");
            assert_eq!(
                std::format!("{:?}", with.entries),
                std::format!("{:?}", without.entries),
                "{name}, {label}: entries"
            );
        }
    }
    assert!(!profile_in_force(false, true));
    // Control: the same word under the hypervisor bit does change the plan.
    let vm = Platform {
        hypervisor: true,
        ..BARE
    };
    let without = planned_request(TABLE, &emulated, vm, 32, Request::NONE);
    let with = planned_request(TABLE, &emulated, vm, 32, Request::DEV_VM);
    assert_ne!(
        std::format!("{:?}", with.entries),
        std::format!("{:?}", without.entries)
    );
}

#[test]
fn legacy_keyboard_probe_needs_bios_and_valid_old_firmware() {
    let old = Platform {
        firmware: Firmware::Bios,
        i8042: None,
        legacy_fadt: true,
        ..BARE
    };
    assert!(old.legacy_keyboard_probe());
    for other in [
        Platform {
            firmware: Firmware::Efi,
            ..old
        },
        Platform {
            i8042: Some(false),
            ..old
        },
        Platform {
            i8042: Some(true),
            ..old
        },
        Platform {
            legacy_fadt: false,
            ..old
        },
        Platform {
            acpi: Acpi::NoRsdp,
            ..old
        },
        Platform {
            acpi: Acpi::Refused,
            ..old
        },
    ] {
        assert!(!other.legacy_keyboard_probe());
    }
}
